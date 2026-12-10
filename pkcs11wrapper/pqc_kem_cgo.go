package pkcs11wrapper

/*
#cgo LDFLAGS: -ldl
#include <dlfcn.h>
#include <stdlib.h>
#include <string.h>

typedef unsigned long ck_ulong;
typedef struct { ck_ulong mechanism; void *pParameter; ck_ulong ulParameterLen; } ck_mech;
typedef struct { ck_ulong type; void *pValue; ck_ulong ulValueLen; } ck_attr;
typedef struct { unsigned char major; unsigned char minor; } ck_ver;
typedef struct { char *pInterfaceName; void *pFunctionList; ck_ulong flags; } ck_iface;

typedef ck_ulong (*get_iface_fn)(char *, ck_ver *, ck_iface **, ck_ulong);
typedef ck_ulong (*encaps_fn)(ck_ulong, ck_mech *, ck_ulong, ck_attr *, ck_ulong, unsigned char *, ck_ulong *, ck_ulong *);
typedef ck_ulong (*decaps_fn)(ck_ulong, ck_mech *, ck_ulong, ck_attr *, ck_ulong, unsigned char *, ck_ulong, ck_ulong *);

// Index of C_EncapsulateKey / C_DecapsulateKey in CK_FUNCTION_LIST_3_2 (after the
// version field): 68 PKCS#11 2.40 functions + 24 added by 3.0.
#define KEM_FN_BASE 92

static ck_ulong kem_load(const char *path, void **fl, void **lib) {
	*lib = dlopen(path, RTLD_NOW);
	if (!*lib) return 0xFFFFFFF0UL;
	get_iface_fn gi = (get_iface_fn)dlsym(*lib, "C_GetInterface");
	if (!gi) return 0xFFFFFFF1UL;
	ck_ver v = {3, 2};
	ck_iface *ifc = NULL;
	ck_ulong rv = gi((char *)"PKCS 11", &v, &ifc, 0);
	if (rv != 0) return rv;
	if (!ifc || !ifc->pFunctionList) return 0xFFFFFFF2UL;
	*fl = ifc->pFunctionList;
	return 0;
}

static ck_ulong kem_template(ck_attr *a, ck_ulong *cls, ck_ulong *kt, unsigned char *tr, unsigned char *fl, ck_ulong *vl) {
	*cls = 4;  // CKO_SECRET_KEY
	*kt = 0x10; // CKK_GENERIC_SECRET
	*tr = 0;   // CKA_TOKEN false: session object only
	fl[0] = 0; // CKA_SENSITIVE false
	fl[1] = 1; // CKA_EXTRACTABLE true
	*vl = 32;
	a[0].type = 0x0; a[0].pValue = cls; a[0].ulValueLen = sizeof(*cls);
	a[1].type = 0x100; a[1].pValue = kt; a[1].ulValueLen = sizeof(*kt);
	a[2].type = 0x1; a[2].pValue = tr; a[2].ulValueLen = 1;
	a[3].type = 0x103; a[3].pValue = &fl[0]; a[3].ulValueLen = 1;
	a[4].type = 0x162; a[4].pValue = &fl[1]; a[4].ulValueLen = 1;
	a[5].type = 0x161; a[5].pValue = vl; a[5].ulValueLen = sizeof(*vl);
	return 6;
}

static ck_ulong kem_encaps(void *fl, ck_ulong sess, ck_ulong mech, ck_ulong pub,
		unsigned char *ct, ck_ulong *ctlen, ck_ulong *key) {
	ck_attr a[6]; ck_ulong cls, kt, vl; unsigned char tr, f[2];
	ck_ulong n = kem_template(a, &cls, &kt, &tr, f, &vl);
	ck_mech m = {mech, NULL, 0};
	encaps_fn fn = (encaps_fn)((void **)fl)[KEM_FN_BASE + 1];
	if (!fn) return 0xFFFFFFF3UL;
	return fn(sess, &m, pub, a, n, ct, ctlen, key);
}

static ck_ulong kem_decaps(void *fl, ck_ulong sess, ck_ulong mech, ck_ulong prv,
		unsigned char *ct, ck_ulong ctlen, ck_ulong *key) {
	ck_attr a[6]; ck_ulong cls, kt, vl; unsigned char tr, f[2];
	ck_ulong n = kem_template(a, &cls, &kt, &tr, f, &vl);
	ck_mech m = {mech, NULL, 0};
	decaps_fn fn = (decaps_fn)((void **)fl)[KEM_FN_BASE + 2];
	if (!fn) return 0xFFFFFFF3UL;
	return fn(sess, &m, prv, a, n, ct, ctlen, key);
}
*/
import "C"

import (
	"fmt"
	"unsafe"

	"github.com/miekg/pkcs11"
)

// The function list is index-addressed: KEM_FN_BASE+1 is C_EncapsulateKey and +2 C_DecapsulateKey
// (the list begins with a version field occupying slot 0).

const maxKEMCiphertext = 4096

func (p11w *Pkcs11Wrapper) kemFunctionList() (unsafe.Pointer, error) {
	cpath := C.CString(p11w.Library.Path)
	defer C.free(unsafe.Pointer(cpath))
	var fl, lib unsafe.Pointer
	if rv := C.kem_load(cpath, &fl, &lib); rv != 0 {
		return nil, fmt.Errorf("PKCS#11 v3.2 interface unavailable from %s: %w", p11w.Library.Path, pkcs11.Error(rv))
	}
	return fl, nil
}

// extractKEMSecret reads the shared secret from the temporary key and always destroys it.
func (p11w *Pkcs11Wrapper) extractKEMSecret(h pkcs11.ObjectHandle) ([]byte, error) {
	defer p11w.Context.DestroyObject(p11w.Session, h)
	attrs, err := p11w.Context.GetAttributeValue(p11w.Session, h, []*pkcs11.Attribute{pkcs11.NewAttribute(pkcs11.CKA_VALUE, nil)})
	if err != nil {
		return nil, fmt.Errorf("reading shared secret: %w", err)
	}
	if len(attrs) != 1 || len(attrs[0].Value) != KEMSharedSecretSize {
		return nil, fmt.Errorf("token returned a shared secret of unexpected size (want %d bytes)", KEMSharedSecretSize)
	}
	return attrs[0].Value, nil
}

// EncapsulateMLKEM runs CKM_ML_KEM encapsulation against a public key and returns ciphertext and shared secret.
func (p11w *Pkcs11Wrapper) EncapsulateMLKEM(pub pkcs11.ObjectHandle) (ct, secret []byte, err error) {
	fl, err := p11w.kemFunctionList()
	if err != nil {
		return nil, nil, err
	}
	buf := make([]byte, maxKEMCiphertext)
	n := C.ck_ulong(len(buf))
	var key C.ck_ulong
	rv := C.kem_encaps(fl, C.ck_ulong(p11w.Session), C.ck_ulong(CKM_ML_KEM), C.ck_ulong(pub),
		(*C.uchar)(unsafe.Pointer(&buf[0])), &n, &key)
	if rv != 0 {
		return nil, nil, fmt.Errorf("C_EncapsulateKey: %w", pkcs11.Error(rv))
	}
	secret, err = p11w.extractKEMSecret(pkcs11.ObjectHandle(key))
	if err != nil {
		return nil, nil, err
	}
	return buf[:int(n)], secret, nil
}

// DecapsulateMLKEM runs CKM_ML_KEM decapsulation of ct with a private key and returns the shared secret.
func (p11w *Pkcs11Wrapper) DecapsulateMLKEM(prv pkcs11.ObjectHandle, ct []byte) ([]byte, error) {
	if len(ct) == 0 {
		return nil, fmt.Errorf("empty ciphertext")
	}
	fl, err := p11w.kemFunctionList()
	if err != nil {
		return nil, err
	}
	var key C.ck_ulong
	rv := C.kem_decaps(fl, C.ck_ulong(p11w.Session), C.ck_ulong(CKM_ML_KEM), C.ck_ulong(prv),
		(*C.uchar)(unsafe.Pointer(&ct[0])), C.ck_ulong(len(ct)), &key)
	if rv != 0 {
		return nil, fmt.Errorf("C_DecapsulateKey: %w", pkcs11.Error(rv))
	}
	return p11w.extractKEMSecret(pkcs11.ObjectHandle(key))
}
