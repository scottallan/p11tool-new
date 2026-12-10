# p11tool-new

## PKCS11 Tool to Create Keys

### Building Tool

```
p11tool requires Go 1.24 or later (module-based build), a C compiler and
cgo enabled (CGO_ENABLED=1) because it links against miekg/pkcs11.
No GOPATH is needed.

git clone https://github.com/scottallan/p11tool-new.git
cd p11tool-new
go build -o p11tool-new

```

### Help and subcommands
`p11tool-new` has a grouped subcommand interface (built on cobra) and still accepts the legacy flat-flag form
(`p11tool-new -action <action> [flags]`, single or double dash). Both forms run the same code.

```
./p11tool-new --help             # grouped commands
./p11tool-new generate --help    # only the flags relevant to generate
./p11tool-new -help              # legacy flag listing
./p11tool-new list --lib /usr/lib/softhsm/libsofthsm2.so --slot ForFabric --pin 1234
```

HSM commands share `--lib` (default: search common SoftHSM2 paths), `--slot` (default `ForFabric`),
`--pin` (default: prompt) and `--less` (default `true`). Flag names are unchanged (`--keyLabel`, `--keyType`, ...).

| Legacy `-action` | Subcommand | Group |
| --- | --- | --- |
| `list` (default) | `list` | Token Object |
| `deleteObj` | `delete` | Token Object |
| `generate` | `generate` | Key |
| `import` | `import` | Key |
| `generateAndImport` | `generate-import` | Key |
| `generateSecret` | `generate-secret` | Key |
| `generateAES` | `generate-aes` | Key |
| `generateDES` | `generate-des` | Key |
| `generateCSR` | `csr` | Certificate |
| `importCert` | `import-cert` | Certificate |
| `wrapKeyWithDES3` | `wrap-des3` | Key Wrapping |
| `wrapKeyWithAES` | `wrap-aes` | Key Wrapping |
| `unwrapASYMWithDES3` | `unwrap-des3` | Key Wrapping |
| `getSKI` | `ski` | SKI (no HSM) |
| `getSkiFromCert` | `ski-cert` | SKI (no HSM) |
| `getSkiFromB64Cert` | `ski-b64cert` | SKI (no HSM) |
| `SignMLDSA` | `sign-mldsa` | PQC Sign / KEM |
| `VerifyMLDSA` | `verify-mldsa` | PQC Sign / KEM |
| `EncapsMLKEM` | `encaps-mlkem` | PQC Sign / KEM |
| `DecapsMLKEM` | `decaps-mlkem` | PQC Sign / KEM |
| `SignHMAC384` | `sign-hmac384` | Developer |
| `TestAESGCM` | `test-aesgcm` | Developer |
| `testEc` | `test-ec` | Developer |
| `testRsa` | `test-rsa` | Developer |

Behavior notes: errors go to stderr as `Error: <action> failed: <cause>` with a non-zero exit (2 for usage errors,
1 for operation failures). An unknown legacy `-action` value is now rejected (it used to silently list objects).
`generate-aes`, `generate-des` and `generate-secret` default `--keyType` to `AES`, `DES3` and `GENERIC_SECRET`.
The legacy form of those actions requires the matching `-keyType` and now errors instead of silently doing nothing.

### Generating Secret
Generate CKK_GENERIC_SECRET of 384 bit Length example
```
 ./p11tool-new -action generateSecret -keyLabel scott -keyLen 48 -keyType GENERIC_SECRET -lib /usr/safenet/lunaclient/lib/libCryptoki2_64.so -slot slot -pin 1234

PKCS11 provider found specified slot label: myvmeslot (slot: 0, index: 0)
Successfully tested CKM_SHA384_HMAC on key with label: scott
 HMAC 61d7474f05a421c968c67940ec49e7710bae9771c78039ee8a466b6e8789dfeccec6ffec880d20630299a9ffd2dfb30d
+-------+----------------+-----------+--------+--------------------+--------------------+
| COUNT |   CKA CLASS    | CKA LABEL | CKA ID |    CKA KEY TYPE    |    CKA KEY LEN     |
+-------+----------------+-----------+--------+--------------------+--------------------+
|   001 | CKO_SECRET_KEY | scott     |        | CKK_GENERIC_SECRET | [48 0 0 0 0 0 0 0] |
+-------+----------------+-----------+--------+--------------------+--------------------+
Total objects found (max 50): 1
```

### Generating EC Key Pair
Generate CKK_EC key pair of NIST Curve p-256
```
./p11tool-new -action generate -keyType EC  -slot slot -pin 1234 -lib  /usr/safenet/lunaclient/lib/libCryptoki2_64.so 
```
View the newly created Key and note the CKA_ID for the keys.  The Public and Private key will have the same CKA_ID.
```
./p11tool-new -action list -slot slot -pin 1234 -lib /usr/safenet/lunaclient/lib/libCryptoki2_64.so
PKCS11 provider found specified slot label: myvmeslot (slot: 498477766, index: 0)
+-------+-----------------+------------------------------------------------------------------+------------------------------------------------------------------+--------------+-------------+-------------+------------+
| COUNT |    CKA CLASS    |                            CKA LABEL                             |                              CKA ID                              | CKA KEY TYPE | CKA KEY LEN | CKA SUBJECT | CKA ISSUER |
+-------+-----------------+------------------------------------------------------------------+------------------------------------------------------------------+--------------+-------------+-------------+------------+
|   001 | CKO_PUBLIC_KEY  | bfab4fe413c945ade535fe6c85d6a3b61a2c0b83c0671c1c24066ce1cad12827 | bfab4fe413c945ade535fe6c85d6a3b61a2c0b83c0671c1c24066ce1cad12827 | CKK_ECDSA    |           0 |             |            |
|   002 | CKO_PRIVATE_KEY | bfab4fe413c945ade535fe6c85d6a3b61a2c0b83c0671c1c24066ce1cad12827 | bfab4fe413c945ade535fe6c85d6a3b61a2c0b83c0671c1c24066ce1cad12827 | CKK_ECDSA    |           0 |             |            |
+-------+-----------------+------------------------------------------------------------------+------------------------------------------------------------------+--------------+-------------+-------------+------------+
```

### Generating PQC Key Pairs (ML-KEM / ML-DSA)
On a PKCS#11 v3.2 token that supports post-quantum mechanisms, choose the parameter set with `-keyType`.
Valid names (exact, case-sensitive): `ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024`, `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`.
Uses standard `CKM_ML_KEM_KEY_PAIR_GEN` / `CKM_ML_DSA_KEY_PAIR_GEN` and `CKA_PARAMETER_SET`; no vendor mechanisms.
```
./p11tool-new generate -keyType ML-KEM-768 -keyLabel mykem -slot slot -pin 1234 -lib /path/to/libpkcs11.so
./p11tool-new -action generate -keyType ML-DSA-65 -keyLabel mydsa -slot slot -pin 1234 -lib /path/to/libpkcs11.so
```
The public and private key share the same `CKA_ID` and `CKA_LABEL` (the `-keyLabel` value, default `tmpkey`) and are persistent token objects.
`list` adds a `CKA_PARAMETER_SET` column when PQC keys are present (`UNKNOWN` if the token does not report a known value); output is unchanged otherwise.

### PQC Sign / Verify and Encapsulate / Decapsulate (ML-DSA / ML-KEM)
Operate on existing keys (see generation above) using standard PKCS#11 v3.2 `CKM_ML_DSA` (pure ML-DSA, no context string; HashML-DSA is not supported)
and `CKM_ML_KEM` (`C_EncapsulateKey` / `C_DecapsulateKey`, resolved via `C_GetInterface`). The key is selected by `-keyLabel` (or `-byCKAID`); the
public/private key sharing that label is chosen by object class and key family. The parameter set comes from the key.
```
./p11tool-new sign-mldsa   -keyLabel mydsa -inFile msg.bin -outFile msg.sig -slot slot -pin 1234 -lib /path/to/lib.so
./p11tool-new verify-mldsa -keyLabel mydsa -data "hello" -sigFile msg.sig -slot slot -pin 1234 -lib /path/to/lib.so
./p11tool-new encaps-mlkem -keyLabel mykem -outFile ct.bin -secretFile secret.bin -slot slot -pin 1234 -lib /path/to/lib.so
./p11tool-new decaps-mlkem -keyLabel mykem -ctFile ct.bin -secretFile secret2.bin -slot slot -pin 1234 -lib /path/to/lib.so
```
- `-inFile` / `-data` are mutually exclusive; an empty message is rejected.
- `verify-mldsa` prints `ML-DSA signature VERIFIED` and exits 0; an invalid signature exits 1 with `signature is invalid`, distinct from operational errors.
- The shared secret is only ever written to `-secretFile` (mode `0600`), never printed. `-secretFile` must differ from `-outFile`. The temporary session key carrying the secret is destroyed.
- ML-KEM decapsulation uses implicit rejection: a tampered ciphertext may succeed with a different secret.

### Exit codes
`0` success; `1` operation failure (including an invalid ML-DSA signature, reported as `signature is invalid`); `2` usage error (bad or conflicting flags). Errors are written to stderr.

### Migrating from classical to post-quantum (ML-DSA / ML-KEM)

PQC objects need a PKCS#11 v3.2 token that implements `CKM_ML_KEM_KEY_PAIR_GEN`, `CKM_ML_DSA_KEY_PAIR_GEN`, `CKM_ML_DSA` and `CKM_ML_KEM`. SoftHSM2 cannot do PQC. Run the preflight in the next section to check a token.

| Classical use | PQC replacement | Tool actions |
| --- | --- | --- |
| RSA / ECDSA signing | ML-DSA | `generate -keyType ML-DSA-*`, `sign-mldsa`, `verify-mldsa` |
| RSA key transport / ECDH key agreement | ML-KEM (key encapsulation) | `generate -keyType ML-KEM-*`, `encaps-mlkem`, `decaps-mlkem` |

Parameter-set selection: `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` and `ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024` correspond to NIST security categories 2, 3 and 5 (DSA) and 1, 3 and 5 (KEM). `ML-DSA-65` and `ML-KEM-768` are common general-purpose choices; use the largest sets where long-term protection matters and the token supports them. Support for each set is token specific.

Before (classical):
```
./p11tool-new generate -keyType EC -keyLabel oldkey -slot slot -pin 1234 -lib /path/to/lib.so
```
After (post-quantum):
```
./p11tool-new generate -keyType ML-DSA-65 -keyLabel newsign -slot slot -pin 1234 -lib /path/to/pqc.so
./p11tool-new sign-mldsa   -keyLabel newsign -inFile msg.bin -outFile msg.sig -slot slot -pin 1234 -lib /path/to/pqc.so
./p11tool-new verify-mldsa -keyLabel newsign -inFile msg.bin -sigFile msg.sig -slot slot -pin 1234 -lib /path/to/pqc.so
./p11tool-new generate -keyType ML-KEM-768 -keyLabel newkem -slot slot -pin 1234 -lib /path/to/pqc.so
./p11tool-new encaps-mlkem -keyLabel newkem -outFile ct.bin -secretFile secret.bin -slot slot -pin 1234 -lib /path/to/pqc.so
./p11tool-new decaps-mlkem -keyLabel newkem -ctFile ct.bin -secretFile secret2.bin -slot slot -pin 1234 -lib /path/to/pqc.so
```
Limits that affect migration: there is no CSR or certificate support for PQC keys (the CSR and `import-cert` sections below are EC only); there is no HashML-DSA (pure ML-DSA only, no context string); and PQC keys cannot be imported, exported or wrapped with this tool. ML-KEM yields a shared secret, not an encrypted payload, so derive a symmetric key from it in your application.

### Testing and CI

The CI workflow `.github/workflows/softhsm2-regression.yml` runs a matrix with two lanes (both `CGO_ENABLED=1`, Go version from `go.mod`):

- `classical`: SoftHSM2, `go build`, `go vet`, staticcheck, and `go test ./pkcs11wrapper/...`.
- `pqc`: openCryptoki soft token built from a pinned ref by `scripts/setup-opencryptoki.sh`, then `scripts/preflight-pqc.sh` (fails naming any missing mechanism), then the end-to-end suite in `e2e/`.

#### Installing the test harnesses locally

**SoftHSM2 (classical lane).** The classical tests drive a real PKCS#11 token, so they need the
SoftHSM2 library plus the `softhsm2-util` CLI on your `PATH`:

| Platform | Install |
| --- | --- |
| Debian / Ubuntu | `sudo apt-get install -y softhsm2` |
| Fedora / RHEL | `sudo dnf install -y softhsm` |
| Arch | `sudo pacman -S softhsm2` |
| macOS (Homebrew) | `brew install softhsm` |

You do **not** need to create a token by hand: the tests provision their own throwaway token (the
`newToken` helper runs `softhsm2-util --init-token --free` into a per-test temp directory and points
`SOFTHSM2_CONF` at it), so installing the library is enough. The library is auto-discovered on the
usual paths, including Homebrew's `Cellar` (both `.so` and `.dylib`, Apple Silicon and Intel). If
yours lives somewhere else, set `SOFTHSM2_LIB` to it — find the path with
`find "$(brew --prefix)" -name 'libsofthsm2*'` (pick the `.so`/`.dylib`, not the `.a`). Then:

```
SOFTHSM2_REQUIRED=1 go test -count=1 -v ./pkcs11wrapper/...   # token-backed regression tests
go test -count=1 -v . ./e2e/...                              # CLI + classical e2e
```

Without SoftHSM2 installed the token-backed tests **skip** rather than fail; setting
`SOFTHSM2_REQUIRED=1` turns a missing token into a failure (this is what CI uses, so a broken
toolchain cannot pass silently). To init a token by hand for ad-hoc CLI use (not needed for the
tests):

```
softhsm2-util --init-token --free --label ForFabric --so-pin 123456 --pin 1234
./p11tool-new list --lib "$(find /usr/lib* -name libsofthsm2.so 2>/dev/null | head -1)" --slot ForFabric --pin 1234
```

**openCryptoki / SoftHSMv3 (PQC lane).** SoftHSM2 cannot do PQC (no ML-KEM / ML-DSA). The
PQC-capable token is built by `scripts/setup-opencryptoki.sh` — see "Run the PQC suite locally"
just below.

Run the PQC suite locally:
```
scripts/setup-opencryptoki.sh --backend opencryptoki   # or --backend softhsmv3
source /tmp/p11-pqc.env
P11_PQC_LIB="$P11_PQC_LIB" scripts/preflight-pqc.sh
P11_PQC_E2E=1 go test -count=1 -v ./e2e/...
```
The suite reads `P11_PQC_LIB`, `P11_PQC_SLOT` and `P11_PQC_PIN`. Without `P11_PQC_E2E=1` every e2e test skips, so `go test ./...` passes on machines without a PQC token; with it set, a missing token is a failure. Parameter sets the token lacks must be listed explicitly in `P11_PQC_UNSUPPORTED` (for example `ML-KEM-512,ML-DSA-44`) and are then reported as named skips. The token version is set with `OPENCRYPTOKI_REF` (or `SOFTHSMV3_REF`) and logged by the setup script. SoftHSMv3 is used only when `--backend softhsmv3` is chosen explicitly; there is no silent fallback. The test PIN is a throwaway CI value.

Run the classical suite with `SOFTHSM2_REQUIRED=1 go test ./pkcs11wrapper/...`.

#### Promoting the PQC lane to required
The `pqc` lane starts non-required (`continue-on-error`) while token setup stabilises. The job name `pqc` is stable so a branch-protection rule can reference it. Once the lane has been reliably green (for example, every run on the default branch and pull requests passes for several consecutive weeks with no token-setup flakes), remove `continue-on-error` for that lane (`experimental: false`) and add `pqc` to the required status checks.

### Generating CSR & Importing Signed Cert (EC ONLY)
Generate CSR for new keys
```
- You need to modify the contrib/consolidated.json file to provide the correct CSR Information for you cert.

the file by default provides:
{
	  "hosts":[ "scott.gemalto.securekey.com", "scottdev.gemalto.securekey.com" ],
	  "names":[ {
		      "c":"CA",
		      "st":"ONT",
		      "l":"TORONTO",
		      "o":"OPS",
		      "ou":"GemaltoLuna"
		    }
                  ],
	  "CN":"scott.gemaltotest.securekey.com"
}
```
You will need to modify the CN (Common Name) and also modify the the dName fields (names) as appropriate for your org.
the hosts entries are the SANs (Subject Alternative Names) for the cert.  You can leave this blank if you wish.


You will need the CKA_ID from the Generate command.  In the example this is given as the value `bfab4fe413c945ade535fe6c85d6a3b61a2c0b83c0671c1c24066ce1cad12827`
Once you have modifed the json file you can generate the CSR with the following command:

```
./p11tool-new -action generateCSR -csrInfo contrib/consolidated.json -keyType EC  -keyLabel bfab4fe413c945ade535fe6c85d6a3b61a2c0b83c0671c1c24066ce1cad12827 -slot slot -pin 1234 -lib /usr/safenet/lunaclient/lib/libCryptoki2_64.so -keyFile out.pem
```
This will output a CSR request into your working directory call `out.pem`.

you can validate this CSR with openssl using the following syntax:
```
openssl req -in out.pem -text
```
Once you confirm that you have generated a valid CSR with the correct dname and common name you can then submit to a certificate authority to retreive a Certificate.

Importing the Certificate chain produced for the CSR by a CA
Once you recieve the Certificate bundle you should prepare a single PEM with the chain of certificates.  An example would be as below where the top entry is the Cert and the second entry the CA.  If there was an intermediate CA you would have more entries such as CERT -> Intermediate -> Root CA:
```
-----BEGIN CERTIFICATE-----
MIIDhTCCAW0CCQCFynHcBdbLSDANBgkqhkiG9w0BAQsFADBZMQswCQYDVQQGEwJD
QTEQMA4GA1UECAwHT05UQVJJTzEQMA4GA1UEBwwHVE9ST05UTzEMMAoGA1UECgwD
T1BTMQswCQYDVQQLDAJDQTELMAkGA1UEAwwCQ0EwHhcNMTgwNTA2MDEwMjEwWhcN
MTgwNjA1MDEwMjEwWjB7MQswCQYDVQQGEwJDQTEMMAoGA1UECBMDT05UMRAwDgYD
VQQHEwdUT1JPTlRPMQwwCgYDVQQKEwNPUFMxFDASBgNVBAsTC0dlbWFsdG9MdW5h
MSgwJgYDVQQDEx9zY290dC5nZW1hbHRvdGVzdC5zZWN1cmVrZXkuY29tMFkwEwYH
KoZIzj0CAQYIKoZIzj0DAQcDQgAEltM2pbxuDFcIBMS2/5T1sFMlt5ms02Opk++1
aA1KOzroprqaZhyhCU6ZLBYcLvJuVRx6PhQ+dND2mpJtW0i1ZDANBgkqhkiG9w0B
AQsFAAOCAgEAPu9JTq0WXfsklgpubDOISQ+xPYipnJcjqhsPe8eDc+dKbwMqYhUK
ByXf2lLL2gvp3G4rsq30zb8KG4mAsxP4o0lfXpQZslPUvsnrCzvmHUlUOn7emGae
6RkaJBXTprVIx4RWO1AuKP3DaUAaQdHDastiL8yTQTznHgtNQmUyN15n23JZ2pLv
8bd+rL31l2lCz6vfbTJJoM9zb/VUPmi1rN1f5OYme4J9NxdfdDhbm9pKRU6Rt3DO
uavcA3avl3eNcBBPbWvlu2QnDkS+M+pYXuk8owSaM0sortVreW5y4CMuFW7v9uVL
YBe/qYmvlk6yR7zqejv/AjDt5+30g6V4LxyffPqiQ6RpM+WVTZHFrY1D0aLrjshZ
9M/r+Kmmkp7N/EQxNfUfJLoHgaG4r56u1O3AhF0rd7V1zIeyyQ/ZQ/rdZVFfb7GR
ncc7ri2eZaR1q99LZsMqxY9JYqe21XrhC+XtgU7lDB1OzcvID73fE2Y0o+jDX3bG
cah/5kAFa5J5LCECFiRV7basmxRf4HA8ABh4WpmtCSJR7eR1/lH+tgDZ8exg3QFy
+1Q6Cw9lx8rxGb0rYeV9AKW+kK9n1TLLqosFojXeB8OHNw5mauJG7WASE95VO2A2
nL1LS08MhAQIfJcZflx1kNQRSkgBpgWDZ09NA8xk5hMgn7PcD1LTfa0=
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIIFhTCCA22gAwIBAgIJAJyNxpa536j2MA0GCSqGSIb3DQEBCwUAMFkxCzAJBgNV
BAYTAkNBMRAwDgYDVQQIDAdPTlRBUklPMRAwDgYDVQQHDAdUT1JPTlRPMQwwCgYD
VQQKDANPUFMxCzAJBgNVBAsMAkNBMQswCQYDVQQDDAJDQTAeFw0xODA1MDUwNjQ2
MDFaFw0xODA2MDQwNjQ2MDFaMFkxCzAJBgNVBAYTAkNBMRAwDgYDVQQIDAdPTlRB
UklPMRAwDgYDVQQHDAdUT1JPTlRPMQwwCgYDVQQKDANPUFMxCzAJBgNVBAsMAkNB
MQswCQYDVQQDDAJDQTCCAiIwDQYJKoZIhvcNAQEBBQADggIPADCCAgoCggIBAL28
G+23vR+ICOb2wAVD4yWvC883HSFmDmgQPz4ad826C2+ePNDshv96yMD7yb7uclqa
egHnFjYF1SckjmWEzeLztFQ889aCJLIkp7Xu1jNBtQQLDo0rRoITq0SzpMyKdLPy
NuV8xQK6K425M/SOb6JBuc1q+PMGyEmWK28TNz+egl+L4SCKhdrGZzmln4RJyPBt
LC9/mgKbvWw9HsR+4vdBAuzOA/4ZxN6FD2avzaxPiytOOvQx/WjxkHhlw0CV/w/d
gjc/52J1XfhpVoMtHv8jQVC7qgegrds0qkPBFlMRcx5wSfYy9qe+nIyqlFUrGfas
5PR1MceawldMyQaDN1jMDeLvPvxhgyNduN9DqjX+lCzuIB7CPepuwH/fEL4VDOm+
I7IG0YeUeFm97tdk4RFAVFbg3CDpqgwzNcIukPXlWghAKK49AWjhaCVbttMZjCtn
KNKFg1nRwgoMnb8HeDzaeyIZmZmJKUXM4cpKKTXEV920HWt2Lz18CY4VrFp5gIKX
gJNe71svkDoLG83q4DmbLSwfpi/nHPj/liHzEXgK1wHtQtjPty3UDJQrak3zocu9
Cadeupk1ESuiKNvivQuHt04P4J15/OygDJ0SzwRwmlzvSrEE6l3rfAy+f01OX/+A
BUhYrIfzMN5T2bRBaDFqiZlDrU33JRfI1sJS5TDnAgMBAAGjUDBOMB0GA1UdDgQW
BBRAfPoHie06A+59Ug9nnR4Qhae0GjAfBgNVHSMEGDAWgBRAfPoHie06A+59Ug9n
nR4Qhae0GjAMBgNVHRMEBTADAQH/MA0GCSqGSIb3DQEBCwUAA4ICAQCg4tgoeewu
eujddTHiYtvqFbX3iOTnj3UXXpwYVuwR4IPFjNrmN7nFi8iknu3q1nBQ1bIWqLt4
QBmvtnwRHimx17L5yEvXh940xsQzX7qcsu9yBQL02vnO4OFE2MVIT1S+6NdyfHya
wHoagbxtOK6LtZ9noTDpQOuh45azOzZ2gRVuLy5WSR33IuLnEnpya9H7uNZ6wpsX
o6a1tXXKJkBYjQqag+ioGlVR0XC6LLiNmFce2Ti4+9UcKhVHNYecM98jicTB9Z02
ncaqzMEHugS8k15ltrMSiRIH9vrvC9BPGhyoZ8CiQvMOTXObE7c9msh/bkNHXUSG
jrJmOXkT/0s5sUEQrYAmuOgEYA46XWBXQpTzFq/CbwD+oKSgyJpaHyLRRAIEdZbp
GwthkNb6aWgLjEbrfBC+Bk6wrdAD3z2IctEMy8qHg+cxT+gaSYVtxsh+V2B0YqY1
3MfrNRDOea2UJZYR3w3ja4QEWwqapQtxBFn3sW2UmikOS51E86WwVdFwEMHrFYcG
4NsYWMG+oJiuaOIsgOk7ytMyZaLxUx7vvpueyy1J8ev/c9wHD5lVYCsRgw8KgKiH
pBth+IUPyUTqzCNz7J+4ZxZA/dA7rWDew1mHM0w1cXOyu2V/BJpDj/B6NlcLlsSJ
gpxYw8z2HMFeW7DO8vN4GB5WLAU3tNm8sg==
-----END CERTIFICATE-----
```
Once you have the pem created you can import as follows:
```
./p11tool-new -action importCert -keyFile bundle.pem -keyLabel 28cea9ea528e85f74b734b2d74ab462570af6dfb6e91104c1ad58c348fc4c70c -keyType EC -lib /usr/safenet/lunaclient/lib/libCryptoki2_64.so -slot myvmeslot -pin 1234

```
A further listing on the slot should show you the Keys and the Certs in the HSM:
```
./p11tool-new -action list -slot slot -pin 1234 -lib /usr/safenet/lunaclient/lib/libCryptoki2_64.so

PKCS11 provider found specified slot label: myvmeslot (slot: 0, index: 0)
+-------+-----------------+------------------------------------------------------------------+------------------------------------------------------------------+--------------+-------------+-------------+------------+
| COUNT |    CKA CLASS    |                            CKA LABEL                             |                              CKA ID                              | CKA KEY TYPE | CKA KEY LEN | CKA SUBJECT | CKA ISSUER |
+-------+-----------------+------------------------------------------------------------------+------------------------------------------------------------------+--------------+-------------+-------------+------------+
|   001 | CKO_CERTIFICATE | scott.gemaltotest.securekey.com                                  | 28cea9ea528e85f74b734b2d74ab462570af6dfb6e91104c1ad58c348fc4c70c | CERTIFICATE  |           0 |             |            |
|   002 | CKO_CERTIFICATE | CA                                                               | 407cfa0789ed3a03ee7d520f679d1e1085a7b41a                         | CERTIFICATE  |           0 |             |            |
|   003 | CKO_PUBLIC_KEY  | 28cea9ea528e85f74b734b2d74ab462570af6dfb6e91104c1ad58c348fc4c70c | 28cea9ea528e85f74b734b2d74ab462570af6dfb6e91104c1ad58c348fc4c70c | CKK_ECDSA    |           0 |             |            |
|   004 | CKO_PRIVATE_KEY | 28cea9ea528e85f74b734b2d74ab462570af6dfb6e91104c1ad58c348fc4c70c | 28cea9ea528e85f74b734b2d74ab462570af6dfb6e91104c1ad58c348fc4c70c | CKK_ECDSA    |           0 |             |            |
+-------+-----------------+------------------------------------------------------------------+------------------------------------------------------------------+--------------+-------------+-------------+------------+
```

### Deleting Keys
The tool provides functionality to delete particular key by label or all keys within a particular slot.

Deleting Private Key with label tmpkey

```text

p11tool-new  -slot slot -pin 1234 -lib /usr/safenet/lunaclient/lib/libCryptoki2_64.so  -action deleteObj -keyLabel tmpkey -objClass CKO_PRIVATE_KEY
```

Deleting all keys in a slot

```text

p11tool-new -slot slot -pin 1234 -lib  /usr/safenet/lunaclient/lib/libCryptoki2_64.so -action deleteObj -objClass ALL

```

### Generating RSA Key Pair

```text

The tool provides the mechanism to generate RSA key pairs in the HMS also.

Gernating an RSA Key Pair

p11tool-new --action generate -keyType RSA -keyLen 2048 -keyLabel <KeyLabel> -slot <slot> -pin <slotPin> -lib /opt/nfast/toolkits/pkcs11/libcknfast.so

```

### Deprecated legacy mechanisms

DES3 key generation, wrap and unwrap (`generate-des`, `wrap-des3`, `unwrap-des3`, legacy `-action generateDES`, `wrapKeyWithDES3`, `unwrapASYMWithDES3`) use `CKM_DES3_KEY_GEN` / `CKM_DES3_CBC_PAD`, which are deprecated. They still run exactly as before, but print a one-time deprecation warning to **stderr**. Use `generate-aes` / `wrap-aes` instead. Pass `-allowLegacy` to acknowledge the legacy use and silence the warning; the flag never gates execution. SKI output is SHA-256 only; the SHA-1 value computed internally is not user-visible.

### Create a DES Wrapping KEy

```text
The tool allows the creation of a key for wrapping objects off of the HSM

to create a wrapping key:

p11tool-new --action generateDES -keyLabel <keyLabel> -keyType DES3 -lib /opt/nfast/toolkits/pkcs11/libcknfast.so -slot <slot> -pin <pin>

```

### Unwrapping Key From HSM

```text
The tool allows a previously created wrapping key to be used to wrap key material off of the HSM.

to wrap key material out of the HSM:

p11tool-new --action  wrapKeyWithDES3 -slot <slot> -pin <pin> -lib /opt/nfast/toolkits/pkcs11/libcknfast.so -keyLabel <keyLabel> -objClass CKO_PRIVATE_KEY -wrapKey <wrappingKeyLabel> -keyType RSA -outFile <outFileName>

by default the private key will now be in the outFileName in decrypted format.
To have the key in its encrypted form in the outFileName use the -noDec true flag:

p11tool-new --action  wrapKeyWithDES3 -slot <slot> -pin <pin> -lib /opt/nfast/toolkits/pkcs11/libcknfast.so -keyLabel <keyLabel> -objClass CKO_PRIVATE_KEY -wrapKey <wrappingKeyLabel> -keyType RSA -noDec true -outFile <outFileName>

Note by default the passed in keyLable is used to find the key from the CKA_LABEL attribute.  If you need to seach by the CKA_ID attribute you can pass in the -byCKAID flag:

p11tool-new --action  wrapKeyWithDES3 -slot <slot> -pin <pin> -lib /opt/nfast/toolkits/pkcs11/libcknfast.so -keyLabel <keyLabel> -objClass CKO_PRIVATE_KEY -wrapKey <wrappingKeyLabel> -keyType RSA -noDec true -outFile <outFileName> -byCKAID


```

