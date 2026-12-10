#!/usr/bin/env bash
# Fail (naming the mechanism) if the PQC token lacks a mechanism the suite needs.
#   P11_PQC_LIB=... scripts/preflight-pqc.sh
set -euo pipefail

: "${P11_PQC_LIB:?P11_PQC_LIB must point at the PKCS#11 module}"
REQUIRED="CKM_ML_KEM_KEY_PAIR_GEN CKM_ML_DSA_KEY_PAIR_GEN CKM_ML_DSA CKM_ML_KEM"

list="$(pkcs11-tool --module "$P11_PQC_LIB" --list-mechanisms 2>&1)" || { echo "cannot list mechanisms: $list" >&2; exit 1; }
echo "$list"

# Requires a pkcs11-tool recent enough to print PKCS#11 v3.2 mechanism names (an older one shows
# "mechtype-0x..." and the preflight then fails, naming the mechanism, rather than guessing ids).
missing=0
for m in $REQUIRED; do
  if echo "$list" | grep -Eiq "(^|[^A-Z_])${m}([^A-Z_]|$)"; then
    echo "preflight: $m present"
  else
    echo "preflight: MISSING mechanism $m" >&2
    missing=1
  fi
done
[ "$missing" -eq 0 ] || { echo "preflight failed: token lacks required PQC mechanism(s); suite will not be skipped" >&2; exit 1; }
echo "preflight OK"
