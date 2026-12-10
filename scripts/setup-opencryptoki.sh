#!/usr/bin/env bash
# Provision a PQC-capable PKCS#11 soft token on an ubuntu runner (non-interactive).
#
#   scripts/setup-opencryptoki.sh [--backend opencryptoki|softhsmv3] [--label L] [--pin P]
#
# Writes P11_PQC_LIB / P11_PQC_SLOT / P11_PQC_PIN to $GITHUB_ENV when set, and to
# ${P11_PQC_ENV_FILE:-/tmp/p11-pqc.env} for local use (source it).
# The backend is chosen only by --backend (default opencryptoki); it never falls back silently.
# SoftHSM2 is never used here: it cannot do PQC.
set -euo pipefail

OPENCRYPTOKI_REF="${OPENCRYPTOKI_REF:-v3.25.0}"
OPENCRYPTOKI_REPO="${OPENCRYPTOKI_REPO:-https://github.com/opencryptoki/opencryptoki.git}"
SOFTHSMV3_REF="${SOFTHSMV3_REF:-main}"
SOFTHSMV3_REPO="${SOFTHSMV3_REPO:-https://github.com/pqctoday/softhsmv3.git}"
BACKEND=opencryptoki
LABEL="${P11_PQC_SLOT:-pqc-ci}"
PIN="${P11_PQC_PIN:-ci-test-pin-1234}"   # throwaway CI test PIN
SO_PIN="${P11_PQC_SO_PIN:-ci-so-pin-5678}"
ENV_FILE="${P11_PQC_ENV_FILE:-/tmp/p11-pqc.env}"
WORK="${P11_PQC_WORK:-$(mktemp -d)}"

while [ $# -gt 0 ]; do
  case "$1" in
    --backend) BACKEND="${2:?--backend needs a value}"; shift 2 ;;
    --label)   LABEL="${2:?}"; shift 2 ;;
    --pin)     PIN="${2:?}"; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

emit() { # name value
  echo "$1=$2" >> "$ENV_FILE"
  if [ -n "${GITHUB_ENV:-}" ]; then echo "$1=$2" >> "$GITHUB_ENV"; fi
}
: > "$ENV_FILE"

fetch() { # repo ref dir
  git clone --quiet "$1" "$3"
  git -C "$3" checkout --quiet "$2"
  echo "token source: $1 @ $2 ($(git -C "$3" rev-parse HEAD))"
}

setup_opencryptoki() {
  sudo apt-get update -qq
  sudo apt-get install -y -qq build-essential autoconf automake libtool pkg-config flex bison \
    libssl-dev libldap2-dev libitm1 libcap-dev trousers-dev libtspi-dev git opensc
  fetch "$OPENCRYPTOKI_REPO" "$OPENCRYPTOKI_REF" "$WORK/opencryptoki"
  cd "$WORK/opencryptoki"
  ./bootstrap.sh
  ./configure --prefix=/usr --sysconfdir=/etc --localstatedir=/var --with-systemdsystemunitdir=no \
    --enable-tpmtok=no --enable-icatok=no --enable-ccatok=no --enable-ep11tok=no --enable-icsftok=no \
    --enable-swtok --enable-p11sak
  make -j"$(nproc)"
  sudo make install
  echo "openCryptoki version: $(pkcsconf -v 2>&1 | head -1 || true)"

  getent group pkcs11 >/dev/null || sudo groupadd pkcs11
  sudo usermod -aG pkcs11 "$USER" || true
  sudo mkdir -p /var/lib/opencryptoki /var/run/opencryptoki
  sudo chgrp -R pkcs11 /var/lib/opencryptoki /var/run/opencryptoki
  sudo chmod -R g+rwX /var/lib/opencryptoki /var/run/opencryptoki
  sudo pkcsslotd
  sleep 2

  # Software token is slot 3 by default; use sg so the new group applies without relogin.
  local slot=3
  sg pkcs11 -c "printf '%s\n' '$LABEL' | pkcsconf -c $slot -I -S 87654321" >/dev/null
  sg pkcs11 -c "pkcsconf -c $slot -P -S 87654321 -n '$SO_PIN'" >/dev/null
  sg pkcs11 -c "pkcsconf -c $slot -u -S '$SO_PIN' -n '$PIN'" >/dev/null
  sg pkcs11 -c "pkcsconf -t -c $slot" | grep -F "$LABEL" >/dev/null \
    || { echo "token label $LABEL not visible after init" >&2; exit 1; }

  emit P11_PQC_LIB /usr/lib/pkcs11/libopencryptoki.so
  emit P11_PQC_BACKEND opencryptoki
}

setup_softhsmv3() {
  sudo apt-get update -qq
  sudo apt-get install -y -qq build-essential cmake pkg-config libssl-dev git opensc
  fetch "$SOFTHSMV3_REPO" "$SOFTHSMV3_REF" "$WORK/softhsmv3"
  cd "$WORK/softhsmv3"
  cmake -S . -B build -DCMAKE_INSTALL_PREFIX=/usr/local
  cmake --build build -j"$(nproc)"
  sudo cmake --install build
  local conf="$WORK/softhsmv3.conf" tokens="$WORK/tokens"
  mkdir -p "$tokens"
  printf 'directories.tokendir = %s\nobjectstore.backend = file\n' "$tokens" > "$conf"
  local lib
  lib="$(find /usr/local/lib -name 'libsofthsm3.so' -o -name 'libsofthsm2.so' | head -1)"
  [ -n "$lib" ] || { echo "SoftHSMv3 library not found after install" >&2; exit 1; }
  export SOFTHSM2_CONF="$conf"
  pkcs11-tool --module "$lib" --init-token --free --label "$LABEL" --so-pin "$SO_PIN"
  pkcs11-tool --module "$lib" --init-pin --login --so-pin "$SO_PIN" --pin "$PIN" --token-label "$LABEL"
  emit P11_PQC_LIB "$lib"
  emit P11_PQC_BACKEND softhsmv3
  emit SOFTHSM2_CONF "$conf"
}

case "$BACKEND" in
  opencryptoki) setup_opencryptoki ;;
  softhsmv3)    setup_softhsmv3 ;;
  *) echo "unknown backend '$BACKEND' (opencryptoki|softhsmv3)" >&2; exit 2 ;;
esac

emit P11_PQC_SLOT "$LABEL"
emit P11_PQC_PIN "$PIN"
echo "PQC token ready: backend=$BACKEND label=$LABEL (env written to $ENV_FILE)"
