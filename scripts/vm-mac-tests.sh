#!/bin/sh
# The Linux sandbox VM's integration and security tests, on an Apple-silicon
# Mac (GitHub's macOS runners can't start VZ guests).
#
#   scripts/vm-mac-tests.sh <image-dir> <dev-key.pem> [cargo test args...]
#
# <image-dir> holds a built image (vm/image/build-in-docker.sh); it is signed
# here with <dev-key.pem> (an Ed25519 development key: `openssl genpkey
# -algorithm ed25519 -out dev-key.pem`), which debug builds trust through
# LIGUS_VM_IMAGE_DEV_PUBKEY. ligus-vmm is built and signed with the Apple
# Development identity (SIGN_IDENTITY overrides it) and the virtualization
# entitlement. Nothing touches your real data dir.
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
IMG=$(cd "$1" && pwd)
KEY=$2
shift 2
IDENTITY=${SIGN_IDENTITY:-$(security find-identity -v -p codesigning | sed -n 's/.*"\(Apple Development: .*\)"/\1/p' | head -1)}
[ -n "$IDENTITY" ] || { echo "no Apple Development signing identity (set SIGN_IDENTITY)"; exit 3; }

PUB=$(sh "$ROOT/vm/image/sign.sh" "$IMG" "$KEY" | sed -n 's/^public key: //p')
cargo build -p ligus-vmm
TARGET=$(cargo metadata --format-version 1 --no-deps | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')
WORK=$(mktemp -d)
cp "$TARGET/debug/ligus-vmm" "$WORK/ligus-vmm"
codesign -f -s "$IDENTITY" -o runtime --entitlements "$ROOT/crates/ligus-vmm/ligus-vmm.entitlements" "$WORK/ligus-vmm"

LIGUS_VM_TESTS=1 LIGUS_VM_TEST_IMAGE="$IMG" LIGUS_VM_IMAGE_DEV_PUBKEY="$PUB" LIGUS_VMM="$WORK/ligus-vmm" \
LIGUS_SECRET_BACKEND=file LIGUS_DATA_DIR="$WORK/data" \
  cargo test -p ligus-runtime --test vm_mac "$@" -- --test-threads=1
rm -rf "$WORK"
