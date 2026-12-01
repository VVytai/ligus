#!/bin/sh
# Sign a built image's manifest with an Ed25519 private key (PEM).
#
#   vm/image/sign.sh <out-dir> <private-key.pem>
#
# Writes <out-dir>/ligus-vm-image-aarch64.json.sig (base64 of the 64-byte
# signature over the manifest's exact bytes) and prints the public key (hex),
# the form Ligus pins (`vm::image::RELEASE_KEYS`, or for a development key in
# a debug build, LIGUS_VM_IMAGE_DEV_PUBKEY).
#
# Make a development key with:
#   openssl genpkey -algorithm ed25519 -out dev-image-key.pem
# The release key is the owner's; release CI reads it from a secret.
set -eu
OUT=$1
KEY=$2
M="$OUT/ligus-vm-image-aarch64.json"
openssl pkeyutl -sign -inkey "$KEY" -rawin -in "$M" | base64 | tr -d '\n' >"$M.sig"
echo >>"$M.sig"
printf 'public key: '
openssl pkey -in "$KEY" -pubout -outform DER | tail -c 32 | od -An -tx1 | tr -d ' \n'
echo
