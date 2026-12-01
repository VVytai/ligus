#!/bin/sh
# Build the guest image in the pinned builder container.
#
#   vm/image/build-in-docker.sh <out-dir> <ligus-vm-init> <guest-ligus> [ligus-version]
#
# <ligus-version> defaults to the workspace version in Cargo.toml. WORK
# (default: a dir next to <out-dir>) keeps the kernel tarball between runs.
# JOBS (default 3) sets the kernel build's parallelism.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
OUT=$(mkdir -p "$1" && cd "$1" && pwd)
INIT=$(cd "$(dirname "$2")" && pwd)/$(basename "$2")
GUEST=$(cd "$(dirname "$3")" && pwd)/$(basename "$3")
LVER=${4:-$(sed -n 's/^version = "\(.*\)"/\1/p' "$ROOT/Cargo.toml" | head -1)}
WORK=${WORK:-$OUT.work}
mkdir -p "$WORK"
IMAGE=ligus-vm-image-builder:$(sha256sum "$HERE/Dockerfile" | cut -c1-12)
docker image inspect "$IMAGE" >/dev/null 2>&1 || docker build -q -t "$IMAGE" "$HERE" >/dev/null
docker run --rm \
  -e JOBS="${JOBS:-3}" -e WORK=/work \
  -v "$HERE:/src:ro" -v "$OUT:/out" -v "$WORK:/work" \
  -v "$INIT:/in/ligus-vm-init:ro" -v "$GUEST:/in/ligus:ro" \
  "$IMAGE" sh -c "sh /src/build.sh /out /in/ligus-vm-init /in/ligus '$LVER' && chown -R $(id -u):$(id -g) /out /work"
