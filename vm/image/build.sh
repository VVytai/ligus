#!/bin/sh
# Build the Linux sandbox guest image (arm64) for Ligus on a Mac.
#
#   vm/image/build.sh <out-dir> <ligus-vm-init> <guest-ligus> <ligus-version> <ligus-vmm>
#
# Runs inside the builder container (vm/image/Dockerfile) as root, on an
# x86_64 or arm64 Linux host: the kernel is cross-compiled and the root is
# unpacked with mmdebstrap's chrootless mode, so no arm64 code runs here.
# <ligus-vm-init> and <guest-ligus> are the aarch64-unknown-linux-musl
# builds of `ligus-vm-init` and `ligus` for the same Ligus version;
# <ligus-vmm> is the Mac helper (aarch64-apple-darwin, signed ad hoc with the
# virtualization entitlement), pinned in the manifest so a Mac without a
# bundled helper gets it with the image.
#
# Outputs in <out-dir>: vmlinux, initrd.img, rootfs.erofs, runtime/ligus,
# vmm/ligus-vmm and the unsigned manifest ligus-vm-image-aarch64.json (sign it with sign.sh).
# Reproducible: pinned kernel version and config, a pinned Debian snapshot,
# SOURCE_DATE_EPOCH from that snapshot, and fixed timestamps, owners and
# UUIDs in every archive and file system. Build twice and compare the
# manifest's hashes (`vm/image/repro-check.sh`).
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
OUT=$1
INIT=$2
GUEST=$3
LVER=$4
VMM=$5
JOBS=${JOBS:-3}
WORK=${WORK:-/work}
KVER=$(cat "$HERE/KERNEL_VERSION")
SNAP=$(cat "$HERE/SNAPSHOT")
SOURCE_DATE_EPOCH=$(date -u -d "$(echo "$SNAP" | sed -E 's/^(....)(..)(..)T(..)(..)(..)Z$/\1-\2-\3 \4:\5:\6/')" +%s)
export SOURCE_DATE_EPOCH
mkdir -p "$OUT/runtime" "$OUT/vmm" "$WORK"

echo "== kernel $KVER"
KTAR="$WORK/linux-$KVER.tar.xz"
KMAJOR=$(echo "$KVER" | cut -d. -f1)
[ -f "$KTAR" ] || curl -sSfL -o "$KTAR" "https://cdn.kernel.org/pub/linux/kernel/v$KMAJOR.x/linux-$KVER.tar.xz"
# The tarball's SHA-256 is pinned in the repository (KERNEL_SHA256, taken
# from kernel.org's signed sha256sums.asc when the version was bumped).
echo "$(cat "$HERE/KERNEL_SHA256")  $KTAR" | sha256sum -c -
rm -rf "$WORK/linux-$KVER"
tar -C "$WORK" -xf "$KTAR"
(
  cd "$WORK/linux-$KVER"
  export ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- KBUILD_BUILD_TIMESTAMP="@$SOURCE_DATE_EPOCH" KBUILD_BUILD_USER=ligus KBUILD_BUILD_HOST=ligus KBUILD_BUILD_VERSION=1
  KCONFIG_ALLCONFIG="$HERE/kernel.config" make allnoconfig >/dev/null
  missing=0
  for line in $(grep -E '^CONFIG_[A-Z0-9_]+=' "$HERE/kernel.config"); do
    opt=${line%%=*}
    val=${line#*=}
    if [ "$val" = n ]; then
      if grep -q "^$opt=" .config; then echo "unwanted: $opt is set"; missing=1; fi
    elif ! grep -qx "$line" .config; then
      echo "not applied: $line (got: $(grep "^$opt=" .config || echo unset))"; missing=1
    fi
  done
  [ $missing = 0 ] || { echo "kernel.config doesn't apply cleanly to $KVER"; exit 1; }
  make -j"$JOBS" Image >"$WORK/kernel-build.log" 2>&1 || { tail -40 "$WORK/kernel-build.log"; exit 1; }
  cp arch/arm64/boot/Image "$OUT/vmlinux"
  gcc -O2 -o "$WORK/gen_init_cpio" usr/gen_init_cpio.c
)

echo "== initramfs"
cat >"$WORK/initrd.list" <<EOF
dir /dev 0755 0 0
nod /dev/console 0600 0 0 c 5 1
nod /dev/null 0666 0 0 c 1 3
dir /proc 0755 0 0
dir /sys 0755 0 0
dir /tmp 1777 0 0
file /init $INIT 0755 0 0
EOF
"$WORK/gen_init_cpio" -t "$SOURCE_DATE_EPOCH" "$WORK/initrd.list" | gzip -n -9 >"$OUT/initrd.img"

echo "== root file system (Debian trixie @ $SNAP)"
PKGS=$(grep -vE '^\s*(#|$)' "$HERE/packages" | xargs | tr ' ' ',')
rm -f "$WORK/rootfs.tar"
# Root inside the throwaway builder container (chrootless writes only under the target).
mmdebstrap --mode=chrootless --skip=check/chrootless --variant=essential --arch=arm64 --include="$PKGS" \
  --aptopt='Acquire::Check-Valid-Until "false"' \
  --dpkgopt='path-exclude=/usr/share/man/*' --dpkgopt='path-exclude=/usr/share/doc/*' \
  --dpkgopt='path-exclude=/usr/share/locale/*' --dpkgopt='path-exclude=/usr/share/info/*' \
  --dpkgopt='path-include=/usr/share/doc/*/copyright' \
  --customize-hook="sh $HERE/customize.sh \"\$1\"" \
  trixie "$WORK/rootfs.tar" \
  "deb http://snapshot.debian.org/archive/debian/$SNAP/ trixie main" \
  "deb http://snapshot.debian.org/archive/debian-security/$SNAP/ trixie-security main"
rm -f "$OUT/rootfs.erofs"
mkfs.erofs -zlz4hc -T"$SOURCE_DATE_EPOCH" --all-root -U 6c696775-732d-766d-2d72-6f6f74667331 --tar=f "$OUT/rootfs.erofs" "$WORK/rootfs.tar"

echo "== guest ligus"
install -m 0755 "$GUEST" "$OUT/runtime/ligus"
install -m 0755 "$VMM" "$OUT/vmm/ligus-vmm"

echo "== manifest"
python3 - "$OUT" "$LVER" "$KVER" "$SNAP" <<'PY'
import hashlib, json, os, sys
out, lver, kver, snap = sys.argv[1:5]
assets = {
    "vmlinux": "ligus-vm-vmlinux-aarch64",
    "initrd.img": "ligus-vm-initrd-aarch64.img",
    "rootfs.erofs": "ligus-vm-rootfs-aarch64.erofs",
    # The release's own guest build of the CLI.
    "runtime/ligus": "ligus-aarch64-unknown-linux-musl",
    # The release's own Mac helper.
    "vmm/ligus-vmm": "ligus-vmm-aarch64-apple-darwin",
}
files = []
for name, url in assets.items():
    p = os.path.join(out, name)
    h = hashlib.sha256(open(p, "rb").read()).hexdigest()
    files.append({"name": name, "sha256": h, "size": os.path.getsize(p), "url": url})
m = {
    "schema": "ligus.vm-image.v1",
    "ligusVersion": lver,
    "arch": "aarch64",
    "imageVersion": snap[:8],
    "kernelVersion": kver,
    "files": files,
}
open(os.path.join(out, "ligus-vm-image-aarch64.json"), "w").write(json.dumps(m, indent=2) + "\n")
for f in files:
    print(f"{f['sha256']}  {f['size']:>10}  {f['name']}")
PY
