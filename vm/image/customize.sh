#!/bin/sh
# mmdebstrap customize hook for the guest root ($1). Runs on the build host
# (chrootless): only file edits, nothing from the arm64 root is executed.
set -eu
R=$1

printf 'ligus-vm\n' >"$R/etc/hostname"
printf '127.0.0.1\tlocalhost ligus-vm\n::1\tlocalhost ip6-localhost\n' >"$R/etc/hosts"
# No network device: names resolve at the Mac's egress proxy, never here.
: >"$R/etc/resolv.conf"

# The account the agent appears as inside its sandbox (uid 1000).
grep -q '^ligus:' "$R/etc/passwd" || printf 'ligus:x:1000:1000:Ligus agent:/nonexistent:/bin/bash\n' >>"$R/etc/passwd"
grep -q '^ligus:' "$R/etc/group" || printf 'ligus:x:1000:\n' >>"$R/etc/group"

# The CA bundle (ca-certificates' postinst may not have run chrootless).
if [ ! -s "$R/etc/ssl/certs/ca-certificates.crt" ]; then
  mkdir -p "$R/etc/ssl/certs"
  find "$R/usr/share/ca-certificates" -name '*.crt' | LC_ALL=C sort | xargs cat >"$R/etc/ssl/certs/ca-certificates.crt"
fi

# python3 (minimal): unpacked, not configured (its postinst only
# byte-compiles, which needs an arm64 python).
if [ -n "${MMDEBSTRAP_APT_CONFIG:-}" ]; then
  D=$(mktemp -d)
  (cd "$D" && APT_CONFIG="$MMDEBSTRAP_APT_CONFIG" apt-get download -q python3-minimal python3.13-minimal libpython3.13-minimal >/dev/null)
  for deb in "$D"/*.deb; do dpkg-deb -x "$deb" "$R"; done
  rm -rf "$D"
fi

# Mount points the guest init uses.
mkdir -p "$R/opt/ligus" "$R/opt/ligus-tools" "$R/run" "$R/tmp"

# Nothing that changes per build or isn't needed at run time.
rm -rf "$R/var/cache/apt" "$R/var/lib/apt/lists" "$R/var/log"/* "$R/var/cache/debconf"/*-old \
  "$R/etc/machine-id" "$R/var/lib/dbus/machine-id" "$R/etc/ssh/ssh_host_"* "$R/var/lib/dpkg"/*-old
: >"$R/etc/machine-id"
