#!/usr/bin/env bash
# Build the phone core (ligus-mobile) and package it for the Android app.
#
#   crates/ligus-mobile/scripts/package.sh --out DIR [--android] [--host] [--version V]
#
#   --android   build the Android libraries (arm64-v8a, x86_64) with cargo-ndk
#               (needs ANDROID_NDK_HOME and `cargo install cargo-ndk`) and write
#               DIR/ligus-mobile-V.aar (+ .sha256)
#   --host      build this machine's library for JVM tests, plus the test-only
#               `ligus_mobile_testkit` library, and write
#               DIR/ligus-mobile-V-jvm-<platform>.zip (+ .sha256)
#   --version   the version in the file names (default: the workspace version)
#
# Either way DIR/unpacked/ holds what the Android build consumes:
#   kotlin/main/       the Kotlin bindings (package ai.ligus.mobile.ffi)
#   kotlin/testkit/    the test-only bindings (ai.ligus.mobile.testkit.ffi; --host)
#   jniLibs/<abi>/     libligus_mobile.so (--android)
#   jvm-native/<p>/    libligus_mobile and libligus_mobile_testkit for this host (--host)
#   build-info.properties
#
# Archives are written with fixed timestamps and sorted entries, so the same
# inputs give the same bytes. CARGO_TARGET_DIR is honoured; CARGO_BUILD_JOBS
# limits parallelism.
set -euo pipefail

out=""
android=0
host=0
version=""
while [ $# -gt 0 ]; do
  case "$1" in
    --out) out="$2"; shift 2 ;;
    --android) android=1; shift ;;
    --host) host=1; shift ;;
    --version) version="$2"; shift 2 ;;
    -h|--help) sed -n '2,25p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "package.sh: unknown argument: $1 (see --help)" >&2; exit 2 ;;
  esac
done
if [ -z "$out" ] || { [ "$android" = 0 ] && [ "$host" = 0 ]; }; then
  echo "package.sh: need --out DIR and at least one of --android, --host (see --help)" >&2
  exit 2
fi

root="$(cd "$(dirname "$0")/../../.." && pwd)"
crate="$root/crates/ligus-mobile"
target="${CARGO_TARGET_DIR:-$root/target}"
mkdir -p "$out"
out="$(cd "$out" && pwd)"
if [ -z "$version" ]; then
  version="$(sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"/\1/p' "$root/Cargo.toml" | head -1)"
fi
commit="$(git -C "$root" rev-parse HEAD 2>/dev/null || echo unknown)"
unpacked="$out/unpacked"
rm -rf "$unpacked"
mkdir -p "$unpacked/kotlin/main" "$unpacked/kotlin/testkit" "$unpacked/jniLibs" "$unpacked/jvm-native"

cd "$root"
cargo build --locked -q -p ligus-mobile --features bindgen --bin uniffi-bindgen
bindgen="$target/debug/uniffi-bindgen"

case "$(uname -s)" in
  Darwin) ext=dylib; os=darwin ;;
  Linux) ext=so; os=linux ;;
  *) ext=dll; os=win32 ;;
esac
case "$(uname -m)" in
  x86_64|amd64) arch=x86-64 ;;
  arm64|aarch64) arch=aarch64 ;;
  *) arch="$(uname -m)" ;;
esac
platform="$os-$arch"

generate() { # <library> <out-dir> [config]
  local config=()
  [ -n "${3:-}" ] && config=(--config "$3")
  "$bindgen" generate --library "$1" --language kotlin --out-dir "$2" --no-format ${config[@]+"${config[@]}"} >/dev/null
}

# Bindings come from debug builds: release builds are stripped, and the
# bindings generator reads UniFFI's metadata from the symbol table. (The
# shipped libraries keep their exported symbols; only the metadata goes.)
cargo build --locked -q -p ligus-mobile --lib
generate "$target/debug/libligus_mobile.$ext" "$unpacked/kotlin/main"

if [ "$host" = 1 ]; then
  cargo build --locked -q --release -p ligus-mobile --lib
  mkdir -p "$unpacked/jvm-native/$platform"
  cp "$target/release/libligus_mobile.$ext" "$unpacked/jvm-native/$platform/libligus_mobile.$ext"
  # The testkit build has its own target dir (same file name, other exports).
  tk_target="$target/ligus-mobile-testkit"
  cargo build --locked -q -p ligus-mobile --lib --features testkit --target-dir "$tk_target"
  generate "$tk_target/debug/libligus_mobile.$ext" "$unpacked/kotlin/testkit" "$crate/uniffi-testkit.toml"
  cargo build --locked -q --release -p ligus-mobile --lib --features testkit --target-dir "$tk_target"
  cp "$tk_target/release/libligus_mobile.$ext" "$unpacked/jvm-native/$platform/libligus_mobile_testkit.$ext"
fi

if [ "$android" = 1 ]; then
  : "${ANDROID_NDK_HOME:?package.sh --android needs ANDROID_NDK_HOME}"
  cargo ndk --version >/dev/null 2>&1 || { echo "package.sh: install cargo-ndk (cargo install cargo-ndk --locked)" >&2; exit 2; }
  cargo ndk -t arm64-v8a -t x86_64 --platform 30 -o "$unpacked/jniLibs" build --locked -q --release -p ligus-mobile --lib
fi

cat > "$unpacked/build-info.properties" <<EOF
version=$version
commit=$commit
uniffi=$(sed -n 's/^uniffi = "\(.*\)"/\1/p' "$crate/Cargo.toml")
rustc=$(rustc --version)
EOF

# Deterministic zip: sorted entries, fixed time, fixed modes.
pack() { # <archive> <entries: archive-path=file ...>
  python3 -I - "$@" <<'PY'
import sys, zipfile
archive, pairs = sys.argv[1], sys.argv[2:]
with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as z:
    for pair in sorted(pairs):
        name, path = pair.split("=", 1)
        info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
        info.external_attr = 0o644 << 16
        info.compress_type = zipfile.ZIP_DEFLATED
        with open(path, "rb") as f:
            z.writestr(info, f.read())
PY
}

entries_under() { # <prefix-in-archive> <dir>
  (cd "$2" && find . -type f | sed 's|^\./||' | sort) | while read -r f; do echo "$1$f=$2/$f"; done
}

sha() { # <file>
  (cd "$(dirname "$1")" && if command -v sha256sum >/dev/null; then sha256sum "$(basename "$1")"; else shasum -a 256 "$(basename "$1")"; fi) > "$1.sha256"
}

if [ "$android" = 1 ]; then
  scratch="$(mktemp -d)"
  trap 'rm -rf "$scratch"' EXIT
  printf '<?xml version="1.0" encoding="utf-8"?>\n<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="ai.ligus.mobile.ffi">\n    <uses-sdk android:minSdkVersion="30" />\n</manifest>\n' > "$scratch/AndroidManifest.xml"
  : > "$scratch/R.txt"
  printf 'Manifest-Version: 1.0\r\n\r\n' > "$scratch/MANIFEST.MF"
  pack "$scratch/classes.jar" "META-INF/MANIFEST.MF=$scratch/MANIFEST.MF"
  aar="$out/ligus-mobile-$version.aar"
  # shellcheck disable=SC2046
  pack "$aar" "AndroidManifest.xml=$scratch/AndroidManifest.xml" "R.txt=$scratch/R.txt" "classes.jar=$scratch/classes.jar" \
    "ligus/build-info.properties=$unpacked/build-info.properties" \
    $(entries_under "jni/" "$unpacked/jniLibs") $(entries_under "ligus/kotlin/main/" "$unpacked/kotlin/main")
  sha "$aar"
fi

if [ "$host" = 1 ]; then
  jvm="$out/ligus-mobile-$version-jvm-$platform.zip"
  # shellcheck disable=SC2046
  pack "$jvm" "build-info.properties=$unpacked/build-info.properties" \
    $(entries_under "native/" "$unpacked/jvm-native") $(entries_under "kotlin/testkit/" "$unpacked/kotlin/testkit")
  sha "$jvm"
fi

ls -1 "$out" | sed 's/^/package.sh: /'
