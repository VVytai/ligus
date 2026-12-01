#!/usr/bin/env bash
# Re-record the walkthrough clips for a release, in one command, from the
# root of a Ligus checkout:
#
#   docs-site/tools/record/record.sh [--only chat,review] [--modes light]
#
# Installs web/'s dependencies, records every clip in record-desktop.mjs
# (light and dark) from the web mock with &walk=1, and copies them where the
# docs and the README use them:
#
#   docs-site/docs/ligus/images/clips/<clip>-<mode>.{mp4,webm,webp}
#   assets/readme/clip-<clip>-<mode>.gif
#
# Needs Google Chrome, bun, ffmpeg, cwebp and gifski
# (brew install ffmpeg webp gifski). Look at every frame before you commit:
# demo data only.
set -euo pipefail
cd "$(dirname "$0")/../../.."
for tool in bun ffmpeg cwebp gifski; do
  command -v "$tool" >/dev/null || { echo "$tool not found (brew install ffmpeg webp gifski; bun from bun.sh)" >&2; exit 3; }
done
(cd web && bun install --frozen-lockfile >/dev/null)
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
node docs-site/tools/record/record-desktop.mjs --out "$out" --install "$@"
