#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement
# Assemble a Volatility 3 ISF from the 3 artefacts carved by
# `windows.wsl2profile` (BTF + banner + System.map): run btf2json, then
# normalise the metadata (btf2json v0.1 emits fields outside the vol3 schema).
#
# Usage: make-isf.sh <artefact_dir> [System.map] [output.json]
#   <artefact_dir> : holds <vm>.vmlinux.btf, <vm>.banner.txt and <vm>.System.map
#                    (plugin output: vol -o <dir> ... windows.wsl2profile.WSL2Profile)
#   [System.map]   : default = <dir>/<vm>.System.map (carved by the plugin).
#                    Fallback only, from a live guest:
#                      wsl -u root -- sh -c 'cat /proc/kallsyms' \
#                        | awk '{print $1,$2,$3}' > System.map
#                    Those are runtime (KASLR) addresses: usable through the host
#                    image (WSL2Stacker) only. On an exported raw image, Volatility
#                    applies the shift twice and linux.* silently returns no rows.
#
# Requires btf2json (https://github.com/vobst/btf2json, MIT): set BTF2JSON to the
# binary, or put `btf2json` on PATH.
set -euo pipefail
DIR="${1:?artefact directory required}"
HERE="$(dirname "$0")"
BTF2JSON="${BTF2JSON:-$(command -v btf2json || echo "$HERE/btf2json/target/release/btf2json")}"

BTF=$(ls "$DIR"/*.vmlinux.btf 2>/dev/null | head -1 || true)
BANNERFILE=$(ls "$DIR"/*.banner.txt 2>/dev/null | head -1 || true)
MAP="${2:-$(ls "$DIR"/*.System.map 2>/dev/null | head -1 || true)}"
OUT="${3:-$DIR/wsl2.isf.json}"

[ -n "$BTF" ] && [ -f "$BTF" ]               || { echo "BTF not found in $DIR"; exit 1; }
[ -n "$BANNERFILE" ] && [ -f "$BANNERFILE" ] || { echo "banner not found in $DIR"; exit 1; }
[ -n "$MAP" ] && [ -f "$MAP" ] || { echo "System.map missing in $DIR"; echo \
  "  -> carved by the plugin (<vm>.System.map); otherwise, from a live guest:"; echo \
  "     wsl -u root -- sh -c 'cat /proc/kallsyms' | awk '{print \$1,\$2,\$3}' > System.map"; exit 1; }

# keep the banner's trailing \n (it is the matching key) — $(cat) would strip it
BANNER=$(cat "$BANNERFILE"; printf x); BANNER="${BANNER%x}"

echo "[*] btf2json: BTF=$(basename "$BTF")  map=$(basename "$MAP")"
"$BTF2JSON" --btf "$BTF" --map "$MAP" --banner "$BANNER" > "$OUT"

# btf2json v0.1 writes metadata outside the vol3 schema (kind btf/symdb, hash_*,
# and a producer string that linux.hidden_modules rejects): normalise it (stdlib).
PY="${PYTHON:-python}"
"$PY" "$HERE/fix_isf_metadata.py" "$OUT"

echo "[+] ISF written: $OUT ($(wc -c < "$OUT") bytes)"
echo "Next: copy it under <symbols>/linux/ then"
echo "  vol -p ./wsl2-plugin/plugins -s <symbols> -f host.raw linux.pstree"
