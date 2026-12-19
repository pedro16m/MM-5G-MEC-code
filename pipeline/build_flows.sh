#!/usr/bin/env bash
# Converts every pcap in the current folder into labeled Argus flows and merges them.
# The label of each capture comes from its file name (syn_flood_001, ddos_http_flood, beaconing_01, ...).
# usage: bash build_flows.sh [output.csv]
# needs argus, ra (argus-clients) and python3
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
source "$HERE/config.sh"
OUTPUT="${1:-../flows_all.csv}"
EXCLUDE=("benign_001" "benign_002")
SPLIT_GRO=1

for t in argus ra python3; do command -v $t >/dev/null || { echo "missing $t"; exit 1; }; done
OUT="$(pwd)/flows"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
rm -rf "$OUT"; mkdir -p "$OUT"
F="$(cat "$HERE/fields.txt")"
opts="--strip-padding"; [ "$SPLIT_GRO" = "1" ] && opts="$opts --split-gro"

for pcap in *.pcap; do
  name="$(basename "$pcap" .pcap)"
  if [[ " ${EXCLUDE[*]} " == *" $name "* ]]; then echo "skip $name"; continue; fi
  echo ">>> $name"
  python3 "$HERE/prepare_pcap.py" "$pcap" $opts | argus -F "$HERE/argus.conf" -r - -w "$TMP/$name.argus"
  TZ=Europe/Lisbon ra -F "$HERE/rarc" -n -r "$TMP/$name.argus" -L0 -s $F - not man > "$TMP/$name.raw.csv"
  python3 "$HERE/label.py" "$TMP/$name.raw.csv" "$OUT/$name.csv" "$name"
  rm -f "$TMP/$name.argus" "$TMP/$name.raw.csv"
done

python3 "$HERE/merge.py" "$OUT" "$OUTPUT"
