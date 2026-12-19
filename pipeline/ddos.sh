#!/usr/bin/env bash
# Builds a DDoS capture from a single-source capture: N copies with distinct source
# addresses and a random offset of up to 120 s, merged into one file.
# usage: ddos.sh <base.pcap> <out.pcap> <source address in base.pcap> [copies]
set -euo pipefail

base="$1"; out="$2"; src="$3"; n="${4:-20}"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

for k in $(seq 1 "$n"); do
  ip="10.10.$(( k / 254 )).$(( k % 254 + 1 ))"
  tcprewrite --srcipmap="$src/32:$ip" --dstipmap="$src/32:$ip" \
             --infile="$base" --outfile="$tmp/copy_$k.pcap"
  editcap -t "$(( RANDOM % 120 ))" "$tmp/copy_$k.pcap" "$tmp/shifted_$k.pcap"
done
mergecap -w "$out" "$tmp"/shifted_*.pcap
