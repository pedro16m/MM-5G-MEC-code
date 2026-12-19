# Merges the labeled CSVs of all captures and runs a few sanity checks.
# usage: merge.py <folder with labeled csvs> <output.csv>
import sys, glob, os, math, statistics
from collections import Counter, defaultdict
from direction import prepare

folder, output = sys.argv[1:3]
EXPECTED = ["benign", "syn_flood", "syn_scan", "tcp_connect_scan", "udp_scan", "udp_flood",
            "icmp_flood", "http_flood", "slowloris", "torshammer", "dns_flood", "ssh_bruteforce",
            "version_scan"]


def log_ratio(c, ix):
    # interpacket times should be in microseconds: SIntPkt / (Dur / (n-1)) ~ 1e6
    try:
        dur, n, s = float(c[ix["Dur"]]), int(c[ix["SrcPkts"]]), float(c[ix["SIntPkt"]])
    except (ValueError, IndexError):
        return None
    return math.log10(s / (dur / (n - 1))) if n > 2 and dur > 0 and s > 0 else None


files = sorted(glob.glob(os.path.join(folder, "*.csv")))
captures = [os.path.basename(f)[:-4] for f in files]
stops = 0
labels, scenarios, ratios = Counter(), Counter(), defaultdict(list)

with open(output, "w", newline="") as out:
    header = None
    for f in files:
        with open(f, newline="") as inp:
            h = inp.readline().rstrip("\r\n")
            if header is None:
                header = h
                out.write(h + "\n")
                ix = {c: i for i, c in enumerate(h.split(","))}
                ctx = prepare(h.split(","))
            elif h != header:
                sys.exit(f"different header in {f}")
            for line in inp:
                line = line.rstrip("\r\n")
                c = line.split(",")
                r = log_ratio(c, ix)
                if r is not None:
                    ratios[c[ix["Capture"]]].append(r)
                stops += c[ctx["cause"]].strip() == "Stop"
                labels[c[ix["Attack Label"]]] += 1
                scenarios[c[ix["Scenario"]]] += 1
                out.write(line + "\n")

print(f"   {output} | {len(captures)} captures | {sum(labels.values())} flows")
print("   flows per class:", dict(labels.most_common()))
print("   DoS/DDoS:", dict(scenarios.most_common()))

kinds = set()
for c in captures:
    b = c[5:] if c.startswith("ddos_") else c
    kinds.add(b.rsplit("_", 1)[0] if b and b[-1].isdigit() else b)
missing = [k for k in EXPECTED if k not in kinds]
print("   captures:", "ok" if not missing else f"missing {missing}")
print("   Stop records:", "none" if stops == 0 else stops)
off = {k: round(statistics.median(v), 1) for k, v in sorted(ratios.items()) if not 5 <= statistics.median(v) <= 7}
print("   time units:", "ok (us)" if not off else f"check {off}")
