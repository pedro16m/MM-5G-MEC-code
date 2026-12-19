# Labels the Argus flows of one capture. The label comes from the capture name.
# usage: label.py <flows.csv> <labeled.csv> <capture name>
import os, sys, csv
from collections import Counter
from direction import prepare, normalize, stop_to_start

infile, outfile, capture = sys.argv[1:4]

# addresses as they appear in the pcaps (defaults match the published, anonymized pcaps)
ATTACKER = os.environ.get("ATTACKER_IP", "10.0.212.66")
BOT_PREFIX = os.environ.get("BOT_PREFIX", "10.0.212.")      # replicated sources in the DDoS captures
BOT_NEW_PREFIX = os.environ.get("BOT_NEW_PREFIX", "10.0.212.")
TESTBED_PREFIX = os.environ.get("TESTBED_PREFIX", "10.0.")
C2_PORT = "8888"

LABELS = {"benign": "Benign", "syn_flood": "SYNFlood", "syn_scan": "SYNScan",
          "tcp_connect_scan": "TCPConnectScan", "udp_scan": "UDPScan", "udp_flood": "UDPFlood",
          "icmp_flood": "ICMPFlood", "http_flood": "HTTPFlood", "slowloris": "SlowrateDoS",
          "torshammer": "SlowrateDoS", "dns_flood": "DNSFlood", "ssh_bruteforce": "SSHBruteForce",
          "version_scan": "VersionScan", "c2_beacon": "C2Beacon", "beaconing": "C2Beacon"}
FLOODS = {"SYNFlood", "UDPFlood", "ICMPFlood", "HTTPFlood", "DNSFlood", "SlowrateDoS"}


def bot_address(ip):
    return BOT_NEW_PREFIX + ip.rsplit(".", 1)[1] if ip.startswith(BOT_PREFIX) else ip


is_ddos = capture.startswith("ddos_")
# ddos_<flood> is the distributed version, base_<flood> its single-source capture
base = capture[5:] if (is_ddos or capture.startswith("base_")) else capture
kind = base.rsplit("_", 1)[0] if base and base[-1].isdigit() else base
if kind not in LABELS:
    sys.exit(f"unknown capture type: {capture}")
label = LABELS[kind]

r = csv.reader(open(infile, newline=""))
w = csv.writer(open(outfile, "w", newline=""), lineterminator="\n")
header = next(r)
w.writerow(header + ["Attack Label", "Capture", "Scenario"])
col = {c: header.index(c) for c in ["SrcAddr", "DstAddr", "Rank", "Dir", "Proto", "Sport", "Dport", "State"]}
ctx = prepare(header)

counts, fixes = Counter(), Counter()
n = swapped = stops = 0
for row in r:
    n += 1
    row[col["Rank"]] = str(n)
    row[col["Dir"]] = row[col["Dir"]].strip().rjust(3)
    swapped += normalize(row, ctx)
    stops += stop_to_start(row, ctx)
    proto, sport, dport = (row[col[c]].strip() for c in ("Proto", "Sport", "Dport"))
    state, direction = row[col["State"]].strip(), row[col["Dir"]].strip()
    src, dst = row[col["SrcAddr"]], row[col["DstAddr"]]

    if label == "C2Beacon":
        external = not (src.startswith(TESTBED_PREFIX) and dst.startswith(TESTBED_PREFIX))
        lab = "C2Beacon" if (dport == C2_PORT or external) else "Benign"
    else:
        attacker = (src.startswith(BOT_PREFIX) or dst.startswith(BOT_PREFIX)) if is_ddos else ATTACKER in (src, dst)
        lab = label if label != "Benign" and attacker else "Benign"

    # attacker flows that are not part of the attack
    if lab != "Benign" and proto == "tcp" and dport == "22" and sport in ("50067", "50193") and direction in ("<?>", "<?"):
        lab = "Benign"; fixes["ssh management"] += 1
    elif lab in ("SYNScan", "UDPScan") and proto == "icmp" and src == ATTACKER and state in ("ECO", "TST"):
        lab = "Benign"; fixes["host discovery (icmp)"] += 1
    elif lab == "UDPScan" and proto == "tcp" and dport in ("80", "443"):
        lab = "Benign"; fixes["host discovery (tcp)"] += 1

    if lab == "Benign":
        scenario = "-"
    elif is_ddos:
        scenario = "DDoS"
    elif lab in FLOODS:
        scenario = "DoS"
    else:
        scenario = "-"
    if is_ddos:
        row[col["SrcAddr"]] = bot_address(src)
        row[col["DstAddr"]] = bot_address(dst)
    counts[lab] += 1
    w.writerow(row + [lab, capture, scenario])

print("   ", capture, dict(counts),
      ("| relabeled: " + str(dict(fixes))) if fixes else "",
      f"| reversed: {swapped}" if swapped else "",
      f"| Stop->Start: {stops}" if stops else "")
