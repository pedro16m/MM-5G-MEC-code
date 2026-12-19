import re


def prepare(header):
    """Pairs of source/destination columns to swap when a flow is reversed."""
    pairs = [("SrcAddr", "DstAddr"), ("Sport", "Dport")]
    for a in header:
        if a in ("SrcAddr", "Sport"):
            continue
        if a == "SAppBytes":
            b = "DAppBytes"
        elif a.startswith("SInt"):
            b = "DInt" + a[4:]
        elif a.startswith("Src"):
            b = "Dst" + a[3:]
        elif a.startswith("src"):
            b = "dst" + a[3:]
        elif re.match(r"s[A-Z]", a):
            b = "d" + a[1:]
        else:
            continue
        if b in header:
            pairs.append((a, b))
    return {"pairs": [(header.index(a), header.index(b)) for a, b in pairs],
            "proto": header.index("Proto"), "sport": header.index("Sport"),
            "dport": header.index("Dport"), "pcr": header.index("PCRatio"),
            "cause": header.index("Cause")}


def normalize(row, ctx):
    """Put the client on the source side of TCP flows (sport < 1024 <= dport means reversed)."""
    if row[ctx["proto"]].strip() != "tcp":
        return False
    try:
        sport, dport = int(row[ctx["sport"]]), int(row[ctx["dport"]])
    except ValueError:
        return False
    if not (sport < 1024 <= dport):
        return False
    for a, b in ctx["pairs"]:
        row[a], row[b] = row[b], row[a]
    v = row[ctx["pcr"]].strip()
    if v:
        row[ctx["pcr"]] = v[1:] if v.startswith("-") else "-" + v
    return True


def stop_to_start(row, ctx):
    if row[ctx["cause"]].strip() != "Stop":
        return False
    row[ctx["cause"]] = row[ctx["cause"]].replace("Stop", "Start")
    return True
