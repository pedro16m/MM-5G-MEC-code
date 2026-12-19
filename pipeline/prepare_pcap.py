# Reads a pcap or pcapng file and writes a classic pcap to stdout.
#   --strip-padding  remove Ethernet padding after the end of the IPv4 packet
#   --split-gro      split TCP packets merged by GRO into MTU-sized segments
import sys, struct, mmap

MTU, ETH = 1500, 14
strip_padding = "--strip-padding" in sys.argv
split_gro = "--split-gro" in sys.argv
src = sys.argv[1]


def ip_checksum(h):
    s = sum((h[i] << 8) + h[i + 1] for i in range(0, len(h), 2))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def split_segment(d):
    if len(d) < ETH + 20 or d[12:14] != b"\x08\x00":
        return None
    ihl = (d[ETH] & 0x0F) * 4
    ip_len = struct.unpack(">H", d[ETH + 2:ETH + 4])[0]
    if ip_len <= MTU or d[ETH + 9] != 6 or len(d) < ETH + ip_len:
        return None
    t = ETH + ihl
    thl = (d[t + 12] >> 4) * 4
    payload = d[t + thl:ETH + ip_len]
    mss = MTU - ihl - thl
    if mss <= 0 or not payload:
        return None
    eth, ip, tcp = d[:ETH], bytearray(d[ETH:t]), bytearray(d[t:t + thl])
    seq = struct.unpack(">I", tcp[4:8])[0]
    flags = tcp[13]
    ip_id = struct.unpack(">H", ip[4:6])[0]
    parts = [payload[i:i + mss] for i in range(0, len(payload), mss)]
    out = []
    for k, p in enumerate(parts):
        ip[2:4] = struct.pack(">H", ihl + thl + len(p))
        ip[4:6] = struct.pack(">H", (ip_id + k) & 0xFFFF)
        ip[10:12] = b"\x00\x00"
        ip[10:12] = struct.pack(">H", ip_checksum(ip))
        tcp[4:8] = struct.pack(">I", (seq + k * mss) & 0xFFFFFFFF)
        tcp[13] = flags if k == len(parts) - 1 else flags & ~0x09  # FIN/PSH only on the last one
        out.append(eth + bytes(ip) + bytes(tcp) + p)
    return out


out = sys.stdout.buffer
rec = struct.Struct("<IIII")
u16 = struct.Struct(">H")
buf = []
buf_size = [0]


def trim(p, orig):
    if strip_padding and len(p) >= 18 and p[12:14] == b"\x08\x00":
        real = ETH + u16.unpack(p[16:18])[0]
        if real < len(p):
            return p[:real], orig - (len(p) - real)
    return p, orig


def emit(ts, us, incl, orig, d):
    parts = split_segment(d) if (split_gro and incl == orig) else None
    if parts is None:
        p, o = trim(d[:incl], orig)
        buf.append(rec.pack(ts, us, len(p), o))
        buf.append(p)
        buf_size[0] += len(p) + 16
    else:
        for p in parts:
            p, o = trim(p, orig if len(parts) == 1 else len(p))
            buf.append(rec.pack(ts, us, len(p), o))
            buf.append(p)
            buf_size[0] += len(p) + 16
    if buf_size[0] >= 16 << 20:
        out.write(b"".join(buf))
        buf.clear()
        buf_size[0] = 0


with open(src, "rb") as f:
    magic = f.read(4)

if magic in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4"):
    with open(src, "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as m:
        out.write(m[:24])
        pos, end = 24, len(m)
        while pos + 16 <= end:
            ts, us, incl, orig = rec.unpack_from(m, pos)
            start = pos + 16
            pos = start + incl
            if pos > end:
                break
            emit(ts, us, incl, orig, m[start:start + incl])

elif magic == b"\x0a\x0d\x0d\x0a":
    data = open(src, "rb").read()
    en = "<" if data[8:12] == b"\x4d\x3c\x2b\x1a" else ">"
    U, H = struct.Struct(en + "I"), struct.Struct(en + "H")
    linktype, tsdiv, snaplen = 1, 10 ** 6, 262144
    header_done = False

    def header():
        global header_done
        if not header_done:
            out.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, snaplen, linktype))
            header_done = True

    pos, size = 0, len(data)
    while pos + 12 <= size:
        btype, blen = U.unpack_from(data, pos)[0], U.unpack_from(data, pos + 4)[0]
        if blen < 12 or pos + blen > size:
            break
        body = data[pos + 8:pos + blen - 4]
        if btype == 1:  # interface description
            linktype = H.unpack_from(body, 0)[0]
            snaplen = U.unpack_from(body, 4)[0] or 262144
            o = 8
            while o + 4 <= len(body):
                code, ln = H.unpack_from(body, o)[0], H.unpack_from(body, o + 2)[0]
                o += 4
                if code == 0:
                    break
                if code == 9 and ln >= 1:  # if_tsresol
                    r = body[o]
                    tsdiv = (1 << (r & 0x7F)) if (r & 0x80) else (10 ** (r & 0x7F))
                o += ln + ((4 - ln % 4) % 4)
            header()
        elif btype == 6:  # enhanced packet
            _, tsh, tsl, caplen, orig = struct.unpack_from(en + "IIIII", body, 0)
            stamp = (tsh << 32) | tsl
            header()
            emit(stamp // tsdiv, (stamp % tsdiv) * 10 ** 6 // tsdiv, caplen, orig, body[20:20 + caplen])
        elif btype == 3:  # simple packet
            orig = U.unpack_from(body, 0)[0]
            pkt = body[4:4 + orig]
            header()
            emit(0, 0, len(pkt), orig, pkt)
        pos += blen
else:
    sys.exit("unknown file format: " + magic.hex())

out.write(b"".join(buf))
