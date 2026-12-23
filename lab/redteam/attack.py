#!/usr/bin/env python3
"""Red-team traffic for Avicennia's proof path: cookie floods, cookie-less floods from a proven IP, stale cookies."""
import argparse
import socket
import struct
import threading
import time

M64 = (1 << 64) - 1


def _rotl(x, b):
    # 64-bit rotate left.
    return ((x << b) | (x >> (64 - b))) & M64


def siphash24(key, data):
    # SipHash-2-4, same construction as bpf/siphash.h.
    k0, k1 = struct.unpack("<QQ", key)
    v0, v1, v2, v3 = k0 ^ 0x736F6D6570736575, k1 ^ 0x646F72616E646F6D, k0 ^ 0x6C7967656E657261, k1 ^ 0x7465646279746573

    def rnd():
        nonlocal v0, v1, v2, v3
        v0 = (v0 + v1) & M64; v1 = _rotl(v1, 13) ^ v0; v0 = _rotl(v0, 32)
        v2 = (v2 + v3) & M64; v3 = _rotl(v3, 16) ^ v2
        v0 = (v0 + v3) & M64; v3 = _rotl(v3, 21) ^ v0
        v2 = (v2 + v1) & M64; v1 = _rotl(v1, 17) ^ v2; v2 = _rotl(v2, 32)

    n = len(data)
    end = n - n % 8
    for i in range(0, end, 8):
        m = struct.unpack("<Q", data[i:i + 8])[0]
        v3 ^= m; rnd(); rnd(); v0 ^= m
    b = (n & 0xFF) << 56
    for i, c in enumerate(data[end:]):
        b |= c << (8 * i)
    v3 ^= b; rnd(); rnd(); v0 ^= b
    v2 ^= 0xFF
    for _ in range(4):
        rnd()
    return v0 ^ v1 ^ v2 ^ v3


def cookie(secret, client_ip, cc, ts):
    # RFC 9018 client + server cookie bound to client_ip and timestamp ts.
    head = cc + bytes([1, 0, 0, 0]) + struct.pack("!I", ts & 0xFFFFFFFF)
    h = siphash24(secret, head + socket.inet_aton(client_ip))
    return head + struct.pack("<Q", h)


def query(qid, name, ck=None):
    # DNS A query, optionally with an EDNS COOKIE option.
    q = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 1 if ck else 0)
    for label in name.split("."):
        q += bytes([len(label)]) + label.encode()
    q += b"\x00\x00\x01\x00\x01"
    if ck:
        q += b"\x00\x00\x29\x10\x00\x00\x00\x00\x00" + struct.pack("!H", 4 + len(ck)) + struct.pack("!HH", 10, len(ck)) + ck
    return q


def flood(server, pps, secs, secret, ts_off, use_cookie):
    # Open-loop sender from this host's own address.
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.connect((server, 53))
    me = s.getsockname()[0]
    gap = 1.0 / pps
    sent, t0, nxt = 0, time.time(), time.time()
    while time.time() - t0 < secs:
        ck = cookie(secret, me, struct.pack("<Q", sent), int(time.time()) + ts_off) if use_cookie else None
        s.send(query(sent & 0xFFFF, f"f{sent:x}.lab.test", ck))
        sent += 1
        nxt += gap
        d = nxt - time.time()
        if d > 0:
            time.sleep(d)
    return sent


def probe(server, qps, secs, secret, out):
    # Legitimate cookie client; counts answered queries.
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(0.2)
    s.connect((server, 53))
    me = s.getsockname()[0]
    ok = sent = 0
    t0 = time.time()
    while time.time() - t0 < secs:
        qid = 0x8000 | (sent & 0x7FFF)
        s.send(query(qid, f"legit{sent}.lab.test", cookie(secret, me, struct.pack("<Q", qid), int(time.time()))))
        sent += 1
        try:
            while True:
                r = s.recv(2048)
                if struct.unpack("!H", r[:2])[0] == qid:
                    ok += 0 if r[2] & 0x02 else 1  # a TC=1 slip is not an answer
                    break
        except socket.timeout:
            pass
        time.sleep(1.0 / qps)
    out.update(sent=sent, ok=ok)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("mode", choices=["cookie-flood", "pinned-spoof", "stale-cookie"])
    ap.add_argument("--server", required=True)
    ap.add_argument("--secret", required=True, help="32 hex chars, same as `avi cookie-secret`")
    ap.add_argument("--pps", type=int, default=5000)
    ap.add_argument("--secs", type=float, default=5)
    a = ap.parse_args()
    secret = bytes.fromhex(a.secret)
    res = {}
    if a.mode == "cookie-flood":
        sent = flood(a.server, a.pps, a.secs, secret, 0, True)
    elif a.mode == "stale-cookie":
        sent = flood(a.server, a.pps, a.secs, secret, -7200, True)
    else:
        probe(a.server, 20, 1, secret, {})
        th = threading.Thread(target=probe, args=(a.server, 50, a.secs, secret, res))
        th.start()
        sent = flood(a.server, a.pps, a.secs, secret, 0, False)
        th.join()
    line = f"RESULT mode={a.mode} flood_sent={sent}"
    if res:
        line += f" probe_sent={res['sent']} probe_ok={res['ok']} goodput={res['ok'] / max(res['sent'], 1):.4f}"
    print(line)


if __name__ == "__main__":
    main()
