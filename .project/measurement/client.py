#!/usr/bin/env python3
"""Tiny DHCPv4 DORA client. Usage: client.py <iface> <count> [renew]"""
import os, random, socket, struct, sys, time

IFACE = sys.argv[1]
COUNT = int(sys.argv[2])
MODE = sys.argv[3] if len(sys.argv) > 3 else "dora"
SERVER_ID = socket.inet_aton(os.environ.get("SERVER_IP","192.168.77.1"))

s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, IFACE.encode())
s.bind(("0.0.0.0", 68))
s.settimeout(2.0)


def pkt(mtype, mac, xid, ciaddr=b"\0\0\0\0", extra=b""):
    p = struct.pack("!BBBBIHH4s4s4s4s", 1, 1, 6, 0, xid, 0, 0x8000,
                    ciaddr, b"\0" * 4, b"\0" * 4, b"\0" * 4)
    p += mac + b"\0" * 10 + b"\0" * 64 + b"\0" * 128
    p += b"\x63\x82\x53\x63"
    p += bytes([53, 1, mtype]) + extra
    p += bytes([55, 3, 1, 3, 6, 255])
    return p


def parse(data):
    yiaddr = data[16:20]
    opts, i = {}, 240
    while i < len(data) and data[i] != 255:
        if data[i] == 0:
            i += 1
            continue
        opts[data[i]] = data[i + 2:i + 2 + data[i + 1]]
        i += 2 + data[i + 1]
    return yiaddr, opts


def recv(xid):
    while True:
        d, _ = s.recvfrom(2048)
        if struct.unpack("!I", d[4:8])[0] == xid and d[0] == 2:
            return parse(d)


random.seed(1234)
macs = [bytes([0x02, 0x00, 0x00, 0x00, (n >> 8) & 255, n & 255]) for n in range(COUNT)]
ok = 0
t0 = time.time()
chunk=time.time()
for n, mac in enumerate(macs):
    if n and n % 500 == 0:
        print(f"  leases {n-500}-{n}: {time.time()-chunk:.2f}s"); chunk=time.time()
    xid = random.getrandbits(32)
    try:
        s.sendto(pkt(1, mac, xid), ("255.255.255.255", 67))
        yi, o = recv(xid)
        req = bytes([50, 4]) + yi + bytes([54, 4]) + SERVER_ID
        if MODE == "renew":
            pass
        s.sendto(pkt(3, mac, xid, extra=req), ("255.255.255.255", 67))
        yi2, o2 = recv(xid)
        if o2.get(53) == b"\x05":
            ok += 1
    except socket.timeout:
        print("timeout on", n)
print(f"{ok}/{COUNT} leases acquired in {time.time()-t0:.2f}s")
