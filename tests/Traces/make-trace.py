#!/usr/bin/env python3
"""Build the synthetic traces for the tests. Standard library only; no TCP checksums
(run zeek with -C).

    python3 make-trace.py [output-directory]

Every flow is a TCP handshake to port 3389, one RDP connection request carrying
"Cookie: mstshash=<account>", and a reset from the server. Clients are
documentation addresses, servers are private addresses.

rdp-bruteforce.pcap:

  198.51.100.20  1 request, account "a" to 10.1.0.30    -> RDP::HotAccount
  198.51.100.21  55 requests, account "administrator",
                 to 10.1.0.30                           -> RDP::PasswordGuessing at the 50th
  198.51.100.22  6 requests: accounts user1..user6 on
                 hosts 10.1.0.31..36                    -> RDP::BruteforceScan at the 5th
  198.51.100.23  3 requests, account "jsmith"           -> nothing
  198.51.100.24  55 requests, account "KIOSK\\svc"      -> RDP::PasswordGuessing, unless the
                                                           test ignores /^KIOSK/

For the cluster test the same flows are also written as two files,
rdp-bruteforce-part1.pcap and rdp-bruteforce-part2.pcap, alternating: no single
worker sees 50 requests of one client.

Every file ends with one unrelated UDP packet five minutes later. It moves the
clock, so that Zeek closes the connections and writes rdp.log while a cluster
worker is still running.
"""
import os
import struct
import sys

OUT_DIR = sys.argv[1] if len(sys.argv) > 1 else os.path.dirname(os.path.abspath(__file__))
BASE_TIME = 1798761600      # fixed, so that the traces are the same on every run


def ip(a):
    return bytes(int(x) for x in a.split("."))


def pkt(src, sport, dst, dport, seq, ack, flags, payload=b""):
    eth = bytes.fromhex("020000000002") + bytes.fromhex("020000000001") + b"\x08\x00"
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 65535, 0, 0) + payload
    iph = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 1, 0, 64, 6, 0, ip(src), ip(dst))
    return eth + iph + tcp


def connection_request(account):
    """TPKT header + X.224 Connection Request with the RDP cookie."""
    cookie = ("Cookie: mstshash=%s\r\n" % account).encode()
    x224 = bytes([6 + len(cookie), 0xE0, 0, 0, 0, 0, 0]) + cookie
    return struct.pack("!BBH", 3, 0, 4 + len(x224)) + x224


flows = []
port = 30000


def add(cli, srv, account, count=1):
    global port
    for _ in range(count):
        port += 1
        req = connection_request(account)
        flows.append([
            pkt(cli, port, srv, 3389, 1000, 0, 0x02),               # SYN
            pkt(srv, 3389, cli, port, 5000, 1001, 0x12),            # SYN/ACK
            pkt(cli, port, srv, 3389, 1001, 5001, 0x10),            # ACK
            pkt(cli, port, srv, 3389, 1001, 5001, 0x18, req),
            pkt(srv, 3389, cli, port, 5001, 1001 + len(req), 0x14), # RST/ACK
        ])


add("198.51.100.20", "10.1.0.30", "a")
add("198.51.100.21", "10.1.0.30", "administrator", 55)
for i in range(1, 7):
    add("198.51.100.22", "10.1.0.%d" % (30 + i), "user%d" % i)
add("198.51.100.23", "10.1.0.30", "jsmith", 3)
add("198.51.100.24", "10.1.0.30", "KIOSK\\svc", 55)


def udp(src, sport, dst, dport, payload):
    eth = bytes.fromhex("020000000002") + bytes.fromhex("020000000001") + b"\x08\x00"
    u = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    iph = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(u), 1, 0, 64, 17, 0, ip(src), ip(dst))
    return eth + iph + u


CLOCK = udp("10.1.0.30", 40000, "10.1.0.31", 9, b"end of trace\n")


def write(name, selected):
    path = os.path.join(OUT_DIR, name)
    frames = [p for fl in selected for p in fl]
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for n, fr in enumerate(frames):
            f.write(struct.pack("<IIII", BASE_TIME + n // 50, (n % 50) * 20000, len(fr), len(fr)) + fr)
        f.write(struct.pack("<IIII", BASE_TIME + 300, 0, len(CLOCK), len(CLOCK)) + CLOCK)
    print(path, len(frames), "frames")


write("rdp-bruteforce.pcap", flows)
write("rdp-bruteforce-part1.pcap", flows[0::2])
write("rdp-bruteforce-part2.pcap", flows[1::2])
