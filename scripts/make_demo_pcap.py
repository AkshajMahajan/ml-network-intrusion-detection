"""
Generate a demo .pcap with normal web traffic, a port scan and a SYN flood,
so you can try the detector without generating real attacks on a network.

Usage:
    python scripts/make_demo_pcap.py            -> samples/demo_traffic.pcap
"""
from __future__ import annotations

import random
from pathlib import Path

from scapy.all import IP, TCP, UDP, DNS, DNSQR, Raw, wrpcap

OUT = Path(__file__).resolve().parent.parent / "samples" / "demo_traffic.pcap"
CLIENT, SERVER, ATTACKER = "192.168.1.20", "192.168.1.10", "10.0.0.66"
rng = random.Random(7)


def stamp(pkt, t):
    pkt.time = t
    return pkt


def http_session(t: float, client: str, sport: int) -> tuple[list, float]:
    """A complete TCP handshake, request/response and graceful close."""
    c, s = rng.randint(1000, 9_000_000), rng.randint(1000, 9_000_000)
    req = f"GET /index.html HTTP/1.1\r\nHost: {SERVER}\r\n\r\n".encode()
    resp = b"HTTP/1.1 200 OK\r\nContent-Length: 1200\r\n\r\n" + b"x" * rng.randint(400, 1200)
    pk = [
        IP(src=client, dst=SERVER) / TCP(sport=sport, dport=80, flags="S", seq=c),
        IP(src=SERVER, dst=client) / TCP(sport=80, dport=sport, flags="SA", seq=s, ack=c + 1),
        IP(src=client, dst=SERVER) / TCP(sport=sport, dport=80, flags="A", seq=c + 1, ack=s + 1),
        IP(src=client, dst=SERVER) / TCP(sport=sport, dport=80, flags="PA", seq=c + 1, ack=s + 1) / Raw(req),
        IP(src=SERVER, dst=client) / TCP(sport=80, dport=sport, flags="PA", seq=s + 1, ack=c + 1 + len(req)) / Raw(resp),
        IP(src=client, dst=SERVER) / TCP(sport=sport, dport=80, flags="FA"),
        IP(src=SERVER, dst=client) / TCP(sport=80, dport=sport, flags="FA"),
        IP(src=client, dst=SERVER) / TCP(sport=sport, dport=80, flags="A"),
    ]
    out = []
    for p in pk:
        t += rng.uniform(0.001, 0.02)
        out.append(stamp(p, t))
    return out, t


def main() -> None:
    packets, t = [], 1_700_000_000.0

    # 1) Normal browsing + DNS, spread over ~60 seconds
    for i in range(80):
        t += rng.uniform(0.3, 1.2)
        if i % 5 == 0:
            q = IP(src=CLIENT, dst="8.8.8.8") / UDP(sport=rng.randint(40000, 60000), dport=53) / DNS(rd=1, qd=DNSQR(qname="example.com"))
            a = IP(src="8.8.8.8", dst=CLIENT) / UDP(sport=53, dport=q[UDP].sport) / DNS(qr=1, qd=DNSQR(qname="example.com"))
            packets += [stamp(q, t), stamp(a, t + 0.02)]
        sess, t = http_session(t, CLIENT, rng.randint(40000, 60000))
        packets += sess

    # 2) Port scan (Probe): attacker SYNs many ports, closed ports answer RST
    t += 2
    for port in range(1, 400):
        t += 0.004
        packets.append(stamp(IP(src=ATTACKER, dst=SERVER) / TCP(sport=51515, dport=port, flags="S"), t))
        if port not in (22, 80):
            packets.append(stamp(IP(src=SERVER, dst=ATTACKER) / TCP(sport=port, dport=51515, flags="RA"), t + 0.001))

    # 3) SYN flood (DoS): many half-open connections to port 80 that never complete
    t += 3
    for _ in range(600):
        t += 0.002
        packets.append(stamp(IP(src=ATTACKER, dst=SERVER) / TCP(sport=rng.randint(1024, 65535), dport=80, flags="S"), t))

    # 4) Back to normal traffic
    t += 5
    for _ in range(20):
        t += rng.uniform(0.3, 1.0)
        sess, t = http_session(t, CLIENT, rng.randint(40000, 60000))
        packets += sess

    OUT.parent.mkdir(exist_ok=True)
    wrpcap(str(OUT), packets)
    print(f"Wrote {len(packets)} packets to {OUT}")


if __name__ == "__main__":
    main()
