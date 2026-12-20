"""
Turn raw packets into NSL-KDD-style connection records.

Packets are grouped into connections (TCP/UDP 5-tuple, or one record per ICMP
packet). When a connection ends, its basic features are computed and the
time-based (last 2 seconds) and host-based (last 100 connections) traffic
statistics are filled in, matching the definitions used in KDD'99 / NSL-KDD.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field

TCP_SERVICES = {
    20: "ftp_data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 43: "whois",
    53: "domain", 79: "finger", 80: "http", 110: "pop_3", 111: "sunrpc", 113: "auth",
    119: "nntp", 143: "imap4", 179: "bgp", 389: "ldap", 443: "http_443", 513: "login",
    514: "shell", 515: "printer", 6667: "IRC", 8001: "http_8001", 2784: "http_2784",
}
UDP_SERVICES = {53: "domain_u", 123: "ntp_u", 69: "tftp_u"}
SERROR_FLAGS = {"S0", "S1", "S2", "S3"}
REJ_FLAGS = {"REJ"}


@dataclass
class Connection:
    key: tuple
    src: str
    dst: str
    sport: int
    dport: int
    protocol: str  # tcp / udp / icmp
    start: float
    last: float
    src_bytes: int = 0
    dst_bytes: int = 0
    wrong_fragment: int = 0
    urgent: int = 0
    # TCP state tracking
    syn: bool = False
    synack: bool = False
    fin_orig: bool = False
    fin_resp: bool = False
    rst_orig: bool = False
    rst_resp: bool = False
    icmp_type: int | None = None
    extra: dict = field(default_factory=dict)

    @property
    def service(self) -> str:
        if self.protocol == "icmp":
            return {8: "ecr_i", 0: "eco_i", 13: "tim_i", 3: "urp_i"}.get(self.icmp_type, "oth_i")
        if self.protocol == "udp":
            return UDP_SERVICES.get(self.dport, "private" if self.dport < 1024 else "other")
        if 6000 <= self.dport <= 6063:
            return "X11"
        return TCP_SERVICES.get(self.dport, "private" if self.dport < 1024 else "other")

    @property
    def flag(self) -> str:
        if self.protocol != "tcp":
            return "SF"
        if self.syn and not self.synack:
            if self.rst_resp:
                return "REJ"
            if self.fin_orig:
                return "SH"
            return "S0"
        if self.syn and self.synack:
            if self.rst_orig:
                return "RSTO"
            if self.rst_resp:
                return "RSTR"
            if self.fin_orig and self.fin_resp:
                return "SF"
            if self.fin_orig:
                return "S2"
            if self.fin_resp:
                return "S3"
            return "S1"
        return "OTH"

    @property
    def closed(self) -> bool:
        return (self.fin_orig and self.fin_resp) or self.rst_orig or self.rst_resp


class FlowTracker:
    """Feed packets in, get finished connection records out."""

    def __init__(self, idle_timeout: float = 10.0, syn_timeout: float = 2.0):
        self.active: dict[tuple, Connection] = {}
        self.history: deque[dict] = deque(maxlen=100)  # finished records for host-based stats
        self.idle_timeout = idle_timeout
        self.syn_timeout = syn_timeout

    # ---------- packet ingestion ----------
    def add_packet(self, pkt) -> list[dict]:
        """Process one scapy packet; return any connection records that finished."""
        from scapy.layers.inet import ICMP, IP, TCP, UDP

        finished = self._expire(float(pkt.time))
        if IP not in pkt:
            return finished
        ip = pkt[IP]
        ts, size = float(pkt.time), len(ip.payload)
        frag = int(ip.frag > 0 or bool(ip.flags & 0x1)) if ip.flags is not None else 0

        if ICMP in pkt:
            conn = Connection(key=("icmp", ts, ip.src, ip.dst), src=ip.src, dst=ip.dst, sport=0, dport=0,
                              protocol="icmp", start=ts, last=ts, src_bytes=size,
                              wrong_fragment=frag, icmp_type=int(pkt[ICMP].type))
            finished.append(self._finish(conn))
            return finished

        if TCP in pkt:
            l4, proto = pkt[TCP], "tcp"
        elif UDP in pkt:
            l4, proto = pkt[UDP], "udp"
        else:
            return finished

        fwd = (proto, ip.src, l4.sport, ip.dst, l4.dport)
        rev = (proto, ip.dst, l4.dport, ip.src, l4.sport)
        if fwd in self.active:
            conn, from_orig = self.active[fwd], True
        elif rev in self.active:
            conn, from_orig = self.active[rev], False
        else:
            conn = Connection(key=fwd, src=ip.src, dst=ip.dst, sport=int(l4.sport), dport=int(l4.dport),
                              protocol=proto, start=ts, last=ts)
            self.active[fwd] = conn
            from_orig = True

        conn.last = ts
        conn.wrong_fragment += frag
        payload = len(l4.payload)
        if from_orig:
            conn.src_bytes += payload
        else:
            conn.dst_bytes += payload

        if proto == "tcp":
            flags = int(l4.flags)
            syn, ack, fin, rst, urg = flags & 0x02, flags & 0x10, flags & 0x01, flags & 0x04, flags & 0x20
            if urg:
                conn.urgent += 1
            if syn and not ack and from_orig:
                conn.syn = True
            if syn and ack and not from_orig:
                conn.synack = True
            if fin:
                conn.fin_orig |= from_orig
                conn.fin_resp |= not from_orig
            if rst:
                conn.rst_orig |= from_orig
                conn.rst_resp |= not from_orig
            if conn.closed:
                finished.append(self._finish(self.active.pop(conn.key)))
        return finished

    def flush(self) -> list[dict]:
        """Finish every open connection (call at the end of a pcap)."""
        conns = sorted(self.active.values(), key=lambda c: c.start)
        self.active.clear()
        return [self._finish(c) for c in conns]

    def _expire(self, now: float) -> list[dict]:
        done = []
        for key, c in list(self.active.items()):
            half_open = c.protocol == "tcp" and not c.synack
            if now - c.last > (self.syn_timeout if half_open else self.idle_timeout):
                done.append(self._finish(self.active.pop(key)))
        return done

    # ---------- feature computation ----------
    def _finish(self, c: Connection) -> dict:
        rec = {
            "duration": round(c.last - c.start),
            "protocol_type": c.protocol,
            "service": c.service,
            "flag": c.flag,
            "src_bytes": c.src_bytes,
            "dst_bytes": c.dst_bytes,
            "land": int(c.src == c.dst and c.sport == c.dport),
            "wrong_fragment": c.wrong_fragment,
            "urgent": c.urgent,
            # metadata (not model features)
            "_time": c.start, "_end": c.last, "_src": c.src, "_dst": c.dst,
            "_sport": c.sport, "_dport": c.dport,
        }
        rec.update(self._time_features(rec))
        rec.update(self._host_features(rec))
        self.history.append(rec)
        return rec

    def _time_features(self, rec: dict) -> dict:
        window = [h for h in self.history if rec["_time"] - h["_time"] <= 2.0]
        same_host = [h for h in window if h["_dst"] == rec["_dst"]] + [rec]
        same_srv = [h for h in window if h["service"] == rec["service"]] + [rec]

        def rate(rows, pred):
            return round(sum(pred(r) for r in rows) / len(rows), 2) if rows else 0.0

        return {
            "count": len(same_host),
            "srv_count": len(same_srv),
            "serror_rate": rate(same_host, lambda r: r["flag"] in SERROR_FLAGS),
            "srv_serror_rate": rate(same_srv, lambda r: r["flag"] in SERROR_FLAGS),
            "rerror_rate": rate(same_host, lambda r: r["flag"] in REJ_FLAGS),
            "srv_rerror_rate": rate(same_srv, lambda r: r["flag"] in REJ_FLAGS),
            "same_srv_rate": rate(same_host, lambda r: r["service"] == rec["service"]),
            "diff_srv_rate": rate(same_host, lambda r: r["service"] != rec["service"]),
            "srv_diff_host_rate": rate(same_srv, lambda r: r["_dst"] != rec["_dst"]),
        }

    def _host_features(self, rec: dict) -> dict:
        last = list(self.history)[-99:] + [rec]
        host = [h for h in last if h["_dst"] == rec["_dst"]]
        host_srv = [h for h in last if h["_dst"] == rec["_dst"] and h["service"] == rec["service"]]
        srv = [h for h in last if h["service"] == rec["service"]]

        def rate(rows, pred):
            return round(sum(pred(r) for r in rows) / len(rows), 2) if rows else 0.0

        return {
            "dst_host_count": min(len(host), 255),
            "dst_host_srv_count": min(len(host_srv), 255),
            "dst_host_same_srv_rate": rate(host, lambda r: r["service"] == rec["service"]),
            "dst_host_diff_srv_rate": rate(host, lambda r: r["service"] != rec["service"]),
            "dst_host_same_src_port_rate": rate(host, lambda r: r["_sport"] == rec["_sport"]),
            "dst_host_srv_diff_host_rate": rate(srv, lambda r: r["_dst"] != rec["_dst"]),
            "dst_host_serror_rate": rate(host, lambda r: r["flag"] in SERROR_FLAGS),
            "dst_host_srv_serror_rate": rate(host_srv, lambda r: r["flag"] in SERROR_FLAGS),
            "dst_host_rerror_rate": rate(host, lambda r: r["flag"] in REJ_FLAGS),
            "dst_host_srv_rerror_rate": rate(host_srv, lambda r: r["flag"] in REJ_FLAGS),
        }
