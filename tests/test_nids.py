from pathlib import Path

import pytest
from scapy.all import IP, TCP, UDP

from src.dataset import ATTACK_CATEGORY, CLASSES, TRAFFIC_FEATURES
from src.flow_features import FlowTracker

ROOT = Path(__file__).resolve().parent.parent


def pkt(p, t):
    p.time = t
    return p


def test_attack_categories_are_valid():
    assert set(ATTACK_CATEGORY.values()) <= set(CLASSES)


def test_complete_tcp_session_is_sf():
    ft, t = FlowTracker(), 100.0
    a, b = "10.0.0.1", "10.0.0.2"
    seq = [
        IP(src=a, dst=b) / TCP(sport=5000, dport=80, flags="S"),
        IP(src=b, dst=a) / TCP(sport=80, dport=5000, flags="SA"),
        IP(src=a, dst=b) / TCP(sport=5000, dport=80, flags="PA") / b"GET / HTTP/1.1\r\n\r\n",
        IP(src=b, dst=a) / TCP(sport=80, dport=5000, flags="PA") / (b"x" * 500),
        IP(src=a, dst=b) / TCP(sport=5000, dport=80, flags="FA"),
        IP(src=b, dst=a) / TCP(sport=80, dport=5000, flags="FA"),
    ]
    done = []
    for i, p in enumerate(seq):
        done += ft.add_packet(pkt(p, t + i * 0.01))
    assert len(done) == 1
    rec = done[0]
    assert rec["flag"] == "SF" and rec["service"] == "http"
    assert rec["src_bytes"] == 18 and rec["dst_bytes"] == 500
    assert all(f in rec for f in TRAFFIC_FEATURES)


def test_rejected_and_half_open_flags():
    ft = FlowTracker()
    ft.add_packet(pkt(IP(src="1.1.1.1", dst="2.2.2.2") / TCP(sport=1, dport=23, flags="S"), 1.0))
    rej = ft.add_packet(pkt(IP(src="2.2.2.2", dst="1.1.1.1") / TCP(sport=23, dport=1, flags="RA"), 1.001))
    assert rej[0]["flag"] == "REJ"

    ft.add_packet(pkt(IP(src="1.1.1.1", dst="2.2.2.2") / TCP(sport=9, dport=80, flags="S"), 2.0))
    half_open = ft.flush()
    assert half_open[0]["flag"] == "S0"


def test_time_window_counts():
    ft = FlowTracker()
    recs = []
    for i in range(10):
        ft.add_packet(pkt(IP(src="9.9.9.9", dst="2.2.2.2") / TCP(sport=40000 + i, dport=80, flags="S"), 10 + i * 0.01))
    recs = ft.flush()
    assert recs[-1]["count"] == 10
    assert recs[-1]["serror_rate"] == 1.0
    assert recs[-1]["same_srv_rate"] == 1.0


def test_udp_dns_service():
    ft = FlowTracker()
    ft.add_packet(pkt(IP(src="1.1.1.1", dst="8.8.8.8") / UDP(sport=5353, dport=53), 1.0))
    assert ft.flush()[0]["service"] == "domain_u"


MODEL = ROOT / "models" / "nids_traffic.joblib"


@pytest.mark.skipif(not MODEL.exists(), reason="model not trained")
def test_detector_flags_syn_flood_not_normal_web():
    from src.detector import Detector

    det = Detector(alerts_path=None)
    t = 1000.0
    for i in range(300):  # SYN flood
        det.tracker.add_packet(pkt(IP(src="6.6.6.6", dst="10.0.0.5") / TCP(sport=1024 + i, dport=80, flags="S"), t + i * 0.002))
    flood = det.classify(det.tracker.flush())
    assert sum(r["prediction"] != "normal" for r in flood) / len(flood) > 0.9
