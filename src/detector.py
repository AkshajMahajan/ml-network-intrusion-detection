"""
Real-time / offline intrusion detection with Scapy + the trained traffic model.

Examples:
    # analyse a capture file (no admin rights needed)
    python -m src.detector --pcap samples/demo_traffic.pcap

    # sniff live traffic (needs sudo / Administrator + Npcap on Windows)
    sudo python -m src.detector --iface eth0

Alerts are printed and appended to alerts.jsonl, which the dashboard reads.
"""
from __future__ import annotations

import argparse
import json
from datetime import datetime
from pathlib import Path

import joblib
import pandas as pd

from src.flow_features import FlowTracker

ROOT = Path(__file__).resolve().parent.parent
MODEL_PATH = ROOT / "models" / "nids_traffic.joblib"
ALERTS_PATH = ROOT / "alerts.jsonl"

COLORS = {"normal": "\033[92m", "DoS": "\033[91m", "Probe": "\033[93m", "R2L": "\033[95m", "U2R": "\033[95m"}
RESET = "\033[0m"


class Detector:
    def __init__(self, model_path: Path = MODEL_PATH, threshold: float = 0.6,
                 alerts_path: Path | None = ALERTS_PATH, quiet_normal: bool = True):
        bundle = joblib.load(model_path)
        self.pipeline = bundle["pipeline"]
        self.encoder = bundle["label_encoder"]
        self.features = bundle["features"]
        self.threshold = threshold
        self.alerts_path = alerts_path
        self.quiet_normal = quiet_normal
        self.tracker = FlowTracker()
        self.stats = {c: 0 for c in self.encoder.classes_}

    def classify(self, records: list[dict]) -> list[dict]:
        if not records:
            return []
        X = pd.DataFrame(records)[self.features]
        proba = self.pipeline.predict_proba(X)
        out = []
        for rec, p in zip(records, proba):
            idx = int(p.argmax())
            label, conf = self.encoder.classes_[idx], float(p[idx])
            # Only raise an alert when the model is confident; otherwise treat as normal
            if label != "normal" and conf < self.threshold:
                label = "normal"
            self.stats[label] += 1
            out.append({
                "time": datetime.fromtimestamp(rec["_time"]).isoformat(timespec="seconds"),
                "src": f'{rec["_src"]}:{rec["_sport"]}', "dst": f'{rec["_dst"]}:{rec["_dport"]}',
                "protocol": rec["protocol_type"], "service": rec["service"], "flag": rec["flag"],
                "prediction": label, "confidence": round(conf, 3),
            })
        return out

    def handle(self, results: list[dict]) -> None:
        for r in results:
            if r["prediction"] == "normal" and self.quiet_normal:
                continue
            c = COLORS.get(r["prediction"], "")
            print(f'{c}[{r["prediction"]:>6}] {r["confidence"]:.2f}{RESET}  {r["time"]}  '
                  f'{r["protocol"]:<4} {r["src"]:>21} -> {r["dst"]:<21} {r["service"]:<9} {r["flag"]}')
            if self.alerts_path and r["prediction"] != "normal":
                with self.alerts_path.open("a") as fh:
                    fh.write(json.dumps(r) + "\n")

    def process_packet(self, pkt) -> None:
        self.handle(self.classify(self.tracker.add_packet(pkt)))

    def finish(self) -> None:
        self.handle(self.classify(self.tracker.flush()))
        total = sum(self.stats.values())
        print("\n=== Summary ===")
        for k, v in sorted(self.stats.items(), key=lambda kv: -kv[1]):
            print(f"  {k:<7} {v:>6}  ({(v / total * 100 if total else 0):.1f}%)")


def main() -> None:
    from scapy.all import PcapReader, sniff

    ap = argparse.ArgumentParser(description="ML network intrusion detector")
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--pcap", help="read packets from a .pcap file")
    src.add_argument("--iface", help="sniff live on this interface (needs root/admin)")
    ap.add_argument("--threshold", type=float, default=0.6, help="min confidence to raise an alert")
    ap.add_argument("--show-normal", action="store_true", help="also print normal connections")
    ap.add_argument("--timeout", type=int, default=None, help="stop live capture after N seconds")
    args = ap.parse_args()

    det = Detector(threshold=args.threshold, quiet_normal=not args.show_normal)
    try:
        if args.pcap:
            with PcapReader(args.pcap) as reader:
                for pkt in reader:
                    det.process_packet(pkt)
        else:
            print(f"Sniffing on {args.iface} … press Ctrl+C to stop")
            sniff(iface=args.iface, prn=det.process_packet, store=False, filter="ip", timeout=args.timeout)
    except KeyboardInterrupt:
        pass
    det.finish()


if __name__ == "__main__":
    main()
