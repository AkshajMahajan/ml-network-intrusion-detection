"""
Streamlit dashboard for the ML Network Intrusion Detection System.

Run:
    streamlit run dashboard.py
"""
from __future__ import annotations

import json
import tempfile
from pathlib import Path

import pandas as pd
import streamlit as st

from src.dataset import COLUMNS

ROOT = Path(__file__).parent
MODELS = ROOT / "models"
ALERTS = ROOT / "alerts.jsonl"
COLOR = {"DoS": "#ef4444", "Probe": "#f59e0b", "R2L": "#a855f7", "U2R": "#ec4899", "normal": "#22c55e"}

st.set_page_config(page_title="ML Network IDS", page_icon="🛡️", layout="wide")
st.title("🛡️ ML Network Intrusion Detection System")
st.caption("XGBoost / Random Forest models trained on NSL-KDD · live detection with Scapy")

tab_live, tab_pcap, tab_csv, tab_model = st.tabs(
    ["🚨 Alerts", "📦 Analyze a PCAP", "📄 Classify KDD records", "📊 Model performance"])


def show_results(df: pd.DataFrame) -> None:
    if df.empty:
        st.info("Nothing to show yet.")
        return
    counts = df["prediction"].value_counts()
    cols = st.columns(len(counts) + 1)
    cols[0].metric("Connections", len(df))
    for col, (label, n) in zip(cols[1:], counts.items()):
        col.metric(label, int(n))

    left, right = st.columns(2)
    with left:
        st.subheader("Prediction breakdown")
        st.bar_chart(counts)
    with right:
        attacks = df[df["prediction"] != "normal"]
        if not attacks.empty and "src" in attacks:
            st.subheader("Top attacking sources")
            st.bar_chart(attacks["src"].str.split(":").str[0].value_counts().head(10))
    st.subheader("Details")
    st.dataframe(df, use_container_width=True, hide_index=True)


# --- Alerts written by src/detector.py ---
with tab_live:
    st.write("Alerts written by `python -m src.detector` (live sniffing or a pcap). Refresh to update.")
    if ALERTS.exists() and ALERTS.stat().st_size:
        rows = [json.loads(l) for l in ALERTS.read_text().splitlines() if l.strip()]
        show_results(pd.DataFrame(rows).iloc[::-1])
        if st.button("Clear alerts"):
            ALERTS.unlink()
            st.rerun()
    else:
        st.info("No alerts yet. Try: `python -m src.detector --pcap samples/demo_traffic.pcap`")

# --- Upload a pcap ---
with tab_pcap:
    up = st.file_uploader("Upload a .pcap / .pcapng file", type=["pcap", "pcapng", "cap"])
    thr = st.slider("Alert confidence threshold", 0.5, 0.99, 0.6, 0.01)
    if up and st.button("Analyze capture", type="primary"):
        from scapy.all import PcapReader
        from src.detector import Detector

        with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as tmp:
            tmp.write(up.read())
        det = Detector(threshold=thr, alerts_path=None)
        results = []
        with st.spinner("Rebuilding connections and classifying…"), PcapReader(tmp.name) as reader:
            for pkt in reader:
                results += det.classify(det.tracker.add_packet(pkt))
            results += det.classify(det.tracker.flush())
        Path(tmp.name).unlink(missing_ok=True)
        show_results(pd.DataFrame(results))

# --- Upload KDD-format CSV ---
with tab_csv:
    st.write("Upload records in NSL-KDD format (41 feature columns, optional label columns, no header) "
             "— e.g. `data/KDDTest+.txt` — to classify them with the full 41-feature model.")
    up_csv = st.file_uploader("KDD-format file", type=["txt", "csv"], key="csv")
    if up_csv:
        import joblib

        raw = pd.read_csv(up_csv, header=None)
        raw.columns = COLUMNS[: raw.shape[1]]
        bundle = joblib.load(MODELS / "nids_full.joblib")
        pred = bundle["label_encoder"].inverse_transform(bundle["pipeline"].predict(raw[bundle["features"]]))
        out = raw[["protocol_type", "service", "flag", "src_bytes", "dst_bytes"]].copy()
        out["prediction"] = pred
        if "label" in raw:
            from src.dataset import ATTACK_CATEGORY
            out["actual"] = raw["label"].map(ATTACK_CATEGORY).fillna("R2L")
            st.metric("Accuracy on this file", f'{(out["actual"] == out["prediction"]).mean():.1%}')
        show_results(out.head(5000))

# --- Model metrics ---
with tab_model:
    metrics_path = MODELS / "metrics.json"
    if not metrics_path.exists():
        st.warning("Train the models first: `python -m src.train`")
    else:
        metrics = json.loads(metrics_path.read_text())
        for variant, info in metrics.items():
            st.subheader(f"{variant.title()} model — best: {info['best_algorithm']}")
            st.dataframe(pd.DataFrame(info["results"]).T, use_container_width=True)
            c1, c2 = st.columns(2)
            for col, img in ((c1, f"confusion_matrix_{variant}.png"), (c2, f"feature_importance_{variant}.png")):
                if (MODELS / img).exists():
                    col.image(str(MODELS / img))
            with st.expander("Classification report"):
                st.code(info["report"])
