# 🛡️ ML Network Intrusion Detection System (NIDS)

A machine-learning intrusion detection system that classifies network connections as **Normal, DoS, Probe, R2L or U2R**.
It is trained on the **NSL-KDD** benchmark and can analyse **live traffic or .pcap files** using a custom Scapy flow engine.
A **Streamlit dashboard** shows the alerts.

![dashboard](docs/dashboard_alerts.png)

## ✨ Features

- **Two trained models**
  - **Full model**: all 41 NSL-KDD features, for offline analysis of KDD-format records
  - **Traffic model**: only the 28 features that can be computed from packet headers, used for live detection
- **Model comparison**: Random Forest vs XGBoost, with class weighting for rare attacks (R2L, U2R)
- **Custom flow engine** (`src/flow_features.py`): rebuilds TCP/UDP/ICMP connections from raw packets, tracks TCP state (SF, S0, REJ, RSTO…), and computes KDD-style features over a 2-second window and over the last 100 connections
- **Live sniffing or pcap analysis** with colour-coded terminal alerts saved to `alerts.jsonl`
- **Streamlit dashboard**: alert feed, top attacking IPs, pcap upload, KDD file classification, confusion matrices and feature importance
- **Demo pcap generator**: produces normal web/DNS traffic, a port scan and a SYN flood, so you can test safely without attacking a real network
- **Unit tests** for the flow engine and the detector

## 📊 Results

Evaluated on the official **KDDTest+** set. This set is deliberately harder than the training data: it contains **17 attack types that never appear in training**, so most papers report 75–82% here.

| Model | Algorithm | 5-class accuracy | Attack-detection accuracy | Attack precision | Attack recall |
|---|---|---|---|---|---|
| Full (41 features) | **XGBoost** | **78.0%** | **79.3%** | 96.9% | 65.8% |
| Full (41 features) | Random Forest | 73.7% | 74.8% | 96.7% | 57.7% |
| Traffic (28 features) | **XGBoost** | 77.6% | 79.0% | 96.8% | 65.2% |
| Traffic (28 features) | Random Forest | 74.8% | 75.7% | 96.7% | 59.3% |

Per-class F1 (full model): DoS 0.90 · Probe 0.74 · Normal 0.80 · R2L 0.16 · U2R 0.11

**On the demo capture**, the live detector flagged **989 of 999 attack connections** (port scan + SYN flood) and raised **0 false alarms** on the normal web and DNS traffic.

<p float="left">
  <img src="models/confusion_matrix_full.png" width="48%">
  <img src="models/feature_importance_full.png" width="48%">
</p>

## 🧠 How it works

```
                 ┌──────────────── Scapy (live NIC or .pcap) ────────────────┐
packets ───────► │ FlowTracker: group into connections, track TCP handshake   │
                 │  → basic features (duration, service, flag, bytes…)        │
                 │  → time-based features (same host/service in last 2 s)     │
                 │  → host-based features (last 100 connections)              │
                 └──────────────────────────┬─────────────────────────────────┘
                                            ▼
                      OneHotEncoder + StandardScaler → XGBoost
                                            ▼
                 Normal / DoS / Probe / R2L / U2R + confidence → alerts.jsonl → dashboard
```

**Attack categories**

| Class | Meaning | Examples |
|---|---|---|
| DoS | Denial of Service | SYN flood (neptune), smurf, teardrop |
| Probe | Scanning / reconnaissance | nmap, portsweep, ipsweep, satan |
| R2L | Remote to Local (unauthorised remote access) | guess_passwd, ftp_write, warezmaster |
| U2R | User to Root (privilege escalation) | buffer_overflow, rootkit |

## 🚀 Quick start

```bash
git clone https://github.com/AkshajMahajan/ml-network-intrusion-detection.git
cd ml-network-intrusion-detection
python -m venv venv
source venv/bin/activate          # Windows: venv\Scripts\activate
pip install -r requirements.txt
```

The trained models ship in `models/`, so you can start detecting right away:

```bash
# 1. Analyse the demo capture (port scan + SYN flood hidden in normal traffic)
python -m src.detector --pcap samples/demo_traffic.pcap

# 2. Open the dashboard
streamlit run dashboard.py
```

### Live capture

```bash
# Linux / macOS (needs root for raw sockets)
sudo python -m src.detector --iface eth0 --timeout 120

# Windows: install Npcap (https://npcap.com), run the terminal as Administrator
python -m src.detector --iface "Wi-Fi"
```

Options: `--threshold 0.8` raises fewer, higher-confidence alerts · `--show-normal` also prints benign connections.

> ⚠️ Only capture traffic on networks you own or have permission to monitor.

### Retrain from scratch

```bash
python scripts/download_data.py    # downloads NSL-KDD into data/
python -m src.train                # trains both models (~2 min on a laptop)
python scripts/make_demo_pcap.py   # regenerates samples/demo_traffic.pcap
pytest -q
```

## 📁 Project structure

```
ml-network-intrusion-detection/
├── dashboard.py              # Streamlit dashboard
├── src/
│   ├── dataset.py            # NSL-KDD loading, attack→category mapping, preprocessing
│   ├── train.py              # trains + compares RF and XGBoost, saves models and plots
│   ├── flow_features.py      # packet → connection → KDD feature engine
│   └── detector.py           # live / pcap detection CLI
├── scripts/
│   ├── download_data.py
│   └── make_demo_pcap.py
├── models/                   # trained models, metrics.json, plots
├── samples/demo_traffic.pcap
├── docs/                     # screenshots
└── tests/
```

## ⚠️ Limitations and future work

- **R2L and U2R are hard to detect.** They are rare in the training data, they hide in the payload, and many test-set variants are unseen. A payload-aware model or anomaly detection (autoencoder / Isolation Forest) would help.
- NSL-KDD is from 1999-era traffic. Next step: retrain on a modern dataset such as **CIC-IDS2017** or **UNSW-NB15**.
- The live engine approximates the original KDD feature extraction, so its features are close to the training data but not identical.
- Ideas: SHAP explanations per alert, email/Slack notifications, a Docker image, or export to a SIEM (e.g. Elastic).

## 🛠️ Tech stack

Python · scikit-learn · XGBoost · pandas · Scapy · Streamlit · matplotlib · pytest

## 📚 Dataset

NSL-KDD, Canadian Institute for Cybersecurity, University of New Brunswick: Tavallaee et al., *A Detailed Analysis of the KDD CUP 99 Data Set*, 2009.

## 📄 License

MIT. See [LICENSE](LICENSE).
