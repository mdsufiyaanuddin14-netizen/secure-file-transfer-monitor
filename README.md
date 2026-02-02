# 🔒 Secure File Transfer Monitoring System

A Python-based blue team tool for real-time file system monitoring, integrity verification, and unauthorized transfer detection.

![Python](https://img.shields.io/badge/Python-3.10%2B-blue?logo=python)
![License](https://img.shields.io/badge/License-MIT-green)
![CI](https://github.com/your-username/secure-file-transfer-monitor/actions/workflows/ci.yml/badge.svg)

---

## 📌 Overview

This project provides defensive monitoring for file transfers across a system or network. It detects:

- **Unauthorized file movement** (USB, network shares, cloud sync folders)
- **Sensitive file access** based on extension, keyword, and directory rules
- **Integrity violations** via SHA-256 / MD5 hash comparison
- **Suspicious deletions and modifications**

All events are logged in structured JSON-lines format, with alerts and a final audit report.

---

## 🗂️ Project Structure

```
secure-file-transfer-monitor/
├── main.py                   # CLI entry point
├── requirements.txt
├── .gitignore
├── src/
│   ├── __init__.py
│   ├── monitor.py            # Watchdog-based filesystem event handler
│   ├── integrity.py          # SHA256/MD5 hashing and baseline comparison
│   ├── classifier.py         # Sensitive file classification rules
│   ├── alert.py              # Alert generation and severity rating
│   ├── logger.py             # Structured JSON-lines event logging
│   └── report.py             # Text and JSON audit report generation
├── tests/
│   ├── test_integrity.py
│   └── test_classifier.py
├── logs/                     # Auto-created; gitignored
└── reports/                  # Auto-created; gitignored
```

---

## ⚙️ Installation

```bash
git clone https://github.com/your-username/secure-file-transfer-monitor.git
cd secure-file-transfer-monitor
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
```

---

## 🚀 Usage

### 1. Real-Time Monitoring

```bash
python main.py monitor \
  --path /data \
  --sensitive-dirs /data/confidential /data/keys
```

Press `Ctrl+C` to stop. Events are written to `logs/events.jsonl`, alerts to `logs/alerts.log`.

### 2. Build an Integrity Baseline

```bash
python main.py baseline --path /data/confidential --output baseline.json
```

### 3. Compare Against Baseline (Detect Tampering)

```bash
python main.py compare --path /data/confidential --baseline baseline.json
```

Output example:
```
[MODIFIED] /data/confidential/report.pdf
  expected : a3f1...
  current  : 9b2d...
```

### 4. Generate Audit Report

```bash
# Human-readable
python main.py report --format text

# Machine-readable
python main.py report --format json
```

Reports are saved to `reports/`.

---

## 🧪 Running Tests

```bash
pytest tests/ -v
```

---

## 🔍 Sensitive File Classification

Files are flagged as sensitive if they match **any** of:

| Rule | Examples |
|------|---------|
| **Extension** | `.pem`, `.key`, `.db`, `.sql`, `.env`, `.bak`, `.csv` |
| **Filename keyword** | `password`, `credential`, `secret`, `token`, `backup` |
| **Sensitive directory** | Any path configured via `--sensitive-dirs` |

---

## 🚨 Alert Severity Levels

| Severity | Trigger |
|----------|---------|
| `CRITICAL` | Sensitive file sent to USB / network share / cloud |
| `HIGH` | Sensitive file deleted or moved |
| `MEDIUM` | Sensitive file modified (possible tampering) |
| `LOW` | Sensitive file created |

---

## 🛡️ Blue Team Use Cases

- **Insider threat detection** — flag employees copying sensitive data
- **DLP (Data Loss Prevention)** — monitor outbound transfers
- **Incident response** — review `events.jsonl` for forensic timeline
- **Integrity assurance** — detect malware-modified files via baseline comparison
- **SOC auditing** — generate reports for compliance review

---

## 📋 Output Files

| File | Description |
|------|-------------|
| `logs/events.jsonl` | All file system events (JSON-lines) |
| `logs/alerts.log` | Policy violation alerts |
| `reports/audit_report.txt` | Human-readable summary |
| `reports/audit_report.json` | Machine-readable summary |
| `baseline.json` | Hash baseline snapshot |

---

## 📄 License

MIT — see [LICENSE](LICENSE) for details.
