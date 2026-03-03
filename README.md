# 🔒 Secure Local AI Auditor

> **Automated Security Vulnerability Analysis — 100% Offline, Powered by Local LLM (Ollama)**

---

## Overview

**Secure Local AI Auditor** is a professional desktop application that:

1. Accepts a **ZIP archive** containing XML and/or JSON vulnerability report files
2. Extracts and filters **High** and **Critical** severity findings
3. Sends findings to a **local Ollama LLM** (no internet, no cloud)
4. Generates a polished **PDF audit report** with Executive Summary, Scoring Table, Detailed Findings, and Recommendations

All processing happens locally on your machine. No data leaves your system.

---

## Project Structure

```
SecureLocalAIAuditor/
├── app.py               # Tkinter GUI — main entry point
├── parser.py            # ZIP extraction + XML/JSON vulnerability parsing
├── llm_engine.py        # Prompt engineering + Ollama subprocess runner
├── report_generator.py  # ReportLab PDF generation
├── utils.py             # Shared helpers and logging setup
├── requirements.txt     # Python dependencies
└── README.md
```

---

## Architecture

```
[Upload ZIP] ──► parser.py ──► llm_engine.py ──► report_generator.py ──► [PDF Report]
                  │                 │                     │
             Extracts &        Builds prompt         Renders
             filters           + runs Ollama         ReportLab PDF
             High/Critical     locally
             findings
```

**Separation of Concerns:**
| Module | Responsibility |
|---|---|
| `app.py` | Presentation layer only — UI, threading, user feedback |
| `parser.py` | Data extraction and normalisation — no AI, no UI |
| `llm_engine.py` | Prompt engineering and LLM subprocess — no parsing, no PDF |
| `report_generator.py` | PDF rendering only — no parsing, no AI |
| `utils.py` | Shared helpers — logging, file validation |

---

## Requirements

### Python
Python 3.10+ (uses `match` syntax and `list[dict]` type hints)

### Python packages
```bash
pip install -r requirements.txt
```

### Ollama (local LLM runtime)
1. Download from **https://ollama.com**
2. Install and start the daemon
3. Pull the default model:
```bash
ollama pull llama3
```

---

## Usage

```bash
python app.py
```

1. Click **📂 Upload ZIP File** — select your vulnerability report archive
2. (Optional) Click **💾 Choose Output Path** — pick where to save the PDF
3. Click **▶ Generate Report** — the pipeline runs in the background
4. Monitor progress via the **Pipeline Tracker** and **Audit Log**
5. Click **📄 Open Report** when complete

---

## Supported Input Formats

### XML (Common schemas supported)
- Nessus (`.nessus`)
- OpenVAS
- OWASP ZAP
- Burp Suite
- Generic `<vulnerability>`, `<issue>`, `<finding>` tags

### JSON
- Root-level list of vulnerability objects
- Root dict with `vulnerabilities`, `findings`, `issues`, `results` keys
- Common fields: `name`, `severity`, `description`, `evidence`, `cvss_score`

### Severity Filtering
Only **High** and **Critical** findings are included in the report.

---

## PDF Report Layout

| Section | Content |
|---|---|
| Title Page | Cover with metadata, report ID, confidentiality notice |
| Section 1 | Executive Summary (non-technical, C-suite audience) |
| Section 2 | Technical Scoring Table (CVSS scores, risk weights) |
| Section 3 | Detailed Findings (per-finding structured breakdown) |
| Section 4 | Recommendations (prioritised, Quick-Win vs Long-Term) |

---

## Security Design

- **No network calls** — Ollama runs as a local subprocess via `subprocess.run()`
- **No shell injection** — binary resolved via `shutil.which()`, `shell=False` enforced
- **Zip-slip protection** — all ZIP member paths are validated before extraction
- **Thread-safe UI** — all worker→GUI updates go through `root.after()`

---

## License

MIT License — free to use, modify, and distribute.
