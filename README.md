# 🛡️ NetAudit Pro

[![Python](https://img.shields.io/badge/Python-3.8%2B%20%7C%203.13-3776AB?style=flat&logo=python&logoColor=white)](https://www.python.org/)
[![Zero-Dependencies](https://img.shields.io/badge/Dependencies-Zero%20(Pure%20StdLib)-brightgreen?style=flat)](https://docs.python.org/3/library/)
[![Testing](https://img.shields.io/badge/Tests-TDD%20%2F%20Unittest-blue?style=flat&logo=pytest&logoColor=white)](tests/)
[![Security](https://img.shields.io/badge/Security-XSS--Safe%20%26%20Defensive-red?style=flat)](#-security--defensive-design)
[![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20Windows%20%7C%20macOS-lightgrey?style=flat)](#-quickstart)

> **Lightweight, multi-threaded network security auditing, banner grabbing, and vulnerability assessment desktop application built strictly on the Python Standard Library.**

---

## 📌 Executive Summary

**NetAudit Pro** is an open-source auditing tool engineered for infrastructure engineers, security auditors, and system administrators. Adhering to a strict **Zero-Dependencies** philosophy, it operates without third-party packages (no `pip install` required) by leveraging pure Python standard library capabilities for TCP socket handshakes, multi-threaded worker pools, relational SQLite state tracking, and sanitized HTML/JSON report synthesis.

---

## 🚀 Key Architectural Highlights

* **Pure TCP Handshake Scanning (`core/scanner.py`):** Uses non-blocking socket handshakes (`connect_ex`) to sweep ports rapidly with sub-second timeouts and connection recycling.
* **Socket Recycling & Banner Grabbing (`core/banner.py`):** Reuses the established 3-way handshake socket for immediate banner extraction, avoiding redundant recon traffic and reducing IDS/IPS footprint.
* **Smart Protocol Probing:** Passively listens for protocol greetings (FTP, SSH, SMTP) and falls back to proactive HTTP `HEAD / HTTP/1.1\r\n\r\n` probes for silent web services.
* **CVE & Risk Assessment Engine (`core/vuln_db.py`):** Evaluates service banners and port heuristics against an embedded knowledge base of known vulnerabilities, zero-days, backdoors, and outdated software versions.
* **OSINT Geolocation with RFC 1918 Bypass (`core/geo.py`):** Enriches public target IPs with `ip-api.com` intelligence while instantly filtering out private and loopback subnets (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `127.0.0.1`) via `ipaddress`.
* **Stateful Audit Drift Detection (`db/history.py`):** SQLite persistence engine that performs set differences across historical scans to pinpoint newly opened (`↑`) or closed (`↓`) ports.
* **Defensive Reporting Engine (`core/reporter.py`):** Generates structured TXT, JSON, and cyber-themed HTML audit reports with strict `html.escape` sanitization to prevent Stored XSS from malicious service banners.
* **Thread-Safe Tkinter GUI (`gui/`):** Multi-threaded asynchronous scanning using `ThreadPoolExecutor(max_workers=150)` with UI thread marshalling via `root.after()` to ensure zero UI freezes.

---

## 🏗️ Architecture & Component Flow

```mermaid
graph TD
    UI[🖥️ Tkinter GUI Controller\n<i>gui/main_window.py</i>] -->|Dispatches Scan Thread| POOL[⚡ ThreadPoolExecutor - 150 Workers]
    
    subgraph Core Engine [Core Network & Analysis Layer]
        POOL -->|TCP 3-Way Handshake| SCAN[🔌 Socket Scanner\n<i>core/scanner.py</i>]
        SCAN -->|Recycled Socket| BANNER[🏷️ Banner Grabber & HTTP Probe\n<i>core/banner.py</i>]
        BANNER -->|Banner & Port Data| VULN[⚠️ CVE & Vuln Matcher\n<i>core/vuln_db.py</i>]
        POOL -->|Target IP| GEO[🌍 OSINT Geo & RFC 1918 Filter\n<i>core/geo.py</i>]
    end
    
    subgraph Persistence & Reporting [Data Layer]
        VULN --> DB[(💾 SQLite Database\n<i>db/history.py</i>)]
        GEO --> DB
        DB -->|Diff Engine: New vs Closed Ports| DIFF[📊 Historical Audit Drift]
        VULN --> REP[📑 XSS-Safe Multi-Format Reporter\n<i>core/reporter.py</i>]
        GEO --> REP
    end

    REP --> OUT[📄 HTML / JSON / TXT Reports]
    DIFF --> UI
    SCAN -->|Progress via root.after| UI
```

---

## 📁 Repository Structure

```text
netaudit/
├── core/                   # Core networking, analysis, and reporting engines
│   ├── banner.py           # Passive/active banner grabbing and HTTP probing
│   ├── geo.py              # OSINT IP geolocation with private IP filtering
│   ├── reporter.py         # Multi-format report synthesis with HTML escaping
│   ├── scanner.py          # Multi-threaded TCP socket scanning engine
│   └── vuln_db.py          # CVE heuristics, known vulnerabilities, and risk scoring
├── db/                     # Relational persistence & differential audit engine
│   └── history.py          # SQLite schema, scan history, and port diffing
├── gui/                    # Presentation layer (Tkinter)
│   ├── main_window.py      # Main application window, worker threads, and event loops
│   ├── themes.py           # Cyber-themed palette and color styling
│   └── widgets.py          # Reusable stat cards and custom UI elements
├── tests/                  # Automated unit test suite (Strict TDD)
│   ├── __init__.py
│   └── test_geo.py         # RFC 1918, loopback, and OSINT resolution unit tests
├── main.py                 # Application bootstrap entry point
├── README.md               # Documentation and technical specifications
└── .gitignore              # Bytecode, cache, and artifact exclusions
```

---

## ⚡ Quickstart

### Prerequisites
* **Python 3.8+** (Tested on Python 3.13)
* No external pip packages required.

### Running the Application

```bash
# Clone the repository
git clone https://github.com/Jvske-max/NetAuditPro.git
cd NetAuditPro

# Launch NetAudit Pro
python3 main.py
```

---

## 🧪 Automated Testing (TDD)

The project follows a **Strict Test-Driven Development (TDD)** methodology using the standard Python `unittest` framework.

Execute the test suite with:

```bash
python3 -m unittest discover -s tests -p "test_*.py" -v
```

---

## 🔒 Security & Defensive Design

1. **Stored XSS Mitigation:** Banner grabs from untrusted external systems are treated as tainted input. `core/reporter.py` uses `html.escape()` before rendering HTML report tables.
2. **Resource Throttling & Fast Timeouts:** Connection attempts use explicit 0.5s timeouts and 3.0s API timeouts to prevent socket exhaustion and hangs.
3. **Database Integrity:** Transactions in `db/history.py` utilize scoped context managers to maintain atomic database states and prevent thread collisions.

---

## 📜 License

Distributed under the **MIT License**. See `LICENSE` for more information.
