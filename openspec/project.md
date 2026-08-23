# Project Context: NetAudit Pro v2.0

## Overview
**NetAudit Pro** is an open-source network traffic, vulnerability, and geolocation auditing tool developed with a strict **Zero-Dependencies** philosophy (using only the Python standard library). It provides port scanning, banner grabbing, CVE / vulnerability signature matching, OSINT IP geolocation, scan diffing via SQLite, and sanitized reporting (HTML, JSON, TXT).

## Tech Stack
- **Language**: Python 3.8+ (Running on Python 3.13.12)
- **Standard Library Modules**:
  - `socket`: Raw TCP socket connections and banner extraction.
  - `concurrent.futures.ThreadPoolExecutor`: Multi-threaded asynchronous port scanning.
  - `sqlite3`: Local audit history storage and scan differential tracking.
  - `urllib.request` / `urllib.error`: IP-API OSINT geolocation retrieval.
  - `tkinter` / `tkinter.ttk`: Desktop Graphical User Interface.
  - `html` / `json`: Sanitized report formatting and XSS prevention.
- **Packaging**: PyInstaller standalone binaries (`dist/`).

## Architecture & Directory Structure
The codebase follows a modular design pattern:
- **`core/`**: Core network and analysis engine
  - [`scanner.py`](file:///home/fernandojosesilvatrejo/Downloads/NetAuditPro/netaudit/core/scanner.py): TCP port scanner using fast connection timeouts and connection reuse for banner grabbing.
  - [`banner.py`](file:///home/fernandojosesilvatrejo/Downloads/NetAuditPro/netaudit/core/banner.py): Banner extraction with protocol-specific probing (HTTP, FTP, SMTP, SSH, etc.).
  - [`vuln_db.py`](file:///home/fernandojosesilvatrejo/Downloads/NetAuditPro/netaudit/core/vuln_db.py): Known service port mapping, high-risk port tagging, and CVE/signature database.
  - [`geo.py`](file:///home/fernandojosesilvatrejo/Downloads/NetAuditPro/netaudit/core/geo.py): OSINT public IP geolocation via `ip-api.com`.
  - [`reporter.py`](file:///home/fernandojosesilvatrejo/Downloads/NetAuditPro/netaudit/core/reporter.py): Report generator for HTML (XSS sanitized), JSON, and TXT.
- **`gui/`**: Graphical User Interface
  - [`main_window.py`](file:///home/fernandojosesilvatrejo/Downloads/NetAuditPro/netaudit/gui/main_window.py): Main Tkinter window controller, worker threads, and event handling.
  - [`widgets.py`](file:///home/fernandojosesilvatrejo/Downloads/NetAuditPro/netaudit/gui/widgets.py): Custom Tkinter visual components (tables, meters, logs).
  - [`themes.py`](file:///home/fernandojosesilvatrejo/Downloads/NetAuditPro/netaudit/gui/themes.py): Dark/Light theme palettes and styling constants.
- **`db/`**: Persistence
  - [`history.py`](file:///home/fernandojosesilvatrejo/Downloads/NetAuditPro/netaudit/db/history.py): SQLite schema management, audit logging, and scan diff calculation.
- **`main.py`**: Application bootstrap entrypoint.

## Development & Engineering Conventions
1. **Zero-Dependencies Policy**: Do not introduce third-party package dependencies (no `requests`, `scapy`, `PyQt`, etc.) unless explicitly authorized. All features must rely exclusively on Python standard library modules.
2. **Type Annotations**: Use Python standard `typing` annotations (`Optional`, `Dict`, `List`, `Any`, `Tuple`) on all public function signatures.
3. **Security & Sanitization**: Always escape external or untrusted data (banners, hostnames, IPs) using `html.escape` when generating HTML output to prevent XSS.
4. **Thread Safety**: Network I/O and database operations must run in background threads or thread pools to keep Tkinter's `mainloop` responsive. Tkinter UI calls must be scheduled back to the main thread via `root.after()`.
5. **Resource Management**: Sockets and database cursors/connections must always be safely closed in `finally` blocks or `with` context managers.

## Testing & Quality Assurance
- **Framework**: Python Standard Library `unittest`
- **Test Runner Command**: `python3 -m unittest discover -s tests -p "test_*.py"`
- **Strict TDD**: Enabled (`strict_tdd: true`)
- **Layers**:
  - Unit Tests: ✅ Core logic (`core.scanner`, `core.vuln_db`, `core.geo`, `core.reporter`, `db.history`)
  - Integration Tests: ✅ SQLite schema & diffing, mock network streams
  - E2E Tests: ❌ (Manual GUI verification)
