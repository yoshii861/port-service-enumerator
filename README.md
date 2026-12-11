# Web-Based Port and Service Enumeration Application for Educational Ethical Penetration Testing

![Python](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white) ![Flask](https://img.shields.io/badge/Flask-3.1-000000?logo=flask) ![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16-4169E1?logo=postgresql&logoColor=white) ![Licence: MIT](https://img.shields.io/badge/Licence-MIT-green) ![Use: isolated labs only](https://img.shields.io/badge/Use-isolated%20labs%20only-red)

**An accessible, web-based port and service enumeration application for educational ethical penetration testing.**

Web-Based Port and Service Enumeration Application for Educational Ethical Penetration Testing is a Flask web application that performs concurrent TCP port scanning, service and banner identification, and rule-based vulnerability risk inference against hosts inside an isolated laboratory network. It is designed as a teaching tool: it pairs practical reconnaissance features with an accessible, role-based interface, an auditable record of activity, and safety controls that keep scanning confined to private address ranges.

Version: **5.2.2** · Author: **Dean John Roach** · Module: **TM470 (The Open University)**

---

## ⚠️ Intended use — read first

Web-Based Port and Service Enumeration Application for Educational Ethical Penetration Testing is built **exclusively for educational use inside a closed, isolated sandbox** (for example, a local VMware virtual machine with no internet or external network access). It is **not hardened for production** and **must never** be deployed on internet-facing, production, shared, or cloud environments, or used against systems you do not own or have explicit permission to test.

In the UK, scanning or accessing systems without permission can be an offence under the **Computer Misuse Act 1990**.

Full terms are documented in [`SECURITY.md`](SECURITY.md) and [`RISK_ACCEPTANCE.md`](RISK_ACCEPTANCE.md). By running this software you accept the responsibilities set out there.

---

## Features

- **Concurrent port scanner** — a `ThreadPoolExecutor`-based scanner for fast enumeration across a target's ports.
- **Service & banner identification** — banner grabbing and service-version detection to fingerprint what is running behind each open port.
- **Risk inference engine** — a four-tier (Low / Medium / High / Critical) rule-based risk assessment informed by the CVSS v3.1 model.
- **Port-to-service knowledge base** — contextual reference information mapping ports to their common services.
- **OS fingerprinting** — heuristic operating-system inference from scan responses.
- **Role-based access control** — three roles (`user`, `CyberPro`, `admin`) with distinct capabilities.
- **Safety Interlock** — target validation that restricts scanning to RFC 1918 private address space only.
- **Account protection** — automatic account lockout after five failed login attempts, with administrator-driven unlock.
- **Scan analytics** — a "My Scan Statistics" page for every user, plus a cross-user analytics view restricted to `CyberPro` and `admin` roles.
- **Rich scan history** — filterable by operating system, risk level, username, and IP address.
- **Audit logging** — an administrator-only record of significant events.
- **Exports** — download scan results as PDF or JSON.

---

## Technology stack

| Layer | Technology |
|-------|-----------|
| Language | Python 3 |
| Web framework | Flask 3 |
| Database | PostgreSQL 16 (`psycopg2`) |
| Security | Flask-WTF (CSRF), Flask-Limiter (rate limiting), Werkzeug password hashing (scrypt) |
| Reporting | ReportLab (PDF generation) |
| Front end | Jinja2 templates, Bootstrap 5, Chart.js, Font Awesome, Akar Icons |
| Testing | pytest, pytest-html |
| Environment | Isolated VMware virtual machine |

---

## Project structure

```
.
├── run.py                     # Application entry point
├── requirements.txt           # Python dependencies
├── conftest.py                # pytest fixtures
├── .env                       # Environment configuration (not committed)
├── SECURITY.md                # Usage policy and accepted risks
├── RISK_ACCEPTANCE.md         # Documented risk acceptance
├── app/
│   ├── __init__.py            # Application factory, config, security headers
│   ├── routes/                # Blueprints: auth, scan, admin, settings, export
│   ├── db/                    # Database access: users, scans, audit, migrations
│   ├── scanners/              # Port scanning and probing (probes.py)
│   ├── services/              # Risk analysis, knowledge base, OS fingerprinting,
│   │                          #   service detection, PDF/JSON export
│   ├── templates/             # Jinja2 HTML templates
│   └── static/                # CSS, JavaScript, images
└── tests/                     # Unit, concurrency, integration and load tests
    └── evidence/              # Generated HTML test report
```

---

## Prerequisites

- Python 3.11 or newer
- PostgreSQL 16, running and reachable
- An isolated lab network or virtual machine to scan against
- `git` (optional, if cloning rather than unzipping)

---

## Installation

> Perform all steps inside your isolated lab environment.

**1. Obtain the source and enter the directory**

```bash
git clone https://github.com/yoshii861/port-service-enumerator.git
cd port-service-enumerator
```

**2. Create and activate a virtual environment**

```bash
python -m venv venv
# Windows
venv\Scripts\activate
# macOS / Linux
source venv/bin/activate
```

**3. Install dependencies**

```bash
pip install -r requirements.txt
# only needed to run the test suite:
pip install -r requirements-dev.txt
```

**4. Create the PostgreSQL database**

Create an empty database (for example `portscanner`) and a user that owns it. Web-Based Port and Service Enumeration Application for Educational Ethical Penetration Testing creates and migrates its own tables automatically on first run — `users`, `scans`, `scan_ports`, `scan_service_versions`, `scan_http_headers`, and `audit_logs` — so no manual schema import is required.

**5. Configure environment variables**

Create a `.env` file in the project root. A minimal example:

```ini
# --- Required ---
FLASK_SECRET_KEY=change-me-to-a-long-random-value

# --- Database ---
DB_HOST=localhost
DB_NAME=portscanner
DB_USER=portscanner_user
DB_PASS=your-db-password
DATABASE_URL=postgresql://portscanner_user:your-db-password@localhost/portscanner

# --- Default administrator (first run only) ---
DEFAULT_ADMIN_PASS=change-me

# --- Optional runtime settings (safe defaults shown) ---
FLASK_DEBUG=0            # 1 enables the debugger (local development only)
FLASK_HOST=127.0.0.1     # bind address; leave as loopback unless you need LAN access
FLASK_RUN_PORT=5555      # port to serve on
FLASK_SESSION_SECURE=0   # 1 sends the session cookie over HTTPS only (set in TLS deployments)

# --- Optional: PRTG version lookup (only for a PRTG server you own) ---
# PRTG_USERNAME=
# PRTG_PASSWORD=
```

The application will refuse to start if `FLASK_SECRET_KEY` is not set, or if `DB_PASS` is not set when `DATABASE_URL` is not used. Never commit real secrets; the values above are placeholders.

---

## Running the application

```bash
python run.py
```

By default the app serves on **http://127.0.0.1:5555** with the debugger disabled — the safe configuration. On first run a default administrator account is created using `DEFAULT_ADMIN_PASS`; log in and change it immediately.

To develop locally with the interactive debugger enabled, run:

```bash
FLASK_DEBUG=1 python run.py
```

---

## Configuration reference

| Variable | Required | Default | Purpose |
|----------|----------|---------|---------|
| `FLASK_SECRET_KEY` | Yes | — | Session signing key; app will not start without it |
| `DATABASE_URL` / `DB_*` | Yes | — | PostgreSQL connection details; `DB_PASS` has no default and is required unless `DATABASE_URL` is set |
| `DEFAULT_ADMIN_PASS` | Yes (first run) | — | Password for the auto-created admin account |
| `FLASK_DEBUG` | No | `0` | Enables the Werkzeug debugger — **local development only** |
| `FLASK_HOST` | No | `127.0.0.1` | Server bind address; loopback by default |
| `FLASK_RUN_PORT` | No | `5555` | Server port |
| `FLASK_SESSION_SECURE` | No | `0` | Marks the session cookie Secure (HTTPS-only) when enabled |
| `PRTG_USERNAME` / `PRTG_PASSWORD` | No | unset | Lets the scanner read the exact version from a PRTG Network Monitor API. **Only set these when scanning a PRTG server you own:** they are sent to any scanned host that identifies itself as PRTG, including over plain HTTP. Leave unset otherwise (the lookup is skipped). |

---

## Roles and access

| Role | Capabilities |
|------|--------------|
| `user` | Run scans, view and export **their own** scans, view personal statistics |
| `CyberPro` | All user capabilities, plus cross-user scan analytics |
| `admin` | Full access: user management, account unlock, audit logs, and all scans |

Access is enforced on the server for every protected route, not merely hidden in the interface.

---

## Testing

The project includes a pytest suite covering unit, concurrency, integration, and load testing.

```bash
# run the full suite
pytest -p no:warnings

# regenerate the HTML evidence report
pytest -p no:warnings --html=tests/evidence/MASTER_report.html --self-contained-html
```

The generated report is written to `tests/evidence/MASTER_report.html`. The copy in this repository is the evidence run from the project's isolated lab; the addresses in it are lab and example addresses from the test code.

Unit tests run on their own. The port-scanning, integration and load tests also need a PostgreSQL database (`DB_*` variables) and a lab target VM with ports 22 and 80 open: set `TARGET_IP` in `conftest.py` to its address.

---

## Security

Web-Based Port and Service Enumeration Application for Educational Ethical Penetration Testing implements CSRF protection, request rate limiting, scrypt password hashing, role-based access control with server-side enforcement, per-user session idle timeouts, and a set of HTTP security headers (including a Content-Security-Policy scoped to the application's content-delivery networks).

A full security assessment of the codebase was carried out against the OWASP Top Ten, and the identified issues — including an access-control (IDOR) flaw, a debug/exposure misconfiguration, and a stored cross-site scripting vector — were remediated and verified. The intended-use restrictions and the risks that are knowingly accepted for teaching purposes are documented in [`SECURITY.md`](SECURITY.md) and [`RISK_ACCEPTANCE.md`](RISK_ACCEPTANCE.md).

Because this is a scanning tool operating on a private network, it must only ever be run where every restriction in `SECURITY.md` holds.

---

## Credits & references

**Libraries** (installed with pip; none are bundled in this repository)

| Library | Used for | Licence |
|---------|----------|---------|
| [Flask](https://flask.palletsprojects.com/) | Web framework | BSD-3-Clause |
| [Flask-WTF](https://flask-wtf.readthedocs.io/) | Forms and CSRF protection | BSD-3-Clause |
| [Flask-Limiter](https://flask-limiter.readthedocs.io/) | Rate limiting | MIT |
| [python-dotenv](https://github.com/theskumar/python-dotenv) | Loading `.env` settings | BSD-3-Clause |
| [psycopg2](https://www.psycopg.org/) | PostgreSQL driver | LGPL-3.0 (with exceptions) |
| [ReportLab](https://www.reportlab.com/opensource/) | PDF scan reports | BSD |
| [Impacket](https://github.com/fortra/impacket) | SMB service and version probing | Apache-style (modified Apache 1.1) |
| [pytest](https://pytest.org/), [pytest-mock](https://github.com/pytest-dev/pytest-mock) | Test suite | MIT |
| [pytest-html](https://github.com/pytest-dev/pytest-html) | HTML test evidence report | MPL-2.0 |
| [psutil](https://github.com/giampaolo/psutil) | Resource measurements in load tests | BSD-3-Clause |

**Front-end assets** (loaded from public CDNs when the app runs)

| Asset | Licence |
|-------|---------|
| [Bootstrap 5.3.3](https://getbootstrap.com/) | MIT |
| [Chart.js](https://www.chartjs.org/) | MIT |
| [Font Awesome Free 6.5.1](https://fontawesome.com/) | Icons CC BY 4.0, fonts SIL OFL 1.1, code MIT |
| [Akar Icons](https://akaricons.com/) | MIT |

**Images:** the operating-system icons in scan results are Font Awesome Free icons (brand icons are trademarks of their owners and are used only to identify the operating system). The shield logo, `app/static/img/shield.png`, was made for this project.

**Standards and guidance referenced**

- Cyber Security Body of Knowledge (CyBOK) v1.1 — https://www.cybok.org/knowledgebase1_1/
- NCSC, CyBOK — https://www.ncsc.gov.uk/section/education-skills/cybok
- FIRST, Common Vulnerability Scoring System v3.1: Specification Document — https://www.first.org/cvss/v3.1/specification-document
- OWASP Top Ten — https://owasp.org/www-project-top-ten/
- IETF RFC 1918, Address Allocation for Private Internets — https://datatracker.ietf.org/doc/html/rfc1918
- W3C, Web Content Accessibility Guidelines (WCAG) — https://www.w3.org/WAI/standards-guidelines/wcag/

**AI assistance**

Parts of this project were developed with help from AI coding tools (Claude Code by Anthropic and Gemini by Google). All code was reviewed, tested and integrated by the author, who takes responsibility for it.

**Acknowledgements**

Thanks to my TM470 tutor for their guidance and support throughout the project.

---

## Academic context

Web-Based Port and Service Enumeration Application for Educational Ethical Penetration Testing is the practical outcome of a final-year computing project for **TM470** at **The Open University**, titled *The Design, Implementation, and Testing of a Prototype Accessible Web-Based Port and Service Enumeration Application for Educational Ethical Penetration Testing*. It is a prototype produced for assessment and learning rather than a supported product. The project was awarded a **Distinction**.

---

## Author

**Dean John Roach** — The Open University, TM470.

---

## Licence

Released under the [MIT Licence](LICENSE). Third-party libraries and assets keep their own licences (see [Credits & references](#credits--references)).

---

## Disclaimer

This software is provided for educational use only. The author accepts no liability for misuse. Do not scan systems you do not own or lack explicit written permission to test. Use of Web-Based Port and Service Enumeration Application for Educational Ethical Penetration Testing outside an isolated laboratory environment is unsupported and may be unlawful.