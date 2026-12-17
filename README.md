# KaizerScan

**A Comprehensive Vulnerability Scanner** — an autonomous, Windows-first web /
API vulnerability workbench with a desktop GUI, a headless CLI, real
request/response evidence and report exports.

Built by **Prajwal Yadav**.

> KaizerScan is for systems you own or are explicitly authorised to test. It
> never fires an exploit automatically, never performs denial of service, and
> refuses public hosts until you confirm authorisation.

---

## Install requirements (new PC / showcase laptop)

1. Install **Python 3.11+** from <https://www.python.org/downloads/> and tick
   **Add python.exe to PATH**.
2. Open a terminal in this folder and install the packages:

```bat
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

`KaizerScan.cmd` also runs `pip install -r requirements.txt` automatically the
first time it starts. No Administrator rights are needed.

**Offline / venue setup (no internet at the stall):** download the packages
once on a PC that has internet, copy the `wheels` folder together with the
project, then install from it on the venue laptop:

```bat
:: on a PC with internet
python -m pip download -r requirements.txt -d wheels

:: on the venue laptop
python -m pip install --no-index --find-links wheels -r requirements.txt
```

---

## Quick start

```bat
KaizerScan.cmd
```

or

```bat
python run.py
```

Paste a URL into the target bar at the top and press **Enter** (or click
**Start scan**). Local/private targets such as `http://127.0.0.1:5000` start
immediately; public hosts require the **authorised** switch or a confirmation
dialog.

### Headless

```bat
python run.py scan http://127.0.0.1:5000 --profile full --no-ports
python run.py scan https://staging.example.com --authorized --nuclei
python run.py report --run 20260101-120000-lab
python run.py coverage --markdown
python run.py lab --port 5000
```

`python run.py` with no subcommand opens the GUI. `--help` lists every option.

---

## The bundled lab

`kaizerscan/lab/vulnapp.py` is a deliberately vulnerable Flask app used to
validate the engine end to end. It contains SQL injection, reflected XSS, SSTI,
LFI, command injection (simulated delay), SSRF, XXE, open redirect, IDOR, a weak
JWT, exposed `.env`/`.git`, Swagger, GraphQL introspection, admin panels and a
CSRF-less form.

```bat
python run.py lab
python run.py scan http://127.0.0.1:5000 --profile full
```

Never deploy the lab to a network.

---

## What it actually does

The engine (`kaizerscan/core`) is a real scanner, not a UI over someone else's
tool:

| Area | Implementation |
| --- | --- |
| HTTP | `http.py` — rate-limited client, scope enforcement, request/response capture, retries, TLS toggle |
| Crawling | `crawler.py` — links, forms, JavaScript endpoints, robots/sitemap seeds |
| Fingerprinting | `fingerprint.py` — server, framework, CMS, CDN, WAF, outdated JS |
| Injection | `injection.py` — error/boolean/time SQLi, XSS, LFI/RFI, SSTI, command injection, SSRF, XXE, redirect, CRLF, NoSQL, LDAP, XPath, HPP, IDOR, JWT, Host header |
| Configuration | `checks.py` — headers, cookies, CORS, methods/TRACE, sensitive files, admin panels, API docs, WordPress, secrets, CSRF |
| CVE heuristics | `cve.py` — Log4Shell, Exchange proxy, product/version matching |
| Ports | `ports.py` + `toolbox.py` — real `nmap` when installed, built-in connect scanner otherwise |
| Subdomains | `subdomains.py` + `toolbox.py` — real `subfinder`, then crt.sh, then a small wordlist |
| Templates | `external.py` — real `nuclei` when installed |
| Exploitation | `metasploit.py` — real `msfconsole` resource scripts; never auto-fired |
| Reporting | `report.py` — JSON, Markdown, self-contained HTML, SARIF 2.1.0, CSV |

Every finding stores the request, response, evidence, CVSS, CWE/OWASP mapping,
remediation and a copy-ready `curl` proof in SQLite. The GUI reads that same
database, so the terminal, findings table and reports cannot drift.

### External tools

KaizerScan **borrows** installed binaries instead of reimplementing them:

* `subfinder` — passive subdomain enumeration
* `nmap` — TCP connect port/service scan (`-sT -sV`, XML output)
* `nuclei` — template corpus
* `msfconsole` / `msfvenom` — resource scripts and payload modules

Everything degrades gracefully: missing tools fall back to the in-process
Python implementation and the Settings view says exactly what is missing.

---

## GUI

Eight surfaces, styled after KaizerCap: Dashboard, Scan, Traffic, Findings,
Exploits, Reports, Coverage, Settings. The navigation is branded with the
supplied KaizerScan lockup; the target bar is always visible; the phase strip
and status bar show live progress; the terminal prints every request/response
and finding with colour-coded tags.

Keyboard: `Ctrl+L` target bar, `Ctrl+F` search, `Ctrl+Enter` start scan,
`F5` refresh the current view.

---

## Coverage

`python run.py coverage` prints the 100-item matrix. It is deliberately honest:

* **automated** — proven with a request/response pair
* **heuristic** — a candidate that needs confirmation
* **manual** — requires an operator (APK/mobile audit, races, business logic,
  exploits that must not be auto-fired)
* **n/a** — not applicable to a web/API target

The Coverage view and `coverage --markdown` show the same numbers.

---

## Safety model

* Private / loopback / link-local targets scan without friction.
* Public hosts require `--authorized` or the GUI switch plus a confirmation.
* Scope is enforced on every request and redirect.
* No automatic exploitation; Metasploit runs only when the operator clicks.
* Default-credential checks are a tiny, rate-limited list.
* Time-based checks use short sleeps, never floods.
* Every run is bounded by request ceilings, page budgets and per-request timeouts.

---

## Layout

```
KaizerScan/
  assets/                 logo sources and generated PNG lockups
  data/subdomains.txt     fallback wordlist
  kaizerscan/
    cli.py                GUI/CLI entry points
    util.py               URLs, config, formatting
    core/                 engine, checks, store, reports, toolbox, lab bridge
    gui/                  Tk shell, theme, widgets, eight views
    lab/vulnapp.py        deliberately vulnerable target
  scans/                  generated reports (per run)
  kaizerscan.db           run/finding/traffic history
  run.py, KaizerScan.cmd  launchers
```

---

## Requirements

Stock Windows Python 3.11+ with Tk. The engine uses `requests`,
`beautifulsoup4` and (for the lab) `Flask`; the optional SSH/MySQL
default-credential checks use `paramiko` and `pymysql`. Install everything with:

```bat
python -m pip install -r requirements.txt
```

To carry the packages to a venue without internet:

```bat
python -m pip download -r requirements.txt -d wheels
python -m pip install --no-index --find-links wheels -r requirements.txt
```

The GUI itself has no third-party dependency. Assets are generated at build
time by `tools/make_assets.py`; the application never imports Pillow.
