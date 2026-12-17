"""Adapters for the external tools KaizerScan can borrow.

The scanner never re-implements these projects.  When a binary is installed it
is executed as its authors intended and the output is parsed:

* ``subfinder`` - passive subdomain enumeration (ProjectDiscovery)
* ``nmap``      - port/service discovery via XML output (Nmap)
* ``nuclei``    - template corpus (already wired in ``external.py``)
* ``msfconsole``/``msfvenom`` - resource scripts (already wired in ``metasploit.py``)

Every adapter degrades to the in-process Python implementation when the binary
is missing, so a stock Windows Python still produces a complete scan.  External
tools are only ever run against the authorised target, and ``nmap`` is kept to
TCP connect scans: no raw-socket SYN flood, no OS fingerprinting, no scripts.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import xml.etree.ElementTree as ET
from typing import Any, Iterable

from .. import util
from .ports import HTTPS_PORTS, PORT_SERVICES, PortResult

CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0

TOOLS: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    ("subfinder", "passive subdomain enumeration", ("-version",)),
    ("nmap", "port and service discovery", ("--version",)),
    ("nuclei", "template based CVE/misconfiguration checks", ("-version",)),
    ("msfconsole", "Metasploit resource scripts", ("--version",)),
    ("msfvenom", "payload generation", ("--version",)),
    ("wafw00f", "WAF fingerprinting", ("--version",)),
    ("sqlmap", "reference for SQL injection technique coverage", ("--version",)),
    ("nikto", "reference for server misconfiguration checks", ("-Version",)),
    ("ffuf", "content discovery", ("-V",)),
    ("whatweb", "technology fingerprinting", ("--version",)),
)


# --------------------------------------------------------------------------- #
# discovery
# --------------------------------------------------------------------------- #
def which(name: str) -> str:
    return shutil.which(name) or ""


def _hidden(paths: Iterable[str]) -> str:
    for path in paths:
        if path and os.path.exists(path):
            return path
    return ""


def _tools_bin(name: str) -> str:
    """Portable binaries installed by ``provision.py`` live in tools/bin."""
    return os.path.join(util.ROOT, "tools", "bin", name)


def subfinder_path() -> str:
    return which("subfinder") or _hidden([
        _tools_bin("subfinder.exe"),
        _tools_bin("subfinder"),
        os.path.join(os.path.expanduser("~"), "go", "bin", "subfinder.exe"),
        os.path.join(os.path.expanduser("~"), "go", "bin", "subfinder"),
    ])


def nmap_path() -> str:
    found = which("nmap")
    if found:
        return found
    return _hidden([
        _tools_bin("nmap.exe"),
        r"C:\Program Files (x86)\Nmap\nmap.exe",
        r"C:\Program Files\Nmap\nmap.exe",
    ])


def nuclei_path() -> str:
    found = which("nuclei")
    if found:
        return found
    return _hidden([
        _tools_bin("nuclei.exe"),
        _tools_bin("nuclei"),
        os.path.join(os.path.expanduser("~"), "go", "bin", "nuclei.exe"),
    ])


def _msf_path(tool: str) -> str:
    found = which(tool) or which(tool + ".bat")
    if found:
        return found
    names = (tool + ".bat", tool + ".exe", tool)
    roots = [
        os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"),
                     "Metasploit Framework"),
        os.path.join(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"),
                     "Metasploit Framework"),
        os.environ.get("ProgramW6432", r"C:\Program Files") + r"\Metasploit Framework",
        r"C:\metasploit-framework",
        os.path.join(os.path.expanduser("~"), "metasploit-framework"),
    ]
    candidates: list[str] = []
    for root in roots:
        candidates.extend(os.path.join(root, "bin", name) for name in names)
        candidates.extend(os.path.join(root, name) for name in names)
    return _hidden(candidates)


def msfconsole_path() -> str:
    return _msf_path("msfconsole")


def msfvenom_path() -> str:
    return _msf_path("msfvenom")


def _version(path: str, args: tuple[str, ...]) -> str:
    if not path:
        return ""
    try:
        proc = subprocess.run(
            [path, *args], capture_output=True, text=True, timeout=12,
            encoding="utf-8", errors="replace", creationflags=CREATE_NO_WINDOW,
        )
        text = (proc.stdout or proc.stderr or "").strip().splitlines()
        return util.oneline(text[0], 90) if text else ""
    except Exception:
        return ""


def _path_for(name: str) -> str:
    if name == "subfinder":
        return subfinder_path()
    if name == "nmap":
        return nmap_path()
    if name == "nuclei":
        return nuclei_path()
    if name == "msfconsole":
        return msfconsole_path()
    if name == "msfvenom":
        return msfvenom_path()
    return which(name)


def detect_tools(with_versions: bool = False) -> list[dict[str, Any]]:
    """Fast PATH probe (and optionally a bounded --version call)."""
    out: list[dict[str, Any]] = []
    for name, purpose, args in TOOLS:
        path = _path_for(name)
        out.append({
            "name": name,
            "path": path,
            "installed": bool(path),
            "version": _version(path, args) if (path and with_versions) else "",
            "purpose": purpose,
        })
    return out


def summary() -> dict[str, bool]:
    return {
        "subfinder": bool(subfinder_path()),
        "nmap": bool(nmap_path()),
        "nuclei": bool(nuclei_path()),
        "metasploit": bool(msfconsole_path()),
    }


# --------------------------------------------------------------------------- #
# subfinder
# --------------------------------------------------------------------------- #
def subfinder_names(domain: str, bus: Any = None, timeout: int = 90) -> set[str]:
    """Run subfinder and return the discovered names (never raises)."""
    binary = subfinder_path()
    if not binary:
        return set()
    domain = (domain or "").strip().lower()
    if not domain or util.is_ip(domain):
        return set()
    cmd = [binary, "-d", domain, "-silent", "-timeout", "10"]
    if bus is not None:
        bus.log("sub", f"subfinder: enumerating {domain}")
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=max(15, timeout),
            encoding="utf-8", errors="replace", creationflags=CREATE_NO_WINDOW,
        )
    except Exception as exc:
        if bus is not None:
            bus.log("info", f"subfinder skipped: {util.oneline(str(exc), 90)}")
        return set()
    names: set[str] = set()
    for line in (proc.stdout or "").splitlines():
        value = line.strip().lower().lstrip("*.")
        if value.endswith("." + domain) and len(value) < 254:
            names.add(value)
    if bus is not None:
        if names:
            bus.log("sub", f"subfinder returned {len(names)} name(s)")
        else:
            detail = util.oneline((proc.stderr or "").strip(), 100)
            bus.log("sub", f"subfinder returned nothing{(': ' + detail) if detail else ''}")
    return names


# --------------------------------------------------------------------------- #
# nmap
# --------------------------------------------------------------------------- #
def _port_spec(ports: Iterable[int]) -> str:
    return ",".join(str(p) for p in sorted(set(int(p) for p in ports)))


def _text(node: ET.Element | None, path: str) -> str:
    if node is None:
        return ""
    found = node.find(path)
    return (found.text or "").strip() if found is not None else ""


def nmap_results(host: str, ports: Iterable[int], bus: Any = None,
                 timeout: int | None = None) -> list[PortResult] | None:
    """Scan with nmap's connect scan and parse ``-oX -``.

    Returns ``None`` when nmap could not run, so the caller can fall back to the
    Python scanner.  An empty list means nmap ran and found nothing open.
    """
    binary = nmap_path()
    if not binary:
        return None
    ports = list(ports)
    if not ports:
        return []
    spec = _port_spec(ports)
    if len(spec) > 60000:
        return None
    budget = timeout or min(300, max(45, len(ports) // 3))
    cmd = [
        binary, "-Pn", "-n", "-T4", "--max-retries", "1",
        "--host-timeout", f"{budget}s", "-sT", "-sV", "--version-light",
        "-p", spec, "-oX", "-", host,
    ]
    if bus is not None:
        bus.log("port", f"nmap: {host} ({len(set(ports))} ports, connect scan)")
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=budget + 30,
            encoding="utf-8", errors="replace", creationflags=CREATE_NO_WINDOW,
        )
    except Exception as exc:
        if bus is not None:
            bus.log("warn", f"nmap failed ({util.oneline(str(exc), 80)}); using built-in scanner")
        return None
    xml = (proc.stdout or "").strip()
    if not xml.startswith("<?xml") and "<nmaprun" not in xml:
        if bus is not None:
            bus.log("warn", f"nmap returned no XML (rc={proc.returncode}); using built-in scanner")
        return None
    try:
        root = ET.fromstring(xml)
    except ET.ParseError as exc:
        if bus is not None:
            bus.log("warn", f"nmap XML parse failed ({exc}); using built-in scanner")
        return None

    results: list[PortResult] = []
    for node in root.iter("port"):
        state = node.find("state")
        if state is None or (state.get("state") or "") != "open":
            continue
        try:
            port = int(node.get("portid") or 0)
        except ValueError:
            continue
        if not port:
            continue
        service = node.find("service")
        name = (service.get("name") if service is not None else "") or PORT_SERVICES.get(port, "")
        product = (service.get("product") if service is not None else "") or ""
        version = (service.get("version") if service is not None else "") or ""
        extra = (service.get("extrainfo") if service is not None else "") or ""
        banner = " ".join(bit for bit in (product, version, extra) if bit)
        results.append(PortResult(
            host=host, port=port, state="open", service=name,
            banner=util.oneline(banner, 140), tls=port in HTTPS_PORTS,
            server=product,
        ))
    results.sort(key=lambda r: r.port)
    if bus is not None:
        bus.log("port", f"nmap: {host} -> {len(results)} open port(s)")
    return results


# --------------------------------------------------------------------------- #
# generic helpers (Exploits / Settings)
# --------------------------------------------------------------------------- #
def run_json(cmd: list[str], timeout: int = 60) -> Any:
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout,
            encoding="utf-8", errors="replace", creationflags=CREATE_NO_WINDOW,
        )
        return json.loads(proc.stdout or "null")
    except Exception:
        return None
