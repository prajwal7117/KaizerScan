"""Metasploit bridge.

Uses the local ``msfconsole`` in resource-script mode, which is the most
portable integration (no msgpack/RPC dependency): generate an .rc file, stream
its output into the terminal, and let the operator decide when to run an
exploit.  Nothing is executed automatically by the autopilot.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from .. import util

ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


@dataclass
class MsfResult:
    ok: bool = False
    lines: list[str] = field(default_factory=list)
    returncode: int = 0

    @property
    def text(self) -> str:
        return "\n".join(self.lines)


class Metasploit:
    def __init__(self, bus: Any, cfg: dict | None = None):
        self.bus = bus
        self.cfg = cfg or {}
        self.console = shutil.which("msfconsole") or ""
        self.venom = shutil.which("msfvenom") or ""
        self._workdir = os.path.join(util.OUT_DIR, "msf")
        os.makedirs(self._workdir, exist_ok=True)
        self.sessions: list[str] = []

    # ------------------------------------------------------------------ #
    @property
    def available(self) -> bool:
        return bool(self.console)

    @property
    def venom_available(self) -> bool:
        return bool(self.venom)

    def status(self) -> dict[str, Any]:
        return {
            "msfconsole": self.console,
            "msfvenom": self.venom,
            "available": self.available,
            "sessions": len(self.sessions),
        }

    # ------------------------------------------------------------------ #
    def _run(self, args: list[str], timeout: int = 120) -> MsfResult:
        if not self.console:
            return MsfResult(False, ["msfconsole not found. Install Metasploit or add it to PATH."])
        try:
            proc = subprocess.Popen(
                args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, encoding="utf-8", errors="replace",
                creationflags=_no_window(),
            )
        except Exception as exc:
            return MsfResult(False, [f"failed to start msfconsole: {exc}"])
        lines: list[str] = []
        started = time.time()
        assert proc.stdout is not None
        try:
            for raw in proc.stdout:
                line = ANSI.sub("", raw.rstrip())
                if not line:
                    continue
                lines.append(line)
                self.bus.log("msf", line)
                if time.time() - started > timeout:
                    proc.terminate()
                    lines.append(f"[timeout after {timeout}s]")
                    break
        finally:
            try:
                proc.wait(timeout=10)
            except Exception:
                proc.kill()
        return MsfResult(proc.returncode == 0, lines, proc.returncode or 0)

    # ------------------------------------------------------------------ #
    def search(self, query: str, timeout: int = 90) -> MsfResult:
        query = (query or "").strip()
        if not query:
            return MsfResult(False, ["empty search"])
        script = os.path.join(self._workdir, f"search-{util.slug(query)}.rc")
        with open(script, "w", encoding="utf-8") as fh:
            fh.write(f"search {query}\nexit\n")
        self.bus.log("msf", f"msfconsole search {query}")
        return self._run([self.console, "-q", "-r", script], timeout=timeout)

    def module_info(self, module: str, timeout: int = 90) -> MsfResult:
        script = os.path.join(self._workdir, "info.rc")
        with open(script, "w", encoding="utf-8") as fh:
            fh.write(f"info {module}\nexit\n")
        return self._run([self.console, "-q", "-r", script], timeout=timeout)

    def run_module(self, module: str, options: dict[str, str] | None = None,
                   payload: str = "", timeout: int = 300) -> MsfResult:
        options = {k: str(v) for k, v in (options or {}).items() if v is not None}
        rc = [
            f"use {module}",
            f"set PAYLOAD {payload}" if payload else "",
            *[f"set {k} {v}" for k, v in options.items()],
            "show options",
            "run",
            "sleep 10",
            "sessions -l",
            "exit",
        ]
        script = os.path.join(self._workdir, f"run-{util.slug(module)}-{int(time.time())}.rc")
        with open(script, "w", encoding="utf-8") as fh:
            fh.write("\n".join(line for line in rc if line) + "\n")
        self.bus.log("msf", f"generated resource script: {script}")
        result = self._run([self.console, "-q", "-r", script], timeout=timeout)
        for line in result.lines:
            if re.search(r"^\s*\d+\s+\S+", line):
                self.sessions.append(line.strip())
        return result

    # ------------------------------------------------------------------ #
    def render_rc(self, module: str, options: dict[str, str] | None = None,
                  payload: str = "", lhost: str = "", lport: str = "") -> str:
        opts = dict(options or {})
        if lhost:
            opts["LHOST"] = lhost
        if lport:
            opts["LPORT"] = lport
        lines = [f"use {module}"]
        if payload:
            lines.append(f"set PAYLOAD {payload}")
        lines += [f"set {k} {v}" for k, v in opts.items() if v]
        lines += ["run", "sessions -l"]
        return "\n".join(lines) + "\n"

    def generate_payload(self, payload: str, lhost: str, lport: str,
                         fmt: str = "exe", outfile: str = "") -> tuple[bool, str]:
        if not self.venom:
            return False, "msfvenom not found"
        outfile = outfile or os.path.join(self._workdir, f"payload-{int(time.time())}.{fmt}")
        cmd = [self.venom, "-p", payload, f"LHOST={lhost}", f"LPORT={lport}", "-f", fmt, "-o", outfile]
        self.bus.log("msf", "msfvenom " + " ".join(cmd[1:]))
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True,
                                  timeout=180, creationflags=_no_window())
            if proc.returncode == 0 and os.path.exists(outfile):
                return True, outfile
            return False, (proc.stderr or proc.stdout or "msfvenom failed")[:800]
        except Exception as exc:
            return False, str(exc)


# --------------------------------------------------------------------------- #
# suggestion map derived from services/findings
# --------------------------------------------------------------------------- #
def suggestions(extra: dict[str, Any]) -> list[dict[str, str]]:
    service = str(extra.get("service", "")).lower()
    version = str(extra.get("version", "")).lower()
    check = str(extra.get("check", "")).lower()
    out: list[dict[str, str]] = []
    if service in ("smb", "microsoft-ds") or "ms17" in version:
        out.append({"module": "auxiliary/scanner/smb/smb_ms17_010", "why": "SMB vulnerability scan"})
        out.append({"module": "exploit/windows/smb/ms17_010_eternalblue", "why": "MS17-010 (only on an authorised, isolated lab)"})
    if service == "ssh":
        out.append({"module": "auxiliary/scanner/ssh/ssh_login", "why": "SSH credential check"})
        out.append({"module": "auxiliary/scanner/ssh/ssh_version", "why": "SSH version fingerprint"})
    if service in ("ftp",) or "vsftpd" in version:
        out.append({"module": "auxiliary/scanner/ftp/ftp_login", "why": "FTP credential check"})
        out.append({"module": "auxiliary/scanner/ftp/anonymous", "why": "Anonymous FTP"})
    if service in ("mysql", "mariadb"):
        out.append({"module": "auxiliary/scanner/mysql/mysql_login", "why": "MySQL credential check"})
        out.append({"module": "auxiliary/scanner/mysql/mysql_version", "why": "MySQL version"})
    if service in ("mssql",):
        out.append({"module": "auxiliary/scanner/mssql/mssql_login", "why": "MSSQL credential check"})
    if service in ("postgres", "postgresql"):
        out.append({"module": "auxiliary/scanner/postgres/postgres_login", "why": "PostgreSQL credential check"})
    if service == "redis":
        out.append({"module": "auxiliary/scanner/redis/redis_login", "why": "Redis credential check"})
    if service == "docker":
        out.append({"module": "auxiliary/scanner/http/docker_daemon_version", "why": "Docker API fingerprint"})
    if service in ("http", "https", "http-proxy", "http-alt"):
        out.append({"module": "auxiliary/scanner/http/http_version", "why": "HTTP version"})
        out.append({"module": "auxiliary/scanner/http/title", "why": "Page title"})
    if "log4shell" in check or "log4j" in version:
        out.append({"module": "exploit/multi/http/log4shell_header_injection", "why": "Log4Shell (CVE-2021-44228)"})
    if "wordpress" in check:
        out.append({"module": "auxiliary/scanner/http/wordpress_login_enum", "why": "WordPress user enumeration"})
        out.append({"module": "auxiliary/scanner/http/wordpress_scanner", "why": "WordPress scanner"})
    if "tomcat" in check or "tomcat" in version:
        out.append({"module": "auxiliary/scanner/http/tomcat_mgr_login", "why": "Tomcat manager login"})
    if "jenkins" in check:
        out.append({"module": "auxiliary/scanner/http/jenkins_enum", "why": "Jenkins enumeration"})
    if "sqli" in check:
        out.append({"module": "auxiliary/scanner/http/sqlmap", "why": "SQL injection scan"})
    if "xss" in check:
        out.append({"module": "auxiliary/scanner/http/xss", "why": "XSS scan"})
    seen, unique = set(), []
    for item in out:
        if item["module"] not in seen:
            seen.add(item["module"])
            unique.append(item)
    return unique


def _no_window() -> int:
    if os.name == "nt":
        return getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
    return 0
