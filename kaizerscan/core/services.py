"""Default-credential and unauthenticated-service checks.

Hydra-style per-protocol success predicates, but deliberately bounded: a tiny
credential list, a few attempts per service, stop on first success.
"""

from __future__ import annotations

import ftplib
import json
import re
import socket
import time

from .. import util
from . import payloads
from .context import Context
from .models import Finding


def _redis(host: str, port: int, timeout: float) -> tuple[bool, str]:
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.sendall(b"PING\r\n")
            data = sock.recv(1024)
            if b"+PONG" in data:
                sock.sendall(b"INFO server\r\n")
                info = sock.recv(8192).decode("latin-1", "replace")
                version = re.search(r"redis_version:([\w.]+)", info)
                return True, version.group(1) if version else ""
    except Exception:
        pass
    return False, ""


def _memcached(host: str, port: int, timeout: float) -> tuple[bool, str]:
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.sendall(b"stats\r\n")
            data = sock.recv(8192)
            if b"STAT version" in data:
                version = re.search(rb"STAT version ([^\r\n]+)", data)
                return True, version.group(1).decode() if version else ""
    except Exception:
        pass
    return False, ""


def _ftp(host: str, port: int, timeout: float) -> tuple[bool, str]:
    try:
        with ftplib.FTP(timeout=timeout) as ftp:
            ftp.connect(host, port)
            ftp.login("anonymous", "anonymous")
            return True, "anonymous login accepted"
    except Exception:
        pass
    return False, ""


def _ssh(host: str, port: int, timeout: float) -> tuple[bool, str]:
    try:
        import paramiko
    except Exception:
        return False, ""
    for user, password in payloads.DEFAULT_SERVICE_CREDS["ssh"][:2]:
        try:
            client = paramiko.SSHClient()
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            client.connect(host, port=port, username=user, password=password,
                           timeout=timeout, allow_agent=False, look_for_keys=False,
                           banner_timeout=timeout, auth_timeout=timeout)
            client.close()
            return True, f"{user}:{password or '<empty>'}"
        except Exception:
            continue
    return False, ""


def _mysql(host: str, port: int, timeout: float) -> tuple[bool, str]:
    try:
        import pymysql
    except Exception:
        return False, ""
    for user, password in payloads.DEFAULT_SERVICE_CREDS["mysql"][:3]:
        try:
            conn = pymysql.connect(host=host, port=port, user=user, password=password,
                                   connect_timeout=timeout, read_timeout=timeout)
            conn.close()
            return True, f"{user}:{password or '<empty>'}"
        except Exception:
            continue
    return False, ""


def _tcp_banner(host: str, port: int, timeout: float) -> str:
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            try:
                sock.sendall(b"\r\n")
            except Exception:
                pass
            return sock.recv(512).decode("latin-1", "replace").strip()
    except Exception:
        return ""


class ServicesCheck:
    id = "services"
    name = "Default and unauthenticated services"
    category = "authentication"
    phase = 3
    intrusive = True

    def run(self, ctx: Context) -> None:
        ports = ctx.store.assets("port")
        for asset in ports:
            if ctx.stopped or ctx.client.exhausted:
                return
            try:
                meta = json.loads(asset.get("meta") or "{}")
            except Exception:
                meta = {}
            host = meta.get("host") or ctx.target.host
            port = int(meta.get("port") or 0)
            service = (meta.get("service") or "").lower()
            if not port:
                continue
            if not ctx.scope.host_in_scope(host):
                continue
            self._check_port(ctx, host, port, service)

        if ctx.intrusive:
            self._http_basic(ctx)
            self._login_form(ctx)

    # ------------------------------------------------------------------ #
    def _check_port(self, ctx: Context, host: str, port: int, service: str) -> None:
        timeout = float(ctx.cfg.get("timeout", 8) or 8)
        unauthenticated = None
        version = ""
        if service == "redis" or port == 6379:
            ok, version = _redis(host, port, timeout)
            if ok:
                unauthenticated = "Redis answered PING without authentication"
                sev = "critical"
                remediation = "Require a strong password, bind to localhost/private interfaces, and disable dangerous commands."
        elif service == "memcached" or port == 11211:
            ok, version = _memcached(host, port, timeout)
            if ok:
                unauthenticated = "Memcached returned stats without authentication"
                sev = "high"
                remediation = "Bind memcached to localhost or a private network and enable SASL/firewall rules."
        elif service in ("docker", "docker-tls") or port in (2375, 2376):
            txn = ctx.client.get(f"http://{host}:{port}/version", label="docker-api", detail=False)
            if txn is not None and txn.status == 200 and "ApiVersion" in (txn.resp_body or ""):
                unauthenticated = "Docker Engine API is exposed without authentication"
                sev = "critical"
                remediation = "Never expose the Docker socket/TCP API; use TLS client certs and network ACLs."
        elif service == "elasticsearch" or port == 9200:
            txn = ctx.client.get(f"http://{host}:{port}/", label="elastic", detail=False)
            if txn is not None and txn.status == 200 and "cluster_name" in (txn.resp_body or ""):
                try:
                    data = json.loads(txn.resp_body)
                    version = str((data.get("version") or {}).get("number") or "")
                except Exception:
                    pass
                unauthenticated = "Elasticsearch responds without authentication"
                sev = "high"
                remediation = "Enable Elastic security, authentication and TLS; do not expose 9200 publicly."
        elif service == "ftp" or port == 21:
            ok, detail = _ftp(host, port, timeout)
            if ok:
                unauthenticated = f"FTP allows {detail}"
                sev = "high"
                remediation = "Disable anonymous FTP and require FTPS/SFTP."
        elif service == "ssh" or port == 22:
            if ctx.intrusive:
                ok, creds = _ssh(host, port, timeout)
                if ok:
                    unauthenticated = f"SSH default credentials work: {creds}"
                    sev = "critical"
                    remediation = "Disable password authentication for root, enforce keys and MFA."
        elif service in ("mysql", "mariadb") or port == 3306:
            if ctx.intrusive:
                ok, creds = _mysql(host, port, timeout)
                if ok:
                    unauthenticated = f"MySQL default credentials work: {creds}"
                    sev = "critical"
                    remediation = "Set strong passwords, bind MySQL to private interfaces and use least privilege."
        elif service == "mongodb" or port == 27017:
            try:
                with socket.create_connection((host, port), timeout=timeout) as sock:
                    sock.sendall(b"ismaster\x00\x00\x00\x00")
                    data = sock.recv(512)
                    if b"ismaster" in data or b"maxBsonObjectSize" in data:
                        unauthenticated = "MongoDB accepts unauthenticated wire-protocol commands"
                        sev = "critical"
                        remediation = "Enable MongoDB authentication and bind to loopback/private networks."
            except Exception:
                pass
        elif port in (80, 443, 8080, 8443, 8000, 8888, 5000):
            banner = _tcp_banner(host, port, timeout)
            if banner:
                version = util.oneline(banner, 80)

        if not unauthenticated:
            return
        url = f"http://{host}:{port}/"
        ctx.report(Finding(
            check_id=self.id, title=unauthenticated,
            severity=sev, category=self.category, url=url,
            confidence="high",
            description=f"{unauthenticated}. Service fingerprint: {version or service or 'unknown'}.",
            evidence=f"host={host} port={port} service={service} version={version}",
            remediation=remediation,
            cwe="CWE-306", owasp="A07:2021 Identification and Authentication Failures",
            extra={"host": host, "port": port, "service": service, "version": version},
        ))

    # ------------------------------------------------------------------ #
    def _http_basic(self, ctx: Context) -> None:
        # Only meaningful when the endpoint actually challenges for auth.  A
        # public 200 page would otherwise look like "default creds accepted".
        probe = ctx.client.get(ctx.target.base_url, label="basic-probe",
                               detail=False, allow_redirects=False)
        if probe is None or probe.status not in (401, 403):
            return
        for creds in payloads.DEFAULT_CREDS[:5]:
            txn = ctx.client.get(
                ctx.target.base_url, auth=creds, label="basic-auth", detail=False,
                allow_redirects=False,
            )
            if txn is not None and txn.status == 200:
                ctx.report(Finding(
                    check_id=self.id, title="HTTP Basic authentication accepts default credentials",
                    severity="critical", category="authentication", url=ctx.target.base_url,
                    confidence="high",
                    description=f"Credentials {creds[0]}:{creds[1]} returned 200 instead of 401.",
                    evidence=f"auth={creds[0]}:{creds[1]} status={txn.status}",
                    remediation="Disable default accounts, enforce strong passwords and MFA, and rate-limit authentication.",
                    cwe="CWE-1392", owasp="A07:2021 Identification and Authentication Failures",
                ))
                return

    def _login_form(self, ctx: Context) -> None:
        forms = [f for f in ctx.crawl.forms if any(str(x).lower() in ("password", "passwd", "pwd") for x in f.get("fields", []))]
        if not forms:
            return
        form = forms[0]
        url = form.get("url") or ctx.target.base_url
        user_field = "username"
        pass_field = "password"
        for name in form.get("fields", []):
            low = str(name).lower()
            if any(k in low for k in ("user", "email", "login", "account")):
                user_field = name
            if any(k in low for k in ("pass", "pwd")):
                pass_field = name
        baseline = ctx.client.post(url, data={user_field: "kzr_invalid", pass_field: "kzr_invalid"},
                                   label="login-baseline", detail=False, allow_redirects=False)
        baseline_text = (baseline.resp_body or "").lower() if baseline else ""
        for user, password in payloads.DEFAULT_CREDS[:3]:
            txn = ctx.client.post(url, data={user_field: user, pass_field: password},
                                  label="login-default", detail=False, allow_redirects=False)
            if txn is None:
                continue
            text = (txn.resp_body or "").lower()
            redirect_ok = txn.status in (301, 302, 303, 307)
            no_failure = not any(word in text for word in ("invalid", "incorrect", "failed", "denied", "wrong"))
            changed = util.similarity(baseline_text, text) < 0.85 if baseline_text else True
            if redirect_ok and no_failure:
                ctx.report(Finding(
                    check_id="default-login", title="Login form accepts default credentials",
                    severity="critical", category="authentication", url=url,
                    confidence="high",
                    description=f"Submitting {user}:{password} produced a redirect and no failure message, strongly indicating a valid login.",
                    evidence=f"user={user} password={password} status={txn.status} location={txn.resp_headers.get('Location','')}",
                    remediation="Remove default accounts, force a password change on first login, add MFA and rate limiting.",
                    cwe="CWE-1392", owasp="A07:2021 Identification and Authentication Failures",
                    poc=f"curl -sk -X POST {url} --data '{user_field}={user}&{pass_field}={password}'",
                ))
                return
