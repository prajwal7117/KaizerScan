"""TLS and certificate checks (testssl.sh review).

Checks certificate expiry, self-signed/hostname mismatch, protocol versions
(TLS 1.0/1.1), and legacy cipher availability.  Does not perform Heartbleed,
CCS, ROBOT or other stateful attacks; those stay manual.
"""

from __future__ import annotations

import socket
import ssl
import time
import warnings
from dataclasses import dataclass
from typing import Any

from .. import util
from .context import Context
from .models import Finding


@dataclass
class TlsInfo:
    host: str
    port: int
    cert: dict = None
    subject: str = ""
    issuer: str = ""
    not_after: str = ""
    days_left: int = 0
    sans: list[str] = None
    self_signed: bool = False
    hostname_ok: bool = True
    protocols: dict[str, bool] = None
    weak_cipher: bool = False
    error: str = ""


def _handshake(host: str, port: int, version: Any = None, ciphers: str | None = None,
               timeout: float = 4.0) -> tuple[ssl.SSLSocket | None, str]:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    if version is not None:
        ctx.minimum_version = version
        ctx.maximum_version = version
    if ciphers:
        ctx.set_ciphers(ciphers)
    try:
        raw = socket.create_connection((host, port), timeout=timeout)
        raw.settimeout(timeout)
        sock = ctx.wrap_socket(raw, server_hostname=host)
        return sock, ""
    except Exception as exc:
        return None, f"{type(exc).__name__}: {exc}"


def probe(host: str, port: int = 443) -> TlsInfo:
    info = TlsInfo(host=host, port=port, sans=[], protocols={})
    sock, err = _handshake(host, port)
    if sock is None:
        info.error = err
        return info
    try:
        cert = sock.getpeercert() or {}
        info.cert = cert
        subject = dict(x[0] for x in cert.get("subject", ()))
        issuer = dict(x[0] for x in cert.get("issuer", ()))
        info.subject = ", ".join(f"{k}={v}" for k, v in subject.items())
        info.issuer = ", ".join(f"{k}={v}" for k, v in issuer.items())
        info.not_after = cert.get("notAfter", "")
        info.sans = [value for kind, value in cert.get("subjectAltName", ()) if kind in ("DNS", "IP")]
        info.self_signed = bool(subject) and subject == issuer
        if info.not_after:
            try:
                expiry = ssl.cert_time_to_seconds(info.not_after)
                info.days_left = int((expiry - time.time()) / 86400)
            except Exception:
                pass
        if cert:
            try:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")
                    ssl.match_hostname(cert, host)
                info.hostname_ok = True
            except Exception:
                info.hostname_ok = False
    finally:
        try:
            sock.close()
        except Exception:
            pass

    for name, version in (
        ("TLSv1.0", getattr(ssl.TLSVersion, "TLSv1", None)),
        ("TLSv1.1", getattr(ssl.TLSVersion, "TLSv1_1", None)),
        ("TLSv1.2", getattr(ssl.TLSVersion, "TLSv1_2", None)),
        ("TLSv1.3", getattr(ssl.TLSVersion, "TLSv1_3", None)),
    ):
        if version is None:
            continue
        test, _ = _handshake(host, port, version=version)
        info.protocols[name] = test is not None
        if test is not None:
            try:
                test.close()
            except Exception:
                pass
    try:
        weak, _ = _handshake(host, port, ciphers="RC4:3DES:NULL:EXPORT:@SECLEVEL=0")
        info.weak_cipher = weak is not None
        if weak is not None:
            weak.close()
    except Exception:
        pass
    return info


class TlsCheck:
    id = "tls"
    name = "TLS configuration"
    category = "cryptography"
    phase = 1
    intrusive = False
    description = "Certificate and protocol checks"

    def run(self, ctx: Context) -> None:
        target = ctx.target
        if target.kind != "web":
            return
        port = target.port if target.scheme == "https" else 443
        info = probe(target.host, port)
        if info.error:
            ctx.bus.log("info", f"TLS probe {target.host}:{port} failed: {util.truncate(info.error, 100)}")
            return
        ctx.bus.log(
            "info",
            f"TLS {target.host}:{port} issuer={util.truncate(info.issuer, 60)} "
            f"expires={info.not_after} days={info.days_left}",
        )
        url = f"https://{target.host}:{port}/"
        if info.days_left < 0:
            ctx.report(Finding(
                check_id=self.id, title="TLS certificate expired",
                severity="medium", category=self.category, url=url,
                description=f"The certificate expired on {info.not_after} ({abs(info.days_left)} days ago); users see a full-page warning.",
                evidence=f"subject={info.subject}\nissuer={info.issuer}\nnotAfter={info.not_after}",
                remediation="Renew the certificate and automate renewal.",
                cwe="CWE-298", owasp="A02:2021 Cryptographic Failures", confidence="high",
            ))
        elif info.days_left <= 30:
            ctx.report(Finding(
                check_id=self.id, title=f"TLS certificate expires in {info.days_left} days",
                severity="low", category=self.category, url=url,
                description="The certificate is close to expiry; an outage will occur if renewal fails.",
                evidence=f"notAfter={info.not_after}",
                remediation="Renew now and monitor expiry.",
                cwe="CWE-298", owasp="A02:2021 Cryptographic Failures", confidence="high",
            ))
        if info.self_signed:
            ctx.report(Finding(
                check_id=self.id, title="Self-signed TLS certificate",
                severity="medium", category=self.category, url=url,
                description="The certificate is self-signed and cannot be validated by a public trust store, so clients cannot detect interception.",
                evidence=f"subject={info.subject}\nissuer={info.issuer}",
                remediation="Use a certificate from a trusted CA (Let's Encrypt or internal PKI).",
                cwe="CWE-295", owasp="A02:2021 Cryptographic Failures", confidence="high",
            ))
        if not info.hostname_ok and not info.self_signed:
            ctx.report(Finding(
                check_id=self.id, title="TLS certificate does not match the hostname",
                severity="high", category=self.category, url=url,
                description=f"The certificate SANs do not cover {target.host}, which breaks verification and trains users to ignore warnings.",
                evidence=f"sans={', '.join(info.sans[:10])}",
                remediation="Reissue the certificate with the correct SANs.",
                cwe="CWE-297", owasp="A02:2021 Cryptographic Failures", confidence="high",
            ))
        bad = [name for name, enabled in info.protocols.items() if enabled and name in ("TLSv1.0", "TLSv1.1")]
        if bad:
            ctx.report(Finding(
                check_id=self.id, title=f"Deprecated TLS protocol enabled: {', '.join(bad)}",
                severity="medium", category=self.category, url=url,
                description="TLS 1.0/1.1 are deprecated and no longer considered secure.",
                evidence="enabled=" + ", ".join(bad),
                remediation="Disable TLS 1.0/1.1; require TLS 1.2+ with modern cipher suites.",
                cwe="CWE-327", owasp="A02:2021 Cryptographic Failures", confidence="high",
            ))
        if info.weak_cipher:
            ctx.report(Finding(
                check_id=self.id, title="Legacy/weak cipher suites accepted",
                severity="medium", category=self.category, url=url,
                description="The endpoint negotiated a cipher from RC4/3DES/NULL/EXPORT when offered, which is cryptographically broken.",
                evidence="negotiated with ciphers=RC4:3DES:NULL:EXPORT",
                remediation="Restrict to AEAD suites (ECDHE + AES-GCM/CHACHA20) and disable export/RC4/3DES/NULL.",
                cwe="CWE-327", owasp="A02:2021 Cryptographic Failures", confidence="high",
            ))
        ctx.data["tls"] = info
