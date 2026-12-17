"""The 100-item coverage matrix.

This is deliberately honest.  A row is ``automated`` only when the engine can
prove the issue with a request/response pair; ``heuristic`` means it produces a
candidate that needs confirmation; ``manual`` means the operator has to do it
(a real mobile/APK audit, a race condition, a business-logic decision, an
exploit that must not be fired automatically).  Nothing is marked automated
just to pad the list.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Iterable

from .. import util

STATUSES = ("automated", "heuristic", "manual", "n/a")

STATUS_LABEL = {
    "automated": "automated",
    "heuristic": "heuristic",
    "manual": "manual",
    "n/a": "not applicable",
}


@dataclass(frozen=True)
class Item:
    n: int
    category: str
    name: str
    status: str
    module: str
    note: str


def _i(n: int, category: str, name: str, status: str, module: str, note: str) -> Item:
    return Item(n=n, category=category, name=name, status=status, module=module, note=note)


ITEMS: list[Item] = [
    # ------------------------------------------------------------------ web
    _i(1, "Web", "SQL injection (error-based)", "automated", "injection.SqliCheck",
       "DBMS error signatures from the sqlmap error corpus."),
    _i(2, "Web", "SQL injection (boolean blind)", "automated", "injection.SqliCheck",
       "True/false predicate pair comparison against a baseline response."),
    _i(3, "Web", "SQL injection (time blind)", "automated", "injection.SqliCheck",
       "DBMS sleep probes, intrusive profile only."),
    _i(4, "Web", "NoSQL injection", "heuristic", "injection.NosqlCheck",
       "Mongo operator payloads plus driver error signatures."),
    _i(5, "Web", "LDAP injection", "heuristic", "injection.LdapCheck",
       "Filter metacharacters plus directory error matching."),
    _i(6, "Web", "XPath injection", "heuristic", "injection.XpathCheck",
       "Quote/union payloads plus parser error matching."),
    _i(7, "Web", "OS command injection", "automated", "injection.CmdiCheck",
       "Separator matrix with sleep/ping time proof."),
    _i(8, "Web", "Server-side template injection", "automated", "injection.SstiCheck",
       "Per-engine arithmetic render test (tplmap model)."),
    _i(9, "Web", "Local file inclusion / traversal", "automated", "injection.LfiCheck",
       "Unix/Windows file signatures plus PHP wrappers."),
    _i(10, "Web", "Remote file inclusion", "heuristic", "injection.LfiCheck",
       "Confirmed only by an out-of-band callback."),
    _i(11, "Web", "XML external entity injection", "heuristic", "injection.XxeCheck",
       "In-band file read plus blind OOB parameter entity."),
    _i(12, "Web", "Server-side request forgery", "automated", "injection.SsrfCheck",
       "Cloud metadata signatures plus OOB callback."),
    _i(13, "Web", "Open redirect", "automated", "injection.RedirectCheck",
       "Location/meta-refresh/JS redirect analysis."),
    _i(14, "Web", "CRLF / response splitting", "automated", "injection.CrlfCheck",
       "Injected header detection in the response."),
    _i(15, "Web", "HTTP request smuggling", "manual", "-",
       "Needs a raw-socket desync harness; not implemented."),
    _i(16, "Web", "Reflected XSS", "automated", "injection.XssCheck",
       "Context classification plus verbatim reflection proof."),
    _i(17, "Web", "Stored XSS", "manual", "-",
       "Needs a persistence sink and a second request; verify manually."),
    _i(18, "Web", "DOM XSS", "heuristic", "injection.XssCheck",
       "Static sink/source pairing; confirm in a browser."),
    _i(19, "Web", "CSRF", "heuristic", "checks.CsrfCheck",
       "POST form without a per-session token."),
    _i(20, "Web", "Clickjacking", "automated", "checks.HeadersCheck",
       "Missing X-Frame-Options/frame-ancestors."),
    _i(21, "Web", "CORS misconfiguration", "automated", "checks.HeadersCheck",
       "Origin reflection with credentials, plus preflight."),
    _i(22, "Web", "Host header injection", "automated", "injection.HostHeaderCheck",
       "Host reflected into body or Location."),
    _i(23, "Web", "HTTP parameter pollution", "heuristic", "injection.HppCheck",
       "Duplicate parameter changes the response shape."),
    _i(24, "Web", "IDOR / BOLA", "heuristic", "injection.IdorCheck",
       "Numeric identifier tampering; verify with two accounts."),
    _i(25, "Web", "Mass assignment", "manual", "-",
       "Requires knowledge of the writable model fields."),
    _i(26, "Web", "Broken function-level authorization", "manual", "-",
       "Requires role matrices and authenticated sessions."),
    _i(27, "Web", "Authentication bypass", "manual", "-",
       "Logic dependent; no safe generic probe."),
    _i(28, "Web", "Default credentials", "automated", "services.ServicesCheck",
       "Bounded list against basic auth and detected login forms."),
    _i(29, "Web", "Weak password policy", "manual", "-",
       "A policy decision, not a request."),
    _i(30, "Web", "Session fixation", "heuristic", "checks.HeadersCheck",
       "Cookie flags and SameSite; fixation itself needs a flow test."),
    _i(31, "Web", "JWT weaknesses", "heuristic", "injection.JwtCheck",
       "alg=none, weak HS256 secret list, claim review."),
    _i(32, "Web", "Insecure deserialization", "manual", "-",
       "Format/version specific; a gadget chain is not safe to auto-fire."),
    _i(33, "Web", "Prototype pollution", "manual", "-",
       "Needs JS execution or client-side testing."),
    _i(34, "Web", "Unrestricted file upload", "manual", "-",
       "Requires a valid multipart flow and a safe payload."),
    _i(35, "Web", "Directory listing", "automated", "checks.ExposureCheck",
       "Index-of signatures on common directories."),
    _i(36, "Web", "Sensitive file exposure", "automated", "checks.ExposureCheck",
       "nikto-style path database with body validation."),
    _i(37, "Web", "Backup / source disclosure", "automated", "checks.ExposureCheck",
       ".git/.svn/.env/archives/DB dumps."),
    _i(38, "Web", "API documentation exposure", "automated", "checks.ApiDocsCheck",
       "OpenAPI/Swagger documents parsed for endpoint count."),
    _i(39, "Web", "GraphQL introspection", "automated", "checks.ApiDocsCheck",
       "Schema query with response proof."),
    _i(40, "Web", "Admin panel exposure", "automated", "checks.AdminCheck",
       "Login-interface discovery from the admin path database."),
    _i(41, "Web", "Security headers", "automated", "checks.HeadersCheck",
       "CSP, HSTS (including max-age=0), nosniff, frame, referrer."),
    _i(42, "Web", "Cookie flags", "automated", "checks.HeadersCheck",
       "HttpOnly/Secure/SameSite per Set-Cookie."),
    _i(43, "Web", "TLS configuration", "automated", "tls.TlsCheck",
       "Protocol and legacy cipher negotiation."),
    _i(44, "Web", "Certificate issues", "automated", "tls.TlsCheck",
       "Expiry, self-signed, hostname mismatch, SANs."),
    _i(45, "Web", "Risky HTTP methods", "automated", "checks.MethodsCheck",
       "Allow header and TRACE reflection."),
    _i(46, "Web", "Information disclosure headers", "automated", "checks.HeadersCheck",
       "Server, X-Powered-By, ETag inode leak."),
    _i(47, "Web", "Secrets in client-side code", "automated", "checks.SecretsCheck",
       "Key/token/private-key patterns in crawled bodies."),
    _i(48, "Web", "Outdated JavaScript libraries", "heuristic", "checks.SecretsCheck",
       "Retire.js-style version comparison for a small library set."),
    _i(49, "Web", "WordPress-specific issues", "heuristic", "checks.WpCheck",
       "Version, REST users, XML-RPC, author enumeration."),
    _i(50, "Web", "CMS detection / outdated core", "heuristic", "fingerprint",
       "Fingerprint only; CVE matching delegated to nuclei."),

    # ------------------------------------------------------------------ api
    _i(51, "API", "Broken object property level auth", "manual", "-",
       "Needs comparative responses from two roles."),
    _i(52, "API", "Shadow / undocumented endpoints", "heuristic", "crawler.Crawler",
       "Endpoint extraction from JS, robots, sitemap and OpenAPI."),
    _i(53, "API", "Unrestricted resource consumption", "manual", "-",
       "Deliberately not tested: would be a DoS."),
    _i(54, "API", "Rate limiting", "manual", "-",
       "Needs a controlled burst and an agreed threshold."),
    _i(55, "API", "WebSocket security", "manual", "-",
       "No WebSocket client in the engine."),
    _i(56, "API", "gRPC / GraphQL abuse", "heuristic", "checks.ApiDocsCheck",
       "Introspection only; batching/depth limits are manual."),
    _i(57, "API", "JWT / token flaws in APIs", "heuristic", "injection.JwtCheck",
       "Shared with the web JWT check."),
    _i(58, "API", "API versioning / old versions", "heuristic", "checks.ApiDocsCheck",
       "v1/v2 docs discovery; access control is manual."),
    _i(59, "API", "CORS on API endpoints", "automated", "checks.HeadersCheck",
       "Base URL preflight; extend to discovered APIs manually."),
    _i(60, "API", "Excessive data exposure", "manual", "-",
       "Needs the response contract to judge."),

    # ------------------------------------------------------------------ cloud / infra
    _i(61, "Cloud", "Cloud metadata SSRF", "automated", "injection.SsrfCheck",
       "AWS/GCP/Azure/Alibaba/Oracle metadata path table."),
    _i(62, "Cloud", "S3 / object storage misconfig", "manual", "-",
       "Needs a bucket name and an ownership decision."),
    _i(63, "Cloud", "IAM / role misconfiguration", "manual", "-",
       "Requires cloud credentials and policy review."),
    _i(64, "Cloud", "Exposed Kubernetes API", "heuristic", "services.ServicesCheck",
       "Detected by port 6443/10250 and anonymous response."),
    _i(65, "Cloud", "Docker daemon exposure", "automated", "services.ServicesCheck",
       "/version answered without auth."),
    _i(66, "Cloud", "Exposed Redis / Mongo / Elastic", "automated", "services.ServicesCheck",
       "Unauthenticated protocol handshake."),
    _i(67, "Cloud", "Serverless function authorization", "manual", "-",
       "Provider and function specific."),
    _i(68, "Cloud", "CI/CD exposure (Jenkins etc.)", "heuristic", "checks.AdminCheck",
       "Panel discovery; exploitability is manual."),
    _i(69, "Cloud", "Spring Actuator exposure", "automated", "checks.ExposureCheck",
       "actuator/env, heapdump, mappings signatures."),
    _i(70, "Cloud", "Cloud WAF bypass", "manual", "-",
       "Signature evasion research, not a scanner step."),

    # ------------------------------------------------------------------ network / IoT
    _i(71, "Network", "Open ports and services", "automated", "ports.scan",
       "Concurrent TCP connect scan with banner grab."),
    _i(72, "Network", "Unauthenticated Redis", "automated", "services.ServicesCheck",
       "PING/INFO without auth."),
    _i(73, "Network", "Exposed Memcached", "automated", "services.ServicesCheck",
       "stats command without auth."),
    _i(74, "Network", "Exposed Elasticsearch", "automated", "services.ServicesCheck",
       "Cluster info without auth."),
    _i(75, "Network", "Exposed MongoDB", "automated", "services.ServicesCheck",
       "Wire-protocol ismaster response."),
    _i(76, "Network", "Anonymous FTP", "automated", "services.ServicesCheck",
       "anonymous login attempt."),
    _i(77, "Network", "SSH default credentials", "automated", "services.ServicesCheck",
       "Two bounded pairs, intrusive profile."),
    _i(78, "Network", "MySQL default credentials", "automated", "services.ServicesCheck",
       "Three bounded pairs, intrusive profile."),
    _i(79, "Network", "SMB / MS17-010", "manual", "metasploit",
       "Resource-script suggestions; never auto-fired."),
    _i(80, "Network", "Telnet exposure", "heuristic", "ports.scan",
       "Port 23 detection; credential testing is manual."),
    _i(81, "Network", "SNMP default community", "manual", "-",
       "UDP; the engine is TCP-only."),
    _i(82, "Network", "RDP exposure", "heuristic", "ports.scan",
       "Port 3389 detection only."),
    _i(83, "Network", "VNC without auth", "manual", "-",
       "Protocol-specific handshake not implemented."),
    _i(84, "IoT", "IoT default credentials", "manual", "-",
       "Device-specific; use vendor documentation."),
    _i(85, "IoT", "UPnP / MQTT exposure", "manual", "-",
       "UDP/SSDP and broker ACLs are manual."),

    # ------------------------------------------------------------------ mobile
    _i(86, "Mobile", "Insecure data storage", "manual", "-",
       "Requires the APK/IPA and a device or emulator."),
    _i(87, "Mobile", "Hardcoded secrets in the package", "manual", "-",
       "Static extraction is a separate tool (apktool/jadx)."),
    _i(88, "Mobile", "Insecure transport", "manual", "-",
       "Proxy the app; certificate pinning must be handled."),
    _i(89, "Mobile", "Weak cryptography", "manual", "-",
       "Source-level review."),
    _i(90, "Mobile", "Reverse engineering / tampering", "manual", "-",
       "Frida/objection workflow."),
    _i(91, "Mobile", "Insecure IPC (exports/intents)", "manual", "-",
       "Manifest review."),
    _i(92, "Mobile", "WebView flaws", "manual", "-",
       "Needs a dynamic test against the app."),
    _i(93, "Mobile", "Deep link hijacking", "manual", "-",
       "Manifest + device test."),
    _i(94, "Mobile", "Root / jailbreak detection bypass", "manual", "-",
       "Dynamic instrumentation."),
    _i(95, "Mobile", "Token storage / refresh flaws", "manual", "-",
       "Device storage and flow review."),

    # ------------------------------------------------------------------ specific CVEs / recon
    _i(96, "CVE", "Log4Shell (CVE-2021-44228)", "automated", "cve.Log4ShellCheck",
       "JNDI header/parameter probe confirmed by a raw LDAP callback."),
    _i(97, "CVE", "Exchange ProxyShell surface", "heuristic", "cve.ExchangeCheck",
       "Autodiscover surface probe; patch level must be verified."),
    _i(98, "CVE", "Subdomain takeover", "heuristic", "subdomains.SubdomainCheck",
       "Provider unclaimed-resource signatures."),
    _i(99, "Recon", "Subdomain enumeration", "automated", "subdomains.SubdomainCheck",
       "crt.sh plus a bundled DNS wordlist."),
    _i(100, "CVE", "Current CVEs via templates", "automated", "external.NucleiCheck",
       "Optional bridge to an installed nuclei binary."),
]

assert len(ITEMS) == 100, f"coverage matrix must contain 100 items, got {len(ITEMS)}"


# --------------------------------------------------------------------------- #
def summary(items: Iterable[Item] = ITEMS) -> dict[str, int]:
    out = {status: 0 for status in STATUSES}
    for item in items:
        out[item.status] = out.get(item.status, 0) + 1
    out["total"] = sum(out[s] for s in STATUSES)
    return out


def by_category(items: Iterable[Item] = ITEMS) -> dict[str, list[Item]]:
    out: dict[str, list[Item]] = {}
    for item in items:
        out.setdefault(item.category, []).append(item)
    return out


def by_status(status: str, items: Iterable[Item] = ITEMS) -> list[Item]:
    return [item for item in items if item.status == status]


def render_text(items: Iterable[Item] = ITEMS) -> str:
    items = list(items)
    lines: list[str] = []
    counts = summary(items)
    lines.append("KaizerScan coverage matrix")
    lines.append(
        "  automated={automated}  heuristic={heuristic}  manual={manual}".format(**counts)
        + f"  total={counts['total']}"
    )
    current = ""
    for item in items:
        if item.category != current:
            current = item.category
            lines.append("")
            lines.append(f"[{current}]")
        lines.append(
            f"  {item.n:>3}. {item.name:<44} {STATUS_LABEL.get(item.status, item.status):<12} {item.module}"
        )
        if item.note:
            lines.append(f"       {item.note}")
    return "\n".join(lines)


def render_markdown(items: Iterable[Item] = ITEMS) -> str:
    items = list(items)
    counts = summary(items)
    lines = [
        "# KaizerScan coverage matrix",
        "",
        f"**Automated:** {counts['automated']}  |  "
        f"**Heuristic:** {counts['heuristic']}  |  "
        f"**Manual:** {counts['manual']}  |  "
        f"**Total:** {counts['total']}",
        "",
        "| # | Category | Check | Status | Module | Notes |",
        "|---|----------|-------|--------|--------|-------|",
    ]
    for item in items:
        lines.append(
            f"| {item.n} | {item.category} | {item.name} | "
            f"{STATUS_LABEL.get(item.status, item.status)} | `{item.module}` | {item.note} |"
        )
    lines.append("")
    lines.append("Status is emitted by the engine, not aspirational. `manual` items are")
    lines.append("out of scope for safe automation and are listed so the report is not")
    lines.append("mistaken for a full mobile/cloud audit.")
    return "\n".join(lines)


def write_markdown(path: str | None = None) -> str:
    path = path or os.path.join(util.OUT_DIR, "coverage-matrix.md")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(render_markdown())
    return path
