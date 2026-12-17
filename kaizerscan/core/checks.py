"""Recon and configuration checks (phase 1).

Header/cookie/CORS analysis (nikto_headers + Corsy review), HTTP methods
(nikto put/del test), sensitive-file exposure (nikto db_tests), admin panels
(DH-HackBar feature set), API docs, WordPress, secret scanning and CSRF
heuristics.
"""

from __future__ import annotations

import json
import re
import urllib.parse
from typing import Any

from .. import util
from . import payloads
from .context import Context
from .models import Finding


# --------------------------------------------------------------------------- #
class Check:
    id = "base"
    name = "base"
    category = "general"
    phase = 1
    intrusive = False
    description = ""

    def run(self, ctx: Context) -> None:  # pragma: no cover - interface
        raise NotImplementedError

    def ok(self, ctx: Context) -> bool:
        return not ctx.stopped


# --------------------------------------------------------------------------- #
class HeadersCheck(Check):
    id = "headers"
    name = "Security headers and cookies"
    category = "misconfiguration"

    def run(self, ctx: Context) -> None:
        txn = ctx.data.get("base_txn")
        if txn is None:
            return
        h = {k.lower(): v for k, v in (txn.resp_headers or {}).items()}
        url = txn.url or ctx.target.base_url
        https = url.lower().startswith("https")
        checks = [
            ("content-security-policy", "high" if False else "medium",
             "Missing Content-Security-Policy",
             "The response has no Content-Security-Policy. Without a CSP, any injected script runs with full page privileges.",
             "Define a restrictive Content-Security-Policy (default-src 'self'; script-src 'self'), and avoid unsafe-inline/unsafe-eval.",
             "CWE-693", "A05:2021 Security Misconfiguration"),
            ("x-frame-options", "low", "Missing X-Frame-Options (clickjacking)",
             "The page can be framed by another origin. Combined with a missing frame-ancestors CSP this enables clickjacking.",
             "Send X-Frame-Options: DENY (or SAMEORIGIN) and CSP frame-ancestors 'none'.",
             "CWE-1021", "A05:2021 Security Misconfiguration"),
            ("x-content-type-options", "low", "Missing X-Content-Type-Options: nosniff",
             "Browsers may MIME-sniff responses, which can turn an uploaded text file into active HTML/JS.",
             "Send X-Content-Type-Options: nosniff on every response.",
             "CWE-693", "A05:2021 Security Misconfiguration"),
            ("referrer-policy", "info", "Missing Referrer-Policy",
             "URLs (including tokens in query strings) may leak to third parties through the Referer header.",
             "Send Referrer-Policy: strict-origin-when-cross-origin or no-referrer.",
             "CWE-200", "A01:2021 Broken Access Control"),
            ("permissions-policy", "info", "Missing Permissions-Policy",
             "Browser features (camera, microphone, geolocation) are not restricted for the page.",
             "Send a Permissions-Policy that disables features the app does not use.",
             "CWE-693", "A05:2021 Security Misconfiguration"),
        ]
        for header, sev, title, desc, fix, cwe, owasp in checks:
            if header not in h:
                ctx.report(Finding(
                    check_id=self.id, title=title, severity=sev, category=self.category,
                    url=url, method=txn.method, description=desc,
                    evidence=f"{header} absent; response headers: " + ", ".join(list(h)[:12]),
                    remediation=fix, cwe=cwe, owasp=owasp,
                    references=["https://owasp.org/www-project-secure-headers/"],
                    confidence="high",
                ))
        if https and "strict-transport-security" not in h:
            ctx.report(Finding(
                check_id=self.id, title="Missing HTTP Strict Transport Security (HSTS)",
                severity="low", category=self.category, url=url,
                description="HTTPS is served without HSTS, so users remain vulnerable to protocol downgrade and cookie stripping on the first request.",
                evidence="Strict-Transport-Security header absent",
                remediation="Send Strict-Transport-Security: max-age=31536000; includeSubDomains (add preload only when ready).",
                cwe="CWE-319", owasp="A02:2021 Cryptographic Failures", confidence="high",
            ))
        hsts = h.get("strict-transport-security", "")
        if https and re.search(r"max-age\s*=\s*[\"']?0[\"']?(?!\d)", hsts, re.I):
            ctx.report(Finding(
                check_id=self.id, title="HSTS explicitly disabled (max-age=0)",
                severity="medium", category=self.category, url=url,
                description="The HSTS header is present but disables protection, which is effectively the same as not sending it.",
                evidence=f"Strict-Transport-Security: {hsts}",
                remediation="Set a positive max-age (at least six months).",
                cwe="CWE-319", owasp="A02:2021 Cryptographic Failures", confidence="high",
            ))
        if h.get("server"):
            ctx.report(Finding(
                check_id=self.id, title="Server product/version disclosed",
                severity="info", category="information-disclosure", url=url,
                description="The Server header reveals the product and sometimes the exact version, which shortens reconnaissance.",
                evidence=f"Server: {h.get('server')}",
                remediation="Suppress or genericise the Server header at the reverse proxy.",
                cwe="CWE-200", owasp="A05:2021 Security Misconfiguration", confidence="high",
            ))
        if h.get("x-powered-by"):
            ctx.report(Finding(
                check_id=self.id, title="Technology disclosed via X-Powered-By",
                severity="info", category="information-disclosure", url=url,
                description="The X-Powered-By header identifies the backend stack.",
                evidence=f"X-Powered-By: {h.get('x-powered-by')}",
                remediation="Remove X-Powered-By in the application or proxy configuration.",
                cwe="CWE-200", owasp="A05:2021 Security Misconfiguration", confidence="high",
            ))
        etag = h.get("etag", "")
        if re.search(r"-[0-9a-f]{6,}", etag, re.I):
            ctx.report(Finding(
                check_id=self.id, title="ETag may leak file inode metadata",
                severity="info", category="information-disclosure", url=url,
                description="The ETag looks like Apache's inode-size-mtime form, which leaks filesystem metadata.",
                evidence=f"ETag: {etag}",
                remediation="Disable inode-based ETags (FileETag MTime Size) or strip them at the proxy.",
                cwe="CWE-200", owasp="A05:2021 Security Misconfiguration", confidence="low",
            ))
        if h.get("content-encoding") and "content-security-policy" not in h:
            ctx.report(Finding(
                check_id=self.id, title="Compression without CSP (BREACH exposure)",
                severity="info", category="information-disclosure", url=url,
                description="Compressed responses that reflect secrets can be attacked with BREACH when no CSP or CSRF isolation is present.",
                evidence=f"Content-Encoding: {h.get('content-encoding')}",
                remediation="Disable compression for responses containing secrets, or use per-request CSRF tokens and no reflected secrets.",
                cwe="CWE-310", owasp="A02:2021 Cryptographic Failures", confidence="low",
            ))

        self._cookies(ctx, txn, url)
        self._cors(ctx, url)

    # ------------------------------------------------------------------ #
    def _cookies(self, ctx: Context, txn: Any, url: str) -> None:
        raw = txn.resp_headers.get("Set-Cookie") or txn.resp_headers.get("set-cookie") or ""
        if not raw:
            return
        for cookie in re.split(r",(?=[^;,]+=)", raw):
            cookie = cookie.strip()
            if "=" not in cookie:
                continue
            name = cookie.split("=", 1)[0].strip()
            lowered = cookie.lower()
            issues = []
            if "httponly" not in lowered:
                issues.append("HttpOnly")
            if url.lower().startswith("https") and "secure" not in lowered:
                issues.append("Secure")
            if "samesite" not in lowered:
                issues.append("SameSite")
            if not issues:
                continue
            ctx.report(Finding(
                check_id=self.id, title=f"Cookie '{name}' missing {', '.join(issues)}",
                severity="medium" if "HttpOnly" in issues or "Secure" in issues else "low",
                category=self.category, url=url, method=txn.method,
                description=f"Cookie attributes missing: {', '.join(issues)}. This weakens protection against script theft, plaintext transport or CSRF.",
                evidence=util.truncate(cookie, 200),
                remediation="Set HttpOnly, Secure (on HTTPS) and SameSite=Lax/Strict on session cookies.",
                cwe="CWE-1004", owasp="A05:2021 Security Misconfiguration", confidence="high",
            ))

    def _cors(self, ctx: Context, url: str) -> None:
        origin = "https://kzr.example"
        for test_origin in (origin, "null"):
            txn = ctx.client.get(
                url, headers={"Origin": test_origin}, allow_redirects=False,
                label="cors", detail=False,
            )
            if txn is None:
                continue
            acao = txn.resp_headers.get("Access-Control-Allow-Origin") or txn.resp_headers.get("access-control-allow-origin") or ""
            acac = (txn.resp_headers.get("Access-Control-Allow-Credentials") or txn.resp_headers.get("access-control-allow-credentials") or "").lower()
            if not acao:
                continue
            reflected = acao == test_origin
            if reflected and acac == "true":
                ctx.report(Finding(
                    check_id="cors", title="CORS reflects arbitrary origin with credentials",
                    severity="high", category="access-control", url=url,
                    description=f"The server answered Origin: {test_origin} with that origin and Access-Control-Allow-Credentials: true. Any website can read authenticated responses from this endpoint.",
                    evidence=f"Origin: {test_origin}\nAccess-Control-Allow-Origin: {acao}\nAccess-Control-Allow-Credentials: {acac}",
                    remediation="Allow only a fixed allow-list of trusted origins; never reflect the request Origin together with credentials.",
                    cwe="CWE-942", owasp="A05:2021 Security Misconfiguration",
                    references=["https://portswigger.net/web-security/cors"],
                    confidence="high",
                ))
            elif reflected:
                ctx.report(Finding(
                    check_id="cors", title="CORS reflects arbitrary origin",
                    severity="medium", category="access-control", url=url,
                    description=f"The server reflected Origin: {test_origin}. Without credentials the impact depends on whether the response contains sensitive data.",
                    evidence=f"Origin: {test_origin}\nAccess-Control-Allow-Origin: {acao}",
                    remediation="Validate Origin against an explicit allow-list.",
                    cwe="CWE-942", owasp="A05:2021 Security Misconfiguration", confidence="high",
                ))
            elif acao == "*" and acac == "true":
                ctx.report(Finding(
                    check_id="cors", title="CORS wildcard with credentials",
                    severity="medium", category="access-control", url=url,
                    description="Wildcard origin combined with credentials is invalid per spec and indicates a confused CORS policy.",
                    evidence=f"Access-Control-Allow-Origin: *\nAccess-Control-Allow-Credentials: true",
                    remediation="Use an explicit origin allow-list.",
                    cwe="CWE-942", owasp="A05:2021 Security Misconfiguration", confidence="medium",
                ))
            # preflight
        pre = ctx.client.options(
            url, headers={
                "Origin": origin, "Access-Control-Request-Method": "GET",
                "Access-Control-Request-Headers": "authorization,content-type",
            }, allow_redirects=False, label="cors-preflight", detail=False,
        )
        if pre is not None:
            acao = pre.resp_headers.get("Access-Control-Allow-Origin") or pre.resp_headers.get("access-control-allow-origin") or ""
            acac = (pre.resp_headers.get("Access-Control-Allow-Credentials") or "").lower()
            if acao == origin and acac == "true":
                ctx.report(Finding(
                    check_id="cors", title="CORS preflight accepts arbitrary origin with credentials",
                    severity="high", category="access-control", url=url,
                    description="The OPTIONS preflight reflected an arbitrary Origin and allows credentials.",
                    evidence=f"Access-Control-Allow-Origin: {acao}\nAccess-Control-Allow-Credentials: {acac}",
                    remediation="Restrict preflight responses to a trusted origin allow-list.",
                    cwe="CWE-942", owasp="A05:2021 Security Misconfiguration", confidence="high",
                ))


# --------------------------------------------------------------------------- #
class MethodsCheck(Check):
    id = "methods"
    name = "HTTP methods"
    category = "misconfiguration"

    def run(self, ctx: Context) -> None:
        url = ctx.target.base_url
        opt = ctx.client.options(url, label="options", detail=False)
        allowed = ""
        if opt is not None:
            allowed = opt.resp_headers.get("Allow") or opt.resp_headers.get("allow") or ""
            if allowed:
                ctx.bus.log("info", f"OPTIONS Allow: {allowed}")
                dangerous = [m for m in re.split(r"[,\s]+", allowed.upper()) if m in ("PUT", "DELETE", "TRACE", "CONNECT", "PATCH")]
                if dangerous:
                    ctx.report(Finding(
                        check_id=self.id, title="Potentially dangerous HTTP methods enabled",
                        severity="low", category=self.category, url=url,
                        description=f"The server advertises {', '.join(dangerous)}. If unauthenticated, these allow file writes, deletes or request reflection.",
                        evidence=f"Allow: {allowed}",
                        remediation="Disable PUT/DELETE/TRACE/CONNECT at the web server unless a specific endpoint needs them.",
                        cwe="CWE-16", owasp="A05:2021 Security Misconfiguration", confidence="medium",
                    ))
        token = util.random_token(8)
        trace = ctx.client.request(
            "TRACE", url, headers={"Kzr-Trace": token}, label="trace", detail=False,
        )
        if trace is not None and trace.status == 200 and token in (trace.resp_body or ""):
            ctx.report(Finding(
                check_id=self.id, title="HTTP TRACE is enabled (Cross-Site Tracing)",
                severity="medium", category=self.category, url=url,
                description="The server echoes request headers in the TRACE response. With legacy browser plugins this enables XST cookie theft.",
                evidence=util.truncate(trace.resp_body, 400),
                request=f"TRACE {url}\nKzr-Trace: {token}",
                remediation="Disable TRACE (Apache: TraceEnable Off; IIS: remove TRACE verb).",
                cwe="CWE-693", owasp="A05:2021 Security Misconfiguration", confidence="high",
            ))


# --------------------------------------------------------------------------- #
def _looks_soft_404(body: str, soft_len: int, soft_hash: str) -> bool:
    if not body:
        return True
    return util.counter(util.normalize_body(body)) == soft_hash or (
        soft_len and abs(len(body) - soft_len) < 10
    )


def _validate_exposure(path: str, body: str, signature: str) -> bool:
    if signature:
        if signature.startswith("PK\x03\x04") or signature.startswith("\x1f\x8b"):
            return signature in body[:20]
        return signature.lower() in body[:200_000].lower()
    return False


class ExposureCheck(Check):
    id = "exposure"
    name = "Sensitive files and directories"
    category = "exposure"
    intrusive = False

    def run(self, ctx: Context) -> None:
        base = ctx.target.base_url.rstrip("/")
        rand = util.random_token(8)
        soft = ctx.client.get(f"{base}/.kzr-{rand}", label="soft404", detail=False)
        soft_len = soft.length if soft else 0
        soft_hash = util.counter(util.normalize_body(soft.resp_body)) if soft else ""
        soft_status = soft.status if soft else 404
        found = 0
        for idx, (path, signature, severity) in enumerate(payloads.SENSITIVE_PATHS):
            if ctx.stopped or ctx.client.exhausted:
                return
            if idx and idx % 25 == 0:
                ctx.bus.log("progress", f"exposure {idx}/{len(payloads.SENSITIVE_PATHS)}")
            url = f"{base}/{path.lstrip('/')}"
            txn = ctx.client.get(url, label=f"expose:{path}", detail=False, allow_redirects=False)
            if txn is None or txn.status is None:
                continue
            if txn.status in (301, 302, 303, 307, 308):
                loc = txn.resp_headers.get("Location") or txn.resp_headers.get("location") or ""
                if "login" in loc.lower():
                    continue
            if txn.status not in (200, 206):
                continue
            body = txn.resp_body or ""
            if not _validate_exposure(path, body, signature):
                if signature or _looks_soft_404(body, soft_len, soft_hash) or txn.status == soft_status:
                    continue
                # no signature: require a non-html content type for binary-ish paths
                ctype = txn.content_type.lower()
                if "html" in ctype or len(body) < 32:
                    continue
            found += 1
            ctx.report(Finding(
                check_id=self.id,
                title=f"Sensitive file exposed: /{path}",
                severity=severity if severity != "critical" else "critical",
                category=self.category, url=url,
                description=f"GET /{path} returned {txn.status} with content matching the expected file signature. This file is not meant to be public.",
                evidence=util.truncate(body, 800),
                request=util.curl_cmd("GET", url),
                response=f"HTTP {txn.status}\n" + "\n".join(f"{k}: {v}" for k, v in list(txn.resp_headers.items())[:12]) + "\n\n" + util.truncate(body, 1200),
                remediation="Remove the file from the web root, block the path at the proxy, and rotate any secrets it contained.",
                cwe="CWE-538", owasp="A05:2021 Security Misconfiguration",
                references=["https://owasp.org/www-project-web-security-testing-guide/"],
                confidence="high",
                poc=util.curl_cmd("GET", url),
            ))
            if found >= 15:
                return


# --------------------------------------------------------------------------- #
class AdminCheck(Check):
    id = "admin"
    name = "Admin and login panels"
    category = "exposure"

    def run(self, ctx: Context) -> None:
        base = ctx.target.base_url.rstrip("/")
        for path in payloads.ADMIN_PATHS:
            if ctx.stopped or ctx.client.exhausted:
                return
            url = f"{base}/{path.lstrip('/')}"
            txn = ctx.client.get(url, label=f"admin:{path}", detail=False)
            if txn is None or txn.status not in (200, 401, 403):
                continue
            body = (txn.resp_body or "").lower()
            is_login = any(word in body for word in ("password", "login", "sign in", "username")) or txn.status in (401, 403)
            if not is_login:
                continue
            sev = "medium" if txn.status == 200 else "low"
            ctx.report(Finding(
                check_id=self.id, title=f"Exposed admin/login interface: /{path}",
                severity=sev, category=self.category, url=url,
                description="An administrative or authentication interface is reachable. If it is not required to be public, it widens the attack surface for credential attacks.",
                evidence=f"HTTP {txn.status}; body mentions a login form",
                request=util.curl_cmd("GET", url),
                remediation="Restrict management interfaces by network ACL, SSO or VPN; enforce MFA and rate limiting.",
                cwe="CWE-306", owasp="A01:2021 Broken Access Control",
                confidence="medium",
            ))


# --------------------------------------------------------------------------- #
class ApiDocsCheck(Check):
    id = "api"
    name = "API documentation and GraphQL"
    category = "exposure"

    def run(self, ctx: Context) -> None:
        base = ctx.target.base_url.rstrip("/")
        for path in ("swagger.json", "openapi.json", "v2/api-docs", "v3/api-docs", "api-docs", "swagger/v1/swagger.json"):
            if ctx.stopped:
                return
            url = f"{base}/{path}"
            txn = ctx.client.get(url, label=f"api:{path}", detail=False)
            if txn is None or txn.status != 200:
                continue
            body = txn.resp_body or ""
            if '"paths"' not in body and '"swagger"' not in body and '"openapi"' not in body:
                continue
            try:
                doc = json.loads(body)
                npaths = len(doc.get("paths") or {})
            except Exception:
                npaths = 0
            ctx.report(Finding(
                check_id=self.id, title=f"API documentation exposed: /{path}",
                severity="medium", category=self.category, url=url,
                description=f"An OpenAPI/Swagger document is public and lists {npaths or 'multiple'} endpoints. This gives an attacker a complete map of the API.",
                evidence=util.truncate(body, 900),
                remediation="Require authentication for API docs or disable them in production.",
                cwe="CWE-200", owasp="A05:2021 Security Misconfiguration", confidence="high",
            ))
            cand = doc.get("paths") if isinstance(doc, dict) else None
            if isinstance(cand, dict):
                for endpoint in list(cand)[:40]:
                    ctx.add_asset("api", endpoint, {"source": path})
            break
        gql = ctx.client.post(
            f"{base}/graphql",
            json_body={"query": "{__schema{types{name}}}"},
            headers={"Content-Type": "application/json"},
            label="graphql-introspection", detail=False,
        )
        if gql is not None and gql.status == 200 and "__schema" in (gql.resp_body or ""):
            ctx.report(Finding(
                check_id=self.id, title="GraphQL introspection enabled",
                severity="medium", category=self.category, url=f"{base}/graphql",
                description="Introspection exposes the full schema, including mutations and hidden fields.",
                evidence=util.truncate(gql.resp_body, 700),
                remediation="Disable introspection in production or require authentication.",
                cwe="CWE-200", owasp="A05:2021 Security Misconfiguration",
                references=["https://owasp.org/www-project-api-security/"],
                confidence="high",
            ))


# --------------------------------------------------------------------------- #
class WpCheck(Check):
    id = "wordpress"
    name = "WordPress checks"
    category = "cms"

    def run(self, ctx: Context) -> None:
        tech = [t["name"].lower() for t in ctx.fp.tech]
        if "wordpress" not in tech and "wp-content" not in (ctx.data.get("base_txn").resp_body if ctx.data.get("base_txn") else "").lower():
            return
        base = ctx.target.base_url.rstrip("/")
        readme = ctx.client.get(f"{base}/readme.html", label="wp:readme", detail=False)
        version = ""
        if readme is not None and readme.status == 200:
            m = re.search(r"Version\s+([\d.]+)", readme.resp_body or "", re.I)
            version = m.group(1) if m else ""
        feed = ctx.client.get(f"{base}/?feed=rss2", label="wp:feed", detail=False)
        if not version and feed is not None:
            m = re.search(r"<generator>https://wordpress\.org/\?v=([\d.]+)", feed.resp_body or "", re.I)
            version = m.group(1) if m else ""
        if version:
            ctx.report(Finding(
                check_id=self.id, title=f"WordPress version disclosed: {version}",
                severity="info", category=self.category, url=base,
                description="The WordPress version is publicly readable. Compare it against the current release and the plugin/theme inventory.",
                evidence=f"version={version}", remediation="Remove readme.html and generator metadata; keep core and plugins updated.",
                cwe="CWE-200", owasp="A06:2021 Vulnerable and Outdated Components",
                confidence="high", extra={"version": version},
            ))
        users = ctx.client.get(f"{base}/wp-json/wp/v2/users", label="wp:users", detail=False)
        if users is not None and users.status == 200 and '"slug"' in (users.resp_body or ""):
            names = re.findall(r'"slug"\s*:\s*"([^"]+)"', users.resp_body or "")[:10]
            if names:
                ctx.report(Finding(
                    check_id=self.id, title="WordPress REST API discloses usernames",
                    severity="medium", category=self.category, url=f"{base}/wp-json/wp/v2/users",
                    description="The users endpoint enumerates login names, which enables targeted password attacks.",
                    evidence=", ".join(names),
                    remediation="Disable the users endpoint for unauthenticated users or restrict it with a plugin.",
                    cwe="CWE-200", owasp="A01:2021 Broken Access Control", confidence="high",
                ))
        xmlrpc = ctx.client.post(
            f"{base}/xmlrpc.php",
            data="<?xml version=\"1.0\"?><methodCall><methodName>system.listMethods</methodName><params></params></methodCall>",
            headers={"Content-Type": "text/xml"},
            label="wp:xmlrpc", detail=False,
        )
        if xmlrpc is not None and "system.listMethods" in (xmlrpc.resp_body or ""):
            ctx.report(Finding(
                check_id=self.id, title="WordPress XML-RPC enabled",
                severity="medium", category=self.category, url=f"{base}/xmlrpc.php",
                description="XML-RPC exposes system.multicall and pingback, which are abused for amplified password brute force and SSRF.",
                evidence=util.truncate(xmlrpc.resp_body, 500),
                remediation="Disable XML-RPC if not required, or block system.multicall and pingback at the proxy.",
                cwe="CWE-16", owasp="A05:2021 Security Misconfiguration", confidence="high",
            ))
        author = ctx.client.get(f"{base}/?author=1", label="wp:author", detail=False, allow_redirects=False)
        if author is not None and author.status in (301, 302):
            loc = author.resp_headers.get("Location") or author.resp_headers.get("location") or ""
            m = re.search(r"/author/([^/]+)/?", loc)
            if m:
                ctx.report(Finding(
                    check_id=self.id, title="WordPress user enumeration via ?author=",
                    severity="low", category=self.category, url=f"{base}/?author=1",
                    description="Author IDs redirect to the author slug, revealing usernames.",
                    evidence=f"Location: {loc}",
                    remediation="Disable author archives or use a security plugin that blocks ?author enumeration.",
                    cwe="CWE-200", owasp="A01:2021 Broken Access Control", confidence="medium",
                ))


# --------------------------------------------------------------------------- #
class SecretsCheck(Check):
    id = "secrets"
    name = "Secrets and vulnerable JavaScript"
    category = "exposure"

    def run(self, ctx: Context) -> None:
        texts: dict[str, str] = dict(getattr(ctx.crawl, "texts", {}) or {})
        base_txn = ctx.data.get("base_txn")
        if base_txn is not None:
            texts.setdefault(base_txn.url, base_txn.resp_body or "")
        seen_values: set[str] = set()
        for url, body in list(texts.items())[:40]:
            if not body:
                continue
            for name, pattern in payloads.SECRET_PATTERNS:
                for match in pattern.finditer(body[:400_000]):
                    value = match.group(0)
                    key = util.stable_hash(value)
                    if key in seen_values:
                        continue
                    seen_values.add(key)
                    severity = "high" if name in ("AWS access key", "AWS secret key", "private key", "Stripe secret", "Google API key") else "medium"
                    ctx.report(Finding(
                        check_id=self.id, title=f"Potential secret in client-side content: {name}",
                        severity=severity, category=self.category, url=url,
                        description=f"A string matching the {name} pattern was served to the browser. Any visitor can read it.",
                        evidence=value[:120], remediation="Revoke and rotate the credential, then move it to server-side configuration and remove it from the bundle.",
                        cwe="CWE-798", owasp="A02:2021 Cryptographic Failures",
                        confidence="high" if severity == "high" else "medium",
                        extra={"pattern": name},
                    ))
                    if len(seen_values) > 40:
                        break
        for item in ctx.fp.retired:
            ctx.report(Finding(
                check_id=self.id, title=f"Outdated JavaScript library: {item['name']} {item['version']}",
                severity="medium", category="outdated", url=ctx.target.base_url,
                description=f"{item['name']} {item['version']} predates {item['fixed']} and has publicly known issues. Confirm the exact advisory for the loaded build.",
                evidence=item.get("evidence", ""),
                remediation="Upgrade the library to the current supported release and pin it in the build.",
                cwe="CWE-1104", owasp="A06:2021 Vulnerable and Outdated Components",
                confidence="low", extra=item,
            ))


# --------------------------------------------------------------------------- #
class CsrfCheck(Check):
    id = "csrf"
    name = "CSRF token heuristics"
    category = "authentication"

    def run(self, ctx: Context) -> None:
        forms = [f for f in ctx.crawl.forms if str(f.get("method", "")).upper() == "POST"]
        for form in forms[:12]:
            fields = [str(x).lower() for x in form.get("fields", [])]
            if not fields:
                continue
            has_token = any(any(t in name for t in ("csrf", "token", "nonce", "authenticity")) for name in fields)
            has_password = any(name in ("password", "passwd", "pwd") for name in fields)
            if has_token:
                continue
            ctx.report(Finding(
                check_id=self.id, title="POST form without an anti-CSRF token",
                severity="low" if not has_password else "medium", category=self.category,
                url=form.get("url", ctx.target.base_url), method="POST",
                description="The form performs a POST but does not carry a per-session anti-CSRF token. If the session cookie is not SameSite, another site can submit it.",
                evidence=f"action={form.get('url')} method=POST fields={', '.join(fields)}",
                remediation="Add a per-session, unpredictable anti-CSRF token and validate it server-side; also set SameSite=Lax/Strict.",
                cwe="CWE-352", owasp="A01:2021 Broken Access Control",
                references=["https://owasp.org/www-project-cheat-sheets/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html"],
                confidence="low",
            ))
