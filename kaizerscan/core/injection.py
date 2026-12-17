"""Injection checks (phase 2).

SQLi, XSS, LFI/RFI, SSTI, command injection, SSRF, XXE, open redirect, CRLF,
NoSQL/LDAP/XPath error probes, HPP, IDOR candidates, JWT and Host header.

Techniques are documented in research/NOTES.md.  Time-based probes sleep for a
few seconds; nothing here writes files or executes a command beyond a sleep.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
from typing import Any

from .. import util
from . import payloads
from .context import Context
from .models import Finding


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def _db_error(text: str | None) -> tuple[str, str] | None:
    text = text or ""
    for db, pattern in payloads.DB_ERRORS:
        match = pattern.search(text)
        if match:
            return db, match.group(0)[:120]
    return None


def _snippet(txn: Any, needle: str = "", radius: int = 180) -> str:
    body = txn.resp_body or ""
    if needle and needle in body:
        idx = body.find(needle)
        return body[max(0, idx - radius): idx + len(needle) + radius]
    return util.truncate(body, radius * 2)


def _response_block(txn: Any) -> str:
    headers = "\n".join(f"{k}: {v}" for k, v in list((txn.resp_headers or {}).items())[:14])
    return f"HTTP {txn.status}\n{headers}\n\n{util.truncate(txn.resp_body, 1600)}"


def _request_block(txn: Any) -> str:
    return util.curl_cmd(txn.method, txn.url, txn.req_headers, txn.req_body or None)


def _sim(a: str | None, b: str | None) -> float:
    return util.similarity(a or "", b or "")


def _time_ok(test: Any, base: Any, threshold: float = 2.2, margin: float = 1.6) -> bool:
    if test is None or test.error or base is None:
        return False
    if test.elapsed_ms < threshold * 1000:
        return False
    return (test.elapsed_ms - base.elapsed_ms) >= margin * 1000


class Check:
    id = "base"
    name = "base"
    category = "injection"
    phase = 2
    intrusive = True

    def run(self, ctx: Context) -> None:  # pragma: no cover
        raise NotImplementedError


# --------------------------------------------------------------------------- #
class SqliCheck(Check):
    id = "sqli"
    name = "SQL injection"
    category = "injection"

    def run(self, ctx: Context) -> None:
        params = ctx.params(limit=24)
        hits = 0
        for p in params:
            if ctx.stopped or ctx.client.exhausted or hits >= 3:
                return
            base = ctx.baseline(p)
            if base is None or base.status is None:
                continue
            base_err = _db_error(base.resp_body)
            # -- error based ------------------------------------------------- #
            for token in payloads.SQL_ERROR_TOKENS[:6]:
                txn = ctx.send(p, token, detail=True)
                if txn is None or txn.status is None:
                    continue
                found = _db_error(txn.resp_body)
                if found and not base_err:
                    db, signature = found
                    ctx.report(Finding(
                        check_id=self.id, title=f"SQL injection (error-based, {db})",
                        severity="critical", category=self.category, url=txn.url,
                        method=p.method, param=p.name, confidence="high",
                        description=f"Injecting {token!r} into '{p.name}' produced a {db} error, proving the value reaches a SQL query unparameterised.",
                        evidence=f"payload={token}\nDBMS={db}\nmatched={signature}\n\n{_snippet(txn, signature)}",
                        request=_request_block(txn), response=_response_block(txn),
                        remediation="Use parameterised queries/ORM bindings; never concatenate input into SQL. Add a WAF as defence in depth only.",
                        cwe="CWE-89", owasp="A03:2021 Injection",
                        references=["https://owasp.org/www-community/attacks/SQL_Injection"],
                        poc=util.curl_cmd(txn.method, util.set_query_param(txn.url, p.name, token) if p.method == "GET" else txn.url,
                                          txn.req_headers, txn.req_body or None),
                        extra={"dbms": db, "payload": token},
                    ))
                    hits += 1
                    break
            if ctx.stopped or hits >= 3:
                break
            # -- boolean based ----------------------------------------------- #
            confirmations = 0
            evidence = []
            for pair in payloads.SQL_BOOLEAN[:5]:
                a, b = util.random_int(6), util.random_int(6)
                tpay = pair.true.format(a=a, b=b)
                fpay = pair.false.format(a=a, b=b)
                t_txn = ctx.send(p, tpay)
                f_txn = ctx.send(p, fpay)
                if not t_txn or not f_txn or t_txn.status is None or f_txn.status is None:
                    continue
                sim_t = _sim(base.resp_body, t_txn.resp_body)
                sim_f = _sim(base.resp_body, f_txn.resp_body)
                diff = _sim(t_txn.resp_body, f_txn.resp_body)
                evidence.append(f"{pair.name}: sim(base,true)={sim_t:.3f} sim(base,false)={sim_f:.3f} sim(true,false)={diff:.3f}")
                if sim_t >= 0.97 and (sim_t - sim_f) >= 0.08 and diff < 0.97:
                    confirmations += 1
                if confirmations >= 2:
                    ctx.report(Finding(
                        check_id=self.id, title="SQL injection (boolean-based blind)",
                        severity="high", category=self.category, url=t_txn.url,
                        method=p.method, param=p.name, confidence="high",
                        description=f"True/false SQL predicates injected into '{p.name}' produced significantly different responses while the true payload matched the baseline. This is blind SQL injection.",
                        evidence="\n".join(evidence),
                        request=_request_block(t_txn), response=_response_block(t_txn),
                        remediation="Use parameterised queries; enforce least-privilege database accounts.",
                        cwe="CWE-89", owasp="A03:2021 Injection",
                        poc=util.curl_cmd(t_txn.method, t_txn.url, t_txn.req_headers, t_txn.req_body or None),
                        extra={"pairs": evidence},
                    ))
                    hits += 1
                    break
            if hits >= 3:
                break
            # -- time based -------------------------------------------------- #
            if not ctx.intrusive or base.elapsed_ms > 1500:
                continue
            for probe in payloads.SQL_TIME[:3]:
                if ctx.stopped:
                    break
                payload = probe.payload.format(s=3)
                if ctx.fp.waf:
                    payload = payloads.tamper(payload, ("space2comment",))
                timed = ctx.send(p, payload)
                if _time_ok(timed, base, threshold=2.3, margin=1.9):
                    delay = (timed.elapsed_ms - base.elapsed_ms) / 1000.0
                    ctx.report(Finding(
                        check_id=self.id, title=f"SQL injection (time-based blind, {probe.db})",
                        severity="high", category=self.category, url=timed.url,
                        method=p.method, param=p.name, confidence="high",
                        description=f"Injecting a {probe.db} sleep payload into '{p.name}' delayed the response by {delay:.1f}s versus a {base.elapsed_ms/1000:.2f}s baseline, confirming blind SQL injection.",
                        evidence=f"payload={payload}\nbaseline={base.elapsed_ms:.0f}ms\ninjected={timed.elapsed_ms:.0f}ms",
                        request=_request_block(timed), response=_response_block(timed),
                        remediation="Use parameterised queries; enforce least-privilege database accounts.",
                        cwe="CWE-89", owasp="A03:2021 Injection",
                        poc=util.curl_cmd(timed.method, timed.url, timed.req_headers, timed.req_body or None),
                        extra={"dbms": probe.db, "payload": payload},
                    ))
                    hits += 1
                    break


# --------------------------------------------------------------------------- #
def xss_context(body: str, marker: str) -> tuple[str, str]:
    idx = body.find(marker)
    if idx < 0:
        return "", ""
    before = body[max(0, idx - 500): idx]
    low = before.lower()
    if low.rfind("<script") > low.rfind("</script"):
        return "script", before[-160:]
    if low.rfind("<!--") > low.rfind("-->"):
        return "comment", before[-160:]
    lt, gt = before.rfind("<"), before.rfind(">")
    if lt > gt:
        tag = before[lt:]
        if re.search(r"(href|src|action|formaction|data)\s*=\s*[\"']?[^\"']*$", tag, re.I):
            return "url", tag[-160:]
        return "attribute", tag[-160:]
    return "html", before[-160:]


class XssCheck(Check):
    id = "xss"
    name = "Cross-site scripting"
    category = "injection"

    def run(self, ctx: Context) -> None:
        params = ctx.params(limit=36)
        hits = 0
        for p in params:
            if ctx.stopped or ctx.client.exhausted or hits >= 2:
                break
            token = util.random_token(7, prefix="")
            marker = "kzr" + token
            probe = ctx.send(p, marker, detail=True)
            if probe is None or marker not in (probe.resp_body or ""):
                continue
            context, before = xss_context(probe.resp_body, marker)
            candidates = payloads.XSS_CONTEXTS.get(context, payloads.XSS_CONTEXTS["html"])
            tried = 0
            for template in candidates:
                if ctx.stopped or tried >= 3:
                    break
                tried += 1
                rendered = template.replace("{tok}", marker)
                txn = ctx.send(p, rendered, detail=True)
                if txn is None or rendered not in (txn.resp_body or ""):
                    continue
                ctx.report(Finding(
                    check_id=self.id, title=f"Reflected cross-site scripting ({context} context)",
                    severity="high", category=self.category, url=txn.url,
                    method=p.method, param=p.name, confidence="high",
                    description=f"The payload was returned verbatim in a {context} context, so the browser executes attacker-controlled JavaScript.",
                    evidence=f"payload={rendered}\ncontext={context}\nbefore={before}\n\n{_snippet(txn, rendered)}",
                    request=_request_block(txn), response=_response_block(txn),
                    remediation="Context-aware output encoding, a strict CSP, and avoid innerHTML/document.write for untrusted data.",
                    cwe="CWE-79", owasp="A03:2021 Injection",
                    references=["https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html"],
                    poc=util.curl_cmd(txn.method, txn.url, txn.req_headers, txn.req_body or None),
                    extra={"context": context, "payload": rendered},
                ))
                hits += 1
                break
        # DOM sinks - static, reported as a candidate
        for url, body in list((getattr(ctx.crawl, "texts", {}) or {}).items())[:30]:
            sinks = [pat for pat in payloads.DOM_SINKS if re.search(pat, body, re.I)]
            sources = [pat for pat in payloads.DOM_SOURCES if re.search(pat, body, re.I)]
            if sinks and sources:
                ctx.report(Finding(
                    check_id="dom-xss", title="DOM XSS sink reached by a controllable source",
                    severity="low", category=self.category, url=url,
                    description="Static analysis found a DOM sink and a URL/storage source in the same document. Exploitability depends on the data flow; verify with a browser.",
                    evidence=f"sinks={', '.join(sinks[:5])}\nsources={', '.join(sources[:5])}",
                    remediation="Avoid HTML sinks for untrusted data; use textContent and a URL parser, and add CSP.",
                    cwe="CWE-79", owasp="A03:2021 Injection", confidence="low",
                ))
                break


# --------------------------------------------------------------------------- #
class LfiCheck(Check):
    id = "lfi"
    name = "File inclusion"
    category = "injection"

    def run(self, ctx: Context) -> None:
        params = ctx.params(limit=18)
        hits = 0
        for p in params:
            if ctx.stopped or ctx.client.exhausted or hits >= 2:
                break
            base = ctx.baseline(p)
            for probe in payloads.LFI_PROBES:
                if ctx.stopped or ctx.client.exhausted:
                    return
                txn = ctx.send(p, probe.payload, detail=True)
                if txn is None:
                    continue
                body = txn.resp_body or ""
                if probe.signature.lower() not in body.lower():
                    continue
                if base is not None and probe.signature.lower() in (base.resp_body or "").lower():
                    continue
                decoded = ""
                if "base64" in probe.name:
                    b64 = re.search(r"[A-Za-z0-9+/=]{40,}", body)
                    if b64:
                        try:
                            decoded = base64.b64decode(b64.group(0))[:300].decode("utf-8", "replace")
                        except Exception:
                            pass
                ctx.report(Finding(
                    check_id=self.id, title=f"Local file inclusion ({probe.name})",
                    severity="critical", category=self.category, url=txn.url,
                    method=p.method, param=p.name, confidence="high",
                    description=f"Injecting {probe.payload!r} into '{p.name}' returned content from a local file. This often escalates to RCE through log poisoning or PHP wrappers.",
                    evidence=f"payload={probe.payload}\nsignature={probe.signature}\n\n{_snippet(txn, probe.signature)}" + (f"\n\ndecoded:\n{decoded}" if decoded else ""),
                    request=_request_block(txn), response=_response_block(txn),
                    remediation="Never build file paths from user input; use an allow-list map, canonicalise paths and disable remote wrappers.",
                    cwe="CWE-98", owasp="A03:2021 Injection",
                    references=["https://owasp.org/www-community/attacks/Path_Traversal"],
                    poc=util.curl_cmd(txn.method, txn.url, txn.req_headers, txn.req_body or None),
                    extra={"probe": probe.name, "payload": probe.payload},
                ))
                hits += 1
                break
        # RFI via callback
        if ctx.callback is not None and ctx.callback.running and hits == 0:
            for p in ctx.params(limit=8):
                if ctx.stopped:
                    break
                token, url = ctx.callback.make(f"rfi:{p.name}")
                txn = ctx.send(p, url)
                if txn is not None and ctx.callback.wait(token, timeout=3.0):
                    ctx.report(Finding(
                        check_id="rfi", title="Remote file inclusion (out-of-band confirmed)",
                        severity="critical", category=self.category, url=txn.url,
                        method=p.method, param=p.name, confidence="high",
                        description="The application fetched a URL supplied in the parameter and called back to the listener, which is remote file inclusion / server-side fetch.",
                        evidence=f"callback={url}\npayload={url}",
                        request=_request_block(txn), response=_response_block(txn),
                        remediation="Do not fetch user-controlled URLs; use an allow-list of hosts and disable remote includes.",
                        cwe="CWE-98", owasp="A03:2021 Injection",
                        poc=util.curl_cmd(txn.method, txn.url, txn.req_headers, txn.req_body or None),
                    ))
                    break


# --------------------------------------------------------------------------- #
class SstiCheck(Check):
    id = "ssti"
    name = "Server-side template injection"
    category = "injection"

    def run(self, ctx: Context) -> None:
        hits = 0
        for p in ctx.params(limit=20):
            if ctx.stopped or ctx.client.exhausted or hits >= 2:
                break
            base = ctx.baseline(p)
            if base is None:
                continue
            a, b = 137, 911
            product = str(a * b)
            for probe in payloads.ssti_probes(a, b):
                if ctx.stopped:
                    return
                txn = ctx.send(p, probe.template, detail=True)
                if txn is None:
                    continue
                body = txn.resp_body or ""
                if probe.expected in body and probe.expected not in (base.resp_body or ""):
                    ctx.report(Finding(
                        check_id=self.id, title=f"Server-side template injection ({probe.engine})",
                        severity="critical", category=self.category, url=txn.url,
                        method=p.method, param=p.name, confidence="high",
                        description=f"The template expression {probe.template!r} was evaluated to {probe.expected}, proving server-side template injection. This usually leads to RCE.",
                        evidence=f"payload={probe.template}\nexpected={probe.expected}\n\n{_snippet(txn, probe.expected)}",
                        request=_request_block(txn), response=_response_block(txn),
                        remediation="Do not embed user input in templates; use logic-less templates or sandboxed engines, and keep template engines patched.",
                        cwe="CWE-1336", owasp="A03:2021 Injection",
                        references=["https://portswigger.net/web-security/server-side-template-injection"],
                        poc=util.curl_cmd(txn.method, txn.url, txn.req_headers, txn.req_body or None),
                        extra={"engine": probe.engine, "payload": probe.template,
                               "escape_example": payloads.SSTI_ESCAPE.get(probe.engine.split("/")[0], "")},
                    ))
                    hits += 1
                    break
            if ctx.client.exhausted:
                break


# --------------------------------------------------------------------------- #
class CmdiCheck(Check):
    id = "cmdi"
    name = "OS command injection"
    category = "injection"

    def run(self, ctx: Context) -> None:
        if not ctx.intrusive:
            return
        for p in ctx.params(limit=8):
            if ctx.stopped or ctx.client.exhausted:
                return
            base = ctx.baseline(p)
            if base is None or base.elapsed_ms > 1800:
                continue
            for probe in payloads.cmdi_probes(3):
                if ctx.stopped:
                    return
                payload = probe.payload.replace("{s}", "3").replace("{n}", "4")
                txn = ctx.send(p, payload)
                if txn is None or txn.error:
                    continue
                if (txn.elapsed_ms - base.elapsed_ms) < 1900 or txn.elapsed_ms < 2300:
                    continue
                delay = (txn.elapsed_ms - base.elapsed_ms) / 1000.0
                ctx.report(Finding(
                    check_id=self.id, title=f"OS command injection ({probe.os}, time-based)",
                    severity="critical", category=self.category, url=txn.url,
                    method=p.method, param=p.name, confidence="high",
                    description=f"A {probe.os} shell metacharacter payload delayed the response by {delay:.1f}s while the baseline took {base.elapsed_ms/1000:.2f}s, proving command execution.",
                    evidence=f"payload={payload}\nbaseline={base.elapsed_ms:.0f}ms\ninjected={txn.elapsed_ms:.0f}ms",
                    request=_request_block(txn), response=_response_block(txn),
                    remediation="Avoid shell invocation; use argument vectors/APIs, strict allow-lists and drop privileges.",
                    cwe="CWE-78", owasp="A03:2021 Injection",
                    references=["https://owasp.org/www-community/attacks/Command_Injection"],
                    poc=util.curl_cmd(txn.method, txn.url, txn.req_headers, txn.req_body or None),
                    extra={"os": probe.os, "payload": payload},
                ))
                return


# --------------------------------------------------------------------------- #
class SsrfCheck(Check):
    id = "ssrf"
    name = "Server-side request forgery"
    category = "injection"

    def run(self, ctx: Context) -> None:
        candidates = ctx.url_params(limit=24)
        if not candidates:
            return
        hits = 0
        for p in candidates:
            if ctx.stopped or ctx.client.exhausted or hits >= 2:
                return
            for target in payloads.SSRF_TARGETS:
                if ctx.stopped:
                    return
                txn = ctx.send(p, target.url, allow_redirects=False, detail=True)
                if txn is None:
                    continue
                body = txn.resp_body or ""
                if target.signature and target.signature.lower() in body.lower():
                    base = ctx.baseline(p)
                    if base is not None and target.signature.lower() in (base.resp_body or "").lower():
                        continue
                    ctx.report(Finding(
                        check_id=self.id, title=f"Server-side request forgery ({target.name})",
                        severity="critical" if target.name not in ("local-file", "local-file-win") else "high",
                        category=self.category, url=txn.url, method=p.method, param=p.name,
                        confidence="high",
                        description=f"The parameter fetched {target.url} and returned content matching {target.signature!r}. The server can be made to request internal or cloud metadata resources.",
                        evidence=f"payload={target.url}\nsignature={target.signature}\n\n{_snippet(txn, target.signature)}",
                        request=_request_block(txn), response=_response_block(txn),
                        remediation="Allow-list destinations, block link-local/metadata ranges, and require egress filtering.",
                        cwe="CWE-918", owasp="A10:2021 Server-Side Request Forgery",
                        references=["https://owasp.org/www-community/attacks/Server_Side_Request_Forgery"],
                        poc=util.curl_cmd(txn.method, txn.url, txn.req_headers, txn.req_body or None),
                        extra={"target": target.name, "payload": target.url},
                    ))
                    hits += 1
                    break
            if ctx.callback is not None and ctx.callback.running and hits < 2:
                token, cb = ctx.callback.make(f"ssrf:{p.name}")
                txn = ctx.send(p, cb, allow_redirects=False)
                if txn is not None and ctx.callback.wait(token, timeout=4.0):
                    ctx.report(Finding(
                        check_id=self.id, title="Server-side request forgery (blind, OOB confirmed)",
                        severity="high", category=self.category, url=txn.url,
                        method=p.method, param=p.name, confidence="high",
                        description="The target connected back to the listener after receiving a URL in the parameter, proving server-side request forgery.",
                        evidence=f"callback={cb}",
                        request=_request_block(txn), response=_response_block(txn),
                        remediation="Allow-list destinations and require egress filtering.",
                        cwe="CWE-918", owasp="A10:2021 Server-Side Request Forgery",
                    ))
                    hits += 1


# --------------------------------------------------------------------------- #
class XxeCheck(Check):
    id = "xxe"
    name = "XML external entity injection"
    category = "injection"

    def run(self, ctx: Context) -> None:
        candidates: list[tuple[str, str]] = []
        for ep in ctx.crawl.endpoints:
            low = ep.url.lower()
            if any(word in low for word in ("xml", "soap", "import", "upload", "feed", "rss", "api")):
                candidates.append((ep.url, ep.method))
        for form in ctx.crawl.forms[:10]:
            candidates.append((form.get("url", ""), "POST"))
        candidates.append((ctx.target.base_url, "POST"))
        seen: set[str] = set()
        for url, method in candidates:
            if not url or url in seen or ctx.stopped or ctx.client.exhausted:
                continue
            seen.add(url)
            for probe in ("passwd", "winini"):
                uri = "file:///etc/passwd" if probe == "passwd" else "file:///c:/windows/win.ini"
                body = payloads.XXE_FILE.replace("{uri}", uri)
                txn = ctx.client.post(url, data=body, headers={"Content-Type": "application/xml"},
                                      label="xxe", detail=True)
                if txn is None:
                    continue
                signature = "root:x:0:0" if probe == "passwd" else "[extensions]"
                if signature in (txn.resp_body or ""):
                    ctx.report(Finding(
                        check_id=self.id, title="XML external entity injection (file read)",
                        severity="critical", category=self.category, url=url, method="POST",
                        confidence="high",
                        description=f"An XML body defining an external entity read {uri} and included it in the response.",
                        evidence=f"payload:\n{body}\n\n{_snippet(txn, signature)}",
                        request=_request_block(txn), response=_response_block(txn),
                        remediation="Disable DOCTYPE/external entities in the XML parser (XXE-safe configuration) and prefer JSON.",
                        cwe="CWE-611", owasp="A05:2021 Security Misconfiguration",
                        references=["https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html"],
                        poc=util.curl_cmd("POST", url, {"Content-Type": "application/xml"}, body),
                    ))
                    return
            if ctx.callback is not None and ctx.callback.running:
                token, cb = ctx.callback.make("xxe")
                body = payloads.XXE_OOB.replace("{callback}", cb)
                txn = ctx.client.post(url, data=body, headers={"Content-Type": "application/xml"},
                                      label="xxe-oob", detail=True)
                if txn is not None and ctx.callback.wait(token, timeout=4.0):
                    ctx.report(Finding(
                        check_id=self.id, title="XML external entity injection (blind, OOB confirmed)",
                        severity="high", category=self.category, url=url, method="POST",
                        confidence="high",
                        description="The XML parser resolved an external parameter entity and fetched the callback URL.",
                        evidence=f"payload:\n{body}\ncallback={cb}",
                        request=_request_block(txn), response=_response_block(txn),
                        remediation="Disable external entities and DTD processing.",
                        cwe="CWE-611", owasp="A05:2021 Security Misconfiguration",
                    ))
                    return


# --------------------------------------------------------------------------- #
class RedirectCheck(Check):
    id = "redirect"
    name = "Open redirect"
    category = "injection"

    def run(self, ctx: Context) -> None:
        for p in ctx.url_params(limit=30):
            if ctx.stopped or ctx.client.exhausted:
                return
            for payload in payloads.OPEN_REDIRECT_PAYLOADS:
                txn = ctx.send(p, payload, allow_redirects=False, detail=True)
                if txn is None:
                    continue
                location = txn.resp_headers.get("Location") or txn.resp_headers.get("location") or ""
                body = txn.resp_body or ""
                target_host = ""
                if location:
                    try:
                        target_host = urllib_parse_host(location)
                    except Exception:
                        target_host = ""
                meta = re.search(r"http-equiv=[\"']?refresh[^>]+url=([^\"'>]+)", body, re.I)
                js = re.search(r"(?:location(?:\.href)?|window\.location)\s*=\s*[\"']([^\"']+)", body, re.I)
                reflected = target_host == payloads.REDIRECT_MARKER_HOST
                if not reflected and meta and payloads.REDIRECT_MARKER_HOST in meta.group(1):
                    reflected = True
                    location = meta.group(1)
                if not reflected and js and payloads.REDIRECT_MARKER_HOST in js.group(1):
                    reflected = True
                    location = js.group(1)
                if not reflected:
                    continue
                ctx.report(Finding(
                    check_id=self.id, title="Open redirect",
                    severity="medium", category=self.category, url=txn.url,
                    method=p.method, param=p.name, confidence="high",
                    description=f"The parameter controls a redirect target and accepted {payload!r}, sending the browser to {payloads.REDIRECT_MARKER_HOST}. This enables phishing and OAuth token theft.",
                    evidence=f"payload={payload}\nLocation: {location}",
                    request=_request_block(txn), response=_response_block(txn),
                    remediation="Accept only relative paths or an explicit host allow-list; never reflect user input into Location/meta refresh.",
                    cwe="CWE-601", owasp="A01:2021 Broken Access Control",
                    references=["https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html"],
                    poc=util.curl_cmd(txn.method, txn.url, txn.req_headers, txn.req_body or None),
                ))
                return


def urllib_parse_host(url: str) -> str:
    import urllib.parse
    if "://" not in url and url.startswith("//"):
        url = "http:" + url
    try:
        return (urllib.parse.urlsplit(url).hostname or "").lower()
    except Exception:
        return ""


# --------------------------------------------------------------------------- #
class CrlfCheck(Check):
    id = "crlf"
    name = "CRLF / header injection"
    category = "injection"

    def run(self, ctx: Context) -> None:
        for p in ctx.params(limit=30):
            if ctx.stopped or ctx.client.exhausted:
                return
            token = util.random_token(8)
            for template in payloads.CRLF_PAYLOADS[:2]:
                payload = template.replace("{tok}", token)
                txn = ctx.send(p, payload, allow_redirects=False, detail=True)
                if txn is None:
                    continue
                injected = [k for k in (txn.resp_headers or {}) if "kzr-injected" in k.lower()]
                if injected:
                    ctx.report(Finding(
                        check_id=self.id, title="CRLF injection / HTTP response splitting",
                        severity="high", category=self.category, url=txn.url,
                        method=p.method, param=p.name, confidence="high",
                        description="A newline sequence in the parameter created an attacker-controlled response header.",
                        evidence=f"payload={payload}\nheader={injected[0]}: {txn.resp_headers.get(injected[0])}",
                        request=_request_block(txn), response=_response_block(txn),
                        remediation="Reject CR/LF in header values; use framework APIs that encode headers.",
                        cwe="CWE-113", owasp="A03:2021 Injection",
                        poc=util.curl_cmd(txn.method, txn.url, txn.req_headers, txn.req_body or None),
                    ))
                    return


# --------------------------------------------------------------------------- #
class NosqlCheck(Check):
    id = "nosql"
    name = "NoSQL injection"
    category = "injection"

    def run(self, ctx: Context) -> None:
        for p in ctx.params(limit=16):
            if ctx.stopped or ctx.client.exhausted:
                return
            base = ctx.baseline(p)
            for payload in payloads.NOSQL_PAYLOADS[:3]:
                txn = ctx.send(p, payload, detail=True)
                if txn is None:
                    continue
                body = txn.resp_body or ""
                m = re.search(r"MongoError|BSONTypeError|CastError|not authorized on|unknown operator|Cannot read propert", body, re.I)
                if m and not re.search(r"MongoError|BSONTypeError|CastError", base.resp_body or "", re.I):
                    ctx.report(Finding(
                        check_id=self.id, title="NoSQL injection (operator accepted)",
                        severity="high", category=self.category, url=txn.url,
                        method=p.method, param=p.name, confidence="medium",
                        description="A MongoDB query operator sent through the parameter reached the database and changed its error behaviour.",
                        evidence=f"payload={payload}\nmatched={m.group(0)}\n\n{_snippet(txn, m.group(0))}",
                        request=_request_block(txn), response=_response_block(txn),
                        remediation="Validate types, reject operators in user input, and use parameterised query builders.",
                        cwe="CWE-943", owasp="A03:2021 Injection",
                    ))
                    return


# --------------------------------------------------------------------------- #
class LdapCheck(Check):
    id = "ldap"
    name = "LDAP injection"
    category = "injection"

    def run(self, ctx: Context) -> None:
        for p in ctx.params(limit=12):
            if ctx.stopped or ctx.client.exhausted:
                return
            base = ctx.baseline(p)
            for payload in payloads.LDAP_PAYLOADS[:2]:
                txn = ctx.send(p, payload, detail=True)
                if txn is None:
                    continue
                m = payloads.LDAP_ERRORS.search(txn.resp_body or "")
                if m and not payloads.LDAP_ERRORS.search(base.resp_body or ""):
                    ctx.report(Finding(
                        check_id=self.id, title="LDAP injection (error-based)",
                        severity="medium", category=self.category, url=txn.url,
                        method=p.method, param=p.name, confidence="medium",
                        description="LDAP filter syntax in the parameter produced a directory error, indicating unescaped concatenation.",
                        evidence=f"payload={payload}\nmatched={m.group(0)}",
                        request=_request_block(txn), response=_response_block(txn),
                        remediation="Escape LDAP filter metacharacters and validate input against a strict pattern.",
                        cwe="CWE-90", owasp="A03:2021 Injection",
                    ))
                    return


class XpathCheck(Check):
    id = "xpath"
    name = "XPath injection"
    category = "injection"

    def run(self, ctx: Context) -> None:
        for p in ctx.params(limit=12):
            if ctx.stopped or ctx.client.exhausted:
                return
            base = ctx.baseline(p)
            for payload in payloads.XPATH_PAYLOADS[:2]:
                txn = ctx.send(p, payload, detail=True)
                if txn is None:
                    continue
                m = payloads.XPATH_ERRORS.search(txn.resp_body or "")
                if m and not payloads.XPATH_ERRORS.search(base.resp_body or ""):
                    ctx.report(Finding(
                        check_id=self.id, title="XPath injection (error-based)",
                        severity="medium", category=self.category, url=txn.url,
                        method=p.method, param=p.name, confidence="medium",
                        description="XPath syntax in the parameter produced a parser error, indicating unescaped concatenation.",
                        evidence=f"payload={payload}\nmatched={m.group(0)}",
                        request=_request_block(txn), response=_response_block(txn),
                        remediation="Use parameterised XPath or escape quotes/brackets; validate input.",
                        cwe="CWE-643", owasp="A03:2021 Injection",
                    ))
                    return


# --------------------------------------------------------------------------- #
class HppCheck(Check):
    id = "hpp"
    name = "HTTP parameter pollution"
    category = "injection"

    def run(self, ctx: Context) -> None:
        for ep in ctx.crawl.endpoints[:12]:
            if ctx.stopped or ctx.client.exhausted:
                return
            params = [p for p in ep.params if p.location == "query"]
            if not params:
                continue
            p = params[0]
            base = ctx.client.get(p.url, label="hpp-base", detail=False)
            dup = p.url + ("&" if "?" in p.url else "?") + f"{p.name}=1&{p.name}=2"
            txn = ctx.client.get(dup, label="hpp", detail=False)
            if base is None or txn is None:
                continue
            if txn.status == base.status and _sim(base.resp_body, txn.resp_body) < 0.85:
                ctx.report(Finding(
                    check_id=self.id, title="HTTP parameter pollution changes application behaviour",
                    severity="low", category=self.category, url=dup,
                    description="Repeating the parameter with two values produced a different response, which can bypass validation or access-control checks that read only one value.",
                    evidence=f"baseline_len={len(base.resp_body or '')}\nduplicate_len={len(txn.resp_body or '')}\nsimilarity={_sim(base.resp_body, txn.resp_body):.3f}",
                    request=_request_block(txn), response=_response_block(txn),
                    remediation="Define a single canonical value per parameter and reject duplicates.",
                    cwe="CWE-235", owasp="A03:2021 Injection", confidence="low",
                ))
                return


# --------------------------------------------------------------------------- #
IDOR_HINTS = ("id", "user", "uid", "account", "order", "invoice", "doc", "file", "record", "profile", "customer", "item")


class IdorCheck(Check):
    id = "idor"
    name = "Potential IDOR"
    category = "access-control"

    def run(self, ctx: Context) -> None:
        for p in ctx.params(limit=24):
            if ctx.stopped or ctx.client.exhausted:
                return
            value = (p.value or "").strip()
            if not value.isdigit():
                continue
            if not any(hint in p.name.lower() for hint in IDOR_HINTS):
                continue
            base = ctx.baseline(p)
            if base is None or base.status != 200:
                continue
            other = str(int(value) + 1)
            txn = ctx.send(p, other, detail=True)
            if txn is None or txn.status != 200:
                continue
            sim = _sim(base.resp_body, txn.resp_body)
            if sim < 0.8 and len((txn.resp_body or "")) > 200:
                ctx.report(Finding(
                    check_id=self.id, title="Potential IDOR on a numeric object identifier",
                    severity="medium", category=self.category, url=txn.url,
                    method=p.method, param=p.name, confidence="low",
                    description=f"Changing '{p.name}' from {value} to {other} returned a different object without any visible authorization challenge. This is a candidate, not proof - verify with two accounts.",
                    evidence=f"baseline_len={len(base.resp_body or '')}\ntampered_len={len(txn.resp_body or '')}\nsimilarity={sim:.3f}",
                    request=_request_block(txn), response=_response_block(txn),
                    remediation="Authorise every object access server-side against the authenticated subject; use unpredictable identifiers.",
                    cwe="CWE-639", owasp="A01:2021 Broken Access Control",
                ))
                return


# --------------------------------------------------------------------------- #
def _b64url_decode(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


class JwtCheck(Check):
    id = "jwt"
    name = "JWT weaknesses"
    category = "authentication"

    def run(self, ctx: Context) -> None:
        tokens: set[str] = set()
        txns = [ctx.data.get("base_txn")]
        for txn in txns:
            if txn is None:
                continue
            blob = "\n".join([str(txn.resp_headers), txn.resp_body or ""])
            tokens.update(re.findall(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{0,}", blob))
        for body in list((getattr(ctx.crawl, "texts", {}) or {}).values())[:20]:
            tokens.update(re.findall(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{0,}", body or ""))
        for token in list(tokens)[:5]:
            parts = token.split(".")
            if len(parts) < 2:
                continue
            try:
                header = json.loads(_b64url_decode(parts[0]))
                payload = json.loads(_b64url_decode(parts[1]))
            except Exception:
                continue
            alg = str(header.get("alg", "")).lower()
            if alg == "none":
                ctx.report(Finding(
                    check_id=self.id, title="JWT uses alg=none",
                    severity="high", category=self.category, url=ctx.target.base_url,
                    description="A token is signed with the 'none' algorithm, which accepts unsigned tokens.",
                    evidence=json.dumps(header), remediation="Reject alg=none on the server.",
                    cwe="CWE-347", owasp="A02:2021 Cryptographic Failures", confidence="high",
                ))
                continue
            if alg.startswith("hs"):
                for key in payloads.JWT_WEAK_KEYS:
                    signing = parts[0] + "." + parts[1]
                    digest = hmac.new(key.encode(), signing.encode(), hashlib.sha256).digest()
                    expected = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
                    if expected == parts[2]:
                        ctx.report(Finding(
                            check_id=self.id, title="JWT signed with a weak HMAC secret",
                            severity="critical", category=self.category, url=ctx.target.base_url,
                            description=f"The HMAC key is the common value {key!r}; anyone can forge tokens with arbitrary claims.",
                            evidence=f"alg={alg}\nsecret={key}\nclaims={json.dumps(payload)[:300]}",
                            remediation="Use a long random secret (32+ bytes) or asymmetric keys, and rotate immediately.",
                            cwe="CWE-798", owasp="A02:2021 Cryptographic Failures", confidence="high",
                            extra={"secret": key, "claims": payload},
                        ))
                        break
                else:
                    ctx.report(Finding(
                        check_id=self.id, title="JWT detected in client-accessible content",
                        severity="info", category=self.category, url=ctx.target.base_url,
                        description="A JWT is exposed to the browser. Review its lifetime, storage and claims (role/admin).",
                        evidence=json.dumps({"header": header, "claims": payload})[:400],
                        remediation="Store tokens in HttpOnly cookies, keep lifetimes short, and avoid sensitive claims.",
                        cwe="CWE-522", owasp="A07:2021 Identification and Authentication Failures", confidence="medium",
                    ))


# --------------------------------------------------------------------------- #
class HostHeaderCheck(Check):
    id = "hostheader"
    name = "Host header injection"
    category = "injection"

    def run(self, ctx: Context) -> None:
        token = "kzr" + util.random_token(8, prefix="") + ".example"
        txn = ctx.client.get(
            ctx.target.base_url, headers={"Host": token}, allow_redirects=False,
            label="host-header", detail=True,
        )
        if txn is None:
            return
        location = txn.resp_headers.get("Location") or txn.resp_headers.get("location") or ""
        body = txn.resp_body or ""
        if token in location or token in body:
            ctx.report(Finding(
                check_id=self.id, title="Host header injection",
                severity="medium", category=self.category, url=ctx.target.base_url,
                description="The supplied Host header was reflected into the response or redirect target. This can poison password-reset links and caches.",
                evidence=f"Host: {token}\nLocation: {location}\nreflected_in_body={token in body}",
                request=_request_block(txn), response=_response_block(txn),
                remediation="Validate the Host header against an allow-list and generate absolute URLs from configuration.",
                cwe="CWE-644", owasp="A03:2021 Injection", confidence="medium",
            ))
