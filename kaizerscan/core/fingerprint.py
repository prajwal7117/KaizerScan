"""Technology, server and WAF fingerprinting.

Signature tables follow the source review of wafw00f (header/cookie/body
matchers plus an attack-response pass) and the common WhatWeb/Wappalyzer
header+cookie+body model.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from .. import util
from . import payloads
from .http import HttpClient, Txn


@dataclass
class Fingerprint:
    title: str = ""
    server: str = ""
    powered_by: str = ""
    generator: str = ""
    ip: str = ""
    tech: list[dict] = field(default_factory=list)
    waf: list[str] = field(default_factory=list)
    cookies: list[str] = field(default_factory=list)
    headers: dict[str, str] = field(default_factory=dict)
    retired: list[dict] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def names(self) -> list[str]:
        return [t["name"] for t in self.tech]


def _match_header(headers: dict[str, str], key: str, pattern: str) -> bool:
    for hk, hv in headers.items():
        if hk.lower() == key.lower() and re.search(pattern, hv or "", re.I):
            return True
    return False


def _header_value(headers: dict[str, str], key: str) -> str:
    for hk, hv in headers.items():
        if hk.lower() == key.lower():
            return hv or ""
    return ""


def detect_tech(txn: Txn, body: str | None = None) -> list[dict]:
    body = body if body is not None else (txn.resp_body or "")
    headers = txn.resp_headers or {}
    cookie_names = "; ".join(headers.get("Set-Cookie", "") or headers.get("set-cookie", ""))
    found: dict[str, dict] = {}
    for sig in payloads.TECH_SIGNATURES:
        hit = ""
        for hk, hv in (sig.get("headers") or {}).items():
            if _match_header(headers, hk, hv):
                hit = f"header {hk}: {hv}"
                break
        if not hit:
            for cookie in sig.get("cookies") or []:
                if re.search(cookie, cookie_names, re.I):
                    hit = f"cookie {cookie}"
                    break
        if not hit and sig.get("body"):
            if re.search(sig["body"], body[:200_000], re.I):
                hit = "body signature"
        if not hit and sig.get("meta"):
            if re.search(sig["meta"], body[:200_000], re.I):
                hit = "meta generator"
        if not hit:
            continue
        version = ""
        if sig.get("version"):
            match = re.search(sig["version"], body[:200_000], re.I)
            version = match.group(1) if match else ""
        found[sig["name"]] = {
            "name": sig["name"], "category": sig.get("category", "other"),
            "version": version, "evidence": hit,
        }
    # HTML5 meta generator and title
    gen = re.search(r"<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']([^\"']+)", body, re.I)
    if gen and not any(t["name"] in gen.group(1) for t in found.values()):
        found["Generator"] = {"name": gen.group(1)[:60], "category": "meta", "version": "", "evidence": "meta generator"}
    return sorted(found.values(), key=lambda t: (t["category"], t["name"]))


def detect_waf(txn: Txn, body: str | None = None) -> list[str]:
    body = body if body is not None else (txn.resp_body or "")
    headers = txn.resp_headers or {}
    cookie_names = "; ".join(headers.get("Set-Cookie", "") or headers.get("set-cookie", ""))
    names: list[str] = []
    for sig in payloads.WAF_SIGNATURES:
        hit = False
        for hk, pattern in sig.get("headers") or []:
            if _match_header(headers, hk, pattern):
                hit = True
                break
        if not hit:
            for pattern in sig.get("cookies") or []:
                if re.search(pattern, cookie_names, re.I):
                    hit = True
                    break
        if not hit:
            for pattern in sig.get("body") or []:
                if re.search(pattern, body[:200_000], re.I):
                    hit = True
                    break
        if hit:
            names.append(sig["name"])
    return names


def detect_retired(body: str, scripts: list[str] | None = None) -> list[dict]:
    corpus = (body or "") + " " + " ".join(scripts or [])
    out: list[dict] = []
    for name, pattern, _, fixed_after in payloads.RETIRED_JS:
        match = re.search(pattern, corpus, re.I)
        if not match:
            continue
        version = match.group(1) if match.groups() else ""
        vtuple = payloads.version_tuple(version)
        if vtuple and vtuple < fixed_after:
            out.append({
                "name": name, "version": version,
                "fixed": ".".join(str(x) for x in fixed_after),
                "evidence": match.group(0)[:80],
            })
    return out


def fingerprint(client: HttpClient, base: str, bus: Any) -> tuple[Fingerprint, Txn | None]:
    fp = Fingerprint()
    txn = client.get(base, label="fingerprint", detail=False)
    if txn is None:
        return fp, None
    fp.headers = dict(txn.resp_headers)
    fp.server = _header_value(txn.resp_headers, "Server")
    fp.powered_by = _header_value(txn.resp_headers, "X-Powered-By")
    fp.ip = ",".join(util.resolve(util.host_of(base))[:3])
    body = txn.resp_body or ""
    title = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
    fp.title = util.oneline(re.sub(r"<[^>]+>", "", title.group(1)), 100) if title else ""
    fp.tech = detect_tech(txn, body)
    fp.waf = detect_waf(txn, body)
    fp.cookies = [c.split("=")[0].strip() for c in (txn.resp_headers.get("Set-Cookie", "") or "").split(",") if "=" in c]
    scripts = re.findall(r"<script[^>]+src=[\"']([^\"']+)", body, re.I)
    fp.retired = detect_retired(body, scripts)
    if fp.title:
        fp.notes.append(f"title: {fp.title}")
    if fp.server:
        fp.notes.append(f"server: {fp.server}")
    if fp.powered_by:
        fp.notes.append(f"x-powered-by: {fp.powered_by}")
    if fp.waf:
        fp.notes.append("waf: " + ", ".join(fp.waf))
    for tech in fp.tech:
        bus.log("tech", f"tech: {tech['name']} {tech['version']}".strip() + f"  ({tech['category']})", **tech)
    if fp.waf:
        bus.warn("waf detected: " + ", ".join(fp.waf))

    # wafw00f-style active pass: a benign probe that looks like an attack
    if client.sent < client.max_requests - 5:
        probe_url = util.add_query_param(base, "kzr", "<script>alert(1)</script>'")
        active = client.get(probe_url, label="waf-probe", detail=False)
        if active is not None:
            for name in detect_waf(active, active.resp_body):
                if name not in fp.waf:
                    fp.waf.append(name)
            if active.status in (403, 406, 429) and active.status != txn.status:
                fp.notes.append(f"active probe blocked with HTTP {active.status} (possible WAF)")
                if not fp.waf:
                    fp.waf.append(f"Unknown WAF (HTTP {active.status} on attack probe)")
    return fp, txn
