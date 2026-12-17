"""Check execution context.

Checks receive one object with the HTTP client, store, terminal bus, crawl
results, fingerprint, callback listener and cancellation flag.  Reporting is
centralised here so dedupe, severity counting and terminal output stay
consistent across every module.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from typing import Any, Iterable

from .. import util
from .callback import CallbackServer
from .crawler import CrawlResult, Param
from .events import Bus
from .fingerprint import Fingerprint
from .http import HttpClient, Txn
from .models import Finding
from .scope import Scope, Target
from .store import Store

SKIP_PARAMS = {
    "csrf", "csrf_token", "_csrf", "_token", "authenticity_token", "token", "nonce",
    "captcha", "g-recaptcha-response", "h-captcha-response", "password", "passwd",
    "pwd", "pass", "submit", "button", "reset",
}

URL_PARAM_HINTS = {
    "url", "uri", "link", "href", "next", "redirect", "redirect_uri", "return",
    "returnurl", "continue", "dest", "destination", "target", "r", "u", "out",
    "callback", "webhook", "image", "img", "file", "path", "host", "domain",
    "proxy", "fetch", "site", "page", "view", "load", "source", "src",
}


@dataclass
class Context:
    client: HttpClient
    scope: Scope
    store: Store
    bus: Bus
    cfg: dict
    target: Target
    fp: Fingerprint
    crawl: CrawlResult
    callback: CallbackServer | None = None
    cancel: threading.Event = field(default_factory=threading.Event)
    findings: list[Finding] = field(default_factory=list)
    data: dict[str, Any] = field(default_factory=dict)
    _reported: set[str] = field(default_factory=set)

    # ------------------------------------------------------------------ #
    @property
    def stopped(self) -> bool:
        return self.cancel.is_set()

    @property
    def intrusive(self) -> bool:
        return bool(self.cfg.get("intrusive", True))

    @property
    def profile(self) -> str:
        return str(self.cfg.get("profile", "full"))

    def report(self, finding: Finding) -> bool:
        if not finding.url:
            finding.url = self.target.base_url or self.target.display
        if not finding.cvss:
            finding.cvss = util.CVSS.get(finding.severity, 0.0)
        key = util.stable_hash(f"{finding.check_id}|{finding.url}|{finding.param}|{finding.title}")
        if key in self._reported:
            return False
        self._reported.add(key)
        stored = self.store.add_finding(finding)
        if not stored:
            return False
        self.findings.append(finding)
        self.bus.vuln(
            f"[{finding.severity.upper()}] {finding.title}"
            + (f"  ({finding.param})" if finding.param else "")
            + f"  {util.truncate(finding.url, 110)}",
            sev=finding.severity, check=finding.check_id, url=finding.url,
            param=finding.param, finding=finding.title, confidence=finding.confidence,
        )
        return True

    # ------------------------------------------------------------------ #
    def params(
        self,
        limit: int = 40,
        methods: tuple[str, ...] = ("GET", "POST"),
        skip_names: bool = True,
    ) -> list[Param]:
        out = []
        for p in self.crawl.params(limit=limit * 3, methods=methods):
            if self.stopped:
                break
            if skip_names and p.name.lower() in SKIP_PARAMS:
                continue
            out.append(p)
            if len(out) >= limit:
                break
        return out

    def url_params(self, limit: int = 30) -> list[Param]:
        return [p for p in self.params(limit=limit) if p.name.lower() in URL_PARAM_HINTS]

    def send(self, p: Param, payload: str, *, method: str | None = None,
             detail: bool = False, allow_redirects: bool | None = None,
             headers: dict | None = None, timeout: float | None = None) -> Txn | None:
        method = (method or p.method or "GET").upper()
        label = f"probe:{p.name}"
        if method == "POST":
            data = dict(p.extra or {})
            data[p.name] = payload
            return self.client.request(
                "POST", p.url, data=data, label=label, detail=detail,
                allow_redirects=allow_redirects, headers=headers, timeout=timeout,
            )
        url = util.set_query_param(p.url, p.name, payload)
        return self.client.request(
            "GET", url, label=label, detail=detail,
            allow_redirects=allow_redirects, headers=headers, timeout=timeout,
        )

    def baseline(self, p: Param, *, detail: bool = False) -> Txn | None:
        return self.send(p, p.value or "1", detail=detail)

    def callback_url(self, source: str) -> tuple[str, str]:
        if self.callback is None:
            return "", ""
        return self.callback.make(source)

    def add_asset(self, kind: str, value: str, meta: dict | None = None) -> None:
        self.store.add_asset(kind, value, meta)
        self.bus.log("asset", f"{kind}: {value}", kind_name=kind, value=value)

    def add_tech(self, name: str, version: str, category: str, evidence: str) -> None:
        self.store.add_tech(name, version, category, evidence)
