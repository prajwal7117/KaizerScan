"""Breadth-first web crawler and injection-point extraction.

Follows the katana/crawlergo model: HTML links and forms, scripts, robots and
sitemap seeds, quoted endpoint extraction from JavaScript, and normalised
de-duplication.
"""

from __future__ import annotations

import re
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Iterable

from .. import util
from .http import HttpClient

SKIP_EXT = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".bmp", ".tif", ".tiff",
    ".css", ".woff", ".woff2", ".ttf", ".eot", ".otf", ".mp4", ".mp3", ".avi", ".mov",
    ".webm", ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".zip", ".rar",
    ".7z", ".gz", ".tar", ".exe", ".dll", ".bin", ".iso", ".apk", ".dmg",
}

ACTION_WORDS = ("logout", "signout", "delete", "remove", "destroy", "unsubscribe", "cancel")

URL_RE = re.compile(r"""["']((?:https?://|/)[A-Za-z0-9_\-./?=&%:@#$+~]{2,200})["']""")
JS_ENDPOINT_RE = re.compile(r"""["'](/[A-Za-z0-9_\-./?=&%]{2,120})["']""")


@dataclass
class Param:
    name: str
    location: str          # query | form | json
    method: str
    url: str
    value: str = ""
    source: str = ""
    extra: dict = field(default_factory=dict)

    @property
    def key(self) -> str:
        return f"{self.method}|{self.url}|{self.location}|{self.name}"


@dataclass
class Endpoint:
    url: str
    method: str = "GET"
    params: list[Param] = field(default_factory=list)
    source: str = "crawl"


@dataclass
class CrawlResult:
    endpoints: list[Endpoint] = field(default_factory=list)
    pages: list[str] = field(default_factory=list)
    js: list[str] = field(default_factory=list)
    forms: list[dict] = field(default_factory=list)
    robots: list[str] = field(default_factory=list)
    sitemap: list[str] = field(default_factory=list)
    texts: dict[str, str] = field(default_factory=dict)

    def params(self, limit: int = 120, methods: tuple[str, ...] = ("GET", "POST")) -> list[Param]:
        seen: set[str] = set()
        out: list[Param] = []
        for ep in self.endpoints:
            if ep.method.upper() not in methods:
                continue
            for p in ep.params:
                if p.key in seen:
                    continue
                seen.add(p.key)
                out.append(p)
                if len(out) >= limit:
                    return out
        return out

    def urls(self) -> list[str]:
        return [ep.url for ep in self.endpoints]


class Crawler:
    def __init__(self, client: HttpClient, scope: Any, cfg: dict, bus: Any):
        self.client = client
        self.scope = scope
        self.cfg = cfg
        self.bus = bus
        self.max_pages = int(cfg.get("max_pages", 60) or 60)
        self.max_depth = int(cfg.get("max_depth", 3) or 3)
        self._seen: set[str] = set()
        self._endpoints: dict[str, Endpoint] = {}
        self.result = CrawlResult()

    # ------------------------------------------------------------------ #
    def run(self, base: str) -> CrawlResult:
        root = util.origin(base)
        queue: list[tuple[str, int]] = [(base, 0)]
        self._add_endpoint(base, "GET", [], "seed")
        self._load_robots(root)
        self._load_sitemap(root)

        while queue and len(self.result.pages) < self.max_pages:
            url, depth = queue.pop(0)
            key = self._norm(url)
            if key in self._seen:
                continue
            self._seen.add(key)
            if not self.scope.url_in_scope(url) or self._skip(url):
                continue
            if url.lower().split("?")[0].endswith(tuple(ACTION_WORDS)):
                continue
            txn = self.client.get(url, label="crawl", detail=False)
            if txn is None or txn.status is None:
                continue
            ctype = txn.content_type.lower()
            if "html" not in ctype and "javascript" not in ctype and "json" not in ctype:
                continue
            self.result.pages.append(url)
            self.result.texts[url] = (txn.resp_body or "")[:400_000]
            self.bus.log("crawl", f"page {len(self.result.pages):>2}  {util.truncate(url, 130)}  [{txn.status}]")
            if "html" in ctype:
                links, forms = self._parse_html(url, txn.resp_body or "")
                for link in links:
                    if link not in self._seen and depth < self.max_depth:
                        queue.append((link, depth + 1))
                for form in forms:
                    self.result.forms.append(form)
            self._parse_js(url, txn.resp_body or "")
            # query params on the page itself
            self._params_from_url(url, "GET", "crawl")

        # pull a couple of well-known seeds even if not linked
        for extra in (f"{root}/api", f"{root}/api/v1", f"{root}/graphql", f"{root}/swagger.json"):
            if len(self.result.pages) >= self.max_pages:
                break
            if extra not in self._seen and self.scope.url_in_scope(extra):
                txn = self.client.get(extra, label="crawl-seed", detail=False)
                if txn is not None and txn.status and txn.status < 400:
                    self._add_endpoint(extra, "GET", [], "seed")
        self.result.endpoints = list(self._endpoints.values())
        self.bus.log(
            "crawl",
            f"crawl done: {len(self.result.pages)} pages, {len(self.result.endpoints)} endpoints, "
            f"{len(self.result.params())} injectable parameters",
        )
        return self.result

    # ------------------------------------------------------------------ #
    def _parse_html(self, page_url: str, body: str) -> tuple[list[str], list[dict]]:
        links: list[str] = []
        forms: list[dict] = []
        try:
            from bs4 import BeautifulSoup
            soup = BeautifulSoup(body, "html.parser")
        except Exception:
            soup = None
        if soup is not None:
            for tag in soup.find_all("a", href=True):
                link = util.join_url(page_url, tag["href"])
                if link and self.scope.url_in_scope(link):
                    links.append(link)
                    self._params_from_url(link, "GET", "link")
            for tag in soup.find_all(["script", "link", "iframe", "img"], src=True):
                src = util.join_url(page_url, tag.get("src") or "")
                if src and self.scope.url_in_scope(src):
                    if src.lower().endswith(".js"):
                        self.result.js.append(src)
                        self._fetch_js(src)
            for tag in soup.find_all("link", href=True):
                href = util.join_url(page_url, tag["href"]) or ""
                if href.lower().endswith(".js") and self.scope.url_in_scope(href):
                    self.result.js.append(href)
                    self._fetch_js(href)
            for form in soup.find_all("form"):
                action = util.join_url(page_url, form.get("action") or page_url)
                if not action or not self.scope.url_in_scope(action):
                    continue
                method = (form.get("method") or "GET").upper()
                if method not in ("GET", "POST"):
                    continue
                raw_fields: list[tuple[str, str]] = []
                for inp in form.find_all(["input", "textarea", "select"]):
                    name = inp.get("name")
                    if not name:
                        continue
                    itype = (inp.get("type") or "text").lower()
                    if itype in ("submit", "button", "reset", "file", "image"):
                        continue
                    raw_fields.append((name, inp.get("value") or ""))
                if not raw_fields:
                    continue
                all_values = dict(raw_fields)
                fields = [
                    Param(name=name, location="form", method=method, url=action,
                          value=value, source="form", extra=dict(all_values))
                    for name, value in raw_fields
                ]
                forms.append({"url": action, "method": method, "fields": [f.name for f in fields]})
                self._add_endpoint(action, method, fields, "form")
                if method == "GET":
                    self._params_from_url(action + ("&" if "?" in action else "?") + urllib.parse.urlencode({f.name: f.value for f in fields}), "GET", "form")
            return links, forms

        # regex fallback
        for href in re.findall(r"""href=["']([^"'#]+)""", body, re.I):
            link = util.join_url(page_url, href)
            if link and self.scope.url_in_scope(link):
                links.append(link)
        for action, method in re.findall(r"""<form[^>]+action=["']([^"']*)["'][^>]*method=["']([^"']+)""", body, re.I):
            link = util.join_url(page_url, action or page_url)
            if link and self.scope.url_in_scope(link):
                self._add_endpoint(link, method.upper(), [], "form")
        return links, forms

    def _fetch_js(self, url: str) -> None:
        if url in self._seen or len(self.result.js) > 30:
            return
        self._seen.add(url)
        txn = self.client.get(url, label="js", detail=False)
        if txn is not None and txn.status and txn.status < 400:
            self._parse_js(url, txn.resp_body or "")

    def _parse_js(self, base_url: str, text: str) -> None:
        for match in JS_ENDPOINT_RE.findall(text[:400_000]):
            if match.startswith("//"):
                continue
            link = util.join_url(base_url, match)
            if link and self.scope.url_in_scope(link) and not self._skip(link):
                self._add_endpoint(link, "GET", [], "js")
                self._params_from_url(link, "GET", "js")
        for match in URL_RE.findall(text[:400_000]):
            link = util.join_url(base_url, match)
            if link and self.scope.url_in_scope(link) and not self._skip(link):
                self._add_endpoint(link, "GET", [], "js")
                self._params_from_url(link, "GET", "js")

    # ------------------------------------------------------------------ #
    def _load_robots(self, root: str) -> None:
        txn = self.client.get(root + "/robots.txt", label="robots", detail=False)
        if txn is None or not txn.resp_body:
            return
        for line in txn.resp_body.splitlines():
            line = line.strip()
            if line.lower().startswith("disallow:") or line.lower().startswith("allow:"):
                path = line.split(":", 1)[1].strip()
                if path and path != "/" and "*" not in path:
                    url = util.join_url(root + "/", path)
                    if url and self.scope.url_in_scope(url):
                        self.result.robots.append(url)
                        self._add_endpoint(url, "GET", [], "robots")
                        self._params_from_url(url, "GET", "robots")
            elif line.lower().startswith("sitemap:"):
                sm = line.split(":", 1)[1].strip()
                if sm:
                    self.result.sitemap.append(sm)
        if self.result.robots:
            self.bus.log("crawl", f"robots.txt: {len(self.result.robots)} paths")

    def _load_sitemap(self, root: str) -> None:
        urls = list(self.result.sitemap) + [root + "/sitemap.xml"]
        for sm in urls[:3]:
            txn = self.client.get(sm, label="sitemap", detail=False)
            if txn is None or not txn.resp_body:
                continue
            found = re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", txn.resp_body, re.I)
            for url in found[:100]:
                if self.scope.url_in_scope(url) and not self._skip(url):
                    self.result.sitemap.append(url)
                    self._params_from_url(url, "GET", "sitemap")
                    self._add_endpoint(url, "GET", [], "sitemap")
            if found:
                self.bus.log("crawl", f"sitemap {util.truncate(sm, 80)}: {len(found)} urls")
                break

    # ------------------------------------------------------------------ #
    def _params_from_url(self, url: str, method: str, source: str) -> None:
        pairs = util.query_params(url)
        if not pairs:
            return
        params = [Param(name=k, location="query", method=method, url=url, value=v, source=source) for k, v in pairs]
        self._add_endpoint(url, method, params, source)

    def _add_endpoint(self, url: str, method: str, params: Iterable[Param], source: str) -> None:
        url = util.defrag(url)
        key = f"{method.upper()}|{url}"
        ep = self._endpoints.get(key)
        if ep is None:
            ep = Endpoint(url=url, method=method.upper(), params=[], source=source)
            self._endpoints[key] = ep
        seen = {p.key for p in ep.params}
        for p in params:
            if p.key not in seen:
                ep.params.append(p)
                seen.add(p.key)

    def _norm(self, url: str) -> str:
        p = urllib.parse.urlsplit(util.defrag(url))
        query = "&".join(sorted(q for q in p.query.split("&") if q))
        return f"{p.scheme}://{p.netloc}{p.path}?{query}"

    @staticmethod
    def _skip(url: str) -> bool:
        path = urllib.parse.urlsplit(url).path.lower()
        return any(path.endswith(ext) for ext in SKIP_EXT)


def looks_like_login(form: dict) -> bool:
    names = [n.lower() for n in form.get("fields", [])]
    return any(n in ("password", "passwd", "pwd", "pass") for n in names)
