"""Subdomain enumeration and takeover fingerprints.

Passive CT logs (crt.sh) first, then a bounded DNS brute force from the bundled
wordlist.  Only live web subdomains are probed, and only takeover signatures
strong enough to act on are reported.
"""

from __future__ import annotations

import json
import re
import socket
import time

import requests

from .. import util
from . import toolbox
from .context import Context
from .models import Finding

TAKEOVER = [
    ("GitHub Pages", "github.io", "There isn't a GitHub Pages site here"),
    ("Heroku", "herokuapp.com", "No such app"),
    ("AWS S3", "s3.amazonaws.com", "NoSuchBucket"),
    ("Azure", "azurewebsites.net", "404 Web Site not found"),
    ("CloudFront", "cloudfront.net", "Bad request"),
    ("Surge.sh", "surge.sh", "project not found"),
    ("Bitbucket", "bitbucket.io", "Repository not found"),
    ("WordPress.com", "wordpress.com", "doesn't exist"),
    ("Fastly", "fastly.net", "Fastly error: unknown domain"),
    ("Unbounce", "unbouncepages.com", "The requested URL was not found"),
    ("Tumblr", "tumblr.com", "There's nothing here"),
]


class SubdomainCheck:
    id = "subdomains"
    name = "Subdomain enumeration"
    category = "recon"
    phase = 3
    intrusive = False

    def run(self, ctx: Context) -> None:
        domain = ctx.target.host
        if ctx.target.kind != "web" or util.is_ip(domain) or "." not in domain:
            return
        if not ctx.scope.allow_subdomains:
            ctx.bus.log("info", "subdomain enumeration disabled by scope")
            return
        names: set[str] = set()
        self._passive(ctx, domain, names)
        self._bruteforce(ctx, domain, names)
        if not names:
            ctx.bus.log("sub", "no subdomains discovered")
            return
        ctx.bus.log("sub", f"{len(names)} candidate subdomains; probing web endpoints")
        live = 0
        for name in sorted(names)[:60]:
            if ctx.stopped or ctx.client.exhausted:
                return
            for scheme in ("https", "http"):
                url = f"{scheme}://{name}/"
                txn = ctx.client.get(url, label="subdomain", detail=False, allow_redirects=False)
                if txn is None or txn.status is None:
                    continue
                if txn.status >= 500:
                    continue
                live += 1
                ctx.add_asset("subdomain", url, {"status": txn.status, "title": util.truncate(txn.resp_body, 80)})
                server = txn.resp_headers.get("Server") or txn.resp_headers.get("server") or ""
                ctx.bus.log("sub", f"live {url}  [{txn.status}]  {server}".strip())
                self._takeover(ctx, url, txn)
                break
        ctx.bus.log("sub", f"subdomain sweep done: {live} live web names")

    # ------------------------------------------------------------------ #
    def _passive(self, ctx: Context, domain: str, names: set[str]) -> None:
        # Real subfinder first (ProjectDiscovery), then crt.sh as a free fallback.
        found = toolbox.subfinder_names(domain, ctx.bus)
        if found:
            for name in found:
                if self._valid(name):
                    names.add(name)
                    ctx.add_asset("dns", name, {"source": "subfinder"})
        try:
            with requests.get(
                f"https://crt.sh/?q=%25.{domain}&output=json",
                headers={"User-Agent": util.USER_AGENT},
                timeout=10, verify=False,
            ) as resp:
                if resp.status_code != 200:
                    return
                rows = resp.json()
                for row in rows[:400]:
                    for value in str(row.get("name_value", "")).splitlines():
                        value = value.strip().lower().lstrip("*.")
                        if value.endswith("." + domain) and self._valid(value):
                            names.add(value)
            ctx.bus.log("sub", f"crt.sh returned {len(names)} names for {domain}")
        except Exception as exc:
            ctx.bus.log("info", f"crt.sh lookup skipped: {util.truncate(str(exc), 80)}")

    def _bruteforce(self, ctx: Context, domain: str, names: set[str]) -> None:
        words = util.load_wordlist("subdomains.txt")[:250]
        if not words:
            return
        wildcard: set[str] = set()
        for _ in range(2):
            wildcard.update(util.resolve(f"{util.random_token(8, prefix='')}.{domain}"))
        for word in words:
            if ctx.stopped or ctx.client.exhausted:
                return
            host = f"{word.strip().lower()}.{domain}"
            ips = util.resolve(host)
            if not ips:
                continue
            if wildcard and set(ips) <= wildcard:
                continue
            names.add(host)
            ctx.add_asset("dns", host, {"ips": ips})
        ctx.bus.log("sub", f"brute force: {len(names)} names after {len(words)} labels")

    def _takeover(self, ctx: Context, url: str, txn) -> None:
        body = txn.resp_body or ""
        for provider, cname, signature in TAKEOVER:
            if signature.lower() in body.lower():
                ctx.report(Finding(
                    check_id="takeover",
                    title=f"Subdomain takeover candidate ({provider})",
                    severity="high", category="recon", url=url,
                    confidence="medium",
                    description=f"The response matches the {provider} unclaimed-resource page. If the DNS record still points at the provider, an attacker can claim the name.",
                    evidence=f"signature={signature}\nbody={util.truncate(body, 300)}",
                    remediation="Remove the dangling DNS record or claim the resource at the provider.",
                    cwe="CWE-350", owasp="A05:2021 Security Misconfiguration",
                    references=[f"https://github.com/EdOverflow/can-i-take-over-xyz"],
                    extra={"provider": provider, "cname": cname},
                ))
                return

    @staticmethod
    def _valid(name: str) -> bool:
        return bool(re.fullmatch(r"[a-z0-9][a-z0-9._-]{1,200}", name)) and ".." not in name
