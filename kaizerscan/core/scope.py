"""Target parsing, authorization gate and scope enforcement.

The scanner refuses to touch a public host unless the operator affirms
authorization.  Private/lab ranges may be scanned without the affirmation so
the bundled lab and local development targets just work.
"""

from __future__ import annotations

import ipaddress
import re
import urllib.parse
from dataclasses import dataclass, field
from typing import Iterable

from .. import util


class ScopeError(Exception):
    """Raised when a request would leave the authorised scope."""


class AuthorizationError(ScopeError):
    """Raised when a public target is scanned without authorization."""


@dataclass
class Target:
    raw: str
    kind: str              # web | network
    scheme: str = "http"
    host: str = ""
    port: int | None = None
    base_url: str = ""
    cidr: str = ""
    path: str = "/"

    @property
    def display(self) -> str:
        if self.kind == "network":
            return self.cidr or f"{self.host}/32"
        return self.base_url or self.raw


def parse_target(raw: str) -> Target:
    raw = (raw or "").strip()
    if not raw:
        raise ScopeError("empty target")

    # CIDR / bare network range
    if re.fullmatch(r"[0-9a-fA-F:.]+/\d{1,3}", raw):
        return Target(raw=raw, kind="network", cidr=raw, host=raw.split("/")[0])

    # "host:port" or bare host or full URL
    scheme = "http"
    if "://" in raw:
        scheme = urllib.parse.urlsplit(raw).scheme or "http"
    url = util.ensure_scheme(raw, scheme)
    parsed = urllib.parse.urlsplit(url)
    host = (parsed.hostname or "").strip()
    if not host:
        raise ScopeError(f"cannot parse target: {raw!r}")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ScopeError(f"bad port in target: {raw!r}") from exc
    if port is None:
        port = 443 if scheme == "https" else 80
    path = parsed.path or "/"
    base_url = urllib.parse.urlunsplit((scheme, parsed.netloc, path, "", ""))
    return Target(raw=raw, kind="web", scheme=scheme, host=host.lower(), port=port, base_url=base_url, path=path)


def expand_cidr(cidr: str, limit: int = 1024) -> list[str]:
    try:
        net = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return []
    hosts = list(net.hosts()) if net.num_addresses > 2 else [net.network_address]
    return [str(ip) for ip in hosts[:limit]]


class Scope:
    """Allow-list for every request the scanner makes."""

    def __init__(
        self,
        target: Target,
        *,
        authorized: bool = False,
        allow_subdomains: bool = True,
        extra_hosts: Iterable[str] | None = None,
        exclude_patterns: Iterable[str] | None = None,
    ):
        self.target = target
        self.authorized = bool(authorized)
        self.allow_subdomains = bool(allow_subdomains)
        self.root_host = target.host.lower()
        self.cidrs: list[ipaddress._BaseNetwork] = []
        self.extra_hosts = {h.lower() for h in (extra_hosts or []) if h}
        self.exclude = [re.compile(p, re.I) for p in (exclude_patterns or []) if p]
        if target.kind == "network" and target.cidr:
            try:
                self.cidrs.append(ipaddress.ip_network(target.cidr, strict=False))
            except ValueError:
                pass
        self.denied = 0

    # ------------------------------------------------------------------ #
    @property
    def is_public(self) -> bool:
        return not util.is_private_host(self.root_host)

    @property
    def needs_authorization(self) -> bool:
        return self.is_public and not self.authorized

    def require_authorization(self) -> None:
        if self.needs_authorization:
            raise AuthorizationError(
                f"{self.root_host} is a public host. Enable the authorization "
                "affirmation to scan systems you own or are permitted to test."
            )

    # ------------------------------------------------------------------ #
    def host_in_scope(self, host: str) -> bool:
        host = (host or "").strip("[]").lower()
        if not host:
            return False
        if host in self.extra_hosts:
            return True
        if self.cidrs:
            try:
                ip = ipaddress.ip_address(host)
                return any(ip in net for net in self.cidrs)
            except ValueError:
                pass
        if host == self.root_host:
            return True
        if self.allow_subdomains and not util.is_ip(self.root_host):
            return host.endswith("." + self.root_host)
        return False

    def url_in_scope(self, url: str) -> bool:
        try:
            parsed = urllib.parse.urlsplit(util.ensure_scheme(url))
        except Exception:
            return False
        if parsed.scheme not in ("http", "https"):
            return False
        if not self.host_in_scope(parsed.hostname or ""):
            return False
        if any(p.search(url) for p in self.exclude):
            return False
        return True

    def guard(self, url: str) -> str:
        if not self.url_in_scope(url):
            self.denied += 1
            raise ScopeError(f"out of scope: {util.truncate(url, 120)}")
        return url

    def describe(self) -> str:
        bits = [f"root={self.root_host}", f"subdomains={'on' if self.allow_subdomains else 'off'}"]
        if self.cidrs:
            bits.append("cidr=" + ",".join(str(c) for c in self.cidrs))
        if self.extra_hosts:
            bits.append("extra=" + ",".join(sorted(self.extra_hosts)))
        bits.append("authorized=" + ("yes" if self.authorized else "local-only"))
        return " ".join(bits)
