"""Check registry and profile gating."""

from __future__ import annotations

from .checks import (AdminCheck, ApiDocsCheck, Check, CsrfCheck, ExposureCheck,
                     HeadersCheck, MethodsCheck, SecretsCheck, WpCheck)
from .cve import ExchangeCheck, Log4ShellCheck, ProductVersionCheck
from .external import NucleiCheck
from .injection import (CmdiCheck, CrlfCheck, HostHeaderCheck, HppCheck, IdorCheck,
                        JwtCheck, LdapCheck, LfiCheck, NosqlCheck, RedirectCheck,
                        SqliCheck, SsrfCheck, SstiCheck, XpathCheck, XssCheck, XxeCheck)
from .services import ServicesCheck
from .subdomains import SubdomainCheck
from .tls import TlsCheck

CHECKS: list[Check] = [
    # phase 1 - recon/configuration
    TlsCheck(), HeadersCheck(), MethodsCheck(), ExposureCheck(), AdminCheck(),
    ApiDocsCheck(), WpCheck(), SecretsCheck(), CsrfCheck(),
    # phase 2 - injection
    SqliCheck(), XssCheck(), LfiCheck(), SstiCheck(), CmdiCheck(), SsrfCheck(),
    XxeCheck(), RedirectCheck(), CrlfCheck(), NosqlCheck(), LdapCheck(),
    XpathCheck(), HppCheck(), IdorCheck(), JwtCheck(), HostHeaderCheck(),
    # phase 3 - DNS/services
    SubdomainCheck(), ServicesCheck(),
    # phase 4 - CVEs
    Log4ShellCheck(), ExchangeCheck(), ProductVersionCheck(),
    # phase 5 - external
    NucleiCheck(),
]

BY_ID = {check.id: check for check in CHECKS}

PROFILES = {
    "stealth": {
        "intrusive": False, "ports": False, "nuclei": False, "crawl": 25,
        "skip": {"exposure", "admin", "subdomains", "services", "log4shell", "nuclei"},
    },
    "normal": {
        "intrusive": False, "ports": False, "nuclei": False, "crawl": 45,
        "skip": {"services", "log4shell", "nuclei"},
    },
    "full": {
        "intrusive": True, "ports": True, "nuclei": False, "crawl": 70,
        "skip": {"nuclei"},
    },
    "aggressive": {
        "intrusive": True, "ports": True, "nuclei": True, "crawl": 120,
        "skip": set(),
    },
}


def apply_profile(cfg: dict, profile: str) -> dict:
    profile = profile if profile in PROFILES else "full"
    spec = PROFILES[profile]
    cfg = dict(cfg)
    cfg["profile"] = profile
    cfg["intrusive"] = spec["intrusive"]
    cfg["scan_ports"] = spec["ports"] if cfg.get("scan_ports", True) else False
    cfg["max_pages"] = max(int(cfg.get("max_pages", 60) or 60), spec["crawl"]) if profile != "stealth" else spec["crawl"]
    cfg["use_nuclei"] = bool(cfg.get("use_nuclei", False)) and spec["nuclei"]
    return cfg


def selected(cfg: dict) -> list[Check]:
    profile = cfg.get("profile", "full")
    skip = set(PROFILES.get(profile, PROFILES["full"])["skip"])
    out = []
    for check in CHECKS:
        if check.id in skip:
            continue
        if check.intrusive and not cfg.get("intrusive", True):
            continue
        if check.id == "services" and not cfg.get("scan_ports", True):
            continue
        out.append(check)
    return sorted(out, key=lambda c: (c.phase, c.name.lower()))


def by_phase(cfg: dict) -> dict[int, list[Check]]:
    phases: dict[int, list[Check]] = {}
    for check in selected(cfg):
        phases.setdefault(check.phase, []).append(check)
    return phases
