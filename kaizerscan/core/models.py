"""Finding data model shared by checks, store and report writer."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .. import util


@dataclass
class Finding:
    check_id: str
    title: str
    severity: str = "info"
    category: str = "general"
    url: str = ""
    method: str = "GET"
    param: str = ""
    confidence: str = "medium"
    description: str = ""
    evidence: str = ""
    request: str = ""
    response: str = ""
    remediation: str = ""
    references: list[str] = field(default_factory=list)
    cwe: str = ""
    owasp: str = ""
    cvss: float = 0.0
    poc: str = ""
    extra: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.severity = (self.severity or "info").lower()
        if self.severity not in util.SEVERITIES:
            self.severity = "info"
        if not self.cvss:
            self.cvss = util.CVSS.get(self.severity, 0.0)
        self.confidence = (self.confidence or "medium").lower()

    @property
    def rank(self) -> int:
        return util.RANK.get(self.severity, 0)
