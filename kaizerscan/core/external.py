"""Optional bridge to an installed nuclei binary.

KaizerScan's own checks do not need this.  When nuclei is present and the
operator enables it, its template corpus is run and every JSONL result is
imported as a finding with the template id, severity, matcher and raw
request/response.  This is how current CVE coverage is kept fresh without
shipping a stale CVE DB.
"""

from __future__ import annotations

import json
import os
import subprocess
import time
from typing import Any

from .. import util
from . import provision, toolbox
from .context import Context
from .models import Finding


def nuclei_path() -> str:
    return toolbox.nuclei_path()


def templates_dir() -> str:
    """Local template corpus installed by ``run.py tools --install``."""
    return provision.TEMPLATES_DIR if provision.templates_ready() else ""


def available() -> bool:
    return bool(nuclei_path())


class NucleiCheck:
    id = "nuclei"
    name = "nuclei templates (external)"
    category = "external"
    phase = 5
    intrusive = False

    def run(self, ctx: Context) -> None:
        binary = nuclei_path()
        if not binary:
            ctx.bus.log("info", "nuclei not installed; external template pass skipped")
            return
        if not ctx.cfg.get("use_nuclei", False):
            ctx.bus.log("info", "nuclei pass disabled (enable in Settings or --nuclei)")
            return
        base = ctx.target.base_url
        cmd = [
            binary, "-u", base, "-jsonl", "-silent", "-nc", "-duc",
            "-timeout", "8", "-retries", "0", "-rate-limit", "25",
            "-bulk-size", "10", "-concurrency", "10",
            "-severity", "critical,high,medium",
        ]
        templates = templates_dir()
        if templates:
            cmd.extend(["-t", templates])
        ctx.bus.log("msf", f"nuclei: {' '.join(cmd)}")
        started = time.time()
        try:
            proc = subprocess.Popen(
                cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, encoding="utf-8", errors="replace",
                creationflags=_no_window(),
            )
        except Exception as exc:
            ctx.bus.warn(f"nuclei failed to start: {exc}")
            return
        hits = 0
        try:
            assert proc.stdout is not None
            for line in proc.stdout:
                if ctx.stopped or time.time() - started > 300:
                    proc.terminate()
                    break
                line = line.strip()
                if not line or not line.startswith("{"):
                    continue
                try:
                    data = json.loads(line)
                except Exception:
                    continue
                hits += 1
                self._import(ctx, data)
        finally:
            try:
                proc.wait(timeout=10)
            except Exception:
                proc.kill()
        ctx.bus.log("msf", f"nuclei finished: {hits} template result(s) in {util.human_duration(time.time() - started)}")

    def _import(self, ctx: Context, data: dict[str, Any]) -> None:
        info = data.get("info") or {}
        template = str(data.get("template-id") or "unknown")
        name = str(info.get("name") or template)
        severity = str(info.get("severity") or "medium").lower()
        if severity not in util.SEVERITIES:
            severity = "medium"
        url = str(data.get("matched-at") or data.get("host") or ctx.target.base_url)
        request = data.get("request") or ""
        response = data.get("response") or ""
        if isinstance(request, str):
            request = request[:4000]
        if isinstance(response, str):
            response = response[:4000]
        tags = info.get("tags") or []
        refs = info.get("reference") or []
        if isinstance(refs, str):
            refs = [refs]
        ctx.report(Finding(
            check_id=f"nuclei:{template}",
            title=f"[nuclei] {name}",
            severity=severity,
            category="external",
            url=url,
            method=str(data.get("type") or "http").upper(),
            confidence="high",
            description=str(info.get("description") or name),
            evidence=f"template={template}\nmatcher={data.get('matcher-name') or ''}\n{util.truncate(str(data.get('extracted-results') or ''), 500)}",
            request=request,
            response=response,
            remediation=str(info.get("remediation") or "Review the template references and vendor advisory; patch or mitigate the affected component."),
            references=[str(r) for r in refs][:8],
            cwe=str((info.get("classification") or {}).get("cwe-id") or ""),
            owasp="",
            poc=str(data.get("curl-command") or ""),
            extra={"template": template, "tags": tags, "nuclei": True},
        ))


def _no_window() -> int:
    if os.name == "nt":
        return getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
    return 0
