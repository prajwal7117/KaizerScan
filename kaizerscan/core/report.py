"""Report writers: JSON, Markdown, self-contained HTML, SARIF 2.1.0 and CSV.

The HTML report is a single file with no external assets so it can be emailed or
archived as evidence.  SARIF is meant for GitHub code scanning / CI ingestion.
"""

from __future__ import annotations

import csv
import html
import json
import os
import time
from typing import Any

from .. import APP_NAME, AUTHOR, VERSION, util

SEV_COLOR = {
    "critical": "#ff3b5c",
    "high": "#ff7a45",
    "medium": "#ffc53d",
    "low": "#4db6ff",
    "info": "#9aa4b2",
}

SEV_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}

SEV_ORDER = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}


# --------------------------------------------------------------------------- #
def _run_info(store: Any) -> dict:
    try:
        return store.run_info()
    except Exception:
        return {}


def _findings(store: Any) -> list[dict]:
    try:
        return store.findings()
    except Exception:
        return []


def _tech(store: Any) -> list[dict]:
    try:
        return store.tech()
    except Exception:
        return []


def _assets(store: Any) -> list[dict]:
    try:
        return store.assets()
    except Exception:
        return []


def _counts(findings: list[dict]) -> dict[str, int]:
    out = {sev: 0 for sev in util.SEVERITIES}
    for item in findings:
        sev = str(item.get("severity") or "info").lower()
        out[sev] = out.get(sev, 0) + 1
    out["total"] = sum(out.values())
    return out


def _title(store: Any, run: dict | None = None) -> str:
    run = run if run is not None else _run_info(store)
    target = run.get("target") or "unknown target"
    return f"{APP_NAME} report - {target}"


# --------------------------------------------------------------------------- #
def write_json(store: Any, path: str) -> str:
    run = _run_info(store)
    findings = _findings(store)
    run = dict(run)
    try:
        run["stats"] = json.loads(run.get("stats") or "{}")
    except Exception:
        run["stats"] = {}
    payload = {
        "tool": {"name": APP_NAME, "version": VERSION, "author": AUTHOR},
        "generated": util.iso_now(),
        "run": run,
        "counts": _counts(findings),
        "technology": _tech(store),
        "assets": _assets(store),
        "findings": findings,
    }
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2, ensure_ascii=False, default=str)
    return path


# --------------------------------------------------------------------------- #
def write_csv(store: Any, path: str) -> str:
    findings = _findings(store)
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    columns = [
        "severity", "title", "check_id", "category", "url", "method", "param",
        "confidence", "cvss", "cwe", "owasp", "description", "evidence",
        "remediation", "poc", "references",
    ]
    with open(path, "w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=columns, extrasaction="ignore")
        writer.writeheader()
        for finding in findings:
            row = dict(finding)
            row["references"] = " ".join(finding.get("refs") or [])
            writer.writerow(row)
    return path


# --------------------------------------------------------------------------- #
def write_sarif(store: Any, path: str) -> str:
    findings = _findings(store)
    rules: dict[str, dict] = {}
    results: list[dict] = []
    for finding in findings:
        rule_id = str(finding.get("check_id") or "unknown")
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": str(finding.get("title") or rule_id)[:120],
                "shortDescription": {"text": str(finding.get("title") or rule_id)},
                "fullDescription": {"text": str(finding.get("description") or "")[:1000]},
                "helpUri": (finding.get("refs") or ["https://owasp.org/"])[0],
                "properties": {
                    "category": finding.get("category"),
                    "cwe": finding.get("cwe"),
                    "owasp": finding.get("owasp"),
                    "security-severity": str(finding.get("cvss") or ""),
                },
            }
        uri = str(finding.get("url") or "")
        results.append({
            "ruleId": rule_id,
            "level": SEV_LEVEL.get(str(finding.get("severity") or "info").lower(), "note"),
            "message": {
                "text": f"{finding.get('title')}: {util.truncate(str(finding.get('evidence') or finding.get('description') or ''), 500)}"
            },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": uri or "unknown"},
                }
            }],
            "properties": {
                "severity": finding.get("severity"),
                "confidence": finding.get("confidence"),
                "parameter": finding.get("param"),
                "poc": finding.get("poc"),
            },
        })
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": APP_NAME,
                    "version": VERSION,
                    "informationUri": "https://owasp.org/",
                    "rules": list(rules.values()),
                }
            },
            "results": results,
        }],
    }
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(sarif, fh, indent=2, ensure_ascii=False, default=str)
    return path


# --------------------------------------------------------------------------- #
def write_markdown(store: Any, path: str) -> str:
    run = _run_info(store)
    findings = _findings(store)
    counts = _counts(findings)
    lines: list[str] = []
    lines.append(f"# {APP_NAME} report")
    lines.append("")
    lines.append(f"**Target:** `{run.get('target', 'unknown')}`  ")
    lines.append(f"**Profile:** `{run.get('profile', '')}`  ")
    started = run.get("started")
    lines.append(f"**Started:** {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(started)) if started else 'n/a'}  ")
    lines.append(f"**Generated:** {util.iso_now()}  ")
    lines.append(f"**Version:** {VERSION}")
    lines.append("")
    lines.append("## Summary")
    lines.append("")
    lines.append("| Critical | High | Medium | Low | Info | Total |")
    lines.append("|---------:|-----:|-------:|----:|-----:|------:|")
    lines.append(
        f"| {counts['critical']} | {counts['high']} | {counts['medium']} | "
        f"{counts['low']} | {counts['info']} | {counts['total']} |"
    )
    lines.append("")
    tech = _tech(store)
    if tech:
        lines.append("**Technology:** " + ", ".join(
            f"{t['name']}" + (f" {t['version']}" if t.get("version") else "") for t in tech
        ))
        lines.append("")
    lines.append("> Every finding below was produced by a request the scanner actually sent.")
    lines.append("> Heuristic rows are labelled; verify them before reporting to a client.")
    lines.append("")

    for sev in util.SEVERITIES:
        group = [f for f in findings if str(f.get("severity")).lower() == sev]
        if not group:
            continue
        lines.append(f"## {sev.capitalize()} ({len(group)})")
        lines.append("")
        for finding in group:
            lines.append(f"### {finding.get('title')}")
            lines.append("")
            lines.append(f"- **Check:** `{finding.get('check_id')}`  ")
            lines.append(f"- **URL:** `{finding.get('url') or ''}`  ")
            if finding.get("param"):
                lines.append(f"- **Parameter:** `{finding.get('param')}`  ")
            lines.append(f"- **Confidence:** {finding.get('confidence')}  ")
            lines.append(f"- **Category:** {finding.get('category')}  ")
            if finding.get("cwe"):
                lines.append(f"- **CWE:** {finding.get('cwe')}  ")
            if finding.get("owasp"):
                lines.append(f"- **OWASP:** {finding.get('owasp')}  ")
            lines.append("")
            lines.append(str(finding.get("description") or "").strip())
            lines.append("")
            if finding.get("evidence"):
                lines.append("```")
                lines.append(str(finding.get("evidence"))[:4000])
                lines.append("```")
                lines.append("")
            if finding.get("poc"):
                lines.append("**Proof of concept**")
                lines.append("")
                lines.append("```bash")
                lines.append(str(finding.get("poc"))[:2000])
                lines.append("```")
                lines.append("")
            if finding.get("remediation"):
                lines.append(f"**Remediation:** {finding.get('remediation')}")
                lines.append("")
            refs = finding.get("refs") or []
            if refs:
                lines.append("**References:** " + " ".join(f"<{r}>" for r in refs))
                lines.append("")
        lines.append("")
    lines.append("---")
    lines.append(f"Generated by {APP_NAME} {VERSION} ({AUTHOR}). Test only systems you are authorised to test.")
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))
    return path


# --------------------------------------------------------------------------- #
def write_html(store: Any, path: str) -> str:
    run = _run_info(store)
    findings = _findings(store)
    counts = _counts(findings)
    tech = _tech(store)
    assets = _assets(store)
    target = html.escape(str(run.get("target") or "unknown"))
    generated = util.iso_now()

    cards = "".join(
        f'<div class="card sev-{sev}"><div class="num">{counts[sev]}</div><div class="lbl">{sev}</div></div>'
        for sev in util.SEVERITIES
    )

    rows: list[str] = []
    for idx, finding in enumerate(findings):
        sev = str(finding.get("severity") or "info").lower()
        refs = "".join(
            f'<a href="{html.escape(str(r))}" target="_blank" rel="noreferrer">{html.escape(str(r))}</a> '
            for r in (finding.get("refs") or [])
        )
        rows.append(f"""
        <tr class="row sev-{sev}" data-sev="{sev}" onclick="toggle({idx})">
          <td><span class="pill {sev}">{sev}</span></td>
          <td><strong>{html.escape(str(finding.get("title") or ""))}</strong>
              <div class="muted">{html.escape(str(finding.get("check_id") or ""))} &middot; {html.escape(str(finding.get("category") or ""))}</div></td>
          <td class="url">{html.escape(str(finding.get("url") or ""))}</td>
          <td>{html.escape(str(finding.get("param") or ""))}</td>
          <td>{html.escape(str(finding.get("confidence") or ""))}</td>
        </tr>
        <tr class="detail" id="d{idx}"><td colspan="5">
          <p>{html.escape(str(finding.get("description") or ""))}</p>
          {f'<p class="muted">CWE {html.escape(str(finding.get("cwe") or ""))} &middot; {html.escape(str(finding.get("owasp") or ""))}</p>' if finding.get("cwe") or finding.get("owasp") else ''}
          {f'<h4>Evidence</h4><pre>{html.escape(str(finding.get("evidence") or "")[:6000])}</pre>' if finding.get("evidence") else ''}
          {f'<h4>Proof of concept</h4><pre>{html.escape(str(finding.get("poc") or "")[:3000])}</pre>' if finding.get("poc") else ''}
          {f'<h4>Request</h4><pre>{html.escape(str(finding.get("request") or "")[:4000])}</pre>' if finding.get("request") else ''}
          {f'<h4>Remediation</h4><p>{html.escape(str(finding.get("remediation") or ""))}</p>' if finding.get("remediation") else ''}
          {f'<h4>References</h4><p>{refs}</p>' if refs else ''}
        </td></tr>""")

    tech_html = "".join(
        f'<span class="chip">{html.escape(str(t.get("name")))}'
        + (f' <b>{html.escape(str(t.get("version")))}</b>' if t.get("version") else "")
        + "</span>"
        for t in tech
    ) or '<span class="muted">none detected</span>'

    asset_lines = "".join(
        f'<li><span class="muted">{html.escape(str(a.get("kind")))}</span> '
        f'{html.escape(str(a.get("value")))}</li>'
        for a in assets[:400]
    ) or "<li class='muted'>none</li>"

    doc = f"""<!doctype html>
<html lang="en"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{html.escape(_title(store, run))}</title>
<style>
:root {{
  --bg:#070b10; --panel:#0e1520; --line:#1d2a3a; --text:#dbe6f3; --muted:#7f92a8;
  --accent:#00e0a4; --critical:#ff3b5c; --high:#ff7a45; --medium:#ffc53d; --low:#4db6ff; --info:#9aa4b2;
}}
* {{ box-sizing:border-box; }}
body {{ margin:0; background:var(--bg); color:var(--text);
  font:14px/1.55 'Segoe UI',system-ui,-apple-system,sans-serif; }}
header {{ padding:26px 32px 18px; border-bottom:1px solid var(--line);
  background:linear-gradient(180deg,#0b1320,#070b10); }}
h1 {{ margin:0 0 4px; font-size:22px; letter-spacing:.5px; }}
h1 span {{ color:var(--accent); }}
.sub {{ color:var(--muted); font-size:13px; }}
main {{ padding:22px 32px 60px; max-width:1400px; margin:0 auto; }}
.cards {{ display:flex; gap:12px; flex-wrap:wrap; margin:10px 0 26px; }}
.card {{ flex:1 1 120px; background:var(--panel); border:1px solid var(--line);
  border-radius:10px; padding:14px 16px; }}
.card .num {{ font-size:30px; font-weight:700; }}
.card .lbl {{ color:var(--muted); text-transform:uppercase; font-size:11px; letter-spacing:1px; }}
.card.sev-critical {{ border-color:rgba(255,59,92,.5); }} .card.sev-critical .num {{ color:var(--critical); }}
.card.sev-high {{ border-color:rgba(255,122,69,.5); }} .card.sev-high .num {{ color:var(--high); }}
.card.sev-medium {{ border-color:rgba(255,197,61,.5); }} .card.sev-medium .num {{ color:var(--medium); }}
.card.sev-low {{ border-color:rgba(77,182,255,.5); }} .card.sev-low .num {{ color:var(--low); }}
.card.sev-info .num {{ color:var(--info); }}
h2 {{ font-size:16px; margin:28px 0 10px; }}
.bar {{ display:flex; gap:8px; margin:12px 0; flex-wrap:wrap; }}
.bar button {{ background:var(--panel); color:var(--text); border:1px solid var(--line);
  padding:7px 14px; border-radius:7px; cursor:pointer; font-size:12px; }}
.bar button:hover {{ border-color:var(--accent); color:var(--accent); }}
.bar input {{ flex:1 1 260px; background:var(--panel); color:var(--text);
  border:1px solid var(--line); border-radius:7px; padding:8px 12px; }}
table {{ width:100%; border-collapse:collapse; }}
th {{ text-align:left; font-size:11px; letter-spacing:1px; text-transform:uppercase;
  color:var(--muted); border-bottom:1px solid var(--line); padding:10px 8px; }}
td {{ border-bottom:1px solid var(--line); padding:11px 8px; vertical-align:top; font-size:13px; }}
tr.row {{ cursor:pointer; }} tr.row:hover {{ background:#0b1421; }}
tr.detail {{ display:none; }} tr.detail.open {{ display:table-row; }}
tr.detail td {{ background:#0a1120; padding:14px 18px; }}
tr.detail.open + tr.detail {{ display:table-row; }}
pre {{ background:#05080d; border:1px solid var(--line); border-radius:8px;
  padding:12px; overflow:auto; white-space:pre-wrap; word-break:break-word; max-height:340px; }}
.pill {{ display:inline-block; padding:2px 9px; border-radius:20px; font-size:10px;
  text-transform:uppercase; font-weight:700; letter-spacing:.6px; }}
.pill.critical {{ background:rgba(255,59,92,.15); color:var(--critical); }}
.pill.high {{ background:rgba(255,122,69,.15); color:var(--high); }}
.pill.medium {{ background:rgba(255,197,61,.15); color:var(--medium); }}
.pill.low {{ background:rgba(77,182,255,.15); color:var(--low); }}
.pill.info {{ background:rgba(154,164,178,.15); color:var(--info); }}
.muted {{ color:var(--muted); font-size:12px; }}
.url {{ font-family:Consolas,monospace; font-size:12px; word-break:break-all; max-width:420px; }}
.chip {{ display:inline-block; background:var(--panel); border:1px solid var(--line);
  border-radius:20px; padding:4px 12px; margin:3px; font-size:12px; }}
.chip b {{ color:var(--accent); }}
ul.assets {{ columns:2; list-style:none; padding:0; font-family:Consolas,monospace; font-size:12px; }}
footer {{ margin-top:40px; color:var(--muted); font-size:12px; border-top:1px solid var(--line); padding-top:14px; }}
</style></head>
<body>
<header>
  <h1>Kaizer<span>Scan</span> report</h1>
  <div class="sub">Target <b>{target}</b> &middot; profile {html.escape(str(run.get('profile') or ''))} &middot; run {html.escape(str(run.get('id') or ''))} &middot; generated {generated}</div>
</header>
<main>
  <div class="cards">{cards}<div class="card"><div class="num">{counts['total']}</div><div class="lbl">total</div></div></div>
  <h2>Technology</h2>
  <div>{tech_html}</div>
  <h2>Findings</h2>
  <div class="bar">
    <button onclick="filter('all')">All</button>
    <button onclick="filter('critical')">Critical</button>
    <button onclick="filter('high')">High</button>
    <button onclick="filter('medium')">Medium</button>
    <button onclick="filter('low')">Low</button>
    <button onclick="filter('info')">Info</button>
    <input id="q" placeholder="filter by title, url, parameter..." oninput="search(this.value)">
  </div>
  <table id="tbl">
    <thead><tr><th>Severity</th><th>Finding</th><th>URL</th><th>Param</th><th>Confidence</th></tr></thead>
    <tbody>
    {''.join(rows) if rows else '<tr><td colspan="5" class="muted">No findings recorded. This is a result, not a failure.</td></tr>'}
    </tbody>
  </table>
  <h2>Assets ({len(assets)})</h2>
  <ul class="assets">{asset_lines}</ul>
  <footer>
    Generated by {html.escape(APP_NAME)} {html.escape(VERSION)} &middot; {html.escape(AUTHOR)}.
    Only test systems you own or are explicitly authorised to test.
    Automated rows were proven by a live request; heuristic rows need confirmation;
    manual coverage is listed in the coverage matrix.
  </footer>
</main>
<script>
function toggle(i) {{
  var d = document.getElementById('d' + i);
  if (d) d.classList.toggle('open');
}}
var activeSev = 'all';
function filter(sev) {{
  activeSev = sev;
  document.querySelectorAll('tr.row').forEach(function (r) {{
    var show = (sev === 'all' || r.dataset.sev === sev);
    r.style.display = show ? '' : 'none';
    var d = document.getElementById('d' + r.getAttribute('onclick').match(/\\d+/)[0]);
    if (d && !show) d.classList.remove('open');
  }});
}}
function search(q) {{
  q = q.toLowerCase();
  document.querySelectorAll('tr.row').forEach(function (r) {{
    var text = r.innerText.toLowerCase();
    r.style.display = (activeSev === 'all' || r.dataset.sev === activeSev) && text.indexOf(q) >= 0 ? '' : 'none';
  }});
}}
</script>
</body></html>"""
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(doc)
    return path


# --------------------------------------------------------------------------- #
def write_all(store: Any, outdir: str, name: str | None = None) -> dict[str, str]:
    """Write every report format for the current run."""
    outdir = os.path.join(outdir, util.slug(name or getattr(store, "run_id", "run"), 80))
    os.makedirs(outdir, exist_ok=True)
    return {
        "json": write_json(store, os.path.join(outdir, "report.json")),
        "markdown": write_markdown(store, os.path.join(outdir, "report.md")),
        "html": write_html(store, os.path.join(outdir, "report.html")),
        "sarif": write_sarif(store, os.path.join(outdir, "findings.sarif")),
        "csv": write_csv(store, os.path.join(outdir, "findings.csv")),
    }


def latest_report_dir(root: str | None = None) -> str:
    root = root or util.OUT_DIR
    try:
        dirs = [os.path.join(root, d) for d in os.listdir(root) if os.path.isdir(os.path.join(root, d))]
        dirs.sort(key=lambda p: os.path.getmtime(p), reverse=True)
        return dirs[0] if dirs else ""
    except Exception:
        return ""
