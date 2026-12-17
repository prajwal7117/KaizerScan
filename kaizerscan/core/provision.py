"""Download and install the optional external tools KaizerScan can borrow.

KaizerScan runs out of the box with nothing but Python: every adapter falls
back to the in-process implementation when a binary is missing.  This module
is the opt-in convenience layer behind::

    python run.py tools --install all        # or: nuclei,nuclei-templates,nmap
    KaizerScan.cmd --install-tools
    Settings -> External tools -> Install missing

Portable binaries (nuclei, subfinder) and the nuclei template corpus are kept
inside the project under ``tools/`` so a copied folder keeps working.  Nmap and
Metasploit use their official Windows installers, which need Administrator
rights; a UAC prompt is shown when needed.  Only stdlib is imported here so
the installer can run before any third-party package is installed.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import time
import urllib.request
import zipfile
from typing import Any, Callable

from .. import util

USER_AGENT = "KaizerScan/1.0 (+https://github.com/prajwal7117/KaizerScan)"
TOOLS_DIR = os.path.join(util.ROOT, "tools")
BIN_DIR = os.path.join(TOOLS_DIR, "bin")
DOWNLOADS_DIR = os.path.join(TOOLS_DIR, "downloads")
TEMPLATES_DIR = os.path.join(TOOLS_DIR, "nuclei-templates")

NUCLEI_RELEASE_API = "https://api.github.com/repos/projectdiscovery/nuclei/releases/latest"
NUCLEI_FALLBACK_URL = (
    "https://github.com/projectdiscovery/nuclei/releases/download/"
    "v3.11.1/nuclei_3.11.1_windows_amd64.zip"
)
SUBFINDER_RELEASE_API = "https://api.github.com/repos/projectdiscovery/subfinder/releases/latest"
SUBFINDER_FALLBACK_URL = (
    "https://github.com/projectdiscovery/subfinder/releases/download/"
    "v2.17.0/subfinder_2.17.0_windows_amd64.zip"
)
TEMPLATES_ZIP_URL = (
    "https://github.com/projectdiscovery/nuclei-templates/archive/refs/heads/main.zip"
)
NMAP_DIST_URL = "https://nmap.org/dist/"
NMAP_FALLBACK_FILE = "nmap-7.99-setup.exe"
METASPLOIT_MSI_URL = "https://windows.metasploit.com/metasploitframework-latest.msi"

CATALOG: tuple[dict[str, Any], ...] = (
    {
        "key": "nuclei",
        "title": "nuclei",
        "kind": "portable",
        "size": "~45 MB",
        "description": "template based CVE / misconfiguration checks (ProjectDiscovery)",
    },
    {
        "key": "nuclei-templates",
        "title": "nuclei templates",
        "kind": "portable",
        "size": "~20 MB",
        "description": "official template corpus stored in tools/nuclei-templates",
    },
    {
        "key": "subfinder",
        "title": "subfinder",
        "kind": "portable",
        "size": "~10 MB",
        "description": "passive subdomain enumeration (ProjectDiscovery)",
    },
    {
        "key": "nmap",
        "title": "Nmap",
        "kind": "installer",
        "size": "~37 MB",
        "admin": True,
        "description": "port and service discovery (official Windows installer, silent)",
    },
    {
        "key": "metasploit",
        "title": "Metasploit Framework",
        "kind": "installer",
        "size": "~400 MB",
        "admin": True,
        "description": "msfconsole / msfvenom resource scripts (official Windows MSI, silent)",
    },
)

ALIASES = {
    "nuclei": "nuclei",
    "templates": "nuclei-templates",
    "nuclei-templates": "nuclei-templates",
    "nuclei_templates": "nuclei-templates",
    "subfinder": "subfinder",
    "nmap": "nmap",
    "metasploit": "metasploit",
    "metasploit-framework": "metasploit",
    "msf": "metasploit",
}

LogFn = Callable[[str], None] | None
ProgressFn = Callable[[str, int, int], None] | None


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def human_size(n: int | float) -> str:
    value = float(n or 0)
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024 or unit == "GB":
            return f"{int(value)} B" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} GB"


def _is_admin() -> bool:
    if os.name != "nt":
        try:
            return os.geteuid() == 0  # type: ignore[attr-defined]
        except AttributeError:
            return False
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _request(url: str) -> urllib.request.Request:
    return urllib.request.Request(
        url, headers={"User-Agent": USER_AGENT, "Accept": "*/*"})


def _get_json(url: str) -> Any:
    with urllib.request.urlopen(_request(url), timeout=30) as resp:
        return json.loads(resp.read().decode("utf-8", "replace"))


def _get_text(url: str) -> str:
    with urllib.request.urlopen(_request(url), timeout=30) as resp:
        return resp.read().decode("utf-8", "replace")


def _download(url: str, dest: str, label: str, log: Callable[[str], None],
              progress: ProgressFn) -> str:
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    tmp = dest + ".part"
    log(f"{label}: downloading {url}")
    try:
        with urllib.request.urlopen(_request(url), timeout=90) as resp, \
                open(tmp, "wb") as out:
            total = int(resp.headers.get("Content-Length") or 0)
            done = 0
            last = 0.0
            while True:
                chunk = resp.read(256 * 1024)
                if not chunk:
                    break
                out.write(chunk)
                done += len(chunk)
                now = time.time()
                if progress is not None and (
                        now - last >= 0.25 or (total and done >= total)):
                    last = now
                    progress(label, done, total)
    except Exception:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise
    os.replace(tmp, dest)
    size = os.path.getsize(dest)
    if progress is not None:
        progress(label, size, size)
    return dest


def _ps_str(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def _ps_arg(value: str) -> str:
    text = value.replace("'", "''")
    if any(ch.isspace() for ch in value):
        text = '"' + text + '"'
    return "'" + text + "'"


def _run_installer(exe: str, args: list[str], label: str,
                   log: Callable[[str], None]) -> int:
    """Run an installer silently, elevating through UAC when needed."""
    if os.name != "nt":
        log(f"{label}: automatic installer launch is Windows-only")
        return 1
    if _is_admin():
        log(f"{label}: running silent installer (this can take a few minutes) ...")
        try:
            proc = subprocess.run([exe, *args], timeout=2400)
            return int(proc.returncode or 0)
        except Exception as exc:
            log(f"{label}: installer failed to start: {exc}")
            return 1
    log(f"{label}: requesting Administrator rights (accept the UAC prompt) ...")
    script = (
        "$ErrorActionPreference = 'Stop'; "
        f"$p = Start-Process -FilePath {_ps_str(exe)} "
        f"-ArgumentList @({', '.join(_ps_arg(a) for a in args)}) "
        "-Verb RunAs -Wait -PassThru; exit $p.ExitCode"
    )
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass",
             "-Command", script],
            timeout=2400,
        )
        return int(proc.returncode or 0)
    except Exception as exc:
        log(f"{label}: installer failed to start: {exc}")
        return 1


# --------------------------------------------------------------------------- #
# status
# --------------------------------------------------------------------------- #
def templates_ready() -> bool:
    return os.path.isdir(os.path.join(TEMPLATES_DIR, "http"))


def _tool_path(key: str) -> str:
    from . import toolbox  # local import: toolbox stays independent of this module
    if key == "nuclei":
        return toolbox.nuclei_path()
    if key == "subfinder":
        return toolbox.subfinder_path()
    if key == "nmap":
        return toolbox.nmap_path()
    if key == "metasploit":
        return toolbox.msfconsole_path()
    if key == "nuclei-templates":
        return TEMPLATES_DIR if templates_ready() else ""
    return ""


def status_for(key: str) -> dict[str, Any]:
    entry = next((dict(item) for item in CATALOG if item["key"] == key), None)
    if entry is None:
        raise KeyError(key)
    path = _tool_path(key)
    entry["installed"] = bool(path)
    entry["path"] = path
    return entry


def status() -> list[dict[str, Any]]:
    return [status_for(entry["key"]) for entry in CATALOG]


def resolve_names(spec: str | list[str] | tuple[str, ...] | None) -> list[str]:
    valid = [entry["key"] for entry in CATALOG]
    if spec is None:
        return list(valid)
    if isinstance(spec, str):
        raw = [part.strip().lower() for part in spec.split(",") if part.strip()]
    else:
        raw = [str(part).strip().lower() for part in spec if str(part).strip()]
    if not raw:
        return list(valid)
    out: list[str] = []
    unknown: list[str] = []
    for name in raw:
        if name == "all":
            return list(valid)
        key = ALIASES.get(name, name)
        if key not in valid:
            unknown.append(name)
        elif key not in out:
            out.append(key)
    if unknown:
        raise ValueError(
            f"unknown tool(s): {', '.join(unknown)} "
            f"(valid: all, {', '.join(valid)})")
    return out


# --------------------------------------------------------------------------- #
# per-tool installers
# --------------------------------------------------------------------------- #
def _github_windows_zip(api_url: str, fallback_url: str,
                        log: Callable[[str], None]) -> str:
    try:
        data = _get_json(api_url)
        for asset in data.get("assets") or []:
            name = str(asset.get("name") or "")
            if name.endswith("_windows_amd64.zip"):
                url = str(asset.get("browser_download_url") or "")
                if url:
                    return url
    except Exception as exc:
        log(f"GitHub release lookup failed ({util.oneline(str(exc), 80)}); "
            "using pinned release URL")
    return fallback_url


def _extract_member(zip_path: str, exe_name: str, dest_dir: str) -> str:
    os.makedirs(dest_dir, exist_ok=True)
    with zipfile.ZipFile(zip_path) as zf:
        member = ""
        for name in zf.namelist():
            low = name.lower()
            if low == exe_name.lower() or low.endswith("/" + exe_name.lower()):
                member = name
                break
        if not member:
            raise RuntimeError(f"{exe_name} was not found inside {os.path.basename(zip_path)}")
        target = os.path.join(dest_dir, exe_name)
        tmp = target + ".new"
        with zf.open(member) as src, open(tmp, "wb") as out:
            shutil.copyfileobj(src, out)
    os.replace(tmp, target)
    try:
        os.chmod(target, 0o755)
    except OSError:
        pass
    return target


def _install_binary(key: str, exe_name: str, api_url: str, fallback_url: str,
                    log: Callable[[str], None], progress: ProgressFn) -> None:
    url = _github_windows_zip(api_url, fallback_url, log)
    zip_path = os.path.join(DOWNLOADS_DIR, f"{key}_windows_amd64.zip")
    _download(url, zip_path, key, log, progress)
    log(f"{key}: extracting {exe_name} ...")
    target = _extract_member(zip_path, exe_name, BIN_DIR)
    log(f"{key}: placed at {target}")


def _install_templates(log: Callable[[str], None], progress: ProgressFn) -> None:
    zip_path = os.path.join(DOWNLOADS_DIR, "nuclei-templates-main.zip")
    _download(TEMPLATES_ZIP_URL, zip_path, "nuclei-templates", log, progress)
    log("nuclei-templates: extracting archive (this takes a minute) ...")
    os.makedirs(TEMPLATES_DIR, exist_ok=True)
    base = os.path.normpath(TEMPLATES_DIR)
    count = 0
    with zipfile.ZipFile(zip_path) as zf:
        names = zf.namelist()
        total = len(names)
        root = ""
        if names and "/" in names[0]:
            root = names[0].split("/", 1)[0] + "/"
        for index, member in enumerate(names):
            rel = member[len(root):] if root and member.startswith(root) else member
            if not rel or rel.endswith("/"):
                continue
            target = os.path.normpath(os.path.join(base, rel))
            if not (target == base or target.startswith(base + os.sep)):
                continue
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with zf.open(member) as src, open(target, "wb") as out:
                shutil.copyfileobj(src, out)
            count += 1
            if progress is not None and index % 200 == 0:
                progress("nuclei-templates", index, total)
    if progress is not None:
        progress("nuclei-templates", count, count)
    log(f"nuclei-templates: {count} template file(s) extracted to {TEMPLATES_DIR}")


def _latest_nmap(log: Callable[[str], None]) -> str:
    try:
        html = _get_text(NMAP_DIST_URL)
        found = set(re.findall(r"(nmap-\d+(?:\.\d+)*-setup\.exe)", html))
        if found:
            def version_of(name: str) -> tuple[int, ...]:
                return tuple(int(part) for part in re.findall(r"\d+", name))
            return max(found, key=version_of)
    except Exception as exc:
        log(f"nmap: version listing failed ({util.oneline(str(exc), 80)}); "
            f"using {NMAP_FALLBACK_FILE}")
    return NMAP_FALLBACK_FILE


def _install_nmap(log: Callable[[str], None], progress: ProgressFn) -> None:
    name = _latest_nmap(log)
    installer = os.path.join(DOWNLOADS_DIR, name)
    _download(NMAP_DIST_URL + name, installer, "nmap", log, progress)
    code = _run_installer(installer, ["/S"], "nmap", log)
    if code != 0:
        raise RuntimeError(f"Nmap installer exited with code {code}")


def _install_metasploit(log: Callable[[str], None], progress: ProgressFn) -> None:
    msi = os.path.join(DOWNLOADS_DIR, "metasploitframework-latest.msi")
    _download(METASPLOIT_MSI_URL, msi, "metasploit", log, progress)
    code = _run_installer("msiexec.exe", ["/i", msi, "/qb", "/norestart"],
                          "metasploit", log)
    if code not in (0, 3010):
        raise RuntimeError(f"Metasploit MSI exited with code {code}")


# --------------------------------------------------------------------------- #
# public entry points
# --------------------------------------------------------------------------- #
def install(names: str | list[str] | None = None, log: LogFn = None,
            progress: ProgressFn = None, force: bool = False) -> dict[str, bool]:
    """Install the requested tools; returns ``{key: ok}`` (never raises)."""
    emit: Callable[[str], None] = log or (lambda _msg: None)
    selected = resolve_names(names)
    results: dict[str, bool] = {}
    if os.name != "nt":
        emit("automatic tool installation is supported on Windows only")
        emit("install nuclei/nmap/Metasploit with your package manager instead")
        return {key: False for key in selected}
    os.makedirs(BIN_DIR, exist_ok=True)
    os.makedirs(DOWNLOADS_DIR, exist_ok=True)
    for entry in CATALOG:
        key = entry["key"]
        if key not in selected:
            continue
        if not force and _tool_path(key):
            emit(f"{entry['title']}: already installed - skipping")
            results[key] = True
            continue
        emit(f"{entry['title']}: starting ({entry['size']}, {entry['description']})")
        try:
            if key == "nuclei":
                _install_binary(key, "nuclei.exe", NUCLEI_RELEASE_API,
                                NUCLEI_FALLBACK_URL, emit, progress)
            elif key == "subfinder":
                _install_binary(key, "subfinder.exe", SUBFINDER_RELEASE_API,
                                SUBFINDER_FALLBACK_URL, emit, progress)
            elif key == "nuclei-templates":
                _install_templates(emit, progress)
            elif key == "nmap":
                _install_nmap(emit, progress)
            elif key == "metasploit":
                _install_metasploit(emit, progress)
            ok = bool(_tool_path(key))
            if ok:
                emit(f"{entry['title']}: installed")
            else:
                emit(f"{entry['title']}: installer finished but the tool was not "
                     "detected yet - open a new terminal and run: python run.py tools")
            results[key] = ok
        except Exception as exc:
            emit(f"{entry['title']}: failed - {util.oneline(str(exc), 160)}")
            results[key] = False
    return results


def install_missing(log: LogFn = None, progress: ProgressFn = None) -> dict[str, bool]:
    missing = [entry["key"] for entry in status() if not entry["installed"]]
    if not missing:
        if log is not None:
            log("all optional external tools are already installed")
        return {}
    return install(missing, log=log, progress=progress)
