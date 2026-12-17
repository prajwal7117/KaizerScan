"""Command line entry point.

The GUI is the default, but everything is drivable headless so the scanner can
run in CI or over SSH.  The headless printer consumes the same event bus the
GUI does, which keeps the two surfaces honest.
"""

from __future__ import annotations

import argparse
import os
import queue
import sys
import threading
import time
from typing import Any

from . import APP_NAME, APP_TAGLINE, AUTHOR, VERSION, util
from .core import coverage, registry
from .core.autopilot import Scan
from .core.events import Bus
from .core.report import write_all
from .core.scope import ScopeError, parse_target
from .core.store import Store

ANSI = {
    "system": "\x1b[36m",
    "phase": "\x1b[1;35m",
    "info": "\x1b[90m",
    "ok": "\x1b[32m",
    "warn": "\x1b[33m",
    "error": "\x1b[31m",
    "http": "\x1b[37m",
    "req": "\x1b[37m",
    "resp": "\x1b[90m",
    "vuln": "\x1b[1;31m",
    "tech": "\x1b[36m",
    "crawl": "\x1b[34m",
    "port": "\x1b[36m",
    "dns": "\x1b[35m",
    "sub": "\x1b[35m",
    "asset": "\x1b[34m",
    "cmd": "\x1b[32m",
    "msf": "\x1b[35m",
    "callback": "\x1b[1;32m",
    "progress": "\x1b[90m",
    "finding": "\x1b[31m",
    "coverage": "\x1b[36m",
}
RESET = "\x1b[0m"
DIM = "\x1b[90m"


def _color_enabled() -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    if not sys.stdout.isatty():
        return False
    if os.name == "nt":
        try:
            import ctypes
            kernel = ctypes.windll.kernel32
            handle = kernel.GetStdHandle(-11)
            mode = ctypes.c_uint32()
            if kernel.GetConsoleMode(handle, ctypes.byref(mode)):
                kernel.SetConsoleMode(handle, mode.value | 0x0004)
        except Exception:
            pass
    return True


def _print_record(rec: Any, color: bool, quiet: bool) -> None:
    if quiet and rec.kind not in ("vuln", "warn", "error", "phase", "coverage"):
        return
    line = rec.line()
    prefix = ANSI.get(rec.kind, "")
    if rec.kind == "vuln" and rec.sev in ("critical", "high"):
        prefix = "\x1b[1;31m"
    elif rec.kind == "vuln" and rec.sev == "medium":
        prefix = "\x1b[1;33m"
    if color and prefix:
        sys.stdout.write(prefix + line + RESET + "\n")
    else:
        sys.stdout.write(line + "\n")
    sys.stdout.flush()


def _pump(bus: Bus, stop: threading.Event, quiet: bool) -> None:
    color = _color_enabled()
    q = bus.subscribe()
    while not stop.is_set() or not q.empty():
        try:
            rec = q.get(timeout=0.2)
        except queue.Empty:
            continue
        _print_record(rec, color, quiet)
    bus.unsubscribe(q)


# --------------------------------------------------------------------------- #
def _banner() -> str:
    return (
        f"{APP_NAME} {VERSION}  -  {APP_TAGLINE}\n"
        f"by {AUTHOR}  |  authorised testing only\n"
    )


def cmd_scan(args: argparse.Namespace) -> int:
    cfg: dict[str, Any] = {}
    profile = args.profile
    if args.nuclei and profile != "aggressive":
        profile = "aggressive"
        print(f"{DIM}nuclei requested; using the aggressive profile{RESET}")
    cfg["profile"] = profile
    cfg["authorized"] = bool(args.authorized)
    cfg["scan_ports"] = not args.no_ports
    cfg["port_range"] = args.port_range
    cfg["use_nuclei"] = bool(args.nuclei)
    cfg["rate"] = float(args.rate)
    cfg["timeout"] = float(args.timeout)
    cfg["max_requests"] = int(args.max_requests)
    cfg["max_pages"] = int(args.max_pages)
    cfg["auto_report"] = not args.no_report
    cfg["verbose_http"] = not args.no_http
    if args.proxy:
        cfg["proxy"] = args.proxy
    if args.user_agent:
        cfg["user_agent"] = args.user_agent
    if args.callback_port:
        cfg["callback_port"] = int(args.callback_port)

    bus = Bus()
    stop = threading.Event()
    printer = threading.Thread(target=_pump, args=(bus, stop, args.quiet), daemon=True)
    printer.start()

    print(_banner())
    scan = Scan(args.target, cfg, bus)
    try:
        scan.start(background=False)
    except KeyboardInterrupt:
        scan.stop()
        print(f"\n{DIM}interrupted; stopping after the current probe{RESET}")
        scan.wait(30)
    finally:
        stop.set()
        printer.join(timeout=3)

    print()
    print(f"{APP_NAME} finished: state={scan.state} elapsed={util.human_duration(scan.elapsed)}")
    findings = (scan.stats or {}).get("findings") or {}
    if findings:
        print(
            "  " + "  ".join(f"{findings.get(s, 0)} {s}" for s in util.SEVERITIES)
        )
    model = (scan.stats or {}).get("findings") or {}
    total = model.get("total", 0)
    if total and args.output:
        out = os.path.join(args.output, util.slug(scan.run_id))
        os.makedirs(out, exist_ok=True)
        try:
            paths = write_all(scan.store, args.output, scan.run_id)  # type: ignore[arg-type]
            print(f"  reports: {paths['html']}")
        except Exception as exc:
            print(f"  report error: {exc}")
    return 0 if scan.state == "done" else 2


# --------------------------------------------------------------------------- #
def cmd_gui(args: argparse.Namespace) -> int:
    try:
        from .gui.app import main
    except Exception as exc:  # noqa: BLE001
        print(f"GUI could not start: {exc}")
        return 1
    return main(target=args.target)


def cmd_report(args: argparse.Namespace) -> int:
    db = args.db or util.DB_PATH
    run_id = args.run or ""
    if not run_id:
        try:
            store = Store(path=db)
            runs = store.runs(1)
            store.close()
        except Exception as exc:
            print(f"cannot read database: {exc}")
            return 2
        if not runs:
            print("no runs in the database")
            return 2
        run_id = runs[0]["id"]
    store = Store(path=db, run_id=run_id)
    try:
        paths = write_all(store, args.output or util.OUT_DIR, run_id)
    finally:
        store.close()
    print(f"reports for {run_id}:")
    for kind, path in paths.items():
        print(f"  {kind:<9} {path}")
    return 0


def cmd_coverage(args: argparse.Namespace) -> int:
    if args.markdown:
        path = coverage.write_markdown(args.output)
        print(f"coverage matrix written to {path}")
        return 0
    print(coverage.render_text())
    return 0


def cmd_lab(args: argparse.Namespace) -> int:
    from .lab.vulnapp import main as lab_main
    return lab_main(host=args.host, port=args.port)


def cmd_targets(args: argparse.Namespace) -> int:
    for item in coverage.ITEMS:
        if args.status and item.status != args.status:
            continue
        print(f"{item.n:>3}  {item.status:<10} {item.category:<9} {item.name}")
    return 0


def cmd_tools(args: argparse.Namespace) -> int:
    from .core import provision

    if args.install is None:
        print(f"{APP_NAME} external tools (all optional - built-in fallbacks are used when missing)")
        print(f"install folder: {provision.TOOLS_DIR}\n")
        for row in provision.status():
            mark = "installed" if row["installed"] else "missing  "
            where = row["path"] or f"not installed ({row['size']} download)"
            print(f"  [{mark}] {row['title']:<20} {where}")
        print("\nInstall:   python run.py tools --install all")
        print("       or: python run.py tools --install nuclei,nuclei-templates,nmap")
        print("Launcher:  KaizerScan.cmd --install-tools")
        print("GUI:       Settings -> External tools -> Install missing")
        return 0

    try:
        keys = provision.resolve_names(args.install)
    except ValueError as exc:
        print(f"error: {exc}")
        return 2
    print(f"{APP_NAME} tool installer: {', '.join(keys)}")
    print(f"install folder: {provision.TOOLS_DIR}")
    print("Nmap and Metasploit use their official installers and will ask for Administrator rights (UAC).\n")
    line_width = {"n": 0}

    def log(message: str) -> None:
        if line_width["n"]:
            sys.stdout.write("\r" + " " * line_width["n"] + "\r")
            line_width["n"] = 0
        print(f"[tools] {message}", flush=True)

    def progress(name: str, done: int, total: int) -> None:
        if total:
            line = (f"  {name:<18} {done * 100 // max(total, 1):3d}%  "
                    f"{provision.human_size(done)} / {provision.human_size(total)}")
        else:
            line = f"  {name:<18} {provision.human_size(done)}"
        pad = max(0, 78 - len(line))
        sys.stdout.write("\r" + line + " " * pad)
        sys.stdout.flush()
        line_width["n"] = len(line) + pad

    results = provision.install(keys, log=log, progress=progress, force=bool(args.force))
    if line_width["n"]:
        sys.stdout.write("\n")
    print()
    failed = [key for key, ok in results.items() if not ok]
    if failed:
        print(f"not installed: {', '.join(failed)}")
        print("Nmap / Metasploit installers need Administrator rights - re-run from an "
              "elevated prompt if the UAC prompt was declined.")
        return 1
    print(f"{len(results)} tool(s) ready. Run 'python run.py tools' to see paths.")
    return 0


# --------------------------------------------------------------------------- #
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="kaizerscan",
        description=f"{APP_NAME} - {APP_TAGLINE}",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "examples:\n"
            "  kaizerscan                          launch the GUI\n"
            "  kaizerscan scan http://127.0.0.1:5000 --profile full\n"
            "  kaizerscan scan https://lab.local --authorized --nuclei\n"
            "  kaizerscan report --run 20260101-120000-lab\n"
            "  kaizerscan coverage --markdown\n"
            "  kaizerscan tools --install all\n"
            "  kaizerscan lab --port 5000\n"
        ),
    )
    parser.add_argument("--version", action="version", version=f"{APP_NAME} {VERSION}")
    sub = parser.add_subparsers(dest="command")

    scan = sub.add_parser("scan", help="run a headless scan")
    scan.add_argument("target", help="URL, host[:port] or CIDR")
    scan.add_argument("--profile", default="full",
                      choices=sorted(registry.PROFILES), help="scan profile")
    scan.add_argument("--authorized", action="store_true",
                      help="affirm you are authorised to test a public target")
    scan.add_argument("--ports", dest="ports", action="store_true", help="scan ports")
    scan.add_argument("--no-ports", action="store_true", help="skip the port scan")
    scan.add_argument("--port-range", default="top100", help="top100, common, all, 1-1024, 80,443")
    scan.add_argument("--nuclei", action="store_true", help="run an installed nuclei binary")
    scan.add_argument("--rate", type=float, default=25.0, help="requests per second")
    scan.add_argument("--timeout", type=float, default=8.0, help="per-request timeout")
    scan.add_argument("--max-requests", type=int, default=4000)
    scan.add_argument("--max-pages", type=int, default=60)
    scan.add_argument("--output", default=util.OUT_DIR, help="report output directory")
    scan.add_argument("--proxy", default="", help="http(s) proxy URL")
    scan.add_argument("--user-agent", default="", help="override the User-Agent")
    scan.add_argument("--callback-port", type=int, default=0, help="OOB listener port")
    scan.add_argument("--no-report", action="store_true")
    scan.add_argument("--no-http", action="store_true", help="hide response previews")
    scan.add_argument("--quiet", action="store_true", help="only phases, warnings and findings")
    scan.set_defaults(func=cmd_scan)

    gui = sub.add_parser("gui", help="launch the desktop GUI")
    gui.add_argument("target", nargs="?", default="", help="prefill the target field")
    gui.set_defaults(func=cmd_gui)

    report = sub.add_parser("report", help="re-write reports for a stored run")
    report.add_argument("--db", default="")
    report.add_argument("--run", default="")
    report.add_argument("--output", default=util.OUT_DIR)
    report.set_defaults(func=cmd_report)

    cov = sub.add_parser("coverage", help="print the 100-item coverage matrix")
    cov.add_argument("--markdown", action="store_true")
    cov.add_argument("--output", default="")
    cov.set_defaults(func=cmd_coverage)

    targets = sub.add_parser("list", help="list checks and their coverage status")
    targets.add_argument("--status", default="", choices=("", *coverage.STATUSES))
    targets.set_defaults(func=cmd_targets)

    tools = sub.add_parser(
        "tools", help="show or install optional external tools "
                      "(nuclei, templates, subfinder, Nmap, Metasploit)")
    tools.add_argument(
        "--install", nargs="?", const="all", default=None, metavar="NAMES",
        help="download and install tools: all or a comma-separated list "
             "(nuclei, nuclei-templates, subfinder, nmap, metasploit)")
    tools.add_argument("--force", action="store_true",
                       help="download/reinstall even when already present")
    tools.set_defaults(func=cmd_tools)

    lab = sub.add_parser("lab", help="start the bundled vulnerable lab")
    lab.add_argument("--host", default="127.0.0.1")
    lab.add_argument("--port", type=int, default=5000)
    lab.set_defaults(func=cmd_lab)
    return parser


def main(argv: list[str] | None = None) -> int:
    util.ensure_dirs()
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        args = parser.parse_args(["gui", *(argv or [])])
    try:
        return int(args.func(args) or 0)
    except ScopeError as exc:
        print(f"scope error: {exc}")
        return 2
    except KeyboardInterrupt:
        print("\ninterrupted")
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
