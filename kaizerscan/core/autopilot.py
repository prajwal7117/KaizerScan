"""Autopilot: the full scan lifecycle.

Phases are explicit so the terminal, GUI and report all agree on what happened:

0. authorize and open the run record
1. fetch the target (HTTP, then HTTPS fallback) and fingerprint
2. crawl and collect injection points
3. run checks phase by phase (ports run before the service checks)
4. write reports and close the callback listener

Every check is isolated: one raising check is logged and the scan continues.
Pause only takes effect between checks, so a probe is never left half-issued.
"""

from __future__ import annotations

import threading
import time
import traceback
from typing import Any, Callable

from .. import util
from . import coverage, registry
from .callback import CallbackServer
from .context import Context
from .crawler import CrawlResult, Crawler
from .events import Bus
from .fingerprint import Fingerprint, fingerprint
from .http import HttpClient
from .models import Finding
from .ports import scan as scan_ports
from .report import write_all
from .scope import Scope, ScopeError, Target, expand_cidr, parse_target
from .store import Store


class Scan:
    """One scan run.  Safe to drive from the GUI or the CLI."""

    def __init__(
        self,
        target: str,
        cfg: dict | None = None,
        bus: Bus | None = None,
        run_id: str | None = None,
    ):
        base = util.load_config()
        user = dict(cfg or {})
        merged = util.deep_merge(base, user)
        profile = str(user.get("profile") or merged.get("profile") or "full")
        self.cfg = registry.apply_profile(merged, profile)
        self.raw_target = target
        self.bus = bus or Bus()
        self.run_id = run_id or ""
        self.target: Target | None = None
        self.scope: Scope | None = None
        self.store: Store | None = None
        self.client: HttpClient | None = None
        self.callback: CallbackServer | None = None
        self.ctx: Context | None = None

        self.cancel = threading.Event()
        self._resume = threading.Event()
        self._resume.set()
        self.state = "idle"           # idle running paused stopping done error
        self.error = ""
        self.thread: threading.Thread | None = None
        self.started_at = 0.0
        self.finished_at = 0.0
        self.stats: dict[str, Any] = {}
        self.on_done: Callable[[Scan], None] | None = None
        self._phase = ""

    # ------------------------------------------------------------------ #
    # control
    # ------------------------------------------------------------------ #
    def start(self, background: bool = True) -> "Scan":
        if self.state in ("running", "paused"):
            return self
        self.state = "running"
        self.cancel.clear()
        self._resume.set()
        if background:
            self.thread = threading.Thread(target=self._run, name="kzr-scan", daemon=True)
            self.thread.start()
            return self
        self._run()
        return self

    def stop(self) -> None:
        if self.state in ("idle", "done", "error"):
            return
        self.state = "stopping"
        self.cancel.set()
        self._resume.set()
        self.bus.warn("stop requested; finishing the current probe")

    def pause(self) -> None:
        if self.state == "running":
            self.state = "paused"
            self._resume.clear()
            self.bus.warn("scan paused")

    def resume(self) -> None:
        if self.state == "paused":
            self.state = "running"
            self._resume.set()
            self.bus.ok("scan resumed")

    @property
    def stopped(self) -> bool:
        return self.cancel.is_set()

    @property
    def elapsed(self) -> float:
        end = self.finished_at or time.time()
        return max(0.0, end - (self.started_at or time.time()))

    def wait(self, timeout: float | None = None) -> bool:
        if self.thread is None:
            return True
        self.thread.join(timeout)
        return not self.thread.is_alive()

    # ------------------------------------------------------------------ #
    # main loop
    # ------------------------------------------------------------------ #
    def _run(self) -> None:
        self.started_at = time.time()
        self.state = "running"
        bus = self.bus
        try:
            self._setup()
            target = self.target
            assert target is not None
            if target.kind == "network":
                self._run_network()
            else:
                self._run_web()
            if self.state != "error":
                self.state = "stopping" if self.stopped else "done"
        except ScopeError as exc:
            self.state = "error"
            self.error = str(exc)
            bus.error(self.error)
        except Exception as exc:  # noqa: BLE001 - the autopilot must always report
            self.state = "error"
            self.error = f"{type(exc).__name__}: {exc}"
            bus.error(self.error)
            bus.log("error", traceback.format_exc()[-1500:])
        finally:
            self._finalize()

    # ------------------------------------------------------------------ #
    def _setup(self) -> None:
        bus = self.bus
        bus.phase(f"{util.APP_NAME} {util.VERSION} - starting autopilot")
        self.target = parse_target(self.raw_target)
        target = self.target
        self.scope = Scope(
            target,
            authorized=bool(self.cfg.get("authorized", False)),
            allow_subdomains=bool(self.cfg.get("allow_subdomains", True)),
            extra_hosts=self.cfg.get("extra_hosts") or [],
            exclude_patterns=self.cfg.get("exclude_patterns") or [],
        )
        self.scope.require_authorization()
        util.ensure_dirs()
        self.run_id = self.run_id or (
            time.strftime("%Y%m%d-%H%M%S") + "-" + util.slug(target.host or "target")
        )
        self.store = Store(run_id=self.run_id)
        self.store.start_run(target.display, self.cfg["profile"])
        bus.log("system", f"run id: {self.run_id}")
        bus.log("system", f"target: {target.display}  profile={self.cfg['profile']}")
        bus.log("system", f"scope: {self.scope.describe()}")
        self.client = HttpClient(bus, self.scope, self.cfg, self.store)

        if self.cfg.get("callback", True):
            cb = CallbackServer(
                bus, self.store,
                port=int(self.cfg.get("callback_port", 8899) or 8899),
                host=str(self.cfg.get("callback_host") or ""),
            )
            if cb.start() and self.cfg.get("intrusive", False):
                cb.start_raw(int(self.cfg.get("callback_raw_port", 1389) or 1389))
            self.callback = cb

        self.ctx = Context(
            client=self.client,
            scope=self.scope,
            store=self.store,
            bus=bus,
            cfg=self.cfg,
            target=target,
            fp=Fingerprint(),
            crawl=CrawlResult(),
            callback=self.callback,
            cancel=self.cancel,
        )

    # ------------------------------------------------------------------ #
    def _run_web(self) -> None:
        target = self.target
        assert target is not None and self.client is not None and self.ctx is not None
        bus = self.bus

        self._phase = "fetch"
        bus.phase("phase 1/5  fetch and fingerprint")
        txn = self._bootstrap()
        if txn is None:
            bus.error(f"target did not answer: {target.display}")
            self.state = "error"
            self.error = "target unreachable"
            return
        bus.ok(
            f"target answered HTTP {txn.status} in {util.human_ms(txn.elapsed_ms)} "
            f"({util.human_bytes(txn.length)}) at {target.base_url}"
        )
        self.ctx.data["base_txn"] = txn
        if not self.cfg.get("authorized"):
            pass  # local/private target; scope already validated it

        self._phase = "fingerprint"
        fp, first = fingerprint(self.client, target.base_url, bus)
        self.ctx.fp = fp
        if first is not None and "base_txn" not in self.ctx.data:
            self.ctx.data["base_txn"] = first
        for tech in fp.tech:
            self.store.add_tech(tech["name"], tech.get("version", ""), tech.get("category", ""), tech.get("evidence", ""))
        if fp.tech:
            bus.ok("tech: " + ", ".join(t["name"] + (f" {t['version']}" if t.get("version") else "") for t in fp.tech))
        if fp.retired:
            bus.warn("outdated JavaScript: " + ", ".join(f"{r['name']} {r['version']}" for r in fp.retired))

        # Crawl before checks so injection points exist.
        self._phase = "crawl"
        bus.phase("phase 2/5  crawl and map injection points")
        crawler = Crawler(self.client, self.scope, self.cfg, bus)
        result = crawler.run(target.base_url)
        self.ctx.crawl = result
        bus.ok(
            f"mapped {len(result.pages)} pages, {len(result.endpoints)} endpoints, "
            f"{len(result.params())} parameters, {len(result.forms)} forms"
        )

        self._phase = "checks"
        bus.phase("phase 3/5  vulnerability checks")
        self._run_checks()

        if self.cfg.get("auto_report", True) and not self.stopped:
            self._phase = "report"
            bus.phase("phase 5/5  writing reports")
            try:
                paths = write_all(self.store, util.OUT_DIR, self.run_id)
                for kind, path in paths.items():
                    bus.log("system", f"report {kind}: {path}")
            except Exception as exc:  # noqa: BLE001
                bus.warn(f"report writer failed: {exc}")

    # ------------------------------------------------------------------ #
    def _run_network(self) -> None:
        target = self.target
        assert target is not None and self.ctx is not None and self.store is not None
        bus = self.bus
        hosts = expand_cidr(target.cidr, limit=int(self.cfg.get("max_hosts", 64) or 64))
        bus.phase(f"network sweep: {len(hosts)} host(s) from {target.cidr}")
        spec = str(self.cfg.get("port_range", "top100"))
        for host in hosts:
            if self.stopped:
                break
            self._wait_if_paused()
            if self.scope is not None and not self.scope.host_in_scope(host):
                continue
            results = scan_ports(host, spec, bus, self.store, concurrency=int(self.cfg.get("concurrency", 100) or 100))
            if results:
                self.store.add_asset("host", host, {"open": len(results)})
        bus.phase("service checks")
        for check in registry.selected(self.cfg):
            if check.id != "services":
                continue
            try:
                check.run(self.ctx)
            except Exception as exc:  # noqa: BLE001
                bus.error(f"{check.id} failed: {type(exc).__name__}: {exc}")
        if self.cfg.get("auto_report", True) and not self.stopped:
            try:
                write_all(self.store, util.OUT_DIR, self.run_id)
            except Exception:
                pass

    # ------------------------------------------------------------------ #
    def _bootstrap(self):
        """Fetch the target.  If the guessed scheme fails, try the other one."""
        target = self.target
        client = self.client
        assert target is not None and client is not None
        txn = client.get(target.base_url, label="bootstrap")
        if txn is not None and txn.status is not None and txn.status < 500:
            return txn
        other = "https" if target.scheme == "http" else "http"
        alt = util.with_scheme(target.base_url, other)
        alt_txn = client.get(alt, label="bootstrap-alt")
        if alt_txn is not None and alt_txn.status is not None and alt_txn.status < 500:
            self.bus.warn(f"{target.base_url} did not answer cleanly; using {alt}")
            target.scheme = other
            target.base_url = alt
            target.port = 443 if other == "https" else 80
            if self.scope is not None:
                self.scope.target = target
            return alt_txn
        return txn if (txn is not None and txn.status is not None) else None

    # ------------------------------------------------------------------ #
    def _run_checks(self) -> None:
        assert self.ctx is not None and self.store is not None
        bus = self.bus
        phases = registry.by_phase(self.cfg)
        total = sum(len(v) for v in phases.values())
        done = 0
        for phase in sorted(phases):
            if self.stopped:
                break
            if phase == 3 and self.target is not None and self.target.kind == "web":
                self._phase = "ports"
                if self.cfg.get("scan_ports", True):
                    bus.phase(f"phase 3/5  port and service discovery on {self.target.host}")
                    try:
                        scan_ports(
                            self.target.host,
                            str(self.cfg.get("port_range", "top100")),
                            bus, self.store,
                            concurrency=int(self.cfg.get("concurrency", 100) or 100),
                        )
                    except Exception as exc:  # noqa: BLE001
                        bus.warn(f"port scan failed: {exc}")
            for check in phases[phase]:
                if self.stopped:
                    break
                self._wait_if_paused()
                if self.stopped:
                    break
                done += 1
                percent = util.pct(done, total)
                self._phase = check.id
                bus.log(
                    "progress",
                    f"[{percent:>3}%] {check.name}  ({done}/{total})",
                    phase=phase, check=check.id, percent=percent,
                )
                started = time.time()
                before = len(self.ctx.findings)
                self.ctx.data["check"] = check.id
                try:
                    check.run(self.ctx)
                except Exception as exc:  # noqa: BLE001 - isolate every check
                    bus.error(f"check {check.id} failed: {type(exc).__name__}: {exc}")
                    bus.log("error", traceback.format_exc()[-1200:])
                    continue
                found = len(self.ctx.findings) - before
                took = time.time() - started
                if found:
                    bus.ok(f"{check.name}: {found} new finding(s) in {util.human_duration(took)}")
                else:
                    bus.log("info", f"{check.name}: clean ({util.human_duration(took)})")

    # ------------------------------------------------------------------ #
    def _wait_if_paused(self) -> None:
        while self.state == "paused" and not self.stopped:
            self._resume.wait(0.25)
        # small yield so the GUI thread can breathe between checks
        time.sleep(0.01)

    # ------------------------------------------------------------------ #
    def _finalize(self) -> None:
        bus = self.bus
        self.finished_at = time.time()
        stats: dict[str, Any] = {
            "elapsed": round(self.elapsed, 2),
            "state": self.state,
            "run_id": self.run_id,
        }
        if self.client is not None:
            stats.update(self.client.stats())
        if self.store is not None:
            try:
                counts = self.store.counts()
                stats["findings"] = counts
                stats["assets"] = len(self.store.assets())
                stats["tech"] = len(self.store.tech())
            except Exception:
                pass
        if self.ctx is not None:
            stats["checks_findings"] = len(self.ctx.findings)
        self.stats = stats
        if self.store is not None:
            try:
                self.store.finish_run("error" if self.state == "error" else "done", stats)
            except Exception:
                pass
        if self.callback is not None:
            try:
                self.callback.stop()
            except Exception:
                pass
        if self.state == "error":
            bus.phase(f"scan aborted: {self.error}")
        elif self.stopped:
            bus.phase(f"scan stopped by operator after {util.human_duration(self.elapsed)}")
        else:
            bus.phase(f"scan complete in {util.human_duration(self.elapsed)}")
        findings = stats.get("findings") or {}
        if findings:
            bus.ok(
                "findings: "
                + "  ".join(
                    f"{findings.get(sev, 0)} {sev}"
                    for sev in ("critical", "high", "medium", "low", "info")
                )
            )
        if self.client is not None:
            bus.log(
                "system",
                f"requests={self.client.sent} errors={self.client.errors} "
                f"blocked={self.client.blocked} traffic={util.human_bytes(self.client.bytes)}",
            )
        cov = coverage.summary()
        bus.log(
            "coverage",
            f"coverage matrix: {cov['automated']} automated, {cov['heuristic']} heuristic, "
            f"{cov['manual']} manual of {cov['total']}",
        )
        self.state = "error" if self.state == "error" else "done"
        self._resume.set()
        if self.on_done is not None:
            try:
                self.on_done(self)
            except Exception:
                pass

    # ------------------------------------------------------------------ #
    def status(self) -> dict[str, Any]:
        status: dict[str, Any] = {
            "state": self.state,
            "phase": self._phase,
            "run_id": self.run_id,
            "elapsed": round(self.elapsed, 1),
            "error": self.error,
            "target": self.target.display if self.target else self.raw_target,
        }
        if self.client is not None:
            status.update(self.client.stats())
        if self.store is not None:
            try:
                status["counts"] = self.store.counts()
            except Exception:
                pass
        return status
