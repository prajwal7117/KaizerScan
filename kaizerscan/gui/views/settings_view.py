"""Settings: engine defaults and external tool availability.

The config file is plain JSON at the project root, so the GUI and the headless
CLI always read the same values.  Tool detection is honest: a missing binary is
shown as missing and the in-process fallback is named.
"""

from __future__ import annotations

import os
import sys
import threading
import tkinter as tk
from tkinter import messagebox
from typing import Any

from ... import APP_NAME, AUTHOR, __version__, util
from ...core import toolbox
from .. import theme
from .. import widgets as w
from .base import View, dim, label

NUMERIC = {
    "rate": float, "timeout": float, "max_pages": int, "max_requests": int,
    "concurrency": int, "callback_port": int,
}
BOOLEAN = ("verify_tls", "allow_subdomains", "verbose_http", "scan_ports",
           "auto_report", "follow_redirects")
TEXT = ("profile", "port_range", "user_agent", "proxy")


class SettingsView(View):
    key = "settings"
    nav_label = "Settings"
    nav_icon = "settings"
    title = "Settings"
    subtitle = ("Engine defaults shared with the CLI, plus the real status of "
                "subfinder, nmap, nuclei and Metasploit on this machine.")

    def build(self) -> None:
        self._vars: dict[str, tk.Variable] = {}
        self._tool_rows: dict[str, tuple[tk.Label, tk.Label, tk.Label]] = {}

        split = tk.Frame(self.body, bg=theme.BG)
        split.pack(fill="both", expand=True)
        split.columnconfigure(0, weight=3)
        split.columnconfigure(1, weight=2)
        split.rowconfigure(0, weight=1)

        # -- config -------------------------------------------------------- #
        left = tk.Frame(split, bg=theme.BG)
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 8))
        scroll = w.ScrollFrame(left, bg=theme.BG)
        scroll.pack(fill="both", expand=True)

        cfg = util.load_config()
        form = w.Card(scroll.inner, "Engine defaults",
                      "Saved to config.json and used by GUI and CLI.")
        form.pack(fill="x", pady=(0, 8))
        self._field(form.body, "profile", cfg, width=12,
                    hint="stealth, normal, full or aggressive")
        grid = tk.Frame(form.body, bg=theme.PANEL)
        grid.pack(fill="x", pady=(2, 0))
        for index, (key, hint) in enumerate((
                ("rate", "requests / second"),
                ("timeout", "per request, seconds"),
                ("max_pages", "crawler page budget"),
                ("max_requests", "hard request ceiling"),
                ("concurrency", "parallel probes"),
                ("callback_port", "OOB listener port"))):
            box = tk.Frame(grid, bg=theme.PANEL)
            box.grid(row=index // 3, column=index % 3, sticky="ew", padx=(0, 9),
                     pady=(0, 6))
            grid.columnconfigure(index % 3, weight=1)
            tk.Label(box, text=key.upper(), bg=theme.PANEL, fg=theme.MUTED,
                     font=("Segoe UI Semibold", 7)).pack(anchor="w")
            var = tk.StringVar(value=str(cfg.get(key, "")))
            self._vars[key] = var
            tk.Entry(box, textvariable=var, bg=theme.INPUT, fg=theme.TEXT,
                     insertbackground=theme.GREEN, relief="flat", bd=0,
                     highlightthickness=1, highlightbackground=theme.BORDER_SOFT,
                     highlightcolor=theme.GREEN, font=theme.FONT_UI_SM
                     ).pack(fill="x", ipady=3)
            dim(box, hint).pack(anchor="w", pady=(1, 0))

        self._field(form.body, "port_range", cfg, width=16,
                    hint="top100, common, all, 1-1024 or 80,443")
        self._field(form.body, "user_agent", cfg,
                    hint="sent on every request")
        self._field(form.body, "proxy", cfg,
                    hint="http://host:port - leave empty for direct")

        toggles = tk.Frame(form.body, bg=theme.PANEL)
        toggles.pack(fill="x", pady=(9, 0))
        for key in BOOLEAN:
            row = tk.Frame(toggles, bg=theme.PANEL)
            row.pack(fill="x", pady=1)
            var = tk.BooleanVar(value=bool(cfg.get(key, False)))
            self._vars[key] = var
            w.Switch(row, var, bg=theme.PANEL, width=34, height=18
                     ).pack(side="left")
            tk.Label(row, text=key.replace("_", " "), bg=theme.PANEL,
                     fg=theme.TEXT, font=theme.FONT_UI_SM,
                     anchor="w").pack(side="left", padx=(8, 0))
            dim(row, self._boolean_hint(key)).pack(side="left", padx=(8, 0))

        actions = tk.Frame(form.body, bg=theme.PANEL)
        actions.pack(fill="x", pady=(10, 0))
        w.Button(actions, "Save settings", self._save, icon="save",
                 kind="accent", bg=theme.PANEL, padx=11, pady=5
                 ).pack(side="left")
        w.Button(actions, "Reload", self.reload, icon="refresh",
                 kind="default", bg=theme.PANEL, padx=9, pady=5
                 ).pack(side="left", padx=(6, 0))
        w.Button(actions, "Reset defaults", self._reset, kind="ghost",
                 bg=theme.PANEL, padx=9, pady=5).pack(side="left", padx=(6, 0))

        # -- tools --------------------------------------------------------- #
        right = tk.Frame(split, bg=theme.BG)
        right.grid(row=0, column=1, sticky="nsew")
        tools = w.Card(right, "External tools",
                       "Only real binaries are used; each row names the fallback.")
        tools.pack(fill="both", expand=True, pady=(0, 8))
        self.tool_body = tk.Frame(tools.body, bg=theme.PANEL)
        self.tool_body.pack(fill="both", expand=True)
        self._installing = False
        self.install_status = tk.Label(
            tools.body, text="", bg=theme.PANEL, fg=theme.TEXT_DIM,
            font=theme.FONT_UI_XS, anchor="w", justify="left", wraplength=330)
        self.install_status.pack(fill="x", pady=(6, 0))
        foot = tk.Frame(tools.body, bg=theme.PANEL)
        foot.pack(fill="x", pady=(8, 0))
        w.Button(foot, "Re-detect", self._detect, icon="refresh", kind="default",
                 bg=theme.PANEL, padx=9, pady=4).pack(side="left")
        w.Button(foot, "Probe versions", self._probe, icon="search",
                 kind="default", bg=theme.PANEL, padx=9, pady=4
                 ).pack(side="left", padx=(6, 0))
        w.Button(foot, "Install missing", self._install, icon="download",
                 kind="accent", bg=theme.PANEL, padx=9, pady=4
                 ).pack(side="left", padx=(6, 0))

        paths = w.Card(right, "Paths")
        paths.pack(fill="x")
        for caption, value in (
                ("database", util.DB_PATH),
                ("scans", util.OUT_DIR),
                ("config", util.CONFIG_PATH),
                ("python", f"{sys.version.split()[0]} ({sys.platform})"),
                ("version", f"{APP_NAME} {__version__} by {AUTHOR}"),
        ):
            box = tk.Frame(paths.body, bg=theme.PANEL)
            box.pack(fill="x", pady=1)
            tk.Label(box, text=caption, bg=theme.PANEL, fg=theme.MUTED,
                     width=9, anchor="w", font=theme.FONT_UI_XS).pack(side="left")
            tk.Label(box, text=value, bg=theme.PANEL, fg=theme.TEXT_DIM,
                     anchor="w", justify="left", font=theme.mono_font(self, 7),
                     wraplength=360).pack(side="left", fill="x", expand=True)
        row = tk.Frame(paths.body, bg=theme.PANEL)
        row.pack(fill="x", pady=(7, 0))
        w.Button(row, "open scans", self._open_scans, kind="ghost",
                 bg=theme.PANEL, icon="file", padx=7, pady=3,
                 font=theme.FONT_UI_XS).pack(side="left")
        w.Button(row, "copy DB path", self._copy_db, kind="ghost",
                 bg=theme.PANEL, icon="copy", padx=7, pady=3,
                 font=theme.FONT_UI_XS).pack(side="left", padx=(5, 0))

    # ------------------------------------------------------------------ #
    def _field(self, parent: tk.Misc, key: str, cfg: dict, *, width: int = 0,
               hint: str = "") -> None:
        tk.Label(parent, text=key.replace("_", " ").upper(), bg=theme.PANEL,
                 fg=theme.MUTED, font=("Segoe UI Semibold", 7),
                 anchor="w").pack(fill="x", pady=(7, 2))
        var = tk.StringVar(value=str(cfg.get(key, "")))
        self._vars[key] = var
        entry = tk.Entry(parent, textvariable=var, bg=theme.INPUT, fg=theme.TEXT,
                         insertbackground=theme.GREEN, relief="flat", bd=0,
                         highlightthickness=1,
                         highlightbackground=theme.BORDER_SOFT,
                         highlightcolor=theme.GREEN, font=theme.FONT_UI_SM)
        if width:
            entry.configure(width=width)
        entry.pack(fill="x", ipady=3)
        if hint:
            dim(parent, hint).pack(anchor="w", pady=(1, 0))

    @staticmethod
    def _boolean_hint(key: str) -> str:
        return {
            "verify_tls": "validate certificates (lab targets often fail)",
            "allow_subdomains": "crawl and probe in-scope subdomains",
            "verbose_http": "stream request/response previews",
            "scan_ports": "port scan before service checks",
            "auto_report": "write all five report formats",
            "follow_redirects": "follow 3xx responses",
        }.get(key, "")

    # ------------------------------------------------------------------ #
    def on_show(self) -> None:
        super().on_show()
        self.reload()
        self._detect()

    def poll(self) -> None:
        pass

    def reload(self) -> None:
        cfg = util.load_config()
        for key, var in self._vars.items():
            if isinstance(var, tk.BooleanVar):
                var.set(bool(cfg.get(key, False)))
            else:
                var.set(str(cfg.get(key, "")))

    def _save(self) -> None:
        cfg = util.load_config()
        try:
            for key, cast in NUMERIC.items():
                raw = str(self._vars[key].get()).strip()
                if raw:
                    cfg[key] = cast(float(raw)) if cast is int else cast(raw)
        except ValueError as exc:
            self.toast(f"numeric setting is invalid: {exc}", "error")
            return
        for key in TEXT:
            cfg[key] = str(self._vars[key].get()).strip()
        for key in BOOLEAN:
            cfg[key] = bool(self._vars[key].get())
        if cfg["timeout"] and float(cfg["timeout"]) < 1:
            cfg["timeout"] = 1
        if cfg["rate"] and float(cfg["rate"]) < 1:
            cfg["rate"] = 1
        if util.save_config(cfg):
            self.toast("settings saved to config.json", "good")
        else:
            self.toast("could not write config.json", "error")

    def _reset(self) -> None:
        if not messagebox.askyesno("Reset settings",
                                   "Restore every engine default?",
                                   parent=self.winfo_toplevel()):
            return
        if util.save_config(util.DEFAULT_CONFIG):
            self.reload()
            self.toast("settings reset to defaults", "good")
        else:
            self.toast("could not write config.json", "error")

    # ------------------------------------------------------------------ #
    def _detect(self, with_versions: bool = False) -> None:
        for child in self.tool_body.winfo_children():
            child.destroy()
        self._tool_rows.clear()
        tools = toolbox.detect_tools(with_versions=with_versions)
        for tool in tools:
            row = tk.Frame(self.tool_body, bg=theme.PANEL)
            row.pack(fill="x", pady=2)
            installed = bool(tool["installed"])
            dot = tk.Label(row, text="â—", bg=theme.PANEL,
                           fg=theme.GREEN if installed else theme.RED,
                           font=("Segoe UI", 8))
            dot.pack(side="left")
            name = tk.Label(row, text=tool["name"], bg=theme.PANEL, fg=theme.TEXT,
                            width=11, anchor="w", font=theme.FONT_BOLD_SM)
            name.pack(side="left", padx=(4, 0))
            detail = tk.Label(
                row,
                text=(tool["version"] or short_path(tool["path"])) if installed
                else f"not found - built-in fallback",
                bg=theme.PANEL,
                fg=theme.TEXT_DIM if installed else theme.ORANGE,
                anchor="w", font=theme.mono_font(self, 7))
            detail.pack(side="left", fill="x", expand=True)
            self._tool_rows[tool["name"]] = (dot, name, detail)

    def _probe(self) -> None:
        self.toast("probing installed tools ...", "info")

        def work() -> None:
            # detect_tools runs subprocesses; build the result off the Tk thread.
            result = toolbox.detect_tools(with_versions=True)
            self.after(0, lambda: self._apply_probe(result))

        threading.Thread(target=work, name="kzr-tools", daemon=True).start()

    def _apply_probe(self, tools: list[dict[str, Any]]) -> None:
        for tool in tools:
            row = self._tool_rows.get(tool["name"])
            if row is None:
                continue
            dot, _name, detail = row
            if tool["installed"]:
                detail.configure(
                    text=tool["version"] or short_path(tool["path"]),
                    fg=theme.TEXT_DIM)
            else:
                detail.configure(text="not found - built-in fallback",
                                 fg=theme.ORANGE)
        detected = sum(1 for t in tools if t["installed"])
        self.toast(f"{detected} external tool(s) detected", "good")

    # ------------------------------------------------------------------ #
    def _install(self) -> None:
        """Download and install the optional tools that are still missing."""
        from ...core import provision

        if self._installing:
            self.toast("tool installation is already running", "info")
            return
        missing = [entry for entry in provision.status() if not entry["installed"]]
        if not missing:
            self.toast("all optional external tools are already installed", "good")
            return
        lines = [f"- {entry['title']} ({entry['size']})" for entry in missing]
        note = ""
        if any(entry.get("admin") for entry in missing):
            note = ("\n\nNmap and Metasploit use their official installers and need "
                    "Administrator rights (a UAC prompt appears).")
        if not messagebox.askyesno(
                "Install missing tools",
                "Download and install the missing optional tools?\n\n"
                + "\n".join(lines) + note
                + "\n\nKaizerScan works without them (built-in fallbacks).",
                parent=self.winfo_toplevel()):
            return

        self._installing = True
        self._set_install_status("starting download ...")
        self.toast("installing missing tools in the background ...", "info")

        def log(message: str) -> None:
            self.after(0, lambda m=message: self._set_install_status(m))

        def progress(name: str, done: int, total: int) -> None:
            if total:
                text = (f"{name}: {done * 100 // max(total, 1)}% "
                        f"({provision.human_size(done)} / {provision.human_size(total)})")
            else:
                text = f"{name}: {provision.human_size(done)}"
            try:
                self.after(0, lambda t=text: self._set_install_status(t))
            except Exception:
                pass

        keys = [entry["key"] for entry in missing]

        def work() -> None:
            results: dict[str, bool] = {}
            try:
                results = provision.install(keys, log=log, progress=progress)
            except Exception as exc:  # pragma: no cover - defensive
                log(f"install failed: {exc}")
            try:
                self.after(0, lambda: self._install_done(results))
            except Exception:
                pass

        threading.Thread(target=work, name="kzr-provision", daemon=True).start()

    def _set_install_status(self, text: str, color: str = theme.TEXT_DIM) -> None:
        try:
            self.install_status.configure(text=short_text(text, 62), fg=color)
        except Exception:
            pass

    def _install_done(self, results: dict[str, bool]) -> None:
        self._installing = False
        self._detect()
        ok = sum(1 for value in results.values() if value)
        failed = [key for key, value in results.items() if not value]
        if failed:
            self._set_install_status(
                f"{ok} installed, {len(failed)} failed: {', '.join(failed)}",
                theme.ORANGE)
            self.toast(f"installed {ok} tool(s); failed: {', '.join(failed)}", "warn")
        else:
            self._set_install_status(f"{ok} tool(s) installed", theme.GREEN)
            self.toast(f"{ok} external tool(s) installed", "good")

    # ------------------------------------------------------------------ #
    def _open_scans(self) -> None:
        os.makedirs(util.OUT_DIR, exist_ok=True)
        try:
            os.startfile(util.OUT_DIR)  # type: ignore[attr-defined]
        except Exception as exc:
            self.toast(f"could not open folder: {exc}", "error")

    def _copy_db(self) -> None:
        try:
            self.clipboard_clear()
            self.clipboard_append(util.DB_PATH)
            self.toast("database path copied", "good")
        except Exception:
            pass


def short_text(text: str, limit: int = 62) -> str:
    text = " ".join((text or "").split())
    return text if len(text) <= limit else text[: limit - 1] + "\u2026"


def short_path(path: str, limit: int = 54) -> str:
    path = path or ""
    if len(path) <= limit:
        return path
    return "â€¦" + path[-(limit - 1):]

