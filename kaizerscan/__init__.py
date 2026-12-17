"""KaizerScan - autonomous vulnerability workbench.

A single-process, Windows-first offensive security workbench.  The engine,
checks, terminal, report writer and Metasploit bridge all run locally; the GUI
is plain Tk.  Nothing is a wrapper around a web UI.

Use only against systems you own or are explicitly authorised to test.
"""

from __future__ import annotations

APP_NAME = "KaizerScan"
APP_TAGLINE = "A Comprehensive Vulnerability Scanner"
APP_SUBTITLE = "Autonomous vulnerability workbench"
AUTHOR = "Prajwal Yadav"
VERSION = "1.0.0"
CODENAME = "KZR"

__all__ = ["APP_NAME", "APP_TAGLINE", "APP_SUBTITLE", "AUTHOR", "VERSION", "CODENAME", "__version__"]
__version__ = VERSION
