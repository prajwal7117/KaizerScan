"""Desktop / script launcher for KaizerScan.

Double-clicking this file on Windows starts the GUI.  Everything funnels through
``kaizerscan.cli`` so the shortcut, the console command and ``python -m`` never
diverge.
"""

from __future__ import annotations

import os
import sys


def main() -> int:
    root = os.path.dirname(os.path.abspath(__file__))
    if root not in sys.path:
        sys.path.insert(0, root)
    from kaizerscan.cli import main as cli_main
    return cli_main()


if __name__ == "__main__":
    raise SystemExit(main())
