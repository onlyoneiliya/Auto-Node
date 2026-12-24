"""Compile every runtime module of the project (syntax check only).

Portable: works from any directory; temporary .pyc files go to a private temp dir.
"""

from __future__ import annotations

import os
import py_compile
import shutil
import sys
import tempfile

ROOT = os.path.dirname(os.path.abspath(__file__))
MODULES = (
    "bot.py",
    "storage.py",
    "ssh_runner.py",
    "rebecca_panel.py",
    "panel.py",
    "monitor.py",
    "backup.py",
)


def main() -> int:
    out_dir = tempfile.mkdtemp(prefix="autonode-compile-")
    try:
        for name in MODULES:
            source = os.path.join(ROOT, name)
            py_compile.compile(
                source,
                cfile=os.path.join(out_dir, name + "c"),
                doraise=True,
            )
            print("compiled", name)
    finally:
        shutil.rmtree(out_dir, ignore_errors=True)
    print("COMPILE_OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
