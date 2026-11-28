"""One place that decides which scan() to use.

Gideon's real scan(repo) -> report lives somewhere in his code. Add its
import path to CANDIDATES once you agree it with him. Until then (or if
IGOR_FORCE_MOCK=1) we fall back to the mock so the UI is never blocked.
"""
import importlib
import os

CANDIDATES = ["monitor.scan", "igor.scan", "monitor"]


def _load():
    if os.environ.get("IGOR_FORCE_MOCK") == "1":
        from ui.mock_igor import scan
        return scan, "mock"
    for name in CANDIDATES:
        try:
            mod = importlib.import_module(name)
            fn = getattr(mod, "scan", None)
            if callable(fn):
                return fn, name
        except ImportError:
            continue
    from ui.mock_igor import scan
    return scan, "mock"


scan, SOURCE = _load()
