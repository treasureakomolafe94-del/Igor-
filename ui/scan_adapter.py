"""
scan_adapter.py — decides which scan() implementation to use.

TWO MODES, NEVER MIXED:

  REAL  — monitor.scan(), the genuine Docker sandbox pipeline.
           Acquires GitHub repos, runs Role 1/2/3, returns evidence-backed
           reports.  SOURCE will be the module name ("monitor.scan").

  MOCK  — ui.mock_igor.scan(), a fixture replay for development/testing.
           Returns pre-recorded verdicts instantly.  SOURCE == "mock".
           MOCK mode must NEVER handle GitHub URLs: a live URL submitted
           to the mock would return a fabricated HOSTILE verdict with no
           actual evidence, which is actively misleading.

Switching between modes:

  REAL is the default.  MOCK is opt-in via IGOR_FORCE_MOCK=1 (also
  accepts "true", "yes", "on").

  If IGOR_FORCE_MOCK is set and a GitHub URL is submitted, the API raises
  a 400 error rather than silently returning fixture data.  This makes
  the mode boundary impossible to miss.

  If REAL mode cannot import monitor.scan for any reason, the server
  starts in an error state rather than silently falling back to MOCK.
  The /api/health endpoint reports the import failure so operators can
  diagnose it immediately.
"""
import importlib
import os

# MOCK_TRUTHY: the full set of values that mean "use mock mode".
_MOCK_TRUTHY = {"1", "true", "yes", "on"}


def _mock_requested() -> bool:
    return os.environ.get("IGOR_FORCE_MOCK", "").strip().lower() in _MOCK_TRUTHY


def _load() -> tuple:
    """
    Returns (scan_fn, source_name, import_error_or_None).

    source_name is one of:
      "mock"           — IGOR_FORCE_MOCK was set
      "monitor.scan"   — real pipeline loaded successfully
      "unavailable"    — real import failed (import_error will be set)
    """
    if _mock_requested():
        from ui.mock_igor import scan as mock_scan
        return mock_scan, "mock", None

    # Attempt to import the real scan pipeline.
    try:
        mod = importlib.import_module("monitor.scan")
        fn = getattr(mod, "scan", None)
        if not callable(fn):
            raise ImportError("monitor.scan module has no callable scan()")
        return fn, "monitor.scan", None
    except Exception as exc:  # noqa: BLE001
        # Real pipeline unavailable.  Do NOT fall back to mock — that
        # would let GitHub URLs return fabricated verdicts without warning.
        # Instead return a stub that raises on every call, and record the
        # error for /api/health.
        err_msg = str(exc)

        def _unavailable(*_a, **_kw):
            raise RuntimeError(
                f"Real scan pipeline is unavailable: {err_msg}. "
                "Start the server in mock mode (IGOR_FORCE_MOCK=1) for "
                "testing, or fix the import error for real scans."
            )

        return _unavailable, "unavailable", err_msg


scan, SOURCE, _IMPORT_ERROR = _load()
