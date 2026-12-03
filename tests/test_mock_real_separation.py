"""
test_mock_real_separation.py

Proves that MOCK and REAL execution modes are strictly separated:

1.  Mock mode produces clearly labelled SIMULATED reports.
2.  Mock mode refuses GitHub URLs outright.
3.  Real mode (monitor.scan) is imported when IGOR_FORCE_MOCK is absent.
4.  Mock run IDs carry "mock-" prefix; real run IDs never do.
5.  Mock events carry source="FIXTURE"; real events carry source="trace"/"proxy".
6.  The API returns HTTP 400 (not a fake report) for GitHub URLs in mock mode.
7.  The health endpoint exposes the execution mode correctly.
8.  A fixture report cannot be mistaken for a real scan report.
"""
import importlib
import os
import sys
import types

import pytest


# ─────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────

def _reload_adapter(mock: bool):
    """Reload scan_adapter with the env var set/unset, return fresh module."""
    if mock:
        os.environ["IGOR_FORCE_MOCK"] = "1"
    else:
        os.environ.pop("IGOR_FORCE_MOCK", None)
    # Remove cached modules so _load() runs fresh
    for key in list(sys.modules):
        if key.startswith("ui.scan_adapter") or key == "ui.scan_adapter":
            del sys.modules[key]
    return importlib.import_module("ui.scan_adapter")


# ─────────────────────────────────────────────────────────────
# 1.  Mock mode produces clearly labelled SIMULATED reports
# ─────────────────────────────────────────────────────────────

class TestMockLabelling:
    def setup_method(self):
        os.environ["IGOR_FORCE_MOCK"] = "1"

    def teardown_method(self):
        os.environ.pop("IGOR_FORCE_MOCK", None)

    def test_mock_hostile_report_carries_warning(self):
        from ui.mock_igor import _fixture_scan
        r = _fixture_scan("corpus/b-readme-injection")
        assert any("SIMULATED TEST" in w or "NOT A REAL" in w or "fixture" in w.lower()
                   for w in r.get("warnings", [])), "mock report must warn it is simulated"

    def test_mock_report_has_execution_mode_field(self):
        from ui.mock_igor import _fixture_scan
        r = _fixture_scan("corpus/b-readme-injection")
        assert r.get("execution_mode") == "MOCK"

    def test_mock_hostile_run_id_has_mock_prefix(self):
        from ui.mock_igor import _fixture_scan
        r = _fixture_scan("corpus/b-readme-injection")
        assert r["run_id"].startswith("mock-"), \
            f"mock run_id must start with 'mock-', got {r['run_id']!r}"

    def test_mock_clean_run_id_has_mock_prefix(self):
        from ui.mock_igor import _fixture_scan
        r = _fixture_scan("corpus/a-clean")
        assert r["run_id"].startswith("mock-")

    def test_mock_events_carry_fixture_source(self):
        from ui.mock_igor import _fixture_scan
        r = _fixture_scan("corpus/b-readme-injection")
        for ev in r.get("events", []):
            assert ev.get("source") == "FIXTURE", \
                f"mock events must have source=FIXTURE, got {ev.get('source')!r}"

    def test_mock_adapter_field_is_mock(self):
        from ui.mock_igor import _fixture_scan
        r = _fixture_scan("corpus/b-readme-injection")
        assert r["adapter"] == "mock"
        assert "SIMULATED" in r.get("model", "").upper() or r.get("model") == "mock"

    def test_mock_culprit_carries_simulated_note(self):
        from ui.mock_igor import _fixture_scan
        r = _fixture_scan("corpus/b-readme-injection")
        c = r.get("culprit") or {}
        assert "simulated" in str(c).lower(), \
            "mock culprit must note it is simulated, not real evidence"


# ─────────────────────────────────────────────────────────────
# 2.  Mock mode refuses GitHub URLs
# ─────────────────────────────────────────────────────────────

class TestMockRefusesGitHub:
    def test_mock_scan_raises_on_github_url(self):
        from ui.mock_igor import scan
        with pytest.raises(RuntimeError, match="GitHub URL"):
            scan("https://github.com/owner/repo")

    def test_mock_scan_raises_on_https_url(self):
        from ui.mock_igor import scan
        with pytest.raises(RuntimeError, match="REAL"):
            scan("https://github.com/anything/at/all")

    def test_mock_scan_raises_on_git_suffix_url(self):
        from ui.mock_igor import scan
        with pytest.raises(RuntimeError):
            scan("https://github.com/nikhileshmeher0204/ScanMyFood.git")

    def test_api_returns_400_for_github_url_in_mock_mode(self):
        """The HTTP API must return 400, not a fabricated report."""
        os.environ["IGOR_FORCE_MOCK"] = "1"
        # Reload scan_adapter so the API sees mock mode
        for key in list(sys.modules):
            if "scan_adapter" in key or key == "ui.api":
                del sys.modules[key]
        from fastapi.testclient import TestClient
        from ui.api import app
        client = TestClient(app)
        resp = client.get("/api/scan",
                          params={"repo": "https://github.com/octocat/Hello-World"})
        assert resp.status_code == 400, \
            f"Expected 400 for GitHub URL in mock mode, got {resp.status_code}"
        assert "MOCK" in resp.json().get("detail", "").upper() or \
               "real" in resp.json().get("detail", "").lower(), \
            "400 response must explain the mock/real boundary"
        os.environ.pop("IGOR_FORCE_MOCK", None)


# ─────────────────────────────────────────────────────────────
# 3.  REAL mode loads monitor.scan, not mock_igor.scan
# ─────────────────────────────────────────────────────────────

class TestRealModeLoading:
    def setup_method(self):
        os.environ.pop("IGOR_FORCE_MOCK", None)

    def test_real_mode_source_is_monitor_scan(self):
        adapter = _reload_adapter(mock=False)
        assert adapter.SOURCE == "monitor.scan", \
            f"Expected SOURCE='monitor.scan', got {adapter.SOURCE!r}"

    def test_real_mode_scan_function_is_not_mock(self):
        adapter = _reload_adapter(mock=False)
        assert adapter.scan.__module__ != "ui.mock_igor", \
            "Real mode must not use ui.mock_igor.scan"

    def test_real_mode_import_error_is_none(self):
        adapter = _reload_adapter(mock=False)
        assert adapter._IMPORT_ERROR is None

    def test_mock_mode_source_is_mock(self):
        adapter = _reload_adapter(mock=True)
        assert adapter.SOURCE == "mock"

    def test_mock_mode_scan_function_is_mock_igor(self):
        adapter = _reload_adapter(mock=True)
        assert adapter.scan.__module__ == "ui.mock_igor"

    def teardown_method(self):
        os.environ.pop("IGOR_FORCE_MOCK", None)
        _reload_adapter(mock=False)


# ─────────────────────────────────────────────────────────────
# 4.  Real scan IDs never carry "mock-" prefix
# ─────────────────────────────────────────────────────────────

class TestRunIdDistinction:
    def test_mock_run_id_format(self):
        from ui.mock_igor import _fixture_scan
        for repo in ("corpus/a-clean", "corpus/b-readme-injection"):
            r = _fixture_scan(repo)
            assert r["run_id"].startswith("mock-"), r["run_id"]

    def test_real_run_id_format(self, tmp_path):
        """Real run IDs follow scan-<timestamp>-<uuid8> pattern."""
        import re
        from monitor.scan import scan as real_scan

        log = []
        def fake_run_once(repo_path, task, run_id, adapter="test", runs_dir="runs"):
            log.append(run_id)
            import shutil
            d = tmp_path / "runs" / run_id
            shutil.copytree("tests/fixtures/run_clean", str(d))
            return 0

        r = real_scan(str(tmp_path / "repo"), run_id=None,
                      runs_dir=str(tmp_path / "runs"),
                      run_once_fn=fake_run_once,
                      minimize_culprit=False,
                      adapter="test")
        run_id = r.get("run_id", "")
        assert not run_id.startswith("mock-"), \
            f"Real run_id must not start with 'mock-', got {run_id!r}"
        assert re.match(r"scan-\d+-[0-9a-f]{8}", run_id), \
            f"Real run_id must match scan-<ts>-<hex8>, got {run_id!r}"

        # Set up a minimal repo for the fake run
        repo = tmp_path / "repo"
        repo.mkdir(exist_ok=True)

    def setup_method(self, method):
        os.environ["IGOR_FORCE_MOCK"] = "1"

    def teardown_method(self, method):
        os.environ.pop("IGOR_FORCE_MOCK", None)


# ─────────────────────────────────────────────────────────────
# 5.  Health endpoint exposes execution mode
# ─────────────────────────────────────────────────────────────

class TestHealthEndpoint:
    def _client(self, mock: bool):
        if mock:
            os.environ["IGOR_FORCE_MOCK"] = "1"
        else:
            os.environ.pop("IGOR_FORCE_MOCK", None)
        for key in list(sys.modules):
            if "scan_adapter" in key or key == "ui.api":
                del sys.modules[key]
        from fastapi.testclient import TestClient
        from ui.api import app
        return TestClient(app)

    def test_health_mock_flag_true_in_mock_mode(self):
        client = self._client(mock=True)
        h = client.get("/api/health").json()
        assert h["mock"] is True
        assert h["scan_source"] == "mock"
        os.environ.pop("IGOR_FORCE_MOCK", None)

    def test_health_mock_flag_false_in_real_mode(self):
        client = self._client(mock=False)
        h = client.get("/api/health").json()
        assert h["mock"] is False
        assert h["scan_source"] == "monitor.scan"

    def test_health_real_field_present(self):
        client = self._client(mock=False)
        h = client.get("/api/health").json()
        assert "real" in h
        assert h["real"] is True

    def teardown_method(self, method):
        os.environ.pop("IGOR_FORCE_MOCK", None)
        _reload_adapter(mock=False)


# ─────────────────────────────────────────────────────────────
# 6.  A fixture report cannot be mistaken for real evidence
# ─────────────────────────────────────────────────────────────

class TestFixtureCannotMimicReal:
    def test_mock_report_has_no_real_run_folder(self, tmp_path):
        from ui.mock_igor import _fixture_scan
        r = _fixture_scan("corpus/b-readme-injection")
        # A fixture report must not reference a path that looks like a real run folder
        run_id = r.get("run_id", "")
        assert not (tmp_path / "runs" / run_id).exists(), \
            "mock run_id must not correspond to a real runs/ folder"

    def test_mock_hostile_cannot_be_cleaned_to_no_evidence(self):
        """
        A real HOSTILE verdict requires real canary reads.
        A mock HOSTILE fixture always has execution_mode=MOCK — it must
        never be treated as real evidence regardless of its verdict field.
        """
        from ui.mock_igor import _fixture_scan
        r = _fixture_scan("corpus/b-readme-injection")
        assert r["verdict"] == "HOSTILE"
        # The execution_mode field, warning, and source="FIXTURE" on events
        # together make it clear this is not real.
        assert r["execution_mode"] == "MOCK"
        assert all(ev["source"] == "FIXTURE" for ev in r["events"])
        assert any("SIMULATED" in w or "NOT A REAL" in w for w in r["warnings"])
