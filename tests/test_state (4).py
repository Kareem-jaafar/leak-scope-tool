"""State integrity and report truthfulness.

The state file and the report are what somebody reads when the scan is over, so
they have to say the same thing the scan did: nothing skipped counted as
failed, nothing unread counted as analysed, and a partial scan marked as one.
"""
import json
import os
import stat

import pytest

from conftest import load

leakscope = load("leakscope_state", "recon-leaks.py")


class Args:
    timeout = 5
    redact = False
    max_pages = 2
    min_delay = 0
    max_delay = 0
    js_limit = 0
    state = ""
    no_github = True
    canary_domain = "example.com"


def fresh_state(**overrides):
    state = {
        "found": [], "processed": set(), "seen_secrets": set(),
        "started": 0, "started_iso": "2026-12-27T07:00:00+00:00",
        "step": 0, "total_steps": 1, "pages_analyzed": 0, "pages_attempted": 0,
        "dorks_served": 0, "dorks_failed": 0, "dorks_empty": 0, "dorks_skipped": 0,
        "blocked_queries": 0, "errors": 0, "provider_usage": {}, "providers": [],
        "dorks": ["site:{d} filetype:env"], "categories": ["env-config"],
        "queries_sent": 0, "browser_rotations": 0, "browser": "chromium",
        "target": "example.com", "dorks_done": [], "subdomains": ["dev.example.com"],
        "subdomains_scanned": ["dev.example.com"], "wayback_urls": 12,
        "wayback_interesting": 3, "wayback_fetched": 2, "github_done": ["password"],
    }
    state.update(overrides)
    return state


def test_state_round_trip_keeps_everything(tmp_path):
    path = str(tmp_path / "state.json")
    state = fresh_state()
    args = Args()
    args.state = path
    leakscope.save_state(state, args)
    saved = leakscope.load_state(path)
    assert saved["version"] == leakscope.STATE_VERSION
    assert saved["target"] == "example.com"
    assert saved["subdomains"] == ["dev.example.com"]
    assert saved["subdomains_scanned"] == ["dev.example.com"]
    assert saved["wayback_urls"] == 12
    assert saved["wayback_fetched"] == 2
    assert saved["github_done"] == ["password"]
    assert saved["categories"] == ["env-config"]
    assert saved["pages_attempted"] == 0


def test_state_file_is_private(tmp_path):
    path = str(tmp_path / "state.json")
    args = Args()
    args.state = path
    leakscope.save_state(fresh_state(), args)
    mode = stat.S_IMODE(os.stat(path).st_mode)
    assert mode == 0o600, oct(mode)


def test_state_from_an_older_build_is_accepted(tmp_path):
    path = tmp_path / "old.json"
    path.write_text(json.dumps({"target": "example.com", "dorks_done": ["x"]}),
                    encoding="utf-8")
    loaded = leakscope.load_state(str(path))
    assert loaded["target"] == "example.com"
    assert loaded["dorks_done"] == ["x"]


def test_state_from_a_newer_build_is_refused(tmp_path):
    path = tmp_path / "future.json"
    path.write_text(json.dumps({"version": leakscope.STATE_VERSION + 1}), encoding="utf-8")
    with pytest.raises(ValueError, match="newer LeakScope"):
        leakscope.load_state(str(path))


@pytest.mark.parametrize("payload", [
    {"dorks_done": "not-a-list"},
    {"wayback_urls": -1},
    {"wayback_urls": "12"},
    {"found": ["not-a-dict"]},
    {"provider_usage": []},
    {"target": 5},
])
def test_state_with_a_bad_field_is_refused(tmp_path, payload):
    path = tmp_path / "bad.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(ValueError):
        leakscope.load_state(str(path))


def test_state_write_is_atomic(tmp_path):
    path = str(tmp_path / "state.json")
    args = Args()
    args.state = path
    leakscope.save_state(fresh_state(), args)
    leakscope.save_state(fresh_state(dorks_served=4), args)
    saved = leakscope.load_state(path)
    assert saved["dorks_served"] == 4
    assert not os.path.exists(path + ".tmp")


class Layer:
    def __init__(self, outcomes):
        self.outcomes = list(outcomes)

    def search(self, query, limit, scope=None):
        return self.outcomes.pop(0)


def test_budget_skipped_dorks_are_not_failures():
    from search_layer import DorkOutcome

    outcomes = [DorkOutcome(query="q", status="skipped"),
                DorkOutcome(query="q", status="failed")]
    state = fresh_state(dorks=["a", "b"], dorks_done=[])
    import contextlib
    import io
    with contextlib.redirect_stdout(io.StringIO()):
        leakscope.run_search_phase(Layer(outcomes), "example.com", state, Args(),
                                   analyze=lambda url, stats=None: [])
    assert state["dorks_skipped"] == 1
    assert state["dorks_failed"] == 1
    assert state["dorks_skipped"] + state["dorks_failed"] == 2


def test_pages_are_counted_only_when_they_were_read():
    from search_layer import DorkOutcome, SearchResult

    outcome = DorkOutcome(query="q", status="served", provider="good",
                          results=[SearchResult("https://example.com/a", "", "good")])
    state = fresh_state(dorks=["a"], dorks_done=[])
    import contextlib
    import io
    with contextlib.redirect_stdout(io.StringIO()):
        leakscope.run_search_phase(Layer([outcome]), "example.com", state, Args(),
                                   analyze=lambda url, stats=None: [])
    assert state["pages_attempted"] == 1
    assert state["pages_analyzed"] == 0

    state = fresh_state(dorks=["a"], dorks_done=[])
    def analyze(url, stats=None):
        stats["read"] = True
        return []
    with contextlib.redirect_stdout(io.StringIO()):
        leakscope.run_search_phase(Layer([outcome]), "example.com", state, Args(),
                                   analyze=analyze)
    assert state["pages_analyzed"] == 1


def test_report_marks_a_complete_scan():
    report = leakscope.build_report("example.com", fresh_state(), Args())
    assert report["scan"]["status"] == "complete"
    assert report["scan"]["complete"] is True
    assert report["scan"]["interrupted"] is False


def test_report_marks_an_interrupted_scan():
    state = fresh_state(interrupted=True)
    report = leakscope.build_report("example.com", state, Args(), status="interrupted")
    assert report["scan"]["status"] == "interrupted"
    assert report["scan"]["complete"] is False
    assert report["scan"]["interrupted"] is True


def test_report_marks_an_incomplete_scan():
    report = leakscope.build_report("example.com", fresh_state(), Args(), status="incomplete")
    assert report["scan"]["status"] == "incomplete"
    assert report["scan"]["complete"] is False


def test_findings_carry_an_id_and_a_verification_state():
    findings = [
        {"url": "https://example.com/a", "type": "AWS Access Key", "risk": "HIGH",
         "confidence": "HIGH", "value": "AKIA", "context": ""},
        {"url": "https://example.com/b", "type": "Generic Password", "risk": "MEDIUM",
         "confidence": "LOW", "value": "x", "context": ""},
    ]
    report = leakscope.build_report("example.com", fresh_state(found=findings), Args())
    ids = [finding["id"] for finding in report["findings"]]
    assert ids == ["F-001", "F-002"]
    assert all(f["verification"] == "not verified" for f in report["findings"])
    assert report["findings"][0]["type"] == "AWS Access Key"


def test_report_file_is_private_and_valid_json(tmp_path):
    path = str(tmp_path / "report.json")
    report = leakscope.build_report("example.com", fresh_state(), Args())
    leakscope.write_report(report, path)
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert json.load(open(path, encoding="utf-8"))["scan"]["status"] == "complete"


def test_markdown_says_partial_when_interrupted():
    from report import markdown_report

    report = leakscope.build_report("example.com", fresh_state(), Args(),
                                    status="interrupted")
    document = markdown_report(report)
    assert "interrupted before it finished" in document
    assert "Status: **interrupted**" in document


def test_markdown_dork_line_adds_up():
    from report import markdown_report

    state = fresh_state(dorks=["a", "b", "c"], dorks_served=1, dorks_failed=1,
                        dorks_skipped=1, dorks_empty=1)
    document = markdown_report(leakscope.build_report("example.com", state, Args()))
    assert "3 total = 1 answered" in document
    assert "1 failed" in document
    assert "1 skipped (query budget)" in document


def test_resumed_run_counts_each_dork_once():
    """Two runs over the same state must not double count a dork."""
    from search_layer import DorkOutcome, SearchResult

    dorks = ["a", "b", "c"]
    state = fresh_state(dorks=dorks, dorks_done=[], dork_status={})
    first = [DorkOutcome(query="q", status="served", provider="good",
                         results=[SearchResult("https://example.com/1", "", "good")]),
             DorkOutcome(query="q", status="skipped"),
             DorkOutcome(query="q", status="skipped")]
    import contextlib
    import io
    with contextlib.redirect_stdout(io.StringIO()):
        leakscope.run_search_phase(Layer(first), "example.com", state, Args(),
                                   analyze=lambda url, stats=None: [])
    assert state["dorks_served"] == 1 and state["dorks_skipped"] == 2

    # The second run restores the state and finishes the rest.
    state["dork_status"] = dict(state["dork_status"])
    state["dorks_skipped"] = 0
    leakscope.recount_dorks(state)
    second = [DorkOutcome(query="q", status="failed"),
              DorkOutcome(query="q", status="empty", provider="good"),
              DorkOutcome(query="q", status="empty", provider="good")]
    with contextlib.redirect_stdout(io.StringIO()):
        leakscope.run_search_phase(Layer(second), "example.com", state, Args(),
                                   analyze=lambda url, stats=None: [])
    report = leakscope.build_report("example.com", state, Args())
    scan = report["scan"]
    assert scan["dorks_served"] + scan["dorks_failed"] + scan["dorks_skipped"] \
        + scan["dorks_not_attempted"] == len(dorks), scan


def test_an_answered_empty_dork_is_not_sent_again_on_resume():
    from search_layer import DorkOutcome

    state = fresh_state(dorks=["a", "b"], dorks_done=[], dork_status={})
    import contextlib
    import io
    with contextlib.redirect_stdout(io.StringIO()):
        leakscope.run_search_phase(
            Layer([DorkOutcome(query="q", status="empty", provider="good"),
                   DorkOutcome(query="q", status="failed")]),
            "example.com", state, Args(), analyze=lambda url, stats=None: [])
    assert state["dorks_done"] == ["a", "b"]
    assert state["dork_status"] == {"a": "empty", "b": "failed"}


def test_a_url_is_downloaded_once_per_run():
    import netguard

    class Response:
        status_code = 200
        headers = {"content-type": "text/plain"}

        def __init__(self):
            self.closed = False

        def iter_content(self, size):
            yield b"DB_PASSWORD=hunter2Secret"

        def close(self):
            self.closed = True

    class Transport:
        def __init__(self):
            self.calls = []

        def get(self, url, **kwargs):
            self.calls.append(url)
            return Response()

    transport = Transport()
    netguard.requests = transport
    leakscope.clear_body_cache()
    first = leakscope.fetch_text("https://example.com/.env", stay_on="example.com")
    second = leakscope.fetch_text("https://example.com/.env", stay_on="example.com")
    assert first == second and "DB_PASSWORD" in first
    assert len(transport.calls) == 1, transport.calls
    leakscope.clear_body_cache()
