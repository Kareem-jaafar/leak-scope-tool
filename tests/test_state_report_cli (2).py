"""LeakScope test suite (merged).

Split by area from the original per-module files; every check is kept.
"""
import json
import os
import stat
import pytest
from conftest import load
import importlib.util
import sys


# ---- merged from test_state.py ----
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


# ---- merged from test_hardening.py ----
#!/usr/bin/env python3

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, filename))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


leakscope_hardening = load("leakscope", "recon-leaks.py")
sources = leakscope_hardening.wayback_entries.__globals__


def patch_requests(fake):
    """Every request path reads the transport from netguard."""
    import netguard
    netguard.requests = fake
    # Each case downloads the same URL again; the per-run cache must not carry
    # one case's body into the next.
    leakscope_hardening.clear_body_cache()

failures = []


def check(label, condition, detail=""):
    if condition:
        print(f"  PASS  {label}")
    else:
        print(f"  FAIL  {label}  {detail}")
        failures.append(label)


class FakeResponse:
    def __init__(self, status=200, text="", url="", headers=None, body=None):
        self.status_code = status
        self.text = text
        self.url = url
        self.headers = headers or {"content-type": "text/plain"}
        self._body = body if body is not None else text.encode()

    def iter_content(self, size):
        for i in range(0, len(self._body), size):
            yield self._body[i:i + size]

    def close(self):
        pass


class FakeRequests:
    """Returns the queued responses in order, so a redirect chain can be driven."""

    def __init__(self, response):
        self.responses = response if isinstance(response, list) else [response]
        self.calls = []

    def get(self, url, params=None, timeout=None, headers=None, stream=False, **kwargs):
        self.calls.append({"url": url, "params": params})
        if len(self.responses) > 1:
            return self.responses.pop(0)
        return self.responses[0]


def test_crtsh_suffix():
    print("crt.sh: subdomain suffix")
    rows = [
        {"name_value": "www.example.com"},
        {"name_value": "evil-example.com"},
        {"name_value": "example.com"},
        {"name_value": "*.api.example.com\napi.example.com"},
        {"name_value": "notexample.com"},
    ]
    fake = FakeRequests(FakeResponse(200, json.dumps(rows)))
    patch_requests(fake)
    hosts = sources["crtsh_subdomains"]("example.com")
    check("a real subdomain is kept", "www.example.com" in hosts, str(hosts))
    check("a wildcard entry is cleaned", "api.example.com" in hosts, str(hosts))
    check("a lookalike domain is rejected", "evil-example.com" not in hosts, str(hosts))
    check("another lookalike is rejected", "notexample.com" not in hosts, str(hosts))
    check("the apex itself is not a subdomain", "example.com" not in hosts, str(hosts))


def test_code_chain():
    print("code chains")
    for html in (
        "<pre>password = this.form.password.value</pre>",
        "<pre>password = form.password.value;</pre>",
        "<pre>DB_PASSWORD = document.forms[0].value;</pre>",
    ):
        check(f"rejected: {html[6:40]}", leakscope_hardening.scan_text(html, "http://x/a") == [],
              str([f["type"] for f in leakscope_hardening.scan_text(html, "http://x/a")]))
    kept = leakscope_hardening.scan_text("<pre>DB_PASSWORD=hunter2Secret</pre>", "http://x/a")
    check("a real unquoted password is still caught", len(kept) == 1, str(kept))


def test_fetch_text():
    print("fetch_text")
    # .env served as octet-stream must be read, not skipped.
    body = b"DB_PASSWORD=hunter2Secret\n"
    fake = FakeRequests(FakeResponse(
        200, body.decode(), url="https://example.com/.env",
        headers={"content-type": "application/octet-stream"}))
    patch_requests(fake)
    text = leakscope_hardening.fetch_text("https://example.com/.env", stay_on="example.com")
    check("octet-stream is read when the bytes are text", "DB_PASSWORD" in text,
          repr(text[:60]))

    # A NUL byte means binary, whatever the content type says.
    binary = FakeResponse(200, "", url="https://example.com/.env",
                          headers={"content-type": "text/plain"},
                          body=b"\x00\x01\x02binary")
    patch_requests(FakeRequests(binary))
    check("a body with NUL bytes is skipped",
          leakscope_hardening.fetch_text("https://example.com/.env", stay_on="example.com") == "")

    # A redirect off the target is refused before the next hop is requested.
    off = FakeResponse(302, "", url="https://example.com/.env",
                       headers={"content-type": "text/html",
                                "location": "https://evil.example.net/x"})
    fake = FakeRequests(off)
    patch_requests(fake)
    check("a redirect off the target is refused",
          leakscope_hardening.fetch_text("https://example.com/.env", stay_on="example.com") == "")
    check("the off-target host was never contacted", len(fake.calls) == 1,
          str([call["url"] for call in fake.calls]))

    # The same for an address that is not public at all.
    internal = FakeResponse(302, "", url="https://example.com/.env",
                            headers={"location": "http://169.254.169.254/latest/meta-data/"})
    fake = FakeRequests(internal)
    patch_requests(fake)
    check("a redirect to a metadata address is refused",
          leakscope_hardening.fetch_text("https://example.com/.env", stay_on="example.com") == "")
    check("the metadata host was never contacted", len(fake.calls) == 1,
          str([call["url"] for call in fake.calls]))

    # A redirect that stays inside the target is followed.
    hop = FakeResponse(302, "", url="https://example.com/.env",
                       headers={"location": "https://cdn.example.com/x"})
    body = FakeResponse(200, "SECRET=1", url="https://cdn.example.com/x",
                        headers={"content-type": "text/plain"})
    patch_requests(FakeRequests([hop, body]))
    check("a redirect inside the target is allowed",
          "SECRET=1" in leakscope_hardening.fetch_text("https://example.com/.env",
                                             stay_on="example.com"))


def test_resume():
    print("resume")
    import tempfile
    state = {
        "target": "example.com", "dorks_done": ["d1"], "processed": {"http://a"},
        "found": [{"type": "Generic Password"}], "seen_secrets": {"abc"},
        "pages_analyzed": 3, "dorks_served": 2, "dorks_empty": 1, "dorks_failed": 4,
    }
    args = type("Args", (), {"state": ""})()
    with tempfile.TemporaryDirectory() as directory:
        path = os.path.join(directory, "scan-state.json")
        args.state = path
        leakscope_hardening.save_state(state, args)
        saved = leakscope_hardening.load_state(path)
        check("the target is stored", saved["target"] == "example.com")
        check("the dork counters are stored",
              (saved["dorks_served"], saved["dorks_empty"], saved["dorks_failed"]) == (2, 1, 4),
              str(saved))
        check("a resumed scan can still see it was served",
              leakscope_hardening.scan_outcome({"found": [], "dorks_served": saved["dorks_served"]}) == 0,
              "SCAN INCOMPLETE would be wrong here")



class FakePage:
    """The little of a Playwright page analyze_source touches."""

    def __init__(self, final_url, content):
        self.url = final_url
        self._content = content
        self.closed = False

    def goto(self, url, timeout=None, wait_until=None):
        return FakeResponse(200, "", url=url, headers={"content-type": "text/html"})

    def content(self):
        return self._content

    def eval_on_selector_all(self, selector, script):
        return []

    def close(self):
        self.closed = True


class FakeContext:
    def __init__(self, page):
        self.page = page

    def new_page(self):
        return self.page


def test_scan_outcome():
    print("exit codes")
    check("an interrupted scan exits 130 even with findings",
          leakscope_hardening.scan_outcome({"interrupted": True,
                                  "found": [{"risk": "HIGH"}],
                                  "dorks_served": 5}) == 130)
    check("an interrupted scan exits 130 with nothing found",
          leakscope_hardening.scan_outcome({"interrupted": True, "found": [],
                                  "dorks_served": 5}) == 130)
    check("a real finding still exits 1",
          leakscope_hardening.scan_outcome({"found": [{"risk": "HIGH"}], "dorks_served": 1}) == 1)
    check("an INFO archive note alone does not exit 1",
          leakscope_hardening.scan_outcome({"found": [{"risk": "INFO"}], "dorks_served": 3}) == 0)
    check("an INFO note does not hide a real finding",
          leakscope_hardening.scan_outcome({"found": [{"risk": "INFO"}, {"risk": "MEDIUM"}],
                                  "dorks_served": 3}) == 1)
    check("no provider answered still exits 3",
          leakscope_hardening.scan_outcome({"found": [], "dorks_served": 0}) == 3)


def test_host_in_scope():
    print("redirect scope")
    check("the target itself is in scope",
          leakscope_hardening.host_in_scope("example.com", "example.com"))
    check("a subdomain is in scope",
          leakscope_hardening.host_in_scope("cdn.example.com", "example.com"))
    check("a lookalike domain is not",
          not leakscope_hardening.host_in_scope("evil-example.com", "example.com"))
    check("another host is not",
          not leakscope_hardening.host_in_scope("evil.example.net", "example.com"))
    check("no scope means nothing to enforce",
          leakscope_hardening.host_in_scope("anything.example", ""))


def test_browser_redirect():
    print("the browser follows redirects too")
    off = FakePage("https://evil.example.net/landing",
                   "<pre>DB_PASSWORD=hunter2Secret</pre>")
    found = leakscope_hardening.analyze_source(FakeContext(off), "https://example.com/a.html",
                                     stay_on="example.com")
    check("a page that lands on another host is not read", found == [], str(found))
    check("it is closed anyway", off.closed)

    same = FakePage("https://cdn.example.com/landing",
                    "<pre>DB_PASSWORD=hunter2Secret</pre>")
    found = leakscope_hardening.analyze_source(FakeContext(same), "https://example.com/a.html",
                                     stay_on="example.com")
    check("a page that stays on the target is read", len(found) == 1, str(found))



def test_report_rendering():
    print("the report with an INFO archive note")
    reports = load("reports", "report.py")
    check("an empty scan says no secrets were found",
          reports.headline([]) == "No exposed secrets were found in the pages that were read.")
    note = [{"type": "Archived Binary File", "risk": "INFO", "confidence": "HIGH",
             "url": "https://example.com/dump.sqlite", "value": "",
             "source": "Wayback archive", "archived_at": "20200101000000"}]
    sentence = reports.headline(note)
    check("an INFO note alone is not reported as a leak",
          sentence.startswith("No exposed secrets were found"), sentence)
    check("the sentence says the binary was not downloaded",
          "not downloaded" in sentence, sentence)
    check("a real finding still leads the sentence",
          reports.headline(note + [{"type": "AWS Access Key", "risk": "HIGH",
                                    "confidence": "HIGH",
                                    "url": "https://example.com/.env"}]
                           ).startswith("1 high finding"),
          reports.headline(note + [{"risk": "HIGH", "confidence": "HIGH",
                                    "url": "https://example.com/.env"}]))
    document = reports.markdown_report({
        "tool": "LeakScope", "version": "2.4",
        "scan": {"target": "example.com", "pages_analyzed": 3, "dorks": 12,
                 "dorks_served": 5, "dorks_empty": 5, "dorks_failed": 7,
                 "subdomains": [], "subdomains_scanned": []},
        "search": {"providers": [], "dorks_served_by": {"startpage": 5}},
        "findings": note,
    })
    check("the INFO note is in the appendix table", "| F-001 | INFO |" in document,
          document[document.find("Appendix"):][:200])
    check("the INFO note gets its own row in the severity table",
          "| INFO | 1 |" in document, "severity table missing INFO")
    check("the report says the binary was not downloaded",
          "not downloaded" in document)


def main():
    test_crtsh_suffix()
    test_report_rendering()
    test_scan_outcome()
    test_host_in_scope()
    test_browser_redirect()
    test_code_chain()
    test_fetch_text()
    test_resume()
    print()
    if failures:
        print(f"{len(failures)} FAILED")
        return 1
    print("all checks passed")
    return 0


def test_suite():
    assert main() == 0


if __name__ == "__main__":
    sys.exit(main())
