#!/usr/bin/env python3
"""Offline tests for the search layer.

No browser, no network, no search engine. Fake providers stand in for the real
ones, so the failover path can be tested deterministically: a provider that is
blocked, one that answers with junk, one that returns nothing, and one that
works.

    python3 test_search.py      # exit 0 = all pass, 1 = something failed
"""
import contextlib
import importlib.util
import io
import os
import sys
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, filename))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


leakscope = load("leakscope", "recon-leaks.py")
sl = load("search_layer", "search_layer.py")

failures = []


def check(label, condition, detail=""):
    if condition:
        print(f"  PASS  {label}")
    else:
        print(f"  FAIL  {label}  {detail}")
        failures.append(label)


class FakeProvider(sl.SearchProvider):
    """A provider whose answers are scripted per call.

    script is consumed one entry per search() call; when it runs out the
    provider answers "ok" with self.results. Behaviours: ok, empty, junk,
    blocked, unusable.
    """

    min_interval = 0.0

    def __init__(self, name, script=None, results=None, operators=sl.OPERATORS,
                 unavailable=""):
        self.name = name
        self.kind = "fake"
        self.operators = operators
        self.unavailable = unavailable
        super().__init__()
        self.script = list(script or [])
        self.results = list(results or [])
        self.queries = []

    def availability(self):
        return self.unavailable

    def search(self, query, limit):
        self.queries.append(query)
        behaviour = self.script.pop(0) if self.script else "ok"
        if behaviour == "blocked":
            raise sl.ProviderBlocked("captcha page")
        if behaviour == "unusable":
            raise sl.ProviderUnusable("response was not a result page")
        if behaviour == "empty":
            return []
        if behaviour == "junk":
            return [sl.SearchResult("https://unrelated.example/one", "junk", self.name)]
        return [sl.SearchResult(url, "title", self.name) for url in self.results][:limit]


CANARY = ["https://example.com/", "https://www.example.com/about"]


def test_translate():
    print("dork translation")
    query, dropped = sl.translate('site:x.com filetype:sql "dump"',
                                  frozenset({"site", "inurl", "intitle"}))
    check("unsupported operator is dropped", dropped == ["filetype"], f"got {dropped}")
    check("its operand is kept", query == 'site:x.com sql "dump"', f"got {query!r}")

    query, dropped = sl.translate('site:x.com inurl:.git/config', sl.OPERATORS)
    check("a fully supported dork is untouched",
          dropped == [] and query == 'site:x.com inurl:.git/config')

    query, dropped = sl.translate('site:x.com intitle:"index of" backup', frozenset({"site"}))
    check("a quoted operand survives the drop",
          query == 'site:x.com "index of" backup' and dropped == ["intitle"], f"got {query!r}")


def test_host_matches():
    print("scope matching")
    check("apex matches", sl.host_matches("https://example.com/a", "example.com"))
    check("subdomain matches", sl.host_matches("https://cdn.example.com/a", "example.com"))
    check("lookalike does not match",
          not sl.host_matches("https://example.com.evil.net/", "example.com"))
    check("a query string does not put a page in scope",
          not sl.host_matches("https://evil.net/?u=example.com", "example.com"))


def test_failover():
    print("failover")
    # mid passes the canary, then refuses the first dork with a captcha.
    mid = FakeProvider("mid", script=["ok", "blocked"], results=CANARY)
    empty = FakeProvider("empty", script=["ok", "empty"], results=CANARY)
    good = FakeProvider("good", results=["https://example.com/leak"])
    layer = sl.SearchLayer([mid, empty, good], fail_limit=2)

    outcome = layer.search("site:example.com")
    check("the third provider serves the dork",
          outcome.served and outcome.provider == "good", f"served by {outcome.provider!r}")
    check("the captcha refusal is recorded on the attempt",
          outcome.tried[0] == {"provider": "mid", "status": "blocked",
                               "detail": "captcha page"}, f"got {outcome.tried}")
    check("the empty answer is recorded", outcome.tried[1]["status"] == "empty")
    check("one failure does not disable a provider yet",
          mid.state.status == "blocked" and mid.usable, f"got {mid.state.status}")
    check("the empty provider is still trusted",
          empty.state.status == "confirmed" and empty.usable, f"got {empty.state.status}")
    check("one result came back", len(outcome.results) == 1)

    print("failover: a provider blocked at the canary is never asked a dork")
    dead = FakeProvider("dead", script=["blocked"])
    layer = sl.SearchLayer([dead, good])
    outcome = layer.search("site:example.com")
    check("it is disabled", dead.state.status == "disabled")
    check("its reason survives", "captcha" in dead.state.detail, f"got {dead.state.detail}")
    check("it was only asked the canary", dead.queries == ["site:example.com"],
          f"got {dead.queries}")
    check("the scan continues on the next provider", outcome.provider == "good")


def test_all_blocked():
    print("every provider blocked")
    providers = [FakeProvider(f"p{i}", script=["blocked"]) for i in range(3)]
    layer = sl.SearchLayer(providers)
    outcome = layer.search("site:example.com")
    check("nothing is served", not outcome.served)
    check("no provider is left ready", layer.ready() == [])
    check("every refusal is recorded on its provider",
          all(p.state.failures for p in providers))
    report = layer.report()
    check("every provider carries a reason",
          all("captcha" in entry["detail"] for entry in report),
          f"got {[e['detail'] for e in report]}")
    check("the dork itself records no attempt", outcome.tried == [])


def test_canary_junk():
    print("canary: a provider that ignores the operator")
    junk = FakeProvider("junk", results=["https://unrelated.example/one",
                                         "https://unrelated.example/two"])
    good = FakeProvider("good", results=CANARY)
    layer = sl.SearchLayer([junk, good])
    report = layer.self_check()
    entry = [e for e in report if e["provider"] == "junk"][0]
    check("the junk provider is disabled", entry["status"] == "disabled",
          f"got {entry['status']}")
    check("the reason names the ignored operator", "ignored site:" in entry["detail"],
          f"got {entry['detail']}")
    check("it is never asked a dork", junk.queries == ["site:example.com"],
          f"got {junk.queries}")
    check("the scan continues on the next provider",
          layer.search("site:example.com").provider == "good")


def test_canary_empty():
    print("canary: a provider that answers nothing")
    silent = FakeProvider("silent", script=["empty"])
    layer = sl.SearchLayer([silent])
    report = layer.self_check()
    check("the silent provider is kept, marked inconclusive",
          report[0]["status"] == "inconclusive", f"got {report[0]['status']}")
    check("it is still usable", layer.ready() != [], "it was dropped from the rotation")
    check("the reason says its operators could not be verified",
          "no results" in report[0]["detail"], f"got {report[0]['detail']}")


def test_missing_key():
    print("provider without a key")
    unconfigured = FakeProvider("google-cse",
                                unavailable="GOOGLE_CSE_KEY / GOOGLE_CSE_CX not set")
    good = FakeProvider("good", results=CANARY)
    layer = sl.SearchLayer([unconfigured, good])
    report = layer.self_check()
    check("it is reported as misconfigured", report[0]["status"] == "misconfigured",
          f"got {report[0]['status']}")
    check("it is never queried", unconfigured.queries == [])
    check("the next provider still runs", layer.search("site:example.com").provider == "good")


def test_fail_limit():
    print("a provider that keeps failing is dropped")
    flaky = FakeProvider("flaky", script=["ok", "blocked", "blocked", "blocked", "blocked"],
                         results=CANARY)
    good = FakeProvider("good", results=["https://example.com/leak"])
    layer = sl.SearchLayer([flaky, good], fail_limit=2)
    layer.self_check()
    layer.search("dork one")
    layer.search("dork two")
    check("it is disabled after two failures", flaky.state.status == "disabled")
    before = len(flaky.queries)
    layer.search("dork three")
    check("later dorks do not touch it", len(flaky.queries) == before)


def test_providers_per_dork():
    print("provider attempts per dork are capped")
    providers = [FakeProvider(f"p{i}", script=["ok", "empty"], results=CANARY)
                 for i in range(4)]
    layer = sl.SearchLayer(providers, providers_per_dork=2)
    layer.self_check()
    for provider in providers:
        provider.queries.clear()
    outcome = layer.search("site:example.com")
    check("only two providers were asked", sum(len(p.queries) for p in providers) == 2,
          f"got {[len(p.queries) for p in providers]}")
    check("the dork is reported as unserved", not outcome.served)


class FakeLayer:
    """Stands in for SearchLayer when testing the scan phase."""

    def __init__(self, outcomes):
        self.outcomes = list(outcomes)

    def search(self, query, limit=10, scope=None):
        return self.outcomes.pop(0)


def test_scan_phase():
    print("scan phase")
    args = type("Args", (), {"timeout": 5, "redact": False, "max_pages": 2,
                             "min_delay": 0, "max_delay": 0, "js_limit": 0,
                             "state": ""})()
    dork_list = leakscope.dorks_for(["env-config"])
    dork_count = len(dork_list)
    served = [
        sl.DorkOutcome(
            query="q", provider="good", status="served",
            results=[sl.SearchResult(f"https://example.com/dork{i}/page{j}")
                     for j in range(5)],
        )
        for i in range(dork_count)
    ]
    state = {"found": [], "processed": set(), "started": 0, "step": 0,
             "total_steps": dork_count, "pages_analyzed": 0, "dorks_served": 0,
             "dorks_failed": 0, "dorks_empty": 0, "provider_usage": {},
             "context": None, "dorks": dork_list, "dorks_done": []}
    analyzed = []

    def analyze(url, stats=None):
        analyzed.append(url)
        if stats is not None:
            stats["read"] = True
        return [{"url": url, "type": "Generic Password", "risk": "MEDIUM",
                 "value": "x", "context": "y", "source": "Page Source Analysis"}]

    layer = FakeLayer(served)
    with contextlib.redirect_stdout(io.StringIO()):
        leakscope.run_search_phase(layer, "example.com", state, args, analyze=analyze)

    check("every dork was served", state["dorks_served"] == dork_count)
    check("the per-dork page cap holds", state["pages_analyzed"] == 2 * dork_count,
          f"got {state['pages_analyzed']}")
    check("findings are collected", len(state["found"]) == 2 * dork_count)
    check("findings name the provider that served them",
          all(f["source"] == "good Source Analysis" for f in state["found"]),
          f"got {state['found'][0]['source']}")
    check("the usage counter follows the provider",
          state["provider_usage"] == {"good": dork_count})

    print("scan phase: every dork refused")
    state = {"found": [], "processed": set(), "started": 0, "step": 0,
             "total_steps": dork_count, "pages_analyzed": 0, "dorks_served": 0,
             "dorks_failed": 0, "dorks_empty": 0, "provider_usage": {},
             "context": None, "dorks": dork_list, "dorks_done": []}
    layer = FakeLayer([sl.DorkOutcome(query="q") for _ in range(dork_count)])
    with contextlib.redirect_stdout(io.StringIO()):
        leakscope.run_search_phase(layer, "example.com", state, args, analyze=analyze)
    check("no dork is served", state["dorks_served"] == 0)
    check("every dork counts as failed", state["dorks_failed"] == dork_count)
    check("no page was read", state["pages_analyzed"] == 0)


def test_out_of_scope_junk():
    print("a provider that answers off-target is not trusted")
    junk = FakeProvider("junk", script=["ok", "junk"], results=CANARY)
    good = FakeProvider("good", results=["https://example.com/leak"])
    layer = sl.SearchLayer([junk, good], fail_limit=1)
    outcome = layer.search("site:example.com filetype:env", scope="example.com")
    check("the off-target answer is rejected",
          outcome.tried[0]["status"] == "out-of-scope", f"got {outcome.tried}")
    check("the next provider serves the dork",
          outcome.provider == "good" and outcome.served)
    check("the junk provider is disabled", junk.state.status == "disabled")
    check("the reason says the results were off-target",
          "none on example.com" in junk.state.detail, f"got {junk.state.detail}")


def test_empty_answer():
    print("an honest empty answer is coverage, not failure")
    honest = FakeProvider("honest", script=["ok", "empty"], results=CANARY)
    junk = FakeProvider("junk", script=["ok", "junk"], results=CANARY)
    layer = sl.SearchLayer([honest, junk], fail_limit=1)
    outcome = layer.search("site:example.com filetype:env", scope="example.com")
    check("the dork counts as answered", outcome.answered and not outcome.served,
          f"status {outcome.status}")
    check("the empty answer is attributed to the honest provider",
          outcome.provider == "honest", f"got {outcome.provider!r}")
    check("the later junk answer does not overwrite it", outcome.results == [])


class FakeBrowser:
    """A browser pool that can rotate a fixed number of times."""

    def __init__(self, rotations=1):
        self.rotations = rotations
        self.current = "chromium"

    def rotate(self):
        if self.rotations <= 0:
            return False
        self.rotations -= 1
        self.current = "firefox"
        return True


def test_browser_rotation():
    print("browser rotation")
    provider = FakeProvider("startpage", script=["ok", "blocked", "ok"], results=CANARY)
    provider.kind = "browser"
    browser = FakeBrowser(rotations=1)
    layer = sl.SearchLayer([provider], browser=browser)
    outcome = layer.search("site:example.com", scope="example.com")
    check("the dork is served after the rotation", outcome.served, f"status {outcome.status}")
    check("the rotation is counted", layer.rotations == 1, f"got {layer.rotations}")
    check("the provider was asked three times (canary, blocked, retry)",
          len(provider.queries) == 3, f"got {len(provider.queries)}")

    provider = FakeProvider("startpage", script=["ok", "blocked"], results=CANARY)
    provider.kind = "browser"
    layer = sl.SearchLayer([provider], browser=FakeBrowser(rotations=0))
    outcome = layer.search("site:example.com", scope="example.com")
    check("without a browser left the refusal stands", not outcome.answered)
    check("no rotation is claimed", layer.rotations == 0)


def test_pacing():
    print("rate limiting")
    provider = FakeProvider("paced", results=CANARY)
    provider.min_interval = 0.2
    layer = sl.SearchLayer([provider])
    layer.self_check()
    started = time.monotonic()
    layer.search("site:example.com")
    waited = time.monotonic() - started
    check("a second query waits for the interval", waited >= 0.18, f"waited {waited:.3f}s")


def test_budget():
    print("query budget")
    provider = FakeProvider("p", results=CANARY)
    layer = sl.SearchLayer([provider], max_queries=1)
    layer.self_check()
    outcome = layer.search("site:example.com")
    check("the canary spent the budget", layer.queries == 1, f"got {layer.queries}")
    check("the dork is refused with a budget reason",
          outcome.tried and outcome.tried[0]["status"] == "budget", f"got {outcome.tried}")
    check("the dork is not counted as answered", not outcome.answered)


def test_exit_contract():
    print("exit codes")
    check("nothing served is exit 3",
          leakscope.scan_outcome({"found": [], "dorks_served": 0}) == 3)
    check("served and clean is exit 0",
          leakscope.scan_outcome({"found": [], "dorks_served": 4}) == 0)
    check("findings are exit 1",
          leakscope.scan_outcome({"found": [{"risk": "HIGH"}], "dorks_served": 0}) == 1)


def main():
    test_translate()
    test_host_matches()
    test_failover()
    test_all_blocked()
    test_canary_junk()
    test_canary_empty()
    test_missing_key()
    test_fail_limit()
    test_providers_per_dork()
    test_out_of_scope_junk()
    test_empty_answer()
    test_browser_rotation()
    test_pacing()
    test_budget()
    test_scan_phase()
    test_exit_contract()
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
