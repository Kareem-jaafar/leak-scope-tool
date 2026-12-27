"""Provider health, transient retries and host matching."""
import pytest

import search_layer as sl


class FakeProvider(sl.SearchProvider):
    """A provider driven by a script of outcomes, one per query."""

    name = "fake"
    kind = "html"

    def __init__(self, name="fake", script=("ok",), results=(), unavailable=""):
        super().__init__(timeout=1)
        self.name = name
        self.state = sl.ProviderState(name, self.kind)
        self.script = list(script)
        self.results = list(results)
        self.unavailable = unavailable
        self.queries = []

    def availability(self):
        return self.unavailable

    def pace(self):
        pass

    def search(self, query, limit):
        self.queries.append(query)
        step = self.script.pop(0) if len(self.script) > 1 else self.script[0]
        if step == "ok":
            return [sl.SearchResult(url, "", self.name) for url in self.results]
        if step == "empty":
            return []
        if step == "blocked":
            raise sl.ProviderBlocked("captcha page")
        if step == "rate-limited":
            raise sl.ProviderBlocked("HTTP 429", reason="rate-limited", retry_after=0)
        if step == "unavailable":
            raise sl.ProviderBlocked("HTTP 503", reason="unavailable")
        raise AssertionError(step)


CANARY = ["https://example.com/one"]


def test_operational_before_the_canary():
    provider = FakeProvider(results=CANARY)
    assert provider.state.status == sl.HEALTH_OPERATIONAL
    assert provider.usable is True


def test_confirmed_after_a_good_canary():
    provider = FakeProvider(results=CANARY)
    sl.SearchLayer([provider]).self_check()
    assert provider.state.status == sl.HEALTH_CONFIRMED


def test_an_empty_canary_is_inconclusive_not_a_disable():
    provider = FakeProvider(script=["empty"])
    layer = sl.SearchLayer([provider])
    report = layer.self_check()
    assert report[0]["status"] == sl.HEALTH_INCONCLUSIVE
    assert provider.usable is True
    assert layer.ready() == [provider]


def test_a_missing_key_is_misconfigured():
    provider = FakeProvider(unavailable="BRAVE_API_KEY not set")
    layer = sl.SearchLayer([provider])
    report = layer.self_check()
    assert report[0]["status"] == sl.HEALTH_MISCONFIGURED
    assert provider.usable is False
    assert provider.queries == []


def test_a_challenge_at_the_canary_disables():
    provider = FakeProvider(script=["blocked"])
    sl.SearchLayer([provider]).self_check()
    assert provider.state.status == sl.HEALTH_DISABLED
    assert "canary refused" in provider.state.detail


def test_one_block_keeps_the_provider_in_the_rotation():
    provider = FakeProvider(script=["ok", "blocked"], results=CANARY)
    good = FakeProvider("good", results=["https://example.com/leak"])
    layer = sl.SearchLayer([provider, good], fail_limit=2)
    layer.self_check()
    layer.search("dork one")
    assert provider.state.status == sl.HEALTH_BLOCKED
    assert provider.usable is True


def test_two_blocks_disable():
    provider = FakeProvider(script=["ok", "blocked", "blocked"], results=CANARY)
    good = FakeProvider("good", results=["https://example.com/leak"])
    layer = sl.SearchLayer([provider, good], fail_limit=2)
    layer.self_check()
    layer.search("dork one")
    layer.search("dork two")
    assert provider.state.status == sl.HEALTH_DISABLED


def test_a_transient_failure_is_retried_once():
    provider = FakeProvider(script=["ok", "unavailable", "ok"], results=CANARY)
    layer = sl.SearchLayer([provider])
    layer.self_check()
    outcome = layer.search("dork one")
    assert outcome.served is True
    assert provider.queries.count("dork one") == 2


def test_a_block_is_not_retried():
    provider = FakeProvider(script=["ok", "blocked"], results=CANARY)
    good = FakeProvider("good", results=["https://example.com/leak"])
    layer = sl.SearchLayer([provider, good])
    layer.self_check()
    layer.search("dork one")
    assert provider.queries.count("dork one") == 1


def test_retry_after_is_read_from_the_header():
    assert sl._retry_after({"Retry-After": "7"}) == 7.0
    assert sl._retry_after({"Retry-After": "later"}) == 0.0
    assert sl._retry_after({}) == 0.0
    assert sl._retry_after({"Retry-After": "9999"}) == 120.0


@pytest.mark.parametrize("url,expected", [
    ("https://example.com/a", True),
    ("https://EXAMPLE.com/a", True),
    ("https://example.com./a", True),
    ("https://sub.example.com/a", True),
    ("http://example.com:8080/a", True),
    ("https://evil-example.com/a", False),
    ("https://example.com.attacker.org/a", False),
    ("https://notexample.com/a", False),
    ("", False),
])
def test_host_matches(url, expected):
    assert sl.host_matches(url, "example.com") is expected


def test_host_matches_normalises_the_scope_side():
    assert sl.host_matches("https://xn--bcher-kva.example/a", "bücher.example") is True
    assert sl.host_matches("https://example.com/a", "Example.COM.") is True
