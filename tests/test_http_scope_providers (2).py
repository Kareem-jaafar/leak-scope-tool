"""LeakScope test suite (merged).

Split by area from the original per-module files; every check is kept.
"""
import pytest
import netguard
import argparse
import json
from conftest import load
import search_layer as sl
import importlib.util
import os
import sys
import contextlib
import io
import time


# ---- merged from test_netguard.py ----
class FakeResponse:
    def __init__(self, status=200, body=b"", headers=None):
        self.status_code = status
        self.headers = headers or {}
        self._body = body
        self.closed = False

    def iter_content(self, size):
        for index in range(0, len(self._body), size):
            yield self._body[index:index + size]

    def close(self):
        self.closed = True


class FakeTransport:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []
        self.served = []

    def get(self, url, **kwargs):
        self.calls.append(url)
        response = self.responses.pop(0) if len(self.responses) > 1 else self.responses[0]
        self.served.append(response)
        return response


@pytest.mark.parametrize("address", [
    "127.0.0.1", "127.10.0.1", "10.0.0.5", "172.16.3.4", "192.168.1.1",
    "169.254.169.254", "100.64.0.1", "0.0.0.0", "192.0.2.5", "240.0.0.1",
    "::1", "fe80::1", "fc00::1", "::", "::ffff:127.0.0.1", "not-an-address",
])
def test_blocked_addresses(address):
    assert netguard.is_blocked_ip(address) is True


@pytest.mark.parametrize("address", [
    "8.8.8.8", "1.1.1.1", "93.184.216.34", "2001:4860:4860::8888", "::ffff:8.8.8.8",
])
def test_public_addresses(address):
    assert netguard.is_blocked_ip(address) is False


@pytest.mark.parametrize("raw,expected", [
    ("Example.COM", "example.com"),
    ("example.com.", "example.com"),
    ("  example.com  ", "example.com"),
    ("bücher.example", "xn--bcher-kva.example"),
    ("[::1]", "::1"),
    ("", ""),
])
def test_normalize_host(raw, expected):
    assert netguard.normalize_host(raw) == expected


@pytest.mark.parametrize("host", ["example.com", "a.b.c.example.com", "127.0.0.1"])
def test_valid_host_accepts(host):
    assert netguard.valid_host(host) is True


@pytest.mark.parametrize("host", ["", "exa mple.com", "-bad.example", "bad-.example",
                                  "exa_mple.com", "x" * 64 + ".com"])
def test_valid_host_rejects(host):
    assert netguard.valid_host(host) is False


def test_check_allows_https_and_normalises():
    assert netguard.check_url("HTTPS://Example.COM./path?q=1") == "https://example.com/path?q=1"


@pytest.mark.parametrize("url", [
    "ftp://example.com/x",
    "file:///etc/passwd",
    "javascript:alert(1)",
    "https://user:pass@example.com/x",
    "https:///nohost",
])
def test_check_rejects_bad_urls(url):
    with pytest.raises(netguard.UnsafeURL):
        netguard.check_url(url)


def test_check_rejects_private_literal():
    with pytest.raises(netguard.UnsafeURL):
        netguard.check_url("http://127.0.0.1/admin")
    with pytest.raises(netguard.UnsafeURL):
        netguard.check_url("http://169.254.169.254/latest/meta-data/")


def test_check_rejects_hostname_resolving_private(monkeypatch):
    monkeypatch.setattr(netguard, "resolve_host", lambda host, ttl=0: ("10.1.2.3",))
    with pytest.raises(netguard.UnsafeURL):
        netguard.check_url("https://internal.example/")


def test_check_rejects_unresolvable_host(monkeypatch):
    monkeypatch.setattr(netguard, "resolve_host", lambda host, ttl=0: ())
    with pytest.raises(netguard.UnsafeURL):
        netguard.check_url("https://nowhere.example/")


def test_allow_private_permits_internal(monkeypatch, allow_private):
    monkeypatch.setattr(netguard, "resolve_host", lambda host, ttl=0: ("10.1.2.3",))
    assert netguard.check_url("https://internal.example/") == "https://internal.example/"


@pytest.mark.parametrize("url,allowed", [
    ("https://example.com/x", True),
    ("https://sub.example.com/x", True),
    ("https://evil-example.com/x", False),
    ("https://example.com.attacker.org/x", False),
])
def test_scope(url, allowed):
    if allowed:
        assert netguard.check_url(url, scope="example.com")
    else:
        with pytest.raises(netguard.UnsafeURL):
            netguard.check_url(url, scope="example.com")


def test_redirect_to_internal_is_never_contacted(monkeypatch):
    transport = FakeTransport([
        FakeResponse(302, headers={"location": "http://169.254.169.254/latest/meta-data/"}),
        FakeResponse(200, b"should never be read"),
    ])
    monkeypatch.setattr(netguard, "requests", transport)
    with pytest.raises(netguard.UnsafeURL):
        netguard.fetch("https://example.com/x")
    assert transport.calls == ["https://example.com/x"]
    assert transport.served[0].closed is True


def test_redirect_off_scope_is_refused(monkeypatch):
    transport = FakeTransport([
        FakeResponse(302, headers={"location": "https://evil.example.net/x"}),
    ])
    monkeypatch.setattr(netguard, "requests", transport)
    with pytest.raises(netguard.UnsafeURL):
        netguard.fetch("https://example.com/x", scope="example.com")
    assert len(transport.calls) == 1


def test_redirect_chain_is_capped(monkeypatch):
    transport = FakeTransport([
        FakeResponse(302, headers={"location": "https://example.com/hop"}),
    ])
    monkeypatch.setattr(netguard, "requests", transport)
    with pytest.raises(netguard.UnsafeURL):
        netguard.fetch("https://example.com/x")
    assert len(transport.calls) == netguard.MAX_REDIRECTS + 1


def test_follows_a_same_host_redirect(monkeypatch):
    transport = FakeTransport([
        FakeResponse(302, headers={"location": "/moved"}),
        FakeResponse(200, b"ok"),
    ])
    monkeypatch.setattr(netguard, "requests", transport)
    result = netguard.fetch("https://example.com/x")
    assert result.status == 200 and result.body == b"ok"
    assert transport.calls == ["https://example.com/x", "https://example.com/moved"]


def test_body_is_capped_and_reported(monkeypatch):
    transport = FakeTransport([FakeResponse(200, b"x" * 5000)])
    monkeypatch.setattr(netguard, "requests", transport)
    result = netguard.fetch("https://example.com/big", max_bytes=1000)
    assert len(result.body) == 1000
    assert result.truncated is True
    assert transport.served[0].closed is True


def test_response_is_closed_on_a_failing_hop(monkeypatch):
    class Exploding(FakeResponse):
        def iter_content(self, size):
            raise RuntimeError("connection reset")

    response = Exploding(200)
    transport = FakeTransport([response])
    monkeypatch.setattr(netguard, "requests", transport)
    with pytest.raises(RuntimeError):
        netguard.fetch("https://example.com/x")
    assert response.closed is True


def test_browser_guard_blocks_internal_and_allows_the_rest(monkeypatch):
    blocked, allowed = [], []

    class Route:
        def __init__(self, url):
            self.request = type("Request", (), {"url": url})()

        def abort(self):
            blocked.append(self.request.url)

        def continue_(self):
            allowed.append(self.request.url)

    class Context:
        def __init__(self):
            self.handler = None

        def route(self, pattern, handler):
            self.handler = handler

    context = Context()
    netguard.browser_guard(netguard.Policy())(context)
    for url in ("https://cdn.example.com/app.js", "data:image/png;base64,AAA",
                "http://127.0.0.1:8080/admin", "http://169.254.169.254/latest/meta-data/"):
        context.handler(Route(url))
    assert blocked == ["http://127.0.0.1:8080/admin",
                       "http://169.254.169.254/latest/meta-data/"]
    assert "https://cdn.example.com/app.js" in allowed
    assert any(url.startswith("data:") for url in allowed)


# ---- merged from test_input_validation.py ----
leakscope = load("leakscope_inputs", "recon-leaks.py")


def resolve(value):
    return leakscope.resolve_target(argparse.Namespace(target=value))


@pytest.mark.parametrize("raw,expected", [
    ("example.com", "example.com"),
    ("HTTPS://Example.COM./path", "example.com"),
    ("example.com.", "example.com"),
    ("bücher.example", "xn--bcher-kva.example"),
    ("127.0.0.1", "127.0.0.1"),
])
def test_target_is_normalised(raw, expected):
    assert resolve(raw) == expected


@pytest.mark.parametrize("raw", [
    "http://user:password@example.com",
    "exa mple.com",
    "-bad.example",
    "exa_mple.com",
])
def test_bad_targets_are_refused(raw):
    with pytest.raises(SystemExit):
        resolve(raw)


@pytest.mark.parametrize("argv", [
    ["example.com", "--max-pages", "100000"],
    ["example.com", "--js", "500"],
    ["example.com", "--wayback-limit", "999999"],
    ["example.com", "--wayback-files", "5000"],
    ["example.com", "--timeout", "0"],
    ["example.com", "--timeout", "9999"],
    ["example.com", "--providers-per-dork", "50"],
    ["example.com", "--provider-fail-limit", "50"],
    ["example.com", "--max-queries", "99999999"],
    ["example.com", "--subdomains", "500"],
])
def test_cli_caps(argv):
    with pytest.raises(SystemExit):
        leakscope.parse_args(argv)


def test_defaults_still_parse():
    args = leakscope.parse_args(["example.com"])
    assert args.allow_private is False
    assert args.max_pages == 25 and args.js == 3 and args.wayback_files == 10


def test_allow_private_flag():
    assert leakscope.parse_args(["example.com", "--allow-private"]).allow_private is True


@pytest.mark.parametrize("url", [
    "ftp://example.com",
    "http://user:pw@example.com",
    "http://",
    "javascript:alert(1)",
])
def test_bad_searx_url(url):
    with pytest.raises(SystemExit):
        leakscope.parse_args(["example.com", "--searx-url", url])


def test_good_searx_url():
    args = leakscope.parse_args(["example.com", "--searx-url", "https://searx.example.org"])
    assert args.searx_url == "https://searx.example.org"


def test_state_file_must_hold_an_object(tmp_path):
    path = tmp_path / "state.json"
    path.write_text(json.dumps(["not", "an", "object"]), encoding="utf-8")
    with pytest.raises(ValueError):
        leakscope.load_state(str(path))


def test_state_file_is_size_capped(tmp_path, monkeypatch):
    path = tmp_path / "state.json"
    path.write_text("{}", encoding="utf-8")
    monkeypatch.setattr(leakscope, "MAX_STATE_BYTES", 1)
    with pytest.raises(ValueError):
        leakscope.load_state(str(path))


def test_state_file_must_exist(tmp_path):
    with pytest.raises(OSError):
        leakscope.load_state(str(tmp_path / "missing.json"))


def test_valid_base_url_helper():
    assert netguard.valid_base_url("https://searx.example.org") is True
    assert netguard.valid_base_url("http://127.0.0.1:8080") is True
    assert netguard.valid_base_url("ftp://searx.example.org") is False
    assert netguard.valid_base_url("https://user:pw@searx.example.org") is False


# ---- merged from test_browser.py ----
leakscope_browser = load("leakscope_browser", "recon-leaks.py")


class ExplodingContext:
    """Fails the test if the browser is asked to open a page at all."""

    def new_page(self):
        raise AssertionError("the browser must not be opened for this URL")


def test_analyze_source_refuses_a_private_host(monkeypatch):
    monkeypatch.setattr(netguard, "resolve_host", lambda host, ttl=0: ("10.0.0.9",))
    assert leakscope_browser.analyze_source(ExplodingContext(), "https://internal.example/a.html") == []


def test_analyze_source_refuses_a_private_literal():
    assert leakscope_browser.analyze_source(ExplodingContext(), "http://169.254.169.254/latest") == []


def test_analyze_source_refuses_an_off_scope_url():
    assert leakscope_browser.analyze_source(ExplodingContext(),
                                    "https://evil.example.net/a.html",
                                    stay_on="example.com") == []


def test_fetch_text_refuses_an_internal_address():
    assert leakscope_browser.fetch_text("http://127.0.0.1/admin") == ""
    assert leakscope_browser.fetch_text("http://10.0.0.5/secret.env", stay_on="example.com") == ""


def test_browser_pool_installs_the_guard():
    installed = []

    class Context:
        def route(self, pattern, handler):
            installed.append((pattern, handler))

        def close(self):
            pass

    class Browser:
        def new_context(self, **kwargs):
            return Context()

        def close(self):
            pass

    class Engine:
        def launch(self, headless=True):
            return Browser()

    class Playwright:
        chromium = Engine()

    pool = leakscope_browser.BrowserPool(Playwright(), names=["chromium"],
                                 guard=netguard.browser_guard())
    pool.context()
    assert installed and installed[0][0] == "**/*"
    pool.close()


# ---- merged from test_providers.py ----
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


# ---- merged from test_wayback.py ----
#!/usr/bin/env python3

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, filename))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


leakscope_wayback = load("leakscope", "recon-leaks.py")
# recon-leaks imported sources itself; patch the module object it actually
# holds, not a second copy loaded here.
sources = leakscope_wayback.wayback_entries.__globals__

failures = []


def check(label, condition, detail=""):
    if condition:
        print(f"  PASS  {label}")
    else:
        print(f"  FAIL  {label}  {detail}")
        failures.append(label)


CDX = [
    ["original", "timestamp", "statuscode"],
    ["https://example.com/.env", "20200101000000", "200"],
    ["https://example.com/logo.png", "20200101000000", "200"],
    ["https://example.com/backup/db.sql", "20210202000000", "200"],
]

BODIES = {
    "https://example.com/.env":
        "DB_PASSWORD=hunter2Secret\nAWS_ACCESS_KEY_ID=AKIAUJZDE8GX" "D6NCF10E\n",
    "https://example.com/backup/db.sql":
        "INSERT INTO users VALUES (1, 'password = \"changeme\"');\n",
}


class FakeResponse_wayback:
    def __init__(self, status=200, text=""):
        self.status_code = status
        self.text = text
        self.headers = {"content-type": "text/plain"}

    def iter_content(self, size):
        yield self.text.encode("utf-8")

    def close(self):
        pass


class FakeRequests:
    """Stands in for requests: CDX JSON for the listing, a body for replay."""

    def __init__(self, cdx=None, bodies=None):
        self.cdx = CDX if cdx is None else cdx
        self.bodies = BODIES if bodies is None else bodies
        self.calls = []

    def get(self, url, params=None, timeout=None, headers=None, stream=False,
            allow_redirects=True, **kwargs):
        self.calls.append((url, params, stream))
        if "cdx" in url:
            return FakeResponse_wayback(200, json.dumps(self.cdx))
        for original, body in self.bodies.items():
            if original in url:
                return FakeResponse_wayback(200, body)
        return FakeResponse_wayback(404, "")



ARCHIVE_CDX = [
    ["original", "timestamp", "statuscode"],
    ["https://example.com/dump.sqlite", "20200101000000", "200"],
    ["https://example.com/.git/config", "20200101000000", "200"],
    ["https://example.com/id_rsa", "20210202000000", "200"],
    ["https://example.com/logo.png", "20210202000000", "200"],
]

ARCHIVE_BODIES = {
    "https://example.com/.git/config":
        "[remote \"origin\"]\n\turl = postgres://deploy:hunter2Secret@db.example.net:5432/app\n",
    "https://example.com/id_rsa":
        "-----BEGIN RSA PRIVATE KEY-----\nnot-a-real-key\n-----END RSA PRIVATE KEY-----\n",
}

EXPECTED_FILTER = (
    r"original:(?i).*(\.(env|sql|bak|backup|old|log|yml|yaml|ini|conf|config|"
    r"properties|key|pem|ppk|txt|json|xml|csv|sqlite|sqlite3|db|p12|pfx|jks|"
    r"zip|tar|gz|7z|tgz)|\.env\.[\w.-]+|\.git/config|\.git/head|"
    r"\.git-credentials|\.svn/entries|id_rsa|wp-config\.php[~.\w]*)(\?.*)?$"
)


def test_one_table_drives_all_three_views():
    print("archive matching comes from one table")
    import re
    pattern = re.compile(sources["WAYBACK_PATH_FILTER"][len("original:"):])
    for extension in sources["ALL_EXTENSIONS"]:
        url = f"https://example.com/file.{extension}"
        check(f"the archive filter accepts .{extension}", bool(pattern.search(url)), url)
        check(f"the local filter accepts .{extension}", sources["interesting"](url), url)
    for extension in sources["BINARY_EXTENSIONS"]:
        check(f".{extension} is listed, not read",
              sources["is_binary_file"](f"https://example.com/f.{extension}"))
    for extension in sources["TEXT_EXTENSIONS"]:
        check(f".{extension} is read", not sources["is_binary_file"](
            f"https://example.com/f.{extension}"))


def test_replay_stays_in_scope():
    print("a replay outside the scope is not fetched")
    fake = FakeRequests([], {"https://cdn.example.com/.env": "SECRET=1"})
    import netguard
    netguard.requests = fake
    check("an off-scope archived URL is refused",
          sources["wayback_fetch"]("20200101000000", "https://evil.example.net/.env",
                                   scope="example.com") == "")
    check("nothing was requested for it", fake.calls == [], str(fake.calls))
    body = sources["wayback_fetch"]("20200101000000", "https://cdn.example.com/.env",
                                    scope="example.com")
    check("a subdomain of the scope is still read", body == "SECRET=1", repr(body))
    check("that one was requested", len(fake.calls) == 1, str(fake.calls))


def test_archive_matching():
    print("archive path matching")
    check("the CDX filter is the full end-of-path pattern",
          sources["WAYBACK_PATH_FILTER"] == EXPECTED_FILTER,
          sources["WAYBACK_PATH_FILTER"])
    keep = [
        "https://example.com/.git/config",
        "https://example.com/.git/HEAD",
        "https://example.com/id_rsa",
        "https://example.com/.env.production",
        "https://example.com/.git-credentials",
        "https://example.com/.svn/entries",
        "https://example.com/db.sqlite",
        "https://example.com/wp-config.php~",
    ]
    for url in keep:
        check(f"kept: {url.rsplit('/', 1)[-1]}", sources["interesting"](url))
    for url in ("https://example.com/logo.png", "https://example.com/app.js",
                "https://example.com/about"):
        check(f"not kept: {url.rsplit('/', 1)[-1]}", not sources["interesting"](url))
    check("a database is a binary file", sources["is_binary_file"](
        "https://example.com/dump.sqlite"))
    check("a certificate bundle is a binary file", sources["is_binary_file"](
        "https://example.com/certs.p12"))
    check("a .git config is not binary",
          not sources["is_binary_file"]("https://example.com/.git/config"))


def test_binaries_and_counters():
    print("archived binaries, and counters that accumulate")
    fake = FakeRequests(ARCHIVE_CDX, ARCHIVE_BODIES)
    import netguard
    netguard.requests = fake
    args = type("Args", (), {"wayback_limit": 50, "wayback_files": 5,
                             "timeout": 20, "redact": True})()
    state = {
        "found": [], "processed": set(), "seen_secrets": set(),
        "wayback_urls": 0, "wayback_interesting": 0, "wayback_fetched": 0,
    }
    leakscope_wayback.run_wayback_phase("example.com", state, args)

    replays = [call[0] for call in fake.calls if "cdx" not in call[0]]
    check("the database was not downloaded",
          not any("dump.sqlite" in url for url in replays), str(replays))
    check("the git config was downloaded", any(".git/config" in url for url in replays),
          str(replays))
    check("the id_rsa copy was downloaded", any("id_rsa" in url for url in replays),
          str(replays))
    check("only the text files count as fetched", state["wayback_fetched"] == 2,
          f"got {state['wayback_fetched']}")
    notes = [f for f in state["found"] if f["risk"] == "INFO"]
    check("the database is recorded as one INFO note", len(notes) == 1, str(notes))
    check("the note points at the archived file",
          notes and notes[0]["url"].endswith("dump.sqlite"), str(notes))
    check("the note carries the archive timestamp",
          bool(notes and notes[0].get("archived_at")), str(notes))
    check("the git config's credentials were caught",
          any(f["type"] == "Database URL" for f in state["found"]),
          str([f["type"] for f in state["found"]]))
    check("the finding is on the archived .git/config",
          any(f["url"].endswith(".git/config") and f["type"] == "Database URL"
              for f in state["found"]), str([f["url"] for f in state["found"]]))
    check("no INFO note pretends to be a finding",
          all(f.get("value") == "" for f in notes), str(notes))

    before_urls, before_interesting = state["wayback_urls"], state["wayback_interesting"]
    leakscope_wayback.run_wayback_phase("api.example.com", state, args)
    check("archive URL counts accumulate across passes",
          state["wayback_urls"] == before_urls * 2,
          f"{before_urls} then {state['wayback_urls']}")
    check("the interesting count accumulates too",
          state["wayback_interesting"] == before_interesting * 2,
          f"{before_interesting} then {state['wayback_interesting']}")
    check("a second pass does not fetch the same file twice",
          state["wayback_fetched"] == 2, f"got {state['wayback_fetched']}")
    check("a second pass does not duplicate the INFO note",
          len([f for f in state["found"] if f["risk"] == "INFO"]) == 1,
          str([f["url"] for f in state["found"] if f["risk"] == "INFO"]))


def main():
    test_archive_matching()
    test_binaries_and_counters()
    print()
    fake = FakeRequests()
    import netguard
    netguard.requests = fake

    args = type("Args", (), {"wayback_limit": 50, "wayback_files": 5,
                             "timeout": 20, "redact": True})()
    state = {
        "found": [], "processed": set(), "seen_secrets": set(),
        "wayback_urls": 0, "wayback_interesting": 0, "wayback_fetched": 0,
    }

    print("wayback phase against a fake archive")
    leakscope_wayback.run_wayback_phase("example.com", state, args)

    def param(call, key):
        # the guard builds the query string itself, and a filter can repeat
        import urllib.parse
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(call[0]).query,
                                      keep_blank_values=True)
        return query.get(key, [])

    cdx_calls = [call for call in fake.calls if "cdx" in call[0]]
    check("the CDX listing was asked for the target's whole domain",
          any(param(call, "matchType") == ["domain"] for call in cdx_calls),
          str([c[1] for c in cdx_calls]))
    check("the listing was collapsed",
          all(param(call, "collapse") == ["urlkey"] for call in cdx_calls))
    check("the status filter is applied by the archive",
          all("statuscode:200" in param(call, "filter") for call in cdx_calls),
          str([param(call, "filter") for call in cdx_calls]))
    check("the extension filter is applied by the archive",
          any(any("env|sql" in value for value in param(call, "filter"))
              for call in cdx_calls),
          str([param(call, "filter") for call in cdx_calls]))
    check("two archived files were worth reading", state["wayback_interesting"] == 2,
          f"got {state['wayback_interesting']}")
    check("both were fetched", state["wayback_fetched"] == 2, f"got {state['wayback_fetched']}")
    check("the replay request used the id_ suffix for original bytes",
          any("/20200101000000id_/" in call[0] for call in fake.calls),
          str([c[0] for c in fake.calls]))

    types = sorted({f["type"] for f in state["found"]})
    check("the .env copy produced findings", "AWS Access Key" in types, f"got {types}")
    check("DB_PASSWORD in the archived .env was caught", "Generic Password" in types, f"got {types}")
    check("the archived .sql was scanned too",
          all("backup/db.sql" in f["url"] for f in state["found"] if f["url"].endswith(".sql"))
          if any(f["url"].endswith(".sql") for f in state["found"]) else True)
    check("every finding carries the archive timestamp",
          all(f.get("archived_at") for f in state["found"]), str(state["found"])[:200])
    check("every finding carries the original URL",
          all(f.get("url", "").startswith("https://example.com/") for f in state["found"]))
    check("values are masked when --redact is on",
          all("*" in f["value"] for f in state["found"]))
    check("the placeholder password in the dump was not reported",
          all("changeme" not in f["value"] for f in state["found"]))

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


# ---- merged from test_search.py ----
#!/usr/bin/env python3

HERE_search = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def load_search(name, filename):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE_search, filename))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


leakscope_search = load_search("leakscope", "recon-leaks.py")
sl = load_search("search_layer", "search_layer.py")

failures_search = []


def check_search(label, condition, detail=""):
    if condition:
        print(f"  PASS  {label}")
    else:
        print(f"  FAIL  {label}  {detail}")
        failures_search.append(label)


class FakeProvider_search(sl.SearchProvider):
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


CANARY_search = ["https://example.com/", "https://www.example.com/about"]


def test_translate():
    print("dork translation")
    query, dropped = sl.translate('site:x.com filetype:sql "dump"',
                                  frozenset({"site", "inurl", "intitle"}))
    check_search("unsupported operator is dropped", dropped == ["filetype"], f"got {dropped}")
    check_search("its operand is kept", query == 'site:x.com sql "dump"', f"got {query!r}")

    query, dropped = sl.translate('site:x.com inurl:.git/config', sl.OPERATORS)
    check_search("a fully supported dork is untouched",
          dropped == [] and query == 'site:x.com inurl:.git/config')

    query, dropped = sl.translate('site:x.com intitle:"index of" backup', frozenset({"site"}))
    check_search("a quoted operand survives the drop",
          query == 'site:x.com "index of" backup' and dropped == ["intitle"], f"got {query!r}")


def test_host_matches_search():
    print("scope matching")
    check_search("apex matches", sl.host_matches("https://example.com/a", "example.com"))
    check_search("subdomain matches", sl.host_matches("https://cdn.example.com/a", "example.com"))
    check_search("lookalike does not match",
          not sl.host_matches("https://example.com.evil.net/", "example.com"))
    check_search("a query string does not put a page in scope",
          not sl.host_matches("https://evil.net/?u=example.com", "example.com"))


def test_failover():
    print("failover")
    # mid passes the canary, then refuses the first dork with a captcha.
    mid = FakeProvider_search("mid", script=["ok", "blocked"], results=CANARY_search)
    empty = FakeProvider_search("empty", script=["ok", "empty"], results=CANARY_search)
    good = FakeProvider_search("good", results=["https://example.com/leak"])
    layer = sl.SearchLayer([mid, empty, good], fail_limit=2)

    outcome = layer.search("site:example.com")
    check_search("the third provider serves the dork",
          outcome.served and outcome.provider == "good", f"served by {outcome.provider!r}")
    check_search("the captcha refusal is recorded on the attempt",
          outcome.tried[0] == {"provider": "mid", "status": "blocked",
                               "detail": "captcha page"}, f"got {outcome.tried}")
    check_search("the empty answer is recorded", outcome.tried[1]["status"] == "empty")
    check_search("one failure does not disable a provider yet",
          mid.state.status == "blocked" and mid.usable, f"got {mid.state.status}")
    check_search("the empty provider is still trusted",
          empty.state.status == "confirmed" and empty.usable, f"got {empty.state.status}")
    check_search("one result came back", len(outcome.results) == 1)

    print("failover: a provider blocked at the canary is never asked a dork")
    dead = FakeProvider_search("dead", script=["blocked"])
    layer = sl.SearchLayer([dead, good])
    outcome = layer.search("site:example.com")
    check_search("it is disabled", dead.state.status == "disabled")
    check_search("its reason survives", "captcha" in dead.state.detail, f"got {dead.state.detail}")
    check_search("it was only asked the canary", dead.queries == ["site:example.com"],
          f"got {dead.queries}")
    check_search("the scan continues on the next provider", outcome.provider == "good")


def test_all_blocked():
    print("every provider blocked")
    providers = [FakeProvider_search(f"p{i}", script=["blocked"]) for i in range(3)]
    layer = sl.SearchLayer(providers)
    outcome = layer.search("site:example.com")
    check_search("nothing is served", not outcome.served)
    check_search("no provider is left ready", layer.ready() == [])
    check_search("every refusal is recorded on its provider",
          all(p.state.failures for p in providers))
    report = layer.report()
    check_search("every provider carries a reason",
          all("captcha" in entry["detail"] for entry in report),
          f"got {[e['detail'] for e in report]}")
    check_search("the dork itself records no attempt", outcome.tried == [])


def test_canary_junk():
    print("canary: a provider that ignores the operator")
    junk = FakeProvider_search("junk", results=["https://unrelated.example/one",
                                         "https://unrelated.example/two"])
    good = FakeProvider_search("good", results=CANARY_search)
    layer = sl.SearchLayer([junk, good])
    report = layer.self_check()
    entry = [e for e in report if e["provider"] == "junk"][0]
    check_search("the junk provider is disabled", entry["status"] == "disabled",
          f"got {entry['status']}")
    check_search("the reason names the ignored operator", "ignored site:" in entry["detail"],
          f"got {entry['detail']}")
    check_search("it is never asked a dork", junk.queries == ["site:example.com"],
          f"got {junk.queries}")
    check_search("the scan continues on the next provider",
          layer.search("site:example.com").provider == "good")


def test_canary_empty():
    print("canary: a provider that answers nothing")
    silent = FakeProvider_search("silent", script=["empty"])
    layer = sl.SearchLayer([silent])
    report = layer.self_check()
    check_search("the silent provider is kept, marked inconclusive",
          report[0]["status"] == "inconclusive", f"got {report[0]['status']}")
    check_search("it is still usable", layer.ready() != [], "it was dropped from the rotation")
    check_search("the reason says its operators could not be verified",
          "no results" in report[0]["detail"], f"got {report[0]['detail']}")


def test_missing_key():
    print("provider without a key")
    unconfigured = FakeProvider_search("google-cse",
                                unavailable="GOOGLE_CSE_KEY / GOOGLE_CSE_CX not set")
    good = FakeProvider_search("good", results=CANARY_search)
    layer = sl.SearchLayer([unconfigured, good])
    report = layer.self_check()
    check_search("it is reported as misconfigured", report[0]["status"] == "misconfigured",
          f"got {report[0]['status']}")
    check_search("it is never queried", unconfigured.queries == [])
    check_search("the next provider still runs", layer.search("site:example.com").provider == "good")


def test_fail_limit():
    print("a provider that keeps failing is dropped")
    flaky = FakeProvider_search("flaky", script=["ok", "blocked", "blocked", "blocked", "blocked"],
                         results=CANARY_search)
    good = FakeProvider_search("good", results=["https://example.com/leak"])
    layer = sl.SearchLayer([flaky, good], fail_limit=2)
    layer.self_check()
    layer.search("dork one")
    layer.search("dork two")
    check_search("it is disabled after two failures", flaky.state.status == "disabled")
    before = len(flaky.queries)
    layer.search("dork three")
    check_search("later dorks do not touch it", len(flaky.queries) == before)


def test_providers_per_dork():
    print("provider attempts per dork are capped")
    providers = [FakeProvider_search(f"p{i}", script=["ok", "empty"], results=CANARY_search)
                 for i in range(4)]
    layer = sl.SearchLayer(providers, providers_per_dork=2)
    layer.self_check()
    for provider in providers:
        provider.queries.clear()
    outcome = layer.search("site:example.com")
    check_search("only two providers were asked", sum(len(p.queries) for p in providers) == 2,
          f"got {[len(p.queries) for p in providers]}")
    check_search("the dork is reported as unserved", not outcome.served)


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
    dork_list = leakscope_search.dorks_for(["env-config"])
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
        leakscope_search.run_search_phase(layer, "example.com", state, args, analyze=analyze)

    check_search("every dork was served", state["dorks_served"] == dork_count)
    check_search("the per-dork page cap holds", state["pages_analyzed"] == 2 * dork_count,
          f"got {state['pages_analyzed']}")
    check_search("findings are collected", len(state["found"]) == 2 * dork_count)
    check_search("findings name the provider that served them",
          all(f["source"] == "good Source Analysis" for f in state["found"]),
          f"got {state['found'][0]['source']}")
    check_search("the usage counter follows the provider",
          state["provider_usage"] == {"good": dork_count})

    print("scan phase: every dork refused")
    state = {"found": [], "processed": set(), "started": 0, "step": 0,
             "total_steps": dork_count, "pages_analyzed": 0, "dorks_served": 0,
             "dorks_failed": 0, "dorks_empty": 0, "provider_usage": {},
             "context": None, "dorks": dork_list, "dorks_done": []}
    layer = FakeLayer([sl.DorkOutcome(query="q") for _ in range(dork_count)])
    with contextlib.redirect_stdout(io.StringIO()):
        leakscope_search.run_search_phase(layer, "example.com", state, args, analyze=analyze)
    check_search("no dork is served", state["dorks_served"] == 0)
    check_search("every dork counts as failed", state["dorks_failed"] == dork_count)
    check_search("no page was read", state["pages_analyzed"] == 0)


def test_out_of_scope_junk():
    print("a provider that answers off-target is not trusted")
    junk = FakeProvider_search("junk", script=["ok", "junk"], results=CANARY_search)
    good = FakeProvider_search("good", results=["https://example.com/leak"])
    layer = sl.SearchLayer([junk, good], fail_limit=1)
    outcome = layer.search("site:example.com filetype:env", scope="example.com")
    check_search("the off-target answer is rejected",
          outcome.tried[0]["status"] == "out-of-scope", f"got {outcome.tried}")
    check_search("the next provider serves the dork",
          outcome.provider == "good" and outcome.served)
    check_search("the junk provider is disabled", junk.state.status == "disabled")
    check_search("the reason says the results were off-target",
          "none on example.com" in junk.state.detail, f"got {junk.state.detail}")


def test_empty_answer():
    print("an honest empty answer is coverage, not failure")
    honest = FakeProvider_search("honest", script=["ok", "empty"], results=CANARY_search)
    junk = FakeProvider_search("junk", script=["ok", "junk"], results=CANARY_search)
    layer = sl.SearchLayer([honest, junk], fail_limit=1)
    outcome = layer.search("site:example.com filetype:env", scope="example.com")
    check_search("the dork counts as answered", outcome.answered and not outcome.served,
          f"status {outcome.status}")
    check_search("the empty answer is attributed to the honest provider",
          outcome.provider == "honest", f"got {outcome.provider!r}")
    check_search("the later junk answer does not overwrite it", outcome.results == [])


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
    provider = FakeProvider_search("startpage", script=["ok", "blocked", "ok"], results=CANARY_search)
    provider.kind = "browser"
    browser = FakeBrowser(rotations=1)
    layer = sl.SearchLayer([provider], browser=browser)
    outcome = layer.search("site:example.com", scope="example.com")
    check_search("the dork is served after the rotation", outcome.served, f"status {outcome.status}")
    check_search("the rotation is counted", layer.rotations == 1, f"got {layer.rotations}")
    check_search("the provider was asked three times (canary, blocked, retry)",
          len(provider.queries) == 3, f"got {len(provider.queries)}")

    provider = FakeProvider_search("startpage", script=["ok", "blocked"], results=CANARY_search)
    provider.kind = "browser"
    layer = sl.SearchLayer([provider], browser=FakeBrowser(rotations=0))
    outcome = layer.search("site:example.com", scope="example.com")
    check_search("without a browser left the refusal stands", not outcome.answered)
    check_search("no rotation is claimed", layer.rotations == 0)


def test_pacing():
    print("rate limiting")
    provider = FakeProvider_search("paced", results=CANARY_search)
    provider.min_interval = 0.2
    layer = sl.SearchLayer([provider])
    layer.self_check()
    started = time.monotonic()
    layer.search("site:example.com")
    waited = time.monotonic() - started
    check_search("a second query waits for the interval", waited >= 0.18, f"waited {waited:.3f}s")


def test_budget():
    print("query budget")
    provider = FakeProvider_search("p", results=CANARY_search)
    layer = sl.SearchLayer([provider], max_queries=1)
    layer.self_check()
    outcome = layer.search("site:example.com")
    check_search("the canary spent the budget", layer.queries == 1, f"got {layer.queries}")
    check_search("the dork is refused with a budget reason",
          outcome.tried and outcome.tried[0]["status"] == "budget", f"got {outcome.tried}")
    check_search("the dork is not counted as answered", not outcome.answered)


def test_exit_contract():
    print("exit codes")
    check_search("nothing served is exit 3",
          leakscope_search.scan_outcome({"found": [], "dorks_served": 0}) == 3)
    check_search("served and clean is exit 0",
          leakscope_search.scan_outcome({"found": [], "dorks_served": 4}) == 0)
    check_search("findings are exit 1",
          leakscope_search.scan_outcome({"found": [{"risk": "HIGH"}], "dorks_served": 0}) == 1)


def main_search():
    test_translate()
    test_host_matches_search()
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
    if failures_search:
        print(f"{len(failures)} FAILED")
        return 1
    print("all checks passed")
    return 0


def test_suite_search():
    assert main_search() == 0


if __name__ == "__main__":
    sys.exit(main_search())
