"""The egress guard: addresses, hostnames, scope, redirects and byte caps."""
import pytest

import netguard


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
