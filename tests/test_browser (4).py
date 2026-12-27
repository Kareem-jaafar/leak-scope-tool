"""The browser path obeys the same egress policy as the requests path."""
import netguard
from conftest import load

leakscope = load("leakscope_browser", "recon-leaks.py")


class ExplodingContext:
    """Fails the test if the browser is asked to open a page at all."""

    def new_page(self):
        raise AssertionError("the browser must not be opened for this URL")


def test_analyze_source_refuses_a_private_host(monkeypatch):
    monkeypatch.setattr(netguard, "resolve_host", lambda host, ttl=0: ("10.0.0.9",))
    assert leakscope.analyze_source(ExplodingContext(), "https://internal.example/a.html") == []


def test_analyze_source_refuses_a_private_literal():
    assert leakscope.analyze_source(ExplodingContext(), "http://169.254.169.254/latest") == []


def test_analyze_source_refuses_an_off_scope_url():
    assert leakscope.analyze_source(ExplodingContext(),
                                    "https://evil.example.net/a.html",
                                    stay_on="example.com") == []


def test_fetch_text_refuses_an_internal_address():
    assert leakscope.fetch_text("http://127.0.0.1/admin") == ""
    assert leakscope.fetch_text("http://10.0.0.5/secret.env", stay_on="example.com") == ""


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

    pool = leakscope.BrowserPool(Playwright(), names=["chromium"],
                                 guard=netguard.browser_guard())
    pool.context()
    assert installed and installed[0][0] == "**/*"
    pool.close()
