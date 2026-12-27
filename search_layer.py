#!/usr/bin/env python3
"""Search layer for LeakScope: several providers behind one interface.

One provider refusing a query (a captcha, a consent interstitial, a 403, a
429) must not end a scan. This module turns a dork into a query each provider
can answer, walks the providers in priority order, and remembers why every
one of them failed so the report can say what was actually tried.

Providers are not trusted by default. Before the dorks run, each provider
answers one canary query that carries an operator (`site:example.com`). A
provider that answers with results outside that site is ignoring the operator,
which would turn a real scan into a clean-looking empty one. That provider is
disabled for the run and the reason is recorded.

Operators understood: site:, filetype:, inurl:, intitle:. A provider that
does not support one gets the dork with that operator stripped, and the drop
is recorded on the attempt. Nothing is dropped silently.

No captcha is solved here and no challenge is bypassed. When a provider
serves a challenge the layer moves to the next provider.
"""
from __future__ import annotations

import base64
import json
import logging
import os
import re
import time
import urllib.parse
from dataclasses import dataclass, field

import netguard

try:
    import requests
except ImportError:  # API and plain-HTTP providers degrade, browser ones still run
    requests = None

USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
)
OPERATORS = frozenset({"site", "filetype", "inurl", "intitle"})
CANARY_DOMAIN = "example.com"

BLOCK_MARKERS = (
    "captcha",
    "unusual traffic",
    "are you a robot",
    "verify you are human",
    "confirm this search was made by a human",
    "enable javascript",
    "just a moment",
    "access denied",
    "too many requests",
    "automated queries",
)


class ProviderBlocked(Exception):
    """The provider refused to answer (challenge, consent wall, 403, 429, network).

    reason separates the two cases that used to be one: "blocked" is a refusal
    that will not change during the run (a challenge, a 403), "rate-limited" and
    "unavailable" are transient and worth another try later.
    """

    def __init__(self, message: str, reason: str = "blocked", retry_after: float = 0.0):
        super().__init__(message)
        self.reason = reason
        self.retry_after = retry_after


class ProviderUnusable(Exception):
    """The provider answered, but the answer cannot be trusted or parsed."""

    def __init__(self, message: str, reason: str = "unusable"):
        super().__init__(message)
        self.reason = reason


@dataclass(frozen=True)
class SearchResult:
    url: str
    title: str = ""
    provider: str = ""


# Provider health. These are the states the scan distinguishes; a provider is
# only kept out of the rotation for a reason that will not change by itself.
HEALTH_OPERATIONAL = "operational"        # not checked yet, nothing known against it
HEALTH_CONFIRMED = "confirmed"            # answered the canary and honoured site:
HEALTH_INCONCLUSIVE = "inconclusive"      # canary told us nothing; still usable
HEALTH_UNAVAILABLE = "unavailable"        # transient: 5xx, timeout, rate limit
HEALTH_BLOCKED = "blocked"                # a challenge or a 403: it will not change
HEALTH_MISCONFIGURED = "misconfigured"    # no key, no instance, bad configuration
HEALTH_DISABLED = "disabled"              # too many failures in a row, or it ignored site:

# A provider that refused one query is still asked the next one: a challenge
# can be per-query, and only the fail_limit (or a proven operator ignore) takes
# a provider out of the run.
USABLE_HEALTH = frozenset({HEALTH_OPERATIONAL, HEALTH_CONFIRMED, HEALTH_INCONCLUSIVE,
                           HEALTH_UNAVAILABLE, HEALTH_BLOCKED})

# Which health a failure reason leaves behind. "blocked" and "misconfigured"
# take the provider out of the run; a transient failure does not.
FAILURE_HEALTH = {
    "blocked": HEALTH_BLOCKED,
    "rate-limited": HEALTH_UNAVAILABLE,
    "unavailable": HEALTH_UNAVAILABLE,
    "network": HEALTH_UNAVAILABLE,
    "unusable": HEALTH_UNAVAILABLE,
    "misconfigured": HEALTH_MISCONFIGURED,
}


@dataclass
class ProviderState:
    """What happened to one provider during one scan."""

    name: str
    kind: str
    operators: frozenset = OPERATORS
    status: str = HEALTH_OPERATIONAL
    detail: str = ""               # why it is not operational
    queries: int = 0
    results: int = 0
    failures: list = field(default_factory=list)   # {"query", "reason", "detail"}
    consecutive_failures: int = 0

    @property
    def usable(self) -> bool:
        return self.status in USABLE_HEALTH

    def as_report(self) -> dict:
        return {
            "provider": self.name,
            "kind": self.kind,
            "status": self.status,
            "detail": self.detail,
            "queries": self.queries,
            "results": self.results,
            "failures": self.failures,
        }


def _retry_after(headers: dict, default: float = 0.0) -> float:
    """The server's Retry-After, in seconds, when it sent a usable one."""
    value = str((headers or {}).get("Retry-After", "")).strip()
    try:
        return max(0.0, min(float(value), 120.0))
    except ValueError:
        return default


def translate(query: str, operators: frozenset) -> tuple[str, list[str]]:
    """Rewrite a dork for a provider that may not honour every operator.

    The operator prefix is removed and its operand is kept as a plain term, so
    the query gets broader, never narrower. Returns the query and the list of
    operators that had to be dropped.
    """
    missing = [op for op in ("site", "filetype", "inurl", "intitle")
               if op not in operators and re.search(rf"\b{op}:", query, re.I)]
    if not missing:
        return query, []
    tokens = query.split()
    for index, token in enumerate(tokens):
        match = re.match(r"^(site|filetype|inurl|intitle):(.+)$", token, re.I)
        if match and match.group(1).lower() in missing:
            tokens[index] = match.group(2)
    return " ".join(tokens), missing


SCRIPT_BLOCK = re.compile(r"<(script|noscript|template)\b[^>]*>.*?</\1\s*>", re.I | re.S)


def visible_text(html: str) -> str:
    """The text a reader would see: no script, noscript or template bodies.

    "Please enable JavaScript" is a <noscript> line on a perfectly good page;
    reading it as a challenge is how a working page gets thrown away.
    """
    return SCRIPT_BLOCK.sub(" ", html or "")


def looks_blocked(status_code: int, url: str, text: str) -> str:
    """Return a reason string when a response is a challenge, not a result page."""
    lowered_url = (url or "").lower()
    if "/sorry/" in lowered_url or "showcaptcha" in lowered_url:
        return "redirected to a captcha page"
    if status_code in (403, 429):
        return f"HTTP {status_code}"
    head = visible_text(text)[:6000].lower()
    for marker in BLOCK_MARKERS:
        if marker in head:
            return f"page contains {marker!r}"
    return ""


def host_matches(url: str, domain: str) -> bool:
    """True when the URL's host is the domain or a subdomain of it.

    Both sides are normalised first - lowercase, trailing dot removed, IDN to
    punycode - so EXAMPLE.com. and buecher.example match the domain a search
    engine returns for them. The look-alikes stay rejected: evil-example.com
    and example.com.attacker.org are different hosts.
    """
    host = netguard.normalize_host(urllib.parse.urlsplit(url).hostname or "")
    scope = netguard.normalize_host(domain)
    if not host or not scope:
        return False
    return host == scope or host.endswith("." + scope)


class SearchProvider:
    """One provider. Subclasses implement search()."""

    name = "provider"
    kind = "html"                 # html | browser | api
    operators = OPERATORS

    # Seconds to leave between two queries to the same provider. Free
    # endpoints block a client that fires queries back to back; an API key has
    # a published quota instead.
    min_interval = 2.0

    def __init__(self, timeout: int = 20, settle_ms: int = 2500):
        self.timeout = timeout
        self.settle_ms = settle_ms
        self.last_query = 0.0
        self.state = ProviderState(self.name, self.kind, self.operators)

    def pace(self) -> None:
        """Sleep just long enough to stay under this provider's rate."""
        if self.min_interval <= 0:
            return
        wait = self.min_interval - (time.monotonic() - self.last_query)
        if wait > 0:
            time.sleep(wait)
        self.last_query = time.monotonic()

    @property
    def usable(self) -> bool:
        """True while this provider may still be asked a dork."""
        return self.state.usable

    def disable(self, reason: str) -> None:
        self.state.status = HEALTH_DISABLED
        self.state.detail = reason

    def availability(self) -> str:
        """Return an empty string when the provider can run, else the reason."""
        return ""

    def search(self, query: str, limit: int) -> list[SearchResult]:
        raise NotImplementedError

    # -- bookkeeping -------------------------------------------------------
    def _mark(self, status: str, detail: str) -> None:
        self.state.status = status
        self.state.detail = detail

    def check_available(self) -> bool:
        reason = self.availability()
        if reason:
            self._mark(HEALTH_MISCONFIGURED, reason)
            return False
        return True

    def record_failure(self, query: str, reason: str, detail: str,
                       fail_limit: int) -> None:
        self.state.queries += 1
        self.state.consecutive_failures += 1
        # Bounded: a long scan against a blocked provider would otherwise keep
        # one full query string per dork in memory and in the report.
        if len(self.state.failures) < 50:
            self.state.failures.append(
                {"query": query, "reason": reason, "detail": detail}
            )
        if self.state.consecutive_failures >= fail_limit:
            self._mark(HEALTH_DISABLED,
                       f"{reason} ({self.state.consecutive_failures}x in a row): {detail}")
            return
        # One failure says what happened, not that the provider is finished:
        # a 503 or a 429 is worth another dork, a challenge is not.
        health = FAILURE_HEALTH.get(reason, HEALTH_UNAVAILABLE)
        if health in (HEALTH_BLOCKED, HEALTH_MISCONFIGURED):
            self._mark(health, detail)
        elif self.state.status not in (HEALTH_BLOCKED, HEALTH_DISABLED,
                                       HEALTH_MISCONFIGURED):
            self._mark(health, detail)

    def record_success(self, query: str, count: int) -> None:
        self.state.queries += 1
        self.state.results += count
        self.state.consecutive_failures = 0


# --------------------------------------------------------------------------
# HTTP providers (plain HTML endpoints and JSON APIs)
# --------------------------------------------------------------------------
class HttpProvider(SearchProvider):
    kind = "html"

    def _get(self, url: str, params: dict | None = None,
             headers: dict | None = None) -> str:
        if requests is None:
            raise ProviderUnusable("requests is not installed (pip install -r requirements.txt)")
        request_headers = {
            "User-Agent": USER_AGENT,
            "Accept-Language": "en-US,en;q=0.9",
            "Accept": "text/html,application/xhtml+xml",
        }
        request_headers.update(headers or {})
        endpoint = url
        if params:
            endpoint = f"{url}?{urllib.parse.urlencode(params)}"
        try:
            result = netguard.fetch(endpoint, timeout=self.timeout,
                                    max_bytes=2_000_000, headers=request_headers)
        except netguard.UnsafeURL as exc:
            raise ProviderUnusable(f"refused by the egress policy: {exc}") from exc
        except Exception as exc:                              # noqa: BLE001
            raise ProviderBlocked(f"network error: {exc}", reason="unavailable") from exc
        reason = looks_blocked(result.status, result.url, result.text)
        if reason:
            raise ProviderBlocked(reason)
        if result.status == 429:
            raise ProviderBlocked("HTTP 429 (rate limited)",
                                  reason="rate-limited",
                                  retry_after=_retry_after(result.headers))
        if result.status in (401, 403):
            raise ProviderBlocked(f"HTTP {result.status}", reason="blocked")
        if result.status >= 500:
            raise ProviderBlocked(f"HTTP {result.status}", reason="unavailable")
        if result.status >= 400:
            raise ProviderBlocked(f"HTTP {result.status}", reason="blocked")
        return result.text


class BingProvider(HttpProvider):
    """Bing web results. Result links are /ck/a redirects wrapping the real URL."""

    name = "bing"

    @staticmethod
    def unwrap(href: str) -> str:
        href = (href or "").replace("&amp;", "&")
        if "/ck/a" not in href:
            return href
        value = urllib.parse.parse_qs(urllib.parse.urlsplit(href).query).get("u", [""])[0]
        if not value.startswith("a1"):
            return ""
        value = value[2:]
        value += "=" * (-len(value) % 4)
        try:
            return base64.urlsafe_b64decode(value).decode("utf-8", "replace")
        except Exception:                                     # noqa: BLE001
            return ""

    def search(self, query: str, limit: int) -> list[SearchResult]:
        html = self._get("https://www.bing.com/search",
                         params={"q": query, "count": max(limit, 10)})
        results: list[SearchResult] = []
        for block in re.findall(r'<li class="b_algo".*?</li>', html, re.S):
            anchor = re.search(r'<h2[^>]*>\s*<a[^>]*href="([^"]+)"', block, re.S)
            if not anchor:
                continue
            url = self.unwrap(anchor.group(1))
            if not url.startswith("http"):
                continue
            title = re.sub(r"<[^>]+>", "", anchor.group(0))
            results.append(SearchResult(url, title.strip(), self.name))
        return results[:limit]


class DuckDuckGoProvider(HttpProvider):
    """DuckDuckGo's HTML endpoint. No JavaScript, no API key."""

    name = "duckduckgo"

    def search(self, query: str, limit: int) -> list[SearchResult]:
        html = self._get("https://html.duckduckgo.com/html/", params={"q": query})
        results: list[SearchResult] = []
        for href, title in re.findall(
            r'<a[^>]+class="[^"]*result__a[^"]*"[^>]+href="([^"]+)"[^>]*>(.*?)</a>',
            html, re.S,
        ):
            href = href.replace("&amp;", "&")
            if "duckduckgo.com/l/" in href:
                href = urllib.parse.parse_qs(
                    urllib.parse.urlsplit(href).query).get("uddg", [""])[0]
            if not href.startswith("http"):
                continue
            results.append(SearchResult(href, re.sub(r"<[^>]+>", "", title).strip(), self.name))
        return results[:limit]


class MojeekProvider(HttpProvider):
    """Mojeek's own index. Independent of Google and Bing."""

    name = "mojeek"

    def search(self, query: str, limit: int) -> list[SearchResult]:
        html = self._get("https://www.mojeek.com/search", params={"q": query})
        results: list[SearchResult] = []
        for href, title in re.findall(
            r'<a[^>]+class="ob"[^>]+href="([^"]+)"[^>]*>(.*?)</a>', html, re.S
        ) or re.findall(
            r'<li>\s*<h2>\s*<a[^>]+href="([^"]+)"[^>]*>(.*?)</a>', html, re.S
        ):
            href = href.replace("&amp;", "&")
            if not href.startswith("http"):
                continue
            results.append(SearchResult(href, re.sub(r"<[^>]+>", "", title).strip(), self.name))
        return results[:limit]


class SearxProvider(HttpProvider):
    """A SearXNG instance you run or trust. Operators depend on its engines."""

    name = "searxng"

    def __init__(self, base_url: str | None, timeout: int = 20):
        super().__init__(timeout=timeout)
        self.base_url = (base_url or "").rstrip("/")

    def availability(self) -> str:
        if not self.base_url:
            return "no instance configured (--searx-url or LEAKSCOPE_SEARX_URL)"
        return ""

    def search(self, query: str, limit: int) -> list[SearchResult]:
        html = self._get(f"{self.base_url}/search", params={"q": query})
        results: list[SearchResult] = []
        for href, title in re.findall(
            r'<a[^>]+href="(https?://[^"]+)"[^>]*class="[^"]*url_header[^"]*"[^>]*>(.*?)</a>',
            html, re.S,
        ):
            results.append(SearchResult(href.replace("&amp;", "&"),
                                        re.sub(r"<[^>]+>", "", title).strip(), self.name))
        if not results:
            for block in re.findall(r'<article class="result[^"]*".*?</article>', html, re.S):
                anchor = re.search(r'<a[^>]+href="(https?://[^"]+)"[^>]*>(.*?)</a>', block, re.S)
                if anchor:
                    results.append(SearchResult(
                        anchor.group(1).replace("&amp;", "&"),
                        re.sub(r"<[^>]+>", "", anchor.group(2)).strip(), self.name))
        return results[:limit]


class GoogleCseProvider(HttpProvider):
    min_interval = 1.0
    """Google Programmable Search (Custom Search JSON API).

    This is the sanctioned way to get Google results in a program: it needs a
    key and a search-engine id, it has a published quota, and it returns JSON
    with no captcha. It is tried first whenever both are set.
    """

    name = "google-cse"
    kind = "api"

    def __init__(self, key: str | None, cx: str | None, timeout: int = 20):
        super().__init__(timeout=timeout)
        self.key = (key or "").strip()
        self.cx = (cx or "").strip()
        self.warned = False

    def availability(self) -> str:
        if not self.key or not self.cx:
            return "GOOGLE_CSE_KEY / GOOGLE_CSE_CX not set"
        return ""

    def search(self, query: str, limit: int) -> list[SearchResult]:
        if not self.warned:
            self.warned = True
            logging.warning(
                "google-cse: Google is discontinuing the Custom Search JSON API on "
                "2027-01-01 (developers.google.com/custom-search/v1/overview). "
                "It works until then; BRAVE_API_KEY is the replacement with no sunset."
            )
        payload = self._get_json("https://www.googleapis.com/customsearch/v1", {
            "key": self.key, "cx": self.cx, "q": query, "num": min(limit, 10),
        })
        return [SearchResult(item.get("link", ""), item.get("title", ""), self.name)
                for item in payload.get("items", []) if item.get("link")][:limit]

    def _get_json(self, url: str, params: dict) -> dict:
        if requests is None:
            raise ProviderUnusable("requests is not installed (pip install -r requirements.txt)")
        endpoint = f"{url}?{urllib.parse.urlencode(params)}"
        try:
            result = netguard.fetch(endpoint, timeout=self.timeout,
                                    max_bytes=4_000_000,
                                    headers={"User-Agent": "LeakScope"})
        except netguard.UnsafeURL as exc:
            raise ProviderUnusable(f"refused by the egress policy: {exc}") from exc
        except Exception as exc:                              # noqa: BLE001
            raise ProviderBlocked(f"network error: {exc}", reason="unavailable") from exc
        if result.status == 429:
            raise ProviderBlocked("HTTP 429 (quota or rate limit)", reason="rate-limited",
                                  retry_after=_retry_after(result.headers))
        if result.status in (401, 403):
            raise ProviderBlocked(f"HTTP {result.status}: key rejected or quota exhausted",
                                  reason="blocked")
        if result.status >= 500:
            raise ProviderBlocked(f"HTTP {result.status}", reason="unavailable")
        if result.status >= 400:
            raise ProviderBlocked(f"HTTP {result.status}", reason="blocked")
        try:
            return json.loads(result.body or b"{}")
        except ValueError as exc:
            raise ProviderUnusable(f"response was not JSON: {exc}") from exc


class BraveApiProvider(HttpProvider):
    min_interval = 1.0
    """Brave Search API. Independent index, official key, no captcha."""

    name = "brave-api"
    kind = "api"

    def __init__(self, key: str | None, timeout: int = 20):
        super().__init__(timeout=timeout)
        self.key = (key or "").strip()

    def availability(self) -> str:
        if not self.key:
            return "BRAVE_API_KEY not set"
        return ""

    def search(self, query: str, limit: int) -> list[SearchResult]:
        if requests is None:
            raise ProviderUnusable("requests is not installed (pip install -r requirements.txt)")
        endpoint = ("https://api.search.brave.com/res/v1/web/search?"
                    + urllib.parse.urlencode(
                        {"q": query, "count": max(1, min(limit, 20))}))
        try:
            result = netguard.fetch(
                endpoint, timeout=self.timeout, max_bytes=4_000_000,
                headers={
                    "Accept": "application/json",
                    "X-Subscription-Token": self.key,
                    "User-Agent": "LeakScope",
                },
            )
        except netguard.UnsafeURL as exc:
            raise ProviderUnusable(f"refused by the egress policy: {exc}") from exc
        except Exception as exc:                              # noqa: BLE001
            raise ProviderBlocked(f"network error: {exc}", reason="unavailable") from exc
        if result.status == 429:
            raise ProviderBlocked("HTTP 429 (rate limit or plan quota)",
                                  reason="rate-limited",
                                  retry_after=_retry_after(result.headers))
        if result.status in (401, 403):
            raise ProviderBlocked(f"HTTP {result.status}: key rejected", reason="blocked")
        if result.status >= 500:
            raise ProviderBlocked(f"HTTP {result.status}", reason="unavailable")
        if result.status >= 400:
            raise ProviderBlocked(f"HTTP {result.status}", reason="blocked")
        try:
            payload = json.loads(result.body or b"{}")
        except ValueError as exc:
            raise ProviderUnusable(f"response was not JSON: {exc}") from exc
        items = (payload.get("web") or {}).get("results") or []
        return [SearchResult(item.get("url", ""), item.get("title", ""), self.name)
                for item in items if item.get("url")][:limit]


# --------------------------------------------------------------------------
# browsers: a separate axis from the search engines
# --------------------------------------------------------------------------
BROWSER_ORDER = ("chromium", "firefox", "webkit")


class BrowserPool:
    """Run one Playwright browser at a time and rotate when it is challenged.

    A browser is not a search engine. It is the client that talks to one. A
    site that challenges chromium often does not challenge firefox, so the
    pool keeps the ordered list and moves to the next one when a browser
    provider is refused.
    """

    def __init__(self, playwright, names=None, headless: bool = True,
                 user_agent: str = USER_AGENT, guard=None):
        self.playwright = playwright
        # Installed on every context this pool creates, so a page cannot make
        # the browser fetch a host the egress policy would refuse.
        self.guard = guard
        self.names = [n.strip().lower() for n in (names or ["chromium"]) if n.strip()]
        self.headless = headless
        self.user_agent = user_agent
        self.index = -1
        self.browser = None
        self._context = None
        self.current = ""
        self.errors: list[tuple[str, str]] = []
        self.rotations = 0

    def _launch(self, name: str):
        engine = getattr(self.playwright, name, None)
        if engine is None:
            raise RuntimeError(f"Playwright has no browser called {name!r}")
        browser = engine.launch(headless=self.headless)
        context = browser.new_context(
            user_agent=self.user_agent,
            viewport={"width": 1920, "height": 1080},
            locale="en-US",
        )
        if self.guard is not None:
            try:
                self.guard(context)
            except Exception as exc:                          # noqa: BLE001
                logging.warning("Could not install the browser request guard: %s", exc)
        return browser, context

    def context(self):
        """The current browser context, launching the next browser if needed."""
        if self._context is not None:
            return self._context
        return self.rotate()

    def rotate(self):
        """Move to the next browser and return its context.

        The current browser is only closed once a replacement is up, so a pool
        with one browser keeps working after a challenge: the rotation simply
        reports that it has nowhere to go, and the caller carries on with the
        browser it already has.
        """
        while self.index + 1 < len(self.names):
            self.index += 1
            name = self.names[self.index]
            try:
                browser, context = self._launch(name)
            except Exception as exc:                          # noqa: BLE001
                self.errors.append((name, str(exc)))
                logging.warning("Browser %s could not start: %s", name, exc)
                continue
            previous = (self._context, self.browser)
            self.browser, self._context = browser, context
            self.current = name
            for handle in previous:
                if handle is not None:
                    try:
                        handle.close()
                    except Exception:                     # noqa: BLE001
                        pass
            logging.info("Using browser: %s", name)
            return self._context
        return None

    def _close_current(self):
        for target in ("_context", "browser"):
            handle = getattr(self, target)
            if handle is not None:
                try:
                    handle.close()
                except Exception:                             # noqa: BLE001
                    pass
                setattr(self, target, None)

    def summary(self) -> str:
        if not self.names:
            return "no browser requested"
        failed = {name for name, _ in self.errors}
        parts = [f"{name}{'!' if name in failed else ''}" for name in self.names]
        return f"{self.current or 'none'} of {', '.join(parts)}"

    def close(self):
        self._close_current()


class BrowserProvider(SearchProvider):
    kind = "browser"
    min_interval = 4.0

    def __init__(self, browser, timeout: int = 25, settle_ms: int = 2500):
        super().__init__(timeout=timeout, settle_ms=settle_ms)
        self.browser = browser

    def availability(self) -> str:
        if self.browser is None:
            return "needs a browser"
        if not self.browser.names:
            return "no browser requested"
        return ""

    def _open(self, url: str):
        """Load a result page and hand back the page plus any block suspicion.

        The suspicion is only acted on by _settle, once we know whether the
        page produced usable results. A page that answered with results is
        never reported as blocked.
        """
        context = self.browser.context()
        if context is None:
            detail = "; ".join(f"{name}: {reason}" for name, reason in self.browser.errors)
            raise ProviderBlocked(f"no Playwright browser could be launched ({detail or 'none'})")
        page = context.new_page()
        try:
            response = page.goto(url, wait_until="domcontentloaded",
                                 timeout=self.timeout * 1000)
            page.wait_for_timeout(self.settle_ms)
        except Exception as exc:                              # noqa: BLE001
            page.close()
            raise ProviderBlocked(f"page did not load: {exc}") from exc
        status = response.status if response is not None else 0
        try:
            reason = looks_blocked(status, page.url, page.content())
        except Exception:                                     # noqa: BLE001
            reason = ""
        if reason:
            logging.debug("%s looked blocked (%s); checking for results first", self.name, reason)
        return page, reason

    def _settle(self, page, reason: str, results: list) -> list:
        """Close the page and decide: results win, then a block, then empty."""
        url = ""
        try:
            url = page.url
        except Exception:                                     # noqa: BLE001
            pass
        try:
            page.close()
        except Exception:                                     # noqa: BLE001
            pass
        if results:
            return results
        if reason:
            raise ProviderBlocked(f"{reason} ({url[:120]})")
        return []

    @staticmethod
    def anchors(page, selector: str = "a") -> list[tuple[str, str]]:
        out: list[tuple[str, str]] = []
        for anchor in page.query_selector_all(selector):
            href = anchor.get_attribute("href") or ""
            title = (anchor.inner_text() or "").strip().replace("\n", " ")
            out.append((href, title))
        return out


class StartpageProvider(BrowserProvider):
    """Startpage, a Google front end. Needs a browser; rate-limits automated use."""

    name = "startpage"

    def search(self, query: str, limit: int) -> list[SearchResult]:
        url = "https://www.startpage.com/sp/search?query=" + urllib.parse.quote_plus(query)
        page, reason = self._open(url)
        results: list[SearchResult] = []
        for block in page.query_selector_all("div.result"):
            anchor = block.query_selector("a.result-link")
            if anchor is None:
                continue
            href = anchor.get_attribute("href") or ""
            if not href.startswith("http") or "startpage.com" in href:
                continue
            results.append(SearchResult(href, (anchor.inner_text() or "").strip(), self.name))
            if len(results) >= limit:
                break
        return self._settle(page, reason, results)


class BraveProvider(BrowserProvider):
    """Brave Search's own site. Independent index, JavaScript front end."""

    name = "brave"

    def search(self, query: str, limit: int) -> list[SearchResult]:
        url = "https://search.brave.com/search?q=" + urllib.parse.quote_plus(query)
        page, reason = self._open(url)
        results: list[SearchResult] = []
        for href, title in self.anchors(page, "#results a[href^='http']"):
            if "brave.com" in href:
                continue
            results.append(SearchResult(href, title, self.name))
            if len(results) >= limit:
                break
        return self._settle(page, reason, results)


class YandexProvider(BrowserProvider):
    """Yandex. A different index, and it challenges datacenter IPs hard."""

    name = "yandex"

    def search(self, query: str, limit: int) -> list[SearchResult]:
        url = "https://yandex.com/search/?text=" + urllib.parse.quote_plus(query)
        page, reason = self._open(url)
        results: list[SearchResult] = []
        for block in page.query_selector_all("li.serp-item"):
            anchor = block.query_selector("a[href^='http']")
            if anchor is None:
                continue
            href = anchor.get_attribute("href") or ""
            if "yandex." in href:
                continue
            results.append(SearchResult(href, (anchor.inner_text() or "").strip(), self.name))
            if len(results) >= limit:
                break
        return self._settle(page, reason, results)


class GoogleProvider(BrowserProvider):
    """Google's own results page. Kept last: it challenges datacenter IPs."""

    name = "google"

    @staticmethod
    def unwrap(href: str) -> str:
        if href.startswith("/url?"):
            query = urllib.parse.parse_qs(urllib.parse.urlsplit(href).query)
            for key in ("q", "url"):
                if query.get(key):
                    return query[key][0]
            return ""
        return href

    def search(self, query: str, limit: int) -> list[SearchResult]:
        url = "https://www.google.com/search?q=" + urllib.parse.quote_plus(query)
        page, reason = self._open(url)
        results: list[SearchResult] = []
        seen: set[str] = set()
        for href, title in self.anchors(page, "#search a[href], #rso a[href]"):
            real = self.unwrap(href)
            if not real.startswith("http") or "google." in urllib.parse.urlsplit(real).netloc:
                continue
            if real in seen:
                continue
            seen.add(real)
            results.append(SearchResult(real, title, self.name))
            if len(results) >= limit:
                break
        return self._settle(page, reason, results)


# --------------------------------------------------------------------------
# the layer itself
# --------------------------------------------------------------------------
DEFAULT_ORDER = (
    "google-cse", "brave-api",      # API keys first: no challenge, published quota
    "startpage", "brave", "bing", "duckduckgo", "mojeek", "searxng",
    "yandex", "google",             # last: the two that challenge hardest
)
KNOWN_PROVIDERS = frozenset(DEFAULT_ORDER)


def build_providers(names, browser=None, searx_url=None, timeout=20,
                    env=None) -> list[SearchProvider]:
    env = os.environ if env is None else env
    factories = {
        "google-cse": lambda: GoogleCseProvider(env.get("GOOGLE_CSE_KEY"),
                                                env.get("GOOGLE_CSE_CX"), timeout),
        "brave-api": lambda: BraveApiProvider(env.get("BRAVE_API_KEY"), timeout),
        "startpage": lambda: StartpageProvider(browser, timeout),
        "brave": lambda: BraveProvider(browser, timeout),
        "bing": lambda: BingProvider(timeout),
        "duckduckgo": lambda: DuckDuckGoProvider(timeout),
        "mojeek": lambda: MojeekProvider(timeout),
        "searxng": lambda: SearxProvider(searx_url, timeout),
        "yandex": lambda: YandexProvider(browser, timeout),
        "google": lambda: GoogleProvider(browser, timeout),
    }
    providers: list[SearchProvider] = []
    for name in names:
        key = name.strip().lower()
        if not key:
            continue
        if key not in factories:
            raise ValueError(f"unknown provider {name!r} (known: {', '.join(sorted(factories))})")
        providers.append(factories[key]())
    return providers


@dataclass
class DorkOutcome:
    """What happened to one dork.

    status is "served" when a provider returned at least one result on the
    target, "empty" when a trusted provider answered and had nothing, "failed"
    when every provider refused or returned results off the target, and
    "skipped" when the query budget ran out before the dork was sent.
    """

    query: str
    provider: str = ""
    results: list = field(default_factory=list)
    dropped_operators: list = field(default_factory=list)
    tried: list = field(default_factory=list)
    status: str = "failed"

    @property
    def served(self) -> bool:
        return self.status == "served"

    @property
    def answered(self) -> bool:
        return self.status in ("served", "empty")

    @property
    def skipped(self) -> bool:
        return self.status == "skipped"


class SearchLayer:
    """Walk the providers until one answers, and remember why the others did not."""

    def __init__(self, providers, canary_domain: str = CANARY_DOMAIN,
                 fail_limit: int = 2, providers_per_dork: int = 3,
                 browser=None, max_queries: int = 0):
        self.providers = list(providers)
        self.canary_domain = canary_domain
        self.fail_limit = max(1, fail_limit)
        self.providers_per_dork = max(1, providers_per_dork)
        self.browser = browser
        self.max_queries = max(0, max_queries)
        self.queries = 0
        self.rotations = 0
        self.checked = False

    # -- pacing and budget -------------------------------------------------
    def budget_left(self) -> int | None:
        if not self.max_queries:
            return None
        return max(0, self.max_queries - self.queries)

    def _ask(self, provider, query: str, limit: int):
        """One provider query, paced, counted, and retried when the failure is transient.

        A challenge moves to another browser once. A 429, a 5xx or a timeout is
        retried once after a short backoff that honours Retry-After, because
        those are the failures that pass.
        """
        provider.pace()
        self.queries += 1
        transient_tries = 0
        while True:
            try:
                return provider.search(query, limit)
            except ProviderBlocked as exc:
                if (provider.kind == "browser" and self.browser is not None
                        and exc.reason == "blocked" and self.browser.rotate()):
                    self.rotations += 1
                    logging.warning(
                        "%s was challenged, rotating the browser to %s and retrying",
                        provider.name, self.browser.current,
                    )
                    provider.pace()
                    self.queries += 1
                    continue
                if exc.reason in ("unavailable", "rate-limited") and transient_tries < 1:
                    wait = min(exc.retry_after or 2.0 * (transient_tries + 1), 10.0)
                    logging.warning("%s is temporarily unavailable (%s), retrying in %.0fs",
                                    provider.name, exc, wait)
                    time.sleep(wait)
                    provider.pace()
                    self.queries += 1
                    transient_tries += 1
                    continue
                raise

    # -- provider health ---------------------------------------------------
    def self_check(self) -> list[dict]:
        """Ask every provider one operator query before trusting it with dorks."""
        report = []
        for provider in self.providers:
            if not provider.check_available():
                report.append(provider.state.as_report())
                continue
            query = f"site:{self.canary_domain}"
            try:
                results = self._ask(provider, query, 10)
            except ProviderBlocked as exc:
                provider.record_failure(query, exc.reason, str(exc), self.fail_limit)
                # Refused at the door: it will not serve a dork either.
                provider.disable(f"canary refused: {exc}")
                logging.warning("%s: canary refused (%s)", provider.name, exc)
                report.append(provider.state.as_report())
                continue
            except ProviderUnusable as exc:
                provider.record_failure(query, exc.reason, str(exc), self.fail_limit)
                provider.state.detail = f"canary unusable: {exc}"
                logging.warning("%s: canary unusable (%s)", provider.name, exc)
                report.append(provider.state.as_report())
                continue
            provider.record_success(query, len(results))
            if not results:
                # One empty answer is not proof of anything: the canary domain
                # may simply have nothing indexed. The provider stays in the
                # rotation, marked as inconclusive.
                provider._mark(HEALTH_INCONCLUSIVE,
                               "canary returned no results, so its operator support is unverified")
                logging.warning("%s: canary returned nothing, keeping it as inconclusive",
                                provider.name)
            else:
                honoured = [r for r in results if host_matches(r.url, self.canary_domain)]
                if not honoured:
                    provider.disable(
                        f"ignored site: on the canary (0 of {len(results)} results were on "
                        f"{self.canary_domain}), so its results cannot be trusted with dorks",
                    )
                    logging.warning(
                        "%s: ignoring operators, disabled for this scan", provider.name
                    )
                else:
                    provider._mark(HEALTH_CONFIRMED, "")
                    logging.info("%s: canary ok (%d/%d results in scope)",
                                 provider.name, len(honoured), len(results))
            report.append(provider.state.as_report())
        self.checked = True
        return report

    def ready(self) -> list[SearchProvider]:
        return [p for p in self.providers if p.usable]

    # -- the failover walk -------------------------------------------------
    def search(self, query: str, limit: int = 10,
               scope: str | None = None) -> DorkOutcome:
        """Ask the providers in order until one answers.

        scope is the target domain. When it is given, a provider that returns
        results but none on the target is treated as broken rather than
        empty: it is ignoring the site: operator, and its answer would look
        like a clean scan. That provider is recorded and the next one is tried.
        """
        if not self.checked:
            self.self_check()
        outcome = DorkOutcome(query=query)
        if self.max_queries and self.queries >= self.max_queries:
            # Skipped, not failed: the provider was never asked. Counting it as
            # a failure made a budget-capped scan look like a broken one.
            outcome.status = "skipped"
            outcome.tried.append({"provider": "-", "status": "budget",
                                  "detail": f"query budget of {self.max_queries} is spent"})
            logging.warning("Query budget of %d is spent, no more dorks will be sent",
                            self.max_queries)
            return outcome
        tried = 0
        for provider in self.ready():
            if tried >= self.providers_per_dork:
                break
            tried += 1
            local_query, dropped = translate(query, provider.operators)
            try:
                results = self._ask(provider, local_query, limit)
            except ProviderBlocked as exc:
                provider.record_failure(local_query, exc.reason, str(exc), self.fail_limit)
                outcome.tried.append({"provider": provider.name, "status": exc.reason,
                                      "detail": str(exc)})
                logging.warning("%s blocked this dork (%s), trying the next provider",
                                provider.name, exc)
                continue
            except ProviderUnusable as exc:
                provider.record_failure(local_query, exc.reason, str(exc), self.fail_limit)
                outcome.tried.append({"provider": provider.name, "status": exc.reason,
                                      "detail": str(exc)})
                logging.warning("%s could not be used (%s), trying the next provider",
                                provider.name, exc)
                continue

            if scope:
                in_scope = [r for r in results if host_matches(r.url, scope)]
                if results and not in_scope:
                    detail = f"returned {len(results)} results, none on {scope}"
                    provider.record_failure(local_query, "unusable", detail, self.fail_limit)
                    outcome.tried.append({"provider": provider.name,
                                          "status": "out-of-scope", "detail": detail})
                    logging.warning("%s ignored the operator (%s), trying the next provider",
                                    provider.name, detail)
                    continue
                results = in_scope

            provider.record_success(local_query, len(results))
            if not results:
                outcome.tried.append({"provider": provider.name, "status": "empty",
                                      "detail": "no results"})
                logging.info("%s answered this dork with no results", provider.name)
                if not outcome.answered:
                    outcome.provider = provider.name
                    outcome.status = "empty"
                continue

            outcome.provider = provider.name
            outcome.results = results
            outcome.dropped_operators = dropped
            outcome.status = "served"
            outcome.tried.append({"provider": provider.name, "status": "served",
                                  "detail": f"{len(results)} results on {scope or 'any host'}"})
            if dropped:
                logging.info("%s does not honour %s, the dork was widened",
                             provider.name, ", ".join(dropped))
            return outcome
        return outcome

    # -- reporting ---------------------------------------------------------
    def report(self) -> list[dict]:
        return [p.state.as_report() for p in self.providers]

