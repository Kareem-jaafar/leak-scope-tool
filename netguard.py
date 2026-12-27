#!/usr/bin/env python3
"""Egress guard: the one place every outbound request is checked.

LeakScope reads pages it did not write, so the URL of the next request is
often chosen by somebody else: a search result, a redirect, a link inside a
page, a row in an archive listing. Without a check here, a link can walk the
scanner onto a host it was never meant to touch - the loopback interface, a
cloud metadata service, a machine on the internal network.

Two rules, applied before a connection is opened and again at every redirect
hop, because a check after the redirect is not protection: the connection has
already happened by then.

1. Scheme and shape. http and https only, a real host, no credentials in the
   URL.
2. Destination. Every address the host resolves to must be public. Loopback,
   private, link-local, reserved, multicast, unspecified and carrier-grade NAT
   ranges are refused. ``--allow-private`` turns this off for an engagement
   that is meant to cover internal assets.

The same policy is installed into the browser as a route guard, so a page
cannot make the scanner fetch an internal resource through an image, a font or
an XHR.
"""
from __future__ import annotations

import ipaddress
import logging
import re
import socket
import time
import urllib.parse
from dataclasses import dataclass

try:
    import requests
except ImportError:  # the caller degrades; the browser path still runs
    requests = None

ALLOWED_SCHEMES = ("http", "https")
REDIRECT_CODES = (301, 302, 303, 307, 308)
MAX_REDIRECTS = 5
DNS_TTL = 300.0

# Hosts are looked up once every few minutes: a page loads dozens of
# subresources and resolving each one again would cost more than it protects.
_DNS_CACHE: dict[str, tuple[float, tuple[str, ...]]] = {}


class UnsafeURL(Exception):
    """The URL must not be requested. The message says why."""


@dataclass
class FetchResult:
    """A response that was read through the guard."""

    url: str
    status: int
    headers: dict
    body: bytes
    truncated: bool = False

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace")

    @property
    def content_type(self) -> str:
        return (self.headers.get("content-type") or "").split(";")[0].strip().lower()


def is_blocked_ip(value: str) -> bool:
    """True when this address is not public unicast.

    ``is_global`` is the whole test: it is false for loopback, private,
    link-local, reserved, multicast, unspecified, the documentation ranges and
    carrier-grade NAT, for IPv4 and IPv6 alike, including IPv4-mapped IPv6.
    Anything that is not an address at all counts as blocked.
    """
    try:
        address = ipaddress.ip_address((value or "").split("%")[0])
    except ValueError:
        return True
    return not address.is_global


def normalize_host(host: str) -> str:
    """Lowercase, strip the trailing dot, and convert an IDN to punycode."""
    host = (host or "").strip()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    host = host.rstrip(".").lower()
    if not host:
        return ""
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    try:
        return host.encode("idna").decode("ascii")
    except UnicodeError:
        return ""


HOST_LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")


def valid_host(host: str) -> bool:
    """True when the host is an address or a syntactically valid DNS name."""
    if not host or len(host) > 253:
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    return all(HOST_LABEL.match(label) for label in host.split("."))


def valid_base_url(url: str) -> bool:
    """True for an http(s) base URL with a usable host and no credentials."""
    parts = urllib.parse.urlsplit((url or "").strip())
    if (parts.scheme or "").lower() not in ALLOWED_SCHEMES:
        return False
    if parts.username or parts.password:
        return False
    return valid_host(normalize_host(parts.hostname or ""))


def resolve_host(host: str, ttl: float = DNS_TTL) -> tuple[str, ...]:
    """Every address the host resolves to, cached for a few minutes."""
    now = time.monotonic()
    cached = _DNS_CACHE.get(host)
    if cached and now - cached[0] < ttl:
        return cached[1]
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError as exc:
        logging.debug("Could not resolve %s: %s", host, exc)
        return ()
    addresses = tuple(dict.fromkeys(info[4][0] for info in infos))
    _DNS_CACHE[host] = (now, addresses)
    return addresses


def clear_cache() -> None:
    _DNS_CACHE.clear()


@dataclass
class Policy:
    """What may be requested, and how much of it may be read."""

    allow_private: bool = False
    resolve_dns: bool = True
    max_redirects: int = MAX_REDIRECTS

    def check(self, url: str, scope: str | None = None) -> str:
        """Return the normalised URL, or raise UnsafeURL with the reason."""
        parts = urllib.parse.urlsplit((url or "").strip())
        scheme = (parts.scheme or "").lower()
        if scheme not in ALLOWED_SCHEMES:
            raise UnsafeURL(f"scheme {scheme or 'none'!r} is not http or https")
        if parts.username or parts.password:
            raise UnsafeURL("URL carries credentials")
        host = normalize_host(parts.hostname or "")
        if not host:
            raise UnsafeURL("URL has no usable host")
        if scope:
            scope_host = normalize_host(scope)
            if scope_host and not (host == scope_host or host.endswith("." + scope_host)):
                raise UnsafeURL(f"{host} is outside the scan scope {scope_host}")
        if not self.allow_private:
            self._check_destination(host)
        netloc = host
        if parts.port:
            netloc = f"{host}:{parts.port}"
        return urllib.parse.urlunsplit((scheme, netloc, parts.path or "/",
                                        parts.query, parts.fragment))

    def _check_destination(self, host: str) -> None:
        try:
            ipaddress.ip_address(host)
            literal = True
        except ValueError:
            literal = False
        if literal:
            if is_blocked_ip(host):
                raise UnsafeURL(f"{host} is not a public address")
            return
        if not self.resolve_dns:
            return
        addresses = resolve_host(host)
        if not addresses:
            raise UnsafeURL(f"{host} does not resolve")
        blocked = [address for address in addresses if is_blocked_ip(address)]
        if blocked:
            raise UnsafeURL(f"{host} resolves to {', '.join(blocked)}, which is not public")

    # -- requests ---------------------------------------------------------
    def get(self, url: str, *, timeout: float = 20.0, max_bytes: int = 2_000_000,
            headers: dict | None = None, scope: str | None = None) -> FetchResult:
        """GET through the guard, following redirects one checked hop at a time.

        The response is closed on every path, including the redirect hops and
        any exception, and the body never exceeds max_bytes in memory.
        """
        if requests is None:
            raise UnsafeURL("requests is not installed")
        current = self.check(url, scope)
        for _hop in range(self.max_redirects + 1):
            response = requests.get(current, timeout=timeout, headers=headers or {},
                                    allow_redirects=False, stream=True)
            try:
                location = (response.headers.get("location")
                            if response.status_code in REDIRECT_CODES else None)
                if location:
                    # Checked before the next connection is opened, so a
                    # redirect to an internal host never gets a request.
                    current = self.check(urllib.parse.urljoin(current, location), scope)
                    continue
                return self._read(response, current, max_bytes)
            finally:
                response.close()
        raise UnsafeURL(f"more than {self.max_redirects} redirects")

    def _read(self, response, url: str, max_bytes: int) -> FetchResult:
        chunks: list[bytes] = []
        total = 0
        truncated = False
        for chunk in response.iter_content(65536):
            if not chunk:
                continue
            remaining = max_bytes - total
            if len(chunk) > remaining:
                chunks.append(chunk[:remaining])
                total = max_bytes
                truncated = True
                break
            chunks.append(chunk)
            total += len(chunk)
        if truncated:
            logging.info("Read cap of %d bytes reached for %s", max_bytes, url)
        return FetchResult(url=url, status=response.status_code,
                           headers=dict(response.headers), body=b"".join(chunks),
                           truncated=truncated)


DEFAULT_POLICY = Policy()


def configure(allow_private: bool = False, resolve_dns: bool = True) -> Policy:
    """Set the process-wide policy the convenience functions use."""
    global DEFAULT_POLICY
    DEFAULT_POLICY = Policy(allow_private=allow_private, resolve_dns=resolve_dns)
    return DEFAULT_POLICY


def check_url(url: str, scope: str | None = None) -> str:
    return DEFAULT_POLICY.check(url, scope)


def fetch(url: str, **kwargs) -> FetchResult:
    return DEFAULT_POLICY.get(url, **kwargs)


# -- the browser ----------------------------------------------------------
def browser_guard(policy: Policy | None = None):
    """Build a Playwright route installer that enforces the same policy.

    Subresources are allowed to leave the target (a page legitimately loads its
    CDN), but they may never reach a non-public address. Navigation itself is
    checked separately by the caller, against the scan scope.
    """
    active = policy or DEFAULT_POLICY

    def install(context) -> None:
        def handler(route) -> None:
            request_url = route.request.url
            scheme = (urllib.parse.urlsplit(request_url).scheme or "").lower()
            if scheme not in ALLOWED_SCHEMES:
                # data:, blob:, about: and friends never leave the browser.
                route.continue_()
                return
            try:
                active.check(request_url)
            except UnsafeURL as exc:
                logging.warning("Blocked a browser request to %s: %s",
                                request_url[:160], exc)
                route.abort()
                return
            route.continue_()

        context.route("**/*", handler)

    return install
