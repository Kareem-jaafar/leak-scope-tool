#!/usr/bin/env python3
"""Static reading of the JavaScript a page loads. Nothing is executed.

A modern site ships its configuration in JavaScript: API endpoints, bucket
names, project ids, and sometimes a key nobody meant to publish. This module
pulls that out of the text and keeps three things apart, because mixing them is
how a scanner becomes noise:

- **endpoints**: URLs and paths the script talks to. They are routes, not
  findings. A public API endpoint is not a vulnerability.
- **public configuration**: values that are meant to be in the browser - a
  Firebase project id, a region, a public bucket, an auth domain.
- **review**: configuration whose *name* says it should not be public (secret,
  token, private key, webhook, client secret). It is worth a human look, and it
  is still not proof of a leak, so it never becomes a finding on its own.

Confirmed secrets are found by the rule engine in recon-leaks.py, which reads
the same text. This module adds context, it does not duplicate detection.
"""
from __future__ import annotations

import re
import urllib.parse

MAX_ENDPOINTS = 60
MAX_CONFIG_ITEMS = 40
MAX_VALUE_CHARS = 80

# http(s) URLs, protocol-relative URLs, and root-relative paths. The lookbehind
# keeps "https://" from also being read as a relative path.
ENDPOINT_RE = re.compile(
    r"""(?P<url>https?://[^\s"'`<>\\)]{4,200})"""
    r"""|(?<![:\w])(?P<proto>//[a-z0-9.-]+\.[a-z]{2,}(?:/[^\s"'`<>\\)]*)?)"""
    r"""|(?P<path>/(?:api|v\d+|graphql|rest|auth|oauth|admin|internal)[^\s"'`<>\\)]{0,120})""",
    re.I,
)

# key: value in an object literal, or KEY = value in a script. The value may be
# quoted or bare; a bare value stops at a comma, a brace or whitespace.
CONFIG_RE = re.compile(
    r"""(?P<key>[A-Za-z_$][\w$.-]{1,60})\s*[:=]\s*"""
    r"""(?P<value>"[^"\n]{0,300}"|'[^'\n]{0,300}'|[^\s,;}\)]{1,300})"""
)

PUBLIC_KEYS = {
    "apikey", "api_key", "authdomain", "auth_domain", "projectid", "project_id",
    "storagebucket", "storage_bucket", "messagingSenderId".lower(), "region",
    "bucket", "cdn", "cdnurl", "baseurl", "base_url", "apiurl", "api_url",
    "endpoint", "publicurl", "public_url", "clientid", "client_id",
    "measurementid", "appid", "app_id", "tenant", "environment", "env",
    "version", "buildversion", "locale", "timeout", "retries",
}

# Names that say "this should not be in a browser bundle".
REVIEW_KEYS = {
    "secret", "clientsecret", "client_secret", "secretkey", "secret_key",
    "privatekey", "private_key", "accesstoken", "access_token",
    "refreshtoken", "refresh_token", "authtoken", "auth_token", "token",
    "password", "passwd", "pwd", "apisecret", "api_secret", "webhook",
    "webhooksecret", "signingkey", "signing_key", "encryptionkey",
    "encryption_key", "credential", "credentials", "sessionkey", "session_key",
    "accesskey", "access_key", "secretaccesskey", "bearer",
}


def _clean_value(raw: str) -> str:
    value = raw.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        value = value[1:-1]
    return value


# Exact values that mean "no value". They are compared whole: a substring test
# for "1" would throw away "eu-west-1".
PLACEHOLDER_EXACT = ("null", "undefined", "true", "false", "none", "0", "1", "''", '""')
PLACEHOLDER_MARKERS = ("${", "{{", "%s", "your-", "your_", "example", "changeme", "xxx")


def _looks_placeholder(value: str) -> bool:
    lowered = value.lower()
    if len(value) < 3:
        return True
    if lowered in PLACEHOLDER_EXACT:
        return True
    # A URL is a value, not a placeholder: "https://api.example.com" contains
    # "example" and is still the real endpoint.
    if "://" in value or value.startswith("//"):
        return False
    return any(marker in lowered for marker in PLACEHOLDER_MARKERS)


def _mask(value: str) -> str:
    """Keep enough to recognise a value, never enough to use it."""
    if len(value) <= 8:
        return value[:1] + "*" * max(len(value) - 1, 1)
    return value[:4] + "*" * min(len(value) - 8, 20) + value[-4:]


def endpoints(text: str, limit: int = MAX_ENDPOINTS) -> list[str]:
    """URLs and API-looking paths the script refers to, normalised and unique."""
    found: list[str] = []
    seen: set[str] = set()
    for match in ENDPOINT_RE.finditer(text or ""):
        raw = match.group("url") or match.group("proto") or match.group("path") or ""
        if not raw:
            continue
        if raw.startswith("//"):
            raw = "https:" + raw
        if raw.startswith("/"):
            candidate = raw
        else:
            parts = urllib.parse.urlsplit(raw)
            if parts.scheme not in ("http", "https") or not parts.hostname:
                continue
            candidate = urllib.parse.urlunsplit(
                (parts.scheme, parts.netloc, parts.path or "/", parts.query, ""))
        if candidate in seen:
            continue
        seen.add(candidate)
        found.append(candidate)
        if len(found) >= limit:
            break
    return found


def config(text: str) -> tuple[dict, dict]:
    """Split interesting key/value pairs into public configuration and review.

    Returns (public, review). Values in both are masked: this is context for a
    report, not a credential dump.
    """
    public: dict[str, str] = {}
    review: dict[str, str] = {}
    for match in CONFIG_RE.finditer(text or ""):
        key = match.group("key").strip()
        value = _clean_value(match.group("value"))
        if not value or _looks_placeholder(value):
            continue
        lowered = key.lower().replace("-", "_")
        compact = lowered.replace("_", "")
        if compact in REVIEW_KEYS or lowered in REVIEW_KEYS:
            bucket = review
        elif compact in PUBLIC_KEYS or lowered in PUBLIC_KEYS:
            bucket = public
        else:
            continue
        if len(bucket) >= MAX_CONFIG_ITEMS:
            continue
        bucket.setdefault(key, _mask(value[:MAX_VALUE_CHARS]))
    return public, review


def extract(text: str) -> dict:
    """Everything this module reports about one script."""
    public, review = config(text)
    return {
        "endpoints": endpoints(text),
        "public_config": public,
        "review": review,
    }


def merge(into: dict, new: dict, limit: int = MAX_ENDPOINTS) -> dict:
    """Add one script's findings to the scan-wide picture, without duplicates."""
    into.setdefault("endpoints", [])
    into.setdefault("public_config", {})
    into.setdefault("review", {})
    for endpoint in new.get("endpoints", []):
        if endpoint not in into["endpoints"] and len(into["endpoints"]) < limit:
            into["endpoints"].append(endpoint)
    for name, value in (new.get("public_config") or {}).items():
        into["public_config"].setdefault(name, value)
    for name, value in (new.get("review") or {}).items():
        into["review"].setdefault(name, value)
    return into
