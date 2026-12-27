#!/usr/bin/env python3
"""LeakScope - passive OSINT leak detection over public search results.

Reads only what a search engine already indexed. No exploitation, no brute
force, no auth bypass, no crawling of targets you were not given.

Usage:
    python3 recon-leaks.py example.com
    python3 recon-leaks.py example.com --output report.json
    GITHUB_TOKEN=... python3 recon-leaks.py example.com

Exit codes:
    0  scan finished, no findings
    1  scan finished, findings found
    2  bad usage or bad configuration
    3  runtime failure, or SCAN INCOMPLETE: every search provider failed
"""
from __future__ import annotations

import argparse
import fnmatch
import hashlib
import html
import json
import logging
import math
import os
import random
import re
import sys
import time
import urllib.parse
from datetime import datetime, timezone

from dorks import CATEGORIES, GITHUB_PATTERNS, dorks_for, selected_categories
from sources import crtsh_subdomains, interesting, is_binary_file, wayback_entries, wayback_fetch
from report import markdown_report
from search_layer import (
    BROWSER_ORDER,
    CANARY_DOMAIN,
    DEFAULT_ORDER,
    KNOWN_PROVIDERS,
    BrowserPool,
    SearchLayer,
    build_providers,
    host_matches,
)

try:
    import requests
except ImportError:  # streamed reads and the API sources need it
    requests = None

try:
    from playwright.sync_api import TimeoutError as PlaywrightTimeoutError
    from playwright.sync_api import sync_playwright

    PLAYWRIGHT_AVAILABLE = True
except ImportError:  # the tool still explains itself instead of crashing
    PlaywrightTimeoutError = TimeoutError
    sync_playwright = None
    PLAYWRIGHT_AVAILABLE = False

VERSION = "2.4"
TOOL_NAME = "LeakScope"
LOG_FILE = "leakscope.log"

C = {
    "CRITICAL": "\033[95m",
    "HIGH": "\033[91m",
    "MEDIUM": "\033[93m",
    "LOW": "\033[92m",
    "INFO": "\033[94m",
    "RESET": "\033[0m",
    "BOLD": "\033[1m",
}

# Detection rules.
#
# Each rule carries its own gate. That is the fix for the old bug where one
# entropy test was applied to every rule: the entropy of the *marker* text
# ("RSA", "postgres", "password") is always low, so three rules could never
# fire. Now the gate runs on the secret itself, and each rule picks the gate
# that fits the kind of secret it looks for:
#
#   gate "entropy" - the secret is random material (keys), so low entropy
#                    means it is a placeholder or an example, not a key.
#   gate "shape"   - the secret is a chosen string (password, URL with
#                    credentials), so the regex shape plus the placeholder
#                    filter is the right test. Entropy is meaningless there.
#
# "secret" is a named group: the value that gets stored, gated and reported.
RULES = [
    {
        "name": "Private Key",
        "risk": "CRITICAL",
        "regex": (
            r"-----BEGIN (?:RSA |OPENSSH |EC |DSA |PGP )?PRIVATE KEY(?: BLOCK)?-----"
            r"(?P<secret>[\s\S]{64,8192}?)"
            r"-----END (?:RSA |OPENSSH |EC |DSA |PGP )?PRIVATE KEY(?: BLOCK)?-----"
        ),
        "gate": "entropy",
        "min_entropy": 4.0,
        "min_len": 64,
    },
    {
        "name": "AWS Access Key",
        "risk": "HIGH",
        "regex": r"\bAKIA[0-9A-Z]{16}\b",
        "gate": "entropy",
        "min_entropy": 3.5,
        "min_len": 20,
    },
    {
        "name": "Database URL",
        "risk": "CRITICAL",
        # A database URL is only a leak when it carries credentials.
        "regex": (
            r"\b(?:mysql|postgres(?:ql)?|mongodb(?:\+srv)?|redis)://"
            r"(?P<secret>[^\s\"'<>@/]{3,}:[^\s\"'<>@/]{3,})"
            r"@[^\s\"'<>]{4,}"
        ),
        "gate": "shape",
        "min_len": 7,
    },
    {
        "name": "Generic Password",
        "risk": "MEDIUM",
        # Case-insensitive and without a leading \b, so DB_PASSWORD,
        # dbPassword, "password": "..." and PASSWORD= are all caught. The
        # quote is optional and excluded from the value.
        "regex": (
            r"(?i)(?:password|passwd|pwd)[\"']?\s*[:=]\s*[\"']?"
            r"(?P<secret>[^\s\"'<>,;)]{6,})"
        ),
        "gate": "shape",
        "min_len": 6,
    },
    {
        "name": "Firebase API Key",
        "risk": "HIGH",
        "regex": r"\bAIza[0-9A-Za-z_\-]{35}\b",
        "gate": "entropy",
        "min_entropy": 3.5,
        "min_len": 39,
    },
    {
        # Stripe live secret key: sk_live_ then at least 24 alphanumerics.
        "name": "Stripe Secret Key",
        "risk": "CRITICAL",
        "regex": r"\bsk_live_[0-9a-zA-Z]{24,}\b",
        "gate": "entropy",
        "min_entropy": 3.5,
        "min_len": 32,
    },
    {
        # Slack token: xoxb/xoxp/xoxa/xoxr/xoxs followed by the token body.
        "name": "Slack Token",
        "risk": "HIGH",
        "regex": r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b",
        "gate": "entropy",
        "min_entropy": 3.0,
        "min_len": 15,
    },
    {
        # GitHub token: gh + p/o/u/s/r + _ + 36 alphanumerics.
        "name": "GitHub Token",
        "risk": "HIGH",
        "regex": r"\bgh[pousr]_[A-Za-z0-9]{36}\b",
        "gate": "entropy",
        "min_entropy": 3.5,
        "min_len": 40,
    },
    {
        # The secret half of an AWS key pair: 40 characters of base64 material,
        # named by the key it is assigned to.
        "name": "AWS Secret Key",
        "risk": "CRITICAL",
        "regex": (
            r"(?i)aws_?secret_?access_?key[\"']?\s*[:=]\s*[\"']?"
            r"(?P<secret>[A-Za-z0-9/+=]{40})"
        ),
        "gate": "entropy",
        "min_entropy": 3.5,
        "min_len": 40,
    },
]

# Values that mean "this is a placeholder, not a secret".
PLACEHOLDERS = (
    "example", "changeme", "change_me", "change-me", "your_", "your-",
    "xxx", "dummy", "placeholder", "redacted", "sample", "test_",
    "todo", "fixme", "replace_me", "replace-me", "insert_", "notreal",
    "secret_here", "password_here", "passwordhere",
)

# Values published in documentation, tutorials and vendor examples. A scanner
# that reports these is noise, and noise is what makes people stop reading.
KNOWN_EXAMPLES = {
    "AKIAIOSFODNN7EXAMPLE",
    "AKIAI44QH8DHBEXAMPLE",
    "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
    # Google's own published example key, assembled from parts so that a
    # secret scanner does not flag the source file of a secret scanner.
    "AIza" + "SyDdI0hCZtE6vySjMm" + "-WEfRq3CPzqKqqsHI",
    "AIza" + "SyEXAMPLEEXAMPLEEXAMPLE" + "EXAMPLE12345",
    "changeme",
    "change_me",
    "password",
    "passw0rd",
    "test123",
    "your_key_here",
    "yourkeyhere",
    "secret",
    "admin",
    "root",
    "123456",
    "xxxxxx",
}

# Phrases that mark text as explaining a leak rather than containing one.
DOC_PHRASES = (
    "for example", "e.g.", "tutorial", "documentation", "how to", "in this guide",
    "sample config", "dummy", "placeholder", "replace with", "walkthrough",
    "step 1", "walk through", "as an example",
)
DOC_PATH_HINTS = ("/docs/", "/doc/", "/blog/", "/help/", "/tutorial", "/guide",
                  "/wiki/", "/support/", "/faq/")

# Property names that show up on the right of a "=" in code, never as a
# password. Only used for unquoted values.
CODE_IDENTIFIERS = {
    "value", "values", "val", "length", "text", "name", "input", "data", "params",
    "config", "options", "env", "process", "result", "row", "item", "obj", "str",
    "string", "user", "username", "userinput", "this", "self", "null", "undefined",
    "true", "false", "none", "default", "placeholder", "password", "passwd",
    "form", "document", "window", "elements", "fields", "dataset", "target",
}

# this.form.password.value and friends: a dotted chain of property names.
CODE_CHAIN = re.compile(
    r"[A-Za-z_$][\w$]*(?:\[[^\]]*\])?(?:\.[A-Za-z_$][\w$]*(?:\[[^\]]*\])?)+"
)


def is_code_chain(value: str) -> bool:
    """True when the value is member access, not a secret.

    Handles indexers too: document.forms[0].value is a chain, not a password.
    """
    if not CODE_CHAIN.fullmatch(value):
        return False
    parts = re.split(r"\.", re.sub(r"\[[^\]]*\]", "", value))
    return any(part.lower() in CODE_IDENTIFIERS for part in parts)

BLACKLIST_EXTENSIONS = (
    ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".woff", ".woff2", ".ico",
)

MAX_CONTEXT_CHARS = 80
MAX_VALUE_CHARS = 400


# --------------------------------------------------------------------------
# logging and small helpers
# --------------------------------------------------------------------------
def setup_logging(verbose: bool) -> None:
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s | %(levelname)s | %(message)s",
        handlers=[
            logging.FileHandler(LOG_FILE, encoding="utf-8"),
            logging.StreamHandler(sys.stdout),
        ],
    )


def shannon_entropy(data: str) -> float:
    if not data:
        return 0.0
    freq: dict[str, int] = {}
    for c in data:
        freq[c] = freq.get(c, 0) + 1
    length = len(data)
    entropy = 0.0
    for count in freq.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


def high_entropy_string(s: str, threshold: float = 4.0) -> bool:
    return shannon_entropy(s) >= threshold


def mask(value: str) -> str:
    """Show enough to recognise a finding, not enough to use it."""
    if len(value) <= 8:
        return value[:2] + "*" * (len(value) - 2)
    keep_head = 4
    keep_tail = 4
    stars = min(len(value) - keep_head - keep_tail, 24)
    return value[:keep_head] + "*" * stars + value[-keep_tail:]


def structural_ok(name: str, value: str, full: str = "") -> tuple[bool, str]:
    """Is this value capable of being the secret the rule says it is?

    A rule that fires on a shape but never checks the shape is a false
    positive generator. Each check below is the real constraint of the secret.
    """
    if value.strip().upper() in KNOWN_EXAMPLES or value.strip() in KNOWN_EXAMPLES:
        return False, "known example value"
    if name == "AWS Access Key":
        if not re.fullmatch(r"AKIA[0-9A-Z]{16}", value):
            return False, "not 20 characters in the AKIA shape"
    elif name == "Firebase API Key":
        if not re.fullmatch(r"AIza[0-9A-Za-z_\-]{35}", value):
            return False, "not 39 characters in the AIza shape"
    elif name == "Private Key":
        body = re.sub(r"-----[^-]+-----", "", value).strip()
        compact = re.sub(r"\s+", "", body)
        if len(compact) < 64:
            return False, "key body is too short to be a key"
        if sum(c.isalnum() or c in "+/=" for c in compact) / max(len(compact), 1) < 0.9:
            return False, "key body is not base64 material"
    elif name == "Database URL":
        try:
            parts = urllib.parse.urlsplit(full or value)
        except ValueError:
            return False, "connection string does not parse"
        if not parts.hostname or not parts.username or not parts.password:
            return False, "connection string has no username and password"
    elif name == "Generic Password":
        if len(value) < 6:
            return False, "password is too short to be one"
        if "://" in value or value.startswith("$"):
            return False, "value is a URL or a variable"
        if value.isdigit():
            return False, "value is only digits"
        # this.form.password = userInput is code, not a credential. Only an
        # unquoted bare identifier that is a known property name is dropped;
        # DB_PASSWORD=hunter2Secret stays a finding.
        unquoted = '"' not in full and "'" not in full
        if unquoted and is_code_chain(value):
            return False, "looks like member access, not a password"
        if (unquoted and re.fullmatch(r"[A-Za-z_$][\w$.]*", value)
                and value.lower() in CODE_IDENTIFIERS):
            return False, "looks like a code reference, not a password"
    elif name == "Stripe Secret Key":
        if not re.fullmatch(r"sk_live_[0-9a-zA-Z]{24,}", value):
            return False, "not a Stripe live key shape"
    elif name == "Slack Token":
        if not re.fullmatch(r"xox[baprs]-[0-9A-Za-z-]{10,}", value):
            return False, "not a Slack token shape"
    elif name == "GitHub Token":
        if not re.fullmatch(r"gh[pousr]_[A-Za-z0-9]{36}", value):
            return False, "not a GitHub token shape"
    elif name == "AWS Secret Key":
        if not re.fullmatch(r"[A-Za-z0-9/+=]{40}", value):
            return False, "not 40 characters of AWS secret material"
    return True, ""


def is_code_reference(text: str, end: int) -> bool:
    """True when the match is a member access such as password.value."""
    return text[end:end + 1] == "."


def documentation_context(text: str, start: int, end: int, window: int = 160) -> bool:
    """True when the sentence carrying the match is explaining it.

    Only the text just before the match counts, and only when it is close: a
    documentation page that also carries a real leak must still report it, so
    this lowers confidence and never drops the finding.
    """
    before = text[max(0, start - window):start].lower()
    return any(phrase in before for phrase in DOC_PHRASES)


def documentation_page(text: str, url: str) -> bool:
    """True when the page as a whole reads like documentation."""
    lowered = text.lower()
    markers = sum(1 for phrase in DOC_PHRASES if phrase in lowered)
    path = urllib.parse.urlsplit(url).path.lower()
    return markers >= 2 or any(hint in path for hint in DOC_PATH_HINTS)


def confidence_for(name: str, value: str, url: str, page_is_docs: bool) -> str:
    """How sure are we that this is a live secret rather than a mention."""
    level = 2                                  # 2 HIGH, 1 MEDIUM, 0 LOW
    if name in ("Private Key", "AWS Access Key", "Firebase API Key", "Database URL"):
        level = 2
    elif name == "Generic Password":
        level = 1
        if high_entropy_string(value, 3.2) and len(value) >= 12:
            level = 2
    if len(value) < 10 and level > 0:
        level -= 1
    if page_is_docs and level > 0:
        level -= 1
    return ("LOW", "MEDIUM", "HIGH")[level]


def looks_like_placeholder(value: str) -> bool:
    lowered = value.lower()
    if any(marker in lowered for marker in PLACEHOLDERS):
        return True
    # $VAR, ${VAR}, {{ var }}, %s and friends are templates, not secrets.
    if any(token in value for token in ("${", "{{", "%s", "$(", "<%")):
        return True
    # A value that is one repeated character is filler.
    if len(set(value)) <= 2:
        return True
    return False


def safe_filename(target: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", target).strip("._-")
    return (cleaned or "target")[:60]


def blacklisted_url(url: str) -> bool:
    path = urllib.parse.urlsplit(url).path.lower()
    return path.endswith(BLACKLIST_EXTENSIONS)


def context_snippet(text: str, start: int, end: int) -> str:
    """Text around a match with the secret itself elided, never quoted."""
    before = re.sub(r"\s+", " ", text[max(0, start - MAX_CONTEXT_CHARS):start]).strip()
    after = re.sub(r"\s+", " ", text[end:end + MAX_CONTEXT_CHARS]).strip()
    head = ("..." if start > MAX_CONTEXT_CHARS else "") + before
    tail = after + ("..." if end + MAX_CONTEXT_CHARS < len(text) else "")
    return f"{head} <<VALUE>> {tail}".strip()


# --------------------------------------------------------------------------
# detection
# --------------------------------------------------------------------------
def rule_matches(rule: dict, text: str):
    """Yield (value, start, end) for one rule, gated the way that rule asks."""
    for match in re.finditer(rule["regex"], text):
        value = match.groupdict().get("secret") or match.group(0)
        if len(value) < rule.get("min_len", 1):
            continue
        if looks_like_placeholder(value):
            continue
        if rule["gate"] == "entropy":
            if not high_entropy_string(value, rule["min_entropy"]):
                continue
        if rule["name"] == "Generic Password" and is_code_reference(text, match.end()):
            continue
        ok, reason = structural_ok(rule["name"], value.strip(), match.group(0))
        if not ok:
            logging.debug("Dropped %s (%s): %s", rule["name"], reason, mask(value.strip()))
            continue
        yield value.strip(), match.start(), match.end()


def scan_text(text: str, url: str, redact: bool = False,
              seen_secrets: set | None = None) -> list[dict]:
    """Run the rule set over one page's HTML. Pure function: no network.

    seen_secrets carries fingerprints across pages, so the same secret found on
    two pages, or through two providers, is reported once, from the first page
    that carried it.
    """
    findings: list[dict] = []
    seen: set[tuple[str, str]] = set()
    page_is_docs = documentation_page(text, url)
    for rule in RULES:
        for value, start, end in rule_matches(rule, text):
            key = (rule["name"], value)
            if key in seen:
                continue
            seen.add(key)
            explained = documentation_context(text, start, end)
            if explained:
                logging.debug("%s on %s sits in an explaining sentence; lowering confidence",
                              rule["name"], url)
            fingerprint = hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:16]
            if seen_secrets is not None:
                if fingerprint in seen_secrets:
                    logging.info("Duplicate secret on %s skipped (first seen earlier)", url)
                    continue
                seen_secrets.add(fingerprint)
            stored = value if len(value) <= MAX_VALUE_CHARS else value[:MAX_VALUE_CHARS] + "...[truncated]"
            findings.append(
                {
                    "url": url,
                    "type": rule["name"],
                    "risk": rule["risk"],
                    "source": "Page Source Analysis",
                    "value": mask(stored) if redact else stored,
                    "context": context_snippet(text, start, end),
                    "confidence": confidence_for(rule["name"], value, url,
                                                 page_is_docs or explained),
                    "fingerprint": fingerprint,
                }
            )
    return findings


DOWNLOAD_EXTENSIONS = (
    ".sql", ".key", ".pem", ".env", ".bak", ".backup", ".log", ".txt", ".json",
    ".yml", ".yaml", ".ini", ".config", ".conf", ".properties", ".xml", ".csv",
    ".p12", ".pfx", ".ppk", ".jks", ".sqlite", ".db", ".old",
)


def host_in_scope(host: str, scope: str) -> bool:
    """True when host is the scope itself or a subdomain of it.

    An empty scope means nothing to enforce. ".example.com" and not
    "example.com": evil-example.com is a different domain that happens to end
    with the same letters.
    """
    host = (host or "").lower().strip(".")
    scope = (scope or "").lower().strip(".")
    if not host or not scope:
        return True
    return host == scope or host.endswith("." + scope)


def fetch_text(url: str, max_bytes: int = 2_000_000, timeout: int = 25,
               stay_on: str = "") -> str:
    """Download a file the browser cannot render, with a hard byte cap.

    page.goto throws when a URL starts a download, which is why .sql and .key
    files used to be skipped entirely. This is the path that reads them.
    """
    if requests is None:
        logging.info("requests is not installed, cannot read %s", url)
        return ""
    try:
        response = requests.get(
            url, timeout=timeout, stream=True, allow_redirects=True,
            headers={"User-Agent": "Mozilla/5.0 (compatible; LeakScope/2.4)"},
        )
    except Exception as exc:                                  # noqa: BLE001
        logging.warning("Download failed %s | %s", url, exc)
        return ""
    if response.status_code >= 400:
        logging.info("Download %s returned %s", url, response.status_code)
        return ""
    # A redirect is not permission to leave the target.
    if stay_on:
        final_host = urllib.parse.urlsplit(response.url).hostname or ""
        if not host_in_scope(final_host, stay_on):
            logging.warning("Refusing %s: it redirected off the target to %s",
                            url, final_host or "an unknown host")
            response.close()
            return ""
    # Servers serve .env, .key and .sql as application/octet-stream all the
    # time, so the content type is not a reason to skip. The bytes are.
    ctype = (response.headers.get("content-type") or "").lower()
    if any(x in ctype for x in ("image/", "video/", "audio/", "font/",
                                "application/zip", "application/pdf",
                                "application/x-7z", "application/gzip")):
        logging.info("Skipping %s: content-type %s", url, ctype)
        return ""
    chunks: list[bytes] = []
    total = 0
    try:
        for chunk in response.iter_content(65536):
            total += len(chunk)
            if total > max_bytes:
                logging.info("Skipping %s: over the %d byte cap", url, max_bytes)
                break
            chunks.append(chunk)
    finally:
        response.close()
    raw = b"".join(chunks)
    if not raw:
        return ""
    # A NUL byte in the first 4 KB means a binary file, whatever it is called.
    if b"\x00" in raw[:4096]:
        logging.info("Skipping %s: the body is binary", url)
        return ""
    return raw.decode("utf-8", "replace")


def looks_like_download(url: str) -> bool:
    return urllib.parse.urlsplit(url).path.lower().endswith(DOWNLOAD_EXTENSIONS)


def script_urls(page, url: str, limit: int) -> list[str]:
    """The JavaScript files this page loads from the same host."""
    if limit <= 0:
        return []
    host = urllib.parse.urlsplit(url).hostname or ""
    found: list[str] = []
    try:
        sources = page.eval_on_selector_all(
            "script[src]", "els => els.map(e => e.getAttribute('src') || '')"
        )
    except Exception:                                         # noqa: BLE001
        return []
    for source in sources:
        absolute = urllib.parse.urljoin(url, source)
        parts = urllib.parse.urlsplit(absolute)
        if parts.scheme not in ("http", "https") or parts.hostname != host:
            continue
        if not parts.path.lower().endswith(".js"):
            continue
        if absolute not in found:
            found.append(absolute)
        if len(found) >= limit:
            break
    return found


def analyze_source(context, url: str, timeout_ms: int = 25000,
                   max_bytes: int = 2_000_000, redact: bool = False,
                   seen_secrets: set | None = None,
                   js_limit: int = 0, stay_on: str = "") -> list[dict]:
    """Read one page and run the rules over it, then over the JS it loads."""
    findings: list[dict] = []
    if blacklisted_url(url):
        return findings

    # A file the browser would download rather than render: read it directly.
    if looks_like_download(url):
        body = fetch_text(url, max_bytes=max_bytes, timeout=max(5, timeout_ms // 1000),
                          stay_on=stay_on)
        if not body:
            return findings
        findings = scan_text(body, url, redact=redact, seen_secrets=seen_secrets)
        logging.info("Read %s directly (%d bytes, %d findings)", url, len(body), len(findings))
        return findings

    page = None
    try:
        page = context.new_page()
        try:
            response = page.goto(url, timeout=timeout_ms, wait_until="domcontentloaded")
        except PlaywrightTimeoutError:
            logging.warning("Timeout while analyzing %s", url)
            return findings
        except Exception as exc:                              # noqa: BLE001
            # A download link throws here. Fall back to a direct read.
            logging.info("Browser could not open %s (%s), reading it directly", url, exc)
            body = fetch_text(url, max_bytes=max_bytes, timeout=max(5, timeout_ms // 1000),
                              stay_on=stay_on)
            if body:
                return scan_text(body, url, redact=redact, seen_secrets=seen_secrets)
            return findings
        if response is None:
            return findings

        # page.goto follows redirects. A page that lands on another host is not
        # the target's page, whatever it contains: do not read it, do not record
        # it. This is the browser's version of the check fetch_text does.
        final_host = urllib.parse.urlsplit(page.url).hostname or ""
        scope = stay_on or (urllib.parse.urlsplit(url).hostname or "")
        if not host_in_scope(final_host, scope):
            logging.warning("Redirected off target: %s landed on %s, not reading it",
                            url, final_host or "an unknown host")
            return findings

        ctype = (response.headers or {}).get("content-type", "").lower()
        if any(x in ctype for x in ("image", "video", "pdf", "zip", "font")):
            return findings

        # page.content() is serialised HTML, so a password containing & arrives
        # as &amp; and would be cut at the entity. Unescape before scanning.
        content = html.unescape(page.content())
        if len(content) > max_bytes:
            logging.info("Skipping %s: %d bytes is over the cap", url, len(content))
            return findings

        findings = scan_text(content, url, redact=redact,
                             seen_secrets=seen_secrets)

        # The page's own JavaScript: config and tokens are often shipped there.
        for script in script_urls(page, url, js_limit):
            body = fetch_text(script, max_bytes=max_bytes,
                              timeout=max(5, timeout_ms // 1000), stay_on=stay_on)
            if not body:
                continue
            for finding in scan_text(body, script, redact=redact,
                                     seen_secrets=seen_secrets):
                finding["source"] = "JavaScript file"
                findings.append(finding)
    except Exception as exc:                                  # noqa: BLE001
        logging.error("Analyze error %s | %s", url, exc)
    finally:
        # The old code only closed the page on the happy path, so every
        # timeout or error leaked a browser tab for the rest of the scan.
        if page is not None:
            try:
                page.close()
            except Exception:                                 # noqa: BLE001
                logging.debug("Page for %s was already closed", url)
    return findings


# --------------------------------------------------------------------------
# the search phase
# --------------------------------------------------------------------------
def provider_banner(entries: list[dict]) -> None:
    """Print what every provider did, so a blocked scan is never a mystery."""
    print(f"\n{C['BOLD']}SEARCH PROVIDERS{C['RESET']}")
    for entry in entries:
        colour = C["LOW"] if entry["status"] == "ready" else C["MEDIUM"]
        detail = entry["detail"] or "answered the canary"
        print(f"  {colour}{entry['provider']:<12} {entry['status']:<11}{C['RESET']} "
              f"{detail[:110]}")
    print("-" * 60)


def run_search_phase(layer: SearchLayer, target: str, state: dict, args,
                     analyze=None) -> None:
    """Run every dork through the search layer, then analyze what came back.

    The layer decides which provider answers each dork and records why the
    others did not. This function keeps the result links on the target and
    hands the pages to the rule engine.
    """
    if analyze is None:
        def analyze(url: str):
            # Read the pool each time: a browser rotation during the scan
            # closes the old context.
            return analyze_source(state["pool"].context(), url,
                                  timeout_ms=args.timeout * 1000, redact=args.redact,
                                  seen_secrets=state["seen_secrets"],
                                  js_limit=args.js_limit, stay_on=target)

    for dork in state["dorks"]:
        if dork in state["dorks_done"]:
            continue
        state["step"] += 1
        update_progress(state)
        query = dork.format(d=target)
        outcome = layer.search(query, args.max_pages, scope=target)
        if not outcome.answered:
            state["dorks_failed"] += 1
            logging.warning("No provider answered this dork: %s", query)
            continue
        state["dorks_served"] += 1
        state["provider_usage"][outcome.provider] = (
            state["provider_usage"].get(outcome.provider, 0) + 1
        )
        if not outcome.results:
            state["dorks_empty"] += 1
            logging.info("%s answered this dork with no results on %s",
                         outcome.provider, target)
            continue

        pages_this_dork = 0
        for result in outcome.results:
            if result.url in state["processed"]:
                continue
            if pages_this_dork >= args.max_pages:
                logging.info("Page cap %d reached, stopping this dork", args.max_pages)
                break
            state["processed"].add(result.url)
            state["pages_analyzed"] += 1
            pages_this_dork += 1
            for finding in analyze(result.url):
                finding["source"] = f"{outcome.provider} Source Analysis"
                state["found"].append(finding)
                print(
                    f"\n{C[finding['risk']]}[{finding['risk']}] "
                    f"{finding['type']} -> {result.url}{C['RESET']}"
                )
                print(f"  {mask(finding['value'])}  |  {finding['context'][:120]}")
        state["dorks_done"].append(dork)
        save_state(state, args)
        time.sleep(random.uniform(args.min_delay, args.max_delay))


ARCHIVE_BINARY_TYPE = "Archived Binary File"


def note_archived_binary(state: dict, url: str, stamp: str) -> None:
    """Record that the archive holds a binary file, without downloading it.

    A SQLite database or a certificate bundle can hold secrets, but a database
    read as text finds noise, not leaks. The note says the file exists and where
    it is, so the owner can look at it themselves. It is an INFO record, not a
    finding: nothing in it has been read.
    """
    if any(f.get("url") == url and f.get("type") == ARCHIVE_BINARY_TYPE
           for f in state["found"]):
        return
    state["found"].append({
        "url": url,
        "type": ARCHIVE_BINARY_TYPE,
        "risk": "INFO",
        "source": "Wayback archive",
        "value": "",
        "context": "Binary file: listed in the archive, not downloaded",
        "confidence": "HIGH",
        "archived_at": stamp,
    })
    print(f"{C['INFO']}[INFO] archived binary file -> {url} (not downloaded){C['RESET']}")


def run_wayback_phase(target: str, state: dict, args) -> None:
    """Read what the Wayback Machine kept and run the rules over it.

    A list of archived file names is not a finding. Each archived file that
    could carry a secret is fetched through the replay endpoint with the id_
    suffix (the original bytes, no Wayback banner), scanned, and any finding
    is reported with the original URL, the archive timestamp and the masked
    value, so the owner can see where it was and when it was captured.
    """
    entries = wayback_entries(target, limit=args.wayback_limit,
                              timeout=max(15, args.timeout))
    # Accumulate: the apex and every subdomain get their own pass, and the
    # report has to show what all of them found, not the last one.
    state["wayback_urls"] += len(entries)
    wanted = [entry for entry in entries if interesting(entry["url"])]
    state["wayback_interesting"] += len(wanted)
    print(f"{C['INFO']}Wayback: {len(entries)} archived URLs, "
          f"{len(wanted)} worth reading{C['RESET']}")
    if not wanted:
        return

    binaries = [entry for entry in wanted if is_binary_file(entry["url"])]
    if binaries:
        print(f"{C['INFO']}Wayback: {len(binaries)} binary file(s) listed, "
              f"not downloaded{C['RESET']}")

    budget = min(len(wanted) - len(binaries), args.wayback_files)
    print(f"{C['INFO']}Wayback: reading up to {budget} archived files{C['RESET']}")
    fetched = 0
    for entry in wanted:
        url = entry["url"]
        stamp = entry["timestamp"]
        if url in state["processed"]:
            continue
        if is_binary_file(url):
            state["processed"].add(url)
            note_archived_binary(state, url, stamp)
            continue
        if fetched >= budget:
            break
        fetched += 1
        state["processed"].add(url)
        body = wayback_fetch(stamp, url, max_bytes=2_000_000,
                             timeout=max(15, args.timeout))
        state["wayback_fetched"] += 1
        if not body:
            continue
        # A NUL byte in the first 4 KB means the archived copy is not text,
        # whatever its name says. Listing it is useful; scanning it is noise.
        if "\x00" in body[:4096]:
            logging.info("Archived copy of %s is binary, not scanning it", url)
            note_archived_binary(state, url, stamp)
            continue
        findings = scan_text(body, url, redact=args.redact,
                             seen_secrets=state["seen_secrets"])
        for finding in findings:
            finding["source"] = "Wayback archive"
            finding["archived_at"] = stamp
            state["found"].append(finding)
            print(f"\n{C[finding['risk']]}[{finding['risk']}] {finding['type']} -> {url}"
                  f"{C['RESET']}")
            print(f"  archived {stamp}  |  {mask(finding['value'])}  |  "
                  f"{finding['context'][:100]}")
        if not findings:
            logging.info("Wayback copy of %s carried nothing", url)
        # Politely: the archive is a charity, not a search engine.
        time.sleep(2)
    save_state(state, args)


def run_github_engine(target: str, state: dict, args) -> None:
    """GitHub code search, paced, with the file content actually read.

    A search hit is not a finding: the file is downloaded and scanned, and
    only a rule that fires on the content produces a finding. GitHub allows
    about ten code-search requests a minute, so the loop paces itself and
    honours Retry-After instead of dying on the first 403.
    """
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if not token:
        logging.info("GITHUB_TOKEN not set, skipping the GitHub code search engine")
        return
    try:
        import requests
    except ImportError:
        logging.error("requests is not installed, skipping GitHub engine")
        return

    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "User-Agent": f"{TOOL_NAME}/{VERSION}",
    }
    session = requests.Session()
    for keyword in GITHUB_PATTERNS:
        state["step"] += 1
        update_progress(state)
        query = urllib.parse.quote(f'{keyword} "{target}"')
        url = f"https://api.github.com/search/code?q={query}"
        response = None
        for attempt in range(3):
            try:
                response = session.get(url, headers=headers, timeout=20)
            except Exception as exc:                          # noqa: BLE001
                state["errors"] += 1
                logging.error("GitHub engine error | %s", exc)
                response = None
                break
            if response.status_code in (403, 429):
                retry_after = response.headers.get("Retry-After", "")
                wait = int(retry_after) if retry_after.isdigit() else 30 * (attempt + 1)
                logging.warning("GitHub search refused (%s), waiting %ss (attempt %d of 3)",
                                response.status_code, wait, attempt + 1)
                if attempt == 2:
                    logging.error("GitHub search kept refusing; stopping this engine")
                    return
                time.sleep(min(wait, 120))
                continue
            break
        if response is None:
            continue
        if response.status_code == 401:
            logging.error("GitHub rejected the token (401); stopping the GitHub engine")
            return
        if response.status_code != 200:
            logging.warning("GitHub search returned %s for %s",
                            response.status_code, keyword)
            time.sleep(7)
            continue

        for item in response.json().get("items", []):
            html_url = item.get("html_url", "")
            raw_url = item.get("url", "")
            if not raw_url:
                continue
            try:
                raw = session.get(raw_url, timeout=20,
                                  headers={**headers, "Accept": "application/vnd.github.raw"})
            except Exception as exc:                          # noqa: BLE001
                logging.debug("Could not read %s: %s", html_url, exc)
                continue
            if raw.status_code != 200:
                continue
            content = raw.text[:2_000_000]
            findings = scan_text(content, html_url, redact=args.redact,
                                 seen_secrets=state["seen_secrets"])
            for finding in findings:
                finding["source"] = "GitHub code search"
                state["found"].append(finding)
                print(f"\n{C[finding['risk']]}[{finding['risk']}] "
                      f"{finding['type']} -> {html_url}{C['RESET']}")
                print(f"  {mask(finding['value'])}  |  {finding['context'][:120]}")
            if not findings:
                logging.debug("GitHub hit for %s had no secret in it", html_url)
        time.sleep(7)


# --------------------------------------------------------------------------
# output
# --------------------------------------------------------------------------
def update_progress(state: dict) -> None:
    elapsed = time.time() - state["started"]
    avg = elapsed / max(state["step"], 1)
    remaining = avg * max(state["total_steps"] - state["step"], 0)
    percent = int((state["step"] / max(state["total_steps"], 1)) * 100)
    bar = "#" * (percent // 4)
    sys.stdout.write(
        f"\r{C['INFO']}[PROGRESS] |{bar:<25}| {percent}% "
        f"ETA {int(remaining // 60):02}:{int(remaining % 60):02}{C['RESET']}"
    )
    sys.stdout.flush()


def summary_report(found: list[dict]) -> None:
    stats: dict[str, int] = {}
    for finding in found:
        stats[finding["risk"]] = stats.get(finding["risk"], 0) + 1
    print("\n" + "-" * 60)
    print(f"{C['BOLD']}SUMMARY REPORT{C['RESET']}")
    for risk in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
        if risk in stats:
            print(f"{C[risk]}{risk}: {stats[risk]}{C['RESET']}")
    print("-" * 60)


def build_report(target: str, state: dict, args) -> dict:
    finished = datetime.now(timezone.utc)
    # The duration comes from the same pair of timestamps the report prints,
    # so the header and the elapsed line can never disagree.
    try:
        started = datetime.fromisoformat(state["started_iso"])
    except (KeyError, TypeError, ValueError):
        started = finished
    counts: dict[str, int] = {}
    for finding in state["found"]:
        counts[finding["risk"]] = counts.get(finding["risk"], 0) + 1
    return {
        "tool": TOOL_NAME,
        "version": VERSION,
        "scan": {
            "target": target,
            "started_at": state["started_iso"],
            "finished_at": finished.isoformat(timespec="seconds"),
            "duration_seconds": round((finished - started).total_seconds(), 1),
            "dorks": len(state["dorks"]),
            "categories": state["categories"],
            "subdomains": state["subdomains"],
            "subdomains_scanned": state["subdomains_scanned"],
            "wayback_urls": state["wayback_urls"],
            "wayback_interesting": state["wayback_interesting"],
            "wayback_fetched": state["wayback_fetched"],
            "dorks_served": state["dorks_served"],
            "dorks_empty": state["dorks_empty"],
            "dorks_failed": state["dorks_failed"],
            "github_engine": bool(os.environ.get("GITHUB_TOKEN", "").strip()) and not args.no_github,
            "pages_analyzed": state["pages_analyzed"],
            "blocked_queries": state["blocked_queries"],
            "errors": state["errors"],
            "findings": len(state["found"]),
            "counts_by_risk": counts,
            "values_redacted": bool(args.redact),
        },
        "search": {
            "canary_domain": args.canary_domain,
            "queries_sent": state["queries_sent"],
            "browser_rotations": state["browser_rotations"],
            "browser": state["browser"],
            "providers": state["providers"],
            "dorks_served_by": state["provider_usage"],
        },
        "rules": [
            {"name": r["name"], "risk": r["risk"], "gate": r["gate"]} for r in RULES
        ],
        "findings": state["found"],
    }


def write_report(report: dict, path: str) -> None:
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=4, ensure_ascii=False)


# --------------------------------------------------------------------------
# entry point
# --------------------------------------------------------------------------
def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="recon-leaks.py",
        description=(
            "LeakScope: passive OSINT over public search results. It looks at pages "
            "a search engine already indexed and flags exposed keys, database URLs "
            "and passwords. It does not exploit, brute force or bypass anything."
        ),
        epilog=(
            "exit codes: 0 no findings, 1 findings found, 2 usage error, 3 runtime failure.\n"
            "the JSON report contains real secrets unless you pass --redact."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("target", nargs="?", help="domain to scan, for example example.com")
    parser.add_argument("-o", "--output", help="report path (default leakscope-<target>-<utc>.json)")
    parser.add_argument("--timeout", type=int, default=25, help="per page timeout in seconds (default 25)")
    parser.add_argument("--max-pages", type=int, default=25, help="pages to analyze per dork (default 25)")
    parser.add_argument("--min-delay", type=float, default=5.0, help="minimum pause between dorks (default 5s)")
    parser.add_argument("--max-delay", type=float, default=10.0, help="maximum pause between dorks (default 10s)")
    parser.add_argument("--no-github", action="store_true", help="skip the GitHub engine even if GITHUB_TOKEN is set")
    parser.add_argument(
        "--providers", default=",".join(DEFAULT_ORDER),
        help="comma separated provider order, tried left to right (default: %(default)s)",
    )
    parser.add_argument(
        "--no-api", action="store_true",
        help="skip the API-key providers even when GOOGLE_CSE_KEY / BRAVE_API_KEY are set",
    )
    parser.add_argument(
        "--searx-url", default=os.environ.get("LEAKSCOPE_SEARX_URL", ""),
        help="SearXNG instance to use as a provider (or set LEAKSCOPE_SEARX_URL)",
    )
    parser.add_argument(
        "--canary-domain", default=CANARY_DOMAIN,
        help="domain used to check that a provider honours site: before it is trusted (default: %(default)s)",
    )
    parser.add_argument(
        "--providers-per-dork", type=int, default=3,
        help="how many providers may be tried for one dork (default 3)",
    )
    parser.add_argument(
        "--provider-fail-limit", type=int, default=2,
        help="disable a provider after this many failures in a row (default 2)",
    )
    parser.add_argument(
        "--category", action="append", default=[],
        help=(
            "dork category to run, repeatable, or 'all' (default all). "
            "Categories: " + ", ".join(CATEGORIES)
        ),
    )
    parser.add_argument(
        "--list-dorks", action="store_true",
        help="print the dork categories and how many queries each one costs, then exit",
    )
    parser.add_argument(
        "--browser", default="chromium",
        help=(
            "browser engines in order, comma separated, rotated when one is "
            f"challenged (default chromium; available: {', '.join(BROWSER_ORDER)})"
        ),
    )
    parser.add_argument(
        "--max-queries", type=int, default=0,
        help="stop sending queries after this many, 0 for no limit (default 0)",
    )
    parser.add_argument(
        "--format", choices=("json", "markdown", "both"), default="both",
        help="report format: the JSON record, the readable report, or both (default both)",
    )
    parser.add_argument(
        "--state", default="",
        help="write scan progress here after every dork, so an interrupted scan can resume",
    )
    parser.add_argument(
        "--resume", default="",
        help="continue from a state file written by --state",
    )
    parser.add_argument(
        "--js", type=int, default=3,
        help="JavaScript files to read per page, 0 to skip them (default 3)",
    )
    parser.add_argument(
        "--no-wayback", action="store_true",
        help="skip the Wayback Machine archive source",
    )
    parser.add_argument(
        "--wayback-limit", type=int, default=200,
        help="archived URLs to list from the Wayback Machine (default 200)",
    )
    parser.add_argument(
        "--wayback-files", type=int, default=10,
        help="archived files to fetch and scan per run (default 10)",
    )
    parser.add_argument(
        "--no-crt", action="store_true",
        help="skip the crt.sh subdomain lookup",
    )
    parser.add_argument(
        "--subdomains", type=int, default=5,
        help="subdomains found by crt.sh to scan in the archive, 0 to skip them (default 5)",
    )
    parser.add_argument("--headful", action="store_true", help="show the browser window")
    parser.add_argument("--redact", action="store_true", help="mask secret values in the report and terminal")
    parser.add_argument("--verbose", action="store_true", help="debug logging")
    parser.add_argument("--version", action="version", version=f"{TOOL_NAME} {VERSION}")
    args = parser.parse_args(argv)

    if args.min_delay < 0 or args.max_delay < args.min_delay:
        parser.error("--max-delay must be greater than or equal to --min-delay")
    if args.timeout < 1:
        parser.error("--timeout must be at least 1 second")
    if args.max_pages < 1:
        parser.error("--max-pages must be at least 1")
    if args.providers_per_dork < 1:
        parser.error("--providers-per-dork must be at least 1")
    if args.provider_fail_limit < 1:
        parser.error("--provider-fail-limit must be at least 1")

    names = [n.strip().lower() for n in args.providers.split(",") if n.strip()]
    if args.no_api:
        names = [n for n in names if n not in ("google-cse", "brave-api")]
    unknown = [n for n in names if n not in KNOWN_PROVIDERS]
    if unknown:
        parser.error(
            f"unknown provider(s): {', '.join(unknown)}. "
            f"Known: {', '.join(sorted(KNOWN_PROVIDERS))}"
        )
    if not names:
        parser.error("no search provider left to try")
    args.provider_names = names

    browsers = [b.strip().lower() for b in args.browser.split(",") if b.strip()]
    unknown_browsers = [b for b in browsers if b not in BROWSER_ORDER]
    if unknown_browsers:
        parser.error(
            f"unknown browser(s): {', '.join(unknown_browsers)}. "
            f"Known: {', '.join(BROWSER_ORDER)}"
        )
    if not browsers:
        parser.error("no browser left to launch")
    args.browser_list = browsers

    try:
        args.categories = selected_categories(args.category)
    except ValueError as exc:
        parser.error(str(exc))
    if args.max_queries < 0:
        parser.error("--max-queries cannot be negative")
    if args.js < 0:
        parser.error("--js cannot be negative")
    if args.wayback_limit < 1:
        parser.error("--wayback-limit must be at least 1")
    if args.wayback_files < 1:
        parser.error("--wayback-files must be at least 1")
    if args.subdomains < 0:
        parser.error("--subdomains cannot be negative")
    args.js_limit = args.js
    return args


def save_state(state: dict, args) -> None:
    """Write what the scan has done, so Ctrl+C does not lose the findings."""
    path = getattr(args, "state", "")
    if not path:
        return
    payload = {
        "target": state.get("target", ""),
        "dorks_done": state["dorks_done"],
        "processed": sorted(state["processed"]),
        "found": state["found"],
        "seen": sorted(state["seen_secrets"]),
        "pages_analyzed": state["pages_analyzed"],
        "dorks_served": state["dorks_served"],
        "dorks_empty": state["dorks_empty"],
        "dorks_failed": state["dorks_failed"],
    }
    temporary = path + ".tmp"
    try:
        with open(temporary, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, ensure_ascii=False)
        os.replace(temporary, path)
    except Exception as exc:                                  # noqa: BLE001
        logging.warning("Could not save state to %s: %s", path, exc)


def load_state(path: str) -> dict:
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def resolve_target(args: argparse.Namespace) -> str:
    target = (args.target or "").strip()
    if not target:
        if not sys.stdin.isatty():
            print("error: no target given and stdin is not a terminal. Try --help.", file=sys.stderr)
            raise SystemExit(2)
        target = input(f"{C['BOLD']}Target Domain : {C['RESET']}").strip()
    raw = re.sub(r"^https?://", "", target).strip()
    parts = urllib.parse.urlsplit("//" + raw)
    host = (parts.hostname or "").lower().strip(".")
    if not host:
        print(f"error: {target!r} has no host name", file=sys.stderr)
        raise SystemExit(2)
    if parts.path.strip("/"):
        print(f"{C['MEDIUM']}note: {target} is a path; scanning the host {host}{C['RESET']}")
    return host


def print_budget(args, dorks: list[str], github_on: bool) -> None:
    """Say what the scan is about to spend before it spends it.

    Every dork can cost up to --providers-per-dork queries plus the one canary
    query per provider. Free providers pace themselves, so a large library
    costs minutes of waiting, not just queries.
    """
    canaries = len(args.provider_names)
    worst = len(dorks) * args.providers_per_dork + canaries
    if github_on:
        worst += len(GITHUB_PATTERNS)
    paced_seconds = len(dorks) * 4
    print(f"{C['BOLD']}SCAN BUDGET{C['RESET']}")
    print(f"  categories      : {', '.join(args.categories)}")
    print(f"  dorks           : {len(dorks)}")
    print(f"  providers       : {len(args.provider_names)} ({', '.join(args.provider_names)})")
    print(f"  canary queries  : {canaries}")
    if github_on:
        print(f"  github patterns : {len(GITHUB_PATTERNS)}")
    print(f"  worst case      : {worst} queries"
          + (f", capped at {args.max_queries}" if args.max_queries else ""))
    print(f"  pacing          : free providers wait 2-4s per query, so expect at least "
          f"{paced_seconds // 60} min of waiting on the search step alone")
    if args.max_queries and worst > args.max_queries:
        print(f"  {C['MEDIUM']}note: the cap will stop the scan before every dork runs{C['RESET']}")
    print("-" * 60)


def scan_outcome(state: dict) -> int:
    """The exit contract, in one place so it can be tested without a browser.

    130 when the user stopped the scan, 1 findings, 3 when no provider answered
    a single dork, 0 only when at least one provider answered and nothing was
    found. INFO records (an archived binary file, listed but not read) are not
    leaks, so they never turn a clean scan into exit 1.
    """
    if state.get("interrupted"):
        return 130
    if any(f.get("risk") != "INFO" for f in state.get("found", [])):
        return 1
    if state["dorks_served"] == 0:
        return 3
    return 0


def collect_provider_stats(state: dict, layer, pool) -> None:
    """Harvest what the providers did, whenever the scan stops.

    This used to run only on the happy path, inside the try, so a scan stopped
    with Ctrl+C wrote a report with no provider table at all - the one thing a
    partial report most needs to show.
    """
    if layer is not None:
        try:
            state["providers"] = layer.report()
            state["queries_sent"] = layer.queries
            state["browser_rotations"] = layer.rotations
        except Exception as exc:                              # noqa: BLE001
            logging.debug("Could not collect provider stats: %s", exc)
    if pool is not None:
        try:
            state["browser"] = pool.summary()
        except Exception as exc:                              # noqa: BLE001
            logging.debug("Could not collect the browser summary: %s", exc)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    setup_logging(args.verbose)

    if args.list_dorks:
        print(f"{C['BOLD']}DORK CATEGORIES{C['RESET']}")
        for name, items in CATEGORIES.items():
            print(f"  {name:<20} {len(items):3d} dorks")
        print(f"  {'github-patterns':<20} {len(GITHUB_PATTERNS):3d} keywords")
        print(f"  {'total':<20} {sum(len(v) for v in CATEGORIES.values()):3d} dorks")
        return 0

    target = resolve_target(args)

    print(f"{C['INFO']}{C['BOLD']}{TOOL_NAME} {VERSION} - Passive Recon & Leak Detection{C['RESET']}")
    print(f"{C['LOW']}{C['BOLD']}Author: kareem jaafar{C['RESET']}")
    print(f"{C['BOLD']}Target: {target}{C['RESET']}")
    print(f"{C['BOLD']}Browser: {', '.join(args.browser_list)}{C['RESET']}")
    logging.info("Initializing environment")

    if not PLAYWRIGHT_AVAILABLE:
        logging.error(
            "playwright is not installed. Run: pip install -r requirements.txt "
            "then: playwright install chromium"
        )
        return 3

    github_on = bool(os.environ.get("GITHUB_TOKEN", "").strip()) and not args.no_github
    dorks = dorks_for(args.categories)
    if not dorks:
        logging.error("no dorks selected")
        return 2
    state = {
        "found": [],
        "processed": set(),
        "started": time.time(),
        "started_iso": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "step": 0,
        "total_steps": len(dorks) + (len(GITHUB_PATTERNS) if github_on else 0),
        "pages_analyzed": 0,
        "dorks_served": 0,
        "dorks_failed": 0,
        "dorks_empty": 0,
        "blocked_queries": 0,
        "errors": 0,
        "provider_usage": {},
        "providers": [],
        "context": None,
        "dorks": dorks,
        "categories": args.categories,
        "seen_secrets": set(),
        "queries_sent": 0,
        "browser_rotations": 0,
        "browser": "",
        "target": target,
        "dorks_done": [],
        "subdomains": [],
        "subdomains_scanned": [],
        "wayback_urls": 0,
        "wayback_interesting": 0,
        "wayback_fetched": 0,
    }

    if args.resume and not args.state:
        # Resuming means this run keeps saving where it resumed from.
        args.state = args.resume

    if args.resume:
        try:
            previous = load_state(args.resume)
        except Exception as exc:                              # noqa: BLE001
            logging.error("Could not read the state file %s: %s", args.resume, exc)
            return 2
        saved_target = previous.get("target", "")
        if saved_target and saved_target != target:
            logging.error("The state file %s belongs to %s, not %s",
                          args.resume, saved_target, target)
            return 2
        state["found"] = previous.get("found", [])
        state["processed"] = set(previous.get("processed", []))
        state["seen_secrets"] = set(previous.get("seen", []))
        state["dorks_done"] = previous.get("dorks_done", [])
        state["pages_analyzed"] = previous.get("pages_analyzed", 0)
        state["dorks_served"] = previous.get("dorks_served", 0)
        state["dorks_empty"] = previous.get("dorks_empty", 0)
        state["dorks_failed"] = previous.get("dorks_failed", 0)
        print(f"{C['INFO']}Resuming: {len(state['found'])} findings and "
              f"{len(state['dorks_done'])} dorks already done{C['RESET']}")

    print_budget(args, dorks, github_on)

    layer = None
    pool = None
    try:
        with sync_playwright() as playwright:
            pool = BrowserPool(playwright, names=args.browser_list,
                               headless=not args.headful)
            state["pool"] = pool

            providers = build_providers(
                args.provider_names, browser=pool,
                searx_url=args.searx_url, timeout=args.timeout,
            )
            layer = SearchLayer(
                providers,
                canary_domain=args.canary_domain,
                fail_limit=args.provider_fail_limit,
                providers_per_dork=args.providers_per_dork,
                browser=pool,
                max_queries=args.max_queries,
            )
            logging.info("Checking %d search providers before running the dorks", len(providers))
            provider_banner(layer.self_check())
            if not layer.ready():
                logging.warning(
                    "No provider answered the canary. The dorks will fail rather than "
                    "report a clean target."
                )

            if not args.no_crt:
                state["subdomains"] = crtsh_subdomains(target, timeout=args.timeout)
                if state["subdomains"]:
                    print(f"{C['INFO']}crt.sh: {len(state['subdomains'])} subdomains: "
                          f"{', '.join(state['subdomains'][:8])}"
                          f"{' ...' if len(state['subdomains']) > 8 else ''}{C['RESET']}")

            run_search_phase(layer, target, state, args)
            if not args.no_wayback:
                run_wayback_phase(target, state, args)
                # The subdomains crt.sh found get their own archive pass, so
                # the names are actually covered instead of only counted.
                for host in state["subdomains"][: args.subdomains]:
                    print(f"{C['INFO']}Wayback: {host}{C['RESET']}")
                    run_wayback_phase(host, state, args)
                    state["subdomains_scanned"].append(host)
            if github_on:
                run_github_engine(target, state, args)
                save_state(state, args)
            collect_provider_stats(state, layer, pool)
            pool.close()
    except KeyboardInterrupt:
        # Losing every finding to Ctrl+C is not acceptable: save the state and
        # fall through to write the report for what was found so far, with the
        # provider table filled in.
        logging.warning("Scan interrupted by user, writing what was found so far")
        state["interrupted"] = True
        collect_provider_stats(state, layer, pool)
        save_state(state, args)
    except Exception as exc:                                  # noqa: BLE001
        logging.error("Scan failed: %s", exc)
        return 3

    state["blocked_queries"] = sum(
        1 for entry in state["providers"]
        for failure in entry["failures"] if failure["reason"] == "blocked"
    )

    print("\n" + "=" * 60)
    provider_banner(state["providers"])
    report_path = args.output
    if not report_path:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        report_path = f"leakscope-{safe_filename(target)}-{stamp}.json"
    report_data = build_report(target, state, args)
    if args.format in ("json", "both"):
        write_report(report_data, report_path)
    markdown_path = ""
    if args.format in ("markdown", "both"):
        markdown_path = os.path.splitext(report_path)[0] + ".md"
        with open(markdown_path, "w", encoding="utf-8") as handle:
            handle.write(markdown_report(report_data))

    code = scan_outcome(state)
    secrets = [f for f in state["found"] if f.get("risk") != "INFO"]
    notes = [f for f in state["found"] if f.get("risk") == "INFO"]
    if code == 130:
        # Not a clean scan and not a failed one: say so before anything else.
        print(f"{C['HIGH']}{C['BOLD']}SCAN INTERRUPTED: partial results only{C['RESET']}")
        print(f"{C['INFO']}The scan was stopped before it finished. Findings below are "
              f"what was read up to that point; the state file lets --resume finish it."
              f"{C['RESET']}")
        if state["found"]:
            summary_report(state["found"])
    elif code == 1:
        print(f"{C['CRITICAL']}{C['BOLD']}SCAN COMPLETE: {len(secrets)} FINDINGS{C['RESET']}")
        summary_report(state["found"])
    elif code == 3:
        # Every provider refused or returned junk. Saying "no leaks" here would
        # be the lie this tool used to tell, so report the scan as incomplete.
        print(f"{C['HIGH']}SCAN INCOMPLETE: no search provider could run a dork{C['RESET']}")
        print(f"{C['INFO']}Every provider and its reason is listed above and in the report."
              f"{C['RESET']}")
    else:
        print(f"{C['LOW']}No public leaks detected for {target}{C['RESET']}")
        if notes:
            print(f"{C['INFO']}{len(notes)} archived binary file(s) listed in the report, "
                  f"not downloaded{C['RESET']}")
    if args.format in ("json", "both"):
        print(f"{C['INFO']}Report saved: {report_path}{C['RESET']}")
    if markdown_path:
        print(f"{C['INFO']}Readable report: {markdown_path}{C['RESET']}")
    print("=" * 60)
    return code


if __name__ == "__main__":
    sys.exit(main())
