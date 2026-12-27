#!/usr/bin/env python3
"""Sources that are not search engines.

Two of them need no captcha and no key, and both find things a search engine
never indexed:

- the Wayback Machine's CDX API, which lists every URL it archived for a
  domain, including files that were removed from the site years ago;
- crt.sh, which lists every certificate issued for a domain, and with it every
  subdomain anyone ever requested a certificate for.

Both are plain HTTP and fail quietly: a source that is down must not stop a
scan.
"""
from __future__ import annotations

import json
import logging
import time
import urllib.parse

try:
    import requests
except ImportError:  # the scan still runs without them
    requests = None

USER_AGENT = "LeakScope/2.4 (+passive OSINT)"

# Path fragments worth pulling out of an archive listing. These are the files
# that carry secrets and that nobody remembers are still there.
INTERESTING_SUFFIXES = (
    ".env", ".sql", ".bak", ".backup", ".old", ".log", ".txt", ".json", ".yml",
    ".yaml", ".ini", ".config", ".conf", ".properties", ".key", ".pem", ".pfx",
    ".p12", ".ppk", ".zip", ".tar", ".gz", ".7z", ".sqlite", ".db",
)
INTERESTING_FRAGMENTS = (
    ".git/config", ".git/head", ".svn/entries", ".svn/wc.db", ".hg/", ".bzr/",
    "backup", "dump", "debug", "phpinfo", "server-status", "/logs/", "wp-config",
    "id_rsa", "credentials", "secret", ".env.",
)

# Files whose contents are not text. They can hold secrets (a SQLite database
# is where a scraper's dumps end up, a .p12 is a certificate bundle), but a
# database read as text produces noise, not leaks. They are listed in the
# report and left alone.
BINARY_SUFFIXES = (
    ".sqlite", ".sqlite3", ".db", ".p12", ".pfx", ".jks", ".zip", ".tar",
    ".gz", ".7z", ".tgz",
)


def is_binary_file(url: str) -> bool:
    """True when the archived file is a container, not text worth reading."""
    path = urllib.parse.urlsplit(url).path.lower()
    return path.endswith(BINARY_SUFFIXES)


def interesting(url: str) -> bool:
    """True when an archived URL looks like the kind of file worth reading."""
    path = urllib.parse.urlsplit(url).path.lower()
    return path.endswith(INTERESTING_SUFFIXES) or any(f in path for f in INTERESTING_FRAGMENTS)


# The archive applies this pattern itself, so it has to describe the end of the
# path rather than a known extension. .git/config, .git-credentials, id_rsa and
# .env.production carry secrets and either have no extension or hide behind a
# suffix that a bare extension list never matches.
WAYBACK_PATH_FILTER = (
    r"original:(?i).*(\.(env|sql|bak|backup|old|log|ya?ml|ini|"
    r"conf|config|properties|key|pem|ppk|txt|json|xml|csv)"
    r"|\.env\.[\w.-]+|\.git/(config|head)|\.git-credentials"
    r"|\.svn/entries|id_rsa|wp-config\.php[~.\w]*)(\?.*)?$"
)


def wayback_entries(domain: str, limit: int = 200, timeout: int = 30) -> list[dict]:
    """Archived URLs for a domain and its subdomains, with their timestamps."""
    if requests is None:
        logging.info("requests is not installed, skipping the Wayback source")
        return []
    # Two filters, both applied by the archive: a 200 response and a path
    # that could carry a secret. Asking for everything and filtering here
    # meant 200 images and no .env file.
    params = [
        ("url", domain),
        ("matchType", "domain"),
        ("output", "json"),
        ("fl", "original,timestamp,statuscode"),
        ("filter", "statuscode:200"),
        ("filter", WAYBACK_PATH_FILTER),
        ("collapse", "urlkey"),
        ("limit", str(max(1, limit))),
    ]
    response = None
    for attempt in range(3):
        try:
            response = requests.get("https://web.archive.org/cdx/search/cdx",
                                    params=params, timeout=timeout,
                                    headers={"User-Agent": USER_AGENT})
        except Exception as exc:                              # noqa: BLE001
            logging.warning("Wayback CDX failed (attempt %d): %s", attempt + 1, exc)
            response = None
        # 429 and 503 are the archive asking for a pause, not an error.
        if response is not None and response.status_code in (429, 503):
            wait = 10 * (attempt + 1)
            logging.warning("Wayback CDX is busy (%s), waiting %ss",
                            response.status_code, wait)
            time.sleep(wait)
            continue
        break
    if response is None:
        return []
    if response.status_code != 200:
        logging.warning("Wayback CDX returned %s", response.status_code)
        return []
    try:
        rows = json.loads(response.text or "[]")
    except ValueError:
        logging.warning("Wayback CDX returned something that is not JSON")
        return []
    entries: list[dict] = []
    seen: set[str] = set()
    for row in rows[1:] if rows and isinstance(rows[0], list) else rows:
        if not isinstance(row, list) or not row:
            continue
        url = row[0]
        timestamp = row[1] if len(row) > 1 else ""
        if not url.startswith("http") or url in seen:
            continue
        seen.add(url)
        entries.append({"url": url, "timestamp": timestamp})
    logging.info("Wayback: %d archived URLs for %s", len(entries), domain)
    return entries


def wayback_fetch(timestamp: str, url: str, max_bytes: int = 2_000_000,
                  timeout: int = 30) -> str:
    """The archived body, exactly as it was captured.

    The id_ suffix on the timestamp asks the replay endpoint for the original
    bytes instead of its own rewritten copy with the Wayback banner and the
    link rewriting in it.

    The body comes back decoded, so a binary file arrives with its NUL bytes
    intact. The caller checks for them before running the rules: a database
    read as text finds noise, not leaks.
    """
    if requests is None or not timestamp:
        return ""
    replay = f"https://web.archive.org/web/{timestamp}id_/{url}"
    try:
        response = requests.get(replay, timeout=timeout, stream=True,
                                headers={"User-Agent": USER_AGENT})
    except Exception as exc:                                  # noqa: BLE001
        logging.warning("Wayback replay failed for %s: %s", url, exc)
        return ""
    if response.status_code != 200:
        logging.info("Wayback replay %s returned %s", url, response.status_code)
        return ""
    chunks: list[bytes] = []
    total = 0
    try:
        for chunk in response.iter_content(65536):
            total += len(chunk)
            if total > max_bytes:
                logging.info("Wayback copy of %s is over the byte cap", url)
                break
            chunks.append(chunk)
    finally:
        response.close()
    return b"".join(chunks).decode("utf-8", "replace")


def crtsh_subdomains(domain: str, timeout: int = 30) -> list[str]:
    """Every host name crt.sh has seen a certificate for, apex excluded."""
    if requests is None:
        return []
    try:
        response = requests.get(
            "https://crt.sh/", params={"q": f"%.{domain}", "output": "json"},
            timeout=timeout, headers={"User-Agent": USER_AGENT},
        )
    except Exception as exc:                                  # noqa: BLE001
        logging.warning("crt.sh failed: %s", exc)
        return []
    if response.status_code != 200:
        logging.warning("crt.sh returned %s", response.status_code)
        return []
    try:
        rows = json.loads(response.text or "[]")
    except ValueError:
        logging.warning("crt.sh returned something that is not JSON")
        return []
    hosts: list[str] = []
    for row in rows:
        for name in str(row.get("name_value", "")).splitlines():
            name = name.strip().lower().lstrip("*.")
            # ".example.com" and not "example.com": evil-example.com is a
            # different domain that happens to end with the same letters.
            if (name == domain or not name.endswith("." + domain)):
                continue
            if name not in hosts:
                hosts.append(name)
    logging.info("crt.sh: %d subdomains for %s", len(hosts), domain)
    return hosts
