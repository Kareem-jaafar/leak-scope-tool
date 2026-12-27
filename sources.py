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

import netguard

try:
    import requests
except ImportError:  # the scan still runs without them
    requests = None

USER_AGENT = "LeakScope/2.4 (+passive OSINT)"

# One table decides what an archived file is worth. Three things are derived
# from it - the filter the archive applies, the local path check, and the set of
# files that are listed but never read as text - so the three cannot drift apart
# the way they did when each was a separate list.
TEXT_EXTENSIONS = (
    "env", "sql", "bak", "backup", "old", "log", "yml", "yaml", "ini", "conf",
    "config", "properties", "key", "pem", "ppk", "txt", "json", "xml", "csv",
)
# Containers and databases. They can hold secrets - a SQLite file is where a
# scraper's dump ends up, a .p12 is a certificate bundle - but read as text they
# produce noise, so they are listed in the report and never downloaded.
BINARY_EXTENSIONS = (
    "sqlite", "sqlite3", "db", "p12", "pfx", "jks", "zip", "tar", "gz", "7z",
    "tgz",
)
# Names that carry a secret without having an extension at all.
INTERESTING_NAMES = (
    ".env.", ".git/config", ".git/head", ".git-credentials", ".svn/entries",
    ".svn/wc.db", "id_rsa", "wp-config.php",
)
# Directory and file-name fragments that are worth a look whatever the ending.
INTERESTING_FRAGMENTS = (
    "backup", "dump", "debug", "phpinfo", "server-status", "/logs/",
    "credentials", "secret", ".hg/", ".bzr/",
)

ALL_EXTENSIONS = TEXT_EXTENSIONS + BINARY_EXTENSIONS
INTERESTING_SUFFIXES = tuple("." + extension for extension in ALL_EXTENSIONS)
BINARY_SUFFIXES = tuple("." + extension for extension in BINARY_EXTENSIONS)


def is_binary_file(url: str) -> bool:
    """True when the archived file is a container, not text worth reading."""
    path = urllib.parse.urlsplit(url).path.lower()
    return path.endswith(BINARY_SUFFIXES)


def interesting(url: str) -> bool:
    """True when an archived URL looks like the kind of file worth reading."""
    path = urllib.parse.urlsplit(url).path.lower()
    if path.endswith(INTERESTING_SUFFIXES):
        return True
    return any(name in path for name in INTERESTING_NAMES + INTERESTING_FRAGMENTS)


def _archive_path_pattern() -> str:
    """The end-of-path pattern the archive itself applies.

    Built from the same table as interesting(), so a type added to one is
    matched by the other. It describes the end of the path rather than a known
    extension, because .git/config, id_rsa and .env.production carry secrets
    and either have no extension or hide behind a suffix.
    """
    extensions = "|".join(ALL_EXTENSIONS)
    # Written out rather than escaped, so the pattern stays readable in a log.
    names = r"\.git/config|\.git/head|\.git-credentials|\.svn/entries|id_rsa"
    return (
        r"original:(?i).*(\.(" + extensions + r")"
        r"|\.env\.[\w.-]+"
        r"|" + names +
        r"|wp-config\.php[~.\w]*)(\?.*)?$"
    )


WAYBACK_PATH_FILTER = _archive_path_pattern()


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
    endpoint = ("https://web.archive.org/cdx/search/cdx?"
                + urllib.parse.urlencode(params))
    result = None
    for attempt in range(3):
        try:
            result = netguard.fetch(endpoint, timeout=timeout, max_bytes=8_000_000,
                                    headers={"User-Agent": USER_AGENT})
        except netguard.UnsafeURL as exc:
            logging.warning("Wayback CDX refused: %s", exc)
            return []
        except Exception as exc:                              # noqa: BLE001
            logging.warning("Wayback CDX failed (attempt %d): %s", attempt + 1, exc)
            result = None
        # 429 and 503 are the archive asking for a pause, not an error.
        if result is not None and result.status in (429, 503):
            wait = 10 * (attempt + 1)
            logging.warning("Wayback CDX is busy (%s), waiting %ss",
                            result.status, wait)
            time.sleep(wait)
            continue
        break
    if result is None:
        return []
    if result.status != 200:
        logging.warning("Wayback CDX returned %s", result.status)
        return []
    try:
        rows = json.loads(result.text or "[]")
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


def _host_in_scope(url: str, scope: str) -> bool:
    """True when the URL's host is the scope or a subdomain of it."""
    if not scope:
        return True
    host = netguard.normalize_host(urllib.parse.urlsplit(url).hostname or "")
    limit = netguard.normalize_host(scope)
    if not host or not limit:
        return False
    return host == limit or host.endswith("." + limit)


def wayback_fetch(timestamp: str, url: str, max_bytes: int = 2_000_000,
                  timeout: int = 30, scope: str = "") -> str:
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
    if urllib.parse.urlsplit(url).scheme.lower() not in ("http", "https"):
        logging.info("Wayback replay skipped %s: not an http URL", url)
        return ""
    # The listing is the archive's answer, not proof that the row belongs to
    # this target: check the archived URL itself before reading it.
    if not _host_in_scope(url, scope):
        logging.warning("Wayback replay skipped %s: outside the scan scope %s", url, scope)
        return ""
    replay = f"https://web.archive.org/web/{timestamp}id_/{url}"
    try:
        result = netguard.fetch(replay, timeout=timeout, max_bytes=max_bytes,
                                headers={"User-Agent": USER_AGENT})
    except netguard.UnsafeURL as exc:
        logging.warning("Wayback replay refused for %s: %s", url, exc)
        return ""
    except Exception as exc:                                  # noqa: BLE001
        logging.warning("Wayback replay failed for %s: %s", url, exc)
        return ""
    if result.status != 200:
        logging.info("Wayback replay %s returned %s", url, result.status)
        return ""
    return result.body.decode("utf-8", "replace")


def crtsh_subdomains(domain: str, timeout: int = 30) -> list[str]:
    """Every host name crt.sh has seen a certificate for, apex excluded."""
    if requests is None:
        return []
    endpoint = "https://crt.sh/?" + urllib.parse.urlencode(
        {"q": f"%.{domain}", "output": "json"})
    try:
        result = netguard.fetch(endpoint, timeout=timeout, max_bytes=4_000_000,
                                headers={"User-Agent": USER_AGENT})
    except netguard.UnsafeURL as exc:
        logging.warning("crt.sh refused: %s", exc)
        return []
    except Exception as exc:                                  # noqa: BLE001
        logging.warning("crt.sh failed: %s", exc)
        return []
    if result.status != 200:
        logging.warning("crt.sh returned %s", result.status)
        return []
    try:
        rows = json.loads(result.text or "[]")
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
