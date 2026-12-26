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
    3  runtime failure (browser missing, no network, unhandled error)
"""
from __future__ import annotations

import argparse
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

try:
    from playwright.sync_api import TimeoutError as PlaywrightTimeoutError
    from playwright.sync_api import sync_playwright

    PLAYWRIGHT_AVAILABLE = True
except ImportError:  # the tool still explains itself instead of crashing
    PlaywrightTimeoutError = TimeoutError
    sync_playwright = None
    PLAYWRIGHT_AVAILABLE = False

VERSION = "2.0"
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

GOOGLE_DORKS = [
    'site:{d} filetype:env "DB_PASSWORD"',
    'site:{d} "BEGIN RSA PRIVATE KEY"',
    'site:{d} inurl:.git/config',
    'site:{d} intitle:"index of" "backup"',
    'site:{d} filetype:sql "dump"',
    'site:{d} "google_api_key"',
]

GITHUB_KEYWORDS = [
    "DB_PASSWORD",
    "DATABASE_URL",
    "AWS_SECRET_ACCESS_KEY",
    "api_key",
    "BEGIN RSA PRIVATE KEY",
]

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
        # The quote is optional and excluded from the value, so both
        # password=value and password="value" are caught.
        "regex": (
            r"\b(?:password|passwd|pwd)\b\s*[:=]\s*[\"']?"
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
]

# Values that mean "this is a placeholder, not a secret".
PLACEHOLDERS = (
    "example", "changeme", "change_me", "change-me", "your_", "your-",
    "xxx", "dummy", "placeholder", "redacted", "sample", "test_",
    "todo", "fixme", "replace_me", "replace-me", "insert_", "notreal",
    "secret_here", "password_here", "passwordhere",
)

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
        yield value.strip(), match.start(), match.end()


def scan_text(text: str, url: str, redact: bool = False) -> list[dict]:
    """Run the rule set over one page's HTML. Pure function: no network."""
    findings: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for rule in RULES:
        for value, start, end in rule_matches(rule, text):
            key = (rule["name"], value)
            if key in seen:
                continue
            seen.add(key)
            stored = value if len(value) <= MAX_VALUE_CHARS else value[:MAX_VALUE_CHARS] + "...[truncated]"
            findings.append(
                {
                    "url": url,
                    "type": rule["name"],
                    "risk": rule["risk"],
                    "source": "Page Source Analysis",
                    "value": mask(stored) if redact else stored,
                    "context": context_snippet(text, start, end),
                }
            )
    return findings


def analyze_source(context, url: str, timeout_ms: int = 25000,
                   max_bytes: int = 2_000_000, redact: bool = False) -> list[dict]:
    findings: list[dict] = []
    if blacklisted_url(url):
        return findings
    page = None
    try:
        page = context.new_page()
        try:
            response = page.goto(url, timeout=timeout_ms, wait_until="domcontentloaded")
        except PlaywrightTimeoutError:
            logging.warning("Timeout while analyzing %s", url)
            return findings
        if response is None:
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

        findings = scan_text(content, url, redact=redact)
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
# search engines
# --------------------------------------------------------------------------
def unwrap_google_link(href: str) -> str | None:
    """Google wraps results as /url?q=<real url>. The old code dropped them."""
    if not href:
        return None
    if href.startswith("/url?"):
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(href).query)
        for key in ("q", "url"):
            if query.get(key):
                href = query[key][0]
                break
        else:
            return None
    if not href.startswith("http"):
        return None
    return href


def result_links(page, target: str) -> set[str]:
    links: set[str] = set()
    for anchor in page.query_selector_all("a"):
        real = unwrap_google_link(anchor.get_attribute("href"))
        if real and target in real:
            links.add(real)
    return links


def run_google_engine(page, context, target: str, state: dict, args) -> None:
    for dork in GOOGLE_DORKS:
        state["step"] += 1
        update_progress(state)
        query = dork.format(d=target)
        try:
            page.goto("https://www.google.com", wait_until="domcontentloaded",
                      timeout=args.timeout * 1000)
            box = page.locator("textarea[name='q'], input[name='q']").first
            box.fill(query)
            page.keyboard.press("Enter")
            try:
                page.wait_for_selector("#search, #rso", timeout=10000)
            except PlaywrightTimeoutError:
                current = page.url.lower()
                if any(word in current for word in ("consent", "sorry", "captcha")):
                    state["blocked_dorks"] += 1
                    logging.warning(
                        "Google blocked this request (consent or captcha page) for dork: %s",
                        query,
                    )
                else:
                    logging.warning("No result container for dork: %s", query)
                continue

            links = result_links(page, target)
            if not links:
                logging.info("Dork returned no in-scope links: %s", query)

            for url in sorted(links):
                if url in state["processed"]:
                    continue
                if state["pages_analyzed"] >= args.max_pages:
                    logging.info("Page cap %d reached, stopping this dork", args.max_pages)
                    break
                state["processed"].add(url)
                state["pages_analyzed"] += 1
                for finding in analyze_source(
                    context, url, timeout_ms=args.timeout * 1000, redact=args.redact
                ):
                    finding["source"] = "Google Source Analysis"
                    state["found"].append(finding)
                    print(
                        f"\n{C[finding['risk']]}[{finding['risk']}] "
                        f"{finding['type']} -> {url}{C['RESET']}"
                    )
                    print(f"  {mask(finding['value'])}  |  {finding['context'][:120]}")
            time.sleep(random.uniform(args.min_delay, args.max_delay))
        except Exception as exc:                              # noqa: BLE001
            state["errors"] += 1
            logging.error("Google engine error | %s", exc)


def run_github_engine(target: str, state: dict, args) -> None:
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if not token:
        logging.info("GITHUB_TOKEN not set, skipping the GitHub code search engine")
        return
    try:
        import requests
    except ImportError:
        logging.error("requests is not installed, skipping GitHub engine (pip install -r requirements.txt)")
        return

    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "User-Agent": f"{TOOL_NAME}/{VERSION}",
    }
    for keyword in GITHUB_KEYWORDS:
        state["step"] += 1
        update_progress(state)
        query = urllib.parse.quote(f'{keyword} "{target}"')
        url = f"https://api.github.com/search/code?q={query}"
        try:
            response = requests.get(url, headers=headers, timeout=15)
            if response.status_code == 200:
                for item in response.json().get("items", []):
                    finding = {
                        "url": item["html_url"],
                        "type": "GitHub Code Leak",
                        "risk": "HIGH",
                        "source": "GitHub API",
                        "value": keyword,
                        "context": f"GitHub code search hit for {keyword} in {item.get('repository', {}).get('full_name', 'unknown repo')}",
                    }
                    state["found"].append(finding)
                    print(f"\n{C['HIGH']}[HIGH] GitHub Leak -> {item['html_url']}{C['RESET']}")
            elif response.status_code in (401, 403):
                # 401 is a bad token, 403 is the code-search rate limit. Neither
                # gets better by sleeping inside the loop, so say so and stop.
                logging.error(
                    "GitHub search refused (%s): %s. Check the token scope and "
                    "code-search limits, then rerun.",
                    response.status_code,
                    response.json().get("message", "no message"),
                )
                return
            else:
                logging.warning("GitHub search returned %s for %s", response.status_code, keyword)
        except Exception as exc:                              # noqa: BLE001
            state["errors"] += 1
            logging.error("GitHub engine error | %s", exc)
        time.sleep(5)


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
    for risk in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
        if risk in stats:
            print(f"{C[risk]}{risk}: {stats[risk]}{C['RESET']}")
    print("-" * 60)


def build_report(target: str, state: dict, args) -> dict:
    finished = datetime.now(timezone.utc)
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
            "duration_seconds": round(time.time() - state["started"], 1),
            "google_dorks": len(GOOGLE_DORKS),
            "github_engine": bool(os.environ.get("GITHUB_TOKEN", "").strip()) and not args.no_github,
            "pages_analyzed": state["pages_analyzed"],
            "blocked_dorks": state["blocked_dorks"],
            "errors": state["errors"],
            "findings": len(state["found"]),
            "counts_by_risk": counts,
            "values_redacted": bool(args.redact),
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
    return args


def resolve_target(args: argparse.Namespace) -> str:
    target = (args.target or "").strip()
    if not target:
        if not sys.stdin.isatty():
            print("error: no target given and stdin is not a terminal. Try --help.", file=sys.stderr)
            raise SystemExit(2)
        target = input(f"{C['BOLD']}Target Domain : {C['RESET']}").strip()
    target = re.sub(r"^https?://", "", target).strip("/")
    if not target:
        print("error: empty target", file=sys.stderr)
        raise SystemExit(2)
    return target


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    setup_logging(args.verbose)
    target = resolve_target(args)

    print(f"{C['INFO']}{C['BOLD']}{TOOL_NAME} {VERSION} - Passive Recon & Leak Detection{C['RESET']}")
    print(f"{C['LOW']}{C['BOLD']}Author: kareem jaafar{C['RESET']}")
    print(f"{C['BOLD']}Target: {target}{C['RESET']}")
    logging.info("Initializing environment")

    if not PLAYWRIGHT_AVAILABLE:
        logging.error(
            "playwright is not installed. Run: pip install -r requirements.txt "
            "then: playwright install chromium"
        )
        return 3

    github_on = bool(os.environ.get("GITHUB_TOKEN", "").strip()) and not args.no_github
    state = {
        "found": [],
        "processed": set(),
        "started": time.time(),
        "started_iso": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "step": 0,
        "total_steps": len(GOOGLE_DORKS) + (len(GITHUB_KEYWORDS) if github_on else 0),
        "pages_analyzed": 0,
        "blocked_dorks": 0,
        "errors": 0,
    }

    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=not args.headful)
            context = browser.new_context(
                user_agent=(
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
                ),
                viewport={"width": 1920, "height": 1080},
            )
            page = context.new_page()
            run_google_engine(page, context, target, state, args)
            if github_on:
                run_github_engine(target, state, args)
            browser.close()
    except KeyboardInterrupt:
        logging.warning("Scan interrupted by user")
        return 130
    except Exception as exc:                                  # noqa: BLE001
        logging.error("Scan failed: %s", exc)
        return 3

    print("\n" + "=" * 60)
    if state["blocked_dorks"]:
        logging.warning(
            "Google refused %d of %d dorks with a consent or captcha page",
            state["blocked_dorks"],
            len(GOOGLE_DORKS),
        )
    report_path = args.output
    if not report_path:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        report_path = f"leakscope-{safe_filename(target)}-{stamp}.json"
    write_report(build_report(target, state, args), report_path)

    if state["found"]:
        print(f"{C['CRITICAL']}{C['BOLD']}SCAN COMPLETE: {len(state['found'])} FINDINGS{C['RESET']}")
        summary_report(state["found"])
        print(f"{C['INFO']}Report saved: {report_path}{C['RESET']}")
        print("=" * 60)
        return 1

    if state["pages_analyzed"] == 0 and state["blocked_dorks"] >= len(GOOGLE_DORKS):
        # Saying "no leaks" after reading zero pages is the lie this tool used
        # to tell. Report the scan as incomplete instead.
        print(f"{C['HIGH']}SCAN INCOMPLETE: 0 pages were read, Google refused every dork{C['RESET']}")
        print(f"{C['INFO']}Report saved: {report_path}{C['RESET']}")
        print("=" * 60)
        return 3

    print(f"{C['LOW']}No public leaks detected for {target}{C['RESET']}")
    print(f"{C['INFO']}Report saved: {report_path}{C['RESET']}")
    print("=" * 60)
    return 0


if __name__ == "__main__":
    sys.exit(main())
