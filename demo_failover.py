#!/usr/bin/env python3
"""Deterministic failover demo for LeakScope.

Provider 1 is the real Google provider. On this network Google answers with a
captcha, so it fails exactly the way it failed in the before-run. Provider 2 is
a local test index that serves two pages from this folder, one with secrets and
one clean, so the failover path can be watched end to end without depending on
any search engine staying up.

    python3 demo_failover.py
"""
import http.server
import importlib.util
import os
import re
import socketserver
import sys
import threading
import time
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import search_layer as sl

_spec = importlib.util.spec_from_file_location(
    "recon_leaks", os.path.join(os.path.dirname(os.path.abspath(__file__)), "recon-leaks.py"))
leakscope = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(leakscope)


class LocalIndex(sl.SearchProvider):
    """A two-page 'search engine' that honours site: and returns local URLs."""

    name = "local-index"
    min_interval = 0.0

    def __init__(self, base_url, site="127.0.0.1"):
        super().__init__()
        self.base_url = base_url
        self.site = site

    def search(self, query, limit):
        match = re.search(r"site:([\w.\-:]+)", query)
        if match and match.group(1) != self.site:
            return []
        return [
            sl.SearchResult(f"{self.base_url}/fixture.html", "secrets page", self.name),
            sl.SearchResult(f"{self.base_url}/clean.html", "documentation page", self.name),
        ][:limit]


def serve(directory):
    handler = lambda *a, **kw: http.server.SimpleHTTPRequestHandler(*a, directory=directory, **kw)
    httpd = socketserver.TCPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, f"http://127.0.0.1:{httpd.server_address[1]}"


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    httpd, base = serve(here)
    target = "127.0.0.1"

    args = type("Args", (), {
        "timeout": 10, "redact": True, "max_pages": 3, "min_delay": 0, "max_delay": 0,
        "canary_domain": target,
    })()

    with leakscope.sync_playwright() as playwright:
        pool = sl.BrowserPool(playwright, names=["chromium"], headless=True)
        google = sl.GoogleProvider(pool, timeout=10)
        local = LocalIndex(base, site=target)
        layer = sl.SearchLayer([google, local], canary_domain=target,
                               providers_per_dork=2, browser=pool)

        print("== provider check")
        for entry in layer.self_check():
            print(f"   {entry['provider']:<12} {entry['status']:<11} {entry['detail'][:90]}")

        state = {
            "found": [], "processed": set(), "started": 0, "step": 0,
            "total_steps": 3, "pages_analyzed": 0, "dorks_served": 0,
            "dorks_failed": 0, "dorks_empty": 0, "blocked_queries": 0,
            "errors": 0, "provider_usage": {}, "providers": [], "pool": pool,
            "dorks": leakscope.dorks_for(["env-config"])[:3],
            "categories": ["env-config"], "seen_secrets": set(),
            "started_iso": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "started": time.time(),
        }
        print(f"== running {len(state['dorks'])} dorks")
        leakscope.run_search_phase(layer, target, state, args)
        state["providers"] = layer.report()
        state["queries_sent"] = layer.queries
        state["browser_rotations"] = layer.rotations
        state["browser"] = pool.summary()
        pool.close()

    report_args = type("Args", (), {"no_github": True, "redact": True,
                                    "canary_domain": target})()
    data = leakscope.build_report(target, state, report_args)
    with open(os.path.join(here, "sample-report.json"), "w", encoding="utf-8") as handle:
        leakscope.write_report(data, handle.name)
    with open(os.path.join(here, "sample-report.md"), "w", encoding="utf-8") as handle:
        handle.write(leakscope.markdown_report(data))
    print("\n== reports written: sample-report.json, sample-report.md")

    print("\n== result")
    print(f"   dorks served     : {state['dorks_served']} of {len(state['dorks'])}")
    print(f"   dorks failed     : {state['dorks_failed']}")
    print(f"   pages analyzed   : {state['pages_analyzed']}")
    print(f"   findings         : {len(state['found'])}")
    print(f"   served by        : {state['provider_usage']}")
    print(f"   exit code        : {leakscope.scan_outcome(state)}")
    for entry in state["providers"]:
        print(f"   {entry['provider']:<12} {entry['status']:<11} {entry['detail'][:80]}")
    httpd.shutdown()
    return 0


if __name__ == "__main__":
    sys.exit(main())
