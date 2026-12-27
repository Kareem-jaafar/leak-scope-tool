#!/usr/bin/env python3
"""Tests for the second round of fixes, all offline.

crt.sh suffix matching, the code-chain guard, binary sniffing in fetch_text,
the redirect check, and resume bookkeeping.

    python3 test_hardening.py
"""
import importlib.util
import json
import os
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, filename))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


leakscope = load("leakscope", "recon-leaks.py")
sources = leakscope.wayback_entries.__globals__


def patch_requests(fake):
    """Every request path reads the transport from netguard."""
    import netguard
    netguard.requests = fake
    # Each case downloads the same URL again; the per-run cache must not carry
    # one case's body into the next.
    leakscope.clear_body_cache()

failures = []


def check(label, condition, detail=""):
    if condition:
        print(f"  PASS  {label}")
    else:
        print(f"  FAIL  {label}  {detail}")
        failures.append(label)


class FakeResponse:
    def __init__(self, status=200, text="", url="", headers=None, body=None):
        self.status_code = status
        self.text = text
        self.url = url
        self.headers = headers or {"content-type": "text/plain"}
        self._body = body if body is not None else text.encode()

    def iter_content(self, size):
        for i in range(0, len(self._body), size):
            yield self._body[i:i + size]

    def close(self):
        pass


class FakeRequests:
    """Returns the queued responses in order, so a redirect chain can be driven."""

    def __init__(self, response):
        self.responses = response if isinstance(response, list) else [response]
        self.calls = []

    def get(self, url, params=None, timeout=None, headers=None, stream=False, **kwargs):
        self.calls.append({"url": url, "params": params})
        if len(self.responses) > 1:
            return self.responses.pop(0)
        return self.responses[0]


def test_crtsh_suffix():
    print("crt.sh: subdomain suffix")
    rows = [
        {"name_value": "www.example.com"},
        {"name_value": "evil-example.com"},
        {"name_value": "example.com"},
        {"name_value": "*.api.example.com\napi.example.com"},
        {"name_value": "notexample.com"},
    ]
    fake = FakeRequests(FakeResponse(200, json.dumps(rows)))
    patch_requests(fake)
    hosts = sources["crtsh_subdomains"]("example.com")
    check("a real subdomain is kept", "www.example.com" in hosts, str(hosts))
    check("a wildcard entry is cleaned", "api.example.com" in hosts, str(hosts))
    check("a lookalike domain is rejected", "evil-example.com" not in hosts, str(hosts))
    check("another lookalike is rejected", "notexample.com" not in hosts, str(hosts))
    check("the apex itself is not a subdomain", "example.com" not in hosts, str(hosts))


def test_code_chain():
    print("code chains")
    for html in (
        "<pre>password = this.form.password.value</pre>",
        "<pre>password = form.password.value;</pre>",
        "<pre>DB_PASSWORD = document.forms[0].value;</pre>",
    ):
        check(f"rejected: {html[6:40]}", leakscope.scan_text(html, "http://x/a") == [],
              str([f["type"] for f in leakscope.scan_text(html, "http://x/a")]))
    kept = leakscope.scan_text("<pre>DB_PASSWORD=hunter2Secret</pre>", "http://x/a")
    check("a real unquoted password is still caught", len(kept) == 1, str(kept))


def test_fetch_text():
    print("fetch_text")
    # .env served as octet-stream must be read, not skipped.
    body = b"DB_PASSWORD=hunter2Secret\n"
    fake = FakeRequests(FakeResponse(
        200, body.decode(), url="https://example.com/.env",
        headers={"content-type": "application/octet-stream"}))
    patch_requests(fake)
    text = leakscope.fetch_text("https://example.com/.env", stay_on="example.com")
    check("octet-stream is read when the bytes are text", "DB_PASSWORD" in text,
          repr(text[:60]))

    # A NUL byte means binary, whatever the content type says.
    binary = FakeResponse(200, "", url="https://example.com/.env",
                          headers={"content-type": "text/plain"},
                          body=b"\x00\x01\x02binary")
    patch_requests(FakeRequests(binary))
    check("a body with NUL bytes is skipped",
          leakscope.fetch_text("https://example.com/.env", stay_on="example.com") == "")

    # A redirect off the target is refused before the next hop is requested.
    off = FakeResponse(302, "", url="https://example.com/.env",
                       headers={"content-type": "text/html",
                                "location": "https://evil.example.net/x"})
    fake = FakeRequests(off)
    patch_requests(fake)
    check("a redirect off the target is refused",
          leakscope.fetch_text("https://example.com/.env", stay_on="example.com") == "")
    check("the off-target host was never contacted", len(fake.calls) == 1,
          str([call["url"] for call in fake.calls]))

    # The same for an address that is not public at all.
    internal = FakeResponse(302, "", url="https://example.com/.env",
                            headers={"location": "http://169.254.169.254/latest/meta-data/"})
    fake = FakeRequests(internal)
    patch_requests(fake)
    check("a redirect to a metadata address is refused",
          leakscope.fetch_text("https://example.com/.env", stay_on="example.com") == "")
    check("the metadata host was never contacted", len(fake.calls) == 1,
          str([call["url"] for call in fake.calls]))

    # A redirect that stays inside the target is followed.
    hop = FakeResponse(302, "", url="https://example.com/.env",
                       headers={"location": "https://cdn.example.com/x"})
    body = FakeResponse(200, "SECRET=1", url="https://cdn.example.com/x",
                        headers={"content-type": "text/plain"})
    patch_requests(FakeRequests([hop, body]))
    check("a redirect inside the target is allowed",
          "SECRET=1" in leakscope.fetch_text("https://example.com/.env",
                                             stay_on="example.com"))


def test_resume():
    print("resume")
    import tempfile
    state = {
        "target": "example.com", "dorks_done": ["d1"], "processed": {"http://a"},
        "found": [{"type": "Generic Password"}], "seen_secrets": {"abc"},
        "pages_analyzed": 3, "dorks_served": 2, "dorks_empty": 1, "dorks_failed": 4,
    }
    args = type("Args", (), {"state": ""})()
    with tempfile.TemporaryDirectory() as directory:
        path = os.path.join(directory, "scan-state.json")
        args.state = path
        leakscope.save_state(state, args)
        saved = leakscope.load_state(path)
        check("the target is stored", saved["target"] == "example.com")
        check("the dork counters are stored",
              (saved["dorks_served"], saved["dorks_empty"], saved["dorks_failed"]) == (2, 1, 4),
              str(saved))
        check("a resumed scan can still see it was served",
              leakscope.scan_outcome({"found": [], "dorks_served": saved["dorks_served"]}) == 0,
              "SCAN INCOMPLETE would be wrong here")



class FakePage:
    """The little of a Playwright page analyze_source touches."""

    def __init__(self, final_url, content):
        self.url = final_url
        self._content = content
        self.closed = False

    def goto(self, url, timeout=None, wait_until=None):
        return FakeResponse(200, "", url=url, headers={"content-type": "text/html"})

    def content(self):
        return self._content

    def eval_on_selector_all(self, selector, script):
        return []

    def close(self):
        self.closed = True


class FakeContext:
    def __init__(self, page):
        self.page = page

    def new_page(self):
        return self.page


def test_scan_outcome():
    print("exit codes")
    check("an interrupted scan exits 130 even with findings",
          leakscope.scan_outcome({"interrupted": True,
                                  "found": [{"risk": "HIGH"}],
                                  "dorks_served": 5}) == 130)
    check("an interrupted scan exits 130 with nothing found",
          leakscope.scan_outcome({"interrupted": True, "found": [],
                                  "dorks_served": 5}) == 130)
    check("a real finding still exits 1",
          leakscope.scan_outcome({"found": [{"risk": "HIGH"}], "dorks_served": 1}) == 1)
    check("an INFO archive note alone does not exit 1",
          leakscope.scan_outcome({"found": [{"risk": "INFO"}], "dorks_served": 3}) == 0)
    check("an INFO note does not hide a real finding",
          leakscope.scan_outcome({"found": [{"risk": "INFO"}, {"risk": "MEDIUM"}],
                                  "dorks_served": 3}) == 1)
    check("no provider answered still exits 3",
          leakscope.scan_outcome({"found": [], "dorks_served": 0}) == 3)


def test_host_in_scope():
    print("redirect scope")
    check("the target itself is in scope",
          leakscope.host_in_scope("example.com", "example.com"))
    check("a subdomain is in scope",
          leakscope.host_in_scope("cdn.example.com", "example.com"))
    check("a lookalike domain is not",
          not leakscope.host_in_scope("evil-example.com", "example.com"))
    check("another host is not",
          not leakscope.host_in_scope("evil.example.net", "example.com"))
    check("no scope means nothing to enforce",
          leakscope.host_in_scope("anything.example", ""))


def test_browser_redirect():
    print("the browser follows redirects too")
    off = FakePage("https://evil.example.net/landing",
                   "<pre>DB_PASSWORD=hunter2Secret</pre>")
    found = leakscope.analyze_source(FakeContext(off), "https://example.com/a.html",
                                     stay_on="example.com")
    check("a page that lands on another host is not read", found == [], str(found))
    check("it is closed anyway", off.closed)

    same = FakePage("https://cdn.example.com/landing",
                    "<pre>DB_PASSWORD=hunter2Secret</pre>")
    found = leakscope.analyze_source(FakeContext(same), "https://example.com/a.html",
                                     stay_on="example.com")
    check("a page that stays on the target is read", len(found) == 1, str(found))



def test_report_rendering():
    print("the report with an INFO archive note")
    reports = load("reports", "report.py")
    check("an empty scan says no secrets were found",
          reports.headline([]) == "No exposed secrets were found in the pages that were read.")
    note = [{"type": "Archived Binary File", "risk": "INFO", "confidence": "HIGH",
             "url": "https://example.com/dump.sqlite", "value": "",
             "source": "Wayback archive", "archived_at": "20200101000000"}]
    sentence = reports.headline(note)
    check("an INFO note alone is not reported as a leak",
          sentence.startswith("No exposed secrets were found"), sentence)
    check("the sentence says the binary was not downloaded",
          "not downloaded" in sentence, sentence)
    check("a real finding still leads the sentence",
          reports.headline(note + [{"type": "AWS Access Key", "risk": "HIGH",
                                    "confidence": "HIGH",
                                    "url": "https://example.com/.env"}]
                           ).startswith("1 high finding"),
          reports.headline(note + [{"risk": "HIGH", "confidence": "HIGH",
                                    "url": "https://example.com/.env"}]))
    document = reports.markdown_report({
        "tool": "LeakScope", "version": "2.4",
        "scan": {"target": "example.com", "pages_analyzed": 3, "dorks": 12,
                 "dorks_served": 5, "dorks_empty": 5, "dorks_failed": 7,
                 "subdomains": [], "subdomains_scanned": []},
        "search": {"providers": [], "dorks_served_by": {"startpage": 5}},
        "findings": note,
    })
    check("the INFO note is in the appendix table", "| F-001 | INFO |" in document,
          document[document.find("Appendix"):][:200])
    check("the INFO note gets its own row in the severity table",
          "| INFO | 1 |" in document, "severity table missing INFO")
    check("the report says the binary was not downloaded",
          "not downloaded" in document)


def main():
    test_crtsh_suffix()
    test_report_rendering()
    test_scan_outcome()
    test_host_in_scope()
    test_browser_redirect()
    test_code_chain()
    test_fetch_text()
    test_resume()
    print()
    if failures:
        print(f"{len(failures)} FAILED")
        return 1
    print("all checks passed")
    return 0


def test_suite():
    assert main() == 0


if __name__ == "__main__":
    sys.exit(main())
