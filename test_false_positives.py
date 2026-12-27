#!/usr/bin/env python3
"""Tests for the false-positive filters.

Every check here is a value or a page that a naive regex would report and a
useful scanner must not. No browser, no network.

    python3 test_false_positives.py      # exit 0 = all pass, 1 = something failed
"""
import importlib.util
import os
import sys
import time
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(os.path.abspath(__file__))


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, filename))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


leakscope = load("leakscope", "recon-leaks.py")
report = load("report", "report.py")

failures = []


def check(label, condition, detail=""):
    if condition:
        print(f"  PASS  {label}")
    else:
        print(f"  FAIL  {label}  {detail}")
        failures.append(label)


def types_on(html, url="http://fixture/page"):
    return [f["type"] for f in leakscope.scan_text(html, url)]


def test_known_examples():
    print("known example values")
    check("AWS's own documentation key is ignored",
          types_on("<pre>AKIAIOSFODNN7EXAMPLE</pre>") == [])
    check("Google's documentation API key is ignored",
          types_on('<script>apiKey = "AIzaSyDdI0hCZtE6vySjMm-WEfRq3CPzqKqqsHI"</script>') == [])
    for value in ("changeme", "test123", "your_key_here", "redacted", "sample1234"):
        check(f'password "{value}" is ignored',
              types_on(f'<pre>password = "{value}"</pre>') == [])


def test_structural():
    print("structural validation")
    check("a short AKIA-shaped value is not an AWS key",
          types_on("<pre>AKIA1234567890ABCD</pre>") == [])
    check("an AWS key with lowercase letters is not an AWS key",
          types_on("<pre>AKIAabcdefghijklmnop</pre>") == [])
    check("an incomplete private key block is not a key",
          types_on("<pre>-----BEGIN RSA PRIVATE KEY-----short</pre>") == [])
    check("a connection string without credentials is not a leak",
          types_on("<pre>postgres://localhost:5432/app</pre>") == [])
    check("a password made only of digits is not a password",
          types_on("<pre>password = 1234567890</pre>") == [])
    check("a variable reference is not a password",
          types_on("<pre>password = ${DB_PASSWORD}</pre>") == [])
    check("an AIza value of the wrong length is not a Firebase key",
          types_on("<script>apiKey = 'AIzaShortValue'</script>") == [])


def test_documentation_context():
    print("documentation context")
    page = (
        "<html><body><h1>How to rotate a key</h1>"
        "<p>For example, a config might contain "
        'password = "Tr0ub4dor&3-CorrectHorse" before you rotate it.</p></body></html>'
    )
    check("a value inside an explaining sentence is dropped", types_on(page) == [])

    page = (
        "<html><body><h1>staging config</h1>"
        '<pre>password = "Tr0ub4dor&3-CorrectHorse"</pre></body></html>'
    )
    check("the same value without the explanation is kept",
          types_on(page) == ["Generic Password"])


def test_confidence():
    print("confidence")
    page = '<html><body><pre>password = "Tr0ub4dor&3-CorrectHorse"</pre></body></html>'
    normal = leakscope.scan_text(page, "http://app.example.com/config")[0]
    docs = leakscope.scan_text(page, "http://example.com/docs/config")[0]
    check("a config page gets more confidence than a docs page",
          leakscope.CONFIDENCE_ORDER_FOR_TEST if False else
          ("HIGH", "MEDIUM", "LOW").index(normal["confidence"])
          < ("HIGH", "MEDIUM", "LOW").index(docs["confidence"]),
          f'{normal["confidence"]} vs {docs["confidence"]}')
    check("a weak password is not high confidence",
          leakscope.scan_text('<pre>password = "abcdef1"</pre>',
                              "http://example.com/a")[0]["confidence"] != "HIGH")


def test_dedup_across_pages():
    print("deduplication across pages")
    seen = set()
    page = '<html><body><pre>password = "Tr0ub4dor&3-CorrectHorse"</pre></body></html>'
    first = leakscope.scan_text(page, "http://a.example.com/one", seen_secrets=seen)
    second = leakscope.scan_text(page, "http://b.example.com/two", seen_secrets=seen)
    check("the first page reports it", len(first) == 1)
    check("the second page does not", second == [])
    check("the fingerprint is stable",
          first[0]["fingerprint"] == leakscope.scan_text(
              page, "http://c.example.com/three")[0]["fingerprint"])


def test_report_shape():
    print("report shape")
    findings = [
        {"url": "http://example.com/a", "type": "Generic Password", "risk": "MEDIUM",
         "confidence": "LOW", "value": "ab****", "context": "", "source": "startpage Source Analysis"},
        {"url": "http://example.com/b", "type": "Database URL", "risk": "CRITICAL",
         "confidence": "HIGH", "value": "de****", "context": "", "source": "bing Source Analysis"},
    ]
    data = {
        "tool": "LeakScope", "version": "2.1",
        "scan": {"target": "example.com", "started_at": "", "finished_at": "",
                 "duration_seconds": 1, "dorks": 2, "dorks_served": 2, "dorks_empty": 0,
                 "dorks_failed": 0, "pages_analyzed": 2, "values_redacted": True,
                 "categories": ["env-config"]},
        "search": {"providers": [{"provider": "startpage", "kind": "browser",
                                  "status": "ready", "detail": "", "queries": 2,
                                  "results": 3}],
                   "dorks_served_by": {"startpage": 2}, "queries_sent": 2,
                   "browser": "chromium"},
        "findings": findings,
    }
    text = report.markdown_report(data)
    check("the executive summary leads", text.index("## Executive summary") < text.index("## Findings"))
    check("the critical finding is ranked first",
          text.index("Database URL") < text.index("Generic Password"))
    check("every finding carries a fix", text.count("**Fix.**") == 2)
    check("the appendix lists everything", "## Appendix" in text)
    check("scan metadata names the providers", "startpage" in text and "## Scan metadata" in text)
    check("the headline counts the critical finding", "critical" in text.split("## Executive")[1][:200])


def test_duration_and_headline():
    print("report header consistency")
    started = datetime.now(timezone.utc) - timedelta(seconds=30)
    state = {
        "found": [], "started_iso": started.isoformat(timespec="seconds"),
        "started": time.time() - 30, "pages_analyzed": 0, "dorks_served": 0,
        "dorks_empty": 0, "dorks_failed": 0, "blocked_queries": 0, "errors": 0,
        "provider_usage": {}, "providers": [], "queries_sent": 0,
        "browser_rotations": 0, "browser": "chromium", "dorks": [],
        "categories": ["env-config"],
    }
    args = type("Args", (), {"no_github": True, "redact": True,
                             "canary_domain": "example.com"})()
    data = leakscope.build_report("example.com", state, args)
    scan = data["scan"]
    printed = (datetime.fromisoformat(scan["finished_at"])
               - datetime.fromisoformat(scan["started_at"])).total_seconds()
    check("the duration matches the printed start and finish",
          abs(scan["duration_seconds"] - printed) <= 1.0,
          f'{scan["duration_seconds"]}s vs {printed}s')

    findings = [
        {"risk": "CRITICAL", "confidence": "HIGH", "type": "Database URL", "url": "u1", "value": "v"},
        {"risk": "CRITICAL", "confidence": "HIGH", "type": "Private Key", "url": "u2", "value": "v"},
        {"risk": "HIGH", "confidence": "HIGH", "type": "AWS Access Key", "url": "u3", "value": "v"},
        {"risk": "MEDIUM", "confidence": "LOW", "type": "Generic Password", "url": "u4", "value": "v"},
    ]
    sentence = report.headline(findings)
    for level in ("critical", "high", "medium"):
        check(f"the headline names the {level} count", level in sentence, sentence)
    check("the headline does not claim more than the table",
          "2 critical" in sentence and "1 high" in sentence and "1 medium" in sentence, sentence)
    check("no severity is silently dropped",
          set(report.severity_counts(findings)) == {"CRITICAL", "HIGH", "MEDIUM"})


def test_redaction_sentence():
    print("redaction sentence")
    base = {"tool": "LeakScope", "version": "2.1",
            "scan": {"target": "example.com", "started_at": "", "finished_at": "",
                     "duration_seconds": 1, "dorks": 0, "dorks_served": 0,
                     "dorks_empty": 0, "dorks_failed": 0, "pages_analyzed": 0,
                     "categories": []},
            "search": {"providers": [], "dorks_served_by": {}, "queries_sent": 0,
                       "browser": ""},
            "findings": []}
    masked = dict(base, scan=dict(base["scan"], values_redacted=True))
    full = dict(base, scan=dict(base["scan"], values_redacted=False))
    check("with --redact the report says both are masked",
          "masked in both" in report.markdown_report(masked))
    check("without --redact the report says the values are in full",
          "shown in full" in report.markdown_report(full))
    check("the two sentences never both appear",
          "shown in full" not in report.markdown_report(masked)
          and "masked in both" not in report.markdown_report(full))


def main():
    test_known_examples()
    test_structural()
    test_documentation_context()
    test_confidence()
    test_dedup_across_pages()
    test_report_shape()
    test_duration_and_headline()
    test_redaction_sentence()
    print()
    if failures:
        print(f"{len(failures)} FAILED")
        return 1
    print("all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
