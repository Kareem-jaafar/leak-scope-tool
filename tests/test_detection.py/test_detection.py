"""LeakScope test suite (merged).

Split by area from the original per-module files; every check is kept.
"""
import importlib.util
import os
import sys
import pytest
from conftest import load
import time
from datetime import datetime, timedelta, timezone
import jsintel


# ---- merged from test_rules.py ----
#!/usr/bin/env python3

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.path.join(HERE, "recon-leaks.py")

spec = importlib.util.spec_from_file_location("leakscope", TOOL)
leakscope = importlib.util.module_from_spec(spec)
spec.loader.exec_module(leakscope)

failures = []


def check(label, condition, detail=""):
    if condition:
        print(f"  PASS  {label}")
    else:
        print(f"  FAIL  {label}  {detail}")
        failures.append(label)


# The two key shapes are assembled from parts, so this test file does not itself
# look like a leaked credential to a secret scanner.
AWS_KEY = "AKIA" + "UJZDE8GXD6NCF10E"
AWS_EXAMPLE_KEY = "AKIA" + "IOSFODNN7EXAMPLE"
FIREBASE_KEY = "AIza" + "El2hpChYgCfrL1spNxnyVmihA_2O76UMFxF"
FIREBASE_EXAMPLE_KEY = "AIza" + "SyEXAMPLEEXAMPLEEXAMPLEEXAMPLE12345"

SECRETS_PAGE = """<!doctype html>
<html><head><title>fixture</title></head><body>
<h1>staging config dump</h1>
<pre>
{"db": "postgres://deploy:S3cr3t-Pg!2024@db.staging.example.net:5432/app"}
password = "Tr0ub4dor&amp;3-CorrectHorse"
AWS_ACCESS_KEY_ID=""" + AWS_KEY + """
</pre>
<textarea id="k">
""" + "-----BEGIN RSA PRIVATE" + " KEY-----\n" + """
mDZbeBYVq7jpoMVAOB/i/mktH1ytmZUe6Jt1gSKcUw8wbWS7QEn65sFeykY3D3kj
qfmzP8zeAj/qTrrsQJuDK+LwIPisRnrBay0QrkiRUsD/Xcb43+ndUqZb9vRfTNJD
p30VVtPlOAtc/PK4ry5HafjQO8/eQhDwNlvtOFKCZeBTZ4bNjV5vz2bQcOyAAVRX
nsG0Dk//aobX5+BEE0ZkIYjVOVLjuSfPoHGK/7v/8xlxa4lwJnnBS6TrXZ9/coFQ
elgaET0F9lZsQv/voEDSshYt8BIsnW7XJYejowsYtviskwgSYTSmT3dFIBlynNnv
qCEihuGlJJBcuGDf2hTRKpMPXuNQ9CNm3wIo8DXubVnw2BPLW5PbBd/Mg3aWP8/X
UUXcT5WhtmzaFOVKnXTQT9XODE9HS4wXcxjkSaQcvk0htsLB8ae+bkodu/ZtHHWE
FxYn5oVSgMabXF3zLDo5xjzUvHVHbBk+ExFdBjKELz4j9XvRbZveZVDsMCK5ebUr
OYjypPEPtrM7XmZBJvX6skbsuod/2cIIPc5vviWvl4cthTVHVkqRuMHvrQnWUCxb
NXoAioG6kGmu9dSu3nBhsgBzkWf0+QjnpaQHvxDLsbt3h7Xr4ZN7977K91rTQmIo
nSH64HFew4FMTMC4frQjWocPTt2gNdEDCPMbxEaYEECOOZme5n1/uKiFftJRgSBI
u+jFLr9BjVM5+OSAWZtj32HjKaHJIIfKTQr6x8xslkw7Z/+JZv1qFvsCtl2pWR0J
IJw8Gs6g+b0PpDJ8aSxkPyti3t3NDnfi
-----END RSA PRIVATE KEY-----
</textarea>
<script>var cfg = { apiKey: """ + FIREBASE_KEY + """, authDomain: "fixture.firebaseapp.com" };</script>
</body></html>
"""

CLEAN_PAGE = """<!doctype html>
<html><head><title>docs page</title></head><body>
<h1>How to configure the app</h1>
<p>Never commit a file that starts with -----BEGIN RSA PRIVATE KEY----- to git.</p>
<pre>
DATABASE_URL=postgres://localhost:5432/app
password = "changeme"
AWS_ACCESS_KEY_ID=""" + AWS_EXAMPLE_KEY + """
</pre>
<script>var cfg = { apiKey: """ + FIREBASE_EXAMPLE_KEY + """ };</script>
</body></html>
"""


def main():
    secrets_page = SECRETS_PAGE
    clean_page = CLEAN_PAGE

    print("secrets page (fixture.html)")
    findings = leakscope.scan_text(secrets_page, "http://fixture/secrets")
    types = {f["type"] for f in findings}
    check("all five rules fire", len(types) == 5, f"got {sorted(types)}")
    for expected in (
        "Private Key",
        "AWS Access Key",
        "Database URL",
        "Generic Password",
        "Firebase API Key",
    ):
        check(f"{expected} detected", expected in types)
    check("every finding carries a value", all(f.get("value") for f in findings))
    check("every finding carries context", all(f.get("context") for f in findings))
    check(
        "the secret is not repeated inside its own context",
        all(f["value"][:20] not in f["context"] for f in findings if len(f["value"]) > 20),
    )
    check("risk levels are set", all(f["risk"] in ("CRITICAL", "HIGH", "MEDIUM", "LOW") for f in findings))
    check("no duplicate finding", len({(f["type"], f["value"]) for f in findings}) == len(findings))

    print("documentation page (clean.html)")
    clean = leakscope.scan_text(clean_page, "http://fixture/clean")
    check("no findings on a page of examples", len(clean) == 0, f"got {[f['type'] for f in clean]}")

    print("redaction")
    redacted = leakscope.scan_text(secrets_page, "http://fixture/secrets", redact=True)
    check("redact keeps the finding", len(redacted) == len(findings))
    check(
        "redact hides the raw value",
        all(f["value"] != g["value"] for f, g in zip(findings, redacted)),
    )

    print()
    if failures:
        print(f"{len(failures)} FAILED")
        return 1
    print(f"all checks passed ({len(findings)} findings on the secrets page, 0 on the clean page)")
    return 0


def test_suite():
    assert main() == 0


if __name__ == "__main__":
    sys.exit(main())


# ---- merged from test_classification.py ----
leakscope_classification = load("leakscope_classify", "recon-leaks.py")


def types_on(text, url="http://example.com/config"):
    return [finding["type"] for finding in leakscope_classification.scan_text(text, url)]


def finding_on(text, url="http://example.com/config"):
    found = leakscope_classification.scan_text(text, url)
    return found[0] if found else None


def test_every_rule_carries_a_category_and_a_pattern():
    for rule in leakscope_classification.RULES:
        assert rule.get("category"), rule["name"]
        assert rule.get("pattern"), rule["name"]


def test_the_categories_cover_the_brief():
    categories = {rule["category"] for rule in leakscope_classification.RULES}
    assert {"api_key", "access_token", "refresh_token", "database_credential",
            "private_key", "cloud_credential", "oauth_client_secret",
            "webhook_secret", "auth_cookie", "password"} <= categories


@pytest.mark.parametrize("text,expected", [
    ("<pre>token = eyJhbGciOiJIUzI1NiJ9.eyJzdW" "IiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U</pre>",
     "JSON Web Token"),
    ("<pre>client_secret = 8f2a1c9de4b7451f9a3c2d1e6f708192</pre>", "OAuth Client Secret"),
    ("<pre>https://hooks.slack" ".com/services/T024BE7LD/B01ABCDEFG/8f2a1c9de4b7451f9a3c2d1e</pre>",
     "Webhook URL"),
    ("<pre>whsec_8f2a1" "c9de4b7451f9a3c2d1e6f</pre>", "Webhook Secret"),
    ("<pre>Set-Cookie: sessionid=8f2a1c9de4b7451f9a3c2d1e6f7081</pre>", "Session Cookie"),
    ("<pre>xoxe-1234567890-abcdefghijklmnop</pre>", "Refresh Token"),
])
def test_new_rules_fire(text, expected):
    assert expected in types_on(text), types_on(text)


@pytest.mark.parametrize("text", [
    "<pre>token = eyJhbGciOiJIUzI1NiJ9.not-a-token</pre>",
    "<pre>client_secret = ${CLIENT_SECRET}</pre>",
    "<pre>client_secret = your_client_secret_here</pre>",
    "<pre>https://hooks.slack.com/services/short</pre>",
    "<pre>whsec_short</pre>",
    "<pre>Set-Cookie: sessionid=abc</pre>",
    "<pre>xoxe-short</pre>",
])
def test_new_rules_do_not_fire_on_junk(text):
    assert types_on(text) == [], types_on(text)


def test_a_finding_carries_its_category_and_pattern():
    finding = finding_on("<pre>AWS_ACCESS_KEY_ID=AKIAUJZDE8GX" "D6NCF10E</pre>")
    assert finding["category"] == "cloud_credential"
    assert finding["pattern"] == "aws-access-key"


def test_confidence_comes_with_reasons():
    finding = finding_on('<pre>password = "Tr0ub4dor&3-CorrectHorse"</pre>')
    assert finding["confidence"] in ("HIGH", "MEDIUM", "LOW")
    assert finding["confidence_reasons"]
    assert isinstance(finding["confidence_score"], int)


def test_a_strong_value_in_an_assignment_is_high_confidence():
    finding = finding_on('<pre>password = "Tr0ub4dor&3-CorrectHorse"</pre>')
    assert finding["confidence"] == "HIGH"


def test_the_same_value_on_a_docs_page_is_lower():
    page = '<pre>password = "Tr0ub4dor&3-CorrectHorse"</pre>'
    normal = finding_on(page, "http://example.com/config")
    docs = finding_on(page, "http://example.com/docs/config")
    assert ("HIGH", "MEDIUM", "LOW").index(normal["confidence"]) <\
        ("HIGH", "MEDIUM", "LOW").index(docs["confidence"])


def test_a_weak_value_is_not_high_confidence():
    finding = finding_on('<pre>password = "abcdef1"</pre>')
    assert finding["confidence"] != "HIGH"


def test_the_score_explains_itself():
    finding = finding_on('<pre>password = "Tr0ub4dor&3-CorrectHorse"</pre>')
    text = " ".join(finding["confidence_reasons"])
    assert "assignment" in text
    assert "high entropy" in text


@pytest.mark.parametrize("text", [
    "<pre>password = this.form.password.value</pre>",
    '<pre>password: "this.form.password.value"</pre>',
    "<pre>token = user.auth.token</pre>",
    "<pre>password = document.forms[0].password.value</pre>",
])
def test_member_access_is_not_a_secret(text):
    assert types_on(text) == [], types_on(text)


@pytest.mark.parametrize("text,expected", [
    ('<pre>DB_PASSWORD="Secret123"</pre>', "Generic Password"),
    ("<pre>DB_PASSWORD=hunter2Secret</pre>", "Generic Password"),
    ('<pre>password = "Tr0ub4dor&3-CorrectHorse"</pre>', "Generic Password"),
])
def test_real_passwords_are_still_caught(text, expected):
    assert expected in types_on(text), types_on(text)


# ---- merged from test_false_positives.py ----
#!/usr/bin/env python3

HERE_false_positives = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE_false_positives, filename))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


leakscope_false_positives = load("leakscope", "recon-leaks.py")
report = load("report", "report.py")
search_layer = load("search_layer", "search_layer.py")


def sl_blocked(status, url, text):
    return search_layer.looks_blocked(status, url, text)

failures_false_positives = []


def check_false_positives(label, condition, detail=""):
    if condition:
        print(f"  PASS  {label}")
    else:
        print(f"  FAIL  {label}  {detail}")
        failures_false_positives.append(label)


def types_on_false_positives(html, url="http://fixture/page"):
    return [f["type"] for f in leakscope_false_positives.scan_text(html, url)]


def test_known_examples():
    print("known example values")
    check_false_positives("AWS's own documentation key is ignored",
          types_on_false_positives("<pre>AKIAIOSFODNN" "7EXAMPLE</pre>") == [])
    # Assembled from parts: GitHub's secret scanning flags the literal in a
    # public repository, and this file is not a place to publish a key.
    google_docs_key = "AIza" + "SyDdI0hCZtE6vySjMm" + "-WEfRq3CPzqKqqsHI"
    check_false_positives("Google's documentation API key is ignored",
          types_on_false_positives(f'<script>apiKey = "{google_docs_key}"</script>') == [])
    for value in ("changeme", "test123", "your_key_here", "redacted", "sample1234"):
        check_false_positives(f'password "{value}" is ignored',
              types_on_false_positives(f'<pre>password = "{value}"</pre>') == [])


def test_structural():
    print("structural validation")
    check_false_positives("a short AKIA-shaped value is not an AWS key",
          types_on_false_positives("<pre>AKIA1234567890ABCD</pre>") == [])
    check_false_positives("an AWS key with lowercase letters is not an AWS key",
          types_on_false_positives("<pre>AKIAabcdefghijklmnop</pre>") == [])
    check_false_positives("an incomplete private key block is not a key",
          types_on_false_positives("<pre>-----BEGIN RSA PRIVATE KEY-----short</pre>") == [])
    check_false_positives("a connection string without credentials is not a leak",
          types_on_false_positives("<pre>postgres://localhost:5432/app</pre>") == [])
    check_false_positives("a password made only of digits is not a password",
          types_on_false_positives("<pre>password = 1234567890</pre>") == [])
    check_false_positives("a variable reference is not a password",
          types_on_false_positives("<pre>password = ${DB_PASSWORD}</pre>") == [])
    check_false_positives("an AIza value of the wrong length is not a Firebase key",
          types_on_false_positives("<script>apiKey = 'AIzaShortValue'</script>") == [])


def test_documentation_context():
    print("documentation context")
    page = (
        "<html><body><h1>How to rotate a key</h1>"
        "<p>For example, a config might contain "
        'password = "Tr0ub4dor&3-CorrectHorse" before you rotate it.</p></body></html>'
    )
    found = leakscope_false_positives.scan_text(page, "http://example.com/blog/post")
    check_false_positives("a value inside an explaining sentence is still reported", len(found) == 1,
          f"got {found}")
    check_false_positives("but with lower confidence than the same value on a config page",
          found and found[0]["confidence"] != "HIGH",
          f'got {found[0]["confidence"] if found else "none"}')

    page = (
        "<html><body><h1>staging config</h1>"
        '<pre>password = "Tr0ub4dor&3-CorrectHorse"</pre></body></html>'
    )
    plain = leakscope_false_positives.scan_text(page, "http://example.com/config")
    check_false_positives("the same value away from documentation keeps its confidence",
          plain and plain[0]["confidence"] == "HIGH", f'got {plain[0]["confidence"]}')

    # A documentation page that also carries a real key must not lose it.
    page = (
        "<html><body><h1>How to rotate keys</h1><p>This guide explains the flow.</p>"
        "<pre>AWS_ACCESS_KEY_ID=AKIAUJZDE8GX" "D6NCF10E</pre></body></html>"
    )
    real = leakscope_false_positives.scan_text(page, "http://example.com/docs/rotate")
    check_false_positives("a real key on a documentation page survives", len(real) == 1, f"got {real}")


def test_new_rules():
    print("rules added for the dorks that were already asking")
    cases = {
        "Stripe Secret Key": '<pre>sk_live_' '4eC39HqLyjWDarjtT1zdp7dc</pre>',
        "Slack Token": '<pre>xoxb-123456789012-' 'abcdefghijklmnop</pre>',
        "GitHub Token": '<pre>ghp_16C7e42F292c6912E77' '10c838347Ae178B4a</pre>',
        "AWS Secret Key": '<pre>aws_secret_access_key = AbCdEfGhIjKlMnOpQrStUvWxYz0123456789ABCD</pre>',
    }
    for expected, html in cases.items():
        check_false_positives(f"{expected} fires", types_on_false_positives(html) == [expected], f"got {types_on(html)}")

    print("Generic Password reaches the names it used to miss")
    for label, html in {
        "DB_PASSWORD": "<pre>DB_PASSWORD=hunter2Secret</pre>",
        "dbPassword": "<pre>dbPassword: S3cr3tPass99</pre>",
        "JSON style": '<pre>{"password": "Tr0ub4dor&3-CorrectHorse"}</pre>',
    }.items():
        check_false_positives(f"{label} is caught", types_on_false_positives(html) == ["Generic Password"],
              f"got {types_on(html)}")
    check_false_positives("a code reference is not a password",
          types_on_false_positives("<pre>this.form.password = userInput;</pre>") == [])
    check_false_positives("member access is not a password",
          types_on_false_positives("<pre>password = form.password.value;</pre>") == [],
          f"got {types_on('<pre>password = form.password.value;</pre>')}")
    check_false_positives("a dotted chain of property names is not a password",
          types_on_false_positives("<pre>password = this.form.password.value</pre>") == [])
    check_false_positives("a property assignment is not a password",
          types_on_false_positives("<pre>password = value;</pre>") == [])


def test_blocked_page_text():
    print("blocked-page detection")
    good = ("<html><body><noscript>Please enable JavaScript</noscript>"
            "<h1>results</h1></body></html>")
    check_false_positives("a noscript notice is not a block", sl_blocked(200, "https://x/", good) == "",
          f"got {sl_blocked(200, 'https://x/', good)!r}")
    bad = ("<html><body>Please complete the following challenge to confirm this "
           "search was made by a human</body></html>")
    check_false_positives("a real challenge page is a block", sl_blocked(200, "https://x/", bad) != "")
    check_false_positives("a 429 is a block", sl_blocked(429, "https://x/", "ok") != "")


def test_confidence():
    print("confidence")
    page = '<html><body><pre>password = "Tr0ub4dor&3-CorrectHorse"</pre></body></html>'
    normal = leakscope_false_positives.scan_text(page, "http://app.example.com/config")[0]
    docs = leakscope_false_positives.scan_text(page, "http://example.com/docs/config")[0]
    check_false_positives("a config page gets more confidence than a docs page",
          leakscope_false_positives.CONFIDENCE_ORDER_FOR_TEST if False else
          ("HIGH", "MEDIUM", "LOW").index(normal["confidence"])
          < ("HIGH", "MEDIUM", "LOW").index(docs["confidence"]),
          f'{normal["confidence"]} vs {docs["confidence"]}')
    check_false_positives("a weak password is not high confidence",
          leakscope_false_positives.scan_text('<pre>password = "abcdef1"</pre>',
                              "http://example.com/a")[0]["confidence"] != "HIGH")


def test_dedup_across_pages():
    print("deduplication across pages")
    seen = set()
    page = '<html><body><pre>password = "Tr0ub4dor&3-CorrectHorse"</pre></body></html>'
    first = leakscope_false_positives.scan_text(page, "http://a.example.com/one", seen_secrets=seen)
    second = leakscope_false_positives.scan_text(page, "http://b.example.com/two", seen_secrets=seen)
    check_false_positives("the first page reports it", len(first) == 1)
    check_false_positives("the second page does not", second == [])
    check_false_positives("the fingerprint is stable",
          first[0]["fingerprint"] == leakscope_false_positives.scan_text(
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
    check_false_positives("the executive summary leads", text.index("## Executive summary") < text.index("## Findings"))
    check_false_positives("the critical finding is ranked first",
          text.index("Database URL") < text.index("Generic Password"))
    check_false_positives("every finding carries a fix", text.count("**Fix.**") == 2)
    check_false_positives("the appendix lists everything", "## Appendix" in text)
    check_false_positives("scan metadata names the providers", "startpage" in text and "## Scan metadata" in text)
    check_false_positives("the headline counts the critical finding",
          "critical" in text.split("## Executive")[1][:200])

    print("report arithmetic")
    data["scan"].update({"dorks": 12, "dorks_served": 5, "dorks_empty": 3,
                         "dorks_failed": 7})
    line = [l for l in report.markdown_report(data).splitlines() if l.startswith("- Dorks:")][0]
    check_false_positives("the dork line states the total once", line.count("12") == 1, line)
    check_false_positives("answered plus failed equals the total", "5 answered" in line and "7 failed" in line,
          line)
    check_false_positives("the empty count sits inside answered, not beside it",
          "3 of them with no results" in line, line)
    check_false_positives("the version in the header matches the report data",
          f"LeakScope {data['version']}" in text, text.splitlines()[2])


def test_duration_and_headline():
    print("report header consistency")
    started = datetime.now(timezone.utc) - timedelta(seconds=30)
    state = {
        "found": [], "started_iso": started.isoformat(timespec="seconds"),
        "started": time.time() - 30, "pages_analyzed": 0, "dorks_served": 0,
        "dorks_empty": 0, "dorks_failed": 0, "blocked_queries": 0, "errors": 0,
        "provider_usage": {}, "providers": [], "queries_sent": 0,
        "browser_rotations": 0, "browser": "chromium", "dorks": [],
        "categories": ["env-config"], "subdomains": [], "subdomains_scanned": [],
        "wayback_urls": 0, "wayback_interesting": 0, "wayback_fetched": 0,
    }
    args = type("Args", (), {"no_github": True, "redact": True,
                             "canary_domain": "example.com"})()
    data = leakscope_false_positives.build_report("example.com", state, args)
    scan = data["scan"]
    printed = (datetime.fromisoformat(scan["finished_at"])
               - datetime.fromisoformat(scan["started_at"])).total_seconds()
    check_false_positives("the duration matches the printed start and finish",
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
        check_false_positives(f"the headline names the {level} count", level in sentence, sentence)
    check_false_positives("the headline does not claim more than the table",
          "2 critical" in sentence and "1 high" in sentence and "1 medium" in sentence, sentence)
    check_false_positives("no severity is silently dropped",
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
    check_false_positives("with --redact the report says both are masked",
          "masked in both" in report.markdown_report(masked))
    check_false_positives("without --redact the report says the values are in full",
          "shown in full" in report.markdown_report(full))
    check_false_positives("the two sentences never both appear",
          "shown in full" not in report.markdown_report(masked)
          and "masked in both" not in report.markdown_report(full))


def main_false_positives():
    test_known_examples()
    test_structural()
    test_documentation_context()
    test_new_rules()
    test_blocked_page_text()
    test_confidence()
    test_dedup_across_pages()
    test_report_shape()
    test_duration_and_headline()
    test_redaction_sentence()
    print()
    if failures_false_positives:
        print(f"{len(failures)} FAILED")
        return 1
    print("all checks passed")
    return 0


def test_suite_false_positives():
    assert main_false_positives() == 0


if __name__ == "__main__":
    sys.exit(main_false_positives())


# ---- merged from test_jsintel.py ----
MINIFIED = (
    'const c={apiUrl:"https://api.example.com/v1",projectId:"demo-project",'
    'region:"eu-west-1",clientSecret:"s3cr3t-value-here",apiKey:"AIzaSyPUBLICPUBLIC"};'
    'fetch("/api/v1/users?active=1");fetch("//cdn.example.com/app.js");'
    'fetch("https://hooks.example.org/webhook/abc");'
)


def test_endpoints_are_found_and_normalised():
    found = jsintel.endpoints(MINIFIED)
    assert "https://api.example.com/v1" in found
    assert "https://cdn.example.com/app.js" in found
    assert "/api/v1/users?active=1" in found
    assert "https://hooks.example.org/webhook/abc" in found


def test_endpoints_are_unique_and_capped():
    text = 'fetch("/api/v1/a");fetch("/api/v1/a");fetch("/api/v1/b");'
    found = jsintel.endpoints(text)
    assert found == ["/api/v1/a", "/api/v1/b"]
    many = "".join(f'fetch("/api/v1/item{i}");' for i in range(200))
    assert len(jsintel.endpoints(many, limit=5)) == 5


def test_relative_paths_that_are_not_routes_are_ignored():
    assert jsintel.endpoints('img.src="/img/logo.png"; link="/about";') == []


def test_public_configuration_is_separated_from_review():
    public, review = jsintel.config(MINIFIED)
    assert "projectId" in public and "region" in public and "apiUrl" in public
    assert "clientSecret" in review
    assert "projectId" not in review


def test_config_values_are_masked():
    public, review = jsintel.config(MINIFIED)
    assert public["projectId"] != "demo-project" or "*" in public["projectId"]
    assert "*" in review["clientSecret"]
    assert "s3cr3t" not in review["clientSecret"]


def test_placeholders_are_dropped():
    public, review = jsintel.config(
        'secret:"your-secret-here", token:null, password:"", region:"eu-west-1"')
    assert "secret" not in review and "token" not in review and "password" not in review
    assert "region" in public


def test_a_public_endpoint_is_not_a_finding():
    """The module reports context, never a finding: no risk, no value."""
    extracted = jsintel.extract(MINIFIED)
    assert set(extracted) == {"endpoints", "public_config", "review"}
    assert not any(isinstance(item, dict) and "risk" in item
                   for item in extracted["endpoints"])


def test_merge_deduplicates_across_scripts():
    picture = {}
    jsintel.merge(picture, jsintel.extract(MINIFIED))
    jsintel.merge(picture, jsintel.extract(MINIFIED))
    assert picture["endpoints"].count("https://api.example.com/v1") == 1
    assert list(picture["public_config"]).count("projectId") == 1


def test_merge_keeps_the_first_value_for_a_name():
    picture = {}
    jsintel.merge(picture, {"public_config": {"region": "eu-****1"}})
    jsintel.merge(picture, {"public_config": {"region": "us-****1"}})
    assert picture["public_config"]["region"] == "eu-****1"


def test_only_http_and_https_urls_are_taken():
    assert jsintel.endpoints('fetch("ftp://example.com/x");fetch("javascript:void(0)")') == []
