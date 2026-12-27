#!/usr/bin/env python3
"""Offline tests for the LeakScope rule engine.

No browser, no network, no search engine. It feeds two local HTML pages
straight into scan_text() and checks the result.

    python3 test_rules.py      # exit 0 = all pass, 1 = something failed
"""
import importlib.util
import os
import sys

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
