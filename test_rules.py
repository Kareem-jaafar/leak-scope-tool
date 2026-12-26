#!/usr/bin/env python3
"""Offline tests for the LeakScope rule engine.

No browser, no network, no search engine. It feeds two local HTML pages
straight into scan_text() and checks the result.

    python3 test_rules.py      # exit 0 = all pass, 1 = something failed
"""
import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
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


def main():
    secrets_page = open(os.path.join(HERE, "fixture.html"), encoding="utf-8").read()
    clean_page = open(os.path.join(HERE, "clean.html"), encoding="utf-8").read()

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


if __name__ == "__main__":
    sys.exit(main())
