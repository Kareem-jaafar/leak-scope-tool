#!/usr/bin/env python3
"""Report writing for LeakScope.

The JSON report stays the machine-readable record. This module turns the same
findings into a report a person can hand to a client: what matters first, then
each finding with why it matters and how to fix it, then the appendix and the
scan metadata.
"""
from __future__ import annotations

from datetime import datetime, timezone

SEVERITY_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
CONFIDENCE_ORDER = ("HIGH", "MEDIUM", "LOW")

# What each finding type means and how to fix it. Written for the person who
# receives the report, not for the scanner.
GUIDANCE = {
    "Private Key": (
        "A private key in a page that search engines indexed means the key has "
        "left the server it belongs to. Anyone who finds it can impersonate the "
        "service it authenticates.",
        "Treat the key as compromised: rotate it, replace it everywhere it is "
        "used, and remove it from the indexed page. Serve keys from a secret "
        "manager, never from the web root.",
    ),
    "AWS Access Key": (
        "An AWS access key id in public HTML usually comes with its secret in "
        "the same file. With both, an attacker can use the account's permissions "
        "and bill it.",
        "Deactivate the key in IAM, issue a new one for the application, and "
        "review CloudTrail for use you did not make. Add a secret scanner to CI "
        "so it cannot be committed again.",
    ),
    "Database URL": (
        "A connection string with a username and password in it is a working "
        "credential for the database, not a hint. If the host is reachable, the "
        "database is exposed.",
        "Rotate the database password, confirm the host is not reachable from "
        "the internet, and move the connection string into an environment "
        "variable that is never served.",
    ),
    "Generic Password": (
        "A password in a page that search engines indexed should be assumed "
        "known. What it opens depends on where it is used.",
        "Change the password, remove the file from the web root, and check "
        "whether the same password is reused on other accounts.",
    ),
    "Firebase API Key": (
        "A Firebase API key identifies the project. On its own it is not a "
        "breach, but with loose security rules it allows reading or writing "
        "project data.",
        "Restrict the key to the domains that need it in the Google Cloud "
        "console, and review the Firestore and Storage rules for open access.",
    ),
    "Stripe Secret Key": (
        "A live Stripe secret key can create charges, issue refunds and read "
        "every customer record on the account.",
        "Roll the key in the Stripe dashboard, update the server that uses it, "
        "and check the account's recent activity for charges you did not make.",
    ),
    "Slack Token": (
        "A Slack token reads and posts as the app or bot it belongs to, which "
        "usually means every channel it was invited to.",
        "Revoke the token in the Slack app settings, reinstall the app with a "
        "new token, and review the workspace for messages you did not send.",
    ),
    "GitHub Token": (
        "A GitHub token carries whatever scopes it was issued with, from "
        "reading private repositories to pushing to them.",
        "Revoke it under Settings > Developer settings > Tokens, audit the "
        "account's recent activity, and reissue with the narrowest scope.",
    ),
    "AWS Secret Key": (
        "The secret half of an AWS key pair, together with its access key id, "
        "is a working login to the account.",
        "Deactivate the key pair in IAM, issue a new one, and read CloudTrail "
        "for calls you did not make.",
    ),
    "GitHub Code Leak": (
        "The target domain appears in public code next to a secret marker. The "
        "repository may be a client integration or a leak of the target's own "
        "configuration.",
        "Confirm whether the repository belongs to the target, tell the owner, "
        "and rotate the credential if it is real.",
    ),
    "Archived Binary File": (
        "The Wayback Machine kept a copy of a binary file from this domain - a "
        "database, a certificate bundle or an archive. Nothing in it was read, "
        "so this is not a finding; it is a file worth opening yourself.",
        "Download it from the archive URL if it is yours, check whether it holds "
        "credentials or customer data, and remove it from the web root if it does.",
    ),
}


def severity_counts(findings) -> dict:
    counts = {level: 0 for level in SEVERITY_ORDER}
    for finding in findings:
        counts[finding.get("risk", "LOW")] = counts.get(finding.get("risk", "LOW"), 0) + 1
    return {level: count for level, count in counts.items() if count}


def rank(findings):
    """Worst first, then the most confident, then the shortest URL for stability."""
    def key(finding):
        severity = SEVERITY_ORDER.index(finding.get("risk", "LOW"))
        confidence = CONFIDENCE_ORDER.index(finding.get("confidence", "LOW"))
        return (severity, confidence, finding.get("url", ""))
    return sorted(findings, key=key)


def headline(findings) -> str:
    """One sentence that names every count the table below it shows.

    The sentence and the table are read together, so they must never disagree:
    the sentence is built from the same counts, severity by severity. INFO
    records are archive notes, not leaks, so they are counted separately and
    never make a clean scan read as a breach.
    """
    counts = severity_counts(findings)
    notes = counts.pop("INFO", 0)
    if not counts:
        if notes:
            listed = ("An archived binary file is listed" if notes == 1
                      else f"{notes} archived binary files are listed")
            return (f"No exposed secrets were found. {listed} at the end of this "
                    f"report and was not downloaded.")
        return "No exposed secrets were found in the pages that were read."
    total = sum(counts.values())
    parts = [f"{counts[level]} {level.lower()}" for level in SEVERITY_ORDER if counts.get(level)]
    if len(parts) == 1:
        listing = parts[0]
    else:
        listing = ", ".join(parts[:-1]) + " and " + parts[-1]
    sentence = f"{listing} finding{'s' if total != 1 else ''}"
    if counts.get("CRITICAL"):
        return sentence[0].upper() + sentence[1:] + "; rotate the critical ones today."
    if counts.get("HIGH"):
        return sentence[0].upper() + sentence[1:] + "; review and rotate the high ones."
    return sentence[0].upper() + sentence[1:] + "; lower severity, still worth fixing."


def finding_block(index: int, finding: dict) -> list[str]:
    why, fix = GUIDANCE.get(finding.get("type", ""), ("", ""))
    identifier = finding.get("id") or f"F-{index:03d}"
    lines = [
        f"### {identifier}. {finding.get('type', 'Finding')} - {finding.get('risk', 'LOW')} "
        f"(confidence {finding.get('confidence', 'LOW')})",
        "",
        f"- **ID:** {identifier}",
        f"- **Category:** {finding.get('category', 'other')} "
        f"(`{finding.get('pattern', '')}`)",
        f"- **Verification:** {finding.get('verification', 'not verified')}",
        f"- **URL:** {finding.get('url', '')}",
        f"- **Value (masked):** `{finding.get('value', '')}`",
        f"- **Found via:** {finding.get('source', '')}",
    ]
    if finding.get("context"):
        lines.append(f"- **Context:** `{finding.get('context', '')}`")
    reasons = finding.get("confidence_reasons") or []
    if reasons:
        lines.append(f"- **Why this confidence:** {finding.get('confidence', 'LOW')} "
                     f"(score {finding.get('confidence_score', '?')}): "
                     + "; ".join(reasons))
    if why:
        lines += ["", f"**Why it matters.** {why}"]
    if fix:
        lines += ["", f"**Fix.** {fix}"]
    lines.append("")
    return lines


def markdown_report(report: dict) -> str:
    scan = report.get("scan", {})
    search = report.get("search", {})
    findings = rank(report.get("findings", []))
    counts = severity_counts(findings)
    status = scan.get("status", "complete")
    lines = [
        f"# LeakScope report - {scan.get('target', '')}",
        "",
        f"Generated {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')} by "
        f"{report.get('tool', 'LeakScope')} {report.get('version', '')}.",
        "",
    ]
    if status == "interrupted":
        lines += [
            "> **This scan was interrupted before it finished.** Every count below is a",
            "> partial result: an empty section does not mean the target is clean.",
            "",
        ]
    elif status == "incomplete":
        lines += [
            "> **This scan is incomplete: no search provider could run a single dork.**",
            "> Nothing below is coverage of the target.",
            "",
        ]
    lines += [
        "## Executive summary",
        "",
        f"**{headline(findings)}**",
        "",
    ]
    if counts:
        lines.append("| Severity | Findings |")
        lines.append("|---|---|")
        for level in SEVERITY_ORDER:
            if counts.get(level):
                lines.append(f"| {level} | {counts[level]} |")
        lines.append("")
    lines += [
        f"- Status: **{status}**"
        + (" (partial results only)" if status == "interrupted" else ""),
        f"- Pages analysed: **{scan.get('pages_analyzed', 0)}** of "
        f"{scan.get('pages_attempted', scan.get('pages_analyzed', 0))} attempted, across "
        f"{scan.get('dorks_served', 0)} of {scan.get('dorks', 0)} dorks answered.",
        f"- Providers that served results: "
        f"{', '.join(f'{k} ({v})' for k, v in (search.get('dorks_served_by') or {}).items()) or 'none'}.",
        ("- Secret values are masked in both this report and the JSON record."
         if scan.get("values_redacted") else
         "- Secret values are shown in full in this report and in the JSON record. "
         "Treat both as credential files."),
        "",
    ]

    if findings:
        lines += ["## Findings, most serious first", ""]
        for index, finding in enumerate(findings, 1):
            lines += finding_block(index, finding)

    javascript = report.get("javascript") or {}
    endpoints = javascript.get("endpoints") or []
    public_config = javascript.get("public_config") or {}
    review = javascript.get("review") or {}
    if endpoints or public_config or review:
        lines += ["## JavaScript intelligence", "",
                  "Read as text from the scripts the pages load. Nothing here is a "
                  "finding on its own: an endpoint is a route, and a configuration "
                  "name is a name.", ""]
        if endpoints:
            lines += [f"- **Endpoints seen ({len(endpoints)}):** "
                      + ", ".join(f"`{endpoint}`" for endpoint in endpoints[:15])
                      + (" ..." if len(endpoints) > 15 else "")]
        if public_config:
            lines += [f"- **Public configuration ({len(public_config)}):** "
                      + ", ".join(f"`{name}`" for name in list(public_config)[:15])]
        if review:
            lines += [f"- **Worth reviewing ({len(review)}):** "
                      + ", ".join(f"`{name}`" for name in list(review)[:15]),
                      "  These names say the value should not be public. The value is "
                      "masked here and is not proof of a leak: check the source."]
        lines.append("")

    lines += ["## Appendix: every finding", "",
              "| ID | Severity | Confidence | Category | Type | Verification | URL |",
              "|---|---|---|---|---|---|---|"]
    for index, finding in enumerate(findings, 1):
        identifier = finding.get("id") or f"F-{index:03d}"
        lines.append(
            f"| {identifier} | {finding.get('risk', '')} | {finding.get('confidence', '')} | "
            f"{finding.get('category', 'other')} | {finding.get('type', '')} | "
            f"{finding.get('verification', 'not verified')} | {finding.get('url', '')} |"
        )
    lines.append("")

    lines += ["## Scan metadata", ""]
    lines += [
        f"- Started: {scan.get('started_at', '')}",
        f"- Finished: {scan.get('finished_at', '')} ({scan.get('duration_seconds', 0)}s)",
        f"- Categories: {', '.join(scan.get('categories', [])) or 'all'}",
        (f"- Subdomains from crt.sh ({len(scan.get('subdomains') or [])}): "
         + ", ".join((scan.get("subdomains") or [])[:20])
         + (" ..." if len(scan.get("subdomains") or []) > 20 else "")
         if scan.get("subdomains") else "- Subdomains from crt.sh: none found"),
        f"- Subdomains scanned in the archive: {len(scan.get('subdomains_scanned') or [])}",
        # Read as one sum: answered + failed = total, and the empty ones are
        # called out inside answered, not added on top of it.
        # Every dork is in exactly one of these four states, so the line adds
        # up: answered + failed + skipped + not attempted = total.
        f"- Dorks: {scan.get('dorks', 0)} total = {scan.get('dorks_served', 0)} "
        f"answered ({scan.get('dorks_empty', 0)} of them with no results) "
        f"+ {scan.get('dorks_failed', 0)} failed "
        f"+ {scan.get('dorks_skipped', 0)} skipped (query budget) "
        f"+ {scan.get('dorks_not_attempted', 0)} not attempted",
        f"- Queries sent: {search.get('queries_sent', 0)}",
        f"- Browser: {search.get('browser', '')}",
        "",
        "| Provider | Kind | Status | Queries | Results | Reason |",
        "|---|---|---|---|---|---|",
    ]
    for entry in search.get("providers", []):
        reason = (entry.get("detail") or "ok").replace("|", "/")[:120]
        lines.append(
            f"| {entry.get('provider', '')} | {entry.get('kind', '')} | "
            f"{entry.get('status', '')} | {entry.get('queries', 0)} | "
            f"{entry.get('results', 0)} | {reason} |"
        )
    lines.append("")
    lines += [
        "---",
        "",
        "LeakScope reads only what a search engine already indexed. It does not "
        "exploit, brute force or bypass authentication. Findings can contain live "
        "credentials: do not use them, and report them to the asset owner through "
        "their security contact.",
        "",
    ]
    return "\n".join(lines)
