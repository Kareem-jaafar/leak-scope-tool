# LeakScope

Passive OSINT scanner for leaked secrets.

You give it a domain. It runs a fixed set of Google dorks against that domain, opens the pages a search engine already indexed, and flags exposed private keys, AWS keys, database URLs with credentials, passwords and Firebase keys. The result is a JSON report you can read, diff or attach to a disclosure.

It only reads public search results. It does not exploit anything, brute force, log in, crawl a site, or bypass authentication.

**Version 2.0**

---

## Quick start

```bash
git clone https://github.com/Kareem-jaafar/leak-scope-tool-.git
cd leak-scope-tool-
python3 -m pip install -r requirements.txt
python3 -m playwright install chromium
python3 recon-leaks.py example.com
```

That prints the findings and writes `leakscope-example.com-<UTC timestamp>.json` in the current folder.

### بداية سريعة بالعربي

```bash
git clone https://github.com/Kareem-jaafar/leak-scope-tool-.git
cd leak-scope-tool-
python3 -m pip install -r requirements.txt
python3 -m playwright install chromium
python3 recon-leaks.py example.com
```

- الأداة بتشغل بحث Google على الدومين اللي بتديه لها، وتفتح الصفحات اللي جوجل عمل لها فهرسة، وتدور فيها على 5 أنواع من الأسرار: مفتاح خاص، AWS key، رابط قاعدة بيانات فيه باسورد، باسورد، Firebase key.
- النتيجة بتتحفظ في ملف JSON اسمه `leakscope-<الدومين>-<التاريخ>.json`.
- الأداة passive بس: مش بتستغل ثغرات ولا بتعمل brute force ولا بتسجل دخول.
- لو جوجل رفض كل البحث (captcha)، الأداة بتقول `SCAN INCOMPLETE` وتخرج بكود 3، مش بتقول "مفيش تسريبات".
- خيار `--redact` بيخفي قيم الأسرار من التقرير والشاشة.

---

## What it checks for

| Rule | Risk | What it matches | Gate |
|------|------|-----------------|------|
| Private Key | CRITICAL | `-----BEGIN ... PRIVATE KEY-----` blocks (RSA, OPENSSH, EC, DSA, PGP) | entropy ≥ 4.0 over 64+ chars |
| Database URL | CRITICAL | `mysql://`, `postgres://`, `postgresql://`, `mongodb://`, `mongodb+srv://`, `redis://` URLs that carry `user:password@` | shape + placeholder filter |
| AWS Access Key | HIGH | `AKIA` followed by 16 uppercase letters/digits | entropy ≥ 3.5 |
| Firebase API Key | HIGH | `AIza` followed by 35 characters | entropy ≥ 3.5 |
| Generic Password | MEDIUM | `password=`, `passwd:`, `pwd =` with an optional quote, 6+ characters | shape + placeholder filter |

Each rule has its own gate, because one test cannot fit both random key material and chosen strings. Keys are tested for entropy (a low-entropy "key" is a placeholder). Passwords and URLs are tested for shape, since a real password can be low entropy.

A placeholder filter runs on every match and drops `example`, `changeme`, `your_`, `dummy`, `xxx`, `${VAR}`, `{{ var }}`, `%s` and similar template text, so documentation pages do not produce findings.

## What a scan does

1. Runs six Google dorks against the target domain:
   - `site:{domain} filetype:env "DB_PASSWORD"`
   - `site:{domain} "BEGIN RSA PRIVATE KEY"`
   - `site:{domain} inurl:.git/config`
   - `site:{domain} intitle:"index of" "backup"`
   - `site:{domain} filetype:sql "dump"`
   - `site:{domain} "google_api_key"`
2. Collects the result links whose URL contains the target domain. Google's `/url?q=` redirect links are unwrapped.
3. Opens each link in headless Chromium (up to `--max-pages` per dork, default 25), skips images, video, PDFs, archives and fonts, and skips pages over 2 MB.
4. Runs the five rules over the page HTML. HTML entities are unescaped first, so `&amp;` inside a password does not cut the value.
5. Prints findings in colour and writes the JSON report.

Duplicate URLs are skipped within a scan. Each dork is separated by a random 5–10 second pause (`--min-delay` / `--max-delay`).

---

## Requirements

- Python 3.9 or newer
- Chromium, installed through Playwright
- Internet access

## Install

```bash
git clone https://github.com/Kareem-jaafar/leak-scope-tool-.git
cd leak-scope-tool-

# optional but recommended: a virtual environment
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate

python3 -m pip install -r requirements.txt
python3 -m playwright install chromium
```

On a fresh Linux box Chromium may need system libraries:

```bash
python3 -m playwright install-deps chromium    # needs sudo
```

If you prefer pipx for Playwright, install the browser the same way: `playwright install chromium`.

## Usage

```bash
# basic scan
python3 recon-leaks.py example.com

# mask the secret values in the terminal and in the report
python3 recon-leaks.py example.com --redact

# choose the report path
python3 recon-leaks.py example.com -o reports/example-2026-12.json

# fewer pages per dork, shorter pauses
python3 recon-leaks.py example.com --max-pages 10 --min-delay 3 --max-delay 6

# watch the browser work (needs a display)
python3 recon-leaks.py example.com --headful

# optional: also search GitHub code (see below)
GITHUB_TOKEN=ghp_xxx python3 recon-leaks.py example.com
```

Run without a target and the tool asks for one interactively.

### Options

| Option | Default | Meaning |
|--------|---------|---------|
| `target` | asked if missing | Domain to scan. `https://` and a trailing `/` are stripped. |
| `-o`, `--output` | `leakscope-<target>-<UTC>.json` | Report path. |
| `--timeout` | `25` | Per page timeout in seconds. |
| `--max-pages` | `25` | Pages analysed per dork. |
| `--min-delay` / `--max-delay` | `5` / `10` | Pause in seconds between dorks. |
| `--redact` | off | Mask secret values in the report and terminal. |
| `--no-github` | off | Skip the GitHub engine even when `GITHUB_TOKEN` is set. |
| `--headful` | off | Show the browser window. |
| `--verbose` | off | Debug logging. |
| `--version` | | Print the version and exit. |
| `-h`, `--help` | | Print help and exit. |

### Exit codes

| Code | Meaning |
|------|---------|
| `0` | Scan finished, no findings. |
| `1` | Scan finished, findings found. |
| `2` | Bad usage or bad configuration. |
| `3` | Runtime failure: browser missing, no network, unhandled error, or **SCAN INCOMPLETE**. |

`3` matters in scripts. It means "this scan did not cover what it was supposed to", so do not read it as clean.

---

## The report

```json
{
    "tool": "LeakScope",
    "version": "2.0",
    "scan": {
        "target": "example.com",
        "started_at": "2026-12-26T17:02:11+00:00",
        "finished_at": "2026-12-26T17:04:38+00:00",
        "duration_seconds": 147.2,
        "google_dorks": 6,
        "github_engine": false,
        "pages_analyzed": 34,
        "blocked_dorks": 0,
        "errors": 0,
        "findings": 1,
        "counts_by_risk": {"CRITICAL": 1},
        "values_redacted": false
    },
    "rules": [
        {"name": "Private Key", "risk": "CRITICAL", "gate": "entropy"}
    ],
    "findings": [
        {
            "url": "https://example.com/old/config.html",
            "type": "Database URL",
            "risk": "CRITICAL",
            "source": "Google Source Analysis",
            "value": "deploy:S3cr3t-Pg!2024",
            "context": "...db_uri = <<VALUE>>@db.staging.example.net:5432/app..."
        }
    ]
}
```

Every finding carries the matched `value` and 80 characters of `context` on each side, with the secret itself replaced by `<<VALUE>>` inside the context. That is enough to check a finding without copying the secret around.

`scan` is the audit trail: how many pages were actually read, how many dorks Google refused, how many errors occurred. A report with `pages_analyzed: 0` proves nothing about the target.

**The report contains real secrets unless you pass `--redact`.** Treat it like a credential file: keep it off shared drives and out of git.

---

## Optional: GitHub code search

If `GITHUB_TOKEN` is set in the environment, LeakScope also queries the GitHub code search API for the target domain next to `DB_PASSWORD`, `DATABASE_URL`, `AWS_SECRET_ACCESS_KEY`, `api_key` and `BEGIN RSA PRIVATE KEY`, and adds the hits as `GitHub Code Leak` findings.

```bash
export GITHUB_TOKEN=ghp_your_token_here
python3 recon-leaks.py example.com
```

- The token needs access to the code search API. Without a token the engine is skipped with one log line, and the scan runs normally.
- A `401` or `403` stops the engine with a clear message instead of retrying, because neither gets better by waiting.
- Use `--no-github` to keep the token in the environment but skip this engine for one run.
- Never put a token in the source file. It is read from the environment only.

## When Google refuses the scan

Google sometimes answers a datacenter IP with a consent page or a captcha. LeakScope counts those dorks as blocked. If every dork was blocked and no page was read, it prints:

```
SCAN INCOMPLETE: 0 pages were read, Google refused every dork
```

and exits with code `3`. That is not a clean target; it is a scan that did not happen. Rerun later, from another network, or with `--headful` to see what Google is showing.

---

## Tests

`test_rules.py` checks the rule engine offline: no browser, no network, no Google.

```bash
python3 test_rules.py
```

It feeds two local pages into the scanner and checks the result:

- `fixture.html` contains one example of each of the five secret types. All five must be detected.
- `clean.html` is a documentation page full of placeholders (`AKIAIOSFODNN7EXAMPLE`, `password = "changeme"`, `postgres://localhost:5432/app`). It must produce zero findings.

14 checks in total. Exit code `0` means all passed, `1` means something failed.

## Files

| File | Purpose |
|------|---------|
| `recon-leaks.py` | The scanner. |
| `requirements.txt` | `playwright`, `requests`. |
| `test_rules.py` | Offline tests for the rule engine. |
| `fixture.html` | Test page with one example of each secret type. |
| `clean.html` | Test page of placeholders that must not match. |

Each run also writes `leakscope.log` (log of the scan) next to the report.

## Troubleshooting

**`playwright is not installed`** — run `python3 -m pip install -r requirements.txt` then `python3 -m playwright install chromium`. Both steps are needed; the first installs the library, the second the browser.

**Chromium fails to start on Linux** — `python3 -m playwright install-deps chromium`.

**Scan finishes with zero findings in two seconds** — check `pages_analyzed` in the report. If it is `0`, Google blocked the dorks or the target has nothing indexed. Nothing was verified.

**`requests is not installed, skipping GitHub engine`** — `python3 -m pip install -r requirements.txt`, or unset `GITHUB_TOKEN`.

**Report name looks odd** — the filename is built from a sanitised target plus a UTC timestamp. Use `-o` to name it yourself.

## Scope and responsible use

LeakScope is for passive assessment of domains you own or are authorised to assess: your own assets, a client engagement with written scope, or a bug bounty program whose rules allow it. Google may rate-limit or block automated queries; keep the pauses at their defaults and do not run scans in a loop against the same domain.

Findings can contain live credentials. Do not use them, do not share them, and report them to the asset owner through their security contact or the program's disclosure channel.

## Author

Kareem Jaafar — [github.com/Kareem-jaafar](https://github.com/Kareem-jaafar)
