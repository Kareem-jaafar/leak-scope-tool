# LeakScope

Passive OSINT scanner for leaked secrets.

You give it a domain. It runs a library of search dorks against that domain through several search providers, opens the pages a search engine already indexed, and flags exposed private keys, AWS keys, database URLs with credentials, passwords and Firebase keys. The result is a JSON record and a readable report you can hand to a client.

It only reads public search results. It does not exploit anything, brute force, log in, crawl a site, or bypass authentication.

**Version 2.4**

---

## Quick start

```bash
git clone https://github.com/Kareem-jaafar/leak-scope-tool-.git
cd leak-scope-tool-
python3 -m pip install -r requirements.txt
python3 -m playwright install chromium
python3 recon-leaks.py example.com
```

That prints the findings and writes `leakscope-example.com-<UTC timestamp>.json` plus the same report as `.md`.

### بداية سريعة بالعربي

```bash
git clone https://github.com/Kareem-jaafar/leak-scope-tool-.git
cd leak-scope-tool-
python3 -m pip install -r requirements.txt
python3 -m playwright install chromium
python3 recon-leaks.py example.com
```

- الأداة بتشغل مكتبة دوركات على الدومين اللي بتديه لها، عن طريق أكتر من محرك بحث، وتفتح الصفحات اللي المحرك عمل لها فهرسة، وتدور فيها على 5 أنواع من الأسرار: مفتاح خاص، AWS key، رابط قاعدة بيانات فيه باسورد، باسورد، Firebase key.
- لو محرك رفض البحث (captcha)، الأداة بتنقل لمحرك تاني تلقائيًا. `SCAN INCOMPLETE` مش بتظهر غير لما كل المحركات ترفض.
- النتيجة بتتحفظ في ملف JSON وملف Markdown مقروء.
- الأداة passive بس: مش بتستغل ثغرات ولا بتعمل brute force ولا بتسجل دخول، ومفيش فيها أي حل كابتشا.
- خيار `--redact` بيخفي قيم الأسرار من التقرير والشاشة.

---

## How a scan runs

1. **Pick the dorks.** The library has 108 dorks in 9 categories, plus 56 GitHub code-search patterns. `--list-dorks` prints them. `--category env-config` runs one category; the default runs all of them.
2. **Collect subdomains.** crt.sh lists every host name a certificate was issued for, which is a free map of the target's forgotten corners. The names are printed and listed in the report, and up to `--subdomains` of them get their own archive pass, so the discovery is covered and not only counted.
3. **Check the providers.** Every provider answers one canary query (`site:example.com`) before the scan trusts it with a dork. A provider that is challenged, returns nothing, or returns results off that site is disabled for the run, with the reason recorded.
3. **Run each dork.** The providers are tried in order. A captcha, a consent wall, a 403 or a 429 moves to the next provider. A provider that answers with results but none on the target domain is treated as broken, not empty, because that is what silently ignoring `site:` looks like.
4. **Read the pages.** In-scope result links are opened once each (deduplicated across dorks and providers), up to `--max-pages` per dork, skipping images, video, PDFs, archives and fonts, and pages over 2 MB.
5. **Filter.** Each match must pass its rule's gate, a structural check for that secret type, the placeholder and known-example lists, and a documentation-context check.
6. **Read the archive.** The Wayback Machine's CDX API lists every URL it kept for the domain; the ones that look like env files, SQL dumps, keys, git metadata or backups are read directly. Files that were deleted from the site years ago are still there. The match is on the end of the path, not on a list of extensions, so `.git/config`, `.git-credentials`, `id_rsa`, `.env.production`, `.svn/entries` and `wp-config.php` are all included. Binaries the archive kept (a `.sqlite` database, a `.p12` bundle) are listed as INFO notes in the report and not downloaded: a database read as text is noise, not a leak.
7. **Read the page's JavaScript.** Up to `--js` script files per page, from the same host, are downloaded and scanned, because API keys and config are usually shipped there.
8. **Write the reports.** A JSON record for machines, a Markdown report for people.

Each provider is paced: 1s between API calls, 2s between plain-HTTP queries, 4s between browser queries. Each dork is separated by a random pause (`--min-delay` / `--max-delay`).

A scan can be interrupted and resumed. `--state file.json` writes progress after every dork and after the archive and GitHub stages; `--resume file.json` continues where it stopped, keeps saving into the same file, and refuses a state file that belongs to a different target. Ctrl+C writes the state and the report before exiting, so the findings are never lost: the report keeps the provider table, the run ends with `SCAN INTERRUPTED: partial results only`, and the exit code is `130`.

---

## What it checks for

| Rule | Risk | What it matches | Gate | Structural check |
|------|------|-----------------|------|------------------|
| Private Key | CRITICAL | `-----BEGIN ... PRIVATE KEY-----` blocks | entropy ≥ 4.0 | body is 64+ chars of base64 material |
| Database URL | CRITICAL | `mysql://`, `postgres://`, `mongodb://`, `redis://` with `user:password@` | shape | the URL parses and carries both parts |
| AWS Access Key | HIGH | `AKIA` + 16 uppercase letters/digits | entropy ≥ 3.5 | exactly 20 chars in that shape |
| AWS Secret Key | CRITICAL | `aws_secret_access_key` assigned a 40-character value | entropy ≥ 3.5 | exactly 40 characters of base64 material |
| Stripe Secret Key | CRITICAL | `sk_live_` + 24 or more alphanumerics | entropy ≥ 3.5 | `sk_live_` and the full length |
| Slack Token | HIGH | `xoxb-`, `xoxp-`, `xoxa-`, `xoxr-`, `xoxs-` tokens | entropy ≥ 3.0 | the prefix and the token body |
| GitHub Token | HIGH | `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_` + 36 characters | entropy ≥ 3.5 | exactly 40 characters |
| Firebase API Key | HIGH | `AIza` + 35 characters | entropy ≥ 3.5 | exactly 39 chars in that shape |
| Generic Password | MEDIUM | `password=`, `passwd:`, `pwd =` with 6+ characters | shape | not digits only, not a URL, not a variable |

Each finding also carries a **confidence** level: HIGH for a value that matches its type exactly on a normal page, MEDIUM for a shape-only password match, LOW when the page reads like documentation or the value is short.

### What it does not report

- **Known example values.** `AKIAIOSFODNN7EXAMPLE`, Google's own `AIzaSy...` docs key, `changeme`, `test123`, `your_key_here`, `redacted`, `sample`.
- **Values that cannot be the secret.** An AKIA prefix with the wrong length, a private key without its END block, a connection string without credentials, a password that is only digits.
- **Values inside an explanation.** A sentence that says "for example, a config might contain password = ..." is documentation, not a leak.
- **The same secret twice.** The same value found on two pages, or through two providers, is reported once, from the first page that carried it.

---

## Search providers

Ten providers behind one interface. `--providers` sets the order; the default is the order below.

| Provider | Kind | Needs | Notes |
|---|---|---|---|
| `google-cse` | API | `GOOGLE_CSE_KEY` + `GOOGLE_CSE_CX` | Google Programmable Search. Works, but Google discontinues this API on 2027-01-01 - see below. |
| `brave-api` | API | `BRAVE_API_KEY` | Brave's official API, independent index. |
| `startpage` | browser | nothing | Google-quality results through Startpage. |
| `brave` | browser | nothing | Brave's own site. |
| `bing` | HTML | nothing | Bing. Silently degrades on datacenter IPs, which the canary catches. |
| `duckduckgo` | HTML | nothing | DuckDuckGo's HTML endpoint. |
| `mojeek` | HTML | nothing | Mojeek's own independent index. |
| `searxng` | HTML | `--searx-url` | Any SearXNG instance you run or trust. |
| `yandex` | browser | nothing | Yandex. Challenges datacenter IPs hard. |
| `google` | browser | nothing | Google directly. Tried last, because it challenges automated queries hardest. |

API keys are read from the environment only, never from the source file:

```bash
export GOOGLE_CSE_KEY=...      # console.cloud.google.com, Custom Search API
export GOOGLE_CSE_CX=...       # the search engine id from programmablesearchengine.google.com
export BRAVE_API_KEY=...       # api.search.brave.com
```

With a key set, that provider runs first: it has no challenge and a published quota, which is the only configuration that survives a long dork library.

**The Google Custom Search JSON API is being retired.** Google's own documentation (developers.google.com/custom-search/v1/overview, last updated 2026-12-16) says the API "is closed to new customers" and that "existing Custom Search JSON API customers have until January 1, 2027 to transition to an alternative solution". The provider still works today and prints a warning when it is used. For a key that keeps working after that date, use `BRAVE_API_KEY`, which has no announced sunset.

`--no-api` keeps the keys in the environment but skips them for one run.

### Browsers are a separate axis

A browser is not a search engine. It is the client that talks to one. `--browser` takes a comma separated list of Playwright engines and rotates to the next one when the current browser is challenged:

```bash
python3 recon-leaks.py example.com --browser chromium,firefox,webkit
```

Install the ones you intend to use:

```bash
python3 -m playwright install chromium firefox webkit
```

A site that challenges chromium often does not challenge firefox. The rotation is recorded in the report (`browser_rotations`), and a browser that fails to start is skipped with its reason.

---

## Options

| Option | Default | Meaning |
|--------|---------|---------|
| `target` | asked if missing | Domain to scan. `https://` and a trailing `/` are stripped. |
| `-o`, `--output` | `leakscope-<target>-<UTC>.json` | Report path. The Markdown report uses the same name with `.md`. |
| `--format` | `both` | `json`, `markdown` or `both`. |
| `--category` | all | Dork category to run, repeatable: `env-config`, `keys-certs`, `backups-dumps`, `git-svn`, `admin-panels`, `directory-listings`, `logs`, `cloud-credentials`, `ci-docker-k8s`. |
| `--list-dorks` | | Print the categories and their dork counts, then exit. |
| `--providers` | see above | Comma separated provider order, tried left to right. |
| `--no-api` | off | Skip the API-key providers for one run. |
| `--searx-url` | `$LEAKSCOPE_SEARX_URL` | SearXNG instance to use. |
| `--browser` | `chromium` | Browser engines in order, rotated when one is challenged. |
| `--canary-domain` | `example.com` | Domain used to check that a provider honours `site:`. |
| `--providers-per-dork` | `3` | How many providers may be tried for one dork. |
| `--provider-fail-limit` | `2` | Disable a provider after this many failures in a row. |
| `--max-queries` | `0` | Stop sending queries after this many. `0` means no limit. |
| `--js` | `3` | JavaScript files read per page. `0` skips them. |
| `--state` | | Write progress here after every dork, so an interrupted scan can be resumed. |
| `--resume` | | Continue from a state file written by `--state`, and keep saving into it. |
| `--no-wayback` | off | Skip the Wayback Machine source. |
| `--wayback-limit` | `200` | Archived URLs to list from the Wayback Machine. |
| `--no-crt` | off | Skip the crt.sh subdomain lookup. |
| `--subdomains` | `5` | Subdomains found by crt.sh to scan in the archive. `0` skips them. |
| `--timeout` | `25` | Per page and per query timeout in seconds. |
| `--max-pages` | `25` | Pages analysed per dork. |
| `--min-delay` / `--max-delay` | `5` / `10` | Pause in seconds between dorks. |
| `--redact` | off | Mask secret values in the reports and the terminal. |
| `--no-github` | off | Skip the GitHub engine even when `GITHUB_TOKEN` is set. |
| `--headful` | off | Show the browser window. |
| `--verbose` | off | Debug logging. |
| `--version` | | Print the version and exit. |

### The query budget

Before it sends anything, the tool prints what the scan will cost:

```
SCAN BUDGET
  categories      : env-config
  dorks           : 12
  providers       : 10 (google-cse, brave-api, startpage, ...)
  canary queries  : 10
  worst case      : 46 queries, capped at 40
  pacing          : free providers wait 2-4s per query, so expect at least 0 min of waiting on the search step alone
```

A dork can cost up to `--providers-per-dork` queries plus one canary per provider. That is the number to read before starting a 108-dork run on free providers.

### Exit codes

| Code | Meaning |
|------|---------|
| `0` | Scan finished, no findings. |
| `1` | Scan finished, findings found. |
| `2` | Bad usage or bad configuration. |
| `3` | Runtime failure, or **SCAN INCOMPLETE**: no provider answered a single dork. |
| `130` | **SCAN INTERRUPTED**: Ctrl+C stopped the scan. The report holds what was read so far. |

`3` matters in scripts. It means "this scan did not cover what it was supposed to", so do not read it as clean. `130` means the same thing for a different reason: the scan was cut short, so a clean result would be a claim it never earned.

---

## The reports

`report.json` is the record. `report.md` is the same data shaped for a person:

1. **Executive summary**: counts per severity and one line saying what matters most. `INFO` records are archive notes (a binary file the archive kept), not leaks, and they are counted separately from the severities.
2. **Findings, most serious first**: type, severity, confidence, URL, masked value, context, why it matters, and the concrete fix.
3. **Appendix**: every finding in one table.
4. **Scan metadata**: providers used, why each other provider was skipped, dorks run, pages analysed, queries sent, browser.

```json
{
    "tool": "LeakScope",
    "version": "2.4",
    "scan": {
        "target": "example.com",
        "dorks": 12,
        "dorks_served": 11,
        "dorks_empty": 10,
        "dorks_failed": 1,
        "pages_analyzed": 34,
        "blocked_queries": 3,
        "findings": 1,
        "counts_by_risk": {"CRITICAL": 1}
    },
    "search": {
        "canary_domain": "example.com",
        "queries_sent": 18,
        "browser_rotations": 1,
        "browser": "firefox of chromium, firefox",
        "dorks_served_by": {"startpage": 11},
        "providers": [
            {"provider": "google", "kind": "browser", "status": "disabled",
             "detail": "canary blocked: redirected to a captcha page", "queries": 1, "results": 0}
        ]
    },
    "findings": [
        {
            "url": "https://example.com/old/config.html",
            "type": "Database URL",
            "risk": "CRITICAL",
            "confidence": "HIGH",
            "source": "startpage Source Analysis",
            "value": "deploy:S3cr3t-Pg!2024",
            "context": "...db_uri = <<VALUE>>@db.staging.example.net:5432/app...",
            "fingerprint": "9f2c1a77b0e34d51"
        }
    ]
}
```

**The JSON report contains real secrets unless you pass `--redact`.** Treat it like a credential file: keep it off shared drives and out of git.

---

## Optional: GitHub code search

If `GITHUB_TOKEN` is set, LeakScope also queries the GitHub code search API for the target domain next to 56 secret patterns (AWS, GCP, Azure, Stripe, Slack, SendGrid, Twilio, private keys, JDBC, Firebase, Heroku, npm and more), and adds the hits as `GitHub Code Leak` findings.

```bash
export GITHUB_TOKEN=ghp_your_token_here
python3 recon-leaks.py example.com
```

- The token needs access to the code search API. Without a token the engine is skipped with one log line.
- A `401` or `403` stops the engine with a clear message instead of retrying, because neither gets better by waiting.
- Use `--no-github` to keep the token in the environment but skip this engine for one run.

## When a provider refuses

Free search engines challenge automated clients. LeakScope counts a challenge as a provider failure, not as a clean result, and moves to the next provider. Nothing is solved, bypassed or retried against the challenge.

If every provider and every configured API key fails, the scan prints:

```
SCAN INCOMPLETE: no search provider could run a dork
```

and exits `3`, with the per-provider reason above it and in the report. That is not a clean target; it is a scan that did not happen. Rerun later, from another network, with a different `--browser`, or with an API key set.

---

## Files

| File | Purpose |
|------|---------|
| `recon-leaks.py` | The scanner: rules, page analysis, scan phase, CLI. |
| `search_layer.py` | Providers, the canary, failover, pacing, browser rotation. |
| `dorks.py` | The dork library and the GitHub patterns. |
| `report.py` | The readable report. |
| `sources.py` | The Wayback Machine and crt.sh sources. |
| `requirements.txt` | `playwright`, `requests`. |

Each run also writes `leakscope.log` next to the report.

## Troubleshooting

**`playwright is not installed`** — `python3 -m pip install -r requirements.txt` then `python3 -m playwright install chromium`.

**Chromium fails to start on Linux** — `python3 -m playwright install-deps chromium`.

**Every provider is disabled in the report** — read the reasons in the report. Usually a datacenter IP: set an API key, or run from a normal connection. `SCAN INCOMPLETE` means the scan did not happen, not that the target is clean.

**A provider is disabled for ignoring `site:`** — that is the canary working. Some engines serve degraded results to clients they suspect; their answers would have looked like a clean scan.

**The scan is slow** — read the budget block. 108 dorks at 4s per browser query is minutes of waiting by design; run one category, or set an API key.

**Report name looks odd** — the filename is built from a sanitised target plus a UTC timestamp. Use `-o` to name it yourself.

## Redirects

Every streamed read (an archived file, a `.sql` or `.key`, a JavaScript file) checks the final URL after redirects. If a redirect leaves the target domain, the body is discarded and the reason is logged, so a link cannot walk the scanner onto somebody else's host.

The browser checks the same thing. A page that is opened in the browser and lands on another host after redirects is not read at all: nothing from it is scanned or recorded, and the log says `Redirected off target`. Subdomains of the target stay in scope.

## Passive, but not fully passive

Be clear about what the default mode does. LeakScope never exploits anything, never logs in, never brute forces and never bypasses a check, but **the default mode does visit the target's own pages**: every result link that points at the target is opened in the browser and read, the JavaScript those pages load is downloaded, and the Wayback Machine's copy of the target's old files is read. That traffic comes from your address and shows up in the target's logs.

Treat a scan as activity on the target, not as a read of a public index. Use it on assets you own or are authorised to assess.

## Scope and responsible use

LeakScope is for passive assessment of domains you own or are authorised to assess: your own assets, a client engagement with written scope, or a bug bounty program whose rules allow it. Search engines rate-limit or block automated queries; keep the pacing at its defaults and do not run scans in a loop against the same domain.

Findings can contain live credentials. Do not use them, do not share them, and report them to the asset owner through their security contact or the program's disclosure channel.

## Author

Kareem Jaafar — [github.com/Kareem-jaafar](https://github.com/Kareem-jaafar)
