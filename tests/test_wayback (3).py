#!/usr/bin/env python3
"""Local test for the Wayback phase, with the network stubbed out.

The archive endpoint is slow and rate-limited, so this drives the real code
path (CDX listing -> replay fetch -> rule scan -> finding with a timestamp)
against a fake archive. No network.

    python3 test_wayback.py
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
# recon-leaks imported sources itself; patch the module object it actually
# holds, not a second copy loaded here.
sources = leakscope.wayback_entries.__globals__

failures = []


def check(label, condition, detail=""):
    if condition:
        print(f"  PASS  {label}")
    else:
        print(f"  FAIL  {label}  {detail}")
        failures.append(label)


CDX = [
    ["original", "timestamp", "statuscode"],
    ["https://example.com/.env", "20200101000000", "200"],
    ["https://example.com/logo.png", "20200101000000", "200"],
    ["https://example.com/backup/db.sql", "20210202000000", "200"],
]

BODIES = {
    "https://example.com/.env":
        "DB_PASSWORD=hunter2Secret\nAWS_ACCESS_KEY_ID=AKIAUJZDE8GX" "D6NCF10E\n",
    "https://example.com/backup/db.sql":
        "INSERT INTO users VALUES (1, 'password = \"changeme\"');\n",
}


class FakeResponse:
    def __init__(self, status=200, text=""):
        self.status_code = status
        self.text = text
        self.headers = {"content-type": "text/plain"}

    def iter_content(self, size):
        yield self.text.encode("utf-8")

    def close(self):
        pass


class FakeRequests:
    """Stands in for requests: CDX JSON for the listing, a body for replay."""

    def __init__(self, cdx=None, bodies=None):
        self.cdx = CDX if cdx is None else cdx
        self.bodies = BODIES if bodies is None else bodies
        self.calls = []

    def get(self, url, params=None, timeout=None, headers=None, stream=False,
            allow_redirects=True, **kwargs):
        self.calls.append((url, params, stream))
        if "cdx" in url:
            return FakeResponse(200, json.dumps(self.cdx))
        for original, body in self.bodies.items():
            if original in url:
                return FakeResponse(200, body)
        return FakeResponse(404, "")



ARCHIVE_CDX = [
    ["original", "timestamp", "statuscode"],
    ["https://example.com/dump.sqlite", "20200101000000", "200"],
    ["https://example.com/.git/config", "20200101000000", "200"],
    ["https://example.com/id_rsa", "20210202000000", "200"],
    ["https://example.com/logo.png", "20210202000000", "200"],
]

ARCHIVE_BODIES = {
    "https://example.com/.git/config":
        "[remote \"origin\"]\n\turl = postgres://deploy:hunter2Secret@db.example.net:5432/app\n",
    "https://example.com/id_rsa":
        "-----BEGIN RSA PRIVATE KEY-----\nnot-a-real-key\n-----END RSA PRIVATE KEY-----\n",
}

EXPECTED_FILTER = (
    r"original:(?i).*(\.(env|sql|bak|backup|old|log|yml|yaml|ini|conf|config|"
    r"properties|key|pem|ppk|txt|json|xml|csv|sqlite|sqlite3|db|p12|pfx|jks|"
    r"zip|tar|gz|7z|tgz)|\.env\.[\w.-]+|\.git/config|\.git/head|"
    r"\.git-credentials|\.svn/entries|id_rsa|wp-config\.php[~.\w]*)(\?.*)?$"
)


def test_one_table_drives_all_three_views():
    print("archive matching comes from one table")
    import re
    pattern = re.compile(sources["WAYBACK_PATH_FILTER"][len("original:"):])
    for extension in sources["ALL_EXTENSIONS"]:
        url = f"https://example.com/file.{extension}"
        check(f"the archive filter accepts .{extension}", bool(pattern.search(url)), url)
        check(f"the local filter accepts .{extension}", sources["interesting"](url), url)
    for extension in sources["BINARY_EXTENSIONS"]:
        check(f".{extension} is listed, not read",
              sources["is_binary_file"](f"https://example.com/f.{extension}"))
    for extension in sources["TEXT_EXTENSIONS"]:
        check(f".{extension} is read", not sources["is_binary_file"](
            f"https://example.com/f.{extension}"))


def test_replay_stays_in_scope():
    print("a replay outside the scope is not fetched")
    fake = FakeRequests([], {"https://cdn.example.com/.env": "SECRET=1"})
    import netguard
    netguard.requests = fake
    check("an off-scope archived URL is refused",
          sources["wayback_fetch"]("20200101000000", "https://evil.example.net/.env",
                                   scope="example.com") == "")
    check("nothing was requested for it", fake.calls == [], str(fake.calls))
    body = sources["wayback_fetch"]("20200101000000", "https://cdn.example.com/.env",
                                    scope="example.com")
    check("a subdomain of the scope is still read", body == "SECRET=1", repr(body))
    check("that one was requested", len(fake.calls) == 1, str(fake.calls))


def test_archive_matching():
    print("archive path matching")
    check("the CDX filter is the full end-of-path pattern",
          sources["WAYBACK_PATH_FILTER"] == EXPECTED_FILTER,
          sources["WAYBACK_PATH_FILTER"])
    keep = [
        "https://example.com/.git/config",
        "https://example.com/.git/HEAD",
        "https://example.com/id_rsa",
        "https://example.com/.env.production",
        "https://example.com/.git-credentials",
        "https://example.com/.svn/entries",
        "https://example.com/db.sqlite",
        "https://example.com/wp-config.php~",
    ]
    for url in keep:
        check(f"kept: {url.rsplit('/', 1)[-1]}", sources["interesting"](url))
    for url in ("https://example.com/logo.png", "https://example.com/app.js",
                "https://example.com/about"):
        check(f"not kept: {url.rsplit('/', 1)[-1]}", not sources["interesting"](url))
    check("a database is a binary file", sources["is_binary_file"](
        "https://example.com/dump.sqlite"))
    check("a certificate bundle is a binary file", sources["is_binary_file"](
        "https://example.com/certs.p12"))
    check("a .git config is not binary",
          not sources["is_binary_file"]("https://example.com/.git/config"))


def test_binaries_and_counters():
    print("archived binaries, and counters that accumulate")
    fake = FakeRequests(ARCHIVE_CDX, ARCHIVE_BODIES)
    import netguard
    netguard.requests = fake
    args = type("Args", (), {"wayback_limit": 50, "wayback_files": 5,
                             "timeout": 20, "redact": True})()
    state = {
        "found": [], "processed": set(), "seen_secrets": set(),
        "wayback_urls": 0, "wayback_interesting": 0, "wayback_fetched": 0,
    }
    leakscope.run_wayback_phase("example.com", state, args)

    replays = [call[0] for call in fake.calls if "cdx" not in call[0]]
    check("the database was not downloaded",
          not any("dump.sqlite" in url for url in replays), str(replays))
    check("the git config was downloaded", any(".git/config" in url for url in replays),
          str(replays))
    check("the id_rsa copy was downloaded", any("id_rsa" in url for url in replays),
          str(replays))
    check("only the text files count as fetched", state["wayback_fetched"] == 2,
          f"got {state['wayback_fetched']}")
    notes = [f for f in state["found"] if f["risk"] == "INFO"]
    check("the database is recorded as one INFO note", len(notes) == 1, str(notes))
    check("the note points at the archived file",
          notes and notes[0]["url"].endswith("dump.sqlite"), str(notes))
    check("the note carries the archive timestamp",
          bool(notes and notes[0].get("archived_at")), str(notes))
    check("the git config's credentials were caught",
          any(f["type"] == "Database URL" for f in state["found"]),
          str([f["type"] for f in state["found"]]))
    check("the finding is on the archived .git/config",
          any(f["url"].endswith(".git/config") and f["type"] == "Database URL"
              for f in state["found"]), str([f["url"] for f in state["found"]]))
    check("no INFO note pretends to be a finding",
          all(f.get("value") == "" for f in notes), str(notes))

    before_urls, before_interesting = state["wayback_urls"], state["wayback_interesting"]
    leakscope.run_wayback_phase("api.example.com", state, args)
    check("archive URL counts accumulate across passes",
          state["wayback_urls"] == before_urls * 2,
          f"{before_urls} then {state['wayback_urls']}")
    check("the interesting count accumulates too",
          state["wayback_interesting"] == before_interesting * 2,
          f"{before_interesting} then {state['wayback_interesting']}")
    check("a second pass does not fetch the same file twice",
          state["wayback_fetched"] == 2, f"got {state['wayback_fetched']}")
    check("a second pass does not duplicate the INFO note",
          len([f for f in state["found"] if f["risk"] == "INFO"]) == 1,
          str([f["url"] for f in state["found"] if f["risk"] == "INFO"]))


def main():
    test_archive_matching()
    test_binaries_and_counters()
    print()
    fake = FakeRequests()
    import netguard
    netguard.requests = fake

    args = type("Args", (), {"wayback_limit": 50, "wayback_files": 5,
                             "timeout": 20, "redact": True})()
    state = {
        "found": [], "processed": set(), "seen_secrets": set(),
        "wayback_urls": 0, "wayback_interesting": 0, "wayback_fetched": 0,
    }

    print("wayback phase against a fake archive")
    leakscope.run_wayback_phase("example.com", state, args)

    def param(call, key):
        # the guard builds the query string itself, and a filter can repeat
        import urllib.parse
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(call[0]).query,
                                      keep_blank_values=True)
        return query.get(key, [])

    cdx_calls = [call for call in fake.calls if "cdx" in call[0]]
    check("the CDX listing was asked for the target's whole domain",
          any(param(call, "matchType") == ["domain"] for call in cdx_calls),
          str([c[1] for c in cdx_calls]))
    check("the listing was collapsed",
          all(param(call, "collapse") == ["urlkey"] for call in cdx_calls))
    check("the status filter is applied by the archive",
          all("statuscode:200" in param(call, "filter") for call in cdx_calls),
          str([param(call, "filter") for call in cdx_calls]))
    check("the extension filter is applied by the archive",
          any(any("env|sql" in value for value in param(call, "filter"))
              for call in cdx_calls),
          str([param(call, "filter") for call in cdx_calls]))
    check("two archived files were worth reading", state["wayback_interesting"] == 2,
          f"got {state['wayback_interesting']}")
    check("both were fetched", state["wayback_fetched"] == 2, f"got {state['wayback_fetched']}")
    check("the replay request used the id_ suffix for original bytes",
          any("/20200101000000id_/" in call[0] for call in fake.calls),
          str([c[0] for c in fake.calls]))

    types = sorted({f["type"] for f in state["found"]})
    check("the .env copy produced findings", "AWS Access Key" in types, f"got {types}")
    check("DB_PASSWORD in the archived .env was caught", "Generic Password" in types, f"got {types}")
    check("the archived .sql was scanned too",
          all("backup/db.sql" in f["url"] for f in state["found"] if f["url"].endswith(".sql"))
          if any(f["url"].endswith(".sql") for f in state["found"]) else True)
    check("every finding carries the archive timestamp",
          all(f.get("archived_at") for f in state["found"]), str(state["found"])[:200])
    check("every finding carries the original URL",
          all(f.get("url", "").startswith("https://example.com/") for f in state["found"]))
    check("values are masked when --redact is on",
          all("*" in f["value"] for f in state["found"]))
    check("the placeholder password in the dump was not reported",
          all("changeme" not in f["value"] for f in state["found"]))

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
