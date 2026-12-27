"""Input validation: the target, the CLI, the SearXNG URL and state files."""
import argparse
import json

import pytest

import netguard
from conftest import load

leakscope = load("leakscope_inputs", "recon-leaks.py")


def resolve(value):
    return leakscope.resolve_target(argparse.Namespace(target=value))


@pytest.mark.parametrize("raw,expected", [
    ("example.com", "example.com"),
    ("HTTPS://Example.COM./path", "example.com"),
    ("example.com.", "example.com"),
    ("bücher.example", "xn--bcher-kva.example"),
    ("127.0.0.1", "127.0.0.1"),
])
def test_target_is_normalised(raw, expected):
    assert resolve(raw) == expected


@pytest.mark.parametrize("raw", [
    "http://user:password@example.com",
    "exa mple.com",
    "-bad.example",
    "exa_mple.com",
])
def test_bad_targets_are_refused(raw):
    with pytest.raises(SystemExit):
        resolve(raw)


@pytest.mark.parametrize("argv", [
    ["example.com", "--max-pages", "100000"],
    ["example.com", "--js", "500"],
    ["example.com", "--wayback-limit", "999999"],
    ["example.com", "--wayback-files", "5000"],
    ["example.com", "--timeout", "0"],
    ["example.com", "--timeout", "9999"],
    ["example.com", "--providers-per-dork", "50"],
    ["example.com", "--provider-fail-limit", "50"],
    ["example.com", "--max-queries", "99999999"],
    ["example.com", "--subdomains", "500"],
])
def test_cli_caps(argv):
    with pytest.raises(SystemExit):
        leakscope.parse_args(argv)


def test_defaults_still_parse():
    args = leakscope.parse_args(["example.com"])
    assert args.allow_private is False
    assert args.max_pages == 25 and args.js == 3 and args.wayback_files == 10


def test_allow_private_flag():
    assert leakscope.parse_args(["example.com", "--allow-private"]).allow_private is True


@pytest.mark.parametrize("url", [
    "ftp://example.com",
    "http://user:pw@example.com",
    "http://",
    "javascript:alert(1)",
])
def test_bad_searx_url(url):
    with pytest.raises(SystemExit):
        leakscope.parse_args(["example.com", "--searx-url", url])


def test_good_searx_url():
    args = leakscope.parse_args(["example.com", "--searx-url", "https://searx.example.org"])
    assert args.searx_url == "https://searx.example.org"


def test_state_file_must_hold_an_object(tmp_path):
    path = tmp_path / "state.json"
    path.write_text(json.dumps(["not", "an", "object"]), encoding="utf-8")
    with pytest.raises(ValueError):
        leakscope.load_state(str(path))


def test_state_file_is_size_capped(tmp_path, monkeypatch):
    path = tmp_path / "state.json"
    path.write_text("{}", encoding="utf-8")
    monkeypatch.setattr(leakscope, "MAX_STATE_BYTES", 1)
    with pytest.raises(ValueError):
        leakscope.load_state(str(path))


def test_state_file_must_exist(tmp_path):
    with pytest.raises(OSError):
        leakscope.load_state(str(tmp_path / "missing.json"))


def test_valid_base_url_helper():
    assert netguard.valid_base_url("https://searx.example.org") is True
    assert netguard.valid_base_url("http://127.0.0.1:8080") is True
    assert netguard.valid_base_url("ftp://searx.example.org") is False
    assert netguard.valid_base_url("https://user:pw@searx.example.org") is False
