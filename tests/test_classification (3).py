"""The classification engine: categories, the new rules, and confidence scoring."""
import pytest

from conftest import load

leakscope = load("leakscope_classify", "recon-leaks.py")


def types_on(text, url="http://example.com/config"):
    return [finding["type"] for finding in leakscope.scan_text(text, url)]


def finding_on(text, url="http://example.com/config"):
    found = leakscope.scan_text(text, url)
    return found[0] if found else None


def test_every_rule_carries_a_category_and_a_pattern():
    for rule in leakscope.RULES:
        assert rule.get("category"), rule["name"]
        assert rule.get("pattern"), rule["name"]


def test_the_categories_cover_the_brief():
    categories = {rule["category"] for rule in leakscope.RULES}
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
    assert ("HIGH", "MEDIUM", "LOW").index(normal["confidence"]) < \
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
