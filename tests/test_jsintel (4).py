"""Static JavaScript reading: endpoints, configuration, and what is not a finding."""
import jsintel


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
