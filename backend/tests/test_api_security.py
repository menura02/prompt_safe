"""
PromptSafe - API lock-down tests: Host allowlist, client header, schema validation, hardening headers.
"""

import sys
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import pytest
from fastapi.testclient import TestClient

import encryption
import database
from main import app, CLIENT_HEADER, CLIENT_HEADER_VALUE

HEADERS = {CLIENT_HEADER: CLIENT_HEADER_VALUE}


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("PROMPT_GUARD_KEY_PATH", str(tmp_path / "key"))
    monkeypatch.setenv("PROMPT_GUARD_DB_PATH", str(tmp_path / "t.db"))
    monkeypatch.setenv("PROMPTSAFE_ALLOWED_HOSTS", "testserver")
    encryption._cached_fernet = None
    encryption._cached_key_path = None
    database.init_db()
    return TestClient(app, headers=HEADERS)


def valid_log(**over):
    body = {"site": "chatgpt.com", "action": "BLOCKED", "risk_score": 0.9,
            "violations": [{"type": "TCKN", "value_masked": "100***0146"}]}
    body.update(over)
    return body


class TestAccessControl:
    def test_no_cors_headers_for_llm_origin(self, client):
        res = client.get("/api/health", headers={"Origin": "https://chatgpt.com"})
        assert res.status_code == 200
        assert "access-control-allow-origin" not in res.headers
        pre = client.options("/api/incidents", headers={
            "Origin": "https://chatgpt.com",
            "Access-Control-Request-Method": "GET",
            "Access-Control-Request-Headers": CLIENT_HEADER})
        assert "access-control-allow-origin" not in pre.headers

    @pytest.mark.parametrize("method,path", [
        ("get", "/api/health"), ("get", "/api/policies"), ("get", "/api/stats"),
        ("get", "/api/incidents"), ("post", "/api/analyze"), ("post", "/api/log")])
    def test_missing_client_header_is_403(self, client, method, path):
        res = getattr(client, method)(path, headers={CLIENT_HEADER: ""})
        assert res.status_code == 403

    def test_wrong_client_header_value_is_403(self, client):
        assert client.get("/api/health", headers={CLIENT_HEADER: "web"}).status_code == 403

    def test_wrong_host_is_400(self, client):
        assert client.get("/api/health", headers={"Host": "evil.example.com"}).status_code == 400
        assert client.get("/dashboard", headers={"Host": "evil.example.com:8000"}).status_code == 400
        # right name, wrong port
        assert client.get("/api/health", headers={"Host": "127.0.0.1:9999"}).status_code == 400

    def test_loopback_hosts_allowed(self, client):
        for host in ("127.0.0.1:8000", "localhost:8000"):
            assert client.get("/api/health", headers={"Host": host}).status_code == 200

    @pytest.mark.parametrize("path", ["/docs", "/redoc", "/openapi.json"])
    def test_docs_disabled(self, client, path):
        assert client.get(path).status_code == 404


class TestSchemaValidation:
    def test_unknown_action_422(self, client):
        assert client.post("/api/log", json=valid_log(action="HACKED")).status_code == 422

    def test_justified_needs_reason(self, client):
        assert client.post("/api/log", json=valid_log(action="JUSTIFIED")).status_code == 422
        assert client.post("/api/log", json=valid_log(action="JUSTIFIED", justification="kısa")).status_code == 422
        assert client.post("/api/log", json=valid_log(action="JUSTIFIED", justification="x" * 2001)).status_code == 422
        ok = client.post("/api/log", json=valid_log(action="JUSTIFIED", justification="Denetim için gerekli"))
        assert ok.status_code == 200

    @pytest.mark.parametrize("query", ["limit=-1", "limit=0", "limit=501", "offset=-1"])
    def test_pagination_bounds_422(self, client, query):
        assert client.get(f"/api/incidents?{query}").status_code == 422

    def test_oversized_prompt_422(self, client):
        assert client.post("/api/analyze", json={"prompt": "a" * 100_001}).status_code == 422
        assert client.post("/api/analyze", json={"prompt": "a" * 100_000}).status_code == 200

    def test_site_and_violation_limits_422(self, client):
        assert client.post("/api/log", json=valid_log(site="a" * 256)).status_code == 422
        assert client.post("/api/log", json=valid_log(violations=[{"type": "TCKN", "value_masked": "x"}] * 101)).status_code == 422
        assert client.post("/api/log", json=valid_log(violations=["not-an-object"])).status_code == 422

    def test_timestamp_must_be_iso8601(self, client):
        assert client.post("/api/log", json=valid_log(timestamp="yesterday")).status_code == 422
        assert client.post("/api/log", json=valid_log(timestamp="2026-01-01T10:00:00+00:00")).status_code == 200

    def test_client_timestamp_not_trusted(self, client):
        client.post("/api/log", json=valid_log(timestamp="1999-01-01T00:00:00"))
        assert not database.get_incidents()[0]["timestamp"].startswith("1999")


class TestLoneSurrogate:
    def test_analyze_with_violation_and_surrogate(self, client):
        body = b'{"prompt": "TCKN 10000000146 \\ud83d x", "site": "a\\ud800.com"}'
        res = client.post("/api/analyze", content=body, headers={"Content-Type": "application/json"})
        assert res.status_code == 200
        assert res.json()["blocked"] is True

    def test_log_with_surrogate(self, client):
        body = ('{"site": "chatgpt.com", "action": "REDACTED", "redacted_prompt": "x \\ud83d", '
                '"original_prompt": "TCKN \\ud83d", '
                '"violations": [{"type": "TCKN", "value_masked": "1\\udc00"}]}').encode()
        res = client.post("/api/log", content=body, headers={"Content-Type": "application/json"})
        assert res.status_code == 200
        assert client.get("/dashboard").status_code == 200


    def test_422_with_surrogate_does_not_crash(self, client):
        body = b'{"site": "x", "action": "\\ud83d"}'
        res = client.post("/api/log", content=body, headers={"Content-Type": "application/json"})
        assert res.status_code == 422


class TestHardening:
    def test_dashboard_security_headers(self, client):
        res = client.get("/dashboard")
        assert res.status_code == 200
        assert "default-src 'self'" in res.headers["content-security-policy"]
        assert "frame-ancestors 'none'" in res.headers["content-security-policy"]
        assert res.headers["x-frame-options"] == "DENY"
        assert res.headers["x-content-type-options"] == "nosniff"
        assert res.headers["referrer-policy"] == "no-referrer"

    def test_dashboard_error_page_does_not_leak(self, client, monkeypatch):
        def boom(*a, **k):
            raise RuntimeError("SECRET-INTERNAL-DETAIL <b>")
        monkeypatch.setattr(database, "get_stats", boom)
        res = client.get("/dashboard")
        assert res.status_code == 500
        assert "SECRET-INTERNAL-DETAIL" not in res.text
        assert res.headers["x-frame-options"] == "DENY"

    def test_api_errors_are_generic(self, client, monkeypatch):
        def boom(*a, **k):
            raise RuntimeError("SECRET-INTERNAL-DETAIL")
        monkeypatch.setattr(database, "log_incident", boom)
        res = client.post("/api/log", json=valid_log())
        assert res.status_code == 500
        assert res.json() == {"detail": "Internal error"}

    def test_policies_do_not_claim_secret_detection(self, client):
        text = str(client.get("/api/policies").json())
        assert "Secret" not in text
