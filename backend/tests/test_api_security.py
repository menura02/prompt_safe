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
    monkeypatch.setenv("PROMPTSAFE_KEY_FILE", str(tmp_path / "key"))
    monkeypatch.setenv("PROMPT_GUARD_DB_PATH", str(tmp_path / "t.db"))
    monkeypatch.setenv("PROMPTSAFE_ALLOWED_HOSTS", "testserver")
    encryption._cached_fernet = None
    encryption._cached_key_path = None
    database.init_db()
    return TestClient(app, headers=HEADERS)


def valid_log(**over):
    body = {"site": "chatgpt.com", "action": "BLOCKED", "risk_score": 0.9,
            "violations": [{"type": "TCKN", "value_masked": "*********46"}]}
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
        ("get", "/api/health"), ("get", "/api/stats"),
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
    def test_dashboard_sends_a_long_prompt_once(self, client):
        long_prompt = "uzun metin " * 500
        assert client.post("/api/log", json=valid_log(action="REDACTED", redacted_prompt=long_prompt)).status_code == 200
        body = client.get("/dashboard").text
        assert body.count(long_prompt) == 1  # full text only in the Inspect payload, the table shows a preview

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


class TestNoRawPromptStorage:
    TCKN_PROMPT = "Musteri TCKN 10000000146 bilgisi"

    def _post_legacy_log(self, client):
        # Old extension build: still sends original_prompt (+ an unknown field)
        return client.post("/api/log", json=valid_log(
            original_prompt=self.TCKN_PROMPT, redacted_prompt="Musteri TCKN [GİZLİ_TCKN] bilgisi",
            unknown_field="x"))

    def test_raw_prompt_absent_from_db_file(self, client, tmp_path):
        import sqlite3
        assert self._post_legacy_log(client).status_code == 200
        conn = sqlite3.connect(str(tmp_path / "t.db"))
        cols = [r[1] for r in conn.execute("PRAGMA table_info(incidents)")]
        assert "original_prompt" not in cols
        conn.close()
        for f in tmp_path.glob("t.db*"):  # db, -wal, -shm
            raw = f.read_bytes()
            assert b"10000000146" not in raw
            assert self.TCKN_PROMPT.encode() not in raw

    def test_no_hash_and_redacted_encrypted(self, client, tmp_path):
        import hashlib, sqlite3
        self._post_legacy_log(client)
        rec = database.get_incidents()[0]
        assert "prompt_sha256" not in rec and "original_prompt" not in rec
        assert rec["redacted_prompt"] == "Musteri TCKN [GİZLİ_TCKN] bilgisi"
        conn = sqlite3.connect(str(tmp_path / "t.db"))
        cols = [r[1] for r in conn.execute("PRAGMA table_info(incidents)")]
        raw = conn.execute("SELECT redacted_prompt FROM incidents").fetchone()[0]
        conn.close()
        assert "prompt_sha256" not in cols
        assert "GİZLİ_TCKN" not in raw
        digest = hashlib.sha256(self.TCKN_PROMPT.encode()).hexdigest()
        for f in tmp_path.glob("t.db*"):
            assert digest.encode() not in f.read_bytes()
        assert self.TCKN_PROMPT not in client.get("/api/incidents").text
        assert self.TCKN_PROMPT not in client.get("/dashboard").text
        assert "prompt_sha256" not in client.get("/dashboard").text

    def test_legacy_db_is_migrated(self, tmp_path):
        import sqlite3
        db = tmp_path / "old.db"
        conn = sqlite3.connect(str(db))
        conn.execute("""CREATE TABLE incidents (id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL,
            site TEXT NOT NULL, original_prompt TEXT, violations TEXT, risk_score REAL NOT NULL,
            action TEXT NOT NULL, justification TEXT, redacted_prompt TEXT, prompt_sha256 TEXT)""")
        conn.execute("INSERT INTO incidents (timestamp, site, original_prompt, risk_score, action, prompt_sha256) "
                     "VALUES ('2026-01-01', 'a.com', 'OLD-CIPHERTEXT-MARKER', 0.5, 'BLOCKED', 'OLD-HASH-MARKER')")
        conn.commit()
        conn.close()
        database.init_db(db)
        conn = sqlite3.connect(str(db))
        cols = [r[1] for r in conn.execute("PRAGMA table_info(incidents)")]
        assert "original_prompt" not in cols and "prompt_sha256" not in cols
        assert conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0] == 1
        conn.close()
        raw = db.read_bytes()
        assert b"OLD-CIPHERTEXT-MARKER" not in raw and b"OLD-HASH-MARKER" not in raw


class TestKeyFile:
    def test_corrupt_key_file_stops_startup(self, tmp_path, monkeypatch):
        key = tmp_path / "bad.key"
        key.write_bytes(b"not-a-fernet-key")
        monkeypatch.setenv("PROMPTSAFE_KEY_FILE", str(key))
        encryption._cached_fernet = None
        encryption._cached_key_path = None
        with pytest.raises(RuntimeError):
            encryption.get_or_create_key()
        with pytest.raises(RuntimeError):
            with TestClient(app):  # lifespan runs get_or_create_key()
                pass
        assert key.read_bytes() == b"not-a-fernet-key"

    def test_key_file_env_var_is_used(self, tmp_path, monkeypatch):
        key = tmp_path / "custom.key"
        monkeypatch.setenv("PROMPTSAFE_KEY_FILE", str(key))
        encryption.get_or_create_key()
        assert key.is_file()


class TestEventLoopAndLimits:
    def test_health_answers_while_analysis_runs(self, tmp_path, monkeypatch):
        """A slow analysis must not block the event loop (the analyzer is sync, so the endpoint is a plain def)."""
        import threading
        import time
        import main

        monkeypatch.setenv("PROMPTSAFE_KEY_FILE", str(tmp_path / "key"))
        monkeypatch.setenv("PROMPT_GUARD_DB_PATH", str(tmp_path / "t.db"))
        monkeypatch.setenv("PROMPTSAFE_ALLOWED_HOSTS", "testserver")
        encryption._cached_fernet = None
        encryption._cached_key_path = None
        database.init_db()
        started = threading.Event()
        real = main.analyzer.analyze_prompt

        def slow(*args, **kwargs):
            started.set()
            time.sleep(1.5)
            return real(*args, **kwargs)

        monkeypatch.setattr(main.analyzer, "analyze_prompt", slow)
        # `with` keeps one shared event loop for all requests, like a real server.
        with TestClient(app, headers=HEADERS) as c:
            t = threading.Thread(target=lambda: c.post("/api/analyze", json={"prompt": "x"}))
            t.start()
            assert started.wait(5)
            t0 = time.perf_counter()
            assert c.get("/api/health").status_code == 200
            elapsed = time.perf_counter() - t0
            t.join()
        assert elapsed < 0.5

    def test_oversized_content_length_is_413(self, client):
        res = client.post("/api/analyze", content=b"x" * 10,
                          headers={"Content-Length": "5000000", "Content-Type": "application/json"})
        assert res.status_code == 413
        assert res.json() == {"detail": "Request too large"}
        assert res.headers["cache-control"] == "no-store"
        assert res.headers["x-content-type-options"] == "nosniff"

    def test_turkish_100k_prompt_is_200(self, client):
        assert client.post("/api/analyze", json={"prompt": "ğüşiöçĞÜŞİÖÇ" * 8333}).status_code == 200

    @pytest.mark.parametrize("path", ["/api/incidents", "/api/stats", "/api/health", "/dashboard"])
    def test_api_responses_not_cacheable(self, client, path):
        res = client.get(path)
        assert res.headers["cache-control"] == "no-store"
        assert res.headers["x-content-type-options"] == "nosniff"
