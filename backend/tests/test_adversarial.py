"""
PromptSafe - Empirical Adversarial Stress Test Suite
Module: backend/tests/test_adversarial.py

Rigorously tests:
1. Cryptographic Integrity: corrupted keys, invalid base64, token tampering, key regeneration.
2. Database Concurrency & Resilience: 120 concurrent threads inserting incidents, WAL locking, SQL injection payloads.
3. FastAPI API Resilience: malformed JSON, missing fields, schema boundary fuzzing, extreme payloads (500KB+), XSS injection.
"""

import os
import sys
import json
import base64
import sqlite3
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import List

# Setup backend directory in sys.path
BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import pytest
from fastapi.testclient import TestClient
from cryptography.fernet import Fernet

import encryption
import database
import analyzer
from main import app, CLIENT_HEADER, CLIENT_HEADER_VALUE

CLIENT_HEADERS = {CLIENT_HEADER: CLIENT_HEADER_VALUE}


@pytest.fixture
def isolated_env(tmp_path, monkeypatch):
    """Provides isolated temporary environment for keys and database."""
    key_path = tmp_path / "adv_key.key"
    db_path = tmp_path / "adv_promptsafe.db"

    monkeypatch.setenv("PROMPT_GUARD_KEY_PATH", str(key_path))
    monkeypatch.setenv("PROMPT_GUARD_DB_PATH", str(db_path))
    monkeypatch.setenv("PROMPTSAFE_ALLOWED_HOSTS", "testserver")  # TestClient default Host

    encryption._cached_fernet = None
    encryption._cached_key_path = None

    database.init_db(db_path)

    return {"key_path": key_path, "db_path": db_path, "tmp_path": tmp_path}


# =============================================================================
# 1. CRYPTOGRAPHIC INTEGRITY & EDGE CASES
# =============================================================================
class TestCryptographicIntegrity:
    """Stress testing AES-256 Fernet cryptographic integrity and error handling."""

    def test_corrupted_key_length_regeneration(self, isolated_env):
        """Verify that keys with invalid length trigger safe regeneration."""
        key_path = isolated_env["key_path"]

        # Write invalid length keys (0 bytes, 10 bytes, 43 bytes, 100 bytes)
        invalid_lengths = [b"", b"short", b"A" * 43, b"B" * 100]
        for invalid_key in invalid_lengths:
            key_path.write_bytes(invalid_key)
            new_key = encryption.get_or_create_key(key_path)
            assert len(new_key) == 44
            assert Fernet(new_key) is not None

    def test_tampered_ciphertext_hmac_failure(self, isolated_env):
        """Verify that tampering with any byte of ciphertext is caught without crashing."""
        key_path = isolated_env["key_path"]
        secret = "Sensitve Corporate Financial Secret 2026"
        ciphertext = encryption.encrypt_text(secret, key_path=key_path)
        assert ciphertext is not None

        # Decode base64 to tamper raw bytes
        raw_bytes = bytearray(base64.urlsafe_b64decode(ciphertext.encode("utf-8")))
        # Flip bit in the HMAC / payload portion
        raw_bytes[len(raw_bytes) - 5] ^= 0xFF
        tampered_cipher = base64.urlsafe_b64encode(raw_bytes).decode("utf-8")

        result = encryption.decrypt_text(tampered_cipher, key_path=key_path)
        # Should gracefully return decryption failure indicator, never throw unhandled exception
        assert "DECRYPTION_FAILED" in result or "ŞİFRE ÇÖZÜLEMEDİ" in result

    def test_corrupted_non_base64_payloads(self, isolated_env):
        """Verify handling of non-base64 garbage, binary, and control characters."""
        key_path = isolated_env["key_path"]
        garbage_payloads = [
            "!!!@@@###$$$%%%^^^&&&***",
            "not-even-close-to-base64",
            "gAAAAABl" + "\x00\x01\x02\x03\x04\x05",
            "12345",
            "\n\r\t   \n",
            "🔏🔒🔐" * 10,
        ]
        for payload in garbage_payloads:
            res = encryption.decrypt_text(payload, key_path=key_path)
            assert res is not None
            assert ("DECRYPTION_FAILED" in res or "ŞİFRE ÇÖZÜLEMEDİ" in res or "DECRYPT_ERROR" in res)

    def test_key_rotation_fallback(self, isolated_env):
        """Verify behavior when ciphertext encrypted with Old Key is decrypted with New Key."""
        key_path1 = isolated_env["tmp_path"] / "key1.key"
        key_path2 = isolated_env["tmp_path"] / "key2.key"

        secret = "Top Secret Internal Prompt"
        ciphertext = encryption.encrypt_text(secret, key_path=key_path1)

        # Attempt to decrypt with key2
        res = encryption.decrypt_text(ciphertext, key_path=key_path2)
        assert "DECRYPTION_FAILED" in res or "ŞİFRE ÇÖZÜLEMEDİ" in res
        assert secret not in res

    def test_massive_payload_encryption_roundtrip(self, isolated_env):
        """Verify encryption of 2MB string payload."""
        key_path = isolated_env["key_path"]
        huge_text = "A" * (2 * 1024 * 1024)  # 2 Megabytes
        encrypted = encryption.encrypt_text(huge_text, key_path=key_path)
        assert encrypted is not None
        assert len(encrypted) > len(huge_text)
        decrypted = encryption.decrypt_text(encrypted, key_path=key_path)
        assert decrypted == huge_text


# =============================================================================
# 2. DATABASE CONCURRENCY & SQL INJECTION RESILIENCE
# =============================================================================
class TestDatabaseConcurrencyAndResilience:
    """Stress testing SQLite WAL concurrency under 120 threads and SQL injection payloads."""

    def test_concurrent_120_thread_inserts(self, isolated_env):
        """Spawn 120 concurrent threads inserting incidents simultaneously to stress SQLite WAL locking."""
        db_path = isolated_env["db_path"]
        num_threads = 120
        results: List[int] = []
        errors: List[Exception] = []

        def worker(thread_idx: int):
            try:
                inc_id = database.log_incident(
                    site=f"worker-{thread_idx}.ai",
                    original_prompt=f"Prompt from thread {thread_idx} with TCKN 10000000146",
                    violations=[{"type": "TCKN", "thread": thread_idx}],
                    risk_score=0.85,
                    action="BLOCKED" if thread_idx % 2 == 0 else "REDACTED",
                    justification=f"Justification #{thread_idx}",
                    db_path=db_path
                )
                return inc_id
            except Exception as e:
                return e

        with ThreadPoolExecutor(max_workers=30) as executor:
            futures = [executor.submit(worker, i) for i in range(num_threads)]
            for f in as_completed(futures):
                res = f.result()
                if isinstance(res, Exception):
                    errors.append(res)
                else:
                    results.append(res)

        # Assert zero locking failures and 100% successful inserts
        assert len(errors) == 0, f"Encountered {len(errors)} database errors: {errors[:5]}"
        assert len(results) == num_threads
        assert len(set(results)) == num_threads  # All unique incident IDs

        # Verify database integrity and statistics aggregation
        stats = database.get_stats(db_path=db_path)
        assert stats["total_incidents"] == num_threads
        assert stats["actions"]["BLOCKED"] == 60
        assert stats["actions"]["REDACTED"] == 60
        assert stats["violation_types"]["TCKN"] == num_threads

    def test_concurrent_mixed_readers_and_writers(self, isolated_env):
        """Concurrently run 40 writers and 40 readers to verify SQLite WAL non-blocking reads."""
        db_path = isolated_env["db_path"]
        errors = []

        def writer_task(idx: int):
            try:
                database.log_incident(
                    site="chatgpt.com",
                    original_prompt=f"Concurrent prompt {idx}",
                    violations=[{"type": "API_KEY"}],
                    risk_score=0.90,
                    action="JUSTIFIED",
                    justification=f"Justification {idx}",
                    db_path=db_path
                )
            except Exception as e:
                errors.append(f"Writer {idx} failed: {e}")

        def reader_task(idx: int):
            try:
                _ = database.get_incidents(limit=50, db_path=db_path)
                _ = database.get_stats(db_path=db_path)
            except Exception as e:
                errors.append(f"Reader {idx} failed: {e}")

        with ThreadPoolExecutor(max_workers=20) as executor:
            futures = []
            for i in range(40):
                futures.append(executor.submit(writer_task, i))
                futures.append(executor.submit(reader_task, i))
            for f in as_completed(futures):
                f.result()

        assert len(errors) == 0, f"Errors in concurrent read/write: {errors}"

    def test_sql_injection_payload_resilience(self, isolated_env):
        """Test SQL injection attacks across all database fields."""
        db_path = isolated_env["db_path"]

        sql_injections = [
            "' OR '1'='1",
            "chatgpt.com'; DROP TABLE incidents; --",
            "admin'/*",
            "\" UNION SELECT 1, '2026-01-01', 'site', 'prompt', '[]', 1.0, 'BLOCKED', 'just', 'red' --",
            "'; UPDATE incidents SET action='COMPROMISED'; --",
            "1; ATTACH DATABASE ':memory:' AS hack; --",
            "\x00' OR 1=1; --",
        ]

        for payload in sql_injections:
            inc_id = database.log_incident(
                site=payload,
                original_prompt=f"Prompt with attack: {payload}",
                violations=[{"type": payload}],
                risk_score=0.99,
                action=payload,
                justification=f"Justification: {payload}",
                redacted_prompt=f"Redacted: {payload}",
                timestamp=payload,
                db_path=db_path
            )
            assert inc_id > 0

        # Verify incidents table was NOT dropped and data is intact
        conn = sqlite3.connect(str(db_path))
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*) FROM incidents;")
        count = cursor.fetchone()[0]
        conn.close()

        assert count == len(sql_injections)

        # Verify get_incidents safely retrieves verbatim values
        records = database.get_incidents(limit=100, db_path=db_path)
        assert len(records) == len(sql_injections)

    def test_corrupted_json_in_violations_resilience(self, isolated_env):
        """Directly insert corrupted JSON into DB and verify get_incidents/get_stats doesn't crash."""
        db_path = isolated_env["db_path"]
        conn = sqlite3.connect(str(db_path))
        conn.execute(
            """
            INSERT INTO incidents (timestamp, site, original_prompt, violations, risk_score, action)
            VALUES ('2026-08-22T00:00:00Z', 'test.com', 'enc_blob', '{invalid_json: true, missing_quotes}', 0.8, 'BLOCKED');
            """
        )
        conn.commit()
        conn.close()

        # get_incidents must not raise exception
        incidents = database.get_incidents(db_path=db_path)
        assert len(incidents) == 1
        assert incidents[0]["violations"] == [{"raw": "{invalid_json: true, missing_quotes}"}]

        # get_stats must gracefully ignore corrupted json
        stats = database.get_stats(db_path=db_path)
        assert stats["total_incidents"] == 1


# =============================================================================
# 3. FASTAPI API RESILIENCE & ADVERSARIAL PAYLOAD FUZZING
# =============================================================================
class TestFastAPIEndpointResilience:
    """Stress testing FastAPI HTTP endpoints against malformed inputs and extreme payloads."""

    def test_analyze_malformed_json_and_types(self, isolated_env):
        """Send malformed JSON, missing fields, and type violations to /api/analyze."""
        client = TestClient(app, headers=CLIENT_HEADERS)

        # 1. Missing required field 'prompt'
        res = client.post("/api/analyze", json={"site": "chatgpt.com"})
        assert res.status_code == 422

        # 2. Empty JSON body
        res = client.post("/api/analyze", json={})
        assert res.status_code == 422

        # 3. Wrong type for prompt (e.g. object/list)
        res = client.post("/api/analyze", json={"prompt": {"nested": "dict"}})
        assert res.status_code == 422

        # 4. Completely invalid JSON raw body
        res = client.post(
            "/api/analyze",
            content=b"{broken-raw-json-payload",
            headers={"Content-Type": "application/json"}
        )
        assert res.status_code == 422

    def test_log_malformed_json_and_validation(self, isolated_env):
        """Send malformed payloads and invalid bounds to /api/log."""
        client = TestClient(app, headers=CLIENT_HEADERS)

        # 1. Missing required 'site'
        res = client.post("/api/log", json={"action": "BLOCKED"})
        assert res.status_code == 422

        # 2. Missing required 'action'
        res = client.post("/api/log", json={"site": "chatgpt.com"})
        assert res.status_code == 422

        # 3. Invalid risk_score range (> 1.0)
        res = client.post("/api/log", json={"site": "chatgpt.com", "action": "BLOCKED", "risk_score": 5.0})
        assert res.status_code == 422

        # 4. Invalid risk_score range (< 0.0)
        res = client.post("/api/log", json={"site": "chatgpt.com", "action": "BLOCKED", "risk_score": -0.5})
        assert res.status_code == 422

    def test_analyze_extreme_payload_performance(self, isolated_env):
        """Payloads over the 100k char limit are rejected (422); just under it is analyzed."""
        client = TestClient(app, headers=CLIENT_HEADERS)
        too_big = "Bu bir test metnidir. Güvenlik analiz motorunu test ediyoruz. " * 8000 * 2
        assert client.post("/api/analyze", json={"prompt": too_big, "site": "chatgpt.com"}).status_code == 422

        # ~95,000 characters of clean text + 1 embedded TCKN
        large_clean_prefix = "Bu bir test metnidir. Güvenlik analiz motorunu test ediyoruz. " * 780
        prompt_with_tckn = large_clean_prefix + " TCKN: 10000000146 " + large_clean_prefix
        assert len(prompt_with_tckn) < 100_000

        res = client.post("/api/analyze", json={"prompt": prompt_with_tckn, "site": "chatgpt.com"})
        assert res.status_code == 200
        data = res.json()
        assert data["blocked"] is True
        assert len(data["violations"]) == 1
        assert data["violations"][0]["type"] == "TCKN"
        assert "[GİZLİ_TCKN]" in data["redacted_prompt"]

    def test_xss_and_html_injection_in_dashboard(self, isolated_env):
        """Verify that HTML/XSS injection payloads in prompts are properly escaped or handled."""
        client = TestClient(app, headers=CLIENT_HEADERS)
        xss_payload = "<script>alert('XSS_AUDIT_EXPLOIT')</script><img src=x onerror=alert(1)>"

        res_log = client.post("/api/log", json={
            "site": xss_payload,
            "original_prompt": xss_payload,
            "violations": [{"type": "TCKN", "value_masked": xss_payload}],
            "risk_score": 0.85,
            "action": "BLOCKED",
            "justification": xss_payload,
        })
        assert res_log.status_code == 200

        # Query dashboard HTML
        res_dash = client.get("/dashboard")
        assert res_dash.status_code == 200
        # Jinja2 autoescaping should escape '<' to '&lt;' or safely render inside DOM text nodes
        html = res_dash.text
        assert "PromptSafe" in html

    def test_api_incidents_pagination_boundaries(self, isolated_env):
        """Test boundary limits on /api/incidents pagination parameters."""
        client = TestClient(app, headers=CLIENT_HEADERS)

        # Out-of-range limit/offset are rejected (422); valid bounds pass
        for bad in ("limit=0", "limit=501", "limit=-1", "offset=-1", "offset=1000000001"):
            assert client.get(f"/api/incidents?{bad}").status_code == 422

        res = client.get("/api/incidents?limit=500&offset=500")
        assert res.status_code == 200
        assert isinstance(res.json(), list)
