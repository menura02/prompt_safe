"""
PromptSafe - Backend Integration & Subsystem Tests
Covers Encryption roundtrips, SQLite Audit Store with field-level encryption, and FastAPI REST endpoints.
"""

import sys
import json
import sqlite3
import tempfile
from pathlib import Path

# Add backend directory to sys.path
BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import pytest
from fastapi.testclient import TestClient

import encryption
import database
from main import app, CLIENT_HEADER, CLIENT_HEADER_VALUE
from version import __version__

CLIENT_HEADERS = {CLIENT_HEADER: CLIENT_HEADER_VALUE}


@pytest.fixture
def temp_environment(tmp_path, monkeypatch):
    """Fixture providing isolated temporary key and database paths."""
    key_file = tmp_path / ".test_encryption_key"
    db_file = tmp_path / "test_promptsafe.db"

    monkeypatch.setenv("PROMPTSAFE_KEY_FILE", str(key_file))
    monkeypatch.setenv("PROMPT_GUARD_DB_PATH", str(db_file))
    monkeypatch.setenv("PROMPTSAFE_ALLOWED_HOSTS", "testserver")  # TestClient default Host

    # Clear cached fernet instance
    encryption._cached_fernet = None
    encryption._cached_key_path = None

    database.init_db(db_file)

    return {"key_file": key_file, "db_file": db_file}


class TestEncryptionSubsystem:
    """Tests for Fernet encryption and decryption resilience."""

    def test_key_generation_and_persistence(self, temp_environment):
        key_file = temp_environment["key_file"]
        key1 = encryption.get_or_create_key(key_file)
        assert key_file.exists()
        assert len(key1) == 44

        # Calling again should load identical key
        key2 = encryption.get_or_create_key(key_file)
        assert key1 == key2

    def test_encrypt_decrypt_roundtrip(self, temp_environment):
        test_strings = [
            "Normal prompt without secrets",
            "TCKN: 10000000146 ve Kart: 4532015112830366",
            "Türkçe karakterler: Şçğüöıİ ve özel simgeler: @#$%^&*()",
            "A" * 5000,  # Large payload
        ]
        for plain in test_strings:
            ciphertext = encryption.encrypt_text(plain)
            assert ciphertext != plain
            assert isinstance(ciphertext, str)
            decrypted = encryption.decrypt_text(ciphertext)
            assert decrypted == plain

    def test_empty_and_none_handling(self, temp_environment):
        assert encryption.encrypt_text(None) is None
        assert encryption.encrypt_text("") == ""
        assert encryption.decrypt_text(None) is None
        assert encryption.decrypt_text("") == ""

    def test_corrupted_token_resilience(self, temp_environment):
        corrupted = "gAAAAABl-not-a-valid-fernet-token-123456"
        res = encryption.decrypt_text(corrupted)
        assert "ŞİFRE ÇÖZÜLEMEDİ" in res or "DECRYPTION_FAILED" in res or "DECRYPT_ERROR" in res


class TestDatabaseAuditStore:
    """Tests for SQLite audit logging, field-level encryption, and statistics."""

    def test_log_incident_and_at_rest_encryption(self, temp_environment):
        db_file = temp_environment["db_file"]
        secret_prompt = "Gizli TCKN: 10000000146"
        secret_justification = "Finans departmanı acil denetim talebi"
        
        inc_id = database.log_incident(
            site="chatgpt.com",
            violations=[{"type": "TCKN", "value_masked": "*********46", "confidence": "HIGH"}],
            risk_score=0.85,
            action="JUSTIFIED",
            justification=secret_justification,
            redacted_prompt="Gizli TCKN: [GİZLİ_TCKN]",
            db_path=db_file
        )
        assert inc_id > 0

        # Verify raw database content to ensure encryption at rest
        conn = sqlite3.connect(str(db_file))
        cursor = conn.cursor()
        cursor.execute("SELECT redacted_prompt, justification FROM incidents WHERE id = ?", (inc_id,))
        raw_redacted, raw_justification = cursor.fetchone()
        conn.close()

        # Raw DB fields MUST be encrypted and MUST NOT contain the plaintext
        assert raw_redacted != "Gizli TCKN: [GİZLİ_TCKN]"
        assert "GİZLİ_TCKN" not in raw_redacted
        assert raw_justification != secret_justification
        assert secret_justification not in raw_justification

        # Verify get_incidents() decrypts transparently
        records = database.get_incidents(db_path=db_file)
        assert len(records) == 1
        assert records[0]["id"] == inc_id
        assert records[0]["redacted_prompt"] == "Gizli TCKN: [GİZLİ_TCKN]"
        assert "original_prompt" not in records[0]
        assert records[0]["justification"] == secret_justification
        assert records[0]["site"] == "chatgpt.com"
        assert records[0]["action"] == "JUSTIFIED"
        assert records[0]["violations"][0]["type"] == "TCKN"

    def test_get_stats_aggregation(self, temp_environment):
        db_file = temp_environment["db_file"]

        # Insert multiple incidents
        database.log_incident(
            site="chatgpt.com",
            violations=[{"type": "TCKN"}],
            risk_score=0.85,
            action="BLOCKED",
            db_path=db_file
        )
        database.log_incident(
            site="claude.ai",
            violations=[{"type": "CREDIT_CARD"}, {"type": "API_KEY"}],
            risk_score=0.95,
            action="REDACTED",
            db_path=db_file
        )
        database.log_incident(
            site="gemini.google.com",
            violations=[{"type": "TCKN"}],
            risk_score=0.85,
            action="JUSTIFIED",
            justification="Test justification",
            db_path=db_file
        )

        stats = database.get_stats(db_path=db_file)
        assert stats["total_incidents"] == 3
        assert stats["today_incidents"] == 3
        assert stats["actions"]["BLOCKED"] == 1
        assert stats["actions"]["REDACTED"] == 1
        assert stats["actions"]["JUSTIFIED"] == 1
        assert stats["actions"]["CANCELLED"] == 0
        assert stats["violation_types"]["TCKN"] == 2
        assert stats["violation_types"]["CREDIT_CARD"] == 1
        assert stats["violation_types"]["API_KEY"] == 1


class TestFastAPIServerEndpoints:
    """Integration test suite for FastAPI REST API and Dashboard."""

    def test_health_check(self, temp_environment):
        client = TestClient(app, headers=CLIENT_HEADERS)
        res = client.get("/api/health")
        assert res.status_code == 200
        data = res.json()
        assert data["status"] == "ok"
        assert data["version"] == __version__

    def test_policies_endpoint(self, temp_environment):
        client = TestClient(app, headers=CLIENT_HEADERS)
        res = client.get("/api/policies")
        assert res.status_code == 200
        data = res.json()
        assert data["fail_closed"] is True
        rule_ids = [r["id"] for r in data["rules"]]
        assert "TCKN_RULE" in rule_ids
        assert "CREDIT_CARD_RULE" in rule_ids
        assert "API_KEY_RULE" in rule_ids
        for rid in ("IBAN_RULE", "JWT_RULE", "PRIVATE_KEY_RULE", "UNICODE_NORMALIZATION"):
            assert rid in rule_ids
        text = str(data)
        for token in ("Anthropic", "sk-ant-", "Stripe", "Slack", "github_pat_", "ASIA", "mod-97"):
            assert token in text

    def test_analyze_clean_prompt(self, temp_environment):
        client = TestClient(app, headers=CLIENT_HEADERS)
        payload = {"prompt": "Bu tamamen zararsız bir prompt metnidir.", "site": "chatgpt.com"}
        res = client.post("/api/analyze", json=payload)
        assert res.status_code == 200
        data = res.json()
        assert data["blocked"] is False
        assert data["risk_score"] == 0.0
        assert data["violations"] == []
        assert data["redacted_prompt"] is None

    def test_analyze_sensitive_prompt(self, temp_environment):
        client = TestClient(app, headers=CLIENT_HEADERS)
        payload = {
            "prompt": "Müşteri TCKN 10000000146 ve OpenAI key sk-proj-TESTxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
            "site": "chatgpt.com"
        }
        res = client.post("/api/analyze", json=payload)
        assert res.status_code == 200
        data = res.json()
        assert data["blocked"] is True
        assert data["risk_score"] >= 0.90
        assert len(data["violations"]) == 2
        assert "[GİZLİ_TCKN]" in data["redacted_prompt"]
        assert "[GİZLİ_ANAHTAR]" in data["redacted_prompt"]

    def test_log_incident_and_dashboard(self, temp_environment):
        client = TestClient(app, headers=CLIENT_HEADERS)
        log_payload = {
            "site": "chatgpt.com",
            "original_prompt": "Test original prompt with sensitive data",
            "violations": [{"type": "TCKN", "value_masked": "*********46", "confidence": "HIGH"}],
            "risk_score": 0.85,
            "action": "REDACTED",
            "redacted_prompt": "Test original prompt with [GİZLİ_TCKN]",
            "justification": None
        }
        res_log = client.post("/api/log", json=log_payload)
        assert res_log.status_code == 200
        log_data = res_log.json()
        assert log_data["status"] == "ok"
        assert log_data["incident_id"] > 0

        # Verify /api/stats
        res_stats = client.get("/api/stats")
        assert res_stats.status_code == 200
        assert res_stats.json()["total_incidents"] >= 1

        # Verify /dashboard renders HTML with incident
        res_dash = client.get("/dashboard")
        assert res_dash.status_code == 200
        assert "text/html" in res_dash.headers["content-type"]
        html = res_dash.text
        assert "PromptSafe" in html
        assert "chatgpt.com" in html
        assert "REDACTED" in html

    def test_root_redirect(self, temp_environment):
        client = TestClient(app, headers=CLIENT_HEADERS, follow_redirects=False)
        res = client.get("/")
        assert res.status_code in [302, 307]
        assert res.headers["location"] == "/dashboard"
