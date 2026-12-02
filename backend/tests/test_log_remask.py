"""
PromptSafe - /api/log must re-mask client-supplied text fields before storing them.
Synthetic values only; the digit strings are plain-digit forms (valid TCKN / Luhn test card).
"""

import sqlite3
import sys
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import pytest
from fastapi.testclient import TestClient

import analyzer
import database
import encryption
from main import app, CLIENT_HEADER, CLIENT_HEADER_VALUE

HEADERS = {CLIENT_HEADER: CLIENT_HEADER_VALUE}
RAW_TCKN = "1000" + "0000146"
RAW_CARD = "4111" + "1111" + "1111" + "1111"


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("PROMPTSAFE_KEY_FILE", str(tmp_path / "key"))
    monkeypatch.setenv("PROMPT_GUARD_DB_PATH", str(tmp_path / "t.db"))
    monkeypatch.setenv("PROMPTSAFE_ALLOWED_HOSTS", "testserver")
    encryption._cached_fernet = None
    encryption._cached_key_path = None
    database.init_db()
    return TestClient(app, headers=HEADERS)


def _raw_row_text(tmp_path):
    conn = sqlite3.connect(str(tmp_path / "t.db"))
    try:
        return " ".join(str(c) for row in conn.execute("SELECT * FROM incidents") for c in row)
    finally:
        conn.close()


def _post(client, **over):
    body = {"site": "chatgpt.com", "action": "BLOCKED", "risk_score": 0.9,
            "violations": [{"type": "TCKN", "value_masked": "x"}]}
    body.update(over)
    res = client.post("/api/log", json=body)
    assert res.status_code == 200, res.text
    return database.get_incidents(limit=10)[0]


class TestRemask:
    def test_raw_digits_not_stored_in_any_field(self, client, tmp_path):
        text = f"my id is {RAW_TCKN} and card {RAW_CARD}"
        inc = _post(
            client,
            action="JUSTIFIED",
            justification=text,
            redacted_prompt=text,
            violations=[{"type": "TCKN", "value_masked": RAW_TCKN},
                        {"type": "CREDIT_CARD", "value_masked": RAW_CARD}],
        )
        blob = repr(inc)
        assert RAW_TCKN not in blob and RAW_CARD not in blob
        raw = _raw_row_text(tmp_path)
        assert RAW_TCKN not in raw and RAW_CARD not in raw
        assert inc["justification"] and inc["redacted_prompt"]

    def test_each_field_scrubbed_individually(self, client):
        inc = _post(client, action="JUSTIFIED", justification=f"value {RAW_TCKN} end")
        assert RAW_TCKN not in repr(inc)
        inc = _post(client, redacted_prompt=f"value {RAW_TCKN} end")
        assert RAW_TCKN not in repr(inc)
        inc = _post(client, violations=[{"type": "TCKN", "value_masked": RAW_TCKN}])
        assert RAW_TCKN not in repr(inc)

    def test_already_masked_value_unchanged(self, client):
        inc = _post(client, violations=[{"type": "CREDIT_CARD", "value_masked": "4111 **** **** 1111"}])
        assert "4111 **** **** 1111" in repr(inc)

    def test_analyzer_own_masks_are_stable(self, client):
        # Whatever format the analyzer emits for its own masks must survive unchanged.
        res = analyzer.analyze_prompt(f"tc {RAW_TCKN} kart {RAW_CARD}")
        assert res["blocked"]
        masks = [v["value_masked"] for v in res["violations"]]
        assert masks
        inc = _post(
            client,
            action="REDACTED",
            redacted_prompt=res["redacted_prompt"],
            violations=[{"type": v["type"], "value_masked": v["value_masked"]} for v in res["violations"]],
        )
        assert [v["value_masked"] for v in inc["violations"]] == masks
        assert inc["redacted_prompt"] == res["redacted_prompt"]

    def test_clean_text_unchanged(self, client):
        inc = _post(client, action="JUSTIFIED", justification="Approved by security team, ticket 42")
        assert inc["justification"] == "Approved by security team, ticket 42"

    def test_none_stays_none(self, client):
        inc = _post(client)
        assert inc["justification"] is None
        assert inc["redacted_prompt"] is None

    def test_justified_length_checked_before_scrubbing(self, client):
        # The schema check runs on the client input, so a 10+ char justification is accepted
        # even if scrubbing later replaces its content.
        inc = _post(client, action="JUSTIFIED", justification=RAW_TCKN)
        assert RAW_TCKN not in repr(inc)
        res = client.post("/api/log", json={"site": "a.com", "action": "JUSTIFIED", "justification": "short"})
        assert res.status_code == 422
