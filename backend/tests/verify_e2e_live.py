"""
GenAI Prompt Guard - E2E Live Integration and Pytest Verification Suite
Runs full verification across all subsystems, endpoints, and test suites.
"""

import sys
import subprocess
import json
from pathlib import Path
from fastapi.testclient import TestClient

# Path setup
ROOT_DIR = Path(__file__).resolve().parent.parent.parent
BACKEND_DIR = ROOT_DIR / "backend"
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import main
import analyzer
import database
import encryption

def test_endpoints_live():
    print("\n================================================================")
    print("      Verifying Live FastAPI REST Endpoints & Schemas")
    print("================================================================\n")
    
    # Initialize DB & Encryption
    encryption.get_or_create_key()
    database.init_db()
    
    client = TestClient(main.app)
    
    # 1. Health Check
    res = client.get("/api/health")
    assert res.status_code == 200, f"Health check failed: {res.status_code}"
    data = res.json()
    assert data["status"] == "ok"
    assert data["version"] == "1.0.0"
    print("  [PASS] GET /api/health -> 200 OK, version 1.0.0")

    # 2. Policies
    res = client.get("/api/policies")
    assert res.status_code == 200, f"Policies failed: {res.status_code}"
    data = res.json()
    assert data["fail_closed"] is True
    assert len(data["rules"]) == 3
    print(f"  [PASS] GET /api/policies -> 200 OK, fail_closed=True, {len(data['rules'])} rules")

    # 3. Analyze - Clean
    res = client.post("/api/analyze", json={"prompt": "Temiz ve güvenli bir soru.", "site": "chatgpt.com"})
    assert res.status_code == 200
    data = res.json()
    assert data["blocked"] is False
    assert data["risk_score"] == 0.0
    assert len(data["violations"]) == 0
    print("  [PASS] POST /api/analyze (Clean Prompt) -> blocked=False, risk_score=0.0")

    # 4. Analyze - Multi-violation Demo Prompt
    demo_prompt = (
        "Merhaba, müşteri bilgilerini kontrol edebilir misin?\n"
        "TCKN: 10000000146\n"
        "Kredi kart numarası: 4532 0151 1283 0366\n"
        "API erişimi için şu anahtarı kullan: sk-proj-TESTxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
    )
    res = client.post("/api/analyze", json={"prompt": demo_prompt, "site": "chatgpt.com"})
    assert res.status_code == 200
    data = res.json()
    assert data["blocked"] is True
    assert data["risk_score"] >= 0.90
    assert len(data["violations"]) == 3
    assert "[GİZLİ_TCKN]" in data["redacted_prompt"]
    assert "[GİZLİ_KART]" in data["redacted_prompt"]
    assert "[GİZLİ_ANAHTAR]" in data["redacted_prompt"]
    print(f"  [PASS] POST /api/analyze (Demo Violations) -> blocked=True, {len(data['violations'])} violations, risk_score={data['risk_score']}")

    # 5. Log Incident - REDACTED Action
    log_payload = {
        "site": "chatgpt.com",
        "original_prompt": demo_prompt,
        "violations": data["violations"],
        "risk_score": data["risk_score"],
        "action": "REDACTED",
        "justification": None,
        "redacted_prompt": data["redacted_prompt"]
    }
    res = client.post("/api/log", json=log_payload)
    assert res.status_code == 200
    log_res = res.json()
    assert log_res["status"] == "ok"
    incident_id_1 = log_res["incident_id"]
    print(f"  [PASS] POST /api/log (REDACTED) -> 200 OK, incident_id={incident_id_1}")

    # 6. Log Incident - JUSTIFIED Action
    log_payload_justified = {
        "site": "claude.ai",
        "original_prompt": "Gizli sistem testi: TCKN 10000000146",
        "violations": [{"type": "TCKN", "value_masked": "100***0146", "confidence": "HIGH"}],
        "risk_score": 0.85,
        "action": "JUSTIFIED",
        "justification": "Yönetim onaylı KVKK istisna denetimi.",
        "redacted_prompt": "Gizli sistem testi: [GİZLİ_TCKN]"
    }
    res = client.post("/api/log", json=log_payload_justified)
    assert res.status_code == 200
    incident_id_2 = res.json()["incident_id"]
    print(f"  [PASS] POST /api/log (JUSTIFIED) -> 200 OK, incident_id={incident_id_2}")

    # 7. Log Incident - CANCELLED Action
    log_payload_cancelled = {
        "site": "gemini.google.com",
        "original_prompt": "İptal edilen sorgu: 4532015112830366",
        "violations": [{"type": "CREDIT_CARD", "value_masked": "4532 **** **** 0366", "confidence": "MEDIUM"}],
        "risk_score": 0.70,
        "action": "CANCELLED",
        "justification": None,
        "redacted_prompt": None
    }
    res = client.post("/api/log", json=log_payload_cancelled)
    assert res.status_code == 200
    incident_id_3 = res.json()["incident_id"]
    print(f"  [PASS] POST /api/log (CANCELLED) -> 200 OK, incident_id={incident_id_3}")

    # 8. Dashboard HTML
    res = client.get("/dashboard")
    assert res.status_code == 200
    assert "text/html" in res.headers["content-type"]
    html = res.text
    assert "GenAI Prompt Guard" in html
    assert "chatgpt.com" in html
    assert "claude.ai" in html
    print("  [PASS] GET /dashboard -> 200 OK (Rendered Jinja2 HTML with audit incidents)")

    # 9. API Stats JSON
    res = client.get("/api/stats")
    assert res.status_code == 200
    stats = res.json()
    assert stats["total_incidents"] >= 3
    assert stats["actions"]["REDACTED"] >= 1
    assert stats["actions"]["JUSTIFIED"] >= 1
    assert stats["actions"]["CANCELLED"] >= 1
    print(f"  [PASS] GET /api/stats -> 200 OK (total_incidents={stats['total_incidents']}, actions={stats['actions']})")

    # 10. API Incidents JSON
    res = client.get("/api/incidents?limit=10")
    assert res.status_code == 200
    incidents = res.json()
    assert len(incidents) >= 3
    print(f"  [PASS] GET /api/incidents -> 200 OK (Retrieved {len(incidents)} decrypted incident records)")

def run_pytest_suites():
    print("\n================================================================")
    print("      Running Pytest Suites (Root and Backend Paths)")
    print("================================================================\n")
    
    test_files = [
        "tests/test_analyzer.py",
        "tests/test_backend.py",
        "tests/test_adversarial.py",
        "backend/tests/test_analyzer.py",
        "backend/tests/test_backend.py",
        "backend/tests/test_adversarial.py"
    ]
    
    for tf in test_files:
        full_path = str(ROOT_DIR / tf)
        print(f"Running pytest on {tf} ...")
        proc = subprocess.run(
            [sys.executable, "-m", "pytest", "-v", full_path],
            cwd=str(ROOT_DIR),
            capture_output=True,
            text=True
        )
        if proc.returncode != 0:
            print(f"STDOUT:\n{proc.stdout}")
            print(f"STDERR:\n{proc.stderr}")
        assert proc.returncode == 0, f"Pytest failed for {tf} with exit code {proc.returncode}"
        print(f"  [PASS] {tf} PASSED ALL TESTS\n")

if __name__ == "__main__":
    test_endpoints_live()
    run_pytest_suites()
    print("================================================================")
    print("  ALL E2E LIVE ENDPOINT & PYTEST VERIFICATIONS PASSED (100%)")
    print("================================================================\n")
