# Project: GenAI Prompt Guard (Enterprise Shadow AI DLP PoC v2)

## Architecture
Browser-based Shadow AI DLP extension with local FastAPI detection backend and AES-256 encrypted SQLite audit logging.

```
Browser Layer (Manifest V3)
├── content.js: DOM hooking (Capture phase), Site Adapter pattern, Shadow DOM UI Injection
├── background.js: Service Worker Broker (API bridge, Fail-closed logic)
└── styles.css: Scoped modal styling (pgrd- namespace)

Local Analysis Service (FastAPI @ localhost:8000)
├── main.py: FastAPI routing, CORS, Health/Policies/Analyze/Log/Dashboard endpoints
├── analyzer.py: DLP Detection Engine (TCKNDetector, CreditCardDetector with Luhn & context scoring, APIKeyDetector, RedactionEngine)
├── database.py: SQLite audit store with AES-256 field encryption
├── encryption.py: AES-256 Fernet key generation, encrypt/decrypt utilities
├── templates/dashboard.html: Responsive HTML Jinja2 incident dashboard
└── tests/test_analyzer.py: Pytest unit test suite
```

## Feature Inventory
| # | Feature | Description | Milestone | Source |
|---|---------|-------------|-----------|--------|
| 1 | TCKN Detection & Algorithmic Validation | 11 digits regex + mod10/mod11 checksum validation | M1 | implementation_plan.md §4.2 |
| 2 | Credit Card Detection & Luhn + Context Scoring | 13-19 digits regex + Luhn algorithm + contextual keyword proximity scoring (HIGH/MEDIUM confidence) | M1 | implementation_plan.md §4.2 |
| 3 | API Key Detection | AWS, OpenAI, GitHub, Google API key regex patterns | M1 | implementation_plan.md §4.2 |
| 4 | Prompt Redaction Engine | Masking sensitive findings with `[GİZLİ_TCKN]`, `[GİZLİ_KART]`, `[GİZLİ_ANAHTAR]` | M1 | implementation_plan.md §4.2 |
| 5 | AES-256 Fernet Encryption | At-rest field-level encryption for `original_prompt` and `justification` in SQLite | M1 | implementation_plan.md §4.2 |
| 6 | SQLite Audit Store | Incident logging schema and retrieval functions with on-the-fly decryption | M1 | implementation_plan.md §4.2 |
| 7 | FastAPI Endpoints | `/api/health`, `/api/policies`, `/api/analyze`, `/api/log`, `/dashboard` | M1 | implementation_plan.md §4.2 |
| 8 | Jinja2 Incident Dashboard | Minimal responsive single-page web UI showing incident stats and decrypted table | M1 | implementation_plan.md §4.2 |
| 9 | Pytest Unit Test Suite | Analyzer tests covering TCKN, CC, Context, API keys, Redaction, Edge cases | M1 | implementation_plan.md §4.2 |
| 10 | Manifest V3 Extension Config | Permissions, host_permissions, content_scripts, background service worker | M2 | implementation_plan.md §4.1 |
| 11 | Site Adapter Pattern | DOM selectors and text get/set handlers for ChatGPT, Claude, Gemini | M2 | implementation_plan.md §4.1 |
| 12 | Event Capture & Interception | Intercepting Enter keypress and Send button clicks before native app handlers | M2 | implementation_plan.md §4.1 |
| 13 | Warning Modal & Actions | Warning popup injection with Mask & Send, Justify & Send, Cancel flows | M2 | implementation_plan.md §4.1 |
| 14 | Service Worker Broker | API communication gateway between content scripts and FastAPI backend | M2 | implementation_plan.md §4.1 |
| 15 | Fail-Closed Fallback | Blocking prompt submission when backend is unavailable | M2 | implementation_plan.md §4.1 |
| 16 | E2E Verification & Docs | Live backend execution, extension verification, README setup & test data guide | M3 | implementation_plan.md §5, §6, §7 |

## Milestones
| # | Name | Scope | Dependencies | Status |
|---|------|-------|-------------|--------|
| 1 | Backend API & DLP Engine | `backend/requirements.txt`, `backend/encryption.py`, `backend/analyzer.py`, `backend/database.py`, `backend/main.py`, `backend/templates/dashboard.html`, `backend/tests/test_analyzer.py` | none | DONE |
| 2 | Chrome Extension Manifest V3 | `extension/manifest.json`, `extension/content.js`, `extension/background.js`, `extension/styles.css` | M1 (contracts) | DONE |
| 3 | E2E Integration & Verification | `README.md`, `tests/` wrappers, end-to-end testing, live server validation, test verification | M1, M2 | DONE |

## Interface Contracts
### Extension `background.js` ↔ FastAPI Backend (`http://localhost:8000`)
- `POST /api/analyze`
  - Request: `{"prompt": string, "site": string, "timestamp": string (optional)}`
  - Response: `{"blocked": boolean, "risk_score": float, "violations": [{"type": string, "value_masked": string, "confidence": string, "context_keywords": string[]}], "redacted_prompt": string | null}`
- `POST /api/log`
  - Request: `{"site": string, "original_prompt": string, "violations": list, "risk_score": float, "action": "BLOCKED" | "REDACTED" | "JUSTIFIED" | "CANCELLED", "justification": string | null, "redacted_prompt": string | null, "timestamp": string (optional)}`
  - Response: `{"status": "ok", "incident_id": int}`
- `GET /api/health`
  - Response: `{"status": "ok", "version": "1.0.0"}`
- `GET /api/policies`
  - Response: `{"rules": list, "fail_closed": true}`

### Extension `content.js` ↔ Extension `background.js` (Message Passing)
- `CHECK_PROMPT`: `{type: "CHECK_PROMPT", prompt: string, site: string}` -> `{action: "ALLOW" | "BLOCK", violations?: list, redacted_prompt?: string, error?: string}`
- `LOG_INCIDENT`: `{type: "LOG_INCIDENT", data: object}` -> `{success: boolean}`
- `HEALTH_CHECK`: `{type: "HEALTH_CHECK"}` -> `{status: string, ok: boolean}`

## Code Layout
```
c:\projects\GenAI_Prompt_Guard\
├── backend/
│   ├── main.py
│   ├── analyzer.py
│   ├── database.py
│   ├── encryption.py
│   ├── templates/
│   │   └── dashboard.html
│   ├── tests/
│   │   ├── test_analyzer.py
│   │   ├── test_backend.py
│   │   ├── test_adversarial.py
│   │   ├── test_extension.js
│   │   ├── test_extension_adversarial.js
│   │   └── test_m2_challenger_empirical.js
│   └── requirements.txt
├── extension/
│   ├── manifest.json
│   ├── content.js
│   ├── background.js
│   └── styles.css
├── tests/
│   ├── __init__.py
│   ├── test_analyzer.py
│   ├── test_backend.py
│   └── test_adversarial.py
├── implementation_plan.md
├── PROJECT.md
└── README.md
```
