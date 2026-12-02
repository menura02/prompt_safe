# Project: PromptSafe (Shadow AI DLP PoC v0.14.1)

## Architecture
Browser-based Shadow AI DLP extension with local FastAPI detection backend and Fernet-encrypted (AES-128-CBC + HMAC-SHA256) SQLite audit logging. Proof of concept: the audit log has no tamper-proofing or immutability guarantee (see README, Known Limitations).

```
Browser Layer (Manifest V3)
├── content.js: DOM hooking (Capture phase), Site Adapter pattern, Shadow DOM UI Injection
├── background.js: Service Worker Broker (API bridge, Fail-closed logic)
└── styles.css: Scoped modal styling (pgrd- namespace)

Local Analysis Service (FastAPI @ 127.0.0.1:8000)
├── main.py: FastAPI routing, request guards (Host allowlist + client header, no CORS), schemas, endpoints
├── analyzer.py: DLP detection: Unicode normalization, find_tckn / find_cards / find_ibans / find_secrets / find_pem, overlapping spans merged into one mask (merge_spans), redaction
├── database.py: SQLite audit store with Fernet field encryption
├── encryption.py: Fernet (AES-128-CBC + HMAC-SHA256) key generation, encrypt/decrypt utilities
├── templates/dashboard.html: Responsive HTML Jinja2 incident dashboard
└── tests/: pytest suites (detection, redaction, API security, log re-masking, key format, backend, adversarial)
```

Size at v0.14.0 (lines): `analyzer.py` 330, `main.py` 417, `database.py` 244, `encryption.py` 124, `content.js` 476, `background.js` 114, `dashboard.html` 968.
Tests: 361 pytest + 79 Node. Eval sets: 154 internal, 94 holdout v1, 107 blind holdout v2.

## Limits and timeouts
| Where | Limit | On violation |
|---|---|---|
| `content.js` | prompt > 100,000 characters | blocked before any request ("Prompt çok uzun") |
| `background.js` | 5,000 ms per request | treated as offline, blocked |
| `request_guard` | `Content-Length` > 1,000,000 bytes | 413 before parsing (chunked bodies not capped) |
| Schemas | `prompt` / `redacted_prompt` 100,000; `justification` 2,000; `site` 255; `value_masked` 255; `type` 64; `confidence` 16 characters; 100 violations, 50 keywords per violation | 422 |
| `/api/incidents` | `limit` 1–500 | 422 |
| Modal | justification ≥ 10 characters | inline error, nothing sent |

## Feature Inventory
| # | Feature | Description | Milestone | Source |
|---|---------|-------------|-----------|--------|
| 1 | TCKN Detection & Algorithmic Validation | 11 digits regex + mod10/mod11 checksum validation | M1 | implementation_plan.md §4.2 |
| 2 | Credit Card Detection & Luhn + Context Scoring | 13-19 digits regex + Luhn algorithm + contextual keyword proximity scoring (HIGH/MEDIUM confidence) | M1 | implementation_plan.md §4.2 |
| 3 | Secret Detection | API keys (AWS, OpenAI, Anthropic, GitHub, Google, Slack, Stripe), JWT, PEM private keys; TR IBAN with mod-97 | M1 | implementation_plan.md §4.2 |
| 4 | Prompt Redaction | Masking findings with `[GİZLİ_TCKN]`, `[GİZLİ_KART]`, `[GİZLİ_ANAHTAR]`, `[GİZLİ_IBAN]` on the original text | M1 | implementation_plan.md §4.2 |
| 5 | Fernet Encryption (AES-128-CBC + HMAC-SHA256) | At-rest field-level encryption for `redacted_prompt` and `justification` in SQLite; the raw prompt is never stored | M1 | implementation_plan.md §4.2 |
| 6 | SQLite Audit Store | Incident logging schema and retrieval functions with on-the-fly decryption (no tamper-proofing) | M1 | implementation_plan.md §4.2 |
| 7 | FastAPI Endpoints | `/api/health`, `/api/policies`, `/api/analyze`, `/api/log`, `/api/stats`, `/api/incidents`, `/dashboard` | M1 | implementation_plan.md §4.2 |
| 8 | Jinja2 Incident Dashboard | Server-rendered single page (no auto-refresh; the Refresh button reloads it) with incident counters ("today" in UTC) and a decrypted table of the latest 100 incidents | M1 | implementation_plan.md §4.2 |
| 9 | Test Suites & Eval | pytest suites, Node extension tests, labeled eval set + two holdout sets (v1, blind v2) with precision/recall gates in CI (`eval/`) | M1 | implementation_plan.md §4.2 |
| 10 | Manifest V3 Extension Config | Permissions, host_permissions, content_scripts, background service worker | M2 | implementation_plan.md §4.1 |
| 11 | Site Adapter Pattern | DOM selectors and text get/set handlers for ChatGPT, Claude, Gemini | M2 | implementation_plan.md §4.1 |
| 12 | Event Capture & Interception | Intercepting Enter keypress and Send button clicks before native app handlers | M2 | implementation_plan.md §4.1 |
| 13 | Warning Modal & Actions | Warning popup injection with Mask & Send, Justify & Send, Cancel flows | M2 | implementation_plan.md §4.1 |
| 14 | Service Worker Broker | API communication gateway between content scripts and FastAPI backend | M2 | implementation_plan.md §4.1 |
| 15 | Fail-Closed Fallback | Blocking prompt submission when the backend is unavailable, times out, rejects the prompt (413/422), the prompt is too long, or the editor is not recognized; each case has its own notice | M2 | implementation_plan.md §4.1 |
| 16 | E2E Verification & Docs | Live backend execution, extension verification, README setup & test data guide | M3 | implementation_plan.md §5, §6, §7 |

## Milestones
| # | Name | Scope | Dependencies | Status |
|---|------|-------|-------------|--------|
| 1 | Backend API & DLP Engine | `backend/requirements.txt`, `backend/encryption.py`, `backend/analyzer.py`, `backend/database.py`, `backend/main.py`, `backend/templates/dashboard.html`, `backend/tests/test_analyzer.py` | none | DONE |
| 2 | Chrome Extension Manifest V3 | `extension/manifest.json`, `extension/content.js`, `extension/background.js`, `extension/styles.css` | M1 (contracts) | DONE |
| 3 | E2E Integration & Verification | `README.md`, end-to-end testing, live server validation, test verification | M1, M2 | DONE |

## Interface Contracts
### Extension `background.js` ↔ FastAPI Backend (`http://127.0.0.1:8000`)
Every `/api/*` request must carry `X-PromptSafe-Client: extension` and a loopback `Host`.
`/dashboard` needs only the `Host` check (no client header, no authentication) and serves decrypted history; this is by design, so it can be opened in a normal browser tab.
The extension itself calls only `/api/analyze` and `/api/log`.
- `POST /api/analyze`
  - Request: `{"prompt": string, "site": string, "timestamp": string (optional)}`
  - Response: `{"blocked": boolean, "risk_score": float, "violations": [{"type": string, "value_masked": string, "confidence": string, "context_keywords": string[]}], "redacted_prompt": string | null}`
- `POST /api/log`
  - Request: `{"site": string, "violations": [{type, value_masked, confidence, context_keywords}], "risk_score": float, "action": "BLOCKED" | "REDACTED" | "JUSTIFIED" | "CANCELLED", "justification": string | null, "redacted_prompt": string | null, "timestamp": string (optional)}`
  - Response: `{"status": "ok", "incident_id": int}`
- `GET /api/health`
  - Response: `{"status": "ok", "version": "<semver>"}`
- `GET /api/policies`
  - Response: `{"rules": list, "fail_closed": true}`
- `GET /api/stats`
  - Response: `{"total_incidents": int, "today_incidents": int, "actions": {...}, "violation_types": {...}}`. "Today" is the UTC date.
- `GET /api/incidents?limit=100&offset=0`
  - Response: decrypted incident list, newest first (`limit` 1-500). The `/dashboard` page renders only the latest 100.
- `GET /dashboard`
  - Response: HTML rendered on the server at request time (stats + latest 100 incidents); it does not refresh itself.

Every `/api/*` response, including early 400/403/413 rejections, carries `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`. `/api/analyze` and `/api/log` are plain `def` endpoints and run in the threadpool.

`/api/log` is self-reported: the server stores what the client sends and records its own UTC timestamp (the client's `timestamp` is only validated). It re-runs the analyzer on `justification`, `redacted_prompt` and each `value_masked` and stores the masked result (`_scrub`), so raw values in those fields are not stored. `site`, `type` and `confidence` are stored as sent (#28). It does not verify that the action reflects a real analysis. The current extension sends `REDACTED`, `JUSTIFIED` and `CANCELLED`; `BLOCKED` is accepted by the schema but not sent.

### Extension `content.js` ↔ Extension `background.js` (Message Passing)
- `CHECK_PROMPT`: `{type: "CHECK_PROMPT", prompt: string, site: string, timestamp: string}` -> `{success: boolean, data: {action: "ALLOW" | "BLOCK", blocked, risk_score, violations, redacted_prompt, error?, reason?}}`. On failure `success` is false and `data` is a blocking answer: 413/422 give `reason: "REJECTED"`; network errors, timeouts, other HTTP errors and unparseable JSON give the offline answer (`reason: "SERVICE_UNAVAILABLE"`). The content script adds `PROMPT_TOO_LONG` and `EDITOR_NOT_RECOGNIZED` itself.
- `LOG_INCIDENT`: `{type: "LOG_INCIDENT", data: object}` -> `{success: true, data}` or `{success: false, error}`. The content script sends nothing unless `success` is true.

## Code Layout
```
promptsafe/
├── backend/
│   ├── main.py
│   ├── analyzer.py
│   ├── database.py
│   ├── encryption.py
│   ├── templates/
│   │   └── dashboard.html
│   ├── version.py
│   ├── tests/
│   │   ├── test_analyzer.py
│   │   ├── test_detection.py
│   │   ├── test_redaction.py
│   │   ├── test_api_security.py
│   │   ├── test_log_remask.py
│   │   ├── test_key_format.py
│   │   ├── test_backend.py
│   │   └── test_adversarial.py
│   └── requirements.txt
├── extension/
│   ├── manifest.json
│   ├── content.js
│   ├── background.js
│   ├── styles.css
│   └── tests/
│       └── *.test.js
├── eval/
│   ├── dataset.jsonl, holdout.jsonl, holdout_v2.jsonl
│   ├── run_eval.py, generate_dataset.py
│   └── BASELINE.md, RESULTS.md, HOLDOUT_RESULTS.md, HOLDOUT_V2_RESULTS.md
├── .github/
│   ├── workflows/ci.yml
│   └── dependabot.yml
├── docs/
│   ├── ARCHITECTURE.md
│   ├── MANUAL_TEST.md
│   └── design/
│       └── implementation_plan.md
├── CHANGELOG.md
├── pytest.ini
└── README.md
```
