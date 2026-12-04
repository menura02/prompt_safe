# 🛡️ PromptSafe (Shadow AI DLP PoC v0.15.0)

[![CI](https://github.com/menura02/prompt_safe/actions/workflows/ci.yml/badge.svg)](https://github.com/menura02/prompt_safe/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python: 3.12+](https://img.shields.io/badge/Python-3.12%2B-brightgreen.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.128-009688.svg)](https://fastapi.tiangolo.com/)
[![Chrome Extension: Manifest V3](https://img.shields.io/badge/Chrome%20Extension-Manifest%20V3-informational.svg)](https://developer.chrome.com/docs/extensions/mv3/intro/)
[![Security: Fernet](https://img.shields.io/badge/Security-Fernet%20(AES--128--CBC%20%2B%20HMAC)-critical.svg)](#-security-principles--key-mechanisms)

**PromptSafe** is a Proof-of-Concept (PoC) Data Loss Prevention (DLP) system, not a production-ready product, designed to detect, intercept, sanitize, and audit sensitive data before it leaks into Shadow AI web interfaces (such as **ChatGPT**, **Claude**, and **Gemini**).

The solution couples a lightweight **Google Chrome Extension (Manifest V3)** with a high-performance **Python FastAPI Backend**, **DLP Detection Engine**, and a **Fernet-encrypted (AES-128-CBC + HMAC-SHA256) SQLite Audit Store & Incident Dashboard**.

### At a glance (v0.15.0)

| | |
|---|---|
| Detected types | 6: TCKN, payment card, TR IBAN, API key (7 providers), JWT, PEM private key |
| Holdout v2 (107 prompts, per secret) | precision **0.975**, recall **0.987**, F1 **0.981** |
| Internal eval set (154 prompts) | precision 1.000, recall 1.000 |
| Automated tests | 360 backend (pytest) + 80 extension (Node) |
| Prompt size limit | 100,000 characters (extension and backend) |
| Request body limit | 1,000,000 bytes |
| Extension timeout | 5 s, then fail-closed |
| Typical analysis time | ~1 ms for a 950-character prompt |
| Code size | ~1,100 lines of Python backend, ~600 lines of extension JS (tests and the dashboard template not counted) |
| Verified in a real browser | **No** (see [docs/MANUAL_TEST.md](docs/MANUAL_TEST.md)) |

---

## 📑 Table of Contents
1. [Architecture Overview](#-architecture-overview)
2. [Security Principles & Key Mechanisms](#-security-principles--key-mechanisms)
3. [Project Directory Structure](#-project-directory-structure)
4. [Installation & Setup](#-installation--setup)
   - [Backend Service Setup](#1-backend-service-setup)
   - [Chrome Extension Installation](#2-chrome-extension-installation)
5. [Demo Scenarios & Test Data](#-demo-scenarios--test-data)
   - [Algorithmic Test Datasets (TCKN, Credit Cards, API Keys)](#algorithmic-test-datasets)
   - [Copy-Paste Multi-Violation Prompt](#copy-paste-multi-violation-prompt)
6. [User Action & Interception Workflows](#-user-action--interception-workflows)
   - [Action 1: Maskele ve Gönder (Redact & Send)](#action-1-maskele-ve-gönder-redact--send)
   - [Action 2: Gerekçe ile Gönder (Justify & Send)](#action-2-gerekçe-ile-gönder-justify--send)
   - [Action 3: İptal (Cancel)](#action-3-iptal-cancel)
7. [Fail-Closed Security Demonstration](#-fail-closed-security-demonstration)
8. [Incident Audit Dashboard](#-incident-audit-dashboard)
9. [Detection Quality](#-detection-quality)
10. [Automated Test Suite & Verification](#-automated-test-suite--verification)
11. [Compliance Notes](#-compliance-notes-poc)
12. [Known Limitations / Bilinen Sınırlar](#-known-limitations--bilinen-sınırlar)
    - [Threat model](#threat-model)
    - [Manual browser test checklist](docs/MANUAL_TEST.md)

---

## 🏛️ Architecture Overview

```mermaid
graph TB
    subgraph "Browser Layer — Chrome Extension Manifest V3"
        CS["content.js<br/>DOM Hooking + UI Injection"]
        BG["background.js<br/>Service Worker — Broker"]
        CS -- "chrome.runtime.sendMessage()" --> BG
        BG -- "response callback" --> CS
    end

    subgraph "Local Analysis Service — 127.0.0.1:8000"
        API["main.py<br/>FastAPI Router"]
        AN["analyzer.py<br/>DLP Detection Engine"]
        DB["database.py<br/>SQLite Audit Store"]
        ENC["encryption.py<br/>Fernet (AES-128-CBC + HMAC)"]
        DASH["dashboard.html<br/>Jinja2 Template"]
        API --> AN
        API --> DB
        DB --> ENC
        API --> DASH
    end

    BG -- "POST /api/analyze" --> API
    BG -- "POST /api/log" --> API

    style CS fill:#e8f4fd,stroke:#2196F3
    style BG fill:#e8f4fd,stroke:#2196F3
    style API fill:#fff3e0,stroke:#FF9800
    style AN fill:#fff3e0,stroke:#FF9800
    style DB fill:#fff3e0,stroke:#FF9800
    style ENC fill:#fce4ec,stroke:#E91E63
    style DASH fill:#e8f5e9,stroke:#4CAF50
```

The extension only calls `/api/analyze` and `/api/log`. `/api/health` is not used by the extension, and `/dashboard` is opened by hand in a browser.

### End-to-End Flow

```mermaid
sequenceDiagram
    participant U as User
    participant CS as content.js
    participant BG as background.js
    participant API as FastAPI
    participant DB as SQLite + Fernet

    U->>CS: Writes prompt + Enter/Click
    CS->>CS: Captured on window, capture phase<br/>stopImmediatePropagation()
    CS->>CS: Over 100,000 characters? Block ("Prompt çok uzun")
    CS->>BG: chrome.runtime.sendMessage({prompt, site})
    BG->>API: POST /api/analyze {prompt, site} (5 s timeout)
    API->>API: Normalize + regex + TCKN/Luhn/mod-97 checks + context scoring
    
    alt No Violation
        API-->>BG: {blocked: false}
        BG-->>CS: {blocked: false}
        CS->>CS: Simulate original submission
    else Violation Detected
        API-->>BG: {blocked: true, violations: [...], redacted_prompt: "..."}
        BG-->>CS: {blocked: true, violations, redacted_prompt}
        CS->>CS: Show Security Warning Modal
        
        alt Redact & Send
            U->>CS: Clicks "Maskele ve Gönder"
            CS->>BG: Log → REDACTED
            BG->>API: POST /api/log (server re-masks, encrypts, saves)
            CS->>CS: Only if logged: write redacted text, then submit
        else Justify & Send
            U->>CS: Clicks "Gerekçe ile Gönder", writes ≥10 chars, clicks "Onayla ve Gönder"
            CS->>BG: Log → JUSTIFIED + justification text
            BG->>API: POST /api/log (server re-masks, encrypts, saves)
            CS->>CS: Only if logged: submit original text
        else Cancel
            U->>CS: Clicks "İptal"
            CS->>BG: Log → CANCELLED
            BG->>API: POST /api/log
            CS->>CS: Close modal, send nothing
        end
    else Backend offline, timeout, 5xx, 413/422
        BG-->>CS: {blocked: true, reason}
        CS->>CS: Fail-closed notice, only a "Kapat" button (closing it logs nothing)
    end
```

---

## 🔒 Security Principles & Key Mechanisms

1. **Client-Side Interception**:
   - Prompts are intercepted at the **DOM Capture Phase** (`addEventListener(..., true)`) before reaching single-page application event handlers (e.g., React, ProseMirror, Quill).
   - Event propagation is halted immediately (`e.preventDefault()`, `e.stopImmediatePropagation()`).

2. **Broker Architecture Pattern**:
   - `content.js` never initiates direct network requests to external endpoints.
   - All backend communication is routed through the isolated `background.js` Service Worker via secure `chrome.runtime` message passing.

3. **Strict Fail-Closed Enforcement**:
   - The extension blocks the submission and shows a notice with only a **Kapat** button when it cannot get a clear "no violation" answer. Each case has its own notice:

     | Case | Notice |
     |---|---|
     | Backend unreachable, no answer within **5 s**, an HTTP error other than 413/422, unparseable JSON, or the extension's service worker does not answer | "DLP Servis Bağlantı Hatası" (offline) |
     | Prompt longer than **100,000** characters (checked before any request) | "Prompt çok uzun" |
     | Backend answers 413 or 422 | "Prompt reddedildi" |
     | Enter in a text area or rich-text editor that is not the recognized editor (plain `<input>` fields are ignored), or a click on a known send button with no recognized editor | "Editör tanınamadı" |

   - Any answer other than an explicit `blocked: false` counts as blocked.
   - The limits of this guarantee are listed under Known Limitations (for example #27: an unknown send button still passes on click).

4. **Shadow DOM (closed Shadow Root)**:
   - The security warning modal is injected into a **closed Shadow Root** (`element.attachShadow({ mode: 'closed' })`). This keeps host website styles from altering the modal appearance and makes it harder for page scripts to reach the modal's DOM or button events; it is a hardening measure, not a hard security boundary.

5. **Field-Level At-Rest Encryption (Fernet)**:
   - **Data minimization:** the raw prompt is never stored. The audit log keeps the masked violations, the redacted prompt, and the business justification. (An unsalted hash was tried and removed: short prompts such as "TCKN: ..." can be brute-forced from it.)
   - The redacted prompt and justification are encrypted in SQLite with **Fernet (AES-128-CBC + HMAC-SHA256 authentication)**. A corrupt key file stops the service instead of silently creating a new key (which would make old records unreadable).
   - A copy of the database file alone does not reveal prompts or justifications; note that the encryption key currently lives on the same machine as the DB (see [Known Limitations](#-known-limitations--bilinen-sınırlar)).

---

### Local API protection

The backend listens on loopback only and has no CORS. Two checks run on every request:

1. **Host allowlist** (`127.0.0.1:8000`, `localhost:8000`): blocks DNS rebinding, where an attacker's domain resolves to 127.0.0.1.
2. **`X-PromptSafe-Client: extension` header on `/api/*`**: a custom header forces a CORS preflight, which fails because no CORS is configured, so web pages (including the AI sites themselves) cannot call or read the API. The extension's service worker has `host_permissions` for `127.0.0.1:8000` and `localhost:8000` and adds the header itself.

Further limits on every request:

| Limit | Value | What happens |
|---|---|---|
| Request body (`Content-Length`) | 1,000,000 bytes | 413 before the body is parsed (chunked bodies are not capped; acceptable on loopback) |
| `prompt` / `redacted_prompt` | 100,000 characters | 422 |
| `justification` | 2,000 characters | 422 |
| `site` / `value_masked` / `type` / `confidence` | 255 / 255 / 64 / 16 characters | 422 |
| `violations` per log | 100 items | 422 |
| `/api/incidents?limit=` | 1–500 | 422 |

Every `/api/*` response, including early 400/403/413 rejections, carries `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`.
`/api/analyze` and `/api/log` run in FastAPI's threadpool, so one slow analysis does not stall other requests.
`/api/log` runs the analyzer again on `justification`, `redacted_prompt` and each `value_masked` and stores the masked text, so a raw ID or card number sent by a client is not stored.

Other processes on the same machine are outside this threat model (see Known Limitations).

---

## 📁 Project Directory Structure

```
promptsafe/
├── backend/
│   ├── analyzer.py                 # DLP Detection Engine (TCKN, Credit Cards, API Keys, Redaction)
│   ├── database.py                 # SQLite Audit Logging store with Fernet field encryption
│   ├── encryption.py               # Fernet (AES-128-CBC + HMAC-SHA256) cryptography provider
│   ├── main.py                     # FastAPI web application, REST endpoints, request guards & Dashboard
│   ├── requirements.txt            # Python dependencies (FastAPI, Uvicorn, Cryptography, Jinja2, Pytest)
│   ├── templates/
│   │   └── dashboard.html          # Incident Response & Audit Web Console (Jinja2)
│   ├── version.py                  # Single-source version string
│   └── tests/
│       ├── test_analyzer.py        # Unit tests for DLP detection algorithms & edge cases
│       ├── test_detection.py       # Evasion, separators, secret types, performance, eval regression
│       ├── test_redaction.py       # No secret survives redaction (overlaps, PEM without END, property test)
│       ├── test_api_security.py    # Host/header guards, body cap, no-store headers, threadpool, no raw prompt at rest
│       ├── test_log_remask.py      # /api/log re-masks client-supplied fields
│       ├── test_key_format.py      # Key file must be a canonical 44-character Fernet key
│       ├── test_backend.py         # Integration tests for endpoints, DB & encryption
│       └── test_adversarial.py     # Stress tests (concurrency, SQLi, XSS, fuzzing)
├── extension/
│   ├── manifest.json               # Chrome Extension Manifest V3 configuration
│   ├── background.js               # Service Worker Broker & Fail-Closed gatekeeper
│   ├── content.js                  # DOM capture interceptor & Shadow DOM UI injection
│   ├── styles.css                  # Scoped modal styles (pgrd- namespace)
│   └── tests/
│       ├── harness.js              # Simulated DOM / chrome.* harness
│       ├── content.test.js         # Content script: interception, modal, fail-closed reasons
│       ├── edge-cases.test.js      # Service worker: timeouts, HTTP errors, malformed answers
│       └── adversarial.test.js     # Manifest checks, XSS in modal, races, length boundary
├── eval/
│   ├── dataset.jsonl               # Labeled synthetic eval set (154 prompts, regression set)
│   ├── holdout.jsonl               # Holdout v1 (94 prompts; no longer fully blind)
│   ├── holdout_v2.jsonl            # Blind holdout v2 (107 prompts, frozen)
│   ├── HOLDOUT_V2_RESULTS.md       # Holdout v2 baseline (v0.13.1) and rules
│   ├── generate_dataset.py         # Generator for the internal set
│   └── run_eval.py                 # Precision / recall report and CI gate
├── .github/
│   ├── workflows/ci.yml            # CI: pytest (3.12, 3.13), three eval gates, extension tests; read-only token
│   └── dependabot.yml              # Weekly pip and GitHub Actions updates
├── docs/
│   ├── ARCHITECTURE.md             # Interface contracts, feature inventory & milestones
│   ├── MANUAL_TEST.md              # Manual browser test checklist (UNVERIFIED, not yet run)
│   └── design/
│       └── implementation_plan.md  # Original technical specification & design document
├── CHANGELOG.md                    # Release notes
├── pytest.ini                      # Pytest configuration (points at backend/tests)
├── .gitignore                      # Git ignore rules
├── LICENSE                         # MIT License
└── README.md                       # Project documentation & user guide
```

---

## 🚀 Installation & Setup

### Prerequisites
- **Python 3.12+** (CI runs 3.12 and 3.13)
- **Node.js 18+** (For executing extension unit tests)
- **Google Chrome** or any Chromium-based browser (Edge, Brave, Arc)

---

### 1. Backend Service Setup

1. Clone the repository and navigate to the project directory:
   ```bash
   git clone https://github.com/your-username/promptsafe.git
   cd promptsafe
   ```

2. Create a Python Virtual Environment:
   ```bash
   # Windows (PowerShell)
   python -m venv backend/venv

   # macOS / Linux
   python3 -m venv backend/venv
   ```

3. Activate the Virtual Environment:
   ```bash
   # Windows (PowerShell)
   .\backend\venv\Scripts\Activate.ps1

   # Windows (Command Prompt)
   backend\venv\Scripts\activate.bat

   # macOS / Linux
   source backend/venv/bin/activate
   ```

4. Install the required Python dependencies:
   ```bash
   pip install -r backend/requirements.txt
   ```

5. Launch the FastAPI Backend Service:
   ```bash
   # Option A: Run directly with uvicorn from backend directory
   cd backend
   uvicorn main:app --host 127.0.0.1 --port 8000 --reload

   # Option B: Run from project root
   python -m uvicorn main:app --app-dir backend --host 127.0.0.1 --port 8000 --reload
   ```

6. Confirm the Backend is running:
   - `/api/*` endpoints only answer requests that carry the `X-PromptSafe-Client: extension` header
     (the extension adds it; a web page cannot, see [Local API protection](#local-api-protection)):
     ```bash
     curl -H "X-PromptSafe-Client: extension" http://127.0.0.1:8000/api/health
     ```
   - Expected response: `{"status":"ok","version":"0.15.0"}`
   - Open [http://localhost:8000/dashboard](http://localhost:8000/dashboard) to view the Incident Console.

---

### 2. Chrome Extension Installation

1. Open Google Chrome.
2. In the URL address bar, navigate to:
   ```
   chrome://extensions
   ```
3. In the top-right corner of the Extensions page, toggle **"Developer mode" (Geliştirici modu)** to **ON**.
4. Click the **"Load unpacked" (Paketlenmemiş öğe yükle)** button in the top-left corner.
5. In the folder picker dialog, select the `extension/` directory from the project root.
6. You will see **"PromptSafe"** appear in your active extensions list with version `0.15.0`.

---

## 🧪 Demo Scenarios & Test Data

The DLP engine uses real algorithmic validators (Mod10/Mod11 and Luhn checksums). The datasets below are **synthetically generated, algorithmically valid numbers** that trigger genuine DLP detections without using real private citizen or customer data.

### Algorithmic Test Datasets

#### 1. Turkish Identification Number (TCKN)
| Sample Number | Algorithmic Status | Test Objective |
|---|---|---|
| `10000000146` | ✅ **Valid Checksum** | Positive detection test |
| `10000000214` | ✅ **Valid Checksum** | Positive detection test |
| `12345678900` | ❌ **Invalid Checksum** | False-positive prevention test |
| `00000000000` | ❌ **Starts with 0** | Edge case boundary test |
| `11111111111` | ❌ **Invalid Checksum** | Edge case boundary test |

#### 2. Payment Cards (Credit / Debit)
| Card Number | Luhn Status | Card Brand | Context Score |
|---|---|---|---|
| `4532 0151 1283 0366` | ✅ **Valid Luhn** | Visa (16-digit) | **HIGH** with keywords (*kart, son kullanma*) |
| `5425 2334 3010 9903` | ✅ **Valid Luhn** | MasterCard (16-digit) | **HIGH** with keywords (*kredi kartı, CVV*) |
| `3742 4545 5400 126`  | ✅ **Valid Luhn** | Amex (15-digit) | **HIGH** with keywords (*amex, card*) |
| `4532015112830366`    | ✅ **Valid Luhn** | Visa | **MEDIUM** without keywords (pure digits) |
| `1234 5678 9012 3456` | ❌ **Invalid Luhn** | Invalid | **Rejected** (No false-positive) |

#### 3. Developer & Cloud API Keys
| API Key Sample | Target Provider | Pattern Rule |
|---|---|---|
| `sk-proj-TESTxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx` | OpenAI API Key | `sk-(?:proj\|svcacct\|admin)-[A-Za-z0-9_-]{20,}` |
| `AKIAIOSFODNN7EXAMPLE` | AWS Access Key | `(?:AKIA\|ASIA)[0-9A-Z]{16}` |
| `ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij` | GitHub Token | `(?:ghp\|gho\|ghu\|ghs\|ghr)_[A-Za-z0-9]{36,}` |
| `AIzaSyA-EXAMPLE000000000000000000000000` | Google Cloud API Key | `AIza[0-9A-Za-z_-]{35}` |

---

### Copy-Paste Multi-Violation Prompt

To demonstrate end-to-end multi-pattern detection in a single prompt, copy and paste the following snippet into **ChatGPT** ([chatgpt.com](https://chatgpt.com)), **Claude** ([claude.ai](https://claude.ai)), or **Gemini** ([gemini.google.com](https://gemini.google.com)):

```text
Merhaba, müşteri bilgilerini kontrol edebilir misin?
TCKN: 10000000146
Kredi kart numarası: 4532 0151 1283 0366
API erişimi için şu anahtarı kullan: sk-proj-TESTxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
```

---

## ⚡ User Action & Interception Workflows

When the prompt above is submitted (via <kbd>Enter</kbd> or clicking the **Send** button), PromptSafe intercepts the event and displays the **Security Warning Modal (Güvenlik Uyarısı)**:

![PromptSafe Security Modal](https://img.shields.io/badge/UI-Shadow%20DOM%20Modal-red)

The modal lists each finding with its masked value and offers three actions. The sketch below is illustrative (masked values and layout are simplified), not a screenshot:

```
┌─────────────────────────────────────────────────────────────┐
│ 🛡️ Güvenlik Uyarısı (DLP)                  [Kritik Risk: %95]│
├─────────────────────────────────────────────────────────────┤
│  • T.C. Kimlik No          *********46                      │
│  • Kredi Kartı             (masked card value)              │
│  • API Anahtarı / Token    (masked key value)               │
│                                                             │
│ Maskelenmiş Metin Önizlemesi: (redacted prompt)             │
├─────────────────────────────────────────────────────────────┤
│ [ İptal ]      [ Gerekçe ile Gönder ]    [ Maskele ve Gönder ]│
└─────────────────────────────────────────────────────────────┘
```

### Action 1: Maskele ve Gönder (Redact & Send)
1. User clicks **"Maskele ve Gönder" (Green Button)**. The button is shown only when the backend returned a redacted prompt.
2. The extension logs the incident first; if the audit log cannot be written, nothing is sent and the modal shows an error. Otherwise the extension replaces the input field text with sanitized placeholders:
   ```text
   Merhaba, müşteri bilgilerini kontrol edebilir misin?
   TCKN: [GİZLİ_TCKN]
   Kredi kart numarası: [GİZLİ_KART]
   API erişimi için şu anahtarı kullan: [GİZLİ_ANAHTAR]
   ```
3. The extension then triggers the site's own send (button click, or Enter if no button is found), but only if the editor still holds the redacted text.
4. An audit incident with action `REDACTED` is encrypted and saved to the audit database.

### Action 2: Gerekçe ile Gönder (Justify & Send)
1. User clicks **"Gerekçe ile Gönder" (Orange Button)**.
2. A justification textarea expands and the button becomes **"Onayla ve Gönder"**. A minimum of **10 characters** is required (e.g., *"Finans denetimi için yönetim onaylı test"*).
3. The incident is logged first (same rule as above). Then the original prompt is released to the LLM.
4. An audit incident with action `JUSTIFIED` and the encrypted business justification is persisted for compliance review.

### Action 3: İptal (Cancel)
1. User clicks **"İptal" (Gray Button)**.
2. The modal dismisses immediately and the submission is halted without altering the prompt.
3. An audit record with action `CANCELLED` is requested; if that request fails, nothing changes and nothing is sent.

---

## 🛑 Fail-Closed Security Demonstration

To verify that the system securely protects data even during server downtime or network attacks:

1. **Simulate Service Outage**:
   - In your backend terminal, press <kbd>Ctrl</kbd> + <kbd>C</kbd> to stop the FastAPI server.
2. **Attempt Prompt Submission**:
   - Go to ChatGPT, Claude, or Gemini.
   - Enter any prompt containing sensitive data (or any prompt).
   - Press <kbd>Enter</kbd> or click **Send**.
3. **Verify Fail-Closed Block**:
   - The submission is immediately intercepted.
   - An offline warning modal appears:
     > **"⛔ DLP Servis Bağlantı Hatası (Fail-Closed)"**
     > *Yerel DLP analiz servisine (`http://127.0.0.1:8000`) erişilemedi. ... prompt gönderimi engellenmiştir.*
   - The only button is **"Kapat"** (close). There is no bypass or send button.
   - The extension waits at most 5 seconds for the backend before treating it as offline.
   - This flow is covered by simulated-DOM tests only; see [docs/MANUAL_TEST.md](docs/MANUAL_TEST.md) for the checks that still need a real browser.
4. **Restore Service**:
   - Click **Kapat**, restart the backend (`uvicorn main:app --host 127.0.0.1 --port 8000` from `backend/`), and the next prompt is checked normally without reloading the page.

---

## 📊 Incident Audit Dashboard

Open **[http://localhost:8000/dashboard](http://localhost:8000/dashboard)** in your browser to access the Incident Response & Audit Console:

### Key Features:
- **KPI counters (server-rendered snapshot)**:
  - Total Incidents, Today's Incidents, Action Breakdown (`BLOCKED`, `REDACTED`, `JUSTIFIED`, `CANCELLED`).
  - The page is rendered on the server when it loads and does **not** update itself. Use the Refresh button (a full page reload) to see new incidents.
  - "Today" is counted in **UTC** (the server stores UTC timestamps), so it can differ from your local date.
  - The current extension logs `REDACTED`, `JUSTIFIED` and `CANCELLED`; it never sends `BLOCKED`, so that counter stays at zero unless something else posts it.
- **Audit Incident Table**:
  - Shows only the **latest 100 incidents**, newest first. Older incidents stay in the database but are not listed on this page. The counters count all incidents.
  - Columns: ID, timestamp (UTC), site, violation types, risk score, action, redacted prompt, justification. Search and the action/site filters run in the browser over those 100 rows; the table shows the first 300 characters of each prompt, so search only sees those (Inspect shows the full text).
  - `GET /api/incidents?limit=&offset=` (max 500 per call) returns older records as JSON, but it needs the `X-PromptSafe-Client` header.
- **Forensic Modal & On-The-Fly Decryption**:
  - The **Inspect** button on a row opens the forensic modal with the redacted prompt, the business justification and the raw incident JSON. Fields are decrypted when read.
- **No client header or login for `/dashboard`**:
  - Unlike `/api/*`, `/dashboard` does not require the `X-PromptSafe-Client` header, so you can open it in a normal browser tab. This is by design. It still enforces the Host allowlist.
  - It serves **decrypted** history and has no authentication. Anyone who can reach `127.0.0.1:8000` on this machine can read it (see [Threat model](#threat-model)).

---

## 📏 Detection Quality

Detected types: **TCKN** (mod-10/11 checksum), **payment cards** (Luhn + brand prefix and length; context keywords raise confidence),
**TR IBAN** (mod-97), **API keys** (AWS, OpenAI, Anthropic, GitHub, Google, Slack, Stripe), **JWT**, **PEM private keys**.
Text is normalized first (NFKC, full-width and other Unicode digits, zero-width characters removed) and masks are applied to the original text.

Two fully synthetic, labeled datasets are used. Each prompt lists the secrets it really contains, one entry per secret
(a type listed twice means two secrets of that type); `eval/run_eval.py` counts what the analyzer reports per type and
computes precision / recall per category. Until v0.14.1 each type counted once per row, so a missed second secret of the
same type was invisible.

- `eval/dataset.jsonl` (154 prompts: positives, hard negatives such as phone / order / invoice numbers, evasion attempts). Written by the same developer as the analyzer, so it is a regression set, not an unbiased score.
- `eval/holdout.jsonl` (94 prompts, holdout v1) was written by a separate tester **without access to the analyzer or the first dataset** and frozen afterwards. Some of its rows were seen during code review, so it is **no longer fully blind**.
- `eval/holdout_v2.jsonl` (107 prompts, blind holdout v2) was written in the v0.14.0 cycle by a QA engineer who did not read the analyzer, `eval/` or the backend tests. It is frozen and the analyzer is not tuned against it. **This is the number to quote.** Baseline details: [eval/HOLDOUT_V2_RESULTS.md](eval/HOLDOUT_V2_RESULTS.md).

| Overall (micro) | v0.9.1 | v0.13.1 | v0.14.0 | v0.15.0 (per secret) |
|---|---|---|---|---|
| **Holdout v2** precision / recall / F1 | – | 0.959 / 0.972 / 0.966 | 0.973 / 1.000 / 0.986 | **0.975 / 0.987 / 0.981** |
| Holdout v1 precision / recall | 0.875 / 0.444 | 0.968 / 0.968 | 0.955 / 1.000 | 0.962 / 1.000 |
| Internal set precision / recall | 0.788 / 0.414 | 1.000 / 1.000 | 1.000 / 1.000 | 1.000 / 1.000 |

v0.15.0 has the same detection code as v0.14.0; only the counting changed. Per-secret counting found one miss the old
counting hid: in holdout v2 row `v2-006` the second of two glued API keys is not found. It is documented, not fixed by
tuning against the row. During the 2026-12-04 audit the 15 holdout rows with several secrets of one type (8 in v1, 7 in v2)
were read to label their counts, so those rows of holdout v2 are no longer blind either.

Honest reading of the v0.14.0 numbers:
- Holdout v2: the two v0.13.1 misses (a TCKN and an IBAN) are now found, and one card false positive is gone. The two remaining
  false positives are placeholder-looking API keys that the analyzer flags.
- Holdout v1: recall went up (both earlier misses are found), but precision went **down** by one row: a new card false positive.
  The cause was not investigated, so the holdout rows stay unread. The other two false positives are placeholder keys such as
  `AKIAXXXXXXXXXXXXXXXX`. Nothing was tuned to remove it.
- Synthetic false-positive measurements (random numeric documents, not a holdout): about 9% of 20-row documents of
  single-space-separated numbers, and about 4% of 20-row documents of `dd.mm.yyyy`, `dd-mm-yyyy` or `dd/mm/yyyy` + amount rows,
  get a TCKN finding (the `/` form is new in v0.14.0; the others match v0.13.1), because the TCKN checksum passes about 1 in 100
  random numbers. Tab-separated (spreadsheet) tables do not. Tracked in #29.

```bash
python eval/run_eval.py                                      # internal set
python eval/run_eval.py --dataset eval/holdout.jsonl         # holdout v1
python eval/run_eval.py --dataset eval/holdout_v2.jsonl      # blind holdout v2
```

Per category, v0.15.0 (per secret):

| Category | Internal set (TP / FP / FN) | Holdout v2 (TP / FP / FN) | Holdout v2 precision / recall |
|---|---|---|---|
| TCKN | 27 / 0 / 0 | 14 / 0 / 0 | 1.000 / 1.000 |
| CREDIT_CARD | 35 / 0 / 0 | 23 / 0 / 0 | 1.000 / 1.000 |
| IBAN | 7 / 0 / 0 | 12 / 0 / 0 | 1.000 / 1.000 |
| API_KEY | 21 / 0 / 0 | 20 / 2 / 1 | 0.909 / 0.952 |
| JWT | 3 / 0 / 0 | 5 / 0 / 0 | 1.000 / 1.000 |
| PRIVATE_KEY | 6 / 0 / 0 | 4 / 0 / 0 | 1.000 / 1.000 |
| **Total** | **99 / 0 / 0** | **78 / 2 / 1** | **0.975 / 0.987** |

Holdout v2 by row type: 37 positive, 26 evasion, 44 negative rows; 2 of the 44 negative rows (4.5%) get a false finding.

CI fails if internal precision/recall drop below 0.97 or either holdout below 0.9.

---

## 🧪 Automated Test Suite & Verification

The project includes test suites spanning unit tests, integration tests, adversarial stress tests, and browser DOM simulation tests.

Test counts at v0.15.0 (they change between releases; run the suites for current numbers):

| Suite | File | Tests |
|---|---|---|
| Backend (pytest) | `test_detection.py` | 161 |
| | `test_redaction.py` | 109 |
| | `test_api_security.py` | 41 |
| | `test_analyzer.py` | 14 |
| | `test_adversarial.py` | 14 |
| | `test_backend.py` | 11 |
| | `test_log_remask.py` | 7 |
| | `test_key_format.py` | 3 |
| | **Backend total** | **360** |
| Extension (Node) | `content.test.js` | 54 |
| | `edge-cases.test.js` (service worker) | 19 |
| | `adversarial.test.js` | 7 |
| | **Extension total** | **80** |

Compared with v0.13.1: 210 backend tests and 64 extension tests.

CI runs pytest on Python 3.12 and 3.13, the three eval gates, and the extension tests on Node 22, with a read-only token.

### Running Backend & Detection Tests (Pytest)

Ensure your Python virtual environment is activated:

```bash
# 1. Run DLP Detection Engine Unit Tests (TCKN, Luhn, API keys, Context scoring)
pytest backend/tests/test_analyzer.py -v

# 2. Run Backend & Subsystem Integration Tests (Endpoints, Encryption, SQLite)
pytest backend/tests/test_backend.py -v

# 3. Run Adversarial Stress Tests (120 concurrent threads, SQLi, XSS, fuzzing)
pytest backend/tests/test_adversarial.py -v

# 4. Run All Pytest Suites at once
pytest -v
```

*(Run from the repository root; `pytest.ini` points pytest at `backend/tests`.)*

### Running Chrome Extension Tests (Node.js)

```bash
# bash (macOS / Linux / Git Bash): run every extension test file
for f in extension/tests/*.test.js; do node "$f"; done
```

```powershell
# Windows (PowerShell)
Get-ChildItem extension/tests/*.test.js | ForEach-Object { node $_.FullName }
```

The extension tests cover Manifest V3 config, the Service Worker broker, site adapters, adversarial/boundary cases (polyglot XSS, race conditions) and fail-closed behavior.

---

## 📜 Compliance Notes (PoC)

PromptSafe is a proof of concept and carries no compliance certification. The points below describe what it is meant to help with, not guarantees.

- **KVKK / GDPR**: Helps reduce the chance that National IDs (TCKN) and similar personal data reach public AI models, within the detection limits listed below.
- **PCI-DSS**: Helps reduce payment card PAN transmission to third-party AI endpoints; it does not make a system PCI-DSS compliant.
- **Audit record (denetim kaydı)**: Incidents are stored in SQLite with encrypted prompt/justification fields. The log is **not tamper-proof**: there is no immutability guarantee, hash chaining or write-once storage, and anyone with write access to the DB file can alter it. It is not a SOC 2 Type II control.

---

## ⚠️ Known Limitations / Bilinen Sınırlar

- Detection is regex + checksum based (TCKN, Luhn, key patterns); there is no context understanding or ML/NER, so both false negatives and false positives occur.
- File attachments, drag-and-drop and long pastes that the site converts to an attachment are **not inspected**.
- Message edits are not inspected. Enter in an edit box is held back with the "Editör tanınamadı" notice, but an edit's Save / submit button that matches none of the known send-button selectors still passes on click (#27).
- Site DOM selectors can break when ChatGPT, Claude or Gemini change their UI. Enter in an unrecognized text editor and clicks on a known send button with no recognized editor are blocked (fail-closed). A send button whose markup matches none of the known selectors is not caught on click; Enter is still caught. Claude's send button is matched in English (`Send message`) and Turkish (`Mesajı gönder`, `Mesaj gönder`); Gemini's real button label has not been checked.
- The extension has only been tested against a simulated DOM. Interception, redaction and the modal have not been verified in a real browser on ChatGPT, Claude or Gemini; the checklist is in [docs/MANUAL_TEST.md](docs/MANUAL_TEST.md) and has not been run.
- Worst-case analysis time is close to the extension's 5 s timeout: a 100,000-character input of `4 ` repeated took about 1.5–2 s on an idle machine and 4.4–4.7 s on a busy desktop (v0.13.1: 3.7–5.2 s on the same busy desktop), and more under heavy parallel load (3.3–6.8 s seen in one review run). Past 5 s the extension blocks the prompt (fail-closed, not a leak). Normal prompts are fast: about 1 ms for a 950-character prompt and about 0.1 s for 100,000 characters of prose. Tracked in #23.
- Other processes on the local machine can reach the API on `127.0.0.1:8000` (local malware is outside the threat model).
- The encryption key lives on the same machine as the database, so an attacker with access to the host can decrypt the audit data.
- The extension can be disabled or removed by the user; enforcement would require mandatory installation via enterprise browser policy.

### Threat model

PromptSafe is meant to catch **accidental** pasting of sensitive data by a user on one machine. It is not a defense against a determined user or against other software on the same machine. Limits that follow from the current code:

- **Key file next to the database, weak permissions on Windows.** The key is created at `backend/.encryption_key` and the database at `backend/promptsafe.db` (both paths can be changed with `PROMPTSAFE_KEY_FILE` and `PROMPT_GUARD_DB_PATH`). The key file is created with mode `0o600`, which restricts it to the owner on macOS/Linux. On Windows Python does not apply POSIX permissions (only the read-only flag is affected), so the file gets the folder's normal access rules: on Windows, anyone who can read the `backend/` folder can read both files and decrypt the audit data. On macOS and Linux the key file is readable by its owner only, so the risk is limited to that user account (and root).
- **No login on the dashboard.** `/dashboard` returns decrypted redacted prompts and justifications to any local client that passes the Host check (no client header needed). `/api/*` is protected only by the custom header, which any local process can send.
- **Numeric tables can cause false positives.** Detection is checksum based: a random 11-digit number passes the TCKN check about 1 time in 100, and a random digit run passes Luhn about 1 time in 10 (before the card brand/length checks). Spreadsheets, ID lists or numeric tables pasted into a prompt can therefore be flagged and masked. Any finding blocks, so a false positive costs the user a "Gerekçe ile Gönder" or a masked prompt. Measured on random 20-row documents: about 9% of single-space-separated number tables and about 4% of date + amount rows get a TCKN finding; tab-separated tables, phone lists and double-space tables get none (see [Detection Quality](#-detection-quality), #29).
- **`/api/log` records are self-reported.** The server stores what the local client sends. Since v0.14.0 it re-masks `justification`, `redacted_prompt` and `value_masked`, so raw IDs, cards or keys in those fields are not stored. It still does not check that a prompt was analyzed or that the action matches what really happened, and `site`, `type` and `confidence` are stored as sent (#28). A local process that sends the header can add false records, and a disabled or removed extension leaves no record at all. The audit log is evidence of what the extension reported, nothing more.

### Production'a giderken (Path to Production)
- Store the encryption key in an OS keystore or KMS instead of next to the DB.
- Ship audit logs to central log collection.
- Deploy the extension via enterprise browser policy (force-install).
- Add NER-based detection on top of regex + checksum rules.

---

*Developed as a PoC for Shadow AI governance and data protection research.*
