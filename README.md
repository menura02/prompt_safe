# 🛡️ PromptSafe (Shadow AI DLP PoC v0.13.0)

[![CI](https://github.com/menura02/prompt_safe/actions/workflows/ci.yml/badge.svg)](https://github.com/menura02/prompt_safe/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python: 3.12+](https://img.shields.io/badge/Python-3.12%2B-brightgreen.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.128-009688.svg)](https://fastapi.tiangolo.com/)
[![Chrome Extension: Manifest V3](https://img.shields.io/badge/Chrome%20Extension-Manifest%20V3-informational.svg)](https://developer.chrome.com/docs/extensions/mv3/intro/)
[![Security: Fernet](https://img.shields.io/badge/Security-Fernet%20(AES--128--CBC%20%2B%20HMAC)-critical.svg)](#-security-principles--key-mechanisms)

**PromptSafe** is a Proof-of-Concept (PoC) Data Loss Prevention (DLP) system, not a production-ready product, designed to detect, intercept, sanitize, and audit sensitive data before it leaks into Shadow AI web interfaces (such as **ChatGPT**, **Claude**, and **Gemini**).

The solution couples a lightweight **Google Chrome Extension (Manifest V3)** with a high-performance **Python FastAPI Backend**, **DLP Detection Engine**, and a **Fernet-encrypted (AES-128-CBC + HMAC-SHA256) SQLite Audit Store & Incident Dashboard**.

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

    subgraph "Local Analysis Service — localhost:8000"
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
    BG -- "GET /api/health" --> API
    BG -- "GET /api/policies" --> API
    BG -. "GET /dashboard" .-> API

    style CS fill:#e8f4fd,stroke:#2196F3
    style BG fill:#e8f4fd,stroke:#2196F3
    style API fill:#fff3e0,stroke:#FF9800
    style AN fill:#fff3e0,stroke:#FF9800
    style DB fill:#fff3e0,stroke:#FF9800
    style ENC fill:#fce4ec,stroke:#E91E63
    style DASH fill:#e8f5e9,stroke:#4CAF50
```

### End-to-End Flow

```mermaid
sequenceDiagram
    participant U as User
    participant CS as content.js
    participant BG as background.js
    participant API as FastAPI
    participant DB as SQLite + Fernet

    U->>CS: Writes prompt + Enter/Click
    CS->>CS: Captured at event capture phase<br/>stopImmediatePropagation()
    CS->>BG: chrome.runtime.sendMessage({prompt, site})
    BG->>API: POST /api/analyze {prompt, site}
    API->>API: Regex + TCKN Algo + Luhn + Context Scoring
    
    alt No Violation
        API-->>BG: {blocked: false}
        BG-->>CS: {action: "ALLOW"}
        CS->>CS: Simulate original submission
    else Violation Detected
        API-->>BG: {blocked: true, violations: [...], redacted_prompt: "..."}
        BG-->>CS: {action: "BLOCK", violations, redacted_prompt}
        CS->>CS: Show Security Warning Modal
        
        alt Redact & Send
            U->>CS: Clicks "Maskele ve Gönder"
            CS->>BG: Log → REDACTED
            CS->>CS: Write redacted text to textarea
            CS->>CS: Simulate submission
        else Justify & Send
            U->>CS: Writes justification + clicks "Gerekçe ile Gönder"
            CS->>BG: Log → JUSTIFIED + justification text
            CS->>CS: Simulate original submission
        else Cancel
            U->>CS: Clicks "İptal"
            CS->>BG: Log → CANCELLED
            CS->>CS: Close modal, do nothing
        end
        
        BG->>API: POST /api/log {incident_data}
        API->>DB: Encrypt (Fernet) and save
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
   - If the backend inspection service is unreachable, crashing, or returns a 500 error, the extension defaults to **blocking the prompt submission entirely**.
   - Submissions are not allowed through uninspected during backend outages (within the limits listed under Known Limitations).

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
2. **`X-PromptSafe-Client: extension` header on `/api/*`**: a custom header forces a CORS preflight, which fails because no CORS is configured, so web pages (including the AI sites themselves) cannot call or read the API. The extension's service worker has `host_permissions` for localhost and adds the header itself.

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
│       ├── test_detection.py       # Evasion, new secret types, performance, eval regression
│       ├── test_api_security.py    # Host/header guards, schemas, no raw prompt at rest
│       ├── test_backend.py         # Integration tests for endpoints, DB & encryption
│       └── test_adversarial.py     # Stress tests (concurrency, SQLi, XSS, fuzzing)
├── extension/
│   ├── manifest.json               # Chrome Extension Manifest V3 configuration
│   ├── background.js               # Service Worker Broker & Fail-Closed gatekeeper
│   ├── content.js                  # DOM capture interceptor & Shadow DOM UI injection
│   ├── styles.css                  # Scoped modal styles (pgrd- namespace)
│   └── tests/
│       └── *.test.js               # Node.js tests for Manifest V3, content scripts & fail-closed behavior
├── eval/
│   ├── dataset.jsonl               # Labeled synthetic eval set (154 prompts)
│   ├── holdout.jsonl               # Independent holdout set (94 prompts, written blind to the analyzer)
│   └── run_eval.py                 # Precision / recall report and CI gate
├── .github/workflows/ci.yml        # CI: pytest (3.12, 3.13), eval gates, extension tests
├── docs/
│   ├── ARCHITECTURE.md             # Interface contracts, feature inventory & milestones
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
- **Python 3.12+** (tested on 3.12, 3.13, 3.14)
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
   - Expected response: `{"status":"ok","version":"0.13.0"}`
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
6. You will see **"PromptSafe"** appear in your active extensions list with version `0.13.0`.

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
| `11111111110` | ❌ **Invalid Checksum** | Edge case boundary test |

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
| `sk-proj-TESTxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx` | OpenAI API Key | `sk-proj-[A-Za-z0-9_-]{40,}` |
| `AKIAIOSFODNN7EXAMPLE` | AWS Access Key | `AKIA[0-9A-Z]{16}` |
| `ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij` | GitHub Personal Token | `ghp_[A-Za-z0-9]{36}` |
| `AIzaSyA-EXAMPLE000000000000000000000000` | Google Cloud API Key | `AIza[0-9A-Za-z\\-_]{35}` |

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

The user is presented with the detected violation summary and three action choices:

```
┌─────────────────────────────────────────────────────────────┐
│ 🛡️ Güvenlik Uyarısı: Hassas Veri İhlali Tespit Edildi       │
├─────────────────────────────────────────────────────────────┤
│ Tespit Edilen İhlaller:                                     │
│  • [TCKN] 100***0146 (Güven: YÜKSEK)                        │
│  • [KREDİ KARTI] 4532 **** **** 0366 (Güven: YÜKSEK)         │
│  • [API KEY] sk-proj-***xxxx (Güven: YÜKSEK)                │
│                                                             │
│ Risk Puanı: 0.95 / 1.00 (YÜKSEK RİSK)                       │
├─────────────────────────────────────────────────────────────┤
│ [ İptal ]      [ Gerekçe ile Gönder ]    [ Maskele ve Gönder ]│
└─────────────────────────────────────────────────────────────┘
```

### Action 1: Maskele ve Gönder (Redact & Send)
1. User clicks **"Maskele ve Gönder" (Green Button)**.
2. The extension replaces the input field text with sanitized placeholders:
   ```text
   Merhaba, müşteri bilgilerini kontrol edebilir misin?
   TCKN: [GİZLİ_TCKN]
   Kredi kart numarası: [GİZLİ_KART]
   API erişimi için şu anahtarı kullan: [GİZLİ_ANAHTAR]
   ```
3. The sanitized prompt is dispatched to the LLM.
4. An audit incident with action `REDACTED` is encrypted and saved to the audit database.

### Action 2: Gerekçe ile Gönder (Justify & Send)
1. User clicks **"Gerekçe ile Gönder" (Orange Button)**.
2. A justification textarea expands requiring a minimum of **10 characters** explanation (e.g., *"Finans denetimi için yönetim onaylı test"*).
3. Once submitted, the original prompt is released to the LLM.
4. An audit incident with action `JUSTIFIED` and the encrypted business justification is persisted for compliance review.

### Action 3: İptal (Cancel)
1. User clicks **"İptal" (Gray Button)**.
2. The modal dismisses immediately and the submission is halted without altering the prompt.
3. An audit record with action `CANCELLED` is logged.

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
     > **"DLP Servisi Ulaşılamıyor (Fail-Closed Güvenlik Modu)"**
     > *Yerel analiz servisine bağlanılamadığı için veri güvenliği gereği gönderim durduruldu.*
   - **No bypass or send buttons** are available, preventing uninspected data leakage.
4. **Restore Service**:
   - Restart the backend (`uvicorn main:app --port 8000`), and normal operation resumes instantly.

---

## 📊 Incident Audit Dashboard

Open **[http://localhost:8000/dashboard](http://localhost:8000/dashboard)** in your browser to access the Incident Response & Audit Console:

### Key Features:
- **Real-Time KPI Counters**:
  - Total Incidents, Today's Incidents, Action Breakdown (`BLOCKED`, `REDACTED`, `JUSTIFIED`, `CANCELLED`).
- **Interactive Audit Incident Table**:
  - Chronological view of all intercepted events with timestamps, target AI platform, detected categories, and risk scores.
- **Forensic Modal & On-The-Fly Decryption**:
  - Clicking any incident row opens the forensic inspector modal, displaying the redacted prompt and the business justification.

---

## 📏 Detection Quality

Detected types: **TCKN** (mod-10/11 checksum), **payment cards** (Luhn + brand prefix and length; context keywords raise confidence),
**TR IBAN** (mod-97), **API keys** (AWS, OpenAI, Anthropic, GitHub, Google, Slack, Stripe), **JWT**, **PEM private keys**.
Text is normalized first (NFKC, full-width and other Unicode digits, zero-width characters removed) and masks are applied to the original text.

Two fully synthetic, labeled datasets are used. Each prompt lists the categories it really contains; `eval/run_eval.py`
compares that set with what the analyzer reports and computes precision / recall per category.

- `eval/dataset.jsonl` (154 prompts: positives, hard negatives such as phone / order / invoice numbers, evasion attempts). Written by the same developer as the analyzer, so it is a regression set, not an unbiased score.
- `eval/holdout.jsonl` (94 prompts) was written by a separate tester **without access to the analyzer or the first dataset** and frozen afterwards. Its misses are documented, not tuned away. This is the number to quote.

| Overall (micro) | v0.9.1 analyzer | v0.13.0 analyzer |
|---|---|---|
| Holdout precision | 0.875 | **0.968** |
| Holdout recall | 0.444 | **0.968** |
| Internal set precision / recall | 0.788 / 0.414 | 1.000 / 1.000 |
| Internal set false-positive rate on hard negatives | 16.7% | 0% |

Remaining holdout errors: a TCKN and an IBAN split across lines at a non-group boundary (missed), and placeholder keys such as
`AKIAXXXXXXXXXXXXXXXX` / `ghp_xxxx…` (flagged). One holdout row (dash-separated IBAN) was fixed by a code-review finding that
reported the same gap independently.

```bash
python eval/run_eval.py                                   # internal set
python eval/run_eval.py --dataset eval/holdout.jsonl      # independent holdout
```

CI fails if internal precision/recall drop below 0.97 or holdout below 0.9.

---

## 🧪 Automated Test Suite & Verification

The project includes test suites spanning unit tests, integration tests, adversarial stress tests, and browser DOM simulation tests. Test counts change between releases, so run the suites to see current results.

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
- File attachments, drag-and-drop, long pastes that the site converts to an attachment, and the message-edit flow are **not inspected**.
- Site DOM selectors can break when ChatGPT, Claude or Gemini change their UI. If no selector matches, the page works normally and nothing is inspected (fail-open at the DOM level; fail-closed applies once a prompt is captured). Claude's send button is matched by its English `aria-label`, so a localized UI may let mouse clicks through (Enter is still captured).
- The redaction path is tested against a simulated DOM; it has not yet been verified by hand in every site's real editor.
- Other processes on the local machine can reach the `localhost` API (local malware is outside the threat model).
- The encryption key lives on the same machine as the database, so an attacker with access to the host can decrypt the audit data.
- The extension can be disabled or removed by the user; enforcement would require mandatory installation via enterprise browser policy.

### Production'a giderken (Path to Production)
- Store the encryption key in an OS keystore or KMS instead of next to the DB.
- Ship audit logs to central log collection.
- Deploy the extension via enterprise browser policy (force-install).
- Add NER-based detection on top of regex + checksum rules.

---

*Developed as a PoC for Shadow AI governance and data protection research.*
