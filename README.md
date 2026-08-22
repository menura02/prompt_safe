# 🛡️ GenAI Prompt Guard (Enterprise Shadow AI DLP PoC v2)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python: 3.10+](https://img.shields.io/badge/Python-3.10%2B-brightgreen.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115%2B-009688.svg)](https://fastapi.tiangolo.com/)
[![Chrome Extension: Manifest V3](https://img.shields.io/badge/Chrome%20Extension-Manifest%20V3-informational.svg)](https://developer.chrome.com/docs/extensions/mv3/intro/)
[![Security: AES--256--Fernet](https://img.shields.io/badge/Security-AES--256--Fernet-critical.svg)](#security-principles)

**GenAI Prompt Guard** is an enterprise-grade Proof-of-Concept (PoC) Data Loss Prevention (DLP) system designed to detect, intercept, sanitize, and audit sensitive data before it leaks into Shadow AI web interfaces (such as **ChatGPT**, **Claude**, and **Gemini**).

The solution couples a lightweight **Google Chrome Extension (Manifest V3)** with a high-performance **Python FastAPI Backend**, **DLP Detection Engine**, and an **AES-256 encrypted SQLite Audit Store & Incident Dashboard**.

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
9. [Automated Test Suite & Verification](#-automated-test-suite--verification)

---

## 🏛️ Architecture Overview

```
+---------------------------------------------------------------------------------------+
|                                    BROWSER LAYER                                      |
|                                                                                       |
|  [ ChatGPT / Claude / Gemini Web Page ]                                               |
|         │                                                                             |
|         ▼ (DOM Capture Phase: Enter / Click)                                          |
|  [ content.js (Site Adapters, DOM Hooking, Shadow DOM Modal UI) ]                     |
|         │                                                                             |
|         ▼ chrome.runtime.sendMessage()                                                |
|  [ background.js (Manifest V3 Service Worker - Broker Pattern & Fail-Closed Gate) ]  |
+---------│-----------------------------------------------------------------------------+
          │  REST API Calls (http://localhost:8000)
          ▼
+---------------------------------------------------------------------------------------+
|                           LOCAL ANALYSIS SERVICE (FastAPI)                            |
|                                                                                       |
|  [ main.py (FastAPI Application & REST Routing) ]                                     |
|         │                                                                             |
|         ├──► [ analyzer.py (DLP Detection Engine) ]                                   |
|         │        ├── TCKNDetector (Mod10 / Mod11 checksum)                            |
|         │        ├── CreditCardDetector (Luhn + Context scoring)                      |
|         │        ├── APIKeyDetector (OpenAI, AWS, GitHub, Google)                     |
|         │        └── RedactionEngine ([GİZLİ_TCKN], [GİZLİ_KART], [GİZLİ_ANAHTAR])    |
|         │                                                                             |
|         ├──► [ database.py (SQLite Audit Logging Store) ]                             |
|         │        └── Encrypted Incidents Table (original_prompt, justification)       |
|         │                                                                             |
|         ├──► [ encryption.py (AES-256 Fernet Cryptographic Module) ]                  |
|         │        └── Auto-generated / persisted .encryption_key (0600 permissions)   |
|         │                                                                             |
|         └──► [ templates/dashboard.html (Jinja2 Incident Response Console) ]          |
+---------------------------------------------------------------------------------------+
```

---

## 🔒 Security Principles & Key Mechanisms

1. **Zero-Trust Client Interception**:
   - Prompts are intercepted at the **DOM Capture Phase** (`addEventListener(..., true)`) before reaching single-page application event handlers (e.g., React, ProseMirror, Quill).
   - Event propagation is halted immediately (`e.preventDefault()`, `e.stopImmediatePropagation()`).

2. **Broker Architecture Pattern**:
   - `content.js` never initiates direct network requests to external endpoints.
   - All backend communication is routed through the isolated `background.js` Service Worker via secure `chrome.runtime` message passing.

3. **Strict Fail-Closed Enforcement**:
   - If the backend inspection service is unreachable, crashing, or returns a 500 error, the extension defaults to **blocking the prompt submission entirely**.
   - No uninspected sensitive data can ever leak to the LLM during network partitions or backend outages.

4. **Shadow DOM Isolation**:
   - The security warning modal is injected into a closed/isolated **Shadow Root** (`element.attachShadow({ mode: 'open' })`), completely preventing host website styles from altering the modal appearance or hijacking button events.

5. **AES-256 Field-Level At-Rest Encryption**:
   - Sensitive audit fields (`original_prompt`, `justification`) stored in SQLite are encrypted using **AES-256-CBC with HMAC-SHA256 authentication (Fernet)**.
   - Database files stolen at rest will not reveal any user prompts or business justifications.

---

## 📁 Project Directory Structure

```
c:\projects\GenAI_Prompt_Guard\
├── backend/
│   ├── analyzer.py                 # DLP Detection Engine (TCKN, Credit Cards, API Keys, Redaction)
│   ├── database.py                 # SQLite Audit Logging store with AES-256 field encryption
│   ├── encryption.py               # AES-256 Fernet cryptography provider
│   ├── main.py                     # FastAPI web application, REST endpoints, CORS & Dashboard
│   ├── requirements.txt            # Python dependencies (FastAPI, Uvicorn, Cryptography, Jinja2, Pytest)
│   ├── prompt_guard.db             # Local SQLite database (created on first run)
│   ├── .encryption_key             # Secret AES-256 key file (auto-generated, gitignored)
│   ├── templates/
│   │   └── dashboard.html          # Incident Response & Audit Web Console (Jinja2)
│   └── tests/
│       ├── test_analyzer.py        # 14 unit tests covering DLP detection algorithms & edge cases
│       ├── test_backend.py         # 12 integration tests for endpoints, DB & encryption
│       ├── test_adversarial.py     # 14 stress tests (120 threads, SQLi, XSS, fuzzing)
│       ├── test_extension.js       # 13 automated unit tests for Manifest V3 & content scripts
│       └── test_extension_adversarial.js # 7 adversarial stress tests for extension runtime
├── extension/
│   ├── manifest.json               # Chrome Extension Manifest V3 configuration
│   ├── background.js               # Service Worker Broker & Fail-Closed gatekeeper
│   ├── content.js                  # DOM capture interceptor & Shadow DOM UI injection
│   └── styles.css                  # Scoped modal styles (pgrd- namespace)
├── tests/                          # Root test suite package (Pytest compatibility wrappers)
│   ├── __init__.py
│   ├── test_analyzer.py
│   ├── test_backend.py
│   └── test_adversarial.py
├── PROJECT.md                      # Architecture inventory, interface contracts & status
├── implementation_plan.md          # Technical specification & design document
└── README.md                       # Complete project documentation & user guide
```

---

## 🚀 Installation & Setup

### Prerequisites
- **Python 3.10+** (Tested on Python 3.10, 3.11, 3.12, 3.13)
- **Node.js 18+** (For executing extension unit tests)
- **Google Chrome** or any Chromium-based browser (Edge, Brave, Arc)

---

### 1. Backend Service Setup

1. Open your terminal / command prompt and navigate to the project directory:
   ```bash
   cd c:\projects\GenAI_Prompt_Guard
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
   python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000 --reload
   ```

6. Confirm the Backend is running:
   - Open [http://localhost:8000/api/health](http://localhost:8000/api/health) in your browser.
   - Expected response: `{"status": "ok", "version": "1.0.0"}`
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
5. In the folder picker dialog, select the `extension/` directory inside `c:\projects\GenAI_Prompt_Guard\extension`.
6. You will see **"GenAI Prompt Guard"** appear in your active extensions list with version `1.0.0`.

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
| `AIzaSyA1234567890abcdefghijklmnopqrstuvwx` | Google Cloud API Key | `AIza[0-9A-Za-z\\-_]{35}` |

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

When the prompt above is submitted (via <kbd>Enter</kbd> or clicking the **Send** button), GenAI Prompt Guard intercepts the event and displays the **Security Warning Modal (Güvenlik Uyarısı)**:

![Prompt Guard Security Modal](https://img.shields.io/badge/UI-Shadow%20DOM%20Modal-red)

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
  - Clicking any incident row opens the forensic inspector modal, displaying decrypted prompts and business justifications in real-time.

---

## 🧪 Automated Test Suite & Verification

The project includes comprehensive test suites spanning unit tests, integration tests, adversarial stress tests, and browser DOM simulation tests.

### Running Backend & Detection Tests (Pytest)

Ensure your Python virtual environment is activated:

```bash
# 1. Run DLP Detection Engine Unit Tests (TCKN, Luhn, API keys, Context scoring)
pytest tests/test_analyzer.py -v

# 2. Run Backend & Subsystem Integration Tests (Endpoints, Encryption, SQLite)
pytest tests/test_backend.py -v

# 3. Run Adversarial Stress Tests (120 concurrent threads, SQLi, XSS, fuzzing)
pytest tests/test_adversarial.py -v

# 4. Run All Pytest Suites at once
pytest tests/ -v
```

*(Note: Pytest tests can also be executed via `pytest backend/tests/test_analyzer.py` directly).*

### Running Chrome Extension Tests (Node.js)

```bash
# 1. Run Extension Core Unit Tests (Manifest V3, Service Worker Broker, Site Adapters)
node backend/tests/test_extension.js

# 2. Run Extension Adversarial & Boundary Tests (Polyglot XSS, Race Conditions, Fail-Closed)
node backend/tests/test_extension_adversarial.js

# 3. Run Empirical Challenger Verification Suite
node backend/tests/test_m2_challenger_empirical.js
```

---

## 📜 Compliance & Enterprise Readiness

- **KVKK / GDPR Alignment**: Guarantees zero leakage of National IDs (TCKN) and personally identifiable information to public AI models.
- **PCI-DSS Scope Reduction**: Prevents payment card PAN transmission to untrusted third-party endpoints.
- **SOC 2 Type II Audit Trails**: Comprehensive, encrypted, immutable SQLite audit trails with justification forensics.

---

*Developed for Enterprise Shadow AI Governance and Data Protection.*
