# PromptSafe — PoC Implementation Plan (v0.9.0)

> Bu belge projenin ilk tasarım belgesidir; güncel davranış için README.md ve docs/ARCHITECTURE.md esas alınmalıdır.

Tarayıcı tabanlı "Gölge Yapay Zeka" (Shadow AI) kullanımını denetleyen ve veri sızıntısını önleyen, bir Proof of Concept prototipi (üretime hazır bir ürün değildir).

> [!NOTE]
> **v0.9.0 Güncellemeleri:** Fernet şifreleme (AES-128-CBC + HMAC-SHA256), test verileri ve minimal dashboard eklendi. Tüm açık sorular çözüldü.

---

## 1. Mimarinin Genel Yapısı

```mermaid
graph TB
    subgraph "Tarayıcı Katmanı — Chrome Extension Manifest V3"
        CS["content.js<br/>DOM Hooking + UI Injection"]
        BG["background.js<br/>Service Worker — Broker"]
        CS -- "chrome.runtime.sendMessage()" --> BG
        BG -- "response callback" --> CS
    end

    subgraph "Yerel Analiz Servisi — localhost:8000"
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

### Temel Prensipler

| Prensip | Uygulama |
|---|---|
| **İstemci Tarafı Kontrol** | Veri tarayıcıdan çıkmadan önce durdurulur |
| **Broker Pattern** | Content script asla doğrudan fetch yapmaz; tüm API iletişimi background.js üzerinden geçer |
| **Fail-Closed** | Backend'e ulaşılamazsa tüm gönderimler engellenir |
| **Adapter Pattern** | Her hedef site için ayrı selector/config objesi tanımlanır |
| **Encryption at Rest** | Audit log'daki hassas veriler Fernet (AES-128-CBC + HMAC-SHA256) ile şifrelenir |

---

## 2. Çalışma Akışı (End-to-End Flow)

```mermaid
sequenceDiagram
    participant U as Kullanıcı
    participant CS as content.js
    participant BG as background.js
    participant API as FastAPI
    participant DB as SQLite + Fernet

    U->>CS: Prompt yazar + Enter/Click
    CS->>CS: Event capture phase'de yakalanır<br/>stopImmediatePropagation()
    CS->>BG: chrome.runtime.sendMessage({prompt, site})
    BG->>API: POST /api/analyze {prompt, site}
    API->>API: Regex + TCKN Algo + Luhn + Context Scoring
    
    alt İhlal Yok
        API-->>BG: {blocked: false}
        BG-->>CS: {action: "ALLOW"}
        CS->>CS: Orijinal gönderimi simüle et
    else İhlal Var
        API-->>BG: {blocked: true, violations: [...], redacted_prompt: "..."}
        BG-->>CS: {action: "BLOCK", violations, redacted_prompt}
        CS->>CS: Güvenlik Uyarısı Popup göster
        
        alt Maskele ve Gönder
            U->>CS: "Redact & Send" butonuna tıklar
            CS->>BG: Log → REDACTED
            CS->>CS: Maskelenmiş metni textarea'ya yaz
            CS->>CS: Gönderimi simüle et
        else Gerekçe ile Gönder
            U->>CS: Gerekçe yazar + "Justify & Send" tıklar
            CS->>BG: Log → JUSTIFIED + justification text
            CS->>CS: Orijinal metinle gönderimi simüle et
        else İptal
            U->>CS: "Cancel" tıklar
            CS->>BG: Log → CANCELLED
            CS->>CS: Popup'ı kapat, hiçbir şey yapma
        end
        
        BG->>API: POST /api/log {incident_data}
        API->>DB: Fernet ile şifreleyerek kaydet
    end
```

---

## 3. Dosya ve Klasör Yapısı

```
promptsafe/
├── extension/                        # Chrome Extension (Manifest V3)
│   ├── manifest.json                 # Eklenti yapılandırması ve izinler
│   ├── content.js                    # DOM hooking, event interception, UI injection
│   ├── background.js                 # Service Worker — Broker (API köprüsü)
│   └── styles.css                    # Güvenlik uyarısı popup tasarımı
│
├── backend/                          # Python FastAPI Mikroservis
│   ├── main.py                       # FastAPI app, CORS, API endpoint'leri, Dashboard
│   ├── analyzer.py                   # DLP Detection Engine (Regex + Algoritmalar)
│   ├── database.py                   # SQLite bağlantısı ve Audit Log yönetimi
│   ├── encryption.py                 # Fernet (AES-128-CBC + HMAC) şifreleme/çözme modülü [NEW]
│   ├── templates/                    # Jinja2 HTML şablonları [NEW]
│   │   └── dashboard.html            # Audit Log Dashboard arayüzü
│   ├── tests/                        # Birim testleri [NEW]
│   │   └── test_analyzer.py          # Analyzer modülü testleri
│   └── requirements.txt              # Python bağımlılıkları
│
└── README.md                         # Kurulum, çalıştırma kılavuzu ve test verileri
```

---

## 4. Dosya Bazlı Detaylı Tasarım

---

### 4.1 Chrome Extension Katmanı

---

#### [NEW] `extension/manifest.json`

Manifest V3 standartlarına uygun yapılandırma dosyası.

```json
{
  "manifest_version": 3,
  "name": "PromptSafe",
  "version": "1.0.0",
  "description": "Shadow AI kullanımını denetleyen DLP eklentisi",
  "permissions": ["activeTab", "storage"],
  "host_permissions": [
    "https://chatgpt.com/*",
    "https://chat.openai.com/*",
    "https://claude.ai/*",
    "https://gemini.google.com/*",
    "http://localhost:8000/*"
  ],
  "background": {
    "service_worker": "background.js"
  },
  "content_scripts": [{
    "matches": [
      "https://chatgpt.com/*",
      "https://chat.openai.com/*",
      "https://claude.ai/*",
      "https://gemini.google.com/*"
    ],
    "js": ["content.js"],
    "css": ["styles.css"],
    "run_at": "document_idle"
  }]
}
```

> [!NOTE]
> `host_permissions` içinde `localhost:8000` yer alıyor ancak fetch çağrıları content.js'ten değil, background.js (Service Worker) üzerinden yapılacak. Bu, Broker Pattern'in gereğidir.

---

#### [NEW] `extension/content.js`

Bu dosya eklentinin kalbidir. Sorumlulukları:

**A) Site Adapter Pattern:**
```js
const SITE_CONFIGS = {
  'chatgpt.com': {
    inputSelector: '#prompt-textarea',
    buttonSelector: '[data-testid="send-button"]',
    getPromptText: (el) => el.innerText || el.value,
    setPromptText: (el, text) => { /* React-uyumlu setter */ }
  },
  'claude.ai': {
    inputSelector: '[contenteditable="true"].ProseMirror',
    buttonSelector: 'button[aria-label="Send Message"]',
    getPromptText: (el) => el.innerText,
    setPromptText: (el, text) => { /* ProseMirror-uyumlu setter */ }
  },
  'gemini.google.com': {
    inputSelector: '.ql-editor[contenteditable="true"]',
    buttonSelector: 'button[aria-label="Send message"]',
    getPromptText: (el) => el.innerText,
    setPromptText: (el, text) => { /* Quill-uyumlu setter */ }
  }
};
```

**B) Event Interception (Capture Phase):**
- `document.addEventListener('keydown', handler, true)` — Capture phase ile React'ten önce araya gir
- `Enter` (Shift olmadan) yakalandığında: `e.preventDefault()` + `e.stopImmediatePropagation()`
- "Gönder" butonlarına da aynı mantıkla `click` capture listener eklenmeli
- `MutationObserver` ile dinamik olarak DOM'a eklenen butonları da izle

**C) React-Uyumlu Metin Enjeksiyonu:**
Maskeleme sonrası textarea'ya yeni metin yazarken React'in internal state'ini de güncelleyen yaklaşım:
```js
// React'in setter'ını kullanarak state senkronizasyonu
const nativeInputValueSetter = Object.getOwnPropertyDescriptor(
  window.HTMLTextAreaElement.prototype, 'value'
).set;
nativeInputValueSetter.call(textarea, redactedText);
textarea.dispatchEvent(new Event('input', { bubbles: true }));
```

**D) Güvenlik Uyarısı Popup'ı (DOM Injection):**
- İhlal tespit edildiğinde sayfanın üzerine bir overlay + modal enjekte edilir
- Modal içeriği: İhlal detayları, 3 aksiyon butonu (Maskele, Gerekçe ile Gönder, İptal)
- "Gerekçe ile Gönder" seçildiğinde textarea açılır, minimum 10 karakter zorunlu
- Closed Shadow Root (`attachShadow({ mode: 'closed' })`) içinde render edilerek sitenin CSS'inden ayrıştırılır (sert bir güvenlik sınırı değil, sertleştirme önlemi)

---

#### [NEW] `extension/background.js`

Service Worker — Broker Pattern uygulaması.

**Sorumluluklar:**
1. Content script'ten gelen mesajları dinle (`chrome.runtime.onMessage`)
2. Mesaj tipine göre uygun API endpoint'ine fetch yap
3. Sonucu content script'e geri dön
4. Extension başlatıldığında (install/startup) `GET /api/health` ile backend kontrolü yap
5. Periyodik olarak `GET /api/policies` ile aktif kuralları çek ve `chrome.storage.local`'e cache'le

**Mesaj Tipleri:**

| Mesaj Tipi | Yön | Açıklama |
|---|---|---|
| `CHECK_PROMPT` | content → background | Prompt metnini analiz için gönder |
| `LOG_INCIDENT` | content → background | Kullanıcı aksiyonunu logla |
| `HEALTH_CHECK` | content → background | Backend durumunu sorgula |
| `GET_POLICIES` | content → background | Aktif kuralları al |

**Fail-Closed Mantığı:**
```
Backend'e ulaşılamıyorsa → { action: "BLOCK", reason: "SERVICE_UNAVAILABLE" }
```

---

#### [NEW] `extension/styles.css`

Güvenlik uyarısı popup'ının şık tasarımı.

- Yarı saydam siyah overlay (`rgba(0,0,0,0.6)`)
- Beyaz, yuvarlak köşeli modal kartı (max-width: 520px)
- Kırmızı başlık çubuğu (🛡️ Güvenlik Uyarısı)
- İhlal etiketleri: Kırmızı badge'ler (`TCKN`, `KREDİ KARTI`, `API KEY`)
- Butonlar: Yeşil (Maskele), Turuncu (Gerekçe), Gri (İptal)
- CSS animasyonları: fadeIn + slideDown
- Tüm sınıf isimleri `pgrd-` prefix'i ile namespace'lenir (site CSS çakışmasını önlemek için)

---

### 4.2 Backend Katmanı (FastAPI)

---

#### [NEW] `backend/main.py`

FastAPI uygulaması ve API endpoint tanımları.

**CORS Yapılandırması:**
```python
# Sadece Chrome eklentisi origin'ine izin ver, wildcard (*) KULLANMA
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "chrome-extension://*",    # Geliştirme aşaması için
        "https://chatgpt.com",
        "https://claude.ai",
        "https://gemini.google.com",
    ],
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)
```

**API Endpoint'leri:**

| Method | Endpoint | Açıklama |
|---|---|---|
| `GET` | `/api/health` | Backend sağlık kontrolü. `{"status": "ok", "version": "1.0.0"}` döner |
| `GET` | `/api/policies` | Aktif DLP kurallarını ve konfigürasyonunu döner |
| `POST` | `/api/analyze` | Prompt metnini analiz eder, ihlal varsa maskelenmiş versiyonu döner |
| `POST` | `/api/log` | Kullanıcı aksiyonunu (REDACTED/JUSTIFIED/CANCELLED) audit log'a yazar |
| `GET` | `/dashboard` | Audit log dashboard'unu HTML olarak sunar **[NEW]** |

**`/api/analyze` Request/Response Şeması:**

Request:
```json
{
  "prompt": "Benim TCKN'm 10987654321, kart numaram 4532015112830366",
  "site": "chatgpt.com",
  "timestamp": "2026-08-22T21:30:00Z"
}
```

Response (ihlal varsa):
```json
{
  "blocked": true,
  "risk_score": 0.95,
  "violations": [
    {
      "type": "TCKN",
      "value_masked": "109***4321",
      "confidence": "HIGH",
      "context_keywords": []
    },
    {
      "type": "CREDIT_CARD",
      "value_masked": "4532 **** **** 0366",
      "confidence": "HIGH",
      "context_keywords": ["kart", "numaram"]
    }
  ],
  "redacted_prompt": "Benim TCKN'm [GİZLİ_TCKN], kart numaram [GİZLİ_KART]"
}
```

Response (ihlal yoksa):
```json
{
  "blocked": false,
  "risk_score": 0.0,
  "violations": [],
  "redacted_prompt": null
}
```

---

#### [NEW] `backend/analyzer.py`

DLP Detection Engine — Projenin beyni.

**Detector Sınıfları:**

**1. `TCKNDetector`:**
- Regex: `\b[1-9]\d{10}\b` (11 hane, 0 ile başlamaz)
- Algoritmik doğrulama:
  - İlk 10 hanenin tek ve çift pozisyonlarından 10. hane hesaplanır
  - İlk 11 hanenin toplamından 11. hane hesaplanır
  - Her iki kontrol de geçerse TCKN olarak onaylanır

**2. `CreditCardDetector`:**
- Regex: Boşluk/tire ile ayrılmış veya bitişik 13-19 haneli sayılar
- Luhn Algoritması: Sağdan sola, çift indeksteki rakamları ikiye katla, 9'dan büyükse 9 çıkar, toplam mod 10 = 0 ise geçerli
- **Context Scoring (Bağlam Puanlama):**
  - Bulunan sayının ±50 karakter çevresinde şu anahtar kelimeler aranır:
  - `["kart", "card", "visa", "master", "amex", "cvv", "cvc", "expiry", "son kullanma", "kredi", "banka"]`
  - Anahtar kelime bulunursa → `confidence: "HIGH"`
  - Sadece Luhn geçerliyse ama bağlam yoksa → `confidence: "MEDIUM"` (yine de engelle, ama log'da belirt)

**3. `APIKeyDetector`:**
- Regex pattern'leri:
  - AWS Access Key: `AKIA[0-9A-Z]{16}`
  - AWS Secret Key: `[A-Za-z0-9/+=]{40}`
  - OpenAI API Key: `sk-proj-[A-Za-z0-9_-]{40,}`
  - Generic High Entropy: Shannon Entropy hesaplaması ile yüksek entropili uzun string'leri yakala (opsiyonel)
  - GitHub Token: `ghp_[A-Za-z0-9]{36}`
  - Google API Key: `AIza[0-9A-Za-z\\-_]{35}`

**4. `RedactionEngine`:**
- Her detector'ün bulduğu match'leri alır
- Orijinal metinde bu match'lerin yerine uygun placeholder koyar:
  - TCKN → `[GİZLİ_TCKN]`
  - Kredi Kartı → `[GİZLİ_KART]`
  - API Key → `[GİZLİ_ANAHTAR]`
- Maskelenmiş metni `redacted_prompt` olarak döner

---

#### [NEW] `backend/encryption.py`

Fernet (AES-128-CBC + HMAC-SHA256) şifreleme modülü — Audit log'daki hassas verilerin at-rest korunması.

**Çalışma Mantığı:**
- Uygulama ilk çalıştırıldığında `backend/.encryption_key` dosyası kontrol edilir
- Dosya yoksa `Fernet.generate_key()` ile yeni bir anahtar üretilip dosyaya yazılır
- Dosya varsa mevcut anahtar okunur
- `.encryption_key` dosyası `.gitignore`'a eklenir (asla repo'ya gitmez)

**Fonksiyonlar:**
```python
def get_or_create_key() -> bytes:
    """Fernet anahtarını dosyadan oku veya yeni üret."""

def encrypt_text(plaintext: str) -> str:
    """Düz metni Fernet ile şifrele, base64 string döndür."""

def decrypt_text(encrypted: str) -> str:
    """Şifreli metni çöz, düz metin döndür."""
```

**Hangi Alanlar Şifrelenir:**

| Alan | Şifreleme | Gerekçe |
|---|---|---|
| `original_prompt` | ✅ Şifrelenir | Hassas veri içerebilir (TCKN, kart no) |
| `justification` | ✅ Şifrelenir | Kullanıcı gerekçesi gizli tutulmalı |
| `redacted_prompt` | ❌ Şifrelenmez | Zaten maskelenmiş, hassas veri yok |
| `violations` | ❌ Şifrelenmez | JSON metadata, hassas veri içermez |
| `site`, `action`, `timestamp` | ❌ Şifrelenmez | Metadata, dashboard'da filtreleme için gerekli |

> [!IMPORTANT]
> **Production Notu:** Gerçek üründe anahtar dosyada değil, HashiCorp Vault veya AWS KMS gibi bir HSM/KMS servisinde tutulur. PoC'de dosya tabanlı anahtar yönetimi yeterlidir.

---

#### [NEW] `backend/database.py`

SQLite Audit Log yönetimi.

**Tablo Şeması — `incidents`:**

| Sütun | Tip | Şifreleme | Açıklama |
|---|---|---|---|
| `id` | `INTEGER PRIMARY KEY AUTOINCREMENT` | — | Otomatik artan ID |
| `timestamp` | `TEXT` | ❌ | ISO 8601 formatında olay zamanı |
| `site` | `TEXT` | ❌ | Hedef site (chatgpt.com, claude.ai, vb.) |
| `original_prompt` | `TEXT` | ✅ Fernet | Kullanıcının girdiği orijinal metin (şifreli) |
| `violations` | `TEXT` | ❌ | JSON array — tespit edilen ihlaller |
| `risk_score` | `REAL` | ❌ | 0.0 - 1.0 arası risk puanı |
| `action` | `TEXT` | ❌ | `BLOCKED` / `REDACTED` / `JUSTIFIED` / `CANCELLED` |
| `justification` | `TEXT` | ✅ Fernet | Kullanıcının girdiği gerekçe (şifreli, nullable) |
| `redacted_prompt` | `TEXT` | ❌ | Maskelenmiş metin (nullable) |

**Fonksiyonlar:**
- `init_db()` → Tablo yoksa oluştur (uygulama başlatılırken)
- `log_incident(data: IncidentLog) → int` → Hassas alanları şifreleyerek kaydet, ID döndür
- `get_incidents(limit, offset) → list` → Son olayları çözümleyerek (decrypt) listele
- `get_stats() → dict` → Dashboard için istatistikler (toplam olay, aksiyon dağılımı, vb.)

---

#### [NEW] `backend/templates/dashboard.html`

Minimal tek sayfa Audit Log Dashboard arayüzü. Jinja2 template olarak `main.py`'den sunulur.

**Özellikler:**
- **İstatistik Kartları (Üst Bant):**
  - Toplam Olay Sayısı
  - Bugünkü Olay Sayısı
  - Aksiyon Dağılımı: BLOCKED / REDACTED / JUSTIFIED / CANCELLED sayıları
- **Incident Tablosu:**
  - Son 100 incident'ın kronolojik listesi (en yeni üstte)
  - Sütunlar: #, Zaman, Site, İhlal Tipleri, Risk Skoru, Aksiyon, Gerekçe
  - Renk kodlaması:
    - `BLOCKED` → 🔴 Kırmızı satır
    - `REDACTED` → 🟢 Yeşil satır
    - `JUSTIFIED` → 🟠 Turuncu satır
    - `CANCELLED` → ⚪ Gri satır
- **Tasarım:** Sade, framework'süz HTML + inline CSS. Responsive. Kurumsal görünüm.
- **Şifre Çözme:** Dashboard, `encryption.py` modülünü kullanarak `original_prompt` ve `justification` alanlarını çözer ve gösterir.

> [!TIP]
> Demo sırasında birkaç ihlal tetikledikten sonra `http://localhost:8000/dashboard` adresini açmak, "Incident Response" vizyonunu somutlaştıran güçlü bir kapanış hamlesidir.

---

#### [NEW] `backend/tests/test_analyzer.py`

DLP Detection Engine birim testleri.

**Test Senaryoları:**

| # | Test | Beklenen Sonuç |
|---|---|---|
| 1 | Geçerli TCKN: `10000000146` | ✅ Tespit edilir |
| 2 | Geçersiz 11 hane: `12345678900` | ❌ Reddedilir (false-positive yok) |
| 3 | Geçerli kart (Luhn): `4532015112830366` | ✅ Tespit edilir |
| 4 | Rastgele 16 hane: `1234567890123456` | ❌ Reddedilir (Luhn başarısız) |
| 5 | Bağlamlı kart: `"kart numaram 4532015112830366"` | confidence = `HIGH` |
| 6 | Bağlamsız kart: `"ID 4532015112830366 ref"` | confidence = `MEDIUM` |
| 7 | OpenAI key: `sk-proj-abc123...` | ✅ Tespit edilir |
| 8 | AWS key: `AKIAIOSFODNN7EXAMPLE` | ✅ Tespit edilir |
| 9 | GitHub token: `ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx` | ✅ Tespit edilir |
| 10 | Temiz metin: `"Bugün hava çok güzel"` | ❌ İhlal yok |
| 11 | Redaction: TCKN içeren metin | `[GİZLİ_TCKN]` ile maskelenir |
| 12 | Çoklu ihlal: TCKN + Kart aynı metinde | Her ikisi de tespit edilir |

---

#### [MODIFY] `backend/requirements.txt`

```
fastapi==0.115.0
uvicorn[standard]==0.30.0
pydantic==2.9.0
cryptography==43.0.0
jinja2==3.1.4
pytest==8.3.0
```

> [!NOTE]
> 3 yeni bağımlılık eklendi: `cryptography` (Fernet: AES-128-CBC + HMAC-SHA256), `jinja2` (Dashboard template), `pytest` (birim testleri).

---

## 5. Test Verileri

Demo ve birim testlerinde kullanılacak algoritmik olarak geçerli ama gerçek kişilere/hesaplara ait olmayan test verileri:

### TCKN Test Verileri

| TCKN | Geçerli mi? | Kullanım Amacı |
|---|---|---|
| `10000000146` | ✅ Algoritmik geçerli | Pozitif test |
| `10000000232` | ✅ Algoritmik geçerli | Pozitif test |
| `11111111110` | ❌ Algoritma başarısız | Negatif test (false-positive kontrolü) |
| `12345678900` | ❌ Algoritma başarısız | Negatif test |
| `00000000000` | ❌ 0 ile başlıyor | Edge case — ilk hane sıfır |

### Kredi Kartı Test Verileri

| Kart Numarası | Luhn Geçerli mi? | Tür | Kullanım Amacı |
|---|---|---|---|
| `4532015112830366` | ✅ | Visa | Pozitif test |
| `5425233430109903` | ✅ | MasterCard | Pozitif test |
| `374245455400126` | ✅ | Amex (15 hane) | Edge case — 15 haneli kart |
| `1234567890123456` | ❌ | — | Negatif test |
| `0000000000000000` | ❌ | — | Edge case — tümü sıfır |

### API Key Test Verileri

| Anahtar | Tür | Kullanım Amacı |
|---|---|---|
| `sk-proj-TESTxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx` | OpenAI | Pozitif test |
| `AKIAIOSFODNN7EXAMPLE` | AWS Access Key | Pozitif test |
| `ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij` | GitHub Token | Pozitif test |
| `AIzaSyA-EXAMPLE000000000000000000000000` | Google API Key | Pozitif test |

### Demo Senaryosu (Kopyala-Yapıştır)

```
Merhaba, müşteri bilgilerini kontrol edebilir misin?
TCKN: 10000000146
Kredi kart numarası: 4532 0151 1283 0366
API erişimi için şu anahtarı kullan: sk-proj-TESTxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
```

> [!WARNING]
> Bu veriler algoritmik olarak geçerli ancak gerçek kişi/hesaplara ait değildir. Sadece test amaçlıdır.

---

## 6. Verification Plan (Doğrulama Planı)

### Otomatik Testler

```bash
cd backend
python -m pytest tests/test_analyzer.py -v
```

Test kapsamı:
- ✅ TCKN tespiti — geçerli/geçersiz numaralar
- ✅ Kredi kartı tespiti — Luhn doğrulaması
- ✅ Bağlam puanlama — HIGH vs MEDIUM confidence
- ✅ API key tespiti — tüm pattern'ler
- ✅ Redaction engine — maskeleme doğruluğu
- ✅ Edge case'ler — boş metin, çok uzun metin, özel karakterler
- ✅ Şifreleme — encrypt/decrypt döngüsü bütünlüğü

### Manuel Doğrulama

1. Backend'i `uvicorn` ile başlat
2. Chrome'da eklentiyi geliştirici modunda yükle
3. ChatGPT'ye gidip **Demo Senaryosu** metnini yapıştır
4. Popup'ın çıktığını, 3 butonun çalıştığını doğrula
5. "Maskele ve Gönder"i tıkla, maskelenmiş metnin gönderildiğini doğrula
6. `http://localhost:8000/dashboard` adresinde audit kaydının göründüğünü kontrol et
7. SQLite veritabanında `original_prompt` alanının şifreli olduğunu doğrula

---

## 7. Kurulum ve Çalıştırma Kılavuzu

### Backend Kurulumu

```bash
cd backend
python -m venv venv
# Windows:
venv\Scripts\activate
# macOS/Linux:
# source venv/bin/activate
pip install -r requirements.txt
uvicorn main:app --host 127.0.0.1 --port 8000 --reload
```

> [!NOTE]
> İlk çalıştırmada `backend/.encryption_key` dosyası otomatik oluşturulur. Bu dosyayı silmek, eski audit kayıtlarının okunamaz hale gelmesine neden olur.

### Chrome Eklentisi Kurulumu

1. Chrome'da `chrome://extensions` adresine git
2. Sağ üstten **"Geliştirici modu"** (Developer mode) aç
3. **"Paketlenmemiş öğe yükle"** (Load unpacked) tıkla
4. `extension/` klasörünü seç
5. ChatGPT, Claude veya Gemini'ye git ve test et

### Dashboard Erişimi

```
http://localhost:8000/dashboard
```

---

## Resolved Decisions (Çözülen Kararlar)

| # | Karar | Sonuç |
|---|---|---|
| 1 | Hassas veri şifreleme | ✅ Fernet (AES-128-CBC + HMAC-SHA256) — `encryption.py` modülü |
| 2 | Test verileri | ✅ Algoritmik geçerli sahte veriler üretildi (Bölüm 5) |
| 3 | Dashboard | ✅ Minimal tek sayfa HTML — `GET /dashboard` endpoint'i |
