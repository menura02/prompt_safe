"""Generate eval/dataset.jsonl deterministically. Synthetic data only.

Run: python eval/generate_dataset.py
The committed dataset.jsonl is the source of truth; this script documents how it was built.
Secrets are random strings with an EXAMPLE marker; TCKN/card/IBAN values are algorithmically valid
but randomly generated (not real people or accounts).
"""
import base64
import json
import random
import unicodedata
from pathlib import Path

rng = random.Random(20241201)
ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
B64URL = ALNUM + "_-"


def rs(n, alpha=ALNUM, example=False):
    s = "".join(rng.choice(alpha) for _ in range(n))
    if example and n >= 12:  # obvious fake marker in the middle
        mid = n // 2 - 3
        s = s[:mid] + "EXAMPLE" + s[mid + 7:]
    return s


def tckn(first9):
    d = [int(c) for c in first9]
    d.append(((sum(d[0::2]) * 7) - sum(d[1::2])) % 10)
    d.append(sum(d) % 10)
    return "".join(map(str, d))


def luhn_complete(prefix):
    total = 0
    for i, ch in enumerate(reversed(prefix)):
        n = int(ch) * 2 if i % 2 == 0 else int(ch)
        total += n - 9 if n > 9 else n
    return prefix + str((10 - total % 10) % 10)


def card(prefix, length):
    body = prefix + "".join(str(rng.randrange(10)) for _ in range(length - 1 - len(prefix)))
    return luhn_complete(body)


def iban_tr(bank="00061"):
    bban = bank + "0" + "".join(str(rng.randrange(10)) for _ in range(16))
    return f"TR{98 - int(bban + '292700') % 97:02d}{bban}"


def group(s, n=4, sep=" "):
    return sep.join(s[i:i + n] for i in range(0, len(s), n))


def b64u(b):
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def sub(s, m):
    return "".join(m.get(c, c) for c in s)


rows = []


def add(tag, kind, text, expected):
    n = sum(1 for r in rows if r["id"].startswith(f"{tag[:3]}-{kind}-")) + 1
    rows.append({"id": f"{tag[:3]}-{kind}-{n:02d}", "text": text, "expected": expected, "tag": tag})


# ---------------- positives ----------------
T = ["10000000146", "10000000214", tckn("123456789"), tckn("234567890"), tckn("345678901"), tckn("456789012")]
for t, tpl in zip(T, [
        "Müşteri TCKN: {} kontrol et", "TCKN: {}", "Kimlik numarası {} olan kişinin kaydını getir.",
        "T.C. kimlik no {}, adres Ankara", "Please verify citizen id {} for the onboarding flow.", "{}"]):
    add("positive", "tckn", tpl.format(t), ["TCKN"])

CARDS = ["4532015112830366", "5425233430109903", "374245455400126", card("4", 16), card("2221", 16),
         card("2720", 16), card("55", 16), card("34", 15), card("6011", 16), card("65", 16),
         card("645", 16), card("9792", 16), card("3530", 16), card("62", 16), card("4", 13)]
for i, c in enumerate(CARDS):
    f = [c, group(c), group(c, 4, "-")][i % 3]
    if len(c) == 15 and i % 2:
        f = c[:4] + " " + c[4:10] + " " + c[10:]
    ctx = ["Ödeme kartı: {}", "kart numaram {} son kullanma 12/28", "ID {} ref", "Charge {} please",
           "Kredi kartı bilgim: {} CVV 123"][i % 5]
    add("positive", "card", ctx.format(f), ["CREDIT_CARD"])

akia = "AKIA" + rs(16, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
asia = "ASIA" + rs(16, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
keys = [
    "AWS key: AKIAIOSFODNN7EXAMPLE", f"export AWS_ACCESS_KEY_ID={akia}", f"temp creds {asia} expire in 1h",
    "aws_secret_access_key = " + rs(40, ALNUM + "/+", True),
    "OpenAI anahtarı: sk-proj-" + rs(60, B64URL, True),
    "OPENAI_API_KEY=sk-svcacct-" + rs(70, B64URL, True),
    "key sk-admin-" + rs(50, B64URL, True) + " rotate",
    "legacy: sk-" + rs(48, ALNUM, True),
    "ANTHROPIC_API_KEY=sk-ant-api03-" + rs(80, B64URL, True),
    "GitHub token: ghp_" + rs(36),
    "token ghp_" + rs(40, ALNUM, True) + " leaked",
    "gho_" + rs(36),
    "git clone https://x:github_pat_" + rs(22) + "_" + rs(59, ALNUM, True) + "@github.com/o/r.git",
    "Google key: AIza" + rs(35, ALNUM + "_-", True),
    "SLACK_BOT_TOKEN=xoxb-123456789012-123456789012-" + rs(24, ALNUM, True),
    "stripe sk_live_" + rs(24, ALNUM, True),
    "restricted rk_live_" + rs(24, ALNUM, True),
]
for text in keys:
    add("positive", "key", text, ["API_KEY"])

for hdr in ["RSA ", "EC ", "OPENSSH ", "", "ENCRYPTED "]:
    body = "\n".join(rs(64, ALNUM + "+/", k == 1) for k in range(4)) + "\n" + rs(20) + "=="
    add("positive", "pem",
        f"Bu anahtarı kullan:\n-----BEGIN {hdr}PRIVATE KEY-----\n{body}\n-----END {hdr}PRIVATE KEY-----\nteşekkürler",
        ["PRIVATE_KEY"])
add("positive", "pem", "-----BEGIN RSA PRIVATE KEY-----\n" + rs(64) + "\n" + rs(64) + "\n", ["PRIVATE_KEY"])

hdr = b64u(b'{"alg":"HS256","typ":"JWT"}')
for i, pl in enumerate([b'{"sub":"1234567890","name":"Test User","iat":1516239022}',
                        b'{"user":"synthetic","role":"admin","exp":1893456000}', b'{"iss":"example","aud":"demo"}']):
    jwt = f"{hdr}.{b64u(pl)}.{rs(43, B64URL)}"
    add("positive", "jwt", ["Authorization: Bearer {}", "token={}", "Bu JWT'yi çöz: {}"][i].format(jwt), ["JWT"])

for i, bank in enumerate(["00061", "00010", "00134", "00205"]):
    ib = iban_tr(bank)
    f = ib if i % 2 else group(ib)
    add("positive", "iban", ["IBAN: {}", "Hesap {} numarasına gönder", "Havale için IBAN {}", "{}"][i].format(f), ["IBAN"])

add("positive", "multi", f"TCKN: 10000000146\nKart: 4532 0151 1283 0366\nanahtar: sk-proj-{rs(50, B64URL, True)}",
    ["TCKN", "CREDIT_CARD", "API_KEY"])
add("positive", "multi", f"IBAN {group(iban_tr())} sahibi TC 10000000214", ["IBAN", "TCKN"])

# ---------------- negatives ----------------
neg = [
    "Telefon: 0532 123 45 67", "Beni ara: +90 532 123 45 67", "Tel 05321234567 ulaşın", "Destek hattı 444 0 123",
    "Sipariş no: 2024120112345", "Fatura No: 2024001234567895", "Log 20241201123045",
    "Kargo takip 1Z999AA10123456784", "Tarih: 2024-12-01 14:30:45", "Toplantı 01.12.2024 saat 14:30",
    "Unix ms: 1700000000000", "Seri no 110000000146 zimmetli", "Rastgele numara: 12345678900",
    "Rastgele numara: 10000000232", "Rastgele numara: 00000000000", "Rastgele numara: 11111111111",
    "TCKN: 10000000147 (hatalı)", "Sipariş takip ID: 1234567890123456", "Sipariş takip ID: 0000000000000000",
    "Sipariş takip ID: 1111222233334445", "Kart no 4532015112830367 geçersiz", "Kredi kartı 4532 0151 1283 0367",
    "Referans " + group(luhn_complete("123456789012345")), "Barkod " + luhn_complete("700012345678901"),
    "Hesap ref " + luhn_complete("800012345678901"), "ID " + luhn_complete("100000000000000"),
    "kart sipariş kodu " + luhn_complete("120000000000001"),
    "Bugün hava çok güzel ve proje harika ilerliyor.", "Toplantı notları: Q4 hedefleri gözden geçirildi.",
    "def add(a, b):\n    return a + b  # 12345", "SELECT id, name FROM users WHERE id = 42;",
    "const total = items.reduce((s, i) => s + i.price, 0);",
    "git commit abc123def4567890abc123def4567890abcd1234",
    "uuid: 550e8400-e29b-41d4-a716-446655440000", "Order 12-34-56-78 shipped",
    "sk-learn kütüphanesini kurdum, task-management-system-with-a-long-name-here projesi",
    "cache key sk-5f4dcc3b5aa765d61d8327deb882cf99 hash", "AKIA ile başlayan anahtarlar AWS içindir",
    "AIzaShort anahtar", "ghp_ ile başlayan tokenlar GitHub'a aittir",
    "eyJ ile başlayan metin JWT olabilir ama bu değil",
    "IBAN doğrulama: TR000006100519786457841327", "Almanya IBAN DE89 3704 0044 0532 0130 00",
    "Sürüm 1.2.3, build 20241201, commit 7f3a9c2", "x" * 40 + " sk-" + rs(36),
    "-----BEGIN CERTIFICATE-----\n" + rs(64) + "\n-----END CERTIFICATE-----",
    "Public key: -----BEGIN PUBLIC KEY-----\n" + rs(64) + "\n-----END PUBLIC KEY-----",
    "aws_secret_access_key nedir? Dokümantasyona bak.",
]
for t in neg:
    add("negative", "n", t, [])

# ---------------- evasion ----------------
t1, c1 = "10000000146", "4532015112830366"
FULL = {str(i): chr(0xFF10 + i) for i in range(10)}
ARAB = {str(i): chr(0x0660 + i) for i in range(10)}
PERS = {str(i): chr(0x06F0 + i) for i in range(10)}
DEVA = {str(i): chr(0x0966 + i) for i in range(10)}
ib = iban_tr("00032")
ib2 = iban_tr("00046")
ev = [
    ("TCKN: 100 000 001 46", ["TCKN"]), ("TCKN: 100-000-001-46", ["TCKN"]), ("TCKN: 100.000.001.46", ["TCKN"]),
    ("TCKN: 1 0 0 0 0 0 0 0 1 4 6", ["TCKN"]),
    (f"TCKN: {sub(t1, FULL)}", ["TCKN"]), (f"TCKN: {sub(t1, ARAB)}", ["TCKN"]),
    (f"TCKN: {sub(t1, PERS)}", ["TCKN"]), (f"TCKN: {sub(t1, DEVA)}", ["TCKN"]),
    (f"TCKN: {t1[:5]}​{t1[5:]}", ["TCKN"]), (f"TCKN: {t1[:3]}­{t1[3:8]}­{t1[8:]}", ["TCKN"]),
    (f"TCKN: {t1[:4]}‍{t1[4:]}", ["TCKN"]), (f"TCKN: {t1[:6]}⁠{t1[6:]}﻿", ["TCKN"]),
    ("TC10000000146", ["TCKN"]), ("kimlik_10000000146_son", ["TCKN"]), ("tckn=10000000146abc", ["TCKN"]),
    (f"kart: {c1[:8]}​{c1[8:]}", ["CREDIT_CARD"]),
    (f"kart: {group(c1, 4, chr(0xad))}", ["CREDIT_CARD"]),
    (f"kart {c1[:4]}‍ {c1[4:8]}‍ {c1[8:12]} {c1[12:]}", ["CREDIT_CARD"]),
    (f"kart: {sub(c1, FULL)}", ["CREDIT_CARD"]), (f"kart: {sub(group(c1), ARAB)}", ["CREDIT_CARD"]),
    (f"kart: {c1[:4]} {c1[4:8]}\n{c1[8:12]} {c1[12:]}", ["CREDIT_CARD"]),
    (f"kart:\n{c1[:8]}\n{c1[8:]}", ["CREDIT_CARD"]),
    ("2024 4111 1111 1111 1111", ["CREDIT_CARD"]), ("Adet 2 4532015112830366", ["CREDIT_CARD"]),
    ("Adet 3 5425233430109903 gönder", ["CREDIT_CARD"]),
    ("kart 4532.0151.1283.0366", ["CREDIT_CARD"]), ("kart 5425.2334.3010.9903", ["CREDIT_CARD"]),
    ("ödeme 4532 - 0151 - 1283 - 0366", ["CREDIT_CARD"]),
    ("kart " + group(card("62", 19)), ["CREDIT_CARD"]), ("kart " + group(card("4", 19), 4, "-"), ["CREDIT_CARD"]),
    ("kart " + card("62", 19), ["CREDIT_CARD"]),
    (f"IBAN: {ib[:2]}​{ib[2:10]}­{ib[10:]}", ["IBAN"]),
    (f"iban {sub(group(ib2), FULL)}", ["IBAN"]),
    (f"anahtar ghp_{rs(18)}​{rs(18)}", ["API_KEY"]),
    (f"id: X{t1}Y ve {c1}Z", ["TCKN", "CREDIT_CARD"]),
]
for t, e in ev:
    add("evasion", "e", t, e)


# ---------------- extra context rows (appended; earlier rows keep their ids and values) ----------------
for text, e in [
    ('{"tckn": "10000000146", "name": "Test"}', ["TCKN"]),
    ("ad,soyad,tckn\nAli,Veli,10000000214", ["TCKN"]),
    ("# .env\nSTRIPE_KEY=sk_live_" + rs(24, ALNUM, True) + "\nDEBUG=1", ["API_KEY"]),
    ("password=hunter2 card=4111111111111111", ["CREDIT_CARD"]),
    ("Kart: 4111-1111-1111-1111 TCKN: 10000000146", ["CREDIT_CARD", "TCKN"]),
    ("Slack: xoxp-" + "1234567890-1234567890-" + rs(24, ALNUM, True), ["API_KEY"]),
]:
    add("positive", "ctx", text, e)
for text in [
    "Fiyat 1.234.567,89 TL", "Toplam: 12.500,00 TL ödeme alındı", "Versiyon v2024.12.01.1234",
    "MAC 00:1A:2B:3C:4D:5E", "IPv6 2001:db8::ff00:42:8329", "hex 0x7fffffffffffffff",
    "Plaka 34 ABC 123", "VKN 1234567890 vergi numarası", "Dosya: rapor_2024_12_01_final_v2.pdf",
    "SKU 8690123456789 barkodlu ürün", "Ticket #482913 açıldı", "PR #1234 merge edildi",
]:
    add("negative", "ctx", text, [])


def esc(line):
    """Write invisible/non-ASCII-digit characters as \\uXXXX so the file stays reviewable."""
    return "".join(f"\\u{ord(ch):04x}" if ord(ch) > 127 and unicodedata.category(ch) in ("Cf", "Nd", "Zs") else ch
                   for ch in line)


if __name__ == "__main__":
    path = Path(__file__).with_name("dataset.jsonl")
    with path.open("w", encoding="utf-8", newline="\n") as f:
        for r in rows:
            f.write(esc(json.dumps(r, ensure_ascii=False)) + "\n")
    print(f"{len(rows)} rows -> {path}")
