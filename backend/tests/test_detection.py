"""
PromptSafe - detection engine behaviour tests (normalization, robust patterns, new secret types).
All values are synthetic: algorithmically valid numbers and random/EXAMPLE-padded keys.
"""

import json
import sys
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import pytest
from analyzer import analyze_prompt, normalize

TCKN = "10000000146"
CARD = "4532015112830366"
CARD_PARTS = [CARD[i:i + 4] for i in range(0, 16, 4)]
RS = "aB3dE5gH7jK9mN1pQ3sT5vW7yZ"  # fixed filler, not a real secret


def types(text):
    return [v["type"] for v in analyze_prompt(text)["violations"]]


def luhn_complete(prefix):
    total = 0
    for i, ch in enumerate(reversed(prefix)):
        n = int(ch) * 2 if i % 2 == 0 else int(ch)
        total += n - 9 if n > 9 else n
    return prefix + str((10 - total % 10) % 10)


def iban_tr(bban):
    """TR IBAN from a 22-digit BBAN; check digits via ISO 13616 (T=29, R=27)."""
    return f"TR{98 - int(bban + '292700') % 97:02d}{bban}"


def to_digits(s, zero):  # map ASCII digits to another Unicode digit block
    return "".join(chr(zero + int(c)) if c.isdigit() else c for c in s)


UNION19 = luhn_complete("621234567890123456")  # 19-digit UnionPay-style number

# ------------------------------------------------------------------ normalization + redaction on original
@pytest.mark.parametrize("text", [
    f"TCKN: {to_digits(TCKN, 0xFF10)}",          # full width
    f"TCKN: {to_digits(TCKN, 0x0660)}",          # Arabic-Indic
    f"TCKN: {to_digits(TCKN, 0x06F0)}",          # Extended Arabic-Indic
    f"TCKN: {to_digits(TCKN, 0x0966)}",          # Devanagari
    f"TCKN: {TCKN[:5]}​{TCKN[5:]}",         # zero width space
    f"TCKN: {TCKN[:3]}­{TCKN[3:]}",         # soft hyphen
    f"TCKN: {TCKN[:4]}‍{TCKN[4:]}",         # zero width joiner
    f"TCKN: {TCKN[:6]}⁠{TCKN[6:8]}‌{TCKN[8:]}",
    "TCKN: 100 000 001 46", "TCKN: 100-000-001-46", "TCKN: 100.000.001.46", "TCKN: 1 0 0 0 0 0 0 0 1 4 6",
])
def test_tckn_evasions_redacted_on_original_text(text):
    res = analyze_prompt(text)
    assert [v["type"] for v in res["violations"]] == ["TCKN"]
    assert res["redacted_prompt"] == "TCKN: [GİZLİ_TCKN]"  # no tail, no leftover digit


def test_normalize_index_map_points_to_original():
    norm, imap = normalize("a​１٢b")
    assert norm == "a12b"
    assert imap == [0, 2, 3, 4]


def test_surrounding_text_is_preserved_verbatim():
    res = analyze_prompt(f"önce ​{TCKN[:5]}​{TCKN[5:]} sonra")
    assert res["redacted_prompt"] == "önce ​[GİZLİ_TCKN] sonra"


@pytest.mark.parametrize("text,expected", [
    ("TC10000000146", "TC[GİZLİ_TCKN]"),
    ("kimlik_10000000146_son", "kimlik_[GİZLİ_TCKN]_son"),
    ("tckn=10000000146abc", "tckn=[GİZLİ_TCKN]abc"),
])
def test_tckn_letter_adjacency_is_not_a_boundary(text, expected):
    assert analyze_prompt(text)["redacted_prompt"] == expected


@pytest.mark.parametrize("text", [
    "Seri no 110000000146", "id 100000000146", "Rastgele: 12345678900", "10000000147",
    "Telefon: 0532 123 45 67", "Beni ara: +90 532 123 45 67", "Tel 05321234567",
])
def test_tckn_negatives(text):
    assert types(text) == []


# ------------------------------------------------------------------ cards
@pytest.mark.parametrize("prefix,length", [
    ("4", 16), ("4", 13), ("4", 19), ("51", 16), ("55", 16), ("2221", 16), ("2720", 16), ("34", 15), ("37", 15),
    ("6011", 16), ("65", 16), ("644", 16), ("649", 16), ("9792", 16), ("3528", 16), ("3589", 16), ("62", 19),
])
def test_card_brand_prefixes(prefix, length):
    number = luhn_complete(prefix + "1234567890123456789"[: length - 1 - len(prefix)])
    assert len(number) == length
    assert types(f"no {number} ok") == ["CREDIT_CARD"]


@pytest.mark.parametrize("text", [
    "2024 4111 1111 1111 1111",
    "Adet 2 4532015112830366",
    "kart 4532.0151.1283.0366",
    "ödeme 4532 - 0151 - 1283 - 0366",
    "kart 4532 0151\n1283 0366",
    "kart:\n45320151\n12830366",
    "kart 4532​0151­1283‍0366",
    f"kart {to_digits(CARD, 0xFF10)}",
    "kart " + " ".join(UNION19[i:i + 4] for i in range(0, 19, 4)),   # grouped 19-digit card
])
def test_card_evasions_detected(text):
    assert "CREDIT_CARD" in types(text)


@pytest.mark.parametrize("sep", ["	", "/", "_", "‐", "‑", "‒", "–", "—", "―"])
def test_card_extra_separators(sep):
    text = "kart " + sep.join(CARD_PARTS)
    res = analyze_prompt(text)
    assert [v["type"] for v in res["violations"]] == ["CREDIT_CARD"]
    assert res["redacted_prompt"] == "kart [GİZLİ_KART]"


def test_card_comma_is_not_a_separator():
    assert types("değerler 4532,0151,1283,0366") == []


def test_card_inside_prefix_number_redacts_only_card():
    res = analyze_prompt("2024 4111 1111 1111 1111")
    assert res["redacted_prompt"] == "2024 [GİZLİ_KART]"


def test_card_split_by_newline_leaves_no_tail():
    res = analyze_prompt("kart:\n45320151\n12830366\nbitti")
    assert res["redacted_prompt"] == "kart:\n[GİZLİ_KART]\nbitti"


def test_cards_on_separate_lines_are_both_found():
    other = luhn_complete("540123456789012")
    res = analyze_prompt(f"{CARD}\n{other}")
    assert [v["type"] for v in res["violations"]] == ["CREDIT_CARD", "CREDIT_CARD"]
    assert res["redacted_prompt"] == "[GİZLİ_KART]\n[GİZLİ_KART]"


@pytest.mark.parametrize("text", [
    "Sipariş no: 2024120112345",
    "Fatura No: 2024001234567895",
    "Log 20241201123045",
    "Unix ms: 1700000000000",
    "Sipariş takip ID: 1234567890123456",
    "Kart no 4532015112830367 geçersiz",             # fails Luhn: no sub-window rescue
    "Kredi kartı 4532 0151 1283 0367",
    "Referans " + luhn_complete("123456789012345"),   # Luhn ok, no brand prefix
    "Barkod " + luhn_complete("700012345678901"),
    "Referans 1234 5678 9012 3452",
])
def test_card_negatives(text):
    assert types(text) == []


def test_card_confidence_context_vs_plain():
    ctx = analyze_prompt(f"kart numaram {CARD}")
    plain = analyze_prompt(f"ref {CARD} ok")
    assert ctx["violations"][0]["confidence"] == "HIGH" and ctx["violations"][0]["context_keywords"]
    assert plain["violations"][0]["confidence"] == "MEDIUM"
    assert plain["blocked"] is True  # MEDIUM still blocks (contract)


# ------------------------------------------------------------------ API keys
KEYS = {
    "aws_akia": "AKIAIOSFODNN7EXAMPLE",
    "aws_asia": "ASIA" + "IOSFODNN7EXAMPLE",
    "openai_proj": "sk-proj-" + RS + "-EXAMPLE_" + RS,
    "openai_svcacct": "sk-svcacct-" + RS + RS,
    "openai_admin": "sk-admin-" + RS + RS,
    "openai_legacy": "sk-" + (RS + RS)[:48],
    "anthropic": "sk-ant-api03-" + RS + "-" + RS + "EXAMPLE",
    "github_36": "ghp_" + (RS + RS)[:36],
    "github_40plus": "ghp_" + (RS + RS)[:44],
    "github_oauth": "gho_" + (RS + RS)[:36],
    "github_pat": "github_pat_" + RS + "_" + RS + "EXAMPLE",
    "google": "AIza" + (RS + "EXAMPLE-_")[:35],
    "slack": "xoxb-123456789012-123456789012-" + RS[:24],
    "stripe": "sk_live_" + RS[:24],
    "stripe_restricted": "rk_live_" + RS[:24],
}


@pytest.mark.parametrize("name", KEYS)
def test_api_key_patterns(name):
    key = KEYS[name]
    res = analyze_prompt(f"cfg: {key}.")
    assert [v["type"] for v in res["violations"]] == ["API_KEY"]
    assert res["redacted_prompt"] == "cfg: [GİZLİ_ANAHTAR]."  # whole key, nothing leaks


def test_api_key_with_zero_width_char_leaks_no_tail():
    key = KEYS["github_36"]
    res = analyze_prompt(f"{key[:10]}​{key[10:]}")
    assert res["redacted_prompt"] == "[GİZLİ_ANAHTAR]"


def test_aws_secret_requires_context():
    secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
    assert len(secret) == 40
    res = analyze_prompt(f"aws_secret_access_key = {secret}")
    assert res["redacted_prompt"] == "aws_secret_access_key = [GİZLİ_ANAHTAR]"
    assert types(f"hash {secret}") == []


@pytest.mark.parametrize("text", [
    "sk-learn kütüphanesi", "task-management-system-with-a-long-name-here", "sk-5f4dcc3b5aa765d61d8327deb882cf99",
    "sk-" + "a" * 40,                  # legacy keys are exactly 48 chars
    "AKIA short", "AIzaShort", "AIza" + "a" * 34, "ghp_" + "a" * 20, "xoxb-short", "sk_live_short",
    "x" * 20 + "sk-proj-" + "a" * 30,  # glued to a token: left boundary
])
def test_api_key_negatives(text):
    assert types(text) == []


@pytest.mark.parametrize("text,secret", [
    ("AKIAIOSFODNN7EXAMPLE_prod", "AKIAIOSFODNN7EXAMPLE_prod"),
    ("key:AKIAIOSFODNN7EXAMPLEabc", "AKIAIOSFODNN7EXAMPLEabc"),
    ("ghp_" + "a1B2c3D4" * 4 + "wxyz-old", "ghp_" + "a1B2c3D4" * 4 + "wxyz-old"),
    ("prodAKIAIOSFODNN7EXAMPLE", "prodAKIAIOSFODNN7EXAMPLE"),   # glued on the left: no leak either
    ("old_ghp_" + "a1B2c3D4" * 4 + "wxyz", "old_ghp_" + "a1B2c3D4" * 4 + "wxyz"),
])
def test_api_key_glued_text_is_redacted_with_key(text, secret):
    res = analyze_prompt(text)
    assert res["blocked"] is True and [v["type"] for v in res["violations"]] == ["API_KEY"]
    assert res["redacted_prompt"] == text.replace(secret, "[GİZLİ_ANAHTAR]")
    assert not any(ch in res["redacted_prompt"] for ch in ("AKIA", "ghp_", "prod", "abc", "old"))


# ------------------------------------------------------------------ PRIVATE_KEY / JWT / IBAN
@pytest.mark.parametrize("label", ["RSA ", "EC ", "OPENSSH ", "", "ENCRYPTED "])
def test_pem_block(label):
    body = "\n".join([RS * 3, RS * 3, RS[:10] + "=="])
    pem = f"-----BEGIN {label}PRIVATE KEY-----\n{body}\n-----END {label}PRIVATE KEY-----"
    res = analyze_prompt(f"önce\n{pem}\nsonra")
    assert [v["type"] for v in res["violations"]] == ["PRIVATE_KEY"]
    assert res["redacted_prompt"] == "önce\n[GİZLİ_ÖZEL_ANAHTAR]\nsonra"
    assert res["violations"][0]["confidence"] == "HIGH"


def test_pem_without_end_marker_redacts_following_base64_lines():
    pem = f"-----BEGIN RSA PRIVATE KEY-----\n{RS * 3}\n{RS * 3}\nbu bir açıklama"
    res = analyze_prompt(pem)
    assert res["redacted_prompt"] == "[GİZLİ_ÖZEL_ANAHTAR]\nbu bir açıklama"


@pytest.mark.parametrize("text", [
    "-----BEGIN CERTIFICATE-----\nMIIB" + RS + "\n-----END CERTIFICATE-----",
    "-----BEGIN PUBLIC KEY-----\nMIIB" + RS + "\n-----END PUBLIC KEY-----",
])
def test_pem_non_private_is_ignored(text):
    assert types(text) == []


JWT = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IlRlc3QifQ.c2lnbmF0dXJlLUVYQU1QTEU"


def test_jwt():
    res = analyze_prompt(f"Authorization: Bearer {JWT}")
    assert [v["type"] for v in res["violations"]] == ["JWT"]
    assert res["redacted_prompt"] == "Authorization: Bearer [GİZLİ_JWT]"
    assert types("eyJhbGciOiJIUzI1NiJ9 tek parça") == []
    assert types("eyJabc.def.ghi") == []


IBAN = iban_tr("0006100519786457841326")


@pytest.mark.parametrize("text", [
    f"IBAN: {IBAN}",
    "IBAN: " + " ".join([IBAN[:4], IBAN[4:8], IBAN[8:12], IBAN[12:16], IBAN[16:20], IBAN[20:24], IBAN[24:]]),
    f"iban {IBAN.lower()}",
    "IBAN: " + "-".join([IBAN[:4], IBAN[4:8], IBAN[8:12], IBAN[12:16], IBAN[16:20], IBAN[20:24], IBAN[24:]]),
    "IBAN: TR33-0006-1005-1978-6457-8413-26",
    f"IBAN: {IBAN[:2]}​{IBAN[2:]}",
    f"IBAN: {to_digits(IBAN, 0xFF10)}",
])
def test_iban_valid(text):
    res = analyze_prompt(text)
    assert [v["type"] for v in res["violations"]] == ["IBAN"]
    assert res["redacted_prompt"].endswith("[GİZLİ_IBAN]")


@pytest.mark.parametrize("text", [
    "IBAN TR" + "00" + "0006100519786457841327",     # mod-97 fails
    "IBAN: TR33 0006 1005 1978 6457 8413",            # too short
    "DE89 3704 0044 0532 0130 00",                    # not TR
    "XTR" + IBAN[2:],                    # glued to letters
])
def test_iban_negatives(text):
    assert "IBAN" not in types(text)


def test_iban_wins_over_inner_digit_matches():
    res = analyze_prompt(f"IBAN {IBAN} sahibi {TCKN}")
    assert [v["type"] for v in res["violations"]] == ["IBAN", "TCKN"]
    assert res["redacted_prompt"] == "IBAN [GİZLİ_IBAN] sahibi [GİZLİ_TCKN]"


# ------------------------------------------------------------------ contract + dataset regression
def test_contract_shape_and_site_is_ignored():
    a = analyze_prompt(f"TCKN {TCKN}", "chat.openai.com")
    b = analyze_prompt(f"TCKN {TCKN}")
    assert a == b
    assert set(a) == {"blocked", "risk_score", "violations", "redacted_prompt"}
    assert set(a["violations"][0]) == {"type", "value_masked", "confidence", "context_keywords"}
    assert analyze_prompt("") == {"blocked": False, "risk_score": 0.0, "violations": [], "redacted_prompt": None}


def test_risk_score_rises_with_violations():
    assert analyze_prompt(TCKN)["risk_score"] == 0.85
    assert analyze_prompt(f"{TCKN} {CARD} {IBAN}")["risk_score"] == 0.95  # one HIGH + 2 extra violations


def test_eval_dataset_row_accuracy():
    path = BACKEND_DIR.parent / "eval" / "dataset.jsonl"
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    bad = [r["id"] for r in rows if set(types(r["text"])) != set(r["expected"])]
    assert len(bad) / len(rows) <= 0.05, f"mismatched rows: {bad}"


def test_repeated_pem_begin_is_linear():
    import time
    for text in ["-----BEGIN PRIVATE KEY-----\n" * 4000, "-----BEGIN PRIVATE KEY----- " * 3600]:
        t = time.perf_counter()
        res = analyze_prompt(text)
        # Linear scan takes ~0.07 s locally; the old quadratic one took 1.6 s. 1 s leaves room for slow CI runners.
        assert time.perf_counter() - t < 1.0 and res["blocked"] is True


@pytest.mark.parametrize("text", ["4 " * 50000, "4" * 100000, "4532015112830366 " * 6000])
def test_card_worst_cases_stay_fast(text):
    import time
    t = time.perf_counter()
    analyze_prompt(text)
    # The bound that matters is the extension's 5 s request timeout (a slower answer fails closed).
    # Locally ~1.6 s; CI runners are slower, so assert a 4 s budget, still under that timeout.
    assert time.perf_counter() - t < 4


# ------------------------------------------------------------------ TCKN / IBAN separator parity with cards
@pytest.mark.parametrize("text", [
    "TC: 100000001\n46", "TC: 1000000\n0146", "TC: 100 \n 000 001 46",
    "TCKN: 100–000–001–46",
    "TCKN: 100/000/001/46", "TCKN: 100_000_001_46",
])
def test_tckn_card_style_separators(text):
    res = analyze_prompt(text)
    assert [v["type"] for v in res["violations"]] == ["TCKN"]
    assert res["redacted_prompt"].startswith("TC") and res["redacted_prompt"].endswith("[GİZLİ_TCKN]")
    assert not any(c.isdigit() for c in res["redacted_prompt"])


@pytest.mark.parametrize("text", ["TCKN: 100\t000\t001\t46", "TCKN: 100  000  001  46"])
def test_tckn_tab_and_double_space_are_not_detected(text):
    # Known, accepted miss (deliberate-evasion form): the trade-off for not flagging spreadsheets.
    assert "TCKN" not in types(text)


def test_tckn_mask_shows_only_last_two_digits():
    import re
    for text in [f"TCKN {TCKN}", "TCKN 10000000214", "TC: 100000001\n46"]:
        assert re.fullmatch(r"\*{9}\d{2}", analyze_prompt(text)["violations"][0]["value_masked"])


def test_tckn_two_line_breaks_are_not_joined():
    assert types("TC: 100000001\n\n46") == []


_IBAN_GROUPS = [IBAN[:4], IBAN[4:8], IBAN[8:12], IBAN[12:16], IBAN[16:20], IBAN[20:24], IBAN[24:]]


@pytest.mark.parametrize("text", [
    "IBAN: TR 33 0006 1005 1978 6457 8413 26",
    "IBAN: " + "\n".join(_IBAN_GROUPS[:3]) + "\n" + " ".join(_IBAN_GROUPS[3:]),
    "IBAN: " + "  ".join(_IBAN_GROUPS),
    "IBAN: " + ".".join(_IBAN_GROUPS),
    "IBAN: " + "\t".join(_IBAN_GROUPS),
    "IBAN: " + "/".join(_IBAN_GROUPS),
    "IBAN: " + "_".join(_IBAN_GROUPS),
    "IBAN: " + "–".join(_IBAN_GROUPS),
    f"IBAN: {IBAN[:4]} \n {IBAN[4:]}",
])
def test_iban_card_style_separators(text):
    res = analyze_prompt(text)
    assert [v["type"] for v in res["violations"]] == ["IBAN"]
    assert res["redacted_prompt"] == "IBAN: [GİZLİ_IBAN]"


@pytest.mark.parametrize("text", ["1 " * 50000, "TR" + "1 " * 50000, "1\n" * 50000, "TR" + "1\n" * 50000])
def test_tckn_iban_worst_cases_stay_fast(text):
    import time
    t = time.perf_counter()
    analyze_prompt(text)
    assert time.perf_counter() - t < 4


# A TCKN broken across a line break must stand alone: joining neighbouring rows of a numeric list
# produced checksum-valid numbers in 40-48% of random 20-row phone lists.
def test_phone_list_has_no_tckn():
    import random
    rnd = random.Random(7)
    rows = ["0%d%d%d %d%d%d %d%d %d%d" % tuple([rnd.randint(1, 9)] * 3 + [rnd.randint(0, 9) for _ in range(7)])
            for _ in range(20)]
    assert "TCKN" not in types("\n".join(rows))


def test_checksum_valid_join_across_list_lines_is_not_a_tckn():
    # "10000" + "000146" is a valid TCKN, but here it only joins two rows of a longer list
    assert "TCKN" not in types("48213\n10000\n000146\n77520\n31904")
    assert types("48213 \n10000\n000146") == []


def test_numeric_tsv_with_checksum_valid_tab_join_has_no_tckn():
    # The TCKN checksum passes ~1 in 100 random numbers, so a wide gap (tab, double space) would
    # block pasted spreadsheets. "1000<TAB>0000146" is a valid TCKN, but here it is just two cells.
    assert "TCKN" not in types("52\t1000\t0000146\t8\n31\t7\t44\t90\n6\t255\t1\t4021")
