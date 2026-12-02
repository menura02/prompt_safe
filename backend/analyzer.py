"""
PromptSafe - DLP detection engine (backend/analyzer.py)

Pipeline:  normalize -> detect on normalized text -> resolve overlaps -> redact the ORIGINAL text.

1. normalize(): NFKC, drop Unicode format chars (zero-width, soft hyphen...), map any Unicode
   decimal digit to ASCII. Every normalized char keeps the index of the original char it came
   from, so a match found on normalized text can be cut out of the original prompt exactly.
2. Detectors (each returns Match objects in normalized coordinates):
   TCKN (checksum), payment cards (Luhn + brand prefix), IBAN (mod-97), and one PATTERNS
   table for API keys, JWTs and PEM private keys.
3. merge_spans(): overlapping matches are merged into one span covering all of them, so no part of
   a secret stays visible. Partially overlapping findings all stay in `violations`; a match fully
   inside another one is not reported separately.
4. Public contract: analyze_prompt(prompt, site=None) -> dict (see its docstring).
"""

import re
import unicodedata
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple


@dataclass
class Match:
    start: int  # normalized-text coordinates until analyze_prompt maps them back
    end: int
    type: str
    placeholder: str
    masked: str
    confidence: str = "HIGH"
    keywords: List[str] = field(default_factory=list)


# --------------------------------------------------------------------------- normalization
def normalize(text: str) -> Tuple[str, List[int]]:
    """Return (normalized_text, index_map) where index_map[i] is the original index of norm char i."""
    out: List[str] = []
    index_map: List[int] = []
    for i, ch in enumerate(text):
        for c in unicodedata.normalize("NFKC", ch):
            cat = unicodedata.category(c)
            if cat == "Cf":
                continue
            if cat == "Nd":
                c = str(unicodedata.decimal(c))
            out.append(c)
            index_map.append(i)
    return "".join(out), index_map


# --------------------------------------------------------------------------- shared digit-group separators
# Cards and IBAN join digits with a short _SEP run, optionally one line break (with its own _SEP run)
# in the middle. Every gap is bounded (<= 8 chars) and never contains a digit.
# TCKN uses the narrow _SEP1 (one char, no tab, no double space): its checksum passes ~1 in 100 random
# numbers, so a wide gap would flag pasted spreadsheets (TSV, double-space tables). Known, accepted miss.
_SEP = r"[ .\-_/\t\u2010-\u2015]{0,3}"  # space . - _ / tab, hyphen/dash variants (no comma: number lists)
_SEP1 = r"[ .\-_/\u2010-\u2015]?"
_GAP_ML = rf"{_SEP}(?:\r?\n{_SEP})?"


def _digits_re(n: int, sep: str = _SEP) -> str:
    r"""Pattern part for n more digits, each preceded by a gap (the first digit is written separately).

    Example: _digits_re(2) matches " 4\n 6" after a first digit (a space, a line break, a space)."""
    gap = rf"{sep}(?:\r?\n{sep})?"
    return rf"(?:{gap}[0-9]){{{n}}}"


# --------------------------------------------------------------------------- TCKN
# Overlapping candidates are tried too (zero-width lookahead scan).
_TCKN_RE = re.compile(rf"(?<![0-9])(?=([1-9]{_digits_re(10, _SEP1)})(?![0-9]))")


def tckn_checksum_ok(d: str) -> bool:
    """Official TCKN rules: d10 = (7*odd - even) % 10 and d11 = sum(d1..d10) % 10."""
    if len(d) != 11 or not d.isdigit() or d[0] == "0":
        return False
    n = [int(c) for c in d]
    return (sum(n[0:9:2]) * 7 - sum(n[1:8:2])) % 10 == n[9] and sum(n[:10]) % 10 == n[10]


def find_tckn(text: str) -> List[Match]:
    found = []
    runs = None
    for m in _TCKN_RE.finditer(text):
        raw = m.group(1)
        if "\n" in raw:  # a TCKN broken across lines must be a whole digit run, else list rows would fuse
            runs = runs if runs is not None else {r.span() for r in _CARD_RUN_ML_RE.finditer(text)}
            if m.span(1) not in runs:
                continue
        digits = re.sub(r"\D", "", raw)
        if tckn_checksum_ok(digits):
            found.append(Match(m.start(1), m.end(1), "TCKN", "[GİZLİ_TCKN]", f"{'*' * 9}{digits[9:]}"))
    return found


# --------------------------------------------------------------------------- payment cards
# A run of digits joined by short separators; the _ML variant also allows one line break.
_CARD_RUN_RE = re.compile(rf"[0-9](?:{_SEP}[0-9])*")
_CARD_RUN_ML_RE = re.compile(rf"[0-9](?:{_GAP_ML}[0-9])*")
_CARD_CONTEXT = ["kart", "card", "visa", "master", "amex", "cvv", "cvc",
                 "expiry", "son kullanma", "kredi", "banka", "numaram", "hesap"]


def luhn_ok(digits: str) -> bool:
    """Standard Luhn (mod 10) check; all-zero strings are rejected."""
    if set(digits) == {"0"}:
        return False
    total = 0
    for i, ch in enumerate(reversed(digits)):
        n = int(ch) * (2 if i % 2 else 1)
        total += n - 9 if n > 9 else n
    return total % 10 == 0


def brand_ok(d: str) -> bool:
    """Known brand prefix AND a length that brand actually issues (keeps random sub-windows out).
    Visa 4 (13/16/19); MC 51-55, 2221-2720 (16); Amex 34/37 (15); Discover 6011, 65, 644-649, JCB 3528-3589,
    UnionPay 62 (16-19); Troy 9792 (16)."""
    n, p2, p3, p4 = len(d), int(d[:2]), int(d[:3]), int(d[:4])
    if d[0] == "4":
        return n in (13, 16, 19)
    if 51 <= p2 <= 55 or 2221 <= p4 <= 2720 or p4 == 9792:
        return n == 16
    if p2 in (34, 37):
        return n == 15
    return 16 <= n <= 19 and (p4 == 6011 or p2 in (65, 62) or 644 <= p3 <= 649 or 3528 <= p4 <= 3589)


def _card_windows(positions: List[int], digits: str) -> List[Tuple[int, int]]:
    """Valid 13-19 digit card windows of one digit run, longest first, non-overlapping.

    How it works: (1) list candidate windows [s, e) over the run's digits; a window must start and
    end at a separator boundary (a lone 13-19 digit number is judged as a whole), except runs of
    20-40 digits, which may be cut anywhere (e.g. glued "2024" + card). (2) keep a window only if
    brand_ok (cheap prefix+length test) and then luhn_ok. (3) greedily take longest, leftmost first.
    """
    n = len(digits)
    if 19 < n <= 40:
        pairs = [(s, s + w) for s in range(n) if digits[s] in "234569" for w in range(13, 20) if s + w <= n]
    else:
        cuts = [0] + [k for k in range(1, n) if positions[k] - positions[k - 1] > 1] + [n]
        pairs = []
        for i, s in enumerate(cuts):
            if s == n or digits[s] not in "234569":  # no card brand starts with another digit
                continue
            j = i + 1
            while j < len(cuts) and cuts[j] - s <= 19:
                if cuts[j] - s >= 13:
                    pairs.append((s, cuts[j]))
                j += 1
    valid = [(s, e) for s, e in pairs if brand_ok(digits[s:e]) and luhn_ok(digits[s:e])]
    chosen: List[Tuple[int, int]] = []
    used = [False] * n
    for s, e in sorted(valid, key=lambda w: (w[0] - w[1], w[0])):  # longest, then leftmost
        if not any(used[s:e]):
            used[s:e] = [True] * (e - s)
            chosen.append((s, e))
    return sorted(chosen)


def _mask_card(d: str) -> str:
    stars = {16: "**** ****", 15: "******"}.get(len(d), "****")
    return f"{d[:4]} {stars} {d[-4:]}"


def _scan_cards(text: str, run_re: "re.Pattern[str]") -> List[Match]:
    found = []
    for run in run_re.finditer(text):
        positions = [run.start() + i for i, c in enumerate(run.group()) if c.isdigit()]
        digits = "".join(text[p] for p in positions)
        for s, e in _card_windows(positions, digits):
            start, end = positions[s], positions[e - 1] + 1
            window = text[max(0, start - 50):end + 50].replace("İ", "i").replace("I", "ı").lower()
            kws = [k for k in _CARD_CONTEXT if k in window]
            found.append(Match(start, end, "CREDIT_CARD", "[GİZLİ_KART]", _mask_card(digits[s:e]),
                               "HIGH" if kws else "MEDIUM", kws))
    return found


def find_cards(text: str) -> List[Match]:
    """Pass 1 looks inside single lines. Pass 2 also lets a card continue across one line break, but
    only keeps matches that cross a break and touch no pass-1 match (so lists of cards don't merge)."""
    found = _scan_cards(text, _CARD_RUN_RE)
    for m in _scan_cards(text, _CARD_RUN_ML_RE):
        if "\n" in text[m.start:m.end] and not any(m.start < f.end and f.start < m.end for f in found):
            found.append(m)
    return found


# --------------------------------------------------------------------------- IBAN (TR)
# "TR" + 24 digits (2 check + 22 BBAN); same gap rules as cards, also between "TR" and the digits.
_IBAN_RE = re.compile(rf"(?<![A-Za-z0-9])[Tt][Rr]{_digits_re(24)}(?![0-9])")


def iban_mod97_ok(iban: str) -> bool:
    """ISO 13616: move the first 4 chars to the end, letters -> numbers (A=10..Z=35), value % 97 == 1."""
    moved = iban[4:] + iban[:4]
    return int("".join(str(int(c, 36)) for c in moved)) % 97 == 1


def find_ibans(text: str) -> List[Match]:
    found = []
    for m in _IBAN_RE.finditer(text):
        iban = re.sub(r"[^0-9A-Za-z]", "", m.group()).upper()
        if iban_mod97_ok(iban):
            found.append(Match(m.start(), m.end(), "IBAN", "[GİZLİ_IBAN]", f"{iban[:4]}****{iban[-2:]}"))
    return found


# --------------------------------------------------------------------------- API keys, JWT, PEM
# Glued text must never hide a key: the match swallows adjacent token chars ('_' and '-' included), so
# "AKIA..._prod" or "prodAKIA..." is redacted whole. Only "sk-" keys keep a strict left boundary
# (too common inside words: "task-...").
_L = r"(?<![A-Za-z0-9_-])"
_T = r"[A-Za-z0-9_-]*"
_G = _L + _T + "?"  # lazy: runs once per token, tries the key prefix at each position inside it

# (violation type, regex, placeholder). If a pattern has a capture group only that group is redacted.
PATTERNS: List[Tuple[str, "re.Pattern[str]", str]] = [
    (t, re.compile(rx), ph) for t, rx, ph in [
        # AWS access key id; secret key only next to its well-known name (40 chars alone is too ambiguous)
        ("API_KEY", _G + r"(?:AKIA|ASIA)[0-9A-Z]{16}" + _T, "[GİZLİ_ANAHTAR]"),
        ("API_KEY", r"(?i:aws_secret_access_key)\s*[=:]\s*[\"']?(?<![A-Za-z0-9/+=])([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])", "[GİZLİ_ANAHTAR]"),
        # OpenAI (project / service-account / admin, legacy 48-char) and Anthropic
        ("API_KEY", _L + r"sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}" + _T, "[GİZLİ_ANAHTAR]"),
        ("API_KEY", _L + r"sk-[A-Za-z0-9]{48}" + _T, "[GİZLİ_ANAHTAR]"),
        ("API_KEY", _L + r"sk-ant-[a-z0-9]+-[A-Za-z0-9_-]{20,}" + _T, "[GİZLİ_ANAHTAR]"),
        # GitHub, Google, Slack, Stripe
        ("API_KEY", _G + r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}" + _T, "[GİZLİ_ANAHTAR]"),
        ("API_KEY", _G + r"github_pat_[A-Za-z0-9_]{40,}" + _T, "[GİZLİ_ANAHTAR]"),
        ("API_KEY", _G + r"AIza[0-9A-Za-z_-]{35}" + _T, "[GİZLİ_ANAHTAR]"),
        ("API_KEY", _G + r"xox[baprs]-[A-Za-z0-9-]{10,}" + _T, "[GİZLİ_ANAHTAR]"),
        ("API_KEY", _G + r"(?:sk|rk)_live_[A-Za-z0-9]{20,}" + _T, "[GİZLİ_ANAHTAR]"),
        # JWT: header.payload.signature, both JSON parts start with "eyJ" ('{"')
        ("JWT", _L + r"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", "[GİZLİ_JWT]"),
    ]
]


def _mask_secret(kind: str, raw: str) -> str:
    if kind == "PRIVATE_KEY":
        return "-----BEGIN PRIVATE KEY----- ****"
    return f"{raw[:4]}****{raw[-4:]}" if len(raw) > 8 else "****"


_PEM_BEGIN_RE = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
_PEM_END_RE = re.compile(r"-----END [A-Z ]*PRIVATE KEY-----")
# END missing: base64 chunks after BEGIN. A chunk may follow a real or literal-backslash "\n" line break,
# spaces or tabs (indent, blank lines, space-separated). The match is linear because every separator starts
# with a character a chunk cannot contain (newline, backslash, space, tab), so each chunk boundary has
# exactly one possible place and the regex never has to retry a different split.
_PEM_BODY_RE = re.compile(r"(?:(?:\r?\n|(?:\\r)?\\n|[ \t])+[A-Za-z0-9+/]{8,}={0,2})*")


def find_pem(text: str) -> List[Match]:
    """BEGIN..first END as one block, else BEGIN plus its base64 lines. The END position is cached and
    only re-searched once passed, so repeated BEGIN lines cost O(n) in total, not O(n^2)."""
    found, end_m, last_end = [], None, 0
    for b in _PEM_BEGIN_RE.finditer(text):
        if b.start() < last_end:
            continue
        if end_m is not False and (end_m is None or end_m.start() < b.end()):
            end_m = _PEM_END_RE.search(text, b.end()) or False
        end = end_m.end() if end_m else _PEM_BODY_RE.match(text, b.end()).end()
        last_end = end
        found.append(Match(b.start(), end, "PRIVATE_KEY", "[GİZLİ_ÖZEL_ANAHTAR]", _mask_secret("PRIVATE_KEY", "")))
    return found


def find_secrets(text: str) -> List[Match]:
    found = find_pem(text)
    for kind, rx, placeholder in PATTERNS:
        for m in rx.finditer(text):
            g = 1 if rx.groups else 0
            found.append(Match(m.start(g), m.end(g), kind, placeholder, _mask_secret(kind, m.group(g))))
    return found


# --------------------------------------------------------------------------- orchestration
def merge_spans(matches: List[Match]) -> Tuple[List[Match], List[List[Any]]]:
    """Return (findings, spans). Matches are sorted by start, longest first. A match that overlaps the last
    span extends it; a match fully inside it (e.g. a card-like digit run inside an API key) is not a separate
    finding. A merged span keeps the first match's placeholder."""
    findings: List[Match] = []
    spans: List[List[Any]] = []  # [start, end, placeholder]
    for m in sorted(matches, key=lambda x: (x.start, -x.end)):
        if spans and m.end <= spans[-1][1]:
            continue
        findings.append(m)
        if spans and m.start < spans[-1][1]:
            spans[-1][1] = m.end  # partial overlap: extend the last span
        else:
            spans.append([m.start, m.end, m.placeholder])
    return findings, spans


def analyze_prompt(prompt: str, site: Optional[str] = None) -> Dict[str, Any]:
    """
    Scan a prompt for TCKN, CREDIT_CARD, IBAN, PRIVATE_KEY, JWT and API_KEY.

    Returns {"blocked", "risk_score", "violations": [{"type", "value_masked", "confidence",
    "context_keywords"}], "redacted_prompt"}; redacted_prompt is None when nothing was found.
    Any finding (HIGH or MEDIUM) blocks. `site` is accepted for API compatibility but unused.
    """
    clean = {"blocked": False, "risk_score": 0.0, "violations": [], "redacted_prompt": None}
    if not prompt or not prompt.strip():
        return clean

    text, index_map = normalize(prompt)
    matches, spans = merge_spans(find_tckn(text) + find_cards(text) + find_ibans(text) + find_secrets(text))
    if not matches:
        return clean

    # Redact on the ORIGINAL prompt: map normalized spans back through index_map.
    parts, pos = [], 0
    for a, b, placeholder in spans:
        start, end = index_map[a], index_map[b - 1] + 1
        parts += [prompt[pos:start], placeholder]
        pos = end
    parts.append(prompt[pos:])

    violations = [{"type": m.type, "value_masked": m.masked, "confidence": m.confidence,
                   "context_keywords": m.keywords} for m in matches]
    base = 0.85 if any(m.confidence == "HIGH" for m in matches) else 0.65
    return {"blocked": True,
            "risk_score": round(min(1.0, base + 0.05 * (len(matches) - 1)), 2),
            "violations": violations,
            "redacted_prompt": "".join(parts)}
