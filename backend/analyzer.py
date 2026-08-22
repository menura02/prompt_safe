"""
GenAI Prompt Guard - DLP Detection Engine
Module: backend/analyzer.py

Detects Turkish National ID Numbers (TCKN), Payment Cards (with Luhn validation & context proximity scoring),
and Cloud / AI API keys (OpenAI, AWS, GitHub, Google). Performs greedy span de-confliction and prompt redaction.
"""

import re
from dataclasses import dataclass, field
from typing import List, Optional, Dict, Any


@dataclass
class MatchSpan:
    start: int
    end: int
    raw_value: str
    violation_type: str
    placeholder: str
    value_masked: str
    confidence: str
    context_keywords: List[str] = field(default_factory=list)


class TCKNDetector:
    """
    Turkish National Identity Number (TCKN) Detector.
    Regex checks for 11-digit numbers starting with non-zero digit.
    Applies official mod 10 & mod 11 algorithmic checksums.
    """
    REGEX = re.compile(r'\b[1-9]\d{10}\b')

    @staticmethod
    def validate_checksum(tckn: str) -> bool:
        """
        Validate 11-digit TCKN checksum algorithms:
        Rule 1: ((d1+d3+d5+d7+d9)*7 - (d2+d4+d6+d8)) % 10 == d10
        Rule 2: (sum(d1..d10)) % 10 == d11
        """
        if len(tckn) != 11 or not tckn.isdigit() or tckn[0] == '0':
            return False

        d = [int(c) for c in tckn]
        odd_sum = sum(d[0:9:2])   # d1, d3, d5, d7, d9 (indices 0, 2, 4, 6, 8)
        even_sum = sum(d[1:8:2])  # d2, d4, d6, d8 (indices 1, 3, 5, 7)

        c1 = ((odd_sum * 7) - even_sum) % 10
        c2 = sum(d[:10]) % 10

        return c1 == d[9] and c2 == d[10]

    @classmethod
    def mask_tckn(cls, tckn: str) -> str:
        """Mask TCKN showing first 3 and last 4 digits (e.g. 100***0146)."""
        return f"{tckn[:3]}***{tckn[7:]}"

    @classmethod
    def find_matches(cls, text: str) -> List[MatchSpan]:
        matches: List[MatchSpan] = []
        for m in cls.REGEX.finditer(text):
            raw = m.group()
            if cls.validate_checksum(raw):
                matches.append(
                    MatchSpan(
                        start=m.start(),
                        end=m.end(),
                        raw_value=raw,
                        violation_type="TCKN",
                        placeholder="[GİZLİ_TCKN]",
                        value_masked=cls.mask_tckn(raw),
                        confidence="HIGH",
                        context_keywords=[]
                    )
                )
        return matches


class CreditCardDetector:
    """
    Payment Card Detector.
    Matches 13-19 digit sequences (contiguous or separated by spaces/hyphens).
    Validates numbers via the Luhn (Mod 10) algorithm.
    Applies +/- 50 characters contextual keyword proximity scoring (HIGH vs MEDIUM confidence).
    """
    REGEX = re.compile(r'\b(?:\d[ -]*?){13,19}\b')
    
    CONTEXT_KEYWORDS = [
        "kart", "card", "visa", "master", "amex", "cvv", "cvc",
        "expiry", "son kullanma", "kredi", "banka", "numaram", "hesap"
    ]

    @staticmethod
    def validate_luhn(card_number: str) -> bool:
        """
        Validate card number using standard Luhn (Mod 10) algorithm.
        Rejects all-zeros or numbers outside 13-19 digit range.
        """
        digits = [int(c) for c in card_number if c.isdigit()]
        if len(digits) < 13 or len(digits) > 19:
            return False
        if all(d == 0 for d in digits):
            return False

        checksum = 0
        reverse_digits = digits[::-1]
        for i, digit in enumerate(reverse_digits):
            if i % 2 == 1:
                doubled = digit * 2
                if doubled > 9:
                    doubled -= 9
                checksum += doubled
            else:
                checksum += digit
        return checksum % 10 == 0

    @classmethod
    def check_context(cls, text: str, start: int, end: int) -> List[str]:
        """Check for contextual keywords within +/- 50 characters window."""
        window_start = max(0, start - 50)
        window_end = min(len(text), end + 50)
        window = text[window_start:window_end].replace("İ", "i").replace("I", "ı").lower()
        found = [kw for kw in cls.CONTEXT_KEYWORDS if kw in window]
        return found

    @classmethod
    def mask_card(cls, digits: str) -> str:
        """Mask credit card preserving first 4 and last 4 digits."""
        if len(digits) == 16:
            return f"{digits[:4]} **** **** {digits[-4:]}"
        elif len(digits) == 15:
            return f"{digits[:4]} ****** {digits[-4:]}"
        else:
            return f"{digits[:4]} **** {digits[-4:]}"

    @classmethod
    def find_matches(cls, text: str) -> List[MatchSpan]:
        matches: List[MatchSpan] = []
        for m in cls.REGEX.finditer(text):
            raw = m.group()
            digits = re.sub(r'\D', '', raw)
            if 13 <= len(digits) <= 19 and cls.validate_luhn(digits):
                keywords = cls.check_context(text, m.start(), m.end())
                confidence = "HIGH" if len(keywords) > 0 else "MEDIUM"
                matches.append(
                    MatchSpan(
                        start=m.start(),
                        end=m.end(),
                        raw_value=raw,
                        violation_type="CREDIT_CARD",
                        placeholder="[GİZLİ_KART]",
                        value_masked=cls.mask_card(digits),
                        confidence=confidence,
                        context_keywords=keywords
                    )
                )
        return matches


class APIKeyDetector:
    """
    Developer and Cloud API Key Detector.
    Identifies OpenAI, AWS Access/Secret, GitHub Token, and Google API Key patterns.
    """
    PATTERNS = [
        ("AWS_ACCESS_KEY", re.compile(r'\bAKIA[0-9A-Z]{16}\b')),
        ("OPENAI_KEY", re.compile(r'\bsk-proj-[A-Za-z0-9_-]{40,}\b|\bsk-[A-Za-z0-9]{32,}\b')),
        ("GITHUB_TOKEN", re.compile(r'\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b')),
        ("GOOGLE_API_KEY", re.compile(r'\bAIza[0-9A-Za-z\-_]{35}')),
    ]

    @classmethod
    def mask_key(cls, key: str) -> str:
        """Mask key preserving first 4 and last 4 characters."""
        if len(key) > 8:
            return f"{key[:4]}****{key[-4:]}"
        return "****"

    @classmethod
    def find_matches(cls, text: str) -> List[MatchSpan]:
        matches: List[MatchSpan] = []
        for key_type, pattern in cls.PATTERNS:
            for m in pattern.finditer(text):
                raw = m.group()
                matches.append(
                    MatchSpan(
                        start=m.start(),
                        end=m.end(),
                        raw_value=raw,
                        violation_type="API_KEY",
                        placeholder="[GİZLİ_ANAHTAR]",
                        value_masked=cls.mask_key(raw),
                        confidence="HIGH",
                        context_keywords=[]
                    )
                )
        return matches


class RedactionEngine:
    """
    De-conflicts overlapping detection match spans and constructs sanitized prompt text.
    """
    @staticmethod
    def deconflict_and_redact(prompt: str, matches: List[MatchSpan]) -> tuple[str, List[MatchSpan]]:
        if not matches:
            return prompt, []

        # Sort by start ascending, then by length descending (-end)
        sorted_matches = sorted(matches, key=lambda x: (x.start, -x.end))
        
        non_overlapping: List[MatchSpan] = []
        last_end = 0
        for m in sorted_matches:
            if m.start >= last_end:
                non_overlapping.append(m)
                last_end = m.end

        # Assemble redacted prompt string
        redacted_parts: List[str] = []
        last_idx = 0
        for m in non_overlapping:
            redacted_parts.append(prompt[last_idx:m.start])
            redacted_parts.append(m.placeholder)
            last_idx = m.end
        redacted_parts.append(prompt[last_idx:])
        
        return "".join(redacted_parts), non_overlapping


class PromptAnalyzer:
    """
    Core DLP Analysis Orchestrator.
    Executes detectors, resolves overlaps, redacts sensitive text, and computes overall risk score.
    """
    @classmethod
    def analyze(cls, prompt: str, site: Optional[str] = None) -> Dict[str, Any]:
        if not prompt or not prompt.strip():
            return {
                "blocked": False,
                "risk_score": 0.0,
                "violations": [],
                "redacted_prompt": None
            }

        all_matches: List[MatchSpan] = []
        all_matches.extend(TCKNDetector.find_matches(prompt))
        all_matches.extend(CreditCardDetector.find_matches(prompt))
        all_matches.extend(APIKeyDetector.find_matches(prompt))

        if not all_matches:
            return {
                "blocked": False,
                "risk_score": 0.0,
                "violations": [],
                "redacted_prompt": None
            }

        # Redact and de-conflict
        redacted_prompt, active_matches = RedactionEngine.deconflict_and_redact(prompt, all_matches)

        # Build violations metadata list
        violations = [
            {
                "type": m.violation_type,
                "value_masked": m.value_masked,
                "confidence": m.confidence,
                "context_keywords": m.context_keywords
            }
            for m in active_matches
        ]

        # Calculate risk score
        has_high = any(v["confidence"] == "HIGH" for v in violations)
        base_score = 0.85 if has_high else 0.65
        risk_score = round(min(1.0, base_score + 0.05 * (len(violations) - 1)), 2)

        return {
            "blocked": True,
            "risk_score": risk_score,
            "violations": violations,
            "redacted_prompt": redacted_prompt
        }


def analyze_prompt(prompt: str, site: Optional[str] = None) -> Dict[str, Any]:
    """Module-level convenience wrapper for PromptAnalyzer.analyze."""
    return PromptAnalyzer.analyze(prompt, site)
