"""
GenAI Prompt Guard - DLP Detection Engine Unit Tests
Covers all 12 core scenarios from implementation_plan.md §4.2 and edge cases.
"""

import sys
from pathlib import Path

# Add backend directory to sys.path for direct importing
BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import pytest
from analyzer import PromptAnalyzer, TCKNDetector, CreditCardDetector, APIKeyDetector


class TestTCKNDetection:
    """Test Suite for Turkish National Identity Number (TCKN) validation."""

    def test_valid_tckn_positive(self):
        """Scenario 1: Algorithmic valid TCKN 10000000146 detected with HIGH confidence."""
        res = PromptAnalyzer.analyze("Müşteri TCKN: 10000000146 kontrol et")
        assert res["blocked"] is True
        assert len(res["violations"]) == 1
        assert res["violations"][0]["type"] == "TCKN"
        assert res["violations"][0]["confidence"] == "HIGH"
        assert res["violations"][0]["value_masked"] == "100***0146"
        assert "[GİZLİ_TCKN]" in res["redacted_prompt"]
        assert "10000000146" not in res["redacted_prompt"]

    def test_valid_tckn_secondary(self):
        """Additional valid TCKN 10000000214 detected correctly."""
        res = PromptAnalyzer.analyze("TCKN: 10000000214")
        assert res["blocked"] is True
        assert res["violations"][0]["type"] == "TCKN"
        assert res["violations"][0]["value_masked"] == "100***0214"

    def test_invalid_tckn_rejection(self):
        """Scenario 2: Invalid 11 digits (checksum failure or 0 prefix) not flagged."""
        invalid_numbers = [
            "12345678900",  # Checksum 1 failure
            "10000000232",  # Checksum 1 failure
            "00000000000",  # Starts with 0
            "11111111111",  # Checksum 2 failure
        ]
        for invalid in invalid_numbers:
            res = PromptAnalyzer.analyze(f"Rastgele numara: {invalid}")
            assert res["blocked"] is False, f"False positive on {invalid}"
            assert len(res["violations"]) == 0
            assert res["redacted_prompt"] is None


class TestCreditCardDetection:
    """Test Suite for Payment Card validation via Luhn and Context Proximity."""

    def test_valid_credit_card_luhn(self):
        """Scenario 3: Valid 16-digit Visa, Mastercard, and 15-digit Amex detected."""
        valid_cards = [
            "4532015112830366",       # Visa 16-digit
            "5425233430109903",       # MasterCard 16-digit
            "374245455400126",        # Amex 15-digit
            "4532 0151 1283 0366",    # Spaced formatting
            "4532-0151-1283-0366",    # Hyphenated formatting
        ]
        for card in valid_cards:
            res = PromptAnalyzer.analyze(f"Ödeme kartı: {card}")
            assert res["blocked"] is True, f"Failed to detect valid card: {card}"
            assert any(v["type"] == "CREDIT_CARD" for v in res["violations"])
            assert "[GİZLİ_KART]" in res["redacted_prompt"]

    def test_invalid_credit_card_luhn(self):
        """Scenario 4: Random 16 digits and all zeros rejected by Luhn."""
        invalid_cards = [
            "1234567890123456",       # Invalid Luhn checksum
            "0000000000000000",       # All zeros
            "1111222233334445",       # Invalid checksum
        ]
        for invalid in invalid_cards:
            res = PromptAnalyzer.analyze(f"Sipariş takip ID: {invalid}")
            assert res["blocked"] is False, f"False positive on invalid card: {invalid}"
            assert len(res["violations"]) == 0

    def test_credit_card_context_high_confidence(self):
        """Scenario 5: Card with contextual keywords has HIGH confidence."""
        prompts = [
            "kart numaram 4532015112830366 son kullanma 12/28",
            "Lütfen şu visa card ile çek: 4532 0151 1283 0366",
            "Kredi kartı bilgim: 5425233430109903 CVV 123",
        ]
        for p in prompts:
            res = PromptAnalyzer.analyze(p)
            assert res["blocked"] is True
            card_violations = [v for v in res["violations"] if v["type"] == "CREDIT_CARD"]
            assert len(card_violations) > 0
            assert card_violations[0]["confidence"] == "HIGH"
            assert len(card_violations[0]["context_keywords"]) > 0

    def test_credit_card_context_medium_confidence(self):
        """Scenario 6: Card without contextual keywords has MEDIUM confidence."""
        res = PromptAnalyzer.analyze("ID 4532015112830366 ref")
        assert res["blocked"] is True
        card_violations = [v for v in res["violations"] if v["type"] == "CREDIT_CARD"]
        assert len(card_violations) == 1
        assert card_violations[0]["confidence"] == "MEDIUM"
        assert card_violations[0]["context_keywords"] == []


class TestAPIKeyDetection:
    """Test Suite for Developer and Cloud API Keys."""

    def test_openai_api_key(self):
        """Scenario 7: OpenAI API Key pattern detection."""
        key = "sk-proj-TESTxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
        res = PromptAnalyzer.analyze(f"OpenAI anahtarı: {key}")
        assert res["blocked"] is True
        assert res["violations"][0]["type"] == "API_KEY"
        assert res["violations"][0]["confidence"] == "HIGH"
        assert "[GİZLİ_ANAHTAR]" in res["redacted_prompt"]
        assert key not in res["redacted_prompt"]

    def test_aws_access_key(self):
        """Scenario 8: AWS Access Key pattern detection."""
        key = "AKIAIOSFODNN7EXAMPLE"
        res = PromptAnalyzer.analyze(f"AWS key: {key}")
        assert res["blocked"] is True
        assert res["violations"][0]["type"] == "API_KEY"
        assert "[GİZLİ_ANAHTAR]" in res["redacted_prompt"]
        assert key not in res["redacted_prompt"]

    def test_github_token(self):
        """Scenario 9: GitHub Token pattern detection."""
        token = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij"
        res = PromptAnalyzer.analyze(f"GitHub token: {token}")
        assert res["blocked"] is True
        assert res["violations"][0]["type"] == "API_KEY"
        assert "[GİZLİ_ANAHTAR]" in res["redacted_prompt"]
        assert token not in res["redacted_prompt"]

    def test_google_api_key(self):
        """Scenario 10: Google API key pattern detection."""
        key = "AIzaSyA1234567890abcdefghijklmnopqrstuvwx"
        res = PromptAnalyzer.analyze(f"Google key: {key}")
        assert res["blocked"] is True
        assert res["violations"][0]["type"] == "API_KEY"
        assert "[GİZLİ_ANAHTAR]" in res["redacted_prompt"]
        assert key not in res["redacted_prompt"]


class TestRedactionAndMultiViolation:
    """Test Suite for RedactionEngine and Multi-Violation Scenarios."""

    def test_clean_text_no_violations(self):
        """Scenario 11: Clean text returns blocked=False, risk=0.0, redacted=None."""
        res = PromptAnalyzer.analyze("Bugün hava çok güzel ve proje harika ilerliyor.")
        assert res["blocked"] is False
        assert res["risk_score"] == 0.0
        assert res["violations"] == []
        assert res["redacted_prompt"] is None

    def test_multiple_violations_and_redaction(self):
        """Scenario 12: Multiple violations in single prompt are all detected & redacted."""
        prompt = (
            "Merhaba, müşteri bilgilerini kontrol edebilir misin?\n"
            "TCKN: 10000000146\n"
            "Kredi kart numarası: 4532 0151 1283 0366\n"
            "API erişimi için şu anahtarı kullan: sk-proj-TESTxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
        )
        res = PromptAnalyzer.analyze(prompt)
        assert res["blocked"] is True
        assert len(res["violations"]) == 3
        assert res["risk_score"] >= 0.90
        
        # Check presence of all placeholders
        assert "[GİZLİ_TCKN]" in res["redacted_prompt"]
        assert "[GİZLİ_KART]" in res["redacted_prompt"]
        assert "[GİZLİ_ANAHTAR]" in res["redacted_prompt"]
        
        # Ensure zero leakage of sensitive values
        assert "10000000146" not in res["redacted_prompt"]
        assert "4532 0151 1283 0366" not in res["redacted_prompt"]
        assert "sk-proj-TESTxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx" not in res["redacted_prompt"]

    def test_edge_cases(self):
        """Edge cases: empty string, whitespace only, None handling."""
        assert PromptAnalyzer.analyze("")["blocked"] is False
        assert PromptAnalyzer.analyze("   \n\t  ")["blocked"] is False
        assert PromptAnalyzer.analyze(None)["blocked"] is False
