"""No secret may survive redaction: overlapping spans and PEM bodies without an END line."""

import json
import sys
from pathlib import Path

import pytest

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from analyzer import analyze_prompt  # noqa: E402

AWS = "AK" + "IAIOSFODNN7EXAMPLE"
B64_1 = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC"
B64_2 = "BKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj"
BEGIN = "-----BEGIN PRIVATE KEY-----"


def test_overlapping_tckn_and_aws_key_leak_nothing():
    res = analyze_prompt("id 1000000.0146" + AWS + " end")
    assert "AKIA" not in res["redacted_prompt"]
    assert "0146" not in res["redacted_prompt"]
    assert {v["type"] for v in res["violations"]} >= {"TCKN", "API_KEY"}  # both findings are kept


@pytest.mark.parametrize("text", [
    pytest.param(f'{{"key": "{BEGIN}\\n{B64_1}\\n{B64_2}\\n"}}', id="literal-backslash-n"),
    pytest.param(f"key: |\n  {BEGIN}\n  {B64_1}\n  {B64_2}\n", id="two-space-indent"),
    pytest.param(f"{BEGIN}\n\n{B64_1}\n{B64_2}\n", id="blank-line-after-begin"),
    pytest.param(f"{BEGIN} {B64_1} {B64_2}", id="space-separated-chunks"),
])
def test_pem_without_end_body_is_redacted(text):
    res = analyze_prompt(text)
    assert res["blocked"] is True
    assert B64_1 not in res["redacted_prompt"] and B64_2 not in res["redacted_prompt"]


# Representative adversarial inputs (the glue/evasion/obfuscation shapes the suite exercises).
ADVERSARIAL = [
    "id 1000000.0146" + AWS,
    AWS + "_prod and prod" + AWS,
    "1000000.0146" + "gh" + "p_" + "a" * 36,
    "4532015112830366" + AWS,
    "TR330006100519786457841326" + AWS,
    f"{BEGIN}\\n{B64_1}\\n{B64_2}",
    f"  {BEGIN}\n  {B64_1}\n\n  {B64_2}",
    f"{BEGIN} {B64_1} {B64_2}",
    "TCKN: 100 000 001 46",
    "​".join("10000000146"),
]


def _positive_dataset_texts():
    path = BACKEND_DIR.parent / "eval" / "dataset.jsonl"
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    return [r["text"] for r in rows if r["expected"]]


@pytest.mark.parametrize("text", _positive_dataset_texts() + ADVERSARIAL)
def test_redacted_prompt_is_clean(text):
    res = analyze_prompt(text)
    if res["blocked"]:
        assert analyze_prompt(res["redacted_prompt"])["blocked"] is False
