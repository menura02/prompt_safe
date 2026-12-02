"""Key file format validation (issue #18): cryptography 51 accepts unpadded keys, so
encryption._read_key must check the canonical 44-char / 32-byte form itself."""

import sys
from pathlib import Path

import pytest
from cryptography.fernet import Fernet

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from backend import encryption  # noqa: E402


@pytest.mark.parametrize("bad", [b"A" * 43, b"A" * 45])
def test_wrong_length_key_is_rejected(tmp_path, bad):
    p = tmp_path / "k"
    p.write_bytes(bad)
    with pytest.raises(RuntimeError):
        encryption.get_or_create_key(p)
    assert p.read_bytes() == bad  # never overwritten


def test_valid_key_with_trailing_newline_loads(tmp_path):
    key = Fernet.generate_key()
    p = tmp_path / "k"
    p.write_bytes(key + b"\n")
    assert encryption.get_or_create_key(p) == key
