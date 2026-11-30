"""Public contract tests for SUCI parsing and de-concealment."""

from __future__ import annotations

import hashlib
import hmac

import pytest

from sucon import (
    conceal,
    deconceal,
    decode_bcd,
    encode_bcd,
    format_supi,
    kdf,
    parse_suci,
)

KEY = b"home-network-key"
EPHEMERAL = bytes(range(32))


def reference_kdf(key, seed, length):
    out = b""
    counter = 1
    while len(out) < length:
        out += hmac.new(key, seed + counter.to_bytes(4, "big"), hashlib.sha256).digest()
        counter += 1
    return out[:length]


def test_suci_text_is_parsed_and_odd_hex_is_rejected() -> None:
    suci = conceal("001", "01", "1234567890", "0000", 0, 1, KEY, EPHEMERAL)
    text = "suci-0-001-01-0000-0-1-" + suci.output.hex()
    parsed = parse_suci(text)
    assert (parsed.mcc, parsed.mnc, parsed.routing) == ("001", "01", "0000")
    assert (parsed.scheme, parsed.key_id) == (0, 1)
    assert parsed.output == suci.output
    with pytest.raises(ValueError):
        parse_suci(text + "a")


def test_bcd_packs_low_nibble_first() -> None:
    assert encode_bcd("123") == b"\x21\xf3"
    assert decode_bcd(b"\x21\xf3") == "123"
    assert decode_bcd(b"\x21\x43") == "1234"


def test_kdf_matches_the_documented_counter_mode() -> None:
    assert kdf(KEY, b"seed", 40) == reference_kdf(KEY, b"seed", 40)
    assert len(kdf(KEY, b"seed", 1)) == 1


def test_concealment_round_trip_keeps_the_msin() -> None:
    suci = conceal("001", "01", "1234567890", "0000", 0, 1, KEY, EPHEMERAL)
    supi = deconceal(suci, KEY, 1)
    assert supi.msin == "1234567890"
    assert format_supi(supi) == "imsi-001011234567890"


def test_unknown_scheme_is_rejected() -> None:
    suci = conceal("001", "01", "12345", "0000", 0, 1, KEY, EPHEMERAL)
    text = "suci-0-001-01-0000-9-1-" + suci.output.hex()
    with pytest.raises(ValueError):
        parse_suci(text)