"""SUCI parsing and de-concealment for a lab subscriber profile.

A SUCI is written as ``suci-0-<mcc>-<mnc>-<routing>-<scheme>-<keyid>-<output>``
with exactly eight dash separated fields.  The output is the 32 byte ephemeral
public key followed by the concealed MSIN.  The keystream is derived with
HMAC-SHA256 in counter mode (counter starts at 1, four bytes big endian); the
MSIN itself is packed as BCD digits, low nibble first, with a 0xF high nibble
padding the last byte when the digit count is odd.
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass

HEX_DIGITS = "0123456789abcdef"
HEX_CHARS = HEX_DIGITS + "ABCDEF"
ASCII_DIGITS = "0123456789"
SCHEMES = (0, 1, 2)
EPHEMERAL = 32
MAX_KEY_ID = 0xFF
PREFIX = "suci-0"


class SuciError(ValueError):
    """Raised when a SUCI or its concealed payload is invalid."""


def _is_ascii_digits(text):
    """True only for a non empty string consisting solely of ASCII digits."""
    return (
        isinstance(text, str)
        and len(text) > 0
        and all(char in ASCII_DIGITS for char in text)
    )


@dataclass(frozen=True)
class Suci:
    mcc: str
    mnc: str
    routing: str
    scheme: int
    key_id: int
    output: bytes


@dataclass(frozen=True)
class Supi:
    mcc: str
    mnc: str
    msin: str

    @property
    def imsi(self):
        return self.mcc + self.mnc + self.msin


def encode_bcd(digits):
    """Pack a digit string, low nibble first.

    Every pair of digits fills one byte with the first digit in the low
    nibble and the second in the high nibble.  An odd digit count is padded
    with a 0xF high nibble in the final byte.
    """
    if not _is_ascii_digits(digits):
        raise SuciError("bcd input must be digits")
    out = bytearray()
    for index in range(0, len(digits), 2):
        low = int(digits[index], 16)
        high = int(digits[index + 1], 16) if index + 1 < len(digits) else 0xF
        out.append((high << 4) | low)
    return bytes(out)


def decode_bcd(data):
    """Unpack BCD digits packed low nibble first.

    A single trailing 0xF high nibble (emitted as the final character after
    low-nibble-first ordering) marks odd-length padding; any other 0xF nibble
    or non decimal nibble makes the payload invalid.
    """
    if not isinstance(data, (bytes, bytearray)) or not data:
        raise SuciError("bcd input must be non empty bytes")
    text = []
    for byte in bytes(data):
        text.append(HEX_DIGITS[byte & 0x0F])
        text.append(HEX_DIGITS[byte >> 4])
    value = "".join(text)
    if value.endswith("f"):
        value = value[:-1]
    elif "f" in value:
        raise SuciError("padding nibble before the end")
    if not value or not all(char in ASCII_DIGITS for char in value):
        raise SuciError("bcd payload is not numeric")
    return value


def validate_plmn(mcc, mnc):
    """Check the mobile country code (3 digits) and network code (2 or 3)."""
    if not _is_ascii_digits(mcc) or len(mcc) != 3:
        raise SuciError("mcc must be exactly three digits")
    if not _is_ascii_digits(mnc) or len(mnc) not in (2, 3):
        raise SuciError("mnc must be two or three digits")


def validate_routing(routing):
    """Check the four digit routing indicator."""
    if not _is_ascii_digits(routing) or len(routing) != 4:
        raise SuciError("routing indicator must be exactly four digits")


def kdf(key, seed, length):
    """Derive ``length`` bytes with HMAC-SHA256 counter mode.

    Each block is ``HMAC-SHA256(key, seed || counter)`` where *counter* is a
    four byte big endian integer starting at 1 and incrementing per block;
    blocks are concatenated and truncated to *length*.
    """
    if not isinstance(key, (bytes, bytearray)) or not key:
        raise SuciError("kdf key must be non empty bytes")
    if not isinstance(seed, (bytes, bytearray)):
        raise SuciError("kdf seed must be bytes")
    if not isinstance(length, int) or isinstance(length, bool) or length < 1:
        raise SuciError("kdf length must be a positive integer")
    out = bytearray()
    counter = 1
    while len(out) < length:
        block = hmac.new(
            bytes(key),
            bytes(seed) + counter.to_bytes(4, "big"),
            hashlib.sha256,
        ).digest()
        out.extend(block)
        counter += 1
    return bytes(out[:length])


def _parse_hex(text, what):
    """Decode an even length hexadecimal string; odd length is an error."""
    if not isinstance(text, str) or len(text) % 2 != 0:
        raise SuciError("%s must be an even length hexadecimal string" % what)
    if any(char not in HEX_CHARS for char in text):
        raise SuciError("%s is not hexadecimal" % what)
    try:
        return bytes.fromhex(text)
    except ValueError as exc:  # pragma: no cover - guarded by the charset check
        raise SuciError("%s is not hexadecimal" % what) from exc


def parse_suci(text):
    """Parse the textual SUCI form.

    Every length, charset and numeric range rule from the interop clause is
    enforced here; on failure :class:`SuciError` (a ``ValueError``) is raised
    and no :class:`Suci` object is returned.
    """
    if not isinstance(text, str):
        raise SuciError("suci must be text")
    parts = text.strip().split("-")
    if len(parts) != 8:
        raise SuciError("suci needs exactly eight dash separated parts")
    if parts[0] != "suci":
        raise SuciError("suci literal must be the first field")
    if parts[1] != "0":
        raise SuciError("only profile number 0 is supported")

    mcc, mnc, routing, scheme_text, key_id_text, output_text = parts[2:]

    validate_plmn(mcc, mnc)
    validate_routing(routing)

    if not _is_ascii_digits(scheme_text):
        raise SuciError("scheme id must be numeric")
    scheme_id = int(scheme_text)
    if scheme_id not in SCHEMES:
        raise SuciError("scheme id must be one of 0, 1, 2")

    if not _is_ascii_digits(key_id_text):
        raise SuciError("key id must be numeric")
    key_id = int(key_id_text)
    if key_id > MAX_KEY_ID:
        raise SuciError("key id must fit in one byte")

    output = _parse_hex(output_text, "scheme output")
    if len(output) < EPHEMERAL + 1:
        raise SuciError("scheme output must contain 32 ephemeral key bytes "
                        "and at least one ciphertext byte")

    return Suci(
        mcc=mcc,
        mnc=mnc,
        routing=routing,
        scheme=scheme_id,
        key_id=key_id,
        output=output,
    )


def format_suci(suci):
    """Render a :class:`Suci` back to its canonical eight field text form."""
    if not isinstance(suci, Suci):
        raise SuciError("format_suci needs a suci")
    return "suci-0-%s-%s-%s-%d-%d-%s" % (
        suci.mcc,
        suci.mnc,
        suci.routing,
        suci.scheme,
        suci.key_id,
        suci.output.hex(),
    )


def conceal(mcc, mnc, msin, routing, scheme, key_id, hn_key, ephemeral):
    """Conceal an MSIN and return the resulting :class:`Suci`."""
    validate_plmn(mcc, mnc)
    validate_routing(routing)
    if scheme not in SCHEMES:
        raise SuciError("unsupported scheme id")
    if isinstance(key_id, bool) or not isinstance(key_id, int):
        raise SuciError("key id must be an integer fitting in one byte")
    if not 0 <= key_id <= MAX_KEY_ID:
        raise SuciError("key id must fit in one byte")
    if not isinstance(ephemeral, (bytes, bytearray)) or len(ephemeral) != EPHEMERAL:
        raise SuciError("ephemeral key must be exactly 32 bytes")

    plain = encode_bcd(msin)
    seed = b"suci" + bytes(ephemeral) + bytes([scheme, key_id])
    stream = kdf(hn_key, seed, len(plain))
    ciphertext = bytes(left ^ right for left, right in zip(plain, stream))
    return Suci(
        mcc=mcc,
        mnc=mnc,
        routing=routing,
        scheme=scheme,
        key_id=key_id,
        output=bytes(ephemeral) + ciphertext,
    )


def deconceal(suci, hn_key, expected_key_id):
    """Recover the :class:`Supi` (and MSIN) of a SUCI with the home key.

    The key identifier is checked against the home network configuration
    *before* any key derivation; a mismatch is reported as an unknown key and
    no keystream is ever derived.
    """
    if not isinstance(suci, Suci):
        raise SuciError("deconceal needs a suci")
    if suci.scheme not in SCHEMES:
        raise SuciError("unsupported scheme id")
    if suci.key_id != expected_key_id:
        raise SuciError("unknown key id")

    ephemeral = suci.output[:EPHEMERAL]
    ciphertext = suci.output[EPHEMERAL:]
    if len(ephemeral) != EPHEMERAL:
        raise SuciError("scheme output must start with 32 ephemeral key bytes")
    if not ciphertext:
        raise SuciError("scheme output has no ciphertext")

    seed = b"suci" + ephemeral + bytes([suci.scheme, suci.key_id])
    stream = kdf(hn_key, seed, len(ciphertext))
    plain = bytes(left ^ right for left, right in zip(ciphertext, stream))
    msin = decode_bcd(plain)
    return Supi(mcc=suci.mcc, mnc=suci.mnc, msin=msin)


def format_supi(supi):
    """Render the IMSI as ``imsi-<MCC><MNC><MSIN>``.

    A two digit MNC is concatenated as-is; it is never zero padded.
    """
    if not isinstance(supi, Supi):
        raise SuciError("format_supi needs a supi")
    return "imsi-" + supi.mcc + supi.mnc + supi.msin
