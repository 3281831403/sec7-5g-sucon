"""SUCI parsing and de-concealment for a lab subscriber profile.

A SUCI is written as ``suci-0-<mcc>-<mnc>-<routing>-<scheme>-<keyid>-<output>``
where the output is the ephemeral public key followed by the concealed MSIN.
The keystream is derived with HMAC-SHA256 in counter mode; the MSIN itself is
packed as BCD digits, low nibble first, with 0xF padding for odd lengths.
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass

HEX_DIGITS = "0123456789abcdef"
SCHEMES = (0, 1, 2)
EPHEMERAL = 32
PREFIX = "suci-0"


class SuciError(ValueError):
    """Raised when a SUCI or its concealed payload is invalid."""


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
    """Pack a digit string, low nibble first, padding an odd count with 0xF."""
    if not isinstance(digits, str) or not digits or not digits.isdigit():
        raise SuciError("bcd input must be digits")
    padded = digits + ("0" if len(digits) % 2 else "")
    out = bytearray()
    for index in range(0, len(padded), 2):
        low = int(padded[index], 16)
        high = int(padded[index + 1], 16)
        out.append((high << 4) | low)
    return bytes(out)


def decode_bcd(data):
    """Unpack BCD digits; a single trailing 0xF nibble marks odd padding."""
    if not isinstance(data, (bytes, bytearray)) or not data:
        raise SuciError("bcd input must be non empty bytes")
    text = []
    for byte in bytes(data):
        text.append(HEX_DIGITS[byte >> 4])
        text.append(HEX_DIGITS[byte & 0x0F])
    value = "".join(text)
    if value.endswith("f"):
        value = value[:-1]
    elif "f" in value:
        raise SuciError("padding nibble before the end")
    if not value or not value.isdigit():
        raise SuciError("bcd payload is not numeric")
    return value


def validate_plmn(mcc, mnc):
    """Check the mobile country and network codes."""
    if not isinstance(mcc, str) or len(mcc) != 3:
        raise SuciError("mcc must be three digits")
    if not isinstance(mnc, str) or len(mnc) not in (2, 3) or not mnc.isdigit():
        raise SuciError("mnc must be two or three digits")


def kdf(key, seed, length):
    """Derive ``length`` bytes with HMAC-SHA256 in counter mode."""
    if not isinstance(key, (bytes, bytearray)) or not key:
        raise SuciError("kdf key must be bytes")
    if not isinstance(seed, (bytes, bytearray)):
        raise SuciError("kdf seed must be bytes")
    if length < 1:
        raise SuciError("kdf length must be positive")
    out = bytearray()
    counter = 0
    while len(out) < length:
        out.extend(
            hmac.new(bytes(key), bytes(seed) + counter.to_bytes(4, "big"), hashlib.sha256).digest()
        )
        counter += 1
    return bytes(out[:length])


def _parse_hex(text, what):
    if not isinstance(text, str):
        raise SuciError("%s must be hexadecimal text" % what)
    try:
        return bytes.fromhex(text[: len(text) - len(text) % 2])
    except ValueError:
        raise SuciError("%s is not hexadecimal" % what)


def parse_suci(text):
    """Parse the textual SUCI form."""
    if not isinstance(text, str):
        raise SuciError("suci must be text")
    parts = text.strip().split("-")
    if len(parts) != 8:
        raise SuciError("suci needs eight dash separated parts")
    if parts[0] != "suci" or parts[1] != "0":
        raise SuciError("only suci profile 0 is supported")
    mcc, mnc, routing, scheme, key_id, output = parts[2:]
    validate_plmn(mcc, mnc)
    if not scheme.isdigit():
        raise SuciError("scheme id must be numeric")
    scheme_id = int(scheme)
    if not key_id.isdigit():
        raise SuciError("key id must be numeric")
    raw = _parse_hex(output, "scheme output")
    if len(raw) < EPHEMERAL + 1:
        raise SuciError("scheme output is too short")
    return Suci(
        mcc=mcc,
        mnc=mnc,
        routing=routing,
        scheme=scheme_id,
        key_id=int(key_id),
        output=raw,
    )


def format_suci(suci):
    """Render a SUCI back to its textual form."""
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
    """Conceal an MSIN and return the resulting SUCI."""
    validate_plmn(mcc, mnc)
    if len(routing) != 4 or not routing.isdigit():
        raise SuciError("routing indicator must be four digits")
    if scheme not in SCHEMES:
        raise SuciError("unsupported scheme id")
    if not isinstance(ephemeral, (bytes, bytearray)) or len(ephemeral) != EPHEMERAL:
        raise SuciError("ephemeral key must be 32 bytes")
    plain = encode_bcd(msin)
    stream = kdf(hn_key, b"suci" + bytes(ephemeral) + bytes([scheme, key_id]), len(plain))
    output = bytes(left ^ right for left, right in zip(plain, stream))
    return Suci(
        mcc=mcc,
        mnc=mnc,
        routing=routing,
        scheme=scheme,
        key_id=key_id,
        output=bytes(ephemeral) + output,
    )


def deconceal(suci, hn_key, expected_key_id):
    """Recover the MSIN of a SUCI with the home network key."""
    if not isinstance(suci, Suci):
        raise SuciError("deconceal needs a suci")
    if suci.scheme not in SCHEMES:
        raise SuciError("unsupported scheme id")
    ephemeral = suci.output[:EPHEMERAL]
    ciphertext = suci.output[EPHEMERAL:]
    if not ciphertext:
        raise SuciError("scheme output has no ciphertext")
    stream = kdf(
        hn_key, b"suci" + ephemeral + bytes([suci.scheme]), len(ciphertext)
    )
    plain = bytes(left ^ right for left, right in zip(ciphertext, stream))
    return Supi(mcc=suci.mcc, mnc=suci.mnc, msin=decode_bcd(plain))


def format_supi(supi):
    """Render the IMSI of a SUPI without padding the network code."""
    if not isinstance(supi, Supi):
        raise SuciError("format_supi needs a supi")
    return "imsi-" + supi.mcc + supi.mnc.zfill(3) + supi.msin