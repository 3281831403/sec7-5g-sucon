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

SCHEMES = (0, 1, 2)
EPHEMERAL = 32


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


def _is_ascii_digits(value):
    """True when ``value`` is a non empty string of ASCII decimal digits."""
    return (
        isinstance(value, str)
        and value != ""
        and all("0" <= char <= "9" for char in value)
    )


def encode_bcd(digits):
    """Pack a digit string, low nibble first, padding an odd count with 0xF."""
    if not _is_ascii_digits(digits):
        raise SuciError("bcd input must be digits")
    padded = digits + ("f" if len(digits) % 2 else "")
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
    raw = bytes(data)
    last = len(raw) - 1
    digits = []
    for index, byte in enumerate(raw):
        low, high = byte & 0x0F, byte >> 4
        if low > 9:
            raise SuciError("bcd payload is not numeric")
        digits.append(chr(ord("0") + low))
        if high == 0x0F:
            if index != last:
                raise SuciError("padding nibble before the end")
        elif high > 9:
            raise SuciError("bcd payload is not numeric")
        else:
            digits.append(chr(ord("0") + high))
    return "".join(digits)


def validate_plmn(mcc, mnc):
    """Check the mobile country and network codes."""
    if not _is_ascii_digits(mcc) or len(mcc) != 3:
        raise SuciError("mcc must be three digits")
    if not _is_ascii_digits(mnc) or len(mnc) not in (2, 3):
        raise SuciError("mnc must be two or three digits")


def _validate_routing(routing):
    """Check the four digit routing indicator."""
    if not _is_ascii_digits(routing) or len(routing) != 4:
        raise SuciError("routing indicator must be four digits")


def kdf(key, seed, length):
    """Derive ``length`` bytes with HMAC-SHA256 in counter mode."""
    if not isinstance(key, (bytes, bytearray)) or not key:
        raise SuciError("kdf key must be bytes")
    if not isinstance(seed, (bytes, bytearray)):
        raise SuciError("kdf seed must be bytes")
    if length < 1:
        raise SuciError("kdf length must be positive")
    out = bytearray()
    counter = 1
    while len(out) < length:
        out.extend(
            hmac.new(bytes(key), bytes(seed) + counter.to_bytes(4, "big"), hashlib.sha256).digest()
        )
        counter += 1
    return bytes(out[:length])


def _parse_hex(text, what):
    if not isinstance(text, str):
        raise SuciError("%s must be hexadecimal text" % what)
    if len(text) % 2:
        raise SuciError("%s must have an even number of hex digits" % what)
    if not text or any(char not in "0123456789abcdefABCDEF" for char in text):
        raise SuciError("%s is not hexadecimal" % what)
    return bytes.fromhex(text)


def parse_suci(text):
    """Parse the textual SUCI form."""
    if not isinstance(text, str):
        raise SuciError("suci must be text")
    parts = text.split("-")
    if len(parts) != 8:
        raise SuciError("suci needs eight dash separated parts")
    if parts[0] != "suci" or parts[1] != "0":
        raise SuciError("only suci profile 0 is supported")
    mcc, mnc, routing, scheme, key_id, output = parts[2:]
    validate_plmn(mcc, mnc)
    _validate_routing(routing)
    if not _is_ascii_digits(scheme):
        raise SuciError("scheme id must be numeric")
    scheme_id = int(scheme)
    if scheme_id not in SCHEMES:
        raise SuciError("unsupported scheme id")
    if not _is_ascii_digits(key_id):
        raise SuciError("key id must be numeric")
    if int(key_id) > 0xFF:
        raise SuciError("key id must fit in one byte")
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
    _validate_routing(routing)
    if scheme not in SCHEMES:
        raise SuciError("unsupported scheme id")
    if not isinstance(key_id, int) or isinstance(key_id, bool) or not 0 <= key_id <= 0xFF:
        raise SuciError("key id must fit in one byte")
    if not isinstance(ephemeral, (bytes, bytearray)) or len(ephemeral) != EPHEMERAL:
        raise SuciError("ephemeral key must be 32 bytes")
    plain = encode_bcd(msin)
    stream = kdf(
        hn_key,
        b"suci" + bytes(ephemeral) + bytes([scheme, key_id]),
        len(plain),
    )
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
    if suci.key_id != expected_key_id:
        raise SuciError("unknown key id")
    ephemeral = suci.output[:EPHEMERAL]
    ciphertext = suci.output[EPHEMERAL:]
    if not ciphertext:
        raise SuciError("scheme output has no ciphertext")
    stream = kdf(
        hn_key,
        b"suci" + ephemeral + bytes([suci.scheme, suci.key_id]),
        len(ciphertext),
    )
    plain = bytes(left ^ right for left, right in zip(ciphertext, stream))
    return Supi(mcc=suci.mcc, mnc=suci.mnc, msin=decode_bcd(plain))


def format_supi(supi):
    """Render the IMSI of a SUPI without padding the network code."""
    if not isinstance(supi, Supi):
        raise SuciError("format_supi needs a supi")
    return "imsi-" + supi.mcc + supi.mnc + supi.msin