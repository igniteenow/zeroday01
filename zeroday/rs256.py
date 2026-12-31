"""Pure-Python RS256 JWT signing (PKCS#1 v1.5 + SHA-256).

Exists so leaked-key verification does not silently no-op when the
optional ``cryptography``/``pyjwt`` packages are absent (Juice audit:
the cloud-admin finisher returned [] for exactly that reason). Only
signing with an already-obtained private key — the proof that a leaked
key is live — is implemented; no key generation, no verification
oracle beyond what the target itself answers.
"""

from __future__ import annotations

import base64
import hashlib
import json

_SHA256_DIGEST_INFO = bytes.fromhex(
    "3031300d060960864801650304020105000420")


def _read_length(data: bytes, pos: int) -> tuple[int, int]:
    first = data[pos]
    pos += 1
    if first < 0x80:
        return first, pos
    count = first & 0x7F
    return int.from_bytes(data[pos:pos + count], "big"), pos + count


def _read_tlv(data: bytes, pos: int) -> tuple[int, bytes, int]:
    tag = data[pos]
    pos += 1
    length, pos = _read_length(data, pos)
    return tag, data[pos:pos + length], pos + length


def _parse_ints(data: bytes) -> list[int]:
    ints = []
    pos = 0
    while pos < len(data):
        tag, value, pos = _read_tlv(data, pos)
        if tag == 0x02:  # INTEGER
            ints.append(int.from_bytes(value, "big"))
        elif tag == 0x30:  # SEQUENCE: recurse
            ints.extend(_parse_ints(value))
        elif tag == 0x04:  # OCTET STRING: may wrap a PKCS#1 key
            inner = _parse_ints(value)
            if len(inner) >= 3:
                ints.extend(inner)
    return ints


def rsa_private_numbers(der: bytes) -> tuple[int, int]:
    """(n, d) from a PKCS#1 or PKCS#8 DER RSA private key."""
    ints = _parse_ints(der)
    # PKCS#1: version, n, e, d, p, q, ...  PKCS#8 wraps the same after
    # its own version integer, so n/d are the 2nd/4th large integers.
    large = [i for i in ints if i.bit_length() > 512]
    if len(large) < 2:
        raise ValueError("not an RSA private key")
    return large[0], large[1]


def sign_rs256(der: bytes, claims: dict,
               header: dict | None = None) -> str:
    """Sign claims as an RS256 JWT with the given DER private key."""
    n, d = rsa_private_numbers(der)
    header = {"alg": "RS256", "typ": "JWT", **(header or {})}

    def b64(raw: bytes) -> str:
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()

    signing_input = (
        b64(json.dumps(header, separators=(",", ":")).encode())
        + "."
        + b64(json.dumps(claims, separators=(",", ":")).encode()))
    digest = hashlib.sha256(signing_input.encode()).digest()
    digest_info = _SHA256_DIGEST_INFO + digest
    key_len = (n.bit_length() + 7) // 8
    padding = b"\xff" * (key_len - len(digest_info) - 3)
    encoded = b"\x00\x01" + padding + b"\x00" + digest_info
    signature = pow(int.from_bytes(encoded, "big"), d, n)
    return signing_input + "." + b64(signature.to_bytes(key_len, "big"))
