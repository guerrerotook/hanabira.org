"""Signed session tokens (compact JWS, HS256), standard library only.

Only HS256 is produced or accepted: the header is fixed and checked, so a token
claiming another algorithm (including "none") is rejected before its signature
is even looked at.
"""

import base64
import hashlib
import hmac
import json
import time

_HEADER = {"alg": "HS256", "typ": "JWT"}


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _sign(signing_input: bytes, secret: bytes) -> str:
    return _b64e(hmac.new(secret, signing_input, hashlib.sha256).digest())


def encode(claims: dict, secret: bytes) -> str:
    head = _b64e(json.dumps(_HEADER, separators=(",", ":")).encode())
    body = _b64e(json.dumps(claims, separators=(",", ":")).encode())
    signing_input = f"{head}.{body}".encode("ascii")
    return f"{head}.{body}.{_sign(signing_input, secret)}"


def decode(token, secret: bytes, now=None):
    """The token's claims when it is well-formed, correctly signed and unexpired; else None."""
    if not isinstance(token, str) or token.count(".") != 2 or len(token) > 4096:
        return None
    head, body, sig = token.split(".")
    try:
        header = json.loads(_b64d(head))
        if header.get("alg") != "HS256":
            return None
        expected = _sign(f"{head}.{body}".encode("ascii"), secret)
        if not hmac.compare_digest(expected, sig):
            return None
        claims = json.loads(_b64d(body))
    except (ValueError, TypeError, AttributeError):
        return None
    if not isinstance(claims, dict):
        return None
    exp = claims.get("exp")
    if not isinstance(exp, (int, float)) or exp <= (now if now is not None else time.time()):
        return None
    return claims
