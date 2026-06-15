"""jwtpeek core — pure JWT decoding + claim classification.

No fs, no clock, no network: every function takes its inputs explicitly so this
and the Node port behave identically and stay unit-testable.

IMPORTANT: jwtpeek DECODES, it does not VERIFY. A JWT's signature is what proves
the payload wasn't tampered with; we never check it. Treat decoded contents as
untrusted unless you've verified the signature with the issuer's key.
"""

import base64
import json
import re
import time

UNITS = {"y": 31_536_000_000, "d": 86_400_000, "h": 3_600_000, "m": 60_000, "s": 1000}

# Registered date claims (RFC 7519 + common OIDC) -> display label. Also the
# print order; ``exp`` is last so the validity verdict lands as the kicker.
TIME_CLAIMS = [
    ("iat", "issued"),
    ("nbf", "not before"),
    ("auth_time", "auth time"),
    ("updated_at", "updated"),
    ("exp", "expires"),
]

_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")


def now_ms() -> int:
    """Current epoch time in milliseconds (matches JS ``Date.now()``)."""
    return int(time.time() * 1000)


def strip_token(value) -> str:
    """Strip the noise from a copy-pasted token: surrounding quotes, an
    ``Authorization:``/``Bearer `` prefix, and any wrapping whitespace
    (including the line breaks a wrapped terminal paste introduces).
    """
    s = ("" if value is None else str(value)).strip()
    s = re.sub(r"^['\"]+|['\"]+$", "", s)
    s = re.sub(r"^Authorization:\s*", "", s, flags=re.IGNORECASE)
    s = re.sub(r"^Bearer\s+", "", s, flags=re.IGNORECASE)
    s = re.sub(r"\s+", "", s)
    return s


def b64url_to_str(seg: str) -> str:
    """Decode one base64url segment to a UTF-8 string. Raises on non-base64url."""
    if not _B64URL_RE.match(seg):
        raise ValueError("not base64url")
    pad = "=" * (-len(seg) % 4)
    return base64.urlsafe_b64decode(seg + pad).decode("utf-8")


def _parse_segment(seg: str, which: str) -> dict:
    if not seg:
        raise ValueError(f"{which} segment is empty")
    try:
        text = b64url_to_str(seg)
    except Exception:
        raise ValueError(f"{which} is not valid base64url")
    try:
        obj = json.loads(text)
    except Exception:
        raise ValueError(f"{which} is not valid JSON")
    if not isinstance(obj, dict):
        raise ValueError(f"{which} is not a JSON object")
    return obj


def decode_jwt(token) -> dict:
    """Decode a JWT into ``{"header", "payload", "signature"}``. Accepts a
    2-part unsecured token (alg: none) as well as the usual 3-part form. Raises
    ``ValueError`` with a human message on anything that isn't a structurally
    valid JWT. Does NOT verify the signature — see the module note.
    """
    t = ("" if token is None else str(token)).strip()
    if not t:
        raise ValueError("empty token")
    parts = t.split(".")
    if not (2 <= len(parts) <= 3):
        raise ValueError(
            f"not a JWT: expected 2 or 3 dot-separated parts, got {len(parts)}"
        )
    return {
        "header": _parse_segment(parts[0], "header"),
        "payload": _parse_segment(parts[1], "payload"),
        "signature": parts[2] if len(parts) == 3 else "",
    }


def normalize_epoch_ms(value):
    """Normalize a JWT NumericDate to epoch milliseconds. Per RFC 7519 these are
    *seconds*, but some issuers wrongly emit milliseconds — detect that (a real
    seconds value won't reach 1e12 until the year 5138) and pass it through.
    Returns ``None`` for anything that isn't a finite number.
    """
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return round(value) if value >= 1e12 else round(value * 1000)


def evaluate_expiry(payload: dict, now: int) -> dict:
    """Evaluate validity windows against a supplied ``now`` (ms; no clock here).
    ``expired``/``notYetValid`` are ``None`` when the matching claim is absent.
    """
    p = payload if isinstance(payload, dict) else {}
    exp_ms = normalize_epoch_ms(p.get("exp"))
    nbf_ms = normalize_epoch_ms(p.get("nbf"))
    return {
        "expMs": exp_ms,
        "nbfMs": nbf_ms,
        "expired": None if exp_ms is None else now >= exp_ms,
        "notYetValid": None if nbf_ms is None else now < nbf_ms,
    }


def format_duration(ms) -> str:
    """Compact, two-unit-max human span, e.g. "1d 3h", "7y 2d", "45s". Sign is
    ignored (callers phrase "ago"/"in" themselves).
    """
    try:
        ms = abs(round(float(ms)))
    except (TypeError, ValueError):
        ms = 0
    if ms < 1000:
        return "0s"
    order = [("y", UNITS["y"]), ("d", UNITS["d"]), ("h", UNITS["h"]),
             ("m", UNITS["m"]), ("s", UNITS["s"])]
    parts = []
    rem = ms
    for label, size in order:
        if rem >= size:
            n = rem // size
            rem -= n * size
            parts.append(f"{n}{label}")
            if len(parts) == 2:
                break
        elif parts:
            break
    return " ".join(parts) if parts else "0s"
