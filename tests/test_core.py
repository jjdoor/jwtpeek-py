import base64
import json

import pytest

from jwtpeek import core

# The classic jwt.io HS256 sample (no exp claim).
SAMPLE = (
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
    "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ."
    "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
)


def _enc(o):
    return base64.urlsafe_b64encode(json.dumps(o).encode()).decode().rstrip("=")


def _mk(header, payload, sig="sig"):
    return f"{_enc(header)}.{_enc(payload)}.{sig}"


def test_decode_sample():
    d = core.decode_jwt(SAMPLE)
    assert d["header"] == {"alg": "HS256", "typ": "JWT"}
    assert d["payload"]["sub"] == "1234567890"
    assert d["payload"]["name"] == "John Doe"
    assert d["payload"]["iat"] == 1516239022
    assert d["signature"] == "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"


def test_decode_padding_and_unicode():
    d = core.decode_jwt(_mk({"alg": "none"}, {"name": "Ünicøde ✓", "n": 1}, ""))
    assert d["payload"]["name"] == "Ünicøde ✓"
    assert d["signature"] == ""


def test_decode_two_part_token():
    t = f"{_enc({'alg': 'none'})}.{_enc({'sub': 'x'})}"
    d = core.decode_jwt(t)
    assert d["payload"]["sub"] == "x"
    assert d["signature"] == ""


def test_decode_rejects_malformed():
    for bad in ["not-a-jwt", "a.b.c.d", "", "!!!.@@@", f"{_enc({'a': 1})}.bm90anNvbg"]:
        with pytest.raises(ValueError):
            core.decode_jwt(bad)


def test_strip_token():
    assert core.strip_token("  Bearer abc.def.ghi ") == "abc.def.ghi"
    assert core.strip_token('"abc.def.ghi"') == "abc.def.ghi"
    assert core.strip_token("Authorization: Bearer abc.def.ghi") == "abc.def.ghi"
    assert core.strip_token("abc.\n def.\n ghi") == "abc.def.ghi"


def test_normalize_epoch_ms():
    assert core.normalize_epoch_ms(1516239022) == 1516239022000
    assert core.normalize_epoch_ms(1516239022000) == 1516239022000
    assert core.normalize_epoch_ms("nope") is None
    assert core.normalize_epoch_ms(None) is None
    assert core.normalize_epoch_ms(True) is None  # bool is not a date


def test_evaluate_expiry():
    now = 1_600_000_000_000
    assert core.evaluate_expiry({"exp": 1500000000}, now)["expired"] is True
    assert core.evaluate_expiry({"exp": 1700000000}, now)["expired"] is False
    assert core.evaluate_expiry({}, now)["expired"] is None
    assert core.evaluate_expiry({"nbf": 1700000000}, now)["notYetValid"] is True
    assert core.evaluate_expiry({"nbf": 1500000000}, now)["notYetValid"] is False


def test_format_duration():
    assert core.format_duration(0) == "0s"
    assert core.format_duration(45000) == "45s"
    assert core.format_duration(90000) == "1m 30s"
    assert core.format_duration(86400000 + 3 * 3600000) == "1d 3h"
    assert core.format_duration(2 * 31536000000 + 5 * 86400000) == "2y 5d"
    assert core.format_duration(-5000) == "5s"
