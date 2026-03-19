"""
Unit tests for JWT analyzer.
Tokens below are generated for test purposes — not real tokens.
"""

import base64
import hashlib
import hmac
import json
import time
import pytest

from jwt_analyzer.analyzer import (
    decode_token,
    analyze,
    check_alg_none,
    check_expiry,
    check_sensitive_claims,
    check_kid_injection,
    check_missing_claims,
    brute_force_secret,
)


# ---------------------------------------------------------------------------
# Token construction helpers
# ---------------------------------------------------------------------------

def _b64(data: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()


def _make_token(header: dict, payload: dict, secret: str = "testsecret") -> str:
    h = _b64(header)
    p = _b64(payload)
    signing_input = f"{h}.{p}".encode()
    sig = hmac.new(secret.encode(), signing_input, hashlib.sha256).digest()
    sig_b64 = base64.urlsafe_b64encode(sig).rstrip(b"=").decode()
    return f"{h}.{p}.{sig_b64}"


def _make_none_token(payload: dict) -> str:
    h = _b64({"alg": "none", "typ": "JWT"})
    p = _b64(payload)
    return f"{h}.{p}."


# ---------------------------------------------------------------------------
# decode_token
# ---------------------------------------------------------------------------

def test_decode_valid_token():
    token = _make_token({"alg": "HS256", "typ": "JWT"}, {"sub": "1234", "iss": "test"})
    parsed = decode_token(token)
    assert parsed.algorithm == "HS256"
    assert parsed.payload["sub"] == "1234"


def test_decode_invalid_structure():
    with pytest.raises(ValueError, match="Invalid JWT structure"):
        decode_token("not.a.jwt.at.all.here")


def test_decode_bad_base64():
    with pytest.raises(ValueError):
        decode_token("!!!.!!!.!!!")


# ---------------------------------------------------------------------------
# check_alg_none
# ---------------------------------------------------------------------------

def test_alg_none_flagged():
    token = decode_token(_make_none_token({"sub": "user"}))
    finding = check_alg_none(token)
    assert finding is not None
    assert finding.severity == "critical"


def test_alg_hs256_not_flagged():
    token = decode_token(_make_token({"alg": "HS256", "typ": "JWT"}, {"sub": "x"}))
    assert check_alg_none(token) is None


# ---------------------------------------------------------------------------
# check_expiry
# ---------------------------------------------------------------------------

def test_expired_token_flagged():
    past = int(time.time()) - 3600
    token = decode_token(_make_token(
        {"alg": "HS256", "typ": "JWT"},
        {"sub": "u", "exp": past, "iss": "test", "aud": "test"},
    ))
    finding = check_expiry(token)
    assert finding is not None
    assert "expired" in finding.title.lower()


def test_missing_exp_flagged():
    token = decode_token(_make_token({"alg": "HS256", "typ": "JWT"}, {"sub": "u"}))
    finding = check_expiry(token)
    assert finding is not None
    assert "expiration" in finding.title.lower()


def test_valid_exp_not_flagged():
    future = int(time.time()) + 3600
    token = decode_token(_make_token(
        {"alg": "HS256", "typ": "JWT"},
        {"sub": "u", "exp": future},
    ))
    assert check_expiry(token) is None


# ---------------------------------------------------------------------------
# check_sensitive_claims
# ---------------------------------------------------------------------------

def test_sensitive_claim_detected():
    token = decode_token(_make_token(
        {"alg": "HS256", "typ": "JWT"},
        {"sub": "u", "password": "hunter2"},
    ))
    findings = check_sensitive_claims(token)
    assert any("password" in f.title for f in findings)


def test_normal_claims_clean():
    token = decode_token(_make_token(
        {"alg": "HS256", "typ": "JWT"},
        {"sub": "u", "email": "user@example.com", "role": "admin"},
    ))
    findings = check_sensitive_claims(token)
    assert findings == []


# ---------------------------------------------------------------------------
# check_kid_injection
# ---------------------------------------------------------------------------

def test_kid_sql_injection():
    token = decode_token(_make_token(
        {"alg": "HS256", "typ": "JWT", "kid": "1' OR '1'='1"},
        {"sub": "u"},
    ))
    finding = check_kid_injection(token)
    assert finding is not None
    assert finding.severity == "high"


def test_kid_path_traversal():
    token = decode_token(_make_token(
        {"alg": "HS256", "typ": "JWT", "kid": "../../etc/passwd"},
        {"sub": "u"},
    ))
    finding = check_kid_injection(token)
    assert finding is not None


def test_normal_kid_clean():
    token = decode_token(_make_token(
        {"alg": "HS256", "typ": "JWT", "kid": "key-2024-01"},
        {"sub": "u"},
    ))
    assert check_kid_injection(token) is None


# ---------------------------------------------------------------------------
# brute_force_secret
# ---------------------------------------------------------------------------

def test_brute_force_finds_weak_secret():
    token = decode_token(_make_token({"alg": "HS256", "typ": "JWT"}, {"sub": "u"}, secret="secret"))
    finding = brute_force_secret(token, wordlist_path=None)
    assert finding is not None
    assert "secret" in finding.detail


def test_brute_force_misses_strong_secret():
    token = decode_token(_make_token(
        {"alg": "HS256", "typ": "JWT"}, {"sub": "u"},
        secret="xK9$mQ2#nR7@pL4!vT6&wY1^zJ8*",
    ))
    finding = brute_force_secret(token, wordlist_path=None)
    assert finding is None


def test_brute_force_skips_non_hmac():
    token = decode_token(_make_token({"alg": "RS256", "typ": "JWT"}, {"sub": "u"}))
    # Force the algorithm field without a real RS256 signature
    token.header["alg"] = "RS256"
    assert brute_force_secret(token) is None


# ---------------------------------------------------------------------------
# Full analyze() integration
# ---------------------------------------------------------------------------

def test_full_analysis_none_token():
    token = _make_none_token({"sub": "admin"})
    result = analyze(token)
    assert result.critical_count > 0


def test_full_analysis_clean_token():
    future = int(time.time()) + 3600
    token = _make_token(
        {"alg": "HS256", "typ": "JWT"},
        {"sub": "u", "iss": "authservice", "aud": "api", "exp": future},
        secret="xK9$mQ2#nR7@pL4!vT6&wY1^zJ8*",
    )
    result = analyze(token)
    # Should have no critical/high findings with a proper token
    assert result.critical_count == 0
    assert result.high_count == 0
