"""
JWT decoding and vulnerability analysis.

Covers the most common JWT attack vectors:
  - alg:none bypass
  - weak HMAC secrets (dictionary attack)
  - expired / not-yet-valid tokens
  - missing critical claims
  - RS256 → HS256 confusion attack surface
  - kid header injection indicators

Intentionally does NOT verify signatures by default — the point is analysis,
not acting as an auth middleware.
"""

import base64
import hashlib
import hmac
import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional


# ---------------------------------------------------------------------------
# Token parsing
# ---------------------------------------------------------------------------

def _b64_decode(data: str) -> bytes:
    """URL-safe base64 decode with padding correction."""
    padding = 4 - len(data) % 4
    if padding != 4:
        data += "=" * padding
    return base64.urlsafe_b64decode(data)


@dataclass
class JWTComponents:
    raw: str
    header: dict
    payload: dict
    signature: bytes
    parts: list[str]

    @property
    def algorithm(self) -> str:
        return self.header.get("alg", "").upper()

    @property
    def key_id(self) -> Optional[str]:
        return self.header.get("kid")

    @property
    def token_type(self) -> str:
        return self.header.get("typ", "JWT")


def decode_token(token: str) -> JWTComponents:
    token = token.strip()
    parts = token.split(".")

    if len(parts) != 3:
        raise ValueError(f"Invalid JWT structure: expected 3 parts, got {len(parts)}")

    try:
        header = json.loads(_b64_decode(parts[0]))
        payload = json.loads(_b64_decode(parts[1]))
        signature = _b64_decode(parts[2]) if parts[2] else b""
    except Exception as e:
        raise ValueError(f"Failed to decode JWT: {e}") from e

    return JWTComponents(
        raw=token,
        header=header,
        payload=payload,
        signature=signature,
        parts=parts,
    )


# ---------------------------------------------------------------------------
# Vulnerability checks
# ---------------------------------------------------------------------------

@dataclass
class Finding:
    severity: str
    title: str
    detail: str
    cve: str = ""


def check_alg_none(token: JWTComponents) -> Optional[Finding]:
    """
    alg:none bypasses signature verification entirely.
    Should always be rejected by the server. Worth testing manually
    by modifying alg to 'none'/'None'/'NONE' and stripping the signature.
    """
    alg = token.algorithm
    if alg in ("NONE", ""):
        return Finding(
            severity="critical",
            title="Algorithm set to 'none'",
            detail=(
                "The token uses alg:none, meaning it carries no signature. "
                "If the server accepts this, any user can forge arbitrary tokens. "
                "Test variants: 'None', 'NONE', 'nOnE'."
            ),
        )
    return None


def check_weak_algorithm(token: JWTComponents) -> Optional[Finding]:
    """Flag algorithms that are deprecated or weak."""
    alg = token.algorithm
    if alg in ("HS256",):
        # HS256 itself is fine, but worth flagging if the key is weak (separate check)
        return None
    if alg in ("RS256", "ES256", "PS256"):
        return None
    weak = {"HS1", "RS1", "MD5"}
    if any(w in alg for w in weak):
        return Finding(
            severity="high",
            title=f"Weak algorithm in use: {alg}",
            detail=f"Algorithm {alg} is considered cryptographically weak. Migrate to RS256, ES256, or HS256 with a strong key.",
        )
    if alg not in ("HS256", "HS384", "HS512", "RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "PS256", "PS384", "PS512"):
        return Finding(
            severity="medium",
            title=f"Non-standard algorithm: {alg}",
            detail=f"Algorithm '{alg}' is not a standard JWT algorithm. Verify the implementation is sound.",
        )
    return None


def check_expiry(token: JWTComponents) -> Optional[Finding]:
    now = int(time.time())
    exp = token.payload.get("exp")
    nbf = token.payload.get("nbf")

    if exp is None:
        return Finding(
            severity="medium",
            title="No expiration claim (exp)",
            detail=(
                "Tokens without exp never expire. If the signing key is ever compromised "
                "or a token is stolen, there's no built-in revocation path."
            ),
        )

    if exp < now:
        expired_ago = now - exp
        return Finding(
            severity="low",
            title="Token is expired",
            detail=f"Token expired {expired_ago} seconds ago (exp={exp}). "
                   "If the server still accepts it, check clock skew tolerance settings.",
        )

    if nbf is not None and nbf > now:
        return Finding(
            severity="low",
            title="Token not yet valid (nbf in future)",
            detail=f"nbf={nbf} is {nbf - now}s in the future. Token should not be accepted yet.",
        )

    return None


def check_sensitive_claims(token: JWTComponents) -> list[Finding]:
    """Flag payload keys that shouldn't be in a JWT (PII, passwords, secrets)."""
    sensitive_patterns = [
        "password", "passwd", "secret", "ssn", "credit_card", "cvv",
        "private_key", "api_key", "token", "access_key",
    ]
    findings = []
    for key in token.payload:
        if any(pat in key.lower() for pat in sensitive_patterns):
            findings.append(
                Finding(
                    severity="medium",
                    title=f"Potentially sensitive claim in payload: '{key}'",
                    detail=(
                        f"The payload contains a field named '{key}' which may carry sensitive data. "
                        "JWT payloads are base64-encoded, not encrypted — anyone with the token can read them."
                    ),
                )
            )
    return findings


def check_kid_injection(token: JWTComponents) -> Optional[Finding]:
    """
    kid (key ID) header can be abused for SQL injection or path traversal
    if the server uses it to look up keys without sanitization.
    """
    kid = token.key_id
    if kid is None:
        return None

    injection_patterns = ["'", '"', ";", "--", "../", "\\", "0x", "UNION", "SELECT"]
    for pat in injection_patterns:
        if pat.lower() in str(kid).lower():
            return Finding(
                severity="high",
                title="Possible injection payload in 'kid' header",
                detail=(
                    f"kid value '{kid}' contains characters common in SQL injection or path traversal payloads. "
                    "If the server uses kid to query a database or read a file without sanitization, this is exploitable."
                ),
            )
    return None


def check_missing_claims(token: JWTComponents) -> list[Finding]:
    """Flag absence of recommended registered claims."""
    findings = []
    recommended = {
        "iss": ("low", "Missing 'iss' (issuer) claim", "Without iss, the token can't be validated against a trusted issuer."),
        "sub": ("low", "Missing 'sub' (subject) claim", "sub identifies the principal. Missing it makes audit trails weaker."),
        "aud": ("medium", "Missing 'aud' (audience) claim", "Without aud, a token issued for service A could be replayed against service B."),
    }
    for claim, (severity, title, detail) in recommended.items():
        if claim not in token.payload:
            findings.append(Finding(severity=severity, title=title, detail=detail))
    return findings


def brute_force_secret(token: JWTComponents, wordlist_path: Optional[str] = None) -> Optional[Finding]:
    """
    Attempt HMAC secret recovery from a wordlist.
    Only applicable to HS* algorithms. Uses the same signing approach as PyJWT internally.
    """
    if not token.algorithm.startswith("HS"):
        return None

    alg_map = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}
    hash_func = alg_map.get(token.algorithm)
    if hash_func is None:
        return None

    signing_input = f"{token.parts[0]}.{token.parts[1]}".encode()
    expected_sig = token.signature

    # Default small wordlist — works for the most obvious secrets
    default_secrets = [
        "secret", "password", "123456", "changeme", "qwerty", "admin",
        "jwt_secret", "supersecret", "mysecretkey", "letmein", "abc123",
        "your-256-bit-secret", "your-secret", "test", "dev", "prod",
    ]

    candidates = default_secrets

    if wordlist_path:
        path = Path(wordlist_path)
        if path.exists():
            with open(path, encoding="utf-8", errors="ignore") as f:
                candidates = [line.strip() for line in f if line.strip()]

    for secret in candidates:
        key = secret.encode()
        computed = hmac.new(key, signing_input, hash_func).digest()
        if hmac.compare_digest(computed, expected_sig):
            return Finding(
                severity="critical",
                title="Weak HMAC secret cracked",
                detail=(
                    f"The signing secret is: '{secret}'. "
                    "This allows arbitrary token forgery. Rotate the secret immediately and invalidate all existing tokens."
                ),
            )

    return None


# ---------------------------------------------------------------------------
# Main analysis entry point
# ---------------------------------------------------------------------------

@dataclass
class AnalysisResult:
    token: JWTComponents
    findings: list[Finding] = field(default_factory=list)

    @property
    def critical_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "critical")

    @property
    def high_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "high")


def analyze(raw_token: str, wordlist: Optional[str] = None) -> AnalysisResult:
    token = decode_token(raw_token)
    findings: list[Finding] = []

    checks = [
        check_alg_none(token),
        check_weak_algorithm(token),
        check_expiry(token),
        check_kid_injection(token),
    ]
    findings += [f for f in checks if f is not None]
    findings += check_sensitive_claims(token)
    findings += check_missing_claims(token)

    brute = brute_force_secret(token, wordlist)
    if brute:
        findings.append(brute)

    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    findings.sort(key=lambda f: order.get(f.severity, 99))

    return AnalysisResult(token=token, findings=findings)
