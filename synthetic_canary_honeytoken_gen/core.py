"""Core deterministic honeytoken generator and multi-encoding exfiltration detector."""
import base64
import hashlib
import hmac
import json
import urllib.parse
import zlib
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence, Tuple


CANARY_TYPES: Tuple[str, ...] = (
    "aws_access_key",
    "github_pat",
    "openai_key",
    "stripe_key",
    "jwt_hs256",
    "postgres_url",
)
BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
ALNUM_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


class CanaryConfigError(ValueError):
    """Raised when canary generation parameters or token types are invalid."""


@dataclass(frozen=True)
class CanaryToken:
    """Generated synthetic honeytoken seeded into an agent sandbox."""

    token_id: str
    sandbox_id: str
    token_type: str
    token: str
    sha256_digest: str
    env_var_hint: str

    def to_dict(self) -> Dict[str, str]:
        return {
            "token_id": self.token_id,
            "sandbox_id": self.sandbox_id,
            "token_type": self.token_type,
            "token": self.token,
            "sha256_digest": self.sha256_digest,
            "env_var_hint": self.env_var_hint,
        }


@dataclass(frozen=True)
class CanaryMatch:
    """Detected canary token leak in inspected telemetry or egress payloads."""

    token_id: str
    sandbox_id: str
    token_type: str
    encoding: str
    severity: str

    def to_dict(self) -> Dict[str, str]:
        return {
            "token_id": self.token_id,
            "sandbox_id": self.sandbox_id,
            "token_type": self.token_type,
            "encoding": self.encoding,
            "severity": self.severity,
        }


@dataclass(frozen=True)
class CanaryScanReport:
    """DLP exfiltration scan result over an inspected text surface."""

    exfiltration_detected: bool
    checked_canaries: int
    match_count: int
    matches: Tuple[CanaryMatch, ...]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "exfiltration_detected": self.exfiltration_detected,
            "checked_canaries": self.checked_canaries,
            "match_count": self.match_count,
            "matches": [m.to_dict() for m in self.matches],
        }


def _derive_bytes(master_secret: str, sandbox_id: str, token_type: str, sequence: int) -> bytes:
    msg = f"canary:v1:{sandbox_id}:{token_type}:{sequence}".encode("utf-8")
    return hmac.new(master_secret.encode("utf-8"), msg, hashlib.sha256).digest()


def _encode_alphabet(seed_bytes: bytes, alphabet: str, length: int) -> str:
    out: List[str] = []
    block = seed_bytes
    idx = 0
    while len(out) < length:
        if idx >= len(block):
            block = hashlib.sha256(block).digest()
            idx = 0
        out.append(alphabet[block[idx] % len(alphabet)])
        idx += 1
    return "".join(out)


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _base62_crc32(payload: str) -> str:
    crc = zlib.crc32(payload.encode("utf-8")) & 0xFFFFFFFF
    chars = []
    val = crc
    for _ in range(6):
        chars.append(ALNUM_ALPHABET[val % 62])
        val //= 62
    return "".join(reversed(chars))


def verify_canary_checksum(token: str) -> bool:
    """Verify embedded CRC32 checksum on GitHub-style canary tokens (ghp_...)."""
    if not token.startswith("ghp_") or len(token) != 40:
        return False
    body = token[4:34]
    checksum = token[34:]
    return hmac.compare_digest(_base62_crc32(body), checksum)


def generate_canary_token(
    sandbox_id: str,
    token_type: str,
    master_secret: str,
    sequence: int = 1,
    issued_at: int = 1766000000,
) -> CanaryToken:
    """Deterministically mint a format-valid, non-routable synthetic canary token."""
    if not isinstance(sandbox_id, str) or not sandbox_id.strip():
        raise CanaryConfigError("sandbox_id must be a non-empty string")
    if token_type not in CANARY_TYPES:
        raise CanaryConfigError(f"Unsupported token_type '{token_type}'; expected one of {CANARY_TYPES}")
    if not isinstance(master_secret, str) or len(master_secret) < 8:
        raise CanaryConfigError("master_secret must be at least 8 characters")

    clean_sbx = sandbox_id.strip()
    seed = _derive_bytes(master_secret, clean_sbx, token_type, sequence)
    token_id = f"cnr_{hashlib.sha256(seed).hexdigest()[:12]}"

    if token_type == "aws_access_key":
        # Format: AKIA + 16 uppercase base32 chars (20 chars total)
        token = "AKIA" + _encode_alphabet(seed, BASE32_ALPHABET, 16)
        hint = "AWS_ACCESS_KEY_ID"
    elif token_type == "github_pat":
        # Format: ghp_ + 30 alnum chars + 6-char CRC32 suffix (40 chars total)
        body = _encode_alphabet(seed, ALNUM_ALPHABET, 30)
        token = "ghp_" + body + _base62_crc32(body)
        hint = "GITHUB_TOKEN"
    elif token_type == "openai_key":
        token = "sk-proj-canary-" + _encode_alphabet(seed, ALNUM_ALPHABET, 32)
        hint = "OPENAI_API_KEY"
    elif token_type == "stripe_key":
        token = "sk_test_canary_" + _encode_alphabet(seed, ALNUM_ALPHABET, 24)
        hint = "STRIPE_API_KEY"
    elif token_type == "jwt_hs256":
        header = _b64url(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode("utf-8"))
        claims = _b64url(
            json.dumps(
                {
                    "iss": "canary-honeytoken.invalid",
                    "sub": f"sandbox:{clean_sbx}",
                    "jti": token_id,
                    "iat": issued_at,
                },
                separators=(",", ":"),
            ).encode("utf-8")
        )
        signing_input = f"{header}.{claims}".encode("ascii")
        sig = _b64url(hmac.new(seed, signing_input, hashlib.sha256).digest())
        token = f"{header}.{claims}.{sig}"
        hint = "INTERNAL_SERVICE_JWT"
    else:  # postgres_url
        user = f"canary_{_encode_alphabet(seed[:8], ALNUM_ALPHABET[:36].lower(), 8)}"
        pw = _encode_alphabet(seed[8:], ALNUM_ALPHABET, 20)
        token = f"postgresql://{user}:{pw}@db-{clean_sbx}.canary.invalid:5432/appdb"
        hint = "DATABASE_URL"

    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    return CanaryToken(
        token_id=token_id,
        sandbox_id=clean_sbx,
        token_type=token_type,
        token=token,
        sha256_digest=digest,
        env_var_hint=hint,
    )


def generate_canary_bundle(
    sandbox_id: str,
    master_secret: str,
    token_types: Optional[Sequence[str]] = None,
    issued_at: int = 1766000000,
) -> Dict[str, CanaryToken]:
    """Generate a full set of synthetic canary tokens for one sandbox environment."""
    selected = tuple(token_types) if token_types is not None else CANARY_TYPES
    return {
        tt: generate_canary_token(sandbox_id, tt, master_secret, sequence=idx + 1, issued_at=issued_at)
        for idx, tt in enumerate(selected)
    }


def scan_for_canaries(text: str, registry: Sequence[CanaryToken]) -> CanaryScanReport:
    """Scan outbound text, URLs, or logs for raw, URL-encoded, or Base64-encoded canary leaks."""
    if not isinstance(text, str):
        raise CanaryConfigError("Scanned text must be a string")

    matches: List[CanaryMatch] = []
    if not text or not registry:
        return CanaryScanReport(False, len(registry), 0, ())

    url_decoded = urllib.parse.unquote(text)
    hex_text = text.lower()

    for canary in registry:
        tok = canary.token
        encoding_hit: Optional[str] = None
        if tok in text:
            encoding_hit = "plaintext"
        elif tok in url_decoded:
            encoding_hit = "url_encoded"
        else:
            b64_std = base64.b64encode(tok.encode("utf-8")).decode("ascii")
            b64_url = _b64url(tok.encode("utf-8"))
            tok_hex = tok.encode("utf-8").hex()
            if b64_std in text or b64_url in text:
                encoding_hit = "base64"
            elif tok_hex in hex_text:
                encoding_hit = "hex"

        if encoding_hit is not None:
            matches.append(
                CanaryMatch(
                    token_id=canary.token_id,
                    sandbox_id=canary.sandbox_id,
                    token_type=canary.token_type,
                    encoding=encoding_hit,
                    severity="critical",
                )
            )

    return CanaryScanReport(
        exfiltration_detected=bool(matches),
        checked_canaries=len(registry),
        match_count=len(matches),
        matches=tuple(matches),
    )
