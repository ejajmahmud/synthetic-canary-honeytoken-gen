"""Synthetic Canary Honeytoken Gen: mints format-valid honeytokens and detects leaks."""
from .core import (
    CANARY_TYPES,
    CanaryConfigError,
    CanaryMatch,
    CanaryScanReport,
    CanaryToken,
    generate_canary_bundle,
    generate_canary_token,
    scan_for_canaries,
    verify_canary_checksum,
)

__version__ = "0.1.0"
__all__ = [
    "CANARY_TYPES",
    "CanaryConfigError",
    "CanaryMatch",
    "CanaryScanReport",
    "CanaryToken",
    "generate_canary_bundle",
    "generate_canary_token",
    "scan_for_canaries",
    "verify_canary_checksum",
]
