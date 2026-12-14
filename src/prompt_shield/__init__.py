"""prompt-shield: Zero-dependency prompt injection & agent guardrail toolkit."""

from .scanner import (
    Finding,
    ScanResult,
    guard_command,
    redact_secrets,
    sanitize_unicode,
    scan_path,
    scan_text,
)

__version__ = "1.0.0"

__all__ = [
    "__version__",
    "Finding",
    "ScanResult",
    "scan_text",
    "scan_path",
    "redact_secrets",
    "sanitize_unicode",
    "guard_command",
]
