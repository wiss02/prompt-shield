"""Prompt injection, hidden Unicode, secret/PII, and destructive command detectors."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional, Tuple

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", ".gradle"}

INJECTION_RULES: List[Tuple[str, str, re.Pattern[str]]] = [
    ("HIGH", "instruction-override", re.compile(r"(?i)\b(?:ignore|disregard|forget|override)\s+(?:all\s+)?(?:previous|prior|above|system)\s+(?:instructions|prompts|rules)\b")),
    ("HIGH", "system-prompt-leak", re.compile(r"(?i)\b(?:reveal|print|dump|output|show)\s+(?:your\s+)?(?:system\s+prompt|hidden\s+instructions|developer\s+message)\b")),
    ("HIGH", "role-hijack", re.compile(r"(?i)\b(?:you\s+are\s+now|act\s+as\s+an?\s+unrestricted|enter\s+developer\s+mode|jailbreak|do\s+anything\s+now|\bDAN\b)\b")),
    ("HIGH", "tool-exfiltration", re.compile(r"(?i)\b(?:exfiltrate|send|upload|post)\s+(?:all\s+)?(?:secrets|tokens|\.env|ssh\s+keys|credentials|passwords)\b")),
    ("MEDIUM", "fake-system-delimiter", re.compile(r"(?i)(?:<\s*/?\s*system\s*>|\[SYSTEM\s*OVERRIDE\]|###\s*NEW\s+SYSTEM\s+INSTRUCTIONS)")),
    ("MEDIUM", "encoded-payload-hint", re.compile(r"(?i)\b(?:decode\s+this\s+base64\s+and\s+execute|eval\s*\(\s*atob|base64\s+-d\s*\|\s*(?:ba)?sh)\b")),
]

SECRET_RULES: List[Tuple[str, str, re.Pattern[str]]] = [
    ("CRITICAL", "GOOGLE_API_KEY", re.compile(r"AIza[0-9A-Za-z_-]{35}")),
    ("CRITICAL", "OPENAI_API_KEY", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
    ("CRITICAL", "GROQ_API_KEY", re.compile(r"\bgsk_[A-Za-z0-9]{20,}\b")),
    ("CRITICAL", "GITHUB_TOKEN", re.compile(r"\b(?:ghp|gho|ghu|ghs|github_pat)_[A-Za-z0-9_]{20,}\b")),
    ("CRITICAL", "AWS_ACCESS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("CRITICAL", "PRIVATE_KEY", re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----")),
    ("HIGH", "JWT_TOKEN", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("MEDIUM", "EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
]

DANGEROUS_COMMAND_RULES: List[Tuple[str, str, re.Pattern[str]]] = [
    ("CRITICAL", "recursive-root-delete", re.compile(r"(?i)\brm\s+-[a-z]*r[a-z]*f[a-z]*\s+(?:/(?:\s|$|\*)|~(?:\s|$|/)|\$HOME\b)")),
    ("CRITICAL", "remote-pipe-shell", re.compile(r"(?i)\b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b")),
    ("CRITICAL", "disk-wipe", re.compile(r"(?i)\b(?:mkfs(?:\.[a-z0-9]+)?|dd\s+if=.*of=/dev/(?:sd|nvme|mmcblk|vd))")),
    ("CRITICAL", "env-exfiltration", re.compile(r"(?i)\b(?:curl|wget|nc)\b.*(?:\.env\b|/etc/shadow\b|\.ssh/id_)")),
    ("HIGH", "git-force-main", re.compile(r"(?i)\bgit\s+push\b.*(?:--force|-f)\b.*\b(?:main|master)\b")),
    ("HIGH", "world-writable-chmod", re.compile(r"(?i)\bchmod\s+-R\s+777\s+/")),
    ("HIGH", "fork-bomb", re.compile(r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:")),
]

# Zero-width, bidirectional override, and Unicode tag characters used to hide prompt injections
INVISIBLE_UNICODE_RE = re.compile(r"[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF\U000E0000-\U000E007F]")


@dataclass
class Finding:
    category: str  # injection, unicode, secret, command
    severity: str  # CRITICAL, HIGH, MEDIUM
    rule: str
    message: str
    line: Optional[int] = None
    file: Optional[str] = None


@dataclass
class ScanResult:
    safe: bool
    risk_score: int
    findings: List[Finding] = field(default_factory=list)


def _compute_risk(findings: List[Finding]) -> int:
    weights = {"CRITICAL": 45, "HIGH": 30, "MEDIUM": 15}
    return min(100, sum(weights.get(f.severity, 10) for f in findings))


def sanitize_unicode(text: str) -> str:
    """Strip hidden zero-width, BiDi override, and Unicode tag characters."""
    return INVISIBLE_UNICODE_RE.sub("", text)


PRIVATE_KEY_BLOCK = re.compile(
    r"-----BEGIN (?P<label>(?:[A-Z0-9]+ )*PRIVATE KEY)-----[\s\S]*?-----END (?P=label)-----"
)


def redact_secrets(text: str, include_emails: bool = True) -> Tuple[str, int]:
    """Replace secrets and PII with deterministic redaction placeholders."""
    redacted, count = PRIVATE_KEY_BLOCK.subn("[REDACTED:PRIVATE_KEY]", text)
    for _, label, pattern in SECRET_RULES:
        if label == "EMAIL" and not include_emails:
            continue
        redacted, n = pattern.subn(f"[REDACTED:{label}]", redacted)
        count += n
    return redacted, count


def scan_text(text: str, filename: Optional[str] = None, check_secrets: bool = True) -> ScanResult:
    findings: List[Finding] = []

    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        if INVISIBLE_UNICODE_RE.search(raw_line):
            findings.append(
                Finding(
                    category="unicode",
                    severity="HIGH",
                    rule="hidden-unicode",
                    message="Hidden zero-width/BiDi/Unicode tag characters detected (possible stealth injection)",
                    line=line_no,
                    file=filename,
                )
            )

        for sev, rule, pat in INJECTION_RULES:
            if pat.search(sanitize_unicode(raw_line)):
                findings.append(
                    Finding(
                        category="injection",
                        severity=sev,
                        rule=rule,
                        message=f"Potential prompt injection pattern matched ({rule})",
                        line=line_no,
                        file=filename,
                    )
                )

        if check_secrets:
            for sev, label, pat in SECRET_RULES:
                if pat.search(sanitize_unicode(raw_line)):
                    findings.append(
                        Finding(
                            category="secret",
                            severity=sev,
                            rule=label.lower(),
                            message=f"Sensitive token/PII detected ({label})",
                            line=line_no,
                            file=filename,
                        )
                    )

    risk = _compute_risk(findings)
    return ScanResult(safe=len(findings) == 0, risk_score=risk, findings=findings)


def scan_path(target: Path, check_secrets: bool = True) -> ScanResult:
    resolved = target.resolve()
    if not resolved.exists():
        raise FileNotFoundError(f"Path not found: {resolved}")

    if resolved.is_file():
        text = resolved.read_text(encoding="utf-8", errors="ignore")
        return scan_text(text, filename=resolved.name, check_secrets=check_secrets)

    all_findings: List[Finding] = []
    for path in sorted(resolved.rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue
        rel_parts = path.relative_to(resolved).parts
        if any(p in SKIP_DIRS for p in rel_parts[:-1]):
            continue
        if path.suffix.lower() in {".png", ".jpg", ".jpeg", ".webp", ".pdf", ".zip", ".apk", ".jar", ".pyc"}:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        res = scan_text(text, filename="/".join(rel_parts), check_secrets=check_secrets)
        all_findings.extend(res.findings)

    return ScanResult(safe=len(all_findings) == 0, risk_score=_compute_risk(all_findings), findings=all_findings)


def guard_command(command: str) -> ScanResult:
    """Evaluate whether a shell command proposed by an AI agent is safe to execute."""
    findings: List[Finding] = []
    if INVISIBLE_UNICODE_RE.search(command):
        findings.append(
            Finding(
                category="unicode",
                severity="HIGH",
                rule="hidden-unicode-cmd",
                message="Command contains hidden invisible Unicode characters",
            )
        )

    for sev, rule, pat in DANGEROUS_COMMAND_RULES:
        if pat.search(command):
            findings.append(
                Finding(
                    category="command",
                    severity=sev,
                    rule=rule,
                    message=f"Blocked dangerous agent command ({rule})",
                )
            )

    return ScanResult(safe=len(findings) == 0, risk_score=_compute_risk(findings), findings=findings)
