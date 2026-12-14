"""CLI interface for prompt-shield."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path
from typing import List, Optional

from . import __version__
from .scanner import guard_command, redact_secrets, sanitize_unicode, scan_path, scan_text


def _print_result(result, as_json: bool) -> None:
    if as_json:
        print(json.dumps(asdict(result), indent=2, ensure_ascii=False))
        return

    status = "SAFE" if result.safe else "BLOCKED / RISKY"
    print(f"prompt-shield: {status} (risk_score={result.risk_score}/100)")
    for f in result.findings:
        loc = f" [{f.file}:{f.line}]" if f.file and f.line else (f" [line {f.line}]" if f.line else "")
        print(f"  - [{f.severity:<8}] ({f.category}/{f.rule}) {f.message}{loc}")


def cmd_scan(args: argparse.Namespace) -> int:
    check_secrets = not args.no_secrets
    if args.target == "-":
        result = scan_text(sys.stdin.read(), filename="<stdin>", check_secrets=check_secrets)
    else:
        result = scan_path(Path(args.target), check_secrets=check_secrets)

    _print_result(result, args.json)
    return 0 if result.safe else 1


def cmd_redact(args: argparse.Namespace) -> int:
    raw = sys.stdin.read() if args.target == "-" else Path(args.target).read_text(encoding="utf-8", errors="ignore")
    cleaned = sanitize_unicode(raw)
    redacted, count = redact_secrets(cleaned, include_emails=not args.keep_emails)

    if args.output:
        Path(args.output).write_text(redacted, encoding="utf-8")
        print(f"Sanitized output written to {args.output} ({count} item(s) redacted)")
    else:
        sys.stdout.write(redacted)
    return 0


def cmd_guard(args: argparse.Namespace) -> int:
    command_str = " ".join(args.command).strip()
    if not command_str:
        command_str = sys.stdin.read().strip()
    result = guard_command(command_str)
    _print_result(result, args.json)
    # Exit code 2 matches Claude Code / agent hook convention for blocking unsafe tool actions
    return 0 if result.safe else 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="prompt-shield",
        description="Zero-dependency AI security guardrail for prompt injection, secrets/PII redaction, and agent command safety.",
    )
    parser.add_argument("--version", action="version", version=f"prompt-shield {__version__}")
    sub = parser.add_subparsers(dest="subcommand", required=True)

    p_scan = sub.add_parser("scan", help="Scan a file, directory, or stdin ('-') for prompt injections and secrets")
    p_scan.add_argument("target", help="File/directory path or '-' for stdin")
    p_scan.add_argument("--no-secrets", action="store_true", help="Skip secret/PII scanning")
    p_scan.add_argument("--json", action="store_true", help="Output results as JSON")
    p_scan.set_defaults(func=cmd_scan)

    p_redact = sub.add_parser("redact", help="Strip invisible Unicode and redact secrets/PII before sending to an LLM")
    p_redact.add_argument("target", help="File path or '-' for stdin")
    p_redact.add_argument("-o", "--output", help="Write sanitized text to file (prints to stdout if omitted)")
    p_redact.add_argument("--keep-emails", action="store_true", help="Do not redact email addresses")
    p_redact.set_defaults(func=cmd_redact)

    p_guard = sub.add_parser("guard-cmd", help="Check an AI-generated shell command for destructive patterns (exits 2 if blocked)")
    p_guard.add_argument("command", nargs="*", help="Command string to evaluate (reads stdin if omitted)")
    p_guard.add_argument("--json", action="store_true", help="Output decision as JSON")
    p_guard.set_defaults(func=cmd_guard)

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except FileNotFoundError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
