"""Command-line entrypoint for secret scanning and sandboxed execution."""

import argparse
import sys
from pathlib import Path

from sandbox.runner import run_command
from secret_guard.redactor import redact_text
from secret_guard.scanner import Finding, scan_file


def _format_finding(path: Path, finding: Finding) -> str:
    return (
        f"{path}:{finding.line_number}:{finding.start + 1}: "
        f"{finding.severity} {finding.rule_name}"
    )


def _scan_path(path: Path) -> list[tuple[Path, Finding]]:
    files = (
        sorted(item for item in path.rglob("*") if item.is_file())
        if path.is_dir()
        else [path]
    )
    return [
        (file_path, finding)
        for file_path in files
        for finding in scan_file(file_path)
    ]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="AI Coding Assistant Secret Guard")
    subparsers = parser.add_subparsers(dest="subcommand", required=True)

    scan_parser = subparsers.add_parser("scan", help="scan a file or directory")
    scan_parser.add_argument("path", type=Path)

    redact_parser = subparsers.add_parser("redact", help="print a redacted file")
    redact_parser.add_argument("file", type=Path)

    run_parser = subparsers.add_parser("run", help="run a command in a workspace")
    run_parser.add_argument("--workspace", required=True, type=Path)
    run_parser.add_argument("command", nargs=argparse.REMAINDER)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    arguments = parser.parse_args(argv)

    try:
        if arguments.subcommand == "scan":
            findings = _scan_path(arguments.path)
            for path, finding in findings:
                print(_format_finding(path, finding))
            return 1 if findings else 0

        if arguments.subcommand == "redact":
            text = arguments.file.read_text(encoding="utf-8")
            sys.stdout.write(redact_text(text))
            return 0

        command = arguments.command
        if command and command[0] == "--":
            command = command[1:]
        return run_command(arguments.workspace, command)
    except (OSError, UnicodeError, ValueError) as error:
        print(f"guard: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
