"""Text and file scanning for likely secrets."""

import re
from dataclasses import dataclass
from pathlib import Path

from secret_guard.entropy import find_high_entropy_tokens
from secret_guard.patterns import ALLOWLIST_MARKERS, SECRET_PATTERNS


@dataclass(frozen=True)
class Finding:
    rule_name: str
    severity: str
    line_number: int
    matched_text: str
    start: int
    end: int


_COMPILED_PATTERNS = tuple(
    (pattern, re.compile(pattern.regex)) for pattern in SECRET_PATTERNS
)
_ENTROPY_RULE_NAME = "HIGH_ENTROPY_TOKEN"


def scan_text(text: str, enable_entropy: bool = True) -> list[Finding]:
    """Find configured secret patterns and optionally high-entropy tokens."""
    findings: list[Finding] = []
    for line_number, line in enumerate(text.splitlines(), start=1):
        if any(marker in line for marker in ALLOWLIST_MARKERS):
            continue

        regex_spans: list[tuple[int, int]] = []
        for pattern, compiled_pattern in _COMPILED_PATTERNS:
            for match in compiled_pattern.finditer(line):
                start, end = match.span()
                regex_spans.append((start, end))
                findings.append(
                    Finding(
                        rule_name=pattern.name,
                        severity=pattern.severity,
                        line_number=line_number,
                        matched_text=match.group(),
                        start=start,
                        end=end,
                    )
                )

        if enable_entropy:
            for token, start, end in find_high_entropy_tokens(line):
                if any(
                    start < regex_end and regex_start < end
                    for regex_start, regex_end in regex_spans
                ):
                    continue
                findings.append(
                    Finding(
                        rule_name=_ENTROPY_RULE_NAME,
                        severity="HIGH",
                        line_number=line_number,
                        matched_text=token,
                        start=start,
                        end=end,
                    )
                )

    return sorted(findings, key=lambda finding: (finding.line_number, finding.start))


def scan_file(file_path: str | Path) -> list[Finding]:
    """Read a UTF-8 text file and return its findings."""
    return scan_text(Path(file_path).read_text(encoding="utf-8"))