"""Redaction helpers for scanner findings."""

from secret_guard.scanner import Finding, scan_text


def redact_text(text: str, enable_entropy: bool = True) -> str:
    """Replace each matched secret with a rule-labelled redaction marker."""
    lines = text.splitlines(keepends=True)
    findings = scan_text(text, enable_entropy=enable_entropy)
    by_line: dict[int, list[Finding]] = {}
    for finding in findings:
        by_line.setdefault(finding.line_number, []).append(finding)

    for line_number, line_findings in by_line.items():
        line_index = line_number - 1
        line = lines[line_index]
        for finding in sorted(
            line_findings,
            key=lambda item: (item.start, item.end),
            reverse=True,
        ):
            replacement = f"[REDACTED:{finding.rule_name}]"
            line = line[: finding.start] + replacement + line[finding.end :]
        lines[line_index] = line

    return "".join(lines)