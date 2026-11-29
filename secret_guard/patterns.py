"""Secret patterns used by the scanner."""

from dataclasses import dataclass


@dataclass(frozen=True)
class SecretPattern:
    name: str
    regex: str
    severity: str


SECRET_PATTERNS = (
    SecretPattern("OPENAI_STYLE_KEY", r"\bsk-[A-Za-z0-9_-]{20,}\b", "HIGH"),
    SecretPattern(
        "GITHUB_TOKEN",
        r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b",
        "HIGH",
    ),
    SecretPattern("AWS_ACCESS_KEY_ID", r"\bAKIA[0-9A-Z]{16}\b", "HIGH"),
    SecretPattern(
        "PRIVATE_KEY_BLOCK",
        r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
        "CRITICAL",
    ),
    SecretPattern(
        "DATABASE_URI_WITH_CREDENTIALS",
        r"\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis)://[^:\s]+:[^@\s]+@[^\s]+",
        "HIGH",
    ),
)

ALLOWLIST_MARKERS = (
    "YOUR_API_KEY",
    "EXAMPLE_KEY",
    "DUMMY_TOKEN",
    "secret-guard:ignore",
)