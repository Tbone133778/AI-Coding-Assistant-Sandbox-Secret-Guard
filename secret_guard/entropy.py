"""Entropy-based detection for token-like strings."""

import math
import re
from collections import Counter

_TOKEN_PATTERN = re.compile(r"[A-Za-z0-9+/=_-]{24,}")


def shannon_entropy(data: str) -> float:
    """Return the Shannon entropy, in bits, of a string."""
    if not data:
        return 0.0

    counts = Counter(data)
    length = len(data)
    return -sum(
        (count / length) * math.log2(count / length) for count in counts.values()
    )


def find_high_entropy_tokens(
    line: str, threshold: float = 4.3
) -> list[tuple[str, int, int]]:
    """Return high-entropy token matches and their half-open character offsets."""
    matches: list[tuple[str, int, int]] = []
    for match in _TOKEN_PATTERN.finditer(line):
        token = match.group()
        if "/" in token and not token.endswith("="):
            continue
        if shannon_entropy(token) >= threshold:
            matches.append((token, match.start(), match.end()))
    return matches