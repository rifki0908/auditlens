"""Shannon entropy calculator for detecting high-entropy strings (potential secrets)."""

import math
import re
from collections import Counter
from typing import List, Optional


def shannon_entropy(data: str) -> float:
    """Calculate Shannon entropy of a string.

    Returns bits per character. Higher values indicate more randomness.
    Typical ranges:
      - English text: 3.5-5.0
      - Base64 data: ~6.0
      - Random hex: ~4.0
      - Random alphanumeric: ~5.2
      - Password-like: 4.5-6.0
    """
    if not data:
        return 0.0

    freq = Counter(data)
    length = len(data)

    entropy = 0.0
    for count in freq.values():
        p = count / length
        if p > 0:
            entropy -= p * math.log2(p)

    return entropy


def is_high_entropy(
    text: str,
    threshold: float = 4.5,
    min_length: int = 16,
) -> bool:
    """Check if a string has high entropy (likely a secret).

    Args:
        text: String to analyze
        threshold: Minimum entropy to flag (default 4.5)
        min_length: Minimum string length to consider (default 16)
    """
    if len(text) < min_length:
        return False
    return shannon_entropy(text) >= threshold


# Token-like patterns to extract from lines for entropy analysis
_TOKEN_RE = re.compile(
    r"""
    (?:
        [A-Za-z0-9+/=_\-]{16,}   # Base64-like or token-like
      | [0-9a-fA-F]{16,}          # Hex strings
      | [A-Za-z0-9]{16,}          # Alphanumeric tokens
    )
    """,
    re.VERBOSE,
)

# Skip common non-secret tokens
_SKIP_PREFIXES = (
    "0000000000000000",  # Git null sha
    "ffffffffffffffff",  # Common placeholder
)
_SKIP_WORDS = {
    "lorem", "ipsum", "dolor", "sit", "amet", "consectetur",
    "adipiscing", "elit", "sed", "do", "eiusmod", "tempor",
    "incididunt", "ut", "labore", "et", "dolore", "magna",
    "aliqua",
}


def extract_high_entropy_tokens(
    line: str,
    threshold: float = 4.5,
    min_length: int = 16,
) -> List[dict]:
    """Extract high-entropy tokens from a line of text.

    Returns list of dicts with token, entropy, and position.
    """
    results = []
    for m in _TOKEN_RE.finditer(line):
        token = m.group(0)

        # Skip known non-secret patterns
        lower = token.lower()
        if any(lower.startswith(p) for p in _SKIP_PREFIXES):
            continue
        if lower in _SKIP_WORDS:
            continue

        ent = shannon_entropy(token)
        if ent >= threshold and len(token) >= min_length:
            results.append({
                "token": token[:60] + ("..." if len(token) > 60 else ""),
                "entropy": round(ent, 3),
                "start": m.start(),
                "end": m.end(),
                "length": len(token),
            })
    return results


def analyze_string(text: str) -> dict:
    """Full entropy analysis of a string. Returns detailed stats."""
    return {
        "length": len(text),
        "entropy": round(shannon_entropy(text), 3),
        "unique_chars": len(set(text)),
        "charset": _classify_charset(text),
        "is_suspicious": is_high_entropy(text),
    }


def _classify_charset(text: str) -> str:
    """Classify the character set of a string."""
    if re.fullmatch(r"[0-9]+", text):
        return "numeric"
    if re.fullmatch(r"[0-9a-fA-F]+", text):
        return "hexadecimal"
    if re.fullmatch(r"[A-Za-z]+", text):
        return "alphabetic"
    if re.fullmatch(r"[A-Za-z0-9_\-]+", text):
        return "alphanumeric"
    if re.fullmatch(r"[A-Za-z0-9+/=]+", text):
        return "base64"
    return "mixed"
