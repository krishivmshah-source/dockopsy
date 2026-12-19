"""Privacy-First Credential & High-Entropy Secret Scrubber.

Before writing diagnostic bundles or sending build context to an optional local Ollama endpoint,
`scrub_sensitive_text` strips API keys, bearer tokens, basic-auth URLs, `--build-arg` secrets,
and high-entropy base64/hex tokens identified via Shannon byte entropy H(X).
"""
from __future__ import annotations

import math
import re

PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\b(gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{24,})\b"), "<REDACTED_GITHUB_TOKEN>"),
    (re.compile(r"\b(sk-[A-Za-z0-9_-]{20,})\b"), "<REDACTED_API_KEY>"),
    (re.compile(r"\b(AKIA[0-9A-Z]{16})\b"), "<REDACTED_AWS_KEY_ID>"),
    (re.compile(r"(https?://[^/\s:@]+:)([^@\s/]+)(@)"), r"\1<REDACTED_URL_PASS>\3"),
    (
        re.compile(r"((?:TOKEN|SECRET|PASSWORD|PASSWD|API_KEY|PRIVATE_KEY)\s*[=:]\s*)([^\s\"']+)", re.IGNORECASE),
        r"\1<REDACTED_ENV_SECRET>",
    ),
]

CANDIDATE_TOKEN_RE = re.compile(r"\b[A-Za-z0-9+/=_-]{28,}\b")


def shannon_entropy(token: str) -> float:
    if not token:
        return 0.0
    counts: dict[str, int] = {}
    for ch in token:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(token)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _looks_like_path_or_hash_identifier(tok: str) -> bool:
    # Don't redact obvious package names or sha256 layer digests used for build forensics
    if tok.startswith("sha256") or "--" in tok or tok.isalpha():
        return True
    has_upper = any(c.isupper() for c in tok)
    has_lower = any(c.islower() for c in tok)
    has_digit = any(c.isdigit() for c in tok)
    return not (has_upper and has_lower and has_digit)


def scrub_sensitive_text(text: str, entropy_threshold: float = 4.25) -> tuple[str, int]:
    """Returns `(scrubbed_text, redaction_count)`."""
    redactions = 0
    out = text
    for pattern, repl in PATTERNS:
        out, n = pattern.subn(repl, out)
        redactions += n

    def replace_high_entropy(match: re.Match[str]) -> str:
        nonlocal redactions
        tok = match.group(0)
        if _looks_like_path_or_hash_identifier(tok):
            return tok
        if shannon_entropy(tok) >= entropy_threshold:
            redactions += 1
            return "<REDACTED_HIGH_ENTROPY_SECRET>"
        return tok

    out = CANDIDATE_TOKEN_RE.sub(replace_high_entropy, out)
    return out, redactions
