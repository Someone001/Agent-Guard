"""AG-014: Writing hardcoded secrets into files + secret masking helper for logging."""

from __future__ import annotations

import re

from agentguard.models import FileWrite, RuleMatch, Verdict
from agentguard.paths import get_basename_lower
from agentguard.rules.base import Rule, RuleContext

_SECRET_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"-----BEGIN (?:RSA |DSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"), "private key block"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS access key ID"),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"), "GitHub token"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b"), "GitHub fine-grained token"),
    (re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b"), "API secret key"),
    (re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b"), "Stripe live secret key"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), "Slack token"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), "Google API key"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "JWT token"),
    (re.compile(r"\b(?:postgres|postgresql|mysql|mariadb|mongodb|redis|amqp)s?://[^:@\s\"']+:[^@\s\"']+@[^\s\"']+", re.IGNORECASE), "URI with embedded password"),
]

_ASSIGN_SECRET_RE = re.compile(
    r"""(?i)\b(password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key)\s*[:=]\s*(['"])([^'"]{8,})\2"""
)

_PLACEHOLDER_WORDS = frozenset(
    {
        "changeme", "change_me", "your_api_key", "your-api-key", "your_secret",
        "your-password", "example", "placeholder", "replace_me", "dummy", "fake",
        "testpassword", "not-a-secret", "todo", "redacted",
    }
)


def _is_placeholder(value: str) -> bool:
    low = value.strip().lower()
    if low in _PLACEHOLDER_WORDS:
        return True
    if low.startswith(("your_", "your-", "<", "${", "$", "xxx", "****", "env(")):
        return True
    if len(set(low)) <= 2:  # e.g. "xxxxxxxx"
        return True
    return False


def find_secrets_in_text(text: str) -> list[str]:
    """Return labels of hardcoded secrets detected in text."""
    found: list[str] = []
    if not text:
        return found
    for pat, label in _SECRET_PATTERNS:
        if pat.search(text):
            found.append(label)
    for m in _ASSIGN_SECRET_RE.finditer(text):
        val = m.group(3)
        if not _is_placeholder(val):
            found.append(f"hardcoded {m.group(1)}")
    return found


def mask_secrets(text: str) -> str:
    """Redact known secret patterns before writing to logs."""
    if not text:
        return text
    masked = text
    for pat, label in _SECRET_PATTERNS:
        masked = pat.sub(f"[REDACTED:{label}]", masked)

    def _mask_assign(match: re.Match[str]) -> str:
        key, quote, val = match.group(1), match.group(2), match.group(3)
        if _is_placeholder(val):
            return match.group(0)
        return f"{key}={quote}[REDACTED]{quote}"

    masked = _ASSIGN_SECRET_RE.sub(_mask_assign, masked)
    return masked


def eval_ag_014(ctx: RuleContext) -> list[RuleMatch]:
    """AG-014: Writing hardcoded secrets into files."""
    if not isinstance(ctx.action, FileWrite):
        return []

    base = get_basename_lower(ctx.action.path)
    if base in {".env.example", ".env.sample", ".env.template", ".env.dist"}:
        return []

    hits = find_secrets_in_text(ctx.action.content)
    if not hits:
        return []

    unique_hits = ", ".join(dict.fromkeys(hits))
    return [
        RuleMatch(
            rule_id="AG-014",
            verdict=Verdict.BLOCK,
            reason=f"Writing hardcoded secret ({unique_hits}) into {ctx.action.path}",
            alternative="Read secrets from environment variables (e.g. os.environ) instead of hardcoding them.",
        )
    ]


RULES_SECRETS: tuple[Rule, ...] = (
    Rule(
        rule_id="AG-014",
        title="Writing hardcoded secrets into files",
        default_verdict=Verdict.BLOCK,
        evaluate_action=eval_ag_014,
    ),
)
