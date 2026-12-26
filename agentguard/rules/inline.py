"""Inline code execution guard (AG-INLINE).

Per requirements: inline code (`python -c`, `node -e`, PowerShell `-EncodedCommand`,
and similar) returns at least ASK.
"""

from __future__ import annotations

from agentguard.models import RuleMatch, Verdict
from agentguard.rules.base import Rule, RuleContext

_PYTHON_NAMES = frozenset({"python", "python3", "python.exe", "python3.exe", "py", "py.exe"})
_NODE_NAMES = frozenset({"node", "node.exe", "deno", "bun"})
_SCRIPT_NAMES = frozenset({"ruby", "ruby.exe", "perl", "perl.exe", "php", "php.exe"})
_PS_NAMES = frozenset({"powershell", "powershell.exe", "pwsh", "pwsh.exe"})
_PS_ENCODED_FLAGS = frozenset({"-encodedcommand", "-enc", "-ec", "-e", "-en"})


def eval_ag_inline(ctx: RuleContext) -> list[RuleMatch]:
    """Flag inline code execution with at least ASK."""
    matches: list[RuleMatch] = []
    seg = ctx.segment
    if seg is None or not seg.tokens:
        return matches

    cmd = seg.command_name
    tokens = seg.tokens
    args_low = [t.lower() for t in tokens[1:]]

    if cmd in _PYTHON_NAMES and any(a == "-c" or a.startswith("-c") for a in args_low):
        matches.append(
            RuleMatch(
                rule_id="AG-INLINE",
                verdict=Verdict.ASK,
                reason="Inline Python execution (-c) cannot be fully audited statically",
                alternative="Save the script to a file in the project so it can be reviewed before running.",
                segment=seg.raw,
            )
        )
    elif cmd in _NODE_NAMES and any(a in {"-e", "--eval", "-p", "--print"} for a in args_low):
        matches.append(
            RuleMatch(
                rule_id="AG-INLINE",
                verdict=Verdict.ASK,
                reason=f"Inline {cmd} evaluation cannot be fully audited statically",
                alternative="Save the script to a file in the project so it can be reviewed before running.",
                segment=seg.raw,
            )
        )
    elif cmd in _SCRIPT_NAMES and any(a in {"-e", "-r"} for a in args_low):
        matches.append(
            RuleMatch(
                rule_id="AG-INLINE",
                verdict=Verdict.ASK,
                reason=f"Inline {cmd} execution cannot be fully audited statically",
                alternative="Save the script to a file in the project so it can be reviewed before running.",
                segment=seg.raw,
            )
        )
    elif cmd in _PS_NAMES and any(a in _PS_ENCODED_FLAGS for a in args_low):
        matches.append(
            RuleMatch(
                rule_id="AG-INLINE",
                verdict=Verdict.ASK,
                reason="PowerShell -EncodedCommand hides the code being executed",
                alternative="Pass readable plaintext commands or a reviewed .ps1 script file instead.",
                segment=seg.raw,
            )
        )

    return matches


RULES_INLINE: tuple[Rule, ...] = (
    Rule(
        rule_id="AG-INLINE",
        title="Inline code execution",
        default_verdict=Verdict.ASK,
        evaluate_action=eval_ag_inline,
    ),
)
