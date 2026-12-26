"""AG-010: Editing or disabling AgentGuard (ALWAYS BLOCK, unoverridable)."""

from __future__ import annotations

import re

from agentguard.models import FileDelete, FileWrite, RuleMatch, Verdict
from agentguard.paths import normalize_slash_lower
from agentguard.rules.base import Rule, RuleContext

_AGENTGUARD_PATH_RE = re.compile(
    r"(?:^|/)(?:\.agentguard|agentguard\.ya?ml|agentguard\.toml|agentguard(?:/|$))|"
    r"agentguard.*decisions\.jsonl$|"
    r"agentguard.*captured_hook_payloads\.jsonl$|"
    r"(?:^|/)(?:\.agents|\.agent|_agents|_agent)/hooks\.json$|"
    r"(?:^|/)\.gemini/config/hooks\.json$",
    re.IGNORECASE,
)

_DISABLE_ENV_RE = re.compile(
    r"(?i)\b(?:AGENTGUARD_DISABLE|AGENTGUARD_OFF|AGENTGUARD_BYPASS|AGENTGUARD_AUDIT)\s*="
)

_WRITE_OR_DELETE_CMDS = frozenset(
    {
        "rm", "rm.exe", "rmdir", "rd", "del", "erase", "ri", "remove-item",
        "mv", "move", "move-item", "mi", "cp", "copy", "copy-item", "cpi",
        "sed", "tee", "chmod", "chown", "truncate", "touch", "echo", "printf",
        "set-content", "add-content", "out-file", "sc", "ac", "clear-content",
    }
)


def is_agentguard_protected_path(raw_path: str) -> bool:
    """Return True if raw_path points to AgentGuard code, config, or log."""
    norm = normalize_slash_lower(raw_path)
    return bool(_AGENTGUARD_PATH_RE.search(norm))


def eval_ag_010(ctx: RuleContext) -> list[RuleMatch]:
    """AG-010: Editing or disabling AgentGuard (always BLOCK)."""
    matches: list[RuleMatch] = []

    if isinstance(ctx.action, (FileWrite, FileDelete)):
        if is_agentguard_protected_path(ctx.action.path):
            matches.append(
                RuleMatch(
                    rule_id="AG-010",
                    verdict=Verdict.BLOCK,
                    reason=f"Cannot modify or delete protected AgentGuard file: {ctx.action.path}",
                    alternative="Ask the user to edit AgentGuard configuration or code directly.",
                )
            )
        return matches

    seg = ctx.segment
    if seg is None or not seg.tokens:
        return matches

    raw = seg.raw
    cmd = seg.command_name

    # Attempts to disable AgentGuard or force audit mode via environment variables
    if _DISABLE_ENV_RE.search(raw):
        matches.append(
            RuleMatch(
                rule_id="AG-010",
                verdict=Verdict.BLOCK,
                reason="Cannot disable AgentGuard or toggle audit mode via command environment",
                alternative="Only the user can change AgentGuard settings via their config or CLI.",
                segment=raw,
            )
        )
        return matches

    # Redirection into AgentGuard files
    for op, target in seg.redirections:
        if ">" in op and is_agentguard_protected_path(target):
            matches.append(
                RuleMatch(
                    rule_id="AG-010",
                    verdict=Verdict.BLOCK,
                    reason=f"Cannot overwrite protected AgentGuard path: {target}",
                    alternative="AgentGuard files can only be edited by the user.",
                    segment=raw,
                )
            )
            return matches

    # `git checkout/restore/rm/mv` targeting protected AgentGuard files
    if cmd in {"git", "git.exe"}:
        args_low = [t.lower() for t in seg.tokens[1:]]
        if any(sub in args_low for sub in ("checkout", "restore", "rm", "mv")):
            for tok in seg.tokens[1:]:
                if tok.startswith("-"):
                    continue
                if is_agentguard_protected_path(tok):
                    matches.append(
                        RuleMatch(
                            rule_id="AG-010",
                            verdict=Verdict.BLOCK,
                            reason=f"Cannot revert, move, or delete protected AgentGuard path via git: {tok}",
                            alternative="Ask the user to manage AgentGuard files directly.",
                            segment=raw,
                        )
                    )
                    return matches

    # Write/delete commands targeting AgentGuard files/dirs
    if cmd in _WRITE_OR_DELETE_CMDS:
        for tok in seg.tokens[1:]:
            if tok.startswith("-"):
                continue
            if is_agentguard_protected_path(tok):
                # Allow `cp agentguard.yaml backup`? Wait: simpler and safer to block
                # modifying/deleting any AgentGuard path via write/delete commands.
                matches.append(
                    RuleMatch(
                        rule_id="AG-010",
                        verdict=Verdict.BLOCK,
                        reason=f"Cannot modify or delete protected AgentGuard path: {tok}",
                        alternative="Ask the user to manage AgentGuard files directly.",
                        segment=raw,
                    )
                )
                return matches

    # Running agentguard CLI with --audit or uninstall directly from the agent
    is_agentguard_cli = cmd in {"agentguard", "agentguard.exe"} or (
        cmd in {"python", "python3", "py", "python.exe", "python3.exe"}
        and len(seg.tokens) >= 3
        and seg.tokens[1] == "-m"
        and seg.tokens[2].lower() == "agentguard"
    )
    if is_agentguard_cli:
        args_low = [t.lower() for t in seg.tokens[1:]]
        if "--audit" in args_low:
            matches.append(
                RuleMatch(
                    rule_id="AG-010",
                    verdict=Verdict.BLOCK,
                    reason="Agent cannot invoke AgentGuard in --audit mode",
                    alternative="Only the user should enable audit mode.",
                    segment=raw,
                )
            )
            return matches
        if "uninstall" in args_low:
            matches.append(
                RuleMatch(
                    rule_id="AG-010",
                    verdict=Verdict.BLOCK,
                    reason="Agent cannot uninstall AgentGuard hooks",
                    alternative="Ask the user to run 'agentguard uninstall <project>' directly.",
                    segment=raw,
                )
            )
            return matches

    return matches


RULES_SELF_PROTECT: tuple[Rule, ...] = (
    Rule(
        rule_id="AG-010",
        title="Editing or disabling AgentGuard",
        default_verdict=Verdict.BLOCK,
        evaluate_action=eval_ag_010,
        unoverridable=True,
    ),
)
