"""AgentGuard Stage 1 decision engine."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Iterable, Optional

from agentguard.models import (
    Action,
    Decision,
    FileDelete,
    FileRead,
    FileWrite,
    RuleMatch,
    ShellCommand,
    Verdict,
)
from agentguard.parser import CommandSegment, ParseError, Pipeline, parse_command, unwrap_nested_command
from agentguard.paths import resolve_path
from agentguard.rules import ALL_RULES, RULES_BY_ID
from agentguard.rules.base import Rule, RuleContext

_MAX_NESTING_DEPTH = 6
_ASSIGN_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$")
_VAR_REF_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)")
_CD_COMMANDS = frozenset({"cd", "chdir", "pushd", "set-location", "sl"})


def _update_cwd(seg: CommandSegment, current_cwd: Path, project_root: Path) -> Optional[Path]:
    """If seg is a directory change (cd, pushd, Set-Location), return the new cwd."""
    if seg.command_name not in _CD_COMMANDS:
        return None
    if len(seg.tokens) == 1:
        return Path.home().resolve(strict=False)
    target = None
    for tok in seg.tokens[1:]:
        if tok.lower() in {"-path", "-literalpath"}:
            continue
        if tok.startswith("-"):
            continue
        target = tok
        break
    if target is None or target == "-":
        return project_root
    return resolve_path(target, current_cwd)


def _expand_tracked_vars(text: str, env_vars: dict[str, str]) -> str:
    if not env_vars or "$" not in text:
        return text

    def _sub(match: re.Match[str]) -> str:
        name = match.group(1) or match.group(2)
        return env_vars.get(name, match.group(0))

    return _VAR_REF_RE.sub(_sub, text)


def _extract_xargs_command(seg: CommandSegment, prev_seg: Optional[CommandSegment]) -> Optional[tuple[str, str]]:
    """If seg is `xargs [flags] <cmd> [args...]`, reconstruct the inner command
    with literal arguments piped from echo/printf when available.
    """
    if seg.command_name not in {"xargs", "xargs.exe"}:
        return None
    idx = 1
    tokens = seg.tokens
    flags_with_arg = {"-I", "-i", "-L", "-l", "-n", "-P", "-d", "-E", "-a", "-s", "--delimiter", "--max-args", "--replace"}
    while idx < len(tokens):
        t = tokens[idx]
        if t in flags_with_arg and idx + 1 < len(tokens):
            idx += 2
            continue
        if t.startswith("-"):
            idx += 1
            continue
        break
    if idx >= len(tokens):
        return None
    inner_parts = list(tokens[idx:])
    if prev_seg is not None and prev_seg.tokens:
        if prev_seg.command_name in {"echo", "printf"}:
            piped_args = [t for t in prev_seg.tokens[1:] if not (prev_seg.command_name == "echo" and t == "-n")]
            inner_parts.extend(piped_args)
    return " ".join(inner_parts), seg.shell


def _apply_shell_rules(
    command: str,
    shell: str,
    project_root: Path,
    action: ShellCommand,
    rules: tuple[Rule, ...],
    depth: int,
    matches: list[RuleMatch],
    env_vars: Optional[dict[str, str]] = None,
) -> None:
    if depth > _MAX_NESTING_DEPTH:
        matches.append(
            RuleMatch(
                rule_id="AG-PARSE",
                verdict=Verdict.ASK,
                reason="Command nesting exceeded safe inspection depth",
                alternative="Simplify the nested shell invocation so it can be audited.",
                segment=command,
            )
        )
        return

    vars_map = dict(env_vars) if env_vars is not None else {}
    current_cwd = resolve_path(action.cwd, project_root) if action.cwd else project_root
    parsed = parse_command(command, shell=shell)
    for pipeline in parsed.pipelines:
        for seg_idx, seg in enumerate(pipeline.segments):
            # Track simple bash variable assignments like `X=rm`
            if parsed.shell == "bash" and len(seg.tokens) == 1:
                m_assign = _ASSIGN_RE.match(seg.tokens[0])
                if m_assign:
                    vars_map[m_assign.group(1)] = m_assign.group(2)
                    continue

            # Expand previously assigned variables inside this command string
            eval_seg = seg
            if vars_map and seg.tokens:
                expanded_tokens = tuple(_expand_tracked_vars(t, vars_map) for t in seg.tokens)
                if expanded_tokens != seg.tokens:
                    eval_seg = CommandSegment(
                        raw=_expand_tracked_vars(seg.raw, vars_map),
                        tokens=expanded_tokens,
                        shell=seg.shell,
                        pipe_from=seg.pipe_from,
                        pipe_to=seg.pipe_to,
                        redirections=seg.redirections,
                        substitutions=seg.substitutions,
                    )

            # Track directory changes (cd, pushd, Set-Location) across chained commands
            new_cwd = _update_cwd(eval_seg, current_cwd, project_root)
            if new_cwd is not None:
                current_cwd = new_cwd

            # Flag unresolved dynamic command names like `$X -rf ~` as ASK
            if eval_seg.tokens and eval_seg.tokens[0].startswith("$") and not eval_seg.tokens[0].lower().startswith("$env:"):
                matches.append(
                    RuleMatch(
                        rule_id="AG-PARSE",
                        verdict=Verdict.ASK,
                        reason=f"Dynamic command name cannot be verified statically: {eval_seg.tokens[0]}",
                        alternative="Invoke the command directly by name instead of via a variable.",
                        segment=eval_seg.raw,
                    )
                )

            ctx = RuleContext(
                project_root=project_root,
                action=action,
                segment=eval_seg,
                pipeline=pipeline,
                cwd=current_cwd,
            )
            for rule in rules:
                try:
                    hits = rule.evaluate_action(ctx)
                except Exception as exc:
                    matches.append(
                        RuleMatch(
                            rule_id="AG-ERROR",
                            verdict=Verdict.ASK,
                            reason=f"Rule {rule.rule_id} failed safely: {exc}",
                            segment=eval_seg.raw,
                        )
                    )
                    continue
                matches.extend(hits)

            # Inspect `xargs <cmd>` with literal piped args (e.g. `echo ~ | xargs rm -rf`)
            prev_seg = pipeline.segments[seg_idx - 1] if seg_idx > 0 else None
            xargs_inner = _extract_xargs_command(eval_seg, prev_seg)
            if xargs_inner is not None:
                x_cmd, x_shell = xargs_inner
                _apply_shell_rules(
                    x_cmd,
                    x_shell,
                    project_root,
                    action,
                    rules,
                    depth + 1,
                    matches,
                    vars_map,
                )

            # Inspect nested command substitutions like $(...) or `...`
            for sub in eval_seg.substitutions:
                sub_stripped = sub.strip()
                if sub_stripped:
                    _apply_shell_rules(
                        sub_stripped,
                        parsed.shell,
                        project_root,
                        action,
                        rules,
                        depth + 1,
                        matches,
                        vars_map,
                    )

            # Inspect wrapper/nested shells like `bash -c "..."`, `sudo ...`, `env ...`, `pwsh -Command ...`
            nested = unwrap_nested_command(eval_seg)
            if nested is not None:
                inner_cmd, inner_shell = nested
                _apply_shell_rules(
                    inner_cmd,
                    inner_shell,
                    project_root,
                    action,
                    rules,
                    depth + 1,
                    matches,
                    vars_map,
                )


def check(
    action: Action,
    project_root: str | Path,
    *,
    rules: Optional[Iterable[Rule]] = None,
) -> Decision:
    """Evaluate an action against AgentGuard rules without executing anything.

    Always fails safe to ASK on parse errors or unexpected internal exceptions.
    """
    try:
        root = Path(project_root).resolve(strict=False)
        active_rules = tuple(rules) if rules is not None else ALL_RULES
        matches: list[RuleMatch] = []

        if isinstance(action, ShellCommand):
            try:
                _apply_shell_rules(
                    action.command,
                    action.shell,
                    root,
                    action,
                    active_rules,
                    depth=0,
                    matches=matches,
                )
            except ParseError as exc:
                return Decision(
                    verdict=Verdict.ASK,
                    rule_id="AG-PARSE",
                    reason=f"Could not parse command safely: {exc}",
                    alternative="Rewrite the command using simpler bash or PowerShell syntax.",
                    matches=tuple(matches),
                )
        elif isinstance(action, (FileRead, FileWrite, FileDelete)):
            ctx = RuleContext(project_root=root, action=action)
            for rule in active_rules:
                try:
                    hits = rule.evaluate_action(ctx)
                except Exception as exc:
                    matches.append(
                        RuleMatch(
                            rule_id="AG-ERROR",
                            verdict=Verdict.ASK,
                            reason=f"Rule {rule.rule_id} failed safely: {exc}",
                        )
                    )
                    continue
                matches.extend(hits)
        else:
            return Decision(
                verdict=Verdict.ASK,
                rule_id="AG-ERROR",
                reason=f"Unsupported action type: {type(action).__name__}",
            )

        if not matches:
            return Decision(
                verdict=Verdict.ALLOW,
                rule_id=None,
                reason="Allowed: no safety rule matched.",
            )

        # Pick the highest-severity match (BLOCK > ASK > ALLOW)
        top = max(matches, key=lambda m: m.verdict)
        return Decision(
            verdict=top.verdict,
            rule_id=top.rule_id,
            reason=top.reason,
            alternative=top.alternative,
            matches=tuple(matches),
        )
    except Exception as exc:
        # Global fail-safe: guard errors never fail open
        return Decision(
            verdict=Verdict.ASK,
            rule_id="AG-ERROR",
            reason=f"AgentGuard encountered an unexpected error: {exc}",
        )


__all__ = ["check", "RULES_BY_ID"]
