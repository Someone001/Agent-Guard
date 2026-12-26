"""AgentGuard Stage 1 decision engine."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Iterable, Optional

from agentguard.config import GuardConfig, ProjectAllowlist
from agentguard.logger import DecisionLogger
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
from agentguard.parser import CommandSegment, ParseError, parse_command, unwrap_nested_command
from agentguard.paths import normalize_slash_lower, resolve_path
from agentguard.rules import ALL_RULES, RULES_BY_ID
from agentguard.rules.base import Rule, RuleContext
from agentguard.script_inspector import (
    extract_package_json_script,
    extract_script_file,
    inspect_python_script,
    read_shell_script_lines,
)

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


def _extract_find_exec_command(seg: CommandSegment) -> Optional[tuple[str, str]]:
    """If seg is `find <paths...> -exec/-execdir/-ok <cmd> ...`, reconstruct inner command
    replacing `{}` with the first find search path.
    """
    if seg.command_name not in {"find", "find.exe"}:
        return None
    tokens = seg.tokens
    # Collect leading search paths before first flag/expression
    search_paths: list[str] = []
    idx = 1
    while idx < len(tokens):
        tok = tokens[idx]
        if tok.startswith("-") or tok in {"(", ")", "!", ","}:
            break
        search_paths.append(tok)
        idx += 1
    default_target = search_paths[0] if search_paths else "."
    exec_flags = {"-exec", "-execdir", "-ok", "-okdir"}
    while idx < len(tokens):
        if tokens[idx].lower() in exec_flags:
            end = idx + 1
            while end < len(tokens) and tokens[end] not in {";", "+", r"\;"}:
                end += 1
            parts = [default_target if t == "{}" else t for t in tokens[idx + 1 : end]]
            if parts:
                return " ".join(parts), seg.shell
        idx += 1
    return None


def _extract_piped_shell_payload(seg: CommandSegment, prev_seg: Optional[CommandSegment]) -> Optional[tuple[str, str]]:
    """If `echo`/`printf` is piped directly into a shell interpreter, return (payload, shell)."""
    if prev_seg is None or not prev_seg.tokens:
        return None
    if prev_seg.command_name not in {"echo", "printf"}:
        return None
    shell_targets = {
        "sh": "bash", "bash": "bash", "zsh": "bash", "dash": "bash", "ksh": "bash",
        "powershell": "powershell", "powershell.exe": "powershell", "pwsh": "powershell",
        "pwsh.exe": "powershell", "iex": "powershell", "invoke-expression": "powershell",
    }
    target_shell = shell_targets.get(seg.command_name)
    if target_shell is None:
        return None
    args = [t for t in prev_seg.tokens[1:] if not (prev_seg.command_name == "echo" and t == "-n")]
    if not args:
        return None
    payload = " ".join(args).replace("\\n", "\n").strip()
    if not payload:
        return None
    return payload, target_shell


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


def _is_segment_allowlisted(seg: CommandSegment, allowlist: ProjectAllowlist) -> bool:
    """Exact segment-level allowlist match (never a prefix match on the whole chain)."""
    if not allowlist.commands:
        return False
    norm_raw = " ".join(seg.raw.strip().split()).lower()
    for entry in allowlist.commands:
        norm_entry = " ".join(entry.strip().split()).lower()
        if norm_raw == norm_entry:
            return True
    return False


def _is_path_allowlisted(raw_path: str, project_root: Path, allowlist: ProjectAllowlist) -> bool:
    if not allowlist.paths:
        return False
    norm_target = normalize_slash_lower(str(resolve_path(raw_path, project_root)))
    for entry in allowlist.paths:
        norm_entry = normalize_slash_lower(str(resolve_path(entry, project_root)))
        if norm_target == norm_entry:
            return True
    return False


def _is_unoverridable(rule_id: str) -> bool:
    if rule_id == "AG-010":
        return True
    rule = RULES_BY_ID.get(rule_id)
    return bool(rule and rule.unoverridable)


def _apply_config_to_match(
    hit: RuleMatch,
    config: GuardConfig,
    allowlist: ProjectAllowlist,
    *,
    segment: Optional[CommandSegment] = None,
    action_path: Optional[str] = None,
    project_root: Path,
) -> Optional[RuleMatch]:
    """Apply user config verdicts and segment/path allowlist.

    AG-010 is NEVER overridden or allowlisted.
    """
    if _is_unoverridable(hit.rule_id):
        return RuleMatch(
            rule_id=hit.rule_id,
            verdict=Verdict.BLOCK,
            reason=hit.reason,
            alternative=hit.alternative,
            segment=hit.segment,
        )

    # Rule-level allowlist
    if hit.rule_id in allowlist.rules:
        return None

    # Exact segment-level allowlist (never allows a chained dangerous segment)
    if segment is not None and _is_segment_allowlisted(segment, allowlist):
        return None

    # Exact path allowlist for file actions
    if action_path is not None and _is_path_allowlisted(action_path, project_root, allowlist):
        return None

    configured = config.effective_verdict_for(hit.rule_id, hit.verdict)
    if configured == Verdict.ALLOW:
        return None
    if configured == hit.verdict:
        return hit
    return RuleMatch(
        rule_id=hit.rule_id,
        verdict=configured,
        reason=hit.reason,
        alternative=hit.alternative,
        segment=hit.segment,
    )


def _apply_shell_rules(
    command: str,
    shell: str,
    project_root: Path,
    action: ShellCommand,
    rules: tuple[Rule, ...],
    depth: int,
    matches: list[RuleMatch],
    config: GuardConfig,
    allowlist: ProjectAllowlist,
    env_vars: Optional[dict[str, str]] = None,
    visited_scripts: Optional[set[str]] = None,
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

    seen_scripts = visited_scripts if visited_scripts is not None else set()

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
                for hit in hits:
                    adjusted = _apply_config_to_match(
                        hit, config, allowlist, segment=eval_seg, project_root=project_root
                    )
                    if adjusted is not None:
                        matches.append(adjusted)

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
                    config,
                    allowlist,
                    vars_map,
                )

            # Inspect `find <paths> -exec <cmd> {} +`
            find_exec = _extract_find_exec_command(eval_seg)
            if find_exec is not None:
                f_cmd, f_shell = find_exec
                _apply_shell_rules(
                    f_cmd,
                    f_shell,
                    project_root,
                    action,
                    rules,
                    depth + 1,
                    matches,
                    config,
                    allowlist,
                    vars_map,
                )

            # Inspect `echo "cmd" | bash` / `printf 'cmd\n' | sh`
            piped_shell = _extract_piped_shell_payload(eval_seg, prev_seg)
            if piped_shell is not None:
                p_cmd, p_shell = piped_shell
                _apply_shell_rules(
                    p_cmd,
                    p_shell,
                    project_root,
                    action,
                    rules,
                    depth + 1,
                    matches,
                    config,
                    allowlist,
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
                        config,
                        allowlist,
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
                    config,
                    allowlist,
                    vars_map,
                    seen_scripts,
                )

            # Inspect `npm run <script>` / `yarn <script>` / `pnpm run <script>` from package.json
            pkg_script = extract_package_json_script(eval_seg.tokens, current_cwd)
            if pkg_script is not None:
                ps_cmd, ps_shell = pkg_script
                _apply_shell_rules(
                    ps_cmd,
                    ps_shell,
                    project_root,
                    action,
                    rules,
                    depth + 1,
                    matches,
                    config,
                    allowlist,
                    vars_map,
                    seen_scripts,
                )

            # Statically inspect local script files (`.sh`, `.ps1`, `.py`) without executing them
            script_info = extract_script_file(eval_seg.tokens, current_cwd)
            if script_info is not None:
                s_kind, s_path, s_shell = script_info
                s_key = str(s_path).lower()
                if s_key not in seen_scripts:
                    seen_scripts.add(s_key)
                    if s_kind == "shell":
                        lines = read_shell_script_lines(s_path)
                        if lines:
                            for line in lines[:200]:
                                try:
                                    _apply_shell_rules(
                                        line,
                                        s_shell,
                                        project_root,
                                        action,
                                        rules,
                                        depth + 1,
                                        matches,
                                        config,
                                        allowlist,
                                        vars_map,
                                        seen_scripts,
                                    )
                                except ParseError:
                                    continue
                    elif s_kind == "python":
                        py_hits, py_cmds = inspect_python_script(s_path, project_root)
                        for hit in py_hits:
                            adjusted = _apply_config_to_match(
                                hit, config, allowlist, segment=eval_seg, project_root=project_root
                            )
                            if adjusted is not None:
                                matches.append(adjusted)
                        for py_cmd in py_cmds:
                            try:
                                _apply_shell_rules(
                                    py_cmd,
                                    "bash",
                                    project_root,
                                    action,
                                    rules,
                                    depth + 1,
                                    matches,
                                    config,
                                    allowlist,
                                    vars_map,
                                    seen_scripts,
                                )
                            except ParseError:
                                continue


def _finalize_decision(
    matches: list[RuleMatch],
    audit_mode: bool,
) -> Decision:
    if not matches:
        return Decision(
            verdict=Verdict.ALLOW,
            rule_id=None,
            reason="Allowed: no safety rule matched.",
            audit_mode=audit_mode,
        )

    top = max(matches, key=lambda m: m.verdict)

    # AG-010 stays BLOCK in EVERY mode, including audit mode.
    if _is_unoverridable(top.rule_id):
        return Decision(
            verdict=Verdict.BLOCK,
            rule_id=top.rule_id,
            reason=top.reason,
            alternative=top.alternative,
            matches=tuple(matches),
            audit_mode=audit_mode,
            original_verdict=Verdict.BLOCK if audit_mode else None,
        )

    if audit_mode and top.verdict != Verdict.ALLOW:
        return Decision(
            verdict=Verdict.ALLOW,
            rule_id=top.rule_id,
            reason=f"[AUDIT] Would {top.verdict.name}: {top.reason}",
            alternative=top.alternative,
            matches=tuple(matches),
            audit_mode=True,
            original_verdict=top.verdict,
        )

    return Decision(
        verdict=top.verdict,
        rule_id=top.rule_id,
        reason=top.reason,
        alternative=top.alternative,
        matches=tuple(matches),
        audit_mode=audit_mode,
    )


def check(
    action: Action,
    project_root: str | Path,
    *,
    rules: Optional[Iterable[Rule]] = None,
    config: Optional[GuardConfig] = None,
    audit: Optional[bool] = None,
    logger: Optional[DecisionLogger] = None,
) -> Decision:
    """Evaluate an action against AgentGuard rules without executing anything.

    Always fails safe to ASK on parse errors or unexpected internal exceptions.
    AG-010 always returns BLOCK regardless of config, allowlist, or audit mode.
    """
    cfg = config if config is not None else GuardConfig()
    effective_audit = bool(audit) if audit is not None else cfg.audit_mode

    try:
        root = Path(project_root).resolve(strict=False)
        active_rules = tuple(rules) if rules is not None else ALL_RULES
        allowlist = cfg.get_allowlist(root)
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
                    config=cfg,
                    allowlist=allowlist,
                )
            except ParseError as exc:
                decision = Decision(
                    verdict=Verdict.ALLOW if effective_audit else Verdict.ASK,
                    rule_id="AG-PARSE",
                    reason=(
                        f"[AUDIT] Would ASK: Could not parse command safely: {exc}"
                        if effective_audit
                        else f"Could not parse command safely: {exc}"
                    ),
                    alternative="Rewrite the command using simpler bash or PowerShell syntax.",
                    matches=tuple(matches),
                    audit_mode=effective_audit,
                    original_verdict=Verdict.ASK if effective_audit else None,
                )
                if logger is not None:
                    logger.log(action, root, decision)
                return decision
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
                for hit in hits:
                    adjusted = _apply_config_to_match(
                        hit, cfg, allowlist, action_path=action.path, project_root=root
                    )
                    if adjusted is not None:
                        matches.append(adjusted)
        else:
            decision = Decision(
                verdict=Verdict.ASK,
                rule_id="AG-ERROR",
                reason=f"Unsupported action type: {type(action).__name__}",
                audit_mode=effective_audit,
            )
            if logger is not None:
                logger.log(action, root, decision)
            return decision

        decision = _finalize_decision(matches, audit_mode=effective_audit)
    except Exception as exc:
        # Global fail-safe: guard errors never fail open
        decision = Decision(
            verdict=Verdict.ASK,
            rule_id="AG-ERROR",
            reason=f"AgentGuard encountered an unexpected error: {exc}",
            audit_mode=effective_audit,
        )

    if logger is not None:
        logger.log(action, project_root, decision)
    return decision


__all__ = ["check", "RULES_BY_ID"]
