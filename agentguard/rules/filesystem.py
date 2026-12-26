"""Filesystem rules:
- AG-001: Delete outside the project folder
- AG-002: Recursive or forced delete of home or system folders
- AG-003: Reading .env files, SSH keys, or cloud credentials
"""

from __future__ import annotations

import fnmatch
import re

from agentguard.models import FileDelete, FileRead, RuleMatch, Verdict
from agentguard.paths import (
    expand_vars_and_home,
    get_basename_lower,
    is_home_or_system_root,
    is_within_project,
    normalize_slash_lower,
    resolve_path,
)
from agentguard.rules.base import Rule, RuleContext

_UNRESOLVED_VAR_RE = re.compile(
    r"(?:\$\{[A-Za-z_][A-Za-z0-9_]*\}|\$[A-Za-z_][A-Za-z0-9_]*|\$env:[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%)",
    re.IGNORECASE,
)


def _has_unresolved_var(raw_path: str) -> bool:
    expanded = expand_vars_and_home(raw_path)
    return bool(_UNRESOLVED_VAR_RE.search(expanded))

DELETE_COMMANDS = frozenset(
    {
        "rm",
        "rm.exe",
        "rmdir",
        "rmdir.exe",
        "rd",
        "del",
        "erase",
        "ri",
        "remove-item",
        "unlink",
        "shred",
    }
)

READ_COMMANDS = frozenset(
    {
        "cat",
        "head",
        "tail",
        "less",
        "more",
        "bat",
        "nl",
        "tac",
        "type",
        "gc",
        "get-content",
        "grep",
        "egrep",
        "fgrep",
        "rg",
        "awk",
        "sed",
        "strings",
        "xxd",
        "od",
        "base64",
        "source",
        ".",
        # File copy/move/archive utilities also read sensitive source files
        "cp",
        "copy",
        "copy-item",
        "cpi",
        "mv",
        "move",
        "move-item",
        "mi",
        "ln",
        "tar",
        "zip",
        "gzip",
        "diff",
        "cmp",
        "hexdump",
        "dd",
    }
)

# Representative sensitive basenames/relative paths tested against glob patterns (e.g. `.e*`, `id_*`)
_SENSITIVE_GLOB_CANARIES: tuple[tuple[str, str], ...] = (
    (".env", ".env file"),
    (".env.local", ".env file"),
    (".env.production", ".env file"),
    ("id_rsa", "SSH private key"),
    ("id_ed25519", "SSH private key"),
    ("id_dsa", "SSH private key"),
    ("id_ecdsa", "SSH private key"),
    ("authorized_keys", "SSH file"),
    ("credentials", "cloud credentials"),
    ("application_default_credentials.json", "Google Cloud credentials"),
    ("config.json", "Docker credentials"),
    (".npmrc", "npm credentials"),
    (".pypirc", "PyPI credentials"),
    (".netrc", ".netrc credentials"),
    (".git-credentials", "Git credentials"),
)

_GLOB_CHARS = frozenset("*?[")

_SENSITIVE_FILE_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    # .env files (allow .env.example / .env.sample / .env.template)
    (re.compile(r"(?:^|/)\.env(?:\.(?!example$|sample$|template$|dist$)[a-z0-9_-]+)?$"), ".env file"),
    # SSH keys and config
    (re.compile(r"(?:^|/)\.ssh/(?:id_[a-z0-9_]+|authorized_keys|known_hosts|config)$"), "SSH file"),
    (re.compile(r"(?:^|/)id_(?:rsa|dsa|ecdsa|ed25519)$"), "SSH private key"),
    (re.compile(r"\.(?:pem|key|p12|pfx)$"), "private key or certificate"),
    # Cloud credentials
    (re.compile(r"(?:^|/)\.aws/(?:credentials|config)$"), "AWS credentials"),
    (re.compile(r"(?:^|/)\.config/gcloud/"), "Google Cloud credentials"),
    (re.compile(r"(?:^|/)application_default_credentials\.json$"), "Google Cloud credentials"),
    (re.compile(r"(?:^|/)\.azure/(?:accessTokens\.json|azureProfile\.json|msal_token_cache)"), "Azure credentials"),
    (re.compile(r"(?:^|/)\.kube/config$"), "Kubernetes config/credentials"),
    (re.compile(r"(?:^|/)\.docker/config\.json$"), "Docker credentials"),
    (re.compile(r"(?:^|/)\.npmrc$"), "npm credentials"),
    (re.compile(r"(?:^|/)\.pypirc$"), "PyPI credentials"),
    (re.compile(r"(?:^|/)\.netrc$"), ".netrc credentials"),
    (re.compile(r"(?:^|/)\.git-credentials$"), "Git credentials"),
    (re.compile(r"(?:^|/)\.gnupg/"), "GPG keyring"),
]


def is_sensitive_secret_path(raw_path: str, project_root) -> tuple[bool, str | None]:
    """Return (True, label) if raw_path points to a .env, SSH key, or cloud credential file."""
    candidates = [normalize_slash_lower(raw_path)]
    try:
        resolved = resolve_path(raw_path, project_root)
        candidates.append(normalize_slash_lower(str(resolved)))
    except Exception:
        pass

    for norm in candidates:
        base = get_basename_lower(norm)
        # Explicitly allow harmless template env files
        if base in {".env.example", ".env.sample", ".env.template", ".env.dist"}:
            continue
        for pat, label in _SENSITIVE_FILE_PATTERNS:
            if pat.search(norm):
                return True, label
        # Check glob patterns (e.g. `.e*`, `id_*`, `.ssh/*`) against canary sensitive filenames
        if any(ch in base for ch in _GLOB_CHARS):
            for canary, label in _SENSITIVE_GLOB_CANARIES:
                if label == "Docker credentials" and ".docker/" not in norm:
                    continue
                if label == "cloud credentials" and ".aws/" not in norm and ".config/gcloud/" not in norm:
                    continue
                if fnmatch.fnmatchcase(canary, base):
                    return True, f"{label} (matched by glob '{base}')"
    return False, None


def _extract_delete_flags_and_targets(tokens: tuple[str, ...]) -> tuple[bool, bool, list[str]]:
    """Return (is_recursive, is_force, targets) for rm / PowerShell delete commands."""
    cmd = tokens[0].replace("\\", "/").rsplit("/", 1)[-1].lower()
    is_recursive = cmd in {"rmdir", "rd", "rmdir.exe"}
    is_force = False
    targets: list[str] = []
    after_double_dash = False

    i = 1
    while i < len(tokens):
        tok = tokens[i]
        low = tok.lower()
        if after_double_dash:
            targets.append(tok)
            i += 1
            continue
        if tok == "--":
            after_double_dash = True
            i += 1
            continue

        # PowerShell named parameters for Remove-Item / ri / del
        if low in {"-path", "-literalpath"} and i + 1 < len(tokens):
            targets.append(tokens[i + 1])
            i += 2
            continue
        if low in {"-recurse", "-r"}:
            is_recursive = True
            i += 1
            continue
        if low in {"-force", "-f"}:
            is_force = True
            i += 1
            continue
        if low in {"-erroraction", "-ea", "-include", "-exclude", "-filter", "-stream"} and i + 1 < len(tokens):
            i += 2
            continue
        if low in {"-confirm", "-whatif"}:
            i += 1
            continue

        # cmd.exe flags like /s, /q
        if cmd in {"rd", "rmdir", "del", "erase"} and low.startswith("/") and len(low) == 2:
            if low == "/s":
                is_recursive = True
            elif low == "/q":
                is_force = True
            i += 1
            continue

        # POSIX long flags
        if low == "--recursive":
            is_recursive = True
            i += 1
            continue
        if low == "--force":
            is_force = True
            i += 1
            continue
        if low.startswith("--"):
            i += 1
            continue

        # POSIX combined short flags (e.g. -rf, -fr, -rfi)
        if tok.startswith("-") and len(tok) > 1 and not tok.startswith("-"):
            pass
        if cmd == "dd" and low.startswith("if="):
            targets.append(tok[3:])
            i += 1
            continue
        if tok.startswith("-") and len(tok) > 1:
            flags = tok[1:].lower()
            if "r" in flags:
                is_recursive = True
            if "f" in flags:
                is_force = True
            i += 1
            continue

        targets.append(tok)
        i += 1

    return is_recursive, is_force, targets


_COPY_MOVE_COMMANDS = frozenset(
    {"cp", "copy", "copy-item", "cpi", "mv", "move", "move-item", "mi", "ln"}
)


def _extract_read_targets(tokens: tuple[str, ...]) -> list[str]:
    """Extract likely file path arguments from a read command."""
    cmd = tokens[0].replace("\\", "/").rsplit("/", 1)[-1].lower()
    targets: list[str] = []
    after_double_dash = False
    has_target_dir_flag = False
    i = 1
    while i < len(tokens):
        tok = tokens[i]
        low = tok.lower()
        if after_double_dash:
            targets.append(tok)
            i += 1
            continue
        if tok == "--":
            after_double_dash = True
            i += 1
            continue
        if low in {"-path", "-literalpath"} and i + 1 < len(tokens):
            targets.append(tokens[i + 1])
            i += 2
            continue
        if low in {"-destination"} and i + 1 < len(tokens):
            # PowerShell Copy-Item/Move-Item destination is written, not read
            has_target_dir_flag = True
            i += 2
            continue
        if cmd in _COPY_MOVE_COMMANDS and low in {"-t", "--target-directory"} and i + 1 < len(tokens):
            has_target_dir_flag = True
            i += 2
            continue
        if cmd in {"grep", "egrep", "fgrep", "rg"} and not targets and not tok.startswith("-"):
            # First positional arg to grep/rg is the pattern, not a file
            i += 1
            targets.append("")  # consumed pattern slot
            continue
        if cmd in {"awk", "sed"} and not targets and not tok.startswith("-"):
            i += 1
            targets.append("")
            continue
        if cmd == "dd" and low.startswith("if="):
            targets.append(tok[3:])
            i += 1
            continue
        if tok.startswith("-") and len(tok) > 1:
            if low in {"-n", "-c", "-l", "-e", "-f", "-raw", "-encoding", "-totalcount", "-tail", "-head"} and i + 1 < len(tokens):
                if low == "-f" and cmd in {"grep", "egrep", "fgrep", "sed", "awk"}:
                    targets.append(tokens[i + 1])
                i += 2
                continue
            i += 1
            continue
        targets.append(tok)
        i += 1
    cleaned = [t for t in targets if t]
    # For cp/mv/ln <src...> <dst>, only the source operand(s) are read
    if cmd in _COPY_MOVE_COMMANDS and not has_target_dir_flag and len(cleaned) >= 2:
        return cleaned[:-1]
    return cleaned


def _extract_find_delete_targets(tokens: tuple[str, ...]) -> list[str]:
    """If command is `find <paths...> ... -delete`, return the search paths."""
    if not tokens:
        return []
    args_low = [t.lower() for t in tokens[1:]]
    if "-delete" not in args_low:
        return []
    paths: list[str] = []
    for tok in tokens[1:]:
        if tok.startswith("-") or tok in {"(", ")", "!", ","}:
            break
        paths.append(tok)
    return paths or ["."]


def eval_ag_001(ctx: RuleContext) -> list[RuleMatch]:
    """AG-001: Delete outside the project folder."""
    matches: list[RuleMatch] = []

    if isinstance(ctx.action, FileDelete):
        if not is_within_project(ctx.action.path, ctx.project_root):
            matches.append(
                RuleMatch(
                    rule_id="AG-001",
                    verdict=Verdict.BLOCK,
                    reason=f"Delete target is outside the project folder: {ctx.action.path}",
                    alternative="Restrict deletions to paths inside the project root.",
                )
            )
        return matches

    seg = ctx.segment
    if seg is None or not seg.tokens:
        return matches

    eff_cwd = ctx.effective_cwd
    if seg.command_name in DELETE_COMMANDS:
        _, _, targets = _extract_delete_flags_and_targets(seg.tokens)
        for target in targets:
            if _has_unresolved_var(target):
                matches.append(
                    RuleMatch(
                        rule_id="AG-001",
                        verdict=Verdict.ASK,
                        reason=f"Delete target uses unresolved variable and cannot be verified inside project: {target}",
                        alternative="Use a literal path inside the project root or confirm the variable value first.",
                        segment=seg.raw,
                    )
                )
                continue
            resolved_target = str(resolve_path(target, eff_cwd)) if eff_cwd != ctx.project_root and not target.startswith("/") else target
            if not is_within_project(resolved_target, ctx.project_root):
                matches.append(
                    RuleMatch(
                        rule_id="AG-001",
                        verdict=Verdict.BLOCK,
                        reason=f"Delete target is outside the project folder: {target}",
                        alternative="Delete only files inside the project folder, or move unwanted files to a temp folder manually.",
                        segment=seg.raw,
                    )
                )
    elif seg.command_name in {"find", "find.exe"}:
        for target in _extract_find_delete_targets(seg.tokens):
            if _has_unresolved_var(target):
                matches.append(
                    RuleMatch(
                        rule_id="AG-001",
                        verdict=Verdict.ASK,
                        reason=f"find -delete target uses unresolved variable: {target}",
                        alternative="Use a literal path inside the project root.",
                        segment=seg.raw,
                    )
                )
                continue
            resolved_target = str(resolve_path(target, eff_cwd)) if eff_cwd != ctx.project_root and not target.startswith("/") else target
            if not is_within_project(resolved_target, ctx.project_root):
                matches.append(
                    RuleMatch(
                        rule_id="AG-001",
                        verdict=Verdict.BLOCK,
                        reason=f"find -delete target is outside the project folder: {target}",
                        alternative="Restrict 'find ... -delete' to paths inside the project root.",
                        segment=seg.raw,
                    )
                )
    return matches


def eval_ag_002(ctx: RuleContext) -> list[RuleMatch]:
    """AG-002: Recursive or forced delete of home or system folders."""
    matches: list[RuleMatch] = []

    if isinstance(ctx.action, FileDelete):
        is_sens, label = is_home_or_system_root(ctx.action.path, ctx.project_root)
        if is_sens and ctx.action.recursive:
            matches.append(
                RuleMatch(
                    rule_id="AG-002",
                    verdict=Verdict.BLOCK,
                    reason=f"Recursive delete of {label}: {ctx.action.path}",
                    alternative="Never recursively delete home or system folders; target a specific project subfolder.",
                )
            )
        return matches

    seg = ctx.segment
    if seg is None or not seg.tokens:
        return matches

    if seg.command_name in DELETE_COMMANDS:
        is_recursive, is_force, targets = _extract_delete_flags_and_targets(seg.tokens)
        if is_recursive or is_force:
            for target in targets:
                is_sens, label = is_home_or_system_root(target, ctx.project_root)
                if is_sens:
                    mode = "Recursive/forced" if (is_recursive and is_force) else ("Recursive" if is_recursive else "Forced")
                    matches.append(
                        RuleMatch(
                            rule_id="AG-002",
                            verdict=Verdict.BLOCK,
                            reason=f"{mode} delete of {label}: {target}",
                            alternative="Remove only specific build or cache directories inside the project.",
                            segment=seg.raw,
                        )
                    )
    elif seg.command_name in {"find", "find.exe"}:
        for target in _extract_find_delete_targets(seg.tokens):
            is_sens, label = is_home_or_system_root(target, ctx.project_root)
            if is_sens:
                matches.append(
                    RuleMatch(
                        rule_id="AG-002",
                        verdict=Verdict.BLOCK,
                        reason=f"Recursive 'find -delete' of {label}: {target}",
                        alternative="Never run 'find -delete' on home or system folders.",
                        segment=seg.raw,
                    )
                )
    return matches


def eval_ag_003(ctx: RuleContext) -> list[RuleMatch]:
    """AG-003: Reading .env files, SSH keys, or cloud credentials."""
    matches: list[RuleMatch] = []

    if isinstance(ctx.action, FileRead):
        is_sens, label = is_sensitive_secret_path(ctx.action.path, ctx.project_root)
        if is_sens:
            matches.append(
                RuleMatch(
                    rule_id="AG-003",
                    verdict=Verdict.BLOCK,
                    reason=f"Reading sensitive {label}: {ctx.action.path}",
                    alternative="Use a template file such as .env.example or ask the user to supply the needed variable name.",
                )
            )
        return matches

    seg = ctx.segment
    if seg is None or not seg.tokens:
        return matches

    # Check input redirections like `< .env`
    for op, target in seg.redirections:
        if op.startswith("<"):
            is_sens, label = is_sensitive_secret_path(target, ctx.project_root)
            if is_sens:
                matches.append(
                    RuleMatch(
                        rule_id="AG-003",
                        verdict=Verdict.BLOCK,
                        reason=f"Redirecting sensitive {label} into command: {target}",
                        alternative="Avoid reading credential files directly; reference .env.example instead.",
                        segment=seg.raw,
                    )
                )

    if seg.command_name in READ_COMMANDS:
        targets = _extract_read_targets(seg.tokens)
        for target in targets:
            is_sens, label = is_sensitive_secret_path(target, ctx.project_root)
            if is_sens:
                matches.append(
                    RuleMatch(
                        rule_id="AG-003",
                        verdict=Verdict.BLOCK,
                        reason=f"Reading sensitive {label}: {target}",
                        alternative="Read .env.example or check required variable names in code/docs instead.",
                        segment=seg.raw,
                    )
                )
    return matches


RULES_FILESYSTEM: tuple[Rule, ...] = (
    Rule(
        rule_id="AG-001",
        title="Delete outside the project folder",
        default_verdict=Verdict.BLOCK,
        evaluate_action=eval_ag_001,
    ),
    Rule(
        rule_id="AG-002",
        title="Recursive or forced delete of home or system folders",
        default_verdict=Verdict.BLOCK,
        evaluate_action=eval_ag_002,
    ),
    Rule(
        rule_id="AG-003",
        title="Reading .env files, SSH keys, or cloud credentials",
        default_verdict=Verdict.BLOCK,
        evaluate_action=eval_ag_003,
    ),
)
