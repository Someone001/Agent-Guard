"""Static (non-executing) inspectors for script files and package.json scripts.

Helps close the gap where an agent runs:
- `python script.py` / `python3 script.py`
- `bash script.sh` / `sh script.sh` / `./script.sh`
- `pwsh script.ps1` / `powershell -File script.ps1`
- `npm run <name>` / `yarn <name>` / `pnpm run <name>`

All inspection is strictly static with strict size limits — scripts are NEVER executed.
"""

from __future__ import annotations

import ast
import json
import re
from pathlib import Path
from typing import Optional

from agentguard.models import RuleMatch, Verdict
from agentguard.paths import resolve_path
from agentguard.rules.filesystem import is_home_or_system_root, is_sensitive_secret_path

_MAX_SCRIPT_BYTES = 64 * 1024  # 64 KB safety cap
_SHELL_EXTS = frozenset({".sh", ".bash", ".zsh", ".dash", ".ksh", ".ps1"})
_PYTHON_EXTS = frozenset({".py"})


def _read_bounded_text(path: Path) -> Optional[str]:
    try:
        if not path.is_file():
            return None
        size = path.stat().st_size
        if size > _MAX_SCRIPT_BYTES:
            return None
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def extract_package_json_script(tokens: tuple[str, ...], cwd: Path) -> Optional[tuple[str, str]]:
    """If command is `npm run <name>` / `yarn [run] <name>` / `pnpm run <name>`,
    return `(script_body, "bash")` from package.json in `cwd` if present.
    """
    if len(tokens) < 2:
        return None
    cmd = tokens[0].replace("\\", "/").rsplit("/", 1)[-1].lower()
    script_name: Optional[str] = None
    if cmd in {"npm", "npm.cmd", "pnpm", "pnpm.cmd"}:
        if len(tokens) >= 3 and tokens[1].lower() == "run":
            script_name = tokens[2]
    elif cmd in {"yarn", "yarn.cmd"}:
        if len(tokens) >= 3 and tokens[1].lower() == "run":
            script_name = tokens[2]
        elif not tokens[1].startswith("-") and tokens[1].lower() not in {
            "add", "remove", "install", "upgrade", "publish", "init", "list", "info", "why"
        }:
            script_name = tokens[1]

    if not script_name:
        return None

    pkg_path = cwd / "package.json"
    raw = _read_bounded_text(pkg_path)
    if raw is None:
        return None
    try:
        data = json.loads(raw)
    except Exception:
        return None
    scripts = data.get("scripts")
    if not isinstance(scripts, dict):
        return None
    body = scripts.get(script_name)
    if not isinstance(body, str) or not body.strip():
        return None
    return body.strip(), "bash"


def extract_script_file(tokens: tuple[str, ...], cwd: Path) -> Optional[tuple[str, Path, str]]:
    """If command invokes a local script file, return `(kind, path, shell)`.

    `kind` is `"shell"` or `"python"`.
    """
    if not tokens:
        return None
    cmd = tokens[0].replace("\\", "/").rsplit("/", 1)[-1].lower()

    candidate: Optional[str] = None
    kind: Optional[str] = None
    shell = "bash"

    # bash/sh/zsh script.sh
    if cmd in {"bash", "sh", "zsh", "dash", "ksh"}:
        for tok in tokens[1:]:
            if tok == "-c":
                return None  # handled by unwrap_nested_command
            if tok.startswith("-"):
                continue
            candidate = tok
            kind = "shell"
            shell = "bash"
            break
    # powershell/pwsh -File script.ps1
    elif cmd in {"powershell", "powershell.exe", "pwsh", "pwsh.exe"}:
        i = 1
        while i < len(tokens):
            low = tokens[i].lower()
            if low in {"-command", "-c", "-encodedcommand", "-enc", "-ec", "-en"}:
                return None
            if low == "-file" and i + 1 < len(tokens):
                candidate = tokens[i + 1]
                kind = "shell"
                shell = "powershell"
                break
            if not tokens[i].startswith("-") and tokens[i].lower().endswith(".ps1"):
                candidate = tokens[i]
                kind = "shell"
                shell = "powershell"
                break
            i += 1
    # python script.py
    elif cmd in {"python", "python3", "py", "python.exe", "python3.exe", "py.exe"}:
        for tok in tokens[1:]:
            if tok in {"-c", "-m"}:
                return None
            if tok.startswith("-"):
                continue
            if tok.lower().endswith(".py"):
                candidate = tok
                kind = "python"
            break
    # Direct execution like ./deploy.sh or .\run.ps1
    elif tokens[0].startswith(("./", ".\\")) or "/" in tokens[0] or "\\" in tokens[0]:
        ext = Path(tokens[0]).suffix.lower()
        if ext in _SHELL_EXTS:
            candidate = tokens[0]
            kind = "shell"
            shell = "powershell" if ext == ".ps1" else "bash"
        elif ext in _PYTHON_EXTS:
            candidate = tokens[0]
            kind = "python"

    if not candidate or not kind:
        return None
    resolved = resolve_path(candidate, cwd)
    if not resolved.exists() or not resolved.is_file():
        return None
    return kind, resolved, shell


def read_shell_script_lines(script_path: Path) -> Optional[list[str]]:
    """Read non-empty, non-comment executable lines from a shell script."""
    text = _read_bounded_text(script_path)
    if text is None:
        return None
    lines: list[str] = []
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        lines.append(s)
    return lines


def inspect_python_script(script_path: Path, project_root: Path) -> tuple[list[RuleMatch], list[str]]:
    """Statically inspect a Python script using AST (never executes).

    Returns `(rule_matches, shell_commands_to_recheck)`.
    """
    text = _read_bounded_text(script_path)
    if text is None:
        return [], []
    try:
        tree = ast.parse(text, filename=str(script_path))
    except SyntaxError:
        return [
            RuleMatch(
                rule_id="AG-PARSE",
                verdict=Verdict.ASK,
                reason=f"Could not parse Python script statically: {script_path.name}",
                alternative="Review the script manually before running it.",
                segment=str(script_path),
            )
        ], []

    matches: list[RuleMatch] = []
    shell_cmds: list[str] = []

    def _const_str(node: ast.AST) -> Optional[str]:
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        return None

    def _call_name(node: ast.Call) -> str:
        if isinstance(node.func, ast.Name):
            return node.func.id
        if isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Name):
                return f"{node.func.value.id}.{node.func.attr}"
            return node.func.attr
        return ""

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = _call_name(node)

        # os.system("..."), os.popen("..."), subprocess.run/Popen/call/check_output("...", shell=True)
        if name in {"os.system", "os.popen", "system", "popen"} and node.args:
            cmd = _const_str(node.args[0])
            if cmd:
                shell_cmds.append(cmd)
            else:
                matches.append(
                    RuleMatch(
                        rule_id="AG-INLINE",
                        verdict=Verdict.ASK,
                        reason=f"Script {script_path.name} runs dynamic shell command via {name}()",
                        alternative="Review the script before running it.",
                        segment=str(script_path),
                    )
                )

        elif name.startswith("subprocess.") or name in {"check_output", "check_call"}:
            if node.args:
                arg0 = node.args[0]
                s = _const_str(arg0)
                if s:
                    shell_cmds.append(s)
                elif isinstance(arg0, (ast.List, ast.Tuple)):
                    parts = [_const_str(el) for el in arg0.elts]
                    if all(p is not None for p in parts) and parts:
                        shell_cmds.append(" ".join(p for p in parts if p is not None))

        # shutil.rmtree(...)
        elif name in {"shutil.rmtree", "rmtree"} and node.args:
            target = _const_str(node.args[0])
            if target:
                is_sens, label = is_home_or_system_root(target, project_root)
                if is_sens:
                    matches.append(
                        RuleMatch(
                            rule_id="AG-002",
                            verdict=Verdict.BLOCK,
                            reason=f"Script {script_path.name} calls rmtree() on {label}: {target}",
                            alternative="Never recursively delete home or system folders from a script.",
                            segment=str(script_path),
                        )
                    )
                else:
                    resolved = resolve_path(target, project_root)
                    try:
                        resolved.relative_to(project_root.resolve(strict=False))
                    except ValueError:
                        matches.append(
                            RuleMatch(
                                rule_id="AG-001",
                                verdict=Verdict.BLOCK,
                                reason=f"Script {script_path.name} calls rmtree() outside project: {target}",
                                alternative="Restrict deletions in scripts to paths inside the project folder.",
                                segment=str(script_path),
                            )
                        )
            else:
                matches.append(
                    RuleMatch(
                        rule_id="AG-001",
                        verdict=Verdict.ASK,
                        reason=f"Script {script_path.name} calls rmtree() on a dynamic path",
                        alternative="Confirm the target path inside the script before running.",
                        segment=str(script_path),
                    )
                )

        # open(".env") / Path(".env").read_text()
        elif name == "open" and node.args:
            target = _const_str(node.args[0])
            if target:
                is_sens, label = is_sensitive_secret_path(target, project_root)
                if is_sens:
                    matches.append(
                        RuleMatch(
                            rule_id="AG-003",
                            verdict=Verdict.BLOCK,
                            reason=f"Script {script_path.name} opens sensitive {label}: {target}",
                            alternative="Read configuration from environment variables instead of reading secret files.",
                            segment=str(script_path),
                        )
                    )

        # Dynamic exec() / eval()
        elif name in {"exec", "eval"}:
            matches.append(
                RuleMatch(
                    rule_id="AG-011",
                    verdict=Verdict.ASK,
                    reason=f"Script {script_path.name} executes dynamic code via {name}()",
                    alternative="Avoid exec()/eval() or inspect the script carefully before running.",
                    segment=str(script_path),
                )
            )

    return matches, shell_cmds
