"""Per-project Antigravity hook installer, uninstaller, and doctor.

Invariants:
- Operates ONLY on `<project>/.agents/hooks.json` (never global `~/.gemini/config/`).
- Never overwrites existing hooks from other tools; refuses to clobber malformed JSON.
- New installs always start in enforce mode (no --audit).
- Quotes paths so spaces (e.g. "my projects") work under Windows `cmd /c`.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

from agentguard.config import default_config_path, load_config

HOOK_KEY = "agentguard"


def adapter_script_path() -> Path:
    """Return the absolute path to AgentGuard's Antigravity PreToolUse adapter."""
    return Path(__file__).resolve().parent / "hooks" / "antigravity.py"


def project_hooks_path(project_root: str | Path) -> Path:
    """Return `<project>/.agents/hooks.json`."""
    return Path(project_root).resolve(strict=False) / ".agents" / "hooks.json"


def _build_hook_entry(python_exe: str | None = None, adapter_path: Path | None = None) -> dict[str, Any]:
    py = python_exe or sys.executable
    adapter = adapter_path or adapter_script_path()
    # On Windows, Go's exec.Command("cmd", "/c", cmd) mishandles commands that both start
    # and end with quotes. Prefer bare `python` when executable is the default python.exe
    # without spaces, or wrap with outer quotes handled cleanly by cmd /c.
    if sys.platform == "win32" and " " not in py and Path(py).name.lower() == "python.exe":
        command = f'{py} "{adapter}"'
    else:
        command = f'"{py}" "{adapter}"'
    return {
        "PreToolUse": [
            {
                "matcher": "*",
                "hooks": [
                    {
                        "type": "command",
                        "command": command,
                        "timeout": 15,
                    }
                ],
            }
        ]
    }


def _load_existing_hooks(hooks_file: Path) -> tuple[dict[str, Any], str | None]:
    if not hooks_file.exists():
        return {}, None
    try:
        raw = hooks_file.read_text(encoding="utf-8")
        data = json.loads(raw)
    except Exception as exc:
        return {}, f"Existing {hooks_file} is not valid JSON ({exc}); refusing to overwrite."
    if not isinstance(data, dict):
        return {}, f"Existing {hooks_file} must contain a JSON object; refusing to overwrite."
    return data, None


def install_hook(
    project_root: str | Path,
    *,
    python_exe: str | None = None,
    adapter_path: Path | None = None,
) -> tuple[bool, str]:
    """Install AgentGuard PreToolUse hook into `<project>/.agents/hooks.json` (enforce mode)."""
    root = Path(project_root).resolve(strict=False)
    if not root.exists() or not root.is_dir():
        return False, f"Project directory does not exist: {root}"

    hooks_file = project_hooks_path(root)
    existing, err = _load_existing_hooks(hooks_file)
    if err is not None:
        return False, err

    entry = _build_hook_entry(python_exe=python_exe, adapter_path=adapter_path)

    if HOOK_KEY in existing:
        if existing[HOOK_KEY] == entry:
            return True, f"AgentGuard hook is already installed (enforce mode) in {hooks_file}"
        return (
            False,
            f"Refusing to overwrite existing '{HOOK_KEY}' entry in {hooks_file}. "
            "Run 'agentguard uninstall' first if you want to replace it.",
        )

    existing[HOOK_KEY] = entry
    hooks_file.parent.mkdir(parents=True, exist_ok=True)
    hooks_file.write_text(json.dumps(existing, indent=2) + "\n", encoding="utf-8")
    return True, f"Installed AgentGuard hook (enforce mode) in {hooks_file}"


def uninstall_hook(project_root: str | Path) -> tuple[bool, str]:
    """Remove only the 'agentguard' entry from `<project>/.agents/hooks.json`."""
    root = Path(project_root).resolve(strict=False)
    hooks_file = project_hooks_path(root)
    if not hooks_file.exists():
        return True, f"No hooks.json found at {hooks_file}; nothing to remove."

    existing, err = _load_existing_hooks(hooks_file)
    if err is not None:
        return False, err

    if HOOK_KEY not in existing:
        return True, f"No '{HOOK_KEY}' hook found in {hooks_file}; existing hooks left untouched."

    del existing[HOOK_KEY]
    if existing:
        hooks_file.write_text(json.dumps(existing, indent=2) + "\n", encoding="utf-8")
        return True, f"Removed '{HOOK_KEY}' hook from {hooks_file}; preserved {len(existing)} other hook(s)."

    hooks_file.unlink()
    return True, f"Removed '{HOOK_KEY}' hook and deleted empty {hooks_file}."


def run_doctor(project_root: str | Path) -> tuple[bool, list[str]]:
    """Verify AgentGuard hook installation, adapter existence, config mode, and execution."""
    root = Path(project_root).resolve(strict=False)
    checks: list[str] = []
    ok = True

    if not root.exists() or not root.is_dir():
        return False, [f"[FAIL] Project directory does not exist: {root}"]
    checks.append(f"[ok]   Project directory: {root}")

    hooks_file = project_hooks_path(root)
    if not hooks_file.exists():
        return False, checks + [f"[FAIL] Missing {hooks_file}. Run: agentguard install \"{root}\""]

    existing, err = _load_existing_hooks(hooks_file)
    if err is not None:
        return False, checks + [f"[FAIL] {err}"]
    checks.append(f"[ok]   Valid JSON: {hooks_file}")

    entry = existing.get(HOOK_KEY)
    if not isinstance(entry, dict):
        return False, checks + [f"[FAIL] '{HOOK_KEY}' entry missing in {hooks_file}."]

    if entry.get("enabled") is False:
        ok = False
        checks.append(f"[FAIL] '{HOOK_KEY}' hook is disabled (enabled: false).")
    else:
        checks.append(f"[ok]   '{HOOK_KEY}' hook is enabled.")

    pre_tool = entry.get("PreToolUse")
    command: str | None = None
    if isinstance(pre_tool, list) and pre_tool:
        first_group = pre_tool[0]
        if isinstance(first_group, dict):
            hooks_list = first_group.get("hooks")
            if isinstance(hooks_list, list) and hooks_list and isinstance(hooks_list[0], dict):
                raw_cmd = hooks_list[0].get("command")
                if isinstance(raw_cmd, str) and raw_cmd.strip():
                    command = raw_cmd.strip()

    if not command:
        return False, checks + [f"[FAIL] No PreToolUse command configured under '{HOOK_KEY}'."]
    checks.append(f"[ok]   Hook command configured: {command}")

    adapter = adapter_script_path()
    if adapter.exists():
        checks.append(f"[ok]   Adapter script exists: {adapter}")
    else:
        ok = False
        checks.append(f"[FAIL] Adapter script missing: {adapter}")

    cfg_path = default_config_path()
    cfg = load_config(cfg_path, project_root=root)
    mode = "audit" if cfg.audit_mode else "enforce"
    checks.append(f"[ok]   Mode: {mode} (user config: {cfg_path})")
    for w in cfg.warnings:
        checks.append(f"[WARN] {w}")

    # Smoke-test executing the exact configured hook command with a harmless payload.
    sample = json.dumps(
        {
            "hookEventName": "PreToolUse",
            "cwd": str(root),
            "workspacePaths": [str(root)],
            "toolCall": {"id": "doctor_1", "name": "run_command", "args": {"CommandLine": "git status"}},
        }
    )
    try:
        # On Windows use shell=True so Python does not backslash-escape inner quotes
        # when handing the command string to cmd.exe /c.
        if sys.platform == "win32":
            proc = subprocess.run(
                command,
                shell=True,
                input=sample,
                text=True,
                capture_output=True,
                cwd=str(hooks_file.parent),
                timeout=10,
            )
        else:
            proc = subprocess.run(
                ["sh", "-c", command],
                input=sample,
                text=True,
                capture_output=True,
                cwd=str(hooks_file.parent),
                timeout=10,
            )
        if proc.returncode != 0:
            ok = False
            checks.append(f"[FAIL] Hook smoke test exited {proc.returncode}: {proc.stderr.strip()}")
        else:
            parsed = json.loads(proc.stdout)
            if parsed.get("decision") == "allow":
                checks.append("[ok]   Hook smoke test returned {\"decision\": \"allow\"}.")
            else:
                ok = False
                checks.append(f"[FAIL] Hook smoke test returned unexpected output: {parsed}")
    except Exception as exc:
        ok = False
        checks.append(f"[FAIL] Hook smoke test failed to run: {exc}")

    return ok, checks
