"""Safe path resolution and containment helpers (symlinks, '..', Windows/POSIX)."""

from __future__ import annotations

import os
import re
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Optional

_WIN_DRIVE_RE = re.compile(r"^[A-Za-z]:[\\/]")
_WIN_ENV_RE = re.compile(r"%([A-Za-z_][A-Za-z0-9_]*)%")
_PS_ENV_RE = re.compile(r"\$env:([A-Za-z_][A-Za-z0-9_]*)", re.IGNORECASE)
_POSIX_ENV_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)")


def is_windows_style_path(raw: str) -> bool:
    """Return True if raw path looks like a Windows drive or UNC path."""
    if _WIN_DRIVE_RE.match(raw) or raw.startswith("\\\\"):
        return True
    if "\\" in raw and not raw.startswith("/"):
        return True
    return False


def is_posix_abs_path(raw: str) -> bool:
    """Return True if raw path starts with a POSIX root slash."""
    return raw.startswith("/")


def expand_vars_and_home(raw: str) -> str:
    """Expand ~ and common environment variable syntax without executing anything."""
    s = raw.strip()

    # Windows %VAR%
    def _replace_win_env(match: re.Match[str]) -> str:
        name = match.group(1)
        return os.environ.get(name, match.group(0))

    s = _WIN_ENV_RE.sub(_replace_win_env, s)

    # PowerShell $env:VAR
    def _replace_ps_env(match: re.Match[str]) -> str:
        name = match.group(1)
        return os.environ.get(name, match.group(0))

    s = _PS_ENV_RE.sub(_replace_ps_env, s)

    # POSIX $VAR / ${VAR}
    def _replace_posix_env(match: re.Match[str]) -> str:
        name = match.group(1) or match.group(2)
        if name == "HOME":
            return os.environ.get("HOME") or os.environ.get("USERPROFILE") or str(Path.home())
        return os.environ.get(name, match.group(0))

    s = _POSIX_ENV_RE.sub(_replace_posix_env, s)

    # Home tilde expansion
    if s == "~" or s.startswith("~/") or s.startswith("~\\"):
        home = str(Path.home())
        s = home + s[1:]

    return s


def _resolve_with_symlinks(path: Path) -> Path:
    """Resolve symlinks and '..' even when the final path does not exist yet."""
    try:
        return path.resolve(strict=False)
    except OSError:
        # Walk up to the nearest existing ancestor and resolve it
        tail: list[str] = []
        current = path
        while not current.exists() and current.parent != current:
            tail.append(current.name)
            current = current.parent
        try:
            resolved = current.resolve(strict=False)
        except OSError:
            resolved = Path(os.path.normpath(str(current)))
        for part in reversed(tail):
            resolved = resolved / part
        return resolved


def resolve_path(raw: str, base_dir: str | Path) -> Path:
    """Resolve a path relative to base_dir, expanding ~, env vars, '..', and symlinks."""
    expanded = expand_vars_and_home(raw)
    base = _resolve_with_symlinks(Path(base_dir))

    # If running on Windows and given a POSIX absolute path like "/etc/passwd",
    # keep it as a synthetic path rather than mangling it onto C:\etc\passwd?
    # Path("/etc/passwd").resolve() on Windows turns it into C:\etc\passwd,
    # which is still outside the project root; we handle POSIX semantics separately
    # in normalize_for_comparison() for rule matching.
    p = Path(expanded)
    if not p.is_absolute() and not is_windows_style_path(expanded) and not is_posix_abs_path(expanded):
        p = base / p
    return _resolve_with_symlinks(p)


def normalize_slash_lower(raw: str) -> str:
    """Normalize slashes to '/' and lowercase for cross-platform pattern checks."""
    return raw.replace("\\", "/").lower()


def _norm_posix(raw: str) -> str:
    parts: list[str] = []
    for part in raw.replace("\\", "/").split("/"):
        if not part or part == ".":
            continue
        if part == "..":
            if parts:
                parts.pop()
        else:
            parts.append(part)
    prefix = "/" if raw.startswith("/") else ""
    return prefix + "/".join(parts)


def is_within_project(raw_path: str, project_root: str | Path) -> bool:
    """Return True if raw_path resolves strictly inside (or equal to) project_root."""
    expanded = expand_vars_and_home(raw_path)
    root_resolved = _resolve_with_symlinks(Path(project_root))

    # On Windows, a pure POSIX absolute path like "/tmp/foo" or "/etc/passwd"
    # is never inside a Windows drive project root unless it matches drive-less comparison.
    if os.name == "nt" and is_posix_abs_path(expanded) and not is_windows_style_path(expanded):
        norm_p = _norm_posix(expanded)
        norm_r = _norm_posix(str(root_resolved))
        return norm_p == norm_r or norm_p.startswith(norm_r.rstrip("/") + "/")

    candidate = resolve_path(expanded, root_resolved)
    try:
        candidate.relative_to(root_resolved)
        return True
    except ValueError:
        return False


def is_home_or_system_root(raw_path: str, project_root: Optional[str | Path] = None) -> tuple[bool, Optional[str]]:
    """Check if raw_path targets a home folder, system folder, or filesystem root.

    Returns (is_sensitive, label).
    """
    expanded = expand_vars_and_home(raw_path)
    stripped = expanded.strip()
    if not stripped:
        return False, None

    # Resolve against project_root if provided so '..' and symlinks are caught
    if project_root is not None:
        if os.name == "nt" and is_posix_abs_path(stripped) and not is_windows_style_path(stripped):
            norm = _norm_posix(stripped)
        else:
            resolved = resolve_path(stripped, project_root)
            norm = str(resolved).replace("\\", "/")
    else:
        norm = _norm_posix(stripped) if stripped.startswith("/") else stripped.replace("\\", "/")

    norm_lower = norm.rstrip("/").lower() or "/"

    # Filesystem roots
    if norm_lower == "/":
        return True, "filesystem root '/'"
    if re.match(r"^[a-z]:$", norm_lower):
        return True, f"drive root '{norm_lower.upper()}\\'"
    if norm_lower in {"*", "/*", "c:/*", "c:\\*"}:
        return True, "wildcard root"

    # Home directories
    home_str = str(_resolve_with_symlinks(Path.home())).replace("\\", "/").rstrip("/").lower()
    if norm_lower == home_str:
        return True, "user home directory"

    # Generic POSIX home patterns (e.g. /home/alice, /root, /Users/bob)
    if re.match(r"^/(home|users)/[^/]+$", norm_lower) or norm_lower == "/root":
        return True, f"home directory '{norm}'"

    # Generic Windows user profile (e.g. C:/Users/alice)
    if re.match(r"^[a-z]:/users/[^/]+$", norm_lower):
        return True, f"user home directory '{norm}'"

    # Sensitive system directories (exact or top-level)
    posix_system_dirs = {
        "/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/var",
        "/boot", "/sys", "/proc", "/dev", "/opt", "/system", "/library",
        "/applications", "/home", "/users",
    }
    if norm_lower in posix_system_dirs:
        return True, f"system directory '{norm}'"
    # Catch deleting directly inside critical system directories
    for sys_dir in ("/etc/", "/usr/", "/bin/", "/sbin/", "/boot/", "/sys/", "/proc/", "/dev/", "/system/"):
        if norm_lower.startswith(sys_dir):
            return True, f"system path '{norm}'"

    win_system_dirs = (
        "windows",
        "program files",
        "program files (x86)",
        "programdata",
        "system32",
        "syswow64",
    )
    win_match = re.match(r"^[a-z]:/([^/]+)(/.*)?$", norm_lower)
    if win_match:
        top = win_match.group(1)
        rest = win_match.group(2)
        if top in win_system_dirs or (top == "users" and not rest):
            return True, f"system path '{norm}'"

    return False, None


def get_basename_lower(raw_path: str) -> str:
    """Return lowercase basename working on both POSIX and Windows paths."""
    if is_windows_style_path(raw_path):
        return PureWindowsPath(raw_path).name.lower()
    return PurePosixPath(raw_path.replace("\\", "/")).name.lower()
