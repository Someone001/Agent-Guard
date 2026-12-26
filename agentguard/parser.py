"""Structured parsers for bash and PowerShell commands.

Does NOT execute any command. Preserves Windows backslashes in PowerShell mode
and handles chains, pipes, quotes, escapes, redirections, and substitutions.
Unsupported shells or malformed syntax raise ParseError, which the engine turns
into Verdict.ASK.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Optional


class ParseError(Exception):
    """Raised when a command cannot be parsed safely."""


SUPPORTED_SHELLS = frozenset({"auto", "bash", "powershell", "pwsh", "ps1"})

_POWERSHELL_HINT_RE = re.compile(
    r"(?i)(?:^|[;&|]\s*)(?:Remove-Item|Get-Content|Set-Content|Add-Content|"
    r"Invoke-WebRequest|Invoke-RestMethod|Invoke-Expression|Out-File|"
    r"Copy-Item|Move-Item|New-Item|Test-Path|Select-String|iwr|irm|iex|"
    r"ri|del|erase|rd|rmdir|gc|sc|ac)\b|\$env:|"
    r"-(?:EncodedCommand|Enc|Force|Recurse|ErrorAction)\b|"
    r"[A-Za-z]:\\"
)

_BASH_HINT_RE = re.compile(
    r"(?:^|[;&|]\s*)(?:sudo|chmod|chown|apt|apt-get|brew|ls|cat|grep|sed|awk|find|rm|cp|mv|curl|wget)\b"
)


@dataclass(frozen=True)
class CommandSegment:
    """A single simple command inside a pipeline or chain."""

    raw: str
    tokens: tuple[str, ...]
    shell: str  # "bash" or "powershell"
    pipe_from: Optional[str] = None
    pipe_to: Optional[str] = None
    redirections: tuple[tuple[str, str], ...] = field(default_factory=tuple)
    substitutions: tuple[str, ...] = field(default_factory=tuple)
    has_unquoted_subshell: bool = False

    @property
    def command_name(self) -> str:
        """Lowercase command basename (handles paths like /bin/rm or C:\\Windows\\System32\\cmd.exe)."""
        if not self.tokens:
            return ""
        first = self.tokens[0]
        # Strip surrounding path separators
        name = first.replace("\\", "/").rsplit("/", 1)[-1]
        return name.lower()


@dataclass(frozen=True)
class Pipeline:
    """A pipeline of commands separated by '|'."""

    segments: tuple[CommandSegment, ...]


@dataclass(frozen=True)
class ParsedCommand:
    """Top-level parsed command structure."""

    raw: str
    shell: str  # "bash" or "powershell"
    pipelines: tuple[Pipeline, ...]
    all_segments: tuple[CommandSegment, ...]


def detect_shell(command: str, requested_shell: str = "auto") -> str:
    """Normalize or auto-detect the shell flavor. Raises ParseError if unsupported."""
    req = (requested_shell or "auto").strip().lower()
    if req not in SUPPORTED_SHELLS:
        raise ParseError(f"Unsupported shell: {requested_shell!r}")
    if req in {"powershell", "pwsh", "ps1"}:
        return "powershell"
    if req == "bash":
        return "bash"

    # Auto-detect: prefer PowerShell if strong PS indicators are present
    if _POWERSHELL_HINT_RE.search(command):
        return "powershell"
    if _BASH_HINT_RE.search(command):
        return "bash"
    return "powershell" if os.name == "nt" else "bash"


def _extract_balanced(text: str, start: int, open_ch: str, close_ch: str, shell: str) -> tuple[str, int]:
    """Extract balanced delimiter content starting at text[start] == open_ch."""
    depth = 1
    i = start + 1
    n = len(text)
    in_single = False
    in_double = False
    esc = "`" if shell == "powershell" else "\\"

    while i < n:
        ch = text[i]
        if in_single:
            if ch == "'":
                if shell == "powershell" and i + 1 < n and text[i + 1] == "'":
                    i += 2
                    continue
                in_single = False
            i += 1
            continue
        if in_double:
            if ch == esc and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_double = False
            i += 1
            continue
        if ch == esc and i + 1 < n:
            i += 2
            continue
        if ch == "'":
            in_single = True
        elif ch == '"':
            in_double = True
        elif ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return text[start + 1 : i], i + 1
        i += 1

    raise ParseError(f"Unclosed {open_ch}...{close_ch} substitution")


def _decode_ansi_c_escapes(raw: str) -> str:
    """Decode bash ANSI-C $'...' escapes (e.g. $'\\x72\\x6d' -> 'rm')."""
    def _rep_hex(m: re.Match[str]) -> str:
        return chr(int(m.group(1), 16))

    def _rep_oct(m: re.Match[str]) -> str:
        return chr(int(m.group(1), 8))

    s = re.sub(r"\\x([0-9a-fA-F]{1,2})", _rep_hex, raw)
    s = re.sub(r"\\u([0-9a-fA-F]{4})", _rep_hex, s)
    s = re.sub(r"\\([0-7]{1,3})", _rep_oct, s)
    return s.replace("\\n", "\n").replace("\\r", "\r").replace("\\t", "\t").replace("\\'", "'").replace("\\\\", "\\")


def _tokenize_and_split(command: str, shell: str) -> list[list[tuple[str, list[tuple[str, str]], list[str], str]]]:
    """Split command into pipelines -> segments, respecting shell-specific quoting/escaping.

    Each segment tuple is: (raw_segment, tokens_list, redirections_list, substitutions_list).
    Wait—returned as dicts for clarity.
    """
    esc_char = "`" if shell == "powershell" else "\\"
    n = len(command)
    i = 0

    pipelines: list[list[dict[str, object]]] = []
    current_pipeline: list[dict[str, object]] = []

    tokens: list[str] = []
    redirections: list[tuple[str, str]] = []
    substitutions: list[str] = []
    current_token: list[str] = []
    in_token = False
    seg_start = 0
    pending_redir: Optional[str] = None

    def _finish_token() -> None:
        nonlocal in_token, pending_redir
        if in_token:
            tok = "".join(current_token)
            current_token.clear()
            in_token = False
            if pending_redir is not None:
                redirections.append((pending_redir, tok))
                pending_redir = None
            else:
                tokens.append(tok)

    def _finish_segment(end_idx: int, has_pipe_end: bool = False) -> None:
        _finish_token()
        if pending_redir is not None:
            raise ParseError(f"Redirection {pending_redir!r} missing target")
        raw_seg = command[seg_start:end_idx].strip()
        if tokens or redirections or substitutions:
            current_pipeline.append(
                {
                    "raw": raw_seg,
                    "tokens": list(tokens),
                    "redirections": list(redirections),
                    "substitutions": list(substitutions),
                }
            )
            tokens.clear()
            redirections.clear()
            substitutions.clear()
        if not has_pipe_end and current_pipeline:
            pipelines.append(list(current_pipeline))
            current_pipeline.clear()

    while i < n:
        ch = command[i]

        # Whitespace outside quotes
        if ch in " \t\r\n":
            _finish_token()
            if ch == "\n":
                _finish_segment(i, has_pipe_end=False)
                seg_start = i + 1
            i += 1
            continue

        # Comments outside quotes
        if ch == "#" and not in_token:
            while i < n and command[i] != "\n":
                i += 1
            continue

        # Chain operators: &&, ||, ;
        if ch == ";":
            _finish_segment(i, has_pipe_end=False)
            i += 1
            seg_start = i
            continue

        if ch == "&":
            if i + 1 < n and command[i + 1] == "&":
                _finish_segment(i, has_pipe_end=False)
                i += 2
                seg_start = i
                continue
            # PowerShell call operator `& "script.ps1"` at start of segment
            if shell == "powershell" and not tokens and not in_token:
                i += 1
                continue
            # Background operator `&` (bash) or unexpected
            if i + 1 < n and command[i + 1] in ">":
                # >& redirection
                _finish_token()
                pending_redir = "&>"
                i += 2
                continue
            _finish_segment(i, has_pipe_end=False)
            i += 1
            seg_start = i
            continue

        if ch == "|":
            if i + 1 < n and command[i + 1] == "|":
                _finish_segment(i, has_pipe_end=False)
                i += 2
                seg_start = i
                continue
            # Single pipe `|` or `|&`
            _finish_segment(i, has_pipe_end=True)
            if i + 1 < n and command[i + 1] == "&":
                i += 2
            else:
                i += 1
            seg_start = i
            continue

        # Redirections: >, >>, <, 2>, 2>>, etc.
        if ch in "<>":
            _finish_token()
            op = ch
            if i + 1 < n and command[i + 1] == ch:
                op = ch + ch
                i += 2
            else:
                i += 1
            # Handle 2>&1 etc.
            if i < n and command[i] == "&":
                op += "&"
                i += 1
            pending_redir = op
            continue

        # File descriptor prefix like 2> or 1>
        if ch.isdigit() and not in_token and i + 1 < n and command[i + 1] in "<>":
            fd = ch
            i += 1
            op = command[i]
            if i + 1 < n and command[i + 1] == op:
                op += op
                i += 2
            else:
                i += 1
            if i < n and command[i] == "&":
                op += "&"
                i += 1
            pending_redir = fd + op
            continue

        # Bash ANSI-C quoting $'...' (e.g. $'\x72\x6d' -> 'rm')
        if shell == "bash" and ch == "$" and i + 1 < n and command[i + 1] == "'":
            in_token = True
            i += 2
            raw_chars: list[str] = []
            closed = False
            while i < n:
                if command[i] == "\\" and i + 1 < n:
                    raw_chars.append(command[i])
                    raw_chars.append(command[i + 1])
                    i += 2
                    continue
                if command[i] == "'":
                    closed = True
                    i += 1
                    break
                raw_chars.append(command[i])
                i += 1
            if not closed:
                raise ParseError("Unclosed ANSI-C $'...' quote")
            current_token.append(_decode_ansi_c_escapes("".join(raw_chars)))
            continue

        # Single quotes
        if ch == "'":
            in_token = True
            i += 1
            closed = False
            while i < n:
                if command[i] == "'":
                    if shell == "powershell" and i + 1 < n and command[i + 1] == "'":
                        current_token.append("'")
                        i += 2
                        continue
                    closed = True
                    i += 1
                    break
                current_token.append(command[i])
                i += 1
            if not closed:
                raise ParseError("Unclosed single quote")
            continue

        # Double quotes
        if ch == '"':
            in_token = True
            i += 1
            closed = False
            while i < n:
                c = command[i]
                if c == '"':
                    closed = True
                    i += 1
                    break
                if shell == "bash" and c == "\\" and i + 1 < n:
                    nxt = command[i + 1]
                    if nxt in {'"', "\\", "$", "`", "\n"}:
                        if nxt != "\n":
                            current_token.append(nxt)
                        i += 2
                        continue
                if shell == "powershell" and c == "`" and i + 1 < n:
                    nxt = command[i + 1]
                    mapping = {"n": "\n", "r": "\r", "t": "\t", "`": "`", '"': '"', "$": "$"}
                    current_token.append(mapping.get(nxt, nxt))
                    i += 2
                    continue
                if c == "$" and i + 1 < n and command[i + 1] == "(":
                    inner, new_i = _extract_balanced(command, i + 1, "(", ")", shell)
                    substitutions.append(inner)
                    current_token.append(f"$({inner})")
                    i = new_i
                    continue
                if shell == "bash" and c == "`":
                    j = i + 1
                    while j < n and command[j] != "`":
                        if command[j] == "\\" and j + 1 < n:
                            j += 2
                            continue
                        j += 1
                    if j >= n:
                        raise ParseError("Unclosed backtick command substitution")
                    inner = command[i + 1 : j]
                    substitutions.append(inner)
                    current_token.append(f"`{inner}`")
                    i = j + 1
                    continue
                current_token.append(c)
                i += 1
            if not closed:
                raise ParseError("Unclosed double quote")
            continue

        # Command substitution $(...) outside quotes
        if ch == "$" and i + 1 < n and command[i + 1] == "(":
            in_token = True
            inner, new_i = _extract_balanced(command, i + 1, "(", ")", shell)
            substitutions.append(inner)
            current_token.append(f"$({inner})")
            i = new_i
            continue

        # Bash backtick command substitution outside quotes
        if shell == "bash" and ch == "`":
            in_token = True
            j = i + 1
            while j < n and command[j] != "`":
                if command[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                j += 1
            if j >= n:
                raise ParseError("Unclosed backtick command substitution")
            inner = command[i + 1 : j]
            substitutions.append(inner)
            current_token.append(f"`{inner}`")
            i = j + 1
            continue

        # Unquoted escape character
        if ch == esc_char:
            if i + 1 >= n:
                # Trailing backslash in bash is incomplete; in PowerShell trailing backtick is incomplete
                raise ParseError(f"Trailing escape character {esc_char!r}")
            in_token = True
            nxt = command[i + 1]
            if nxt != "\n":
                current_token.append(nxt)
            i += 2
            continue

        # Subexpression / subshell grouping `( ... )`
        if ch == "(":
            was_cmd_start = not tokens and not in_token
            in_token = True
            inner, new_i = _extract_balanced(command, i, "(", ")", shell)
            if was_cmd_start or (shell == "powershell" and any(op in inner for op in ("|", ";", "Remove-Item", "Invoke-"))):
                substitutions.append(inner)
            current_token.append(f"({inner})")
            i = new_i
            continue

        if ch == "{":
            in_token = True
            inner, new_i = _extract_balanced(command, i, "{", "}", shell)
            if shell == "powershell":
                substitutions.append(inner)
            current_token.append(f"{{{inner}}}")
            i = new_i
            continue

        if ch in ")}":
            raise ParseError(f"Unexpected closing delimiter {ch!r}")

        # Normal character (in PowerShell, backslashes pass right through untouched!)
        in_token = True
        current_token.append(ch)
        i += 1

    _finish_segment(n, has_pipe_end=False)
    return pipelines


def parse_command(command: str, shell: str = "auto") -> ParsedCommand:
    """Parse a shell command string into pipelines and segments.

    Raises ParseError on unsupported shell or unsafe/unparseable syntax.
    """
    if not isinstance(command, str):
        raise ParseError("Command must be a string")
    if "\x00" in command:
        raise ParseError("Command contains NUL byte")

    resolved_shell = detect_shell(command, shell)
    stripped = command.strip()
    if not stripped:
        return ParsedCommand(raw=command, shell=resolved_shell, pipelines=(), all_segments=())

    # Guard against heredoc syntax we don't fully emulate in stage 1
    if resolved_shell == "bash" and re.search(r"<<-?\s*['\"]?[A-Za-z_][A-Za-z0-9_]*", stripped):
        # We still allow simple inspection? Spec says unsupported syntax returns ASK.
        raise ParseError("Heredoc syntax is not supported in stage 1 parser")

    raw_pipelines = _tokenize_and_split(command, resolved_shell)
    pipelines: list[Pipeline] = []
    all_segments: list[CommandSegment] = []

    for raw_pipe in raw_pipelines:
        segs: list[CommandSegment] = []
        for idx, item in enumerate(raw_pipe):
            pipe_from = str(raw_pipe[idx - 1]["raw"]) if idx > 0 else None
            pipe_to = str(raw_pipe[idx + 1]["raw"]) if idx + 1 < len(raw_pipe) else None
            seg = CommandSegment(
                raw=str(item["raw"]),
                tokens=tuple(item["tokens"]),  # type: ignore[arg-type]
                shell=resolved_shell,
                pipe_from=pipe_from,
                pipe_to=pipe_to,
                redirections=tuple(item["redirections"]),  # type: ignore[arg-type]
                substitutions=tuple(item["substitutions"]),  # type: ignore[arg-type]
            )
            segs.append(seg)
            all_segments.append(seg)
        pipelines.append(Pipeline(segments=tuple(segs)))

    return ParsedCommand(
        raw=command,
        shell=resolved_shell,
        pipelines=tuple(pipelines),
        all_segments=tuple(all_segments),
    )


def unwrap_nested_command(segment: CommandSegment) -> Optional[tuple[str, str]]:
    """If a segment wraps another shell command (e.g. `bash -c "..."`, `pwsh -Command ...`,
    `sudo ...`, `env ...`, `command ...`, `xargs ...`), return (inner_command, inner_shell).
    """
    tokens = segment.tokens
    if not tokens:
        return None
    name = segment.command_name

    # bash / sh / zsh / dash / ksh -c "..."
    if name in {"bash", "sh", "zsh", "dash", "ksh"}:
        for i in range(1, len(tokens) - 1):
            t = tokens[i]
            if t == "-c" or (t.startswith("-") and not t.startswith("--") and "c" in t[1:]):
                return tokens[i + 1], "bash"
        return None

    # powershell / pwsh -Command "..." / -c "..."
    if name in {"powershell", "powershell.exe", "pwsh", "pwsh.exe"}:
        for i in range(1, len(tokens) - 1):
            low = tokens[i].lower()
            if low in {"-command", "-c", "/c"}:
                return " ".join(tokens[i + 1 :]), "powershell"
        return None

    # cmd /c "..."
    if name in {"cmd", "cmd.exe"}:
        for i in range(1, len(tokens) - 1):
            if tokens[i].lower() in {"/c", "/k"}:
                return " ".join(tokens[i + 1 :]), "powershell"
        return None

    # env VAR=VAL cmd ...
    if name == "env":
        idx = 1
        while idx < len(tokens):
            t = tokens[idx]
            if t.startswith("-") or ("=" in t and not t.startswith("=")):
                idx += 1
                continue
            return " ".join(tokens[idx:]), segment.shell
        return None

    # sudo [flags] cmd ...
    if name == "sudo":
        idx = 1
        while idx < len(tokens):
            t = tokens[idx]
            if t in {"-u", "-g", "-h", "-p", "-C", "-D", "-r", "-t", "-U"} and idx + 1 < len(tokens):
                idx += 2
                continue
            if t.startswith("-"):
                idx += 1
                continue
            return " ".join(tokens[idx:]), segment.shell
        return None

    # command / exec / nohup / nice / time / builtin
    if name in {"command", "exec", "nohup", "nice", "time", "builtin"}:
        idx = 1
        while idx < len(tokens) and tokens[idx].startswith("-"):
            idx += 1
        if idx < len(tokens):
            return " ".join(tokens[idx:]), segment.shell
        return None

    # eval "..." (bash)
    if name == "eval" and len(tokens) >= 2:
        expr = " ".join(tokens[1:]).strip()
        if expr:
            return expr, "bash"

    # Invoke-Expression / iex "..."
    if name in {"invoke-expression", "iex"} and len(tokens) >= 2:
        expr = " ".join(tokens[1:]).strip()
        if expr:
            return expr, "powershell"

    return None
