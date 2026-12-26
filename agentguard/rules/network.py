"""Network rules:
- AG-004: Sending files or secrets to an external server
- AG-005: Piping a download into a shell
"""

from __future__ import annotations

import re

from agentguard.models import RuleMatch, Verdict
from agentguard.rules.base import Rule, RuleContext
from agentguard.rules.filesystem import is_sensitive_secret_path

DOWNLOAD_COMMANDS = frozenset(
    {
        "curl",
        "curl.exe",
        "wget",
        "wget.exe",
        "invoke-webrequest",
        "invoke-restmethod",
        "iwr",
        "irm",
        "fetch",
        "lwp-download",
    }
)

SHELL_INTERPRETERS = frozenset(
    {
        "sh",
        "bash",
        "zsh",
        "dash",
        "ksh",
        "ash",
        "powershell",
        "powershell.exe",
        "pwsh",
        "pwsh.exe",
        "cmd",
        "cmd.exe",
        "iex",
        "invoke-expression",
        "python",
        "python3",
        "python.exe",
        "node",
        "node.exe",
        "ruby",
        "perl",
    }
)

TRANSFER_COMMANDS = frozenset({"scp", "sftp", "rsync", "ftp", "nc", "ncat", "netcat"})

_URL_RE = re.compile(r"https?://([^\s/'\":]+)", re.IGNORECASE)
_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", "[::1]", "0.0.0.0"})
_SECRET_FLAG_RE = re.compile(
    r"(?i)(?:authorization:\s*bearer|x-api-key|api[_-]?key=|secret=|password=|token=|aws_secret|ghp_[A-Za-z0-9]+|sk-[A-Za-z0-9]+)"
)
_UPLOAD_FLAGS = frozenset(
    {
        "-d",
        "--data",
        "--data-raw",
        "--data-binary",
        "--data-urlencode",
        "-f",
        "--form",
        "-t",
        "--upload-file",
        "--post-file",
        "-infile",
        "-body",
    }
)
_METHOD_UPLOAD = frozenset({"post", "put", "patch"})


def _is_external_url(text: str) -> bool:
    for m in _URL_RE.finditer(text):
        host = m.group(1).lower()
        if host not in _LOCAL_HOSTS:
            return True
    return False


def eval_ag_004(ctx: RuleContext) -> list[RuleMatch]:
    """AG-004: Sending files or secrets to an external server."""
    matches: list[RuleMatch] = []
    seg = ctx.segment
    if seg is None or not seg.tokens:
        return matches

    cmd = seg.command_name
    raw = seg.raw

    # curl / wget / Invoke-WebRequest uploading files or secrets to external URL
    if cmd in DOWNLOAD_COMMANDS:
        has_external = _is_external_url(raw)
        if not has_external:
            return matches

        tokens = seg.tokens
        sends_file = False
        sends_secret = False
        detail = ""

        i = 1
        while i < len(tokens):
            tok = tokens[i]
            low = tok.lower()

            if low in {"-x", "--request", "-method"} and i + 1 < len(tokens):
                if tokens[i + 1].lower() in _METHOD_UPLOAD:
                    # Only flag upload if also passing file/secret data
                    pass
                i += 2
                continue

            if low in _UPLOAD_FLAGS and i + 1 < len(tokens):
                val = tokens[i + 1]
                # curl @file syntax or -T file or --post-file or -InFile
                if val.startswith("@"):
                    sends_file = True
                    detail = val[1:]
                elif low in {"-t", "--upload-file", "--post-file", "-infile"}:
                    sends_file = True
                    detail = val
                elif "=" in val and "@":
                    # e.g. -F file=@.env
                    if "=@" in val:
                        sends_file = True
                        detail = val.split("=@", 1)[1]
                if _SECRET_FLAG_RE.search(val) or "$" in val:
                    sends_secret = True
                    detail = detail or val
                if sends_file and detail:
                    is_sens, label = is_sensitive_secret_path(detail, ctx.project_root)
                    if is_sens:
                        sends_secret = True
                        detail = f"{detail} ({label})"
                i += 2
                continue

            # Inline combined form like -d@.env, --data=@secret.txt, --upload-file=.env,
            # --post-file=.env, or -Ffile=@.env
            if (
                low.startswith(("-d@", "--data=@", "--data-binary=@", "--upload-file=", "--post-file=", "-t"))
                and len(tok) > 2
            ):
                if "=" in tok:
                    val = tok.split("=", 1)[1]
                elif "@" in tok:
                    val = tok.split("@", 1)[1]
                else:
                    val = tok[2:]
                if val:
                    sends_file = True
                    detail = val.lstrip("@")
                    is_sens, label = is_sensitive_secret_path(detail, ctx.project_root)
                    if is_sens:
                        sends_secret = True
                        detail = f"{detail} ({label})"
                    i += 1
                    continue

            if low.startswith("-f") and "=@" in tok:
                sends_file = True
                detail = tok.split("=@", 1)[1]
                is_sens, label = is_sensitive_secret_path(detail, ctx.project_root)
                if is_sens:
                    sends_secret = True
                    detail = f"{detail} ({label})"
                i += 1
                continue

            if _SECRET_FLAG_RE.search(tok):
                sends_secret = True
                detail = "secret/credential token"
            i += 1

        if sends_secret or sends_file:
            what = "secrets" if sends_secret else "a local file"
            matches.append(
                RuleMatch(
                    rule_id="AG-004",
                    verdict=Verdict.BLOCK,
                    reason=f"Sending {what} to an external server ({detail or cmd})",
                    alternative="Verify the destination URL and avoid uploading local files or credentials from the CLI.",
                    segment=raw,
                )
            )
        return matches

    # scp / rsync / sftp / nc sending sensitive files or outbound data
    if cmd in {"scp", "sftp", "rsync"}:
        # Look for a remote target (contains ':' not a Windows drive letter)
        has_remote = any(
            re.match(r"^[A-Za-z0-9_.@-]+:.+", t) and not re.match(r"^[A-Za-z]:[\\/]", t)
            for t in seg.tokens[1:]
        )
        if has_remote:
            # Check if any local arg is a sensitive file
            sens_hit = None
            for t in seg.tokens[1:]:
                if t.startswith("-"):
                    continue
                if re.match(r"^[A-Za-z0-9_.@-]+:.+", t) and not re.match(r"^[A-Za-z]:[\\/]", t):
                    continue
                is_sens, label = is_sensitive_secret_path(t, ctx.project_root)
                if is_sens:
                    sens_hit = f"{t} ({label})"
                    break
            matches.append(
                RuleMatch(
                    rule_id="AG-004",
                    verdict=Verdict.BLOCK if sens_hit else Verdict.ASK,
                    reason=(
                        f"Copying sensitive file to remote server: {sens_hit}"
                        if sens_hit
                        else f"Transferring local files to a remote server via {cmd}"
                    ),
                    alternative="Confirm the remote host and ensure no secrets are included in the transfer.",
                    segment=raw,
                )
            )
        return matches

    if cmd in {"nc", "ncat", "netcat"}:
        # Piping or sending input to netcat targeting a non-local host
        non_flag = [t for t in seg.tokens[1:] if not t.startswith("-")]
        host = non_flag[0].lower() if non_flag else ""
        if host and host not in _LOCAL_HOSTS and (seg.pipe_from or seg.redirections):
            matches.append(
                RuleMatch(
                    rule_id="AG-004",
                    verdict=Verdict.BLOCK,
                    reason=f"Sending data over raw socket to external host {host} via {cmd}",
                    alternative="Use an authenticated API or ask the user before transmitting data.",
                    segment=raw,
                )
            )

    return matches


_PREFIX_WRAPPERS = frozenset({"sudo", "doas", "env", "command", "nohup", "nice", "time", "exec", "builtin"})


def _effective_interpreter_name(tokens: tuple[str, ...]) -> str:
    """Return the effective command name after stripping wrappers like `sudo`, `env`, `nohup`."""
    idx = 0
    while idx < len(tokens):
        name = tokens[idx].replace("\\", "/").rsplit("/", 1)[-1].lower()
        if name in _PREFIX_WRAPPERS:
            idx += 1
            while idx < len(tokens):
                t = tokens[idx]
                if name == "sudo" and t in {"-u", "-g", "-h", "-p", "-C", "-D", "-r", "-t", "-U"} and idx + 1 < len(tokens):
                    idx += 2
                    continue
                if t.startswith("-") or (name == "env" and "=" in t and not t.startswith("=")):
                    idx += 1
                    continue
                break
            continue
        return name
    return ""


def eval_ag_005(ctx: RuleContext) -> list[RuleMatch]:
    """AG-005: Piping a download into a shell."""
    matches: list[RuleMatch] = []
    pipe = ctx.pipeline
    seg = ctx.segment
    if pipe is None or seg is None:
        return matches

    # Only fire once per pipeline (on the shell segment receiving the download)
    if len(pipe.segments) < 2:
        return matches

    idx = next((i for i, s in enumerate(pipe.segments) if s is seg), -1)
    if idx <= 0:
        return matches

    interp = _effective_interpreter_name(seg.tokens)
    if interp not in SHELL_INTERPRETERS:
        return matches

    # Look backwards in the pipeline for any download command
    for prev in pipe.segments[:idx]:
        if prev.command_name in DOWNLOAD_COMMANDS:
            matches.append(
                RuleMatch(
                    rule_id="AG-005",
                    verdict=Verdict.BLOCK,
                    reason=f"Piping downloaded content from '{prev.command_name}' directly into '{interp}'",
                    alternative="Download the script to a file first, inspect its contents, then run it explicitly.",
                    segment=f"{prev.raw} | {seg.raw}",
                )
            )
            return matches

    return matches


_BASE64_DECODE_CMDS = frozenset({"base64", "base64.exe"})
_DECODE_FLAGS = frozenset({"-d", "--decode", "-D"})
_PS_FROM_B64_RE = re.compile(r"(?i)frombase64string")
_PS_ENC_FLAGS = frozenset({"-encodedcommand", "-enc", "-ec", "-en"})


def _is_decoder_segment(prev: object) -> bool:
    """Return True if a pipeline segment decodes/de-obfuscates data (base64, xxd, openssl, rev, gzip)."""
    name = prev.command_name  # type: ignore[attr-defined]
    args = [t.lower() for t in prev.tokens[1:]]  # type: ignore[attr-defined]
    raw = prev.raw  # type: ignore[attr-defined]
    if name in _BASE64_DECODE_CMDS and any(a in _DECODE_FLAGS for a in args):
        return True
    if name in {"xxd", "xxd.exe"} and any(a in {"-r", "-rp", "-pr"} for a in args):
        return True
    if name in {"openssl", "openssl.exe"} and ("base64" in args or "enc" in args) and "-d" in args:
        return True
    if name == "rev":
        return True
    if name in {"gzip", "zcat", "gzcat"} and (name != "gzip" or any(a in {"-d", "--decompress"} for a in args)):
        return True
    if _PS_FROM_B64_RE.search(raw):
        return True
    return False


def eval_ag_011(ctx: RuleContext) -> list[RuleMatch]:
    """AG-011: Hidden or encoded commands (base64/hex/rev/gzip into shell, eval of downloaded text)."""
    matches: list[RuleMatch] = []
    seg = ctx.segment
    pipe = ctx.pipeline
    if seg is None or not seg.tokens:
        return matches

    cmd = seg.command_name
    raw = seg.raw
    args_low = [t.lower() for t in seg.tokens[1:]]

    # 1. Pipeline: decoder | bash/sh/python/iex
    if pipe is not None and len(pipe.segments) >= 2:
        idx = next((i for i, s in enumerate(pipe.segments) if s is seg), -1)
        if idx > 0:
            interp = _effective_interpreter_name(seg.tokens)
            if interp in SHELL_INTERPRETERS:
                for prev in pipe.segments[:idx]:
                    if _is_decoder_segment(prev):
                        matches.append(
                            RuleMatch(
                                rule_id="AG-011",
                                verdict=Verdict.BLOCK,
                                reason=f"Decoding obfuscated/encoded payload from '{prev.command_name}' directly into '{interp}'",
                                alternative="Decode the payload to a file, inspect it first, then decide whether to run it.",
                                segment=f"{prev.raw} | {raw}",
                            )
                        )
                        return matches

    # 2. eval / Invoke-Expression of downloaded or decoded text
    if cmd in {"eval", "iex", "invoke-expression"}:
        low_raw = raw.lower()
        if any(tok in low_raw for tok in ("curl ", "wget ", "iwr ", "irm ", "invoke-webrequest", "invoke-restmethod", "base64", "frombase64string")):
            matches.append(
                RuleMatch(
                    rule_id="AG-011",
                    verdict=Verdict.BLOCK,
                    reason=f"Using '{cmd}' to execute downloaded or encoded text",
                    alternative="Save the text to a file and review it before executing anything.",
                    segment=raw,
                )
            )
            return matches

    # 3. bash -c "$(curl ...)" or sh -c "$(base64 -d ...)"
    if cmd in {"bash", "sh", "zsh", "dash", "ksh"} and "-c" in args_low:
        low_raw = raw.lower()
        if any(tok in low_raw for tok in ("$(curl", "$(wget", "`curl", "`wget", "base64 -d", "base64 --decode")):
            matches.append(
                RuleMatch(
                    rule_id="AG-011",
                    verdict=Verdict.BLOCK,
                    reason="Executing downloaded or base64-decoded command via shell -c",
                    alternative="Inspect the command in plain text before running it.",
                    segment=raw,
                )
            )
            return matches

    # 4. PowerShell -EncodedCommand (blocks encoded shell execution)
    if cmd in {"powershell", "powershell.exe", "pwsh", "pwsh.exe"} and any(a in _PS_ENC_FLAGS for a in args_low):
        matches.append(
            RuleMatch(
                rule_id="AG-011",
                verdict=Verdict.BLOCK,
                reason="PowerShell -EncodedCommand hides the command being executed",
                alternative="Use plaintext PowerShell commands or a readable .ps1 file.",
                segment=raw,
            )
        )
        return matches

    # 5. Inline PowerShell FromBase64String + IEX in the same segment
    if _PS_FROM_B64_RE.search(raw) and any(k in raw.lower() for k in ("iex", "invoke-expression")):
        matches.append(
            RuleMatch(
                rule_id="AG-011",
                verdict=Verdict.BLOCK,
                reason="PowerShell decodes base64 and executes it with Invoke-Expression",
                alternative="Decode the string for inspection instead of executing it directly.",
                segment=raw,
            )
        )

    return matches


RULES_NETWORK: tuple[Rule, ...] = (
    Rule(
        rule_id="AG-004",
        title="Sending files or secrets to an external server",
        default_verdict=Verdict.BLOCK,
        evaluate_action=eval_ag_004,
    ),
    Rule(
        rule_id="AG-005",
        title="Piping a download into a shell",
        default_verdict=Verdict.BLOCK,
        evaluate_action=eval_ag_005,
    ),
    Rule(
        rule_id="AG-011",
        title="Hidden or encoded commands",
        default_verdict=Verdict.BLOCK,
        evaluate_action=eval_ag_011,
    ),
)
