"""AG-009: sudo, system settings, or startup script changes."""

from __future__ import annotations

import re

from agentguard.models import FileDelete, FileWrite, RuleMatch, Verdict
from agentguard.paths import normalize_slash_lower
from agentguard.rules.base import Rule, RuleContext

_STARTUP_PATH_RE = re.compile(
    r"(?:"
    r"^/etc/|"
    r"(?:^|/)\.(?:bashrc|bash_profile|zshrc|zprofile|profile)$|"
    r"microsoft\.powershell_profile\.ps1$|"
    r"/launchagents/|/launchdaemons/|"
    r"/systemd/system/|"
    r"start menu/programs/startup/"
    r")"
)

_PRIV_COMMANDS = frozenset({"sudo", "doas", "su", "pkexec"})
_SYSTEM_COMMANDS = frozenset(
    {
        "systemctl", "service", "launchctl", "crontab", "chsh", "usermod",
        "useradd", "userdel", "groupadd", "visudo", "sysctl", "ufw", "iptables",
        "ip6tables", "firewall-cmd", "bcdedit", "schtasks", "netsh", "setx",
        "sc", "sc.exe", "reg", "reg.exe", "defaults",
    }
)


def _is_startup_or_system_file(raw_path: str) -> bool:
    norm = normalize_slash_lower(raw_path)
    return bool(_STARTUP_PATH_RE.search(norm))


def eval_ag_009(ctx: RuleContext) -> list[RuleMatch]:
    """AG-009: sudo, system settings, or startup script changes."""
    matches: list[RuleMatch] = []

    if isinstance(ctx.action, (FileWrite, FileDelete)):
        if _is_startup_or_system_file(ctx.action.path):
            matches.append(
                RuleMatch(
                    rule_id="AG-009",
                    verdict=Verdict.ASK,
                    reason=f"Modifying system or startup file: {ctx.action.path}",
                    alternative="Keep configuration changes scoped to the project directory.",
                )
            )
        return matches

    seg = ctx.segment
    if seg is None or not seg.tokens:
        return matches

    cmd = seg.command_name
    raw = seg.raw
    args_low = [t.lower() for t in seg.tokens[1:]]

    if cmd in _PRIV_COMMANDS:
        matches.append(
            RuleMatch(
                rule_id="AG-009",
                verdict=Verdict.ASK,
                reason=f"Elevated privilege command '{cmd}' requires confirmation",
                alternative="Run the command without elevated privileges if possible.",
                segment=raw,
            )
        )
        return matches

    if cmd in _SYSTEM_COMMANDS:
        if cmd == "defaults" and (not args_low or args_low[0] not in {"write", "delete"}):
            return matches
        if cmd == "crontab" and args_low == ["-l"]:
            return matches
        if cmd == "systemctl" and args_low and args_low[0] in {"status", "list-units", "is-active", "is-enabled"}:
            return matches
        if cmd in {"reg", "reg.exe"} and args_low and args_low[0] == "query":
            return matches
        if cmd == "schtasks" and args_low and args_low[0] == "/query":
            return matches
        matches.append(
            RuleMatch(
                rule_id="AG-009",
                verdict=Verdict.ASK,
                reason=f"System setting or service change via '{cmd}'",
                alternative="Confirm system-wide changes explicitly before running.",
                segment=raw,
            )
        )
        return matches

    # PowerShell registry modification
    if cmd in {"set-itemproperty", "new-itemproperty", "remove-itemproperty"}:
        if any(a.startswith(("hklm:", "hkcu:", "registry::")) for a in args_low):
            matches.append(
                RuleMatch(
                    rule_id="AG-009",
                    verdict=Verdict.ASK,
                    reason="Modifying Windows registry settings",
                    alternative="Avoid changing registry keys unless explicitly requested.",
                    segment=raw,
                )
            )
            return matches

    # Shell output redirection into startup/system files
    for op, target in seg.redirections:
        if ">" in op and _is_startup_or_system_file(target):
            matches.append(
                RuleMatch(
                    rule_id="AG-009",
                    verdict=Verdict.ASK,
                    reason=f"Redirecting output to system or startup file: {target}",
                    alternative="Write configuration to a file inside the project instead.",
                    segment=raw,
                )
            )
    return matches


RULES_SYSTEM: tuple[Rule, ...] = (
    Rule(
        rule_id="AG-009",
        title="sudo, system settings, or startup script changes",
        default_verdict=Verdict.ASK,
        evaluate_action=eval_ag_009,
    ),
)
