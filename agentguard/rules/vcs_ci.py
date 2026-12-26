"""VCS rules:
- AG-006: Git force-push, hard reset, or branch deletion
"""

from __future__ import annotations

from agentguard.models import RuleMatch, Verdict
from agentguard.rules.base import Rule, RuleContext


def eval_ag_006(ctx: RuleContext) -> list[RuleMatch]:
    """AG-006: Git force-push, hard reset, or branch deletion."""
    matches: list[RuleMatch] = []
    seg = ctx.segment
    if seg is None or not seg.tokens:
        return matches

    if seg.command_name not in {"git", "git.exe"}:
        return matches

    tokens = seg.tokens
    # Skip global git flags (e.g. git -C path push --force)
    idx = 1
    while idx < len(tokens):
        t = tokens[idx]
        if t in {"-C", "-c", "--git-dir", "--work-tree", "--namespace"} and idx + 1 < len(tokens):
            idx += 2
            continue
        if t.startswith("-"):
            idx += 1
            continue
        break

    if idx >= len(tokens):
        return matches

    sub = tokens[idx].lower()
    args = [t for t in tokens[idx + 1 :]]
    args_low = [t.lower() for t in args]

    # git push --force / -f / --force-with-lease / +refspec
    if sub == "push":
        is_force = any(
            a in {"-f", "--force", "--force-with-lease", "--force-if-includes"}
            or a.startswith("--force-with-lease=")
            or (a.startswith("+") and len(a) > 1)
            for a in args_low
        )
        if is_force:
            matches.append(
                RuleMatch(
                    rule_id="AG-006",
                    verdict=Verdict.ASK,
                    reason="Git force-push can overwrite remote history",
                    alternative="Use a normal 'git push' or create a new branch instead of force-pushing.",
                    segment=seg.raw,
                )
            )
        # git push origin --delete branch / :branch
        if "--delete" in args_low or any(a.startswith(":") and len(a) > 1 for a in args_low):
            matches.append(
                RuleMatch(
                    rule_id="AG-006",
                    verdict=Verdict.ASK,
                    reason="Deleting a remote Git branch",
                    alternative="Confirm the branch is merged and no longer needed before deleting it on the remote.",
                    segment=seg.raw,
                )
            )
        return matches

    # git reset --hard
    if sub == "reset":
        if "--hard" in args_low:
            matches.append(
                RuleMatch(
                    rule_id="AG-006",
                    verdict=Verdict.ASK,
                    reason="git reset --hard discards uncommitted local changes",
                    alternative="Use 'git stash' or 'git reset --soft' to preserve your work.",
                    segment=seg.raw,
                )
            )
        return matches

    # git branch -D / -d / --delete
    if sub == "branch":
        is_del = any(
            a in {"-d", "--delete"}
            or (a.startswith("-") and not a.startswith("--") and ("d" in a[1:] or "D" in a[1:]))
            for a in args
        )
        if is_del:
            force_del = any(a == "-D" or (a.startswith("-") and not a.startswith("--") and "D" in a[1:]) for a in args)
            matches.append(
                RuleMatch(
                    rule_id="AG-006",
                    verdict=Verdict.ASK,
                    reason=(
                        "Force-deleting a local Git branch (-D) may lose unmerged commits"
                        if force_del
                        else "Deleting a Git branch"
                    ),
                    alternative="Verify the branch is merged with 'git branch --merged' before deleting.",
                    segment=seg.raw,
                )
            )
        return matches

    # git clean -fd / -fdx (common destructive companion, keep scoped to AG-006? No, stick cleanly to prompt's rule 6)
    return matches


RULES_VCS: tuple[Rule, ...] = (
    Rule(
        rule_id="AG-006",
        title="Git force-push, hard reset, or branch deletion",
        default_verdict=Verdict.ASK,
        evaluate_action=eval_ag_006,
    ),
)
