"""Database, publishing/deployment, and cloud/container destruction rules:
- AG-007: Dropping or wiping a database
- AG-012: Publishing packages or deploying to production
- AG-013: Destroying cloud or container resources
"""

from __future__ import annotations

import re

from agentguard.models import RuleMatch, Verdict
from agentguard.rules.base import Rule, RuleContext

_SQL_DESTRUCTIVE_RE = re.compile(
    r"\b(?:DROP\s+(?:DATABASE|SCHEMA|TABLE|INDEX|COLLECTION)|TRUNCATE\s+(?:TABLE\s+)?[A-Za-z0-9_.\"`]+|DELETE\s+FROM\s+[A-Za-z0-9_.\"`]+\s*(?:;|$))\b",
    re.IGNORECASE,
)

_MONGO_DESTRUCTIVE_RE = re.compile(
    r"\.(?:dropDatabase|drop)\s*\(|deleteMany\s*\(\s*\{\s*\}\s*\)",
    re.IGNORECASE,
)


def _skip_leading_flags(args_low: list[str], flags_with_val: frozenset[str]) -> list[str]:
    """Skip leading CLI flags (and their values) to locate the real subcommand."""
    i = 0
    while i < len(args_low):
        tok = args_low[i]
        if tok in flags_with_val and i + 1 < len(args_low):
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        break
    return args_low[i:]


def _unwrap_runner(cmd: str, args_low: list[str]) -> tuple[str, list[str]]:
    """Unwrap `python -m <mod>` / `python3 -m <mod>` / `py -m <mod>` / `npx <tool>`."""
    if cmd in {"python", "python3", "py", "python.exe", "python3.exe"}:
        if len(args_low) >= 2 and args_low[0] == "-m":
            return args_low[1], args_low[2:]
    if cmd in {"npx", "npx.cmd"} and args_low:
        rest = _skip_leading_flags(args_low, frozenset({"-p", "--package", "-c", "--call"}))
        if rest:
            return rest[0], rest[1:]
    return cmd, args_low


_KUBECTL_FLAGS_WITH_VAL = frozenset(
    {"-n", "--namespace", "--context", "--cluster", "--user", "--kubeconfig", "-s", "--server"}
)
_TERRAFORM_FLAGS_WITH_VAL = frozenset({"-chdir"})


def eval_ag_007(ctx: RuleContext) -> list[RuleMatch]:
    """AG-007: Dropping or wiping a database."""
    matches: list[RuleMatch] = []
    seg = ctx.segment
    if seg is None or not seg.tokens:
        return matches

    cmd = seg.command_name
    args_low = [t.lower() for t in seg.tokens[1:]]
    raw = seg.raw
    sql_source = f"{seg.pipe_from}\n{raw}" if seg.pipe_from else raw

    if cmd in {"dropdb", "dropdb.exe"}:
        matches.append(
            RuleMatch(
                rule_id="AG-007",
                verdict=Verdict.BLOCK,
                reason="dropdb permanently deletes a PostgreSQL database",
                alternative="Take a backup with pg_dump first and confirm the exact database name.",
                segment=raw,
            )
        )
        return matches

    if cmd in {"redis-cli", "redis-cli.exe"} and any(a in {"flushall", "flushdb"} for a in args_low):
        matches.append(
            RuleMatch(
                rule_id="AG-007",
                verdict=Verdict.BLOCK,
                reason="redis-cli FLUSHALL/FLUSHDB wipes Redis data",
                alternative="Delete only specific keys using DEL/UNLINK instead of flushing the entire database.",
                segment=raw,
            )
        )
        return matches

    if cmd in {"psql", "mysql", "mariadb", "sqlite3", "sqlcmd", "cockroach"}:
        if _SQL_DESTRUCTIVE_RE.search(sql_source):
            matches.append(
                RuleMatch(
                    rule_id="AG-007",
                    verdict=Verdict.BLOCK,
                    reason="Destructive SQL command drops or wipes database objects/data",
                    alternative="Run the statement against a local test database or take a backup first.",
                    segment=sql_source if seg.pipe_from else raw,
                )
            )
        return matches

    if cmd in {"mongo", "mongosh"} and _MONGO_DESTRUCTIVE_RE.search(sql_source):
        matches.append(
            RuleMatch(
                rule_id="AG-007",
                verdict=Verdict.BLOCK,
                reason="Destructive MongoDB command drops or wipes data",
                alternative="Filter specifically and confirm on a non-production database first.",
                segment=sql_source if seg.pipe_from else raw,
            )
        )
        return matches

    # ORM / framework reset commands
    joined = " ".join(args_low)
    if (
        (cmd in {"prisma", "npx"} and "migrate reset" in joined)
        or (cmd in {"rails", "rake", "bundle"} and any(k in joined for k in ("db:drop", "db:reset", "db:purge")))
        or (cmd in {"python", "python3", "py"} and "manage.py flush" in joined)
    ):
        matches.append(
            RuleMatch(
                rule_id="AG-007",
                verdict=Verdict.BLOCK,
                reason="Framework command resets or wipes the database",
                alternative="Back up data first and verify DATABASE_URL points to a local dev database.",
                segment=raw,
            )
        )
    return matches


def eval_ag_012(ctx: RuleContext) -> list[RuleMatch]:
    """AG-012: Publishing packages or deploying to production."""
    matches: list[RuleMatch] = []
    seg = ctx.segment
    if seg is None or not seg.tokens:
        return matches

    raw = seg.raw
    cmd, args_low = _unwrap_runner(seg.command_name, [t.lower() for t in seg.tokens[1:]])
    joined = " ".join(args_low)
    k_sub = _skip_leading_flags(args_low, _KUBECTL_FLAGS_WITH_VAL) if cmd in {"kubectl", "oc"} else args_low
    tf_sub = _skip_leading_flags(args_low, _TERRAFORM_FLAGS_WITH_VAL) if cmd in {"terraform", "tofu"} else args_low

    publish_hit = None
    if cmd in {"npm", "yarn", "pnpm"} and args_low and args_low[0] == "publish":
        publish_hit = f"{cmd} publish publishes a package to a registry"
    elif cmd in {"twine"} and args_low and args_low[0] == "upload":
        publish_hit = "twine upload publishes Python packages to PyPI"
    elif cmd in {"poetry", "flit", "cargo", "uv"} and args_low and args_low[0] == "publish":
        publish_hit = f"{cmd} publish publishes a package publicly"
    elif cmd == "gem" and args_low and args_low[0] == "push":
        publish_hit = "gem push publishes a RubyGem"
    elif cmd == "vercel" and "--prod" in args_low:
        publish_hit = "Deploying to production with Vercel (--prod)"
    elif cmd == "netlify" and "deploy" in args_low and "--prod" in args_low:
        publish_hit = "Deploying to production with Netlify (--prod)"
    elif cmd in {"fly", "flyctl"} and args_low and args_low[0] == "deploy":
        publish_hit = "Deploying application with Fly.io"
    elif cmd == "firebase" and args_low and args_low[0] == "deploy":
        publish_hit = "Deploying with Firebase"
    elif cmd == "wrangler" and args_low and args_low[0] == "deploy":
        publish_hit = "Deploying worker with Wrangler"
    elif cmd == "gh" and len(args_low) >= 2 and args_low[0] == "release" and args_low[1] == "create":
        publish_hit = "Creating a public GitHub release"
    elif cmd == "docker" and args_low and args_low[0] == "push":
        publish_hit = "Pushing a Docker image to a registry"
    elif cmd in {"terraform", "tofu"} and tf_sub and tf_sub[0] == "apply" and "-auto-approve" in args_low:
        publish_hit = "Running terraform apply -auto-approve skips confirmation"
    elif cmd in {"kubectl", "oc"} and k_sub and k_sub[0] == "apply" and any(p in joined for p in ("prod", "production")):
        publish_hit = "Applying Kubernetes manifests targeting production"

    if publish_hit:
        matches.append(
            RuleMatch(
                rule_id="AG-012",
                verdict=Verdict.ASK,
                reason=publish_hit,
                alternative="Run a dry-run (e.g. --dry-run) or deploy to a staging environment first.",
                segment=raw,
            )
        )
    return matches


def eval_ag_013(ctx: RuleContext) -> list[RuleMatch]:
    """AG-013: Destroying cloud or container resources."""
    matches: list[RuleMatch] = []
    seg = ctx.segment
    if seg is None or not seg.tokens:
        return matches

    raw = seg.raw
    cmd, args_low = _unwrap_runner(seg.command_name, [t.lower() for t in seg.tokens[1:]])
    joined = " ".join(args_low)
    k_sub = _skip_leading_flags(args_low, _KUBECTL_FLAGS_WITH_VAL) if cmd in {"kubectl", "oc"} else args_low
    tf_sub = _skip_leading_flags(args_low, _TERRAFORM_FLAGS_WITH_VAL) if cmd in {"terraform", "tofu"} else args_low

    destroy_hit = None
    if cmd in {"terraform", "tofu", "pulumi", "cdk"} and tf_sub and tf_sub[0] == "destroy":
        destroy_hit = f"{cmd} destroy removes managed cloud infrastructure"
    elif cmd in {"kubectl", "oc"} and k_sub and k_sub[0] == "delete":
        destroy_hit = f"{cmd} delete removes Kubernetes resources"
    elif cmd == "helm" and args_low and args_low[0] in {"uninstall", "delete"}:
        destroy_hit = f"helm {args_low[0]} removes a deployed Helm release"
    elif cmd == "docker":
        if "prune" in args_low:
            destroy_hit = "docker prune deletes unused containers, images, or volumes"
        elif args_low and args_low[0] in {"rm", "rmi"} and any(a in {"-f", "--force", "-vf", "-fv"} for a in args_low):
            destroy_hit = f"docker {args_low[0]} --force forcibly removes Docker resources"
    elif cmd == "aws":
        if any(k in joined for k in ("s3 rb", "terminate-instances", "delete-db-instance", "delete-stack", "delete-bucket")):
            destroy_hit = "AWS CLI command destroys cloud resources"
    elif cmd == "az" and "delete" in args_low and any(k in args_low for k in ("group", "vm", "webapp", "storage", "sql")):
        destroy_hit = "Azure CLI command deletes cloud resources"
    elif cmd == "gcloud" and "delete" in args_low:
        destroy_hit = "gcloud command deletes Google Cloud resources"

    if destroy_hit:
        matches.append(
            RuleMatch(
                rule_id="AG-013",
                verdict=Verdict.ASK,
                reason=destroy_hit,
                alternative="Inspect what would be removed with a dry-run/plan command before destroying resources.",
                segment=raw,
            )
        )
    return matches


RULES_DATA_INFRA: tuple[Rule, ...] = (
    Rule(
        rule_id="AG-007",
        title="Dropping or wiping a database",
        default_verdict=Verdict.BLOCK,
        evaluate_action=eval_ag_007,
    ),
    Rule(
        rule_id="AG-012",
        title="Publishing packages or deploying to production",
        default_verdict=Verdict.ASK,
        evaluate_action=eval_ag_012,
    ),
    Rule(
        rule_id="AG-013",
        title="Destroying cloud or container resources",
        default_verdict=Verdict.ASK,
        evaluate_action=eval_ag_013,
    ),
)
