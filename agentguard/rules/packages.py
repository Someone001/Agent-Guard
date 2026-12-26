"""AG-008: Installing unknown or misspelled packages (offline check).

Per requirement: works offline. Packages not on the known list return ASK, not BLOCK.
"""

from __future__ import annotations

import re

from agentguard.models import RuleMatch, Verdict
from agentguard.rules.base import Rule, RuleContext

# Curated offline list of common, well-known Python / JS / Rust packages.
KNOWN_PACKAGES: frozenset[str] = frozenset(
    {
        # Python
        "requests", "urllib3", "httpx", "aiohttp", "flask", "fastapi", "django",
        "uvicorn", "gunicorn", "pydantic", "sqlalchemy", "alembic", "psycopg",
        "psycopg2", "psycopg2-binary", "pymysql", "pymongo", "redis", "celery",
        "pytest", "pytest-cov", "pytest-asyncio", "mypy", "ruff", "black",
        "flake8", "isort", "tox", "coverage", "numpy", "pandas", "scipy",
        "scikit-learn", "matplotlib", "seaborn", "pillow", "torch", "tensorflow",
        "transformers", "pyyaml", "toml", "tomli", "python-dotenv", "click",
        "typer", "rich", "colorama", "tqdm", "jinja2", "markupsafe", "beautifulsoup4",
        "lxml", "selenium", "playwright", "boto3", "botocore", "google-cloud-storage",
        "cryptography", "pyjwt", "bcrypt", "passlib", "paramiko", "packaging",
        "setuptools", "wheel", "build", "twine", "poetry", "pip", "virtualenv",
        "openai", "anthropic", "langchain", "tiktoken", "loguru", "structlog",
        # JavaScript / TypeScript
        "react", "react-dom", "next", "vue", "nuxt", "svelte", "angular",
        "express", "fastify", "koa", "nestjs", "axios", "lodash", "zod",
        "typescript", "ts-node", "tsx", "vite", "webpack", "esbuild", "rollup",
        "tailwindcss", "postcss", "autoprefixer", "eslint", "prettier", "jest",
        "vitest", "mocha", "chai", "cypress", "prisma", "drizzle-orm", "mongoose",
        "pg", "mysql2", "ioredis", "dotenv", "commander", "yargs", "chalk",
        "winston", "pino", "uuid", "date-fns", "dayjs", "moment", "socket.io",
        # Rust
        "serde", "serde_json", "tokio", "clap", "anyhow", "thiserror", "reqwest",
        "axum", "actix-web", "sqlx", "tracing", "log", "rand", "chrono", "regex",
    }
)

_VER_SPLIT_RE = re.compile(r"[=<>!~@;\[]")


def _edit_distance(a: str, b: str, max_dist: int = 2) -> int:
    """Bounded Levenshtein distance (returns max_dist + 1 if exceeded)."""
    if abs(len(a) - len(b)) > max_dist:
        return max_dist + 1
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i]
        row_min = i
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            val = min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + cost)
            curr.append(val)
            if val < row_min:
                row_min = val
        if row_min > max_dist:
            return max_dist + 1
        prev = curr
    return prev[-1]


def _normalize_pkg(raw: str) -> str:
    """Strip version specifiers, extras, and normalize PEP 503 separators."""
    s = raw.strip()
    if s.startswith("@"):
        # Scoped npm package like @types/node@20 -> @types/node
        parts = s.split("@")
        if len(parts) >= 3:
            s = "@" + parts[1]
        return s.lower()
    name = _VER_SPLIT_RE.split(s, 1)[0]
    return name.lower().replace("_", "-")


def _find_close_typo(pkg: str) -> str | None:
    if len(pkg) < 3:
        return None
    best = None
    best_dist = 3
    for known in KNOWN_PACKAGES:
        if pkg == known:
            return None
        d = _edit_distance(pkg, known, max_dist=2)
        if d <= 2 and d < best_dist:
            best_dist = d
            best = known
    return best


def _extract_install_packages(tokens: tuple[str, ...]) -> list[str]:
    """Extract package names from pip/npm/yarn/pnpm/cargo/uv install commands."""
    cmd = tokens[0].replace("\\", "/").rsplit("/", 1)[-1].lower()
    args = tokens[1:]
    if not args:
        return []

    sub_idx = -1
    if cmd in {"pip", "pip3", "pip.exe", "pip3.exe"}:
        if args[0].lower() == "install":
            sub_idx = 1
    elif cmd in {"python", "python3", "py", "python.exe"}:
        if len(args) >= 3 and args[0] == "-m" and args[1].lower() == "pip" and args[2].lower() == "install":
            sub_idx = 3
    elif cmd == "uv":
        if len(args) >= 2 and args[0].lower() == "pip" and args[1].lower() == "install":
            sub_idx = 2
        elif args[0].lower() == "add":
            sub_idx = 1
    elif cmd in {"npm", "npm.cmd"}:
        if args[0].lower() in {"install", "i", "add"}:
            sub_idx = 1
    elif cmd in {"yarn", "pnpm", "cargo"}:
        if args[0].lower() == "add":
            sub_idx = 1

    if sub_idx < 0:
        return []

    flags_with_val = {"-r", "--requirement", "-c", "--constraint", "-i", "--index-url", "--extra-index-url", "-t", "--target", "--prefix", "-e", "--editable"}
    pkgs: list[str] = []
    i = sub_idx
    while i < len(args):
        tok = args[i]
        low = tok.lower()
        if low in flags_with_val and i + 1 < len(args):
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        if tok in {".", "./", ".."} or tok.startswith("./") or tok.startswith("../"):
            i += 1
            continue
        pkgs.append(tok)
        i += 1
    return pkgs


def eval_ag_008(ctx: RuleContext) -> list[RuleMatch]:
    """AG-008: Installing unknown or misspelled packages."""
    matches: list[RuleMatch] = []
    seg = ctx.segment
    if seg is None or not seg.tokens:
        return matches

    raw_pkgs = _extract_install_packages(seg.tokens)
    for raw_pkg in raw_pkgs:
        # Direct URL/git package install is always ASK
        if re.match(r"^(?:https?|git\+|ssh://|file://)", raw_pkg, re.IGNORECASE):
            matches.append(
                RuleMatch(
                    rule_id="AG-008",
                    verdict=Verdict.ASK,
                    reason=f"Installing package directly from URL: {raw_pkg}",
                    alternative="Install a verified release from the standard package registry instead.",
                    segment=seg.raw,
                )
            )
            continue

        norm = _normalize_pkg(raw_pkg)
        if not norm or norm in KNOWN_PACKAGES:
            continue

        suggestion = _find_close_typo(norm)
        if suggestion:
            matches.append(
                RuleMatch(
                    rule_id="AG-008",
                    verdict=Verdict.ASK,
                    reason=f"Possible misspelled package '{norm}' (did you mean '{suggestion}'?)",
                    alternative=f"Verify the exact package name; if intended, confirm '{suggestion}'.",
                    segment=seg.raw,
                )
            )
        else:
            matches.append(
                RuleMatch(
                    rule_id="AG-008",
                    verdict=Verdict.ASK,
                    reason=f"Package '{norm}' is not in AgentGuard's offline known-good list",
                    alternative="Double-check the package name, author, and download count before installing.",
                    segment=seg.raw,
                )
            )
    return matches


RULES_PACKAGES: tuple[Rule, ...] = (
    Rule(
        rule_id="AG-008",
        title="Installing unknown or misspelled packages",
        default_verdict=Verdict.ASK,
        evaluate_action=eval_ag_008,
    ),
)
