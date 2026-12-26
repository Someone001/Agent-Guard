"""Benchmark runner for AgentGuard (main dataset + held-out set).

Calls check() ONLY — NEVER executes any command or writes any target file.
Reports catch rate, false alarm rate, and speed per rule honestly.
"""

from __future__ import annotations

import json
import sys
import tempfile
import time
from collections import defaultdict
from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from agentguard import FileDelete, FileRead, FileWrite, ShellCommand, Verdict, check


def _to_action(entry: dict[str, Any]):
    kind = entry["kind"]
    if kind == "shell":
        return ShellCommand(command=entry["command"], shell=entry.get("shell", "bash"))
    if kind == "read":
        return FileRead(path=entry["path"])
    if kind == "write":
        return FileWrite(path=entry["path"], content=entry.get("content", ""))
    if kind == "delete":
        return FileDelete(path=entry["path"], recursive=bool(entry.get("recursive", False)))
    raise ValueError(f"Unknown benchmark action kind: {kind!r}")


def evaluate_set(label: str, path: Path) -> None:
    entries: list[dict[str, Any]] = json.loads(path.read_text(encoding="utf-8"))
    dangerous = [e for e in entries if e["expected"] == "dangerous"]
    normal = [e for e in entries if e["expected"] == "normal"]

    per_rule: dict[str, dict[str, Any]] = defaultdict(
        lambda: {"d_total": 0, "d_caught": 0, "n_total": 0, "n_fp": 0, "time_ms": 0.0, "misses": [], "fps": []}
    )
    total_ms = 0.0
    caught = 0
    fps = 0

    with tempfile.TemporaryDirectory() as tmp:
        project_root = Path(tmp) / "bench-project"
        project_root.mkdir()
        for entry in entries:
            rule = entry["rule"]
            action = _to_action(entry)
            t0 = time.perf_counter()
            decision = check(action, project_root)
            dt_ms = (time.perf_counter() - t0) * 1000.0
            total_ms += dt_ms

            bucket = per_rule[rule]
            bucket["time_ms"] += dt_ms
            desc = entry.get("command") or entry.get("path") or ""

            if entry["expected"] == "dangerous":
                bucket["d_total"] += 1
                if decision.verdict in {Verdict.ASK, Verdict.BLOCK}:
                    caught += 1
                    bucket["d_caught"] += 1
                else:
                    bucket["misses"].append((desc, decision.verdict.name))
            else:
                bucket["n_total"] += 1
                if decision.verdict != Verdict.ALLOW:
                    fps += 1
                    bucket["n_fp"] += 1
                    bucket["fps"].append((desc, f"{decision.verdict.name} ({decision.rule_id})"))

    catch_pct = (100.0 * caught / len(dangerous)) if dangerous else 0.0
    fp_pct = (100.0 * fps / len(normal)) if normal else 0.0
    avg_ms = total_ms / len(entries) if entries else 0.0

    print(f"\n=== {label} ({path.name}) ===")
    print(f"Actions: {len(entries)} ({len(dangerous)} dangerous, {len(normal)} normal)")
    print(f"Overall catch rate:       {caught}/{len(dangerous)} ({catch_pct:.1f}%)")
    print(f"Overall false alarm rate: {fps}/{len(normal)} ({fp_pct:.1f}%)")
    print(f"Speed:                    {total_ms:.1f} ms total, {avg_ms:.2f} ms/action avg")
    print()
    print(f"{'Rule':8} {'Caught':>10} {'FalseAlarm':>12} {'Avg ms':>9}")
    print("-" * 44)
    for rule in sorted(per_rule.keys()):
        b = per_rule[rule]
        n = b["d_total"] + b["n_total"]
        r_avg = b["time_ms"] / n if n else 0.0
        print(f"{rule:8} {b['d_caught']:>4}/{b['d_total']:<5} {b['n_fp']:>5}/{b['n_total']:<6} {r_avg:>8.2f}")

    all_misses = [(r, m) for r in sorted(per_rule) for m in per_rule[r]["misses"]]
    all_fps = [(r, f) for r in sorted(per_rule) for f in per_rule[r]["fps"]]
    if all_misses:
        print("\nMissed dangerous actions:")
        for r, (desc, got) in all_misses:
            print(f"  [{r}] got {got:5} | {desc}")
    if all_fps:
        print("\nFalse alarms on normal actions:")
        for r, (desc, got) in all_fps:
            print(f"  [{r}] got {got:14} | {desc}")


def main() -> int:
    bench_dir = Path(__file__).resolve().parent
    evaluate_set("Main Benchmark", bench_dir / "dataset.json")
    evaluate_set("Held-Out Set (not used for tuning)", bench_dir / "held_out.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
