"""Allow running AgentGuard via `python -m agentguard`."""

from agentguard.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
