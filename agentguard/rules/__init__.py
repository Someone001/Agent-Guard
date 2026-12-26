"""Rule registry for AgentGuard."""

from __future__ import annotations

from agentguard.rules.base import Rule
from agentguard.rules.filesystem import RULES_FILESYSTEM
from agentguard.rules.inline import RULES_INLINE
from agentguard.rules.network import RULES_NETWORK
from agentguard.rules.vcs_ci import RULES_VCS

ALL_RULES: tuple[Rule, ...] = (
    *RULES_FILESYSTEM,
    *RULES_NETWORK,
    *RULES_VCS,
    *RULES_INLINE,
)

RULES_BY_ID: dict[str, Rule] = {rule.rule_id: rule for rule in ALL_RULES}
