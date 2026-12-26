"""Rule registry for AgentGuard."""

from __future__ import annotations

from agentguard.rules.base import Rule
from agentguard.rules.data_infra import RULES_DATA_INFRA
from agentguard.rules.filesystem import RULES_FILESYSTEM
from agentguard.rules.inline import RULES_INLINE
from agentguard.rules.network import RULES_NETWORK
from agentguard.rules.packages import RULES_PACKAGES
from agentguard.rules.secrets import RULES_SECRETS
from agentguard.rules.self_protect import RULES_SELF_PROTECT
from agentguard.rules.system import RULES_SYSTEM
from agentguard.rules.vcs_ci import RULES_VCS

ALL_RULES: tuple[Rule, ...] = (
    *RULES_FILESYSTEM,
    *RULES_NETWORK,
    *RULES_VCS,
    *RULES_DATA_INFRA,
    *RULES_PACKAGES,
    *RULES_SYSTEM,
    *RULES_SELF_PROTECT,
    *RULES_SECRETS,
    *RULES_INLINE,
)

RULES_BY_ID: dict[str, Rule] = {rule.rule_id: rule for rule in ALL_RULES}
