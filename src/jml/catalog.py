"""Role catalog shared by lifecycle reconciliation and access certification.

Terraform group rules own the department groups. This catalog owns the direct
app-role groups the service is allowed to add and remove. Keep the rule group
list aligned with ``terraform/group_rules.tf``.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class RuleGroup:
    name: str
    department: str | None
    user_type: str | None


@dataclass(frozen=True)
class RoleCatalog:
    managed_group_names: frozenset[str]
    privileged_group_names: frozenset[str]
    roles: dict[str, tuple[str, ...]]
    rule_groups: tuple[RuleGroup, ...]

    def groups_for_title(self, title: str) -> tuple[str, ...] | None:
        if title not in self.roles:
            return None
        return self.roles[title]

    def expected_rule_groups(self, department: str, user_type: str) -> frozenset[str]:
        profile = {"department": department, "userType": user_type}
        return frozenset(rule.name for rule in self.rule_groups if rule_matches(rule, profile))


def rule_matches(rule: RuleGroup, profile: dict) -> bool:
    if rule.department is not None and profile.get("department") != rule.department:
        return False
    if rule.user_type is not None and profile.get("userType") != rule.user_type:
        return False
    return True


def load_catalog(path: str | Path) -> RoleCatalog:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    managed = frozenset(raw["managedGroupNames"])
    privileged = frozenset(raw["privilegedGroupNames"])
    if not privileged <= managed:
        raise ValueError("privileged groups must also be managed groups")
    roles: dict[str, tuple[str, ...]] = {}
    for title, groups in raw["roles"].items():
        names = tuple(groups)
        unknown = set(names) - managed
        if unknown:
            raise ValueError(f"{title} references unmanaged groups: {sorted(unknown)}")
        roles[title] = names
    rules = tuple(
        RuleGroup(
            name=item["name"],
            department=item.get("department"),
            user_type=item.get("userType"),
        )
        for item in raw["ruleGroups"]
    )
    return RoleCatalog(
        managed_group_names=managed,
        privileged_group_names=privileged,
        roles=roles,
        rule_groups=rules,
    )
