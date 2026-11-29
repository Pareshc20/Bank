"""Mapping of master controls to cloud checks and manual evidence."""
from __future__ import annotations

from dataclasses import dataclass, field

REGIONS = ("all", "india", "non-india", "global")
COVERAGE = ("full", "partial", "none")

# Placeholder until Task 5 replaces this with bccm.aws.collectors.COLLECTORS.
COLLECTORS = (
    "org-region-guardrail",
    "trail-bucket-retention",
    "securityhub-findings",
    "config-recorder-status",
    "macie-status",
)


@dataclass(frozen=True)
class Mapping:
    control_id: str
    cloud: str
    custodian_policies: tuple[str, ...]
    collectors: tuple[str, ...]
    regions: str
    manual_evidence: tuple[str, ...]
    coverage: str
    note: str
    path: str
    policy_regions: dict[str, str] = field(default_factory=dict)

    def regions_for_policy(self, name: str) -> str:
        return self.policy_regions.get(name, self.regions)
