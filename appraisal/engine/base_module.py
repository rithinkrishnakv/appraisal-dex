"""
Base class for every Appraisal: DEX skill module.
Each module is a skill — with a type, a name, and a run() method.
"""

from abc import ABC, abstractmethod
from typing import List
from appraisal.models import Finding, Rank, SkillType
from appraisal.engine.loader import AnalysisContext

# Rank ceiling for findings whose ONLY evidence is that a name/pattern
# exists in the DEX string pool — no class/method usage or data flow was
# traced. Matches the cap TaintStringPoolModule already used for its
# co-presence findings: presence is an observation, not a vulnerability.
UNVERIFIED_RANK_CAP = Rank.B


class BaseModule(ABC):
    """Every skill module inherits from this."""

    SKILL_NAME: str       = "Unnamed Skill"
    SKILL_TYPE: SkillType = SkillType.PASSIVE
    DESCRIPTION: str      = ""

    def __init__(self):
        self._findings: List[Finding] = []

    @abstractmethod
    def run(self, ctx: AnalysisContext) -> List[Finding]:
        """Execute the skill. Return a list of findings."""
        ...

    def _add(self, finding: Finding):
        self._findings.append(finding)

    def _add_unverified(self, finding: Finding):
        """
        Add a finding whose evidence is string-pool presence only.

        The rank is capped at UNVERIFIED_RANK_CAP and the finding is
        labelled as unverified in its title, evidence, and tags, so a
        name-only match (e.g. a type descriptor in the string pool) can
        never be reported as a critical vulnerability.
        """
        if finding.rank.base_score > UNVERIFIED_RANK_CAP.base_score:
            finding._rank = UNVERIFIED_RANK_CAP
        if not finding.title.startswith("[UNVERIFIED"):
            finding.title = "[UNVERIFIED — string presence only] " + finding.title
        finding.evidence.append(
            "Evidence is string-pool presence only — no code reference traced; "
            "manual verification required."
        )
        if "unverified-string-presence" not in finding.tags:
            finding.tags.append("unverified-string-presence")
        self._add(finding)

    @property
    def findings(self) -> List[Finding]:
        return self._findings

    def __repr__(self):
        return f"[{self.SKILL_TYPE.value}] {self.SKILL_NAME}"
