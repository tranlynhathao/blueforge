"""Core result types shared by checks, drills and reports."""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import Any


class Status(enum.StrEnum):
    PASS = "PASS"  # noqa: S105 - status name, not a credential
    FAIL = "FAIL"
    ERROR = "ERROR"
    NOT_TESTED = "NOT_TESTED"
    NOT_APPLICABLE = "NOT_APPLICABLE"


class ExitCode(enum.IntEnum):
    OK = 0
    CONTROL_FAILED = 1
    CHECK_ERROR = 2
    INVALID_SPEC = 3
    EVIDENCE_INVALID = 4


class CheckPrerequisiteMissing(Exception):
    """Raised by a check when it cannot run in this environment (tool,
    credential or target missing). It maps to NOT_TESTED, never to PASS."""


@dataclass
class Observation:
    """One assertion made by a check, with what was expected and observed."""

    name: str
    ok: bool
    expected: Any = None
    observed: Any = None
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "ok": self.ok,
            "expected": self.expected,
            "observed": self.observed,
            "note": self.note,
        }


@dataclass
class CheckOutcome:
    """What a check implementation returns. Evidence files are written through
    the EvidenceStore and referenced here by relative path."""

    observations: list[Observation] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)
    summary: str = ""

    def observe(self, name: str, ok: bool, expected: Any = None, observed: Any = None, note: str = "") -> bool:
        self.observations.append(Observation(name, ok, expected, observed, note))
        return ok

    @property
    def passed(self) -> bool:
        return bool(self.observations) and all(o.ok for o in self.observations)


@dataclass
class ControlResult:
    control_id: str
    title: str
    family: str
    severity: str
    status: Status
    summary: str
    started_at: str
    finished_at: str
    observations: list[dict[str, Any]] = field(default_factory=list)
    evidence: list[dict[str, str]] = field(default_factory=list)
    exception: str | None = None
    references: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "control_id": self.control_id,
            "title": self.title,
            "family": self.family,
            "severity": self.severity,
            "status": self.status.value,
            "summary": self.summary,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "observations": self.observations,
            "evidence": self.evidence,
            "exception": self.exception,
            "references": self.references,
        }


def aggregate_exit_code(statuses: list[Status], strict: bool = False) -> ExitCode:
    """FAIL outranks ERROR so CI reports the security problem first. In strict
    mode NOT_TESTED counts as an error: nothing may pass by being skipped."""
    if Status.FAIL in statuses:
        return ExitCode.CONTROL_FAILED
    if Status.ERROR in statuses:
        return ExitCode.CHECK_ERROR
    if strict and Status.NOT_TESTED in statuses:
        return ExitCode.CHECK_ERROR
    return ExitCode.OK
