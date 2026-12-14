"""Data models for cron expressions, parsed schedule jobs, findings, and reports."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Finding severity level."""

    ERROR = "error"
    WARNING = "warning"
    INFO = "info"

    @property
    def rank(self) -> int:
        return {Severity.INFO: 1, Severity.WARNING: 2, Severity.ERROR: 3}[self]


class SourceFormat(str, Enum):
    """Supported schedule configuration formats."""

    CRONTAB = "crontab"
    KUBERNETES = "kubernetes"
    SYSTEMD = "systemd"
    GITHUB_ACTIONS = "github_actions"
    INLINE = "inline"


@dataclass(frozen=True)
class CronExpression:
    """Parsed 5-field POSIX/Vixie cron expression (or @reboot marker)."""

    raw: str
    minutes: frozenset[int]
    hours: frozenset[int]
    days_of_month: frozenset[int]
    months: frozenset[int]
    days_of_week: frozenset[int]  # 0=Sunday .. 6=Saturday
    dom_restricted: bool
    dow_restricted: bool
    is_reboot: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "raw": self.raw,
            "is_reboot": self.is_reboot,
            "minutes": sorted(self.minutes),
            "hours": sorted(self.hours),
            "days_of_month": sorted(self.days_of_month),
            "months": sorted(self.months),
            "days_of_week": sorted(self.days_of_week),
            "dom_restricted": self.dom_restricted,
            "dow_restricted": self.dow_restricted,
        }


@dataclass(frozen=True)
class ScheduleJob:
    """Normalized representation of a scheduled job across any supported format."""

    name: str
    schedule: str
    source_format: SourceFormat
    source_path: str
    line_number: int = 1
    timezone: str | None = None
    explicit_timezone: bool = False
    command: str = ""
    has_overlap_guard: bool = False
    concurrency_policy: str | None = None
    starting_deadline_seconds: int | None = None
    randomized_delay_seconds: int | None = None
    persistent: bool | None = None
    suspended: bool = False
    discards_output: bool = False
    has_timeout: bool = False
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def job_id(self) -> str:
        return f"{self.source_path}:{self.line_number}:{self.name}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "job_id": self.job_id,
            "name": self.name,
            "schedule": self.schedule,
            "source_format": self.source_format.value,
            "source_path": self.source_path,
            "line_number": self.line_number,
            "timezone": self.timezone,
            "explicit_timezone": self.explicit_timezone,
            "command": self.command,
            "has_overlap_guard": self.has_overlap_guard,
            "concurrency_policy": self.concurrency_policy,
            "starting_deadline_seconds": self.starting_deadline_seconds,
            "randomized_delay_seconds": self.randomized_delay_seconds,
            "persistent": self.persistent,
            "suspended": self.suspended,
            "discards_output": self.discards_output,
            "has_timeout": self.has_timeout,
        }


@dataclass(frozen=True)
class DSTAnomaly:
    """A single DST transition anomaly (spring-forward skip or fall-back double-run)."""

    kind: str  # "spring_forward_skip" | "fall_back_double"
    timezone: str
    local_wall_time: str
    utc_occurrences: tuple[str, ...]
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "timezone": self.timezone,
            "local_wall_time": self.local_wall_time,
            "utc_occurrences": list(self.utc_occurrences),
            "detail": self.detail,
        }


@dataclass(frozen=True)
class CollisionBucket:
    """A UTC minute where multiple jobs fire simultaneously."""

    utc_timestamp: str
    job_names: tuple[str, ...]
    source_paths: tuple[str, ...]

    @property
    def count(self) -> int:
        return len(self.job_names)

    def to_dict(self) -> dict[str, Any]:
        return {
            "utc_timestamp": self.utc_timestamp,
            "count": self.count,
            "job_names": list(self.job_names),
            "source_paths": list(self.source_paths),
        }


@dataclass(frozen=True)
class Finding:
    """An individual lint or simulation finding."""

    rule_id: str
    severity: Severity
    message: str
    job_name: str
    source_path: str
    line_number: int = 1
    hint: str = ""
    details: dict[str, Any] = field(default_factory=dict)

    @property
    def fingerprint(self) -> tuple[str, str, str, str]:
        return (self.rule_id, self.severity.value, self.source_path, self.job_name)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "message": self.message,
            "job_name": self.job_name,
            "source_path": self.source_path,
            "line_number": self.line_number,
            "hint": self.hint,
            "details": self.details,
        }


@dataclass(frozen=True)
class AuditReport:
    """Complete output of auditing one or more schedule jobs."""

    jobs: tuple[ScheduleJob, ...]
    findings: tuple[Finding, ...]
    collisions: tuple[CollisionBucket, ...]
    default_timezone: str
    simulation_year: int
    window_hours: int
    herd_threshold: int

    @property
    def error_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.ERROR)

    @property
    def warning_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.WARNING)

    @property
    def info_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.INFO)

    @property
    def peak_concurrency(self) -> int:
        if not self.collisions:
            return 0
        return max(bucket.count for bucket in self.collisions)

    def has_failures(self, fail_on: Severity | None) -> bool:
        if fail_on is None:
            return False
        return any(f.severity.rank >= fail_on.rank for f in self.findings)

    def to_dict(self) -> dict[str, Any]:
        return {
            "summary": {
                "jobs_audited": len(self.jobs),
                "total_findings": len(self.findings),
                "errors": self.error_count,
                "warnings": self.warning_count,
                "infos": self.info_count,
                "collision_buckets": len(self.collisions),
                "peak_concurrency": self.peak_concurrency,
                "default_timezone": self.default_timezone,
                "simulation_year": self.simulation_year,
                "window_hours": self.window_hours,
                "herd_threshold": self.herd_threshold,
            },
            "jobs": [job.to_dict() for job in self.jobs],
            "findings": [finding.to_dict() for finding in self.findings],
            "collisions": [bucket.to_dict() for bucket in self.collisions],
        }


@dataclass(frozen=True)
class DiffReport:
    """Comparison between two AuditReport instances (before vs after)."""

    added_jobs: tuple[str, ...]
    removed_jobs: tuple[str, ...]
    added_findings: tuple[Finding, ...]
    resolved_findings: tuple[Finding, ...]
    peak_concurrency_before: int
    peak_concurrency_after: int
    errors_delta: int
    warnings_delta: int

    @property
    def peak_concurrency_delta(self) -> int:
        return self.peak_concurrency_after - self.peak_concurrency_before

    def to_dict(self) -> dict[str, Any]:
        return {
            "summary": {
                "added_jobs": len(self.added_jobs),
                "removed_jobs": len(self.removed_jobs),
                "added_findings": len(self.added_findings),
                "resolved_findings": len(self.resolved_findings),
                "peak_concurrency_before": self.peak_concurrency_before,
                "peak_concurrency_after": self.peak_concurrency_after,
                "peak_concurrency_delta": self.peak_concurrency_delta,
                "errors_delta": self.errors_delta,
                "warnings_delta": self.warnings_delta,
            },
            "added_jobs": list(self.added_jobs),
            "removed_jobs": list(self.removed_jobs),
            "added_findings": [f.to_dict() for f in self.added_findings],
            "resolved_findings": [f.to_dict() for f in self.resolved_findings],
        }
