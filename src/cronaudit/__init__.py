"""cronaudit: Zero-dependency schedule auditor and DST/collision simulator."""

from __future__ import annotations

from .cli import __version__, main
from .cron_expr import describe_cron, has_impossible_calendar_date, min_interval_minutes, parse_cron
from .diff import diff_reports
from .exceptions import CronAuditError, CronParseError, ScheduleValidationError
from .formatters import (
    format_diff_json,
    format_diff_markdown,
    format_diff_text,
    format_report_json,
    format_report_markdown,
    format_report_sarif,
    format_report_text,
)
from .models import (
    AuditReport,
    CollisionBucket,
    CronExpression,
    DiffReport,
    DSTAnomaly,
    Finding,
    ScheduleJob,
    Severity,
    SourceFormat,
)
from .parsers import (
    discover_jobs,
    parse_crontab_text,
    parse_file,
    parse_github_actions_text,
    parse_kubernetes_cronjobs_text,
    parse_systemd_timer_text,
    systemd_oncalendar_to_cron,
)
from .rules import RULE_CATALOG, audit_jobs, audit_paths
from .simulator import (
    detect_dst_anomalies,
    find_dst_transitions,
    next_occurrences_utc,
    simulate_timeline,
)

__all__ = [
    "AuditReport",
    "CollisionBucket",
    "CronAuditError",
    "CronExpression",
    "CronParseError",
    "DSTAnomaly",
    "DiffReport",
    "Finding",
    "RULE_CATALOG",
    "ScheduleJob",
    "ScheduleValidationError",
    "Severity",
    "SourceFormat",
    "__version__",
    "audit_jobs",
    "audit_paths",
    "describe_cron",
    "detect_dst_anomalies",
    "diff_reports",
    "discover_jobs",
    "find_dst_transitions",
    "format_diff_json",
    "format_diff_markdown",
    "format_diff_text",
    "format_report_json",
    "format_report_markdown",
    "format_report_sarif",
    "format_report_text",
    "has_impossible_calendar_date",
    "main",
    "min_interval_minutes",
    "next_occurrences_utc",
    "parse_cron",
    "parse_crontab_text",
    "parse_file",
    "parse_github_actions_text",
    "parse_kubernetes_cronjobs_text",
    "parse_systemd_timer_text",
    "simulate_timeline",
    "systemd_oncalendar_to_cron",
]
