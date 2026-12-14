"""Deterministic schedule rule engine (CA001-CA012) and fleet audit runner."""

from __future__ import annotations

from collections.abc import Iterable
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .cron_expr import has_impossible_calendar_date, min_interval_minutes, parse_cron
from .exceptions import CronParseError, ScheduleValidationError, require_positive_int
from .models import AuditReport, Finding, ScheduleJob, Severity, SourceFormat
from .parsers import discover_jobs
from .simulator import (
    detect_dst_anomalies,
    get_zoneinfo,
    simulate_timeline,
    timezone_observes_dst,
)

RULE_CATALOG: dict[str, tuple[Severity, str]] = {
    "CA001": (Severity.ERROR, "Invalid or impossible calendar schedule"),
    "CA002": (Severity.ERROR, "DST spring-forward skipped execution"),
    "CA003": (Severity.WARNING, "DST fall-back duplicate execution"),
    "CA004": (Severity.WARNING, "POSIX day-of-month OR day-of-week trap"),
    "CA005": (Severity.WARNING, "High-frequency job missing overlap guard"),
    "CA006": (Severity.WARNING, "Thundering herd collision across fleet"),
    "CA007": (Severity.INFO, "Midnight (00:00) pile-up without jitter"),
    "CA008": (Severity.WARNING, "Kubernetes CronJob missing concurrencyPolicy or deadline"),
    "CA009": (Severity.WARNING, "GitHub Actions schedule throttled (<5m) or peak 00:00 UTC"),
    "CA010": (Severity.INFO, "systemd timer missing RandomizedDelaySec or Persistent=true"),
    "CA011": (Severity.INFO, "Implicit local timezone in DST-observing environment"),
    "CA012": (Severity.INFO, "Crontab discards all stdout/stderr silently"),
}


def audit_jobs(
    jobs: Iterable[ScheduleJob],
    *,
    default_tz: str = "UTC",
    year: int = 2026,
    window_hours: int = 24,
    herd_threshold: int = 3,
    ignore_rules: Iterable[str] = (),
    simulation_start_utc: datetime | None = None,
) -> AuditReport:
    """Audit a collection of ScheduleJob objects and simulate fleet collisions."""
    require_positive_int(year, "year", min_value=1970, max_value=2100)
    require_positive_int(window_hours, "window_hours", min_value=1, max_value=24 * 366)
    require_positive_int(herd_threshold, "herd_threshold", min_value=2)
    get_zoneinfo(default_tz)

    ignored = {r.strip().upper() for r in ignore_rules if r.strip()}
    job_list = list(jobs)
    findings: list[Finding] = []
    valid_jobs: list[ScheduleJob] = []
    default_tz_has_dst = timezone_observes_dst(default_tz, year)

    def _emit(finding: Finding) -> None:
        if finding.rule_id not in ignored:
            findings.append(finding)

    for job in job_list:
        if job.suspended:
            continue

        try:
            expr = parse_cron(job.schedule)
        except CronParseError as exc:
            _emit(
                Finding(
                    rule_id="CA001",
                    severity=Severity.ERROR,
                    message=f"Invalid cron expression {job.schedule!r}: {exc}",
                    job_name=job.name,
                    source_path=job.source_path,
                    line_number=job.line_number,
                    hint="Fix the 5-field cron syntax (minute hour dom month dow) or standard @macro.",
                )
            )
            continue

        # Validate per-job timezone before simulation
        effective_tz = job.timezone or default_tz
        try:
            get_zoneinfo(effective_tz)
        except ScheduleValidationError as exc:
            _emit(
                Finding(
                    rule_id="CA001",
                    severity=Severity.ERROR,
                    message=f"Invalid timezone {effective_tz!r} on job {job.name!r}: {exc}",
                    job_name=job.name,
                    source_path=job.source_path,
                    line_number=job.line_number,
                    hint="Use a valid IANA timezone identifier such as UTC or America/New_York.",
                )
            )
            continue

        valid_jobs.append(job)

        # CA001: Impossible calendar date (e.g. Feb 30, Apr 31)
        if has_impossible_calendar_date(expr):
            _emit(
                Finding(
                    rule_id="CA001",
                    severity=Severity.ERROR,
                    message=(
                        f"Impossible calendar date in {job.schedule!r}: "
                        "selected day-of-month never occurs in the selected month(s)."
                    ),
                    job_name=job.name,
                    source_path=job.source_path,
                    line_number=job.line_number,
                    hint="Use a valid day-of-month for the target month(s) (e.g., 28 for February).",
                )
            )

        if expr.is_reboot:
            continue

        # CA004: POSIX DOM + DOW OR trap
        if expr.dom_restricted and expr.dow_restricted:
            _emit(
                Finding(
                    rule_id="CA004",
                    severity=Severity.WARNING,
                    message=(
                        f"Both day-of-month and day-of-week are restricted in {job.schedule!r}; "
                        "POSIX/Vixie cron runs when EITHER matches (OR, not AND)."
                    ),
                    job_name=job.name,
                    source_path=job.source_path,
                    line_number=job.line_number,
                    hint="Restrict only one of DOM/DOW and check the other condition inside the job script.",
                )
            )

        # Check CA011 (implicit DST timezone)
        if (
            not job.explicit_timezone
            and default_tz_has_dst
            and job.source_format
            in (
                SourceFormat.CRONTAB,
                SourceFormat.KUBERNETES,
                SourceFormat.SYSTEMD,
            )
        ):
            _emit(
                Finding(
                    rule_id="CA011",
                    severity=Severity.INFO,
                    message=(
                        f"No explicit timezone set; inherits {default_tz} which observes DST in {year}."
                    ),
                    job_name=job.name,
                    source_path=job.source_path,
                    line_number=job.line_number,
                    hint=(
                        "Declare CRON_TZ=UTC (crontab), spec.timeZone: UTC (Kubernetes), "
                        "or trailing UTC in OnCalendar= (systemd)."
                    ),
                )
            )

        # CA002 & CA003: Exact IANA zoneinfo DST transition simulation
        anomalies = detect_dst_anomalies(expr, effective_tz, year)
        skips = [a for a in anomalies if a.kind == "spring_forward_skip"]
        doubles = [a for a in anomalies if a.kind == "fall_back_double"]

        if skips:
            sample = ", ".join(a.local_wall_time for a in skips[:3])
            suffix = f" (+{len(skips) - 3} more)" if len(skips) > 3 else ""
            _emit(
                Finding(
                    rule_id="CA002",
                    severity=Severity.ERROR,
                    message=(
                        f"DST spring-forward skips {len(skips)} run(s) in {effective_tz} "
                        f"({year}): {sample}{suffix}."
                    ),
                    job_name=job.name,
                    source_path=job.source_path,
                    line_number=job.line_number,
                    hint="Schedule in UTC or move the run outside the 01:00-03:59 local DST window.",
                    details={"anomalies": [a.to_dict() for a in skips[:5]]},
                )
            )

        if doubles:
            sample = ", ".join(a.local_wall_time for a in doubles[:3])
            suffix = f" (+{len(doubles) - 3} more)" if len(doubles) > 3 else ""
            _emit(
                Finding(
                    rule_id="CA003",
                    severity=Severity.WARNING,
                    message=(
                        f"DST fall-back triggers {len(doubles)} duplicate/ambiguous run(s) in "
                        f"{effective_tz} ({year}): {sample}{suffix}."
                    ),
                    job_name=job.name,
                    source_path=job.source_path,
                    line_number=job.line_number,
                    hint="Schedule in UTC or ensure the job is idempotent with a claim/lock key.",
                    details={"anomalies": [a.to_dict() for a in doubles[:5]]},
                )
            )

        # CA005: High-frequency schedule without overlap guard
        gap = min_interval_minutes(expr)
        if gap is not None and gap <= 5 and not job.has_overlap_guard:
            _emit(
                Finding(
                    rule_id="CA005",
                    severity=Severity.WARNING,
                    message=(
                        f"Runs every {gap} minute(s) ({job.schedule}) without an overlap guard; "
                        "slow runs can pile up concurrently."
                    ),
                    job_name=job.name,
                    source_path=job.source_path,
                    line_number=job.line_number,
                    hint=(
                        "Wrap with `flock -n` (crontab), set `concurrencyPolicy: Forbid` (Kubernetes), "
                        "or add a top-level `concurrency:` block (GitHub Actions)."
                    ),
                    details={"min_interval_minutes": gap},
                )
            )

        # CA007: Midnight / top-of-hour pile-up without jitter
        if (
            expr.minutes == frozenset({0})
            and expr.hours == frozenset({0})
            and not (job.randomized_delay_seconds and job.randomized_delay_seconds > 0)
        ):
            _emit(
                Finding(
                    rule_id="CA007",
                    severity=Severity.INFO,
                    message=(
                        f"Scheduled exactly at midnight ({job.schedule}) with no jitter; "
                        "contributes to midnight load spikes."
                    ),
                    job_name=job.name,
                    source_path=job.source_path,
                    line_number=job.line_number,
                    hint="Offset to a non-zero minute (e.g., 17 0 * * *) or set RandomizedDelaySec.",
                )
            )

        # CA008: Kubernetes CronJob best-practice checks
        if job.source_format == SourceFormat.KUBERNETES:
            missing_k8s: list[str] = []
            if job.concurrency_policy is None:
                missing_k8s.append("concurrencyPolicy (defaults to Allow)")
            if job.starting_deadline_seconds is None:
                missing_k8s.append("startingDeadlineSeconds")
            if missing_k8s:
                _emit(
                    Finding(
                        rule_id="CA008",
                        severity=Severity.WARNING,
                        message=(f"Kubernetes CronJob omits {', '.join(missing_k8s)}."),
                        job_name=job.name,
                        source_path=job.source_path,
                        line_number=job.line_number,
                        hint="Set `spec.concurrencyPolicy: Forbid` (or `Replace`) and `spec.startingDeadlineSeconds`.",
                    )
                )

        # CA009: GitHub Actions schedule checks
        if job.source_format == SourceFormat.GITHUB_ACTIONS:
            if gap is not None and gap < 5:
                _emit(
                    Finding(
                        rule_id="CA009",
                        severity=Severity.WARNING,
                        message=(
                            f"GitHub Actions schedule {job.schedule!r} runs every {gap}m, "
                            "faster than GitHub's 5-minute minimum interval."
                        ),
                        job_name=job.name,
                        source_path=job.source_path,
                        line_number=job.line_number,
                        hint="Use an interval of at least 5 minutes (e.g. `*/5 * * * *`).",
                    )
                )
            elif expr.minutes == frozenset({0}) and expr.hours == frozenset({0}):
                _emit(
                    Finding(
                        rule_id="CA009",
                        severity=Severity.WARNING,
                        message=(
                            "GitHub Actions schedule runs at 00:00 UTC, which experiences peak "
                            "runner queue delays and occasional dropped triggers."
                        ),
                        job_name=job.name,
                        source_path=job.source_path,
                        line_number=job.line_number,
                        hint="Shift to an off-peak minute such as `23 1 * * *`.",
                    )
                )

        # CA010: systemd timer hygiene
        if job.source_format == SourceFormat.SYSTEMD:
            notes: list[str] = []
            if not job.randomized_delay_seconds:
                notes.append("RandomizedDelaySec= not set")
            if gap is not None and gap >= 1440 and job.persistent is not True:
                notes.append(
                    "Persistent=true not set for daily+ timer (missed runs after downtime are lost)"
                )
            if notes:
                _emit(
                    Finding(
                        rule_id="CA010",
                        severity=Severity.INFO,
                        message=f"systemd timer hygiene: {'; '.join(notes)}.",
                        job_name=job.name,
                        source_path=job.source_path,
                        line_number=job.line_number,
                        hint="Add `RandomizedDelaySec=5m` and (for daily/weekly jobs) `Persistent=true`.",
                    )
                )

        # CA012: Crontab discards all stdout/stderr
        if job.source_format == SourceFormat.CRONTAB and job.discards_output:
            _emit(
                Finding(
                    rule_id="CA012",
                    severity=Severity.INFO,
                    message="Crontab command discards both stdout and stderr to /dev/null.",
                    job_name=job.name,
                    source_path=job.source_path,
                    line_number=job.line_number,
                    hint="Pipe failures to `logger -t <job>` or a log file / dead-man's-switch monitor.",
                )
            )

    # CA006: Fleet-wide thundering-herd timeline simulation
    start_utc = simulation_start_utc or datetime(year, 6, 1, 0, 0, tzinfo=timezone.utc)
    if start_utc.tzinfo is None:
        start_utc = start_utc.replace(tzinfo=timezone.utc)
    else:
        start_utc = start_utc.astimezone(timezone.utc)
    end_utc = start_utc + timedelta(hours=window_hours)

    collisions = simulate_timeline(
        valid_jobs,
        start_utc,
        end_utc,
        default_tz=default_tz,
        herd_threshold=herd_threshold,
    )

    for bucket in collisions[:10]:
        _emit(
            Finding(
                rule_id="CA006",
                severity=Severity.WARNING,
                message=(
                    f"Thundering herd at {bucket.utc_timestamp}: {bucket.count} jobs fire "
                    f"simultaneously ({', '.join(bucket.job_names[:5])}"
                    f"{'...' if bucket.count > 5 else ''})."
                ),
                job_name=", ".join(bucket.job_names[:3]),
                source_path=bucket.source_paths[0] if bucket.source_paths else "<fleet>",
                line_number=1,
                hint="Stagger start minutes across jobs or add RandomizedDelaySec jitter.",
                details=bucket.to_dict(),
            )
        )

    findings.sort(
        key=lambda f: (-f.severity.rank, f.rule_id, f.source_path, f.line_number, f.job_name)
    )

    return AuditReport(
        jobs=tuple(job_list),
        findings=tuple(findings),
        collisions=tuple(collisions),
        default_timezone=default_tz,
        simulation_year=year,
        window_hours=window_hours,
        herd_threshold=herd_threshold,
    )


def audit_paths(
    paths: list[str | Path],
    *,
    default_tz: str = "UTC",
    year: int = 2026,
    window_hours: int = 24,
    herd_threshold: int = 3,
    ignore_rules: Iterable[str] = (),
    simulation_start_utc: datetime | None = None,
) -> AuditReport:
    """Discover schedule jobs from files/directories and run a full audit."""
    jobs = discover_jobs(paths)
    return audit_jobs(
        jobs,
        default_tz=default_tz,
        year=year,
        window_hours=window_hours,
        herd_threshold=herd_threshold,
        ignore_rules=ignore_rules,
        simulation_start_utc=simulation_start_utc,
    )
