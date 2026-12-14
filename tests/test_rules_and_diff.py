"""Tests for the CA001-CA012 rule engine, report diffing, and output formatters."""

from __future__ import annotations

import json
from pathlib import Path

from cronaudit.diff import diff_reports
from cronaudit.formatters import (
    format_diff_json,
    format_diff_markdown,
    format_diff_text,
    format_report_json,
    format_report_markdown,
    format_report_sarif,
    format_report_text,
)
from cronaudit.models import ScheduleJob, Severity, SourceFormat
from cronaudit.rules import audit_jobs


def test_rules_cover_all_major_failure_modes() -> None:
    jobs = [
        # CA001: impossible calendar date (Feb 30)
        ScheduleJob(
            name="feb-30-job",
            schedule="0 0 30 2 *",
            source_format=SourceFormat.CRONTAB,
            source_path="ops/crontab",
            line_number=1,
            timezone="UTC",
            explicit_timezone=True,
        ),
        # CA002: DST spring-forward skip (02:30 in America/New_York) + CA012 output discard
        ScheduleJob(
            name="dst-skip-job",
            schedule="30 2 * * *",
            source_format=SourceFormat.CRONTAB,
            source_path="ops/crontab",
            line_number=2,
            timezone="America/New_York",
            explicit_timezone=True,
            discards_output=True,
        ),
        # CA003: DST fall-back double run (01:30 in America/New_York)
        ScheduleJob(
            name="dst-double-job",
            schedule="30 1 * * *",
            source_format=SourceFormat.CRONTAB,
            source_path="ops/crontab",
            line_number=3,
            timezone="America/New_York",
            explicit_timezone=True,
        ),
        # CA004: POSIX DOM + DOW OR trap
        ScheduleJob(
            name="friday-13th",
            schedule="0 9 13 * 5",
            source_format=SourceFormat.CRONTAB,
            source_path="ops/crontab",
            line_number=4,
            timezone="UTC",
            explicit_timezone=True,
        ),
        # CA005: high-frequency without overlap guard + CA008 K8s missing policy/deadline
        ScheduleJob(
            name="k8s-fast-sync",
            schedule="* * * * *",
            source_format=SourceFormat.KUBERNETES,
            source_path="k8s/sync.yaml",
            line_number=10,
            timezone="UTC",
            explicit_timezone=True,
            has_overlap_guard=False,
        ),
        # CA009: GitHub Actions <5m interval
        ScheduleJob(
            name="gha-too-fast",
            schedule="*/2 * * * *",
            source_format=SourceFormat.GITHUB_ACTIONS,
            source_path=".github/workflows/poll.yml",
            line_number=5,
            timezone="UTC",
            explicit_timezone=True,
            has_overlap_guard=True,
        ),
        # CA010: systemd missing RandomizedDelaySec and Persistent=true
        ScheduleJob(
            name="backup.service",
            schedule="0 0 * * *",
            source_format=SourceFormat.SYSTEMD,
            source_path="systemd/backup.timer",
            line_number=4,
            timezone="UTC",
            explicit_timezone=True,
            has_overlap_guard=True,
            randomized_delay_seconds=None,
            persistent=None,
        ),
    ]

    report = audit_jobs(jobs, default_tz="UTC", year=2026, herd_threshold=3)
    rule_ids = {f.rule_id for f in report.findings}
    assert {
        "CA001",
        "CA002",
        "CA003",
        "CA004",
        "CA005",
        "CA007",
        "CA008",
        "CA009",
        "CA010",
        "CA012",
    }.issubset(rule_ids)
    assert report.has_failures(Severity.ERROR) is True

    # Verify all formatters produce valid output
    assert "cronaudit report" in format_report_text(report)
    parsed_json = json.loads(format_report_json(report))
    assert parsed_json["summary"]["jobs_audited"] == len(jobs)

    sarif = json.loads(format_report_sarif(report))
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == len(report.findings)

    md = format_report_markdown(report)
    assert "## cronaudit Summary" in md


def test_ignore_rules_and_implicit_tz_ca011() -> None:
    job = ScheduleJob(
        name="implicit-tz",
        schedule="0 12 * * *",
        source_format=SourceFormat.CRONTAB,
        source_path="ops/crontab",
        line_number=1,
        timezone=None,
        explicit_timezone=False,
    )
    rep = audit_jobs([job], default_tz="America/New_York", year=2026)
    assert any(f.rule_id == "CA011" for f in rep.findings)

    rep_ignored = audit_jobs(
        [job], default_tz="America/New_York", year=2026, ignore_rules=["CA011"]
    )
    assert not any(f.rule_id == "CA011" for f in rep_ignored.findings)


def test_diff_reports_tracks_added_and_resolved() -> None:
    before_jobs = [
        ScheduleJob(
            name="nightly-billing",
            schedule="30 2 * * *",
            source_format=SourceFormat.CRONTAB,
            source_path="ops/crontab",
            line_number=1,
            timezone="America/New_York",
            explicit_timezone=True,
        )
    ]
    after_jobs = [
        ScheduleJob(
            name="nightly-billing",
            schedule="30 2 * * *",
            source_format=SourceFormat.CRONTAB,
            source_path="ops/crontab",
            line_number=1,
            timezone="UTC",
            explicit_timezone=True,
        ),
        ScheduleJob(
            name="new-or-trap",
            schedule="0 9 13 * 5",
            source_format=SourceFormat.CRONTAB,
            source_path="ops/crontab",
            line_number=2,
            timezone="UTC",
            explicit_timezone=True,
        ),
    ]
    before = audit_jobs(before_jobs, year=2026)
    after = audit_jobs(after_jobs, year=2026)
    diff = diff_reports(before, after)

    assert diff.added_jobs == ("new-or-trap",)
    assert diff.removed_jobs == ()
    assert any(f.rule_id == "CA002" for f in diff.resolved_findings)
    assert any(f.rule_id == "CA004" for f in diff.added_findings)
    assert diff.errors_delta == -1

    assert "cronaudit diff" in format_diff_text(diff)
    assert json.loads(format_diff_json(diff))["summary"]["errors_delta"] == -1
    assert "## cronaudit Diff" in format_diff_markdown(diff)


def test_invalid_per_job_timezone_emits_ca001_without_aborting() -> None:
    jobs = [
        ScheduleJob(
            name="bad-tz-job",
            schedule="0 12 * * *",
            source_format=SourceFormat.CRONTAB,
            source_path="ops/crontab",
            line_number=1,
            timezone="Not/A_Zone",
            explicit_timezone=True,
        ),
        ScheduleJob(
            name="good-job",
            schedule="0 9 13 * 5",
            source_format=SourceFormat.CRONTAB,
            source_path="ops/crontab",
            line_number=2,
            timezone="UTC",
            explicit_timezone=True,
        ),
    ]
    report = audit_jobs(jobs, year=2026)
    rule_ids = {f.rule_id for f in report.findings}
    assert "CA001" in rule_ids
    assert "CA004" in rule_ids


def test_diff_identical_directories_reports_zero_deltas(tmp_path: Path) -> None:
    from cronaudit.rules import audit_paths

    before_dir = tmp_path / "before"
    after_dir = tmp_path / "after"
    before_dir.mkdir()
    after_dir.mkdir()
    content = "CRON_TZ=UTC\n0 9 13 * 5 /bin/report.sh\n"
    (before_dir / "ops.crontab").write_text(content, encoding="utf-8")
    (after_dir / "ops.crontab").write_text(content, encoding="utf-8")

    diff = diff_reports(audit_paths([before_dir]), audit_paths([after_dir]))
    assert diff.added_findings == ()
    assert diff.resolved_findings == ()
    assert diff.errors_delta == 0
    assert diff.warnings_delta == 0
