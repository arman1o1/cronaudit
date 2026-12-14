"""Tests for crontab, Kubernetes CronJob, systemd .timer, and GitHub Actions parsers."""

from __future__ import annotations

from pathlib import Path

from cronaudit.models import SourceFormat
from cronaudit.parsers import (
    discover_jobs,
    parse_crontab_text,
    parse_github_actions_text,
    parse_kubernetes_cronjobs_text,
    parse_systemd_timer_text,
    systemd_oncalendar_to_cron,
)


def test_parse_crontab_env_locks_and_discard() -> None:
    text = """
# Nightly billing
CRON_TZ=America/New_York
30 2 * * * /usr/local/bin/billing.sh >/dev/null 2>&1

# Sync cache
* * * * * flock -n /tmp/sync.lock /usr/local/bin/sync.sh
@reboot /usr/local/bin/warmup.sh
"""
    jobs = parse_crontab_text(text, source_path="ops/crontab")
    assert len(jobs) == 3

    assert jobs[0].name == "Nightly billing"
    assert jobs[0].timezone == "America/New_York"
    assert jobs[0].explicit_timezone is True
    assert jobs[0].discards_output is True
    assert jobs[0].has_overlap_guard is False

    assert jobs[1].name == "Sync cache"
    assert jobs[1].has_overlap_guard is True
    assert jobs[1].discards_output is False

    assert jobs[2].schedule == "@reboot"


def test_parse_kubernetes_multidoc_cronjobs() -> None:
    yaml_text = """
apiVersion: v1
kind: ConfigMap
metadata:
  name: ignore-me
---
apiVersion: batch/v1
kind: CronJob
metadata:
  name: invoice-sweep
  namespace: billing
spec:
  schedule: "30 1 * * *"
  timeZone: "America/New_York"
  concurrencyPolicy: Forbid
  startingDeadlineSeconds: 300
---
apiVersion: batch/v1
kind: CronJob
metadata:
  name: risky-sync
spec:
  schedule: "*/2 * * * *"
  suspend: false
"""
    jobs = parse_kubernetes_cronjobs_text(yaml_text, source_path="k8s/cronjobs.yaml")
    assert len(jobs) == 2

    assert jobs[0].name == "billing/invoice-sweep"
    assert jobs[0].timezone == "America/New_York"
    assert jobs[0].has_overlap_guard is True
    assert jobs[0].concurrency_policy == "Forbid"
    assert jobs[0].starting_deadline_seconds == 300

    assert jobs[1].name == "risky-sync"
    assert jobs[1].explicit_timezone is False
    assert jobs[1].has_overlap_guard is False


def test_parse_systemd_timer_and_oncalendar() -> None:
    cron_str, tz = systemd_oncalendar_to_cron("Mon..Fri *-*-* 09:30:00 America/New_York")
    assert cron_str == "30 9 * * MON-FRI"
    assert tz == "America/New_York"

    cron_step, _ = systemd_oncalendar_to_cron("*-*-* *:00/15:00")
    assert cron_step == "*/15 * * * *"

    timer_text = """
[Unit]
Description=Database Vacuum

[Timer]
OnCalendar=*-*-* 02:30:00
Persistent=true
RandomizedDelaySec=5m

[Install]
WantedBy=timers.target
"""
    jobs = parse_systemd_timer_text(timer_text, source_path="systemd/db-vacuum.timer")
    assert len(jobs) == 1
    assert jobs[0].source_format == SourceFormat.SYSTEMD
    assert jobs[0].schedule == "30 2 * * *"
    assert jobs[0].persistent is True
    assert jobs[0].randomized_delay_seconds == 300
    assert jobs[0].has_overlap_guard is True


def test_parse_github_actions_workflow() -> None:
    wf = """
name: Nightly Benchmarks
on:
  schedule:
    - cron: '0 0 * * *'
    - cron: "*/2 * * * *"
concurrency:
  group: nightly-bench
  cancel-in-progress: false
jobs:
  bench:
    runs-on: ubuntu-latest
    timeout-minutes: 30
    steps: []
"""
    jobs = parse_github_actions_text(wf, source_path=".github/workflows/nightly.yml")
    assert len(jobs) == 2
    assert jobs[0].timezone == "UTC"
    assert jobs[0].explicit_timezone is True
    assert jobs[0].has_overlap_guard is True
    assert jobs[0].has_timeout is True
    assert jobs[1].schedule == "*/2 * * * *"


def test_discover_jobs_utf8_bom_safe(tmp_path: Path) -> None:
    cron_file = tmp_path / "app.crontab"
    cron_file.write_text("\ufeff0 0 * * * /bin/true\n", encoding="utf-8")
    jobs = discover_jobs([tmp_path])
    assert len(jobs) == 1
    assert jobs[0].schedule == "0 0 * * *"


def test_systemd_invalid_oncalendar_raises_validation_error() -> None:
    import pytest

    from cronaudit.exceptions import ScheduleValidationError

    with pytest.raises(ScheduleValidationError):
        systemd_oncalendar_to_cron("*-*-* foo:bar")


def test_parse_kubernetes_four_space_indent_and_legacy_cron_tz() -> None:
    yaml_text = """
apiVersion: batch/v1
kind: CronJob
metadata:
    name: four-space-job
    namespace: ops
spec:
    schedule: "CRON_TZ=America/New_York 30 2 * * *"
    concurrencyPolicy: Forbid
"""
    jobs = parse_kubernetes_cronjobs_text(yaml_text, source_path="k8s/four.yaml")
    assert len(jobs) == 1
    assert jobs[0].name == "ops/four-space-job"
    assert jobs[0].schedule == "30 2 * * *"
    assert jobs[0].timezone == "America/New_York"
    assert jobs[0].explicit_timezone is True


def test_parse_kubernetes_multidoc_line_numbers_and_quoted_kind(tmp_path: Path) -> None:
    import pytest

    from cronaudit.exceptions import ScheduleValidationError

    yaml_text = """---
apiVersion: batch/v1
kind: "CronJob"
metadata:
  name: first
spec:
  schedule: "0 1 * * *"
---
apiVersion: batch/v1
kind: CronJob
metadata:
  name: second
spec:
  schedule: "0 2 * * *"
"""
    manifest = tmp_path / "jobs.yaml"
    manifest.write_text(yaml_text, encoding="utf-8")
    jobs = discover_jobs([manifest])
    assert len(jobs) == 2
    assert jobs[0].line_number == 7
    assert jobs[1].line_number == 14

    for bad_spec in ["", "garbage", "*-*-* *:0/0:00"]:
        with pytest.raises(ScheduleValidationError):
            systemd_oncalendar_to_cron(bad_spec)

    bad_utf8 = tmp_path / "bad.crontab"
    bad_utf8.write_bytes(b"\xff\xfe0 0 * * * /bin/true\n")
    with pytest.raises(ScheduleValidationError):
        discover_jobs([bad_utf8])
