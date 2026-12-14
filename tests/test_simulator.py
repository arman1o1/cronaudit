"""Tests for exact IANA zoneinfo DST anomaly detection and fleet collision simulation."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from cronaudit.cron_expr import parse_cron
from cronaudit.exceptions import ScheduleValidationError
from cronaudit.models import ScheduleJob, SourceFormat
from cronaudit.simulator import (
    detect_dst_anomalies,
    find_dst_transitions,
    next_occurrences_utc,
    simulate_timeline,
)


def test_find_dst_transitions_new_york_2026() -> None:
    transitions = find_dst_transitions("America/New_York", 2026)
    assert len(transitions) == 2
    spring, fall = transitions
    # 2026 US DST: March 8 (02:00 -> 03:00), November 1 (02:00 -> 01:00)
    assert spring.kind == "spring_forward"
    assert spring.local_start == datetime(2026, 3, 8, 2, 0)
    assert spring.local_end == datetime(2026, 3, 8, 3, 0)
    assert fall.kind == "fall_back"
    assert fall.local_start == datetime(2026, 11, 1, 1, 0)
    assert fall.local_end == datetime(2026, 11, 1, 2, 0)


def test_detect_dst_anomalies_skip_and_double() -> None:
    # 02:30 daily in America/New_York is skipped on 2026-03-08
    anomalies_skip = detect_dst_anomalies(parse_cron("30 2 * * *"), "America/New_York", 2026)
    assert len(anomalies_skip) == 1
    assert anomalies_skip[0].kind == "spring_forward_skip"
    assert anomalies_skip[0].local_wall_time == "2026-03-08 02:30"

    # 01:30 daily in America/New_York runs twice on 2026-11-01 (05:30Z and 06:30Z)
    anomalies_double = detect_dst_anomalies(parse_cron("30 1 * * *"), "America/New_York", 2026)
    assert len(anomalies_double) == 1
    assert anomalies_double[0].kind == "fall_back_double"
    assert anomalies_double[0].utc_occurrences == ("2026-11-01T05:30Z", "2026-11-01T06:30Z")

    # UTC never has DST anomalies
    assert detect_dst_anomalies(parse_cron("30 2 * * *"), "UTC", 2026) == []


def test_simulate_timeline_detects_thundering_herd() -> None:
    jobs = [
        ScheduleJob(
            name=f"job-{i}",
            schedule="0 0 * * *",
            source_format=SourceFormat.CRONTAB,
            source_path="ops/crontab",
            line_number=i + 1,
            timezone="UTC",
            explicit_timezone=True,
        )
        for i in range(4)
    ]
    collisions = simulate_timeline(
        jobs,
        datetime(2026, 6, 1, 0, 0, tzinfo=timezone.utc),
        datetime(2026, 6, 2, 0, 0, tzinfo=timezone.utc),
        herd_threshold=3,
    )
    assert len(collisions) == 1
    assert collisions[0].utc_timestamp == "2026-06-01T00:00Z"
    assert collisions[0].count == 4


def test_next_occurrences_and_invalid_tz() -> None:
    runs = next_occurrences_utc(
        parse_cron("0 12 * * *"),
        "UTC",
        datetime(2026, 6, 1, 0, 0, tzinfo=timezone.utc),
        count=3,
    )
    assert runs == [
        datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc),
        datetime(2026, 6, 2, 12, 0, tzinfo=timezone.utc),
        datetime(2026, 6, 3, 12, 0, tzinfo=timezone.utc),
    ]

    with pytest.raises(ScheduleValidationError):
        find_dst_transitions("Mars/Olympus_Mons", 2026)


def test_half_hour_and_midnight_dst_timezones() -> None:
    # Australia/Lord_Howe has a 30-minute DST shift
    lh = detect_dst_anomalies(parse_cron("45 1 * * *"), "Australia/Lord_Howe", 2026)
    assert len(lh) == 1
    assert lh[0].kind == "fall_back_double"
    assert lh[0].utc_occurrences == ("2026-04-04T14:45Z", "2026-04-04T15:15Z")

    # America/Havana springs forward at midnight (00:00 -> 01:00)
    hav = detect_dst_anomalies(parse_cron("30 0 * * *"), "America/Havana", 2026)
    assert len(hav) == 1
    assert hav[0].kind == "spring_forward_skip"


def test_next_occurrences_orders_during_dst_fallback_fold() -> None:
    runs = next_occurrences_utc(
        parse_cron("*/30 1 * * *"),
        "America/New_York",
        datetime(2026, 11, 1, 5, 0, tzinfo=timezone.utc),
        count=3,
    )
    assert runs == [
        datetime(2026, 11, 1, 5, 0, tzinfo=timezone.utc),
        datetime(2026, 11, 1, 5, 30, tzinfo=timezone.utc),
        datetime(2026, 11, 1, 6, 0, tzinfo=timezone.utc),
    ]

    with pytest.raises(ScheduleValidationError):
        detect_dst_anomalies(parse_cron("@reboot"), "Invalid/Zone", 2026)
    with pytest.raises(ScheduleValidationError):
        detect_dst_anomalies(parse_cron("@reboot"), "UTC", 0)
