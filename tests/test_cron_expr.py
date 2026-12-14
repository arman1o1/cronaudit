"""Tests for cron expression parsing, POSIX semantics, and occurrence generation."""

from __future__ import annotations

from datetime import datetime

import pytest

from cronaudit.cron_expr import (
    describe_cron,
    has_impossible_calendar_date,
    iter_wall_clock,
    min_interval_minutes,
    parse_cron,
)
from cronaudit.exceptions import CronParseError


def test_parse_standard_and_macros() -> None:
    expr = parse_cron("*/15 9-17 * * MON-FRI")
    assert expr.minutes == frozenset({0, 15, 30, 45})
    assert expr.hours == frozenset(range(9, 18))
    assert expr.days_of_week == frozenset({1, 2, 3, 4, 5})
    assert not expr.dom_restricted
    assert expr.dow_restricted

    daily = parse_cron("@daily")
    assert daily.minutes == frozenset({0})
    assert daily.hours == frozenset({0})
    assert not daily.is_reboot

    reboot = parse_cron("@reboot")
    assert reboot.is_reboot


def test_sunday_seven_normalization_and_named_ranges() -> None:
    expr = parse_cron("0 12 * JAN,DEC FRI-SUN")
    assert expr.months == frozenset({1, 12})
    assert expr.days_of_week == frozenset({0, 5, 6})

    expr7 = parse_cron("0 0 * * 7")
    assert expr7.days_of_week == frozenset({0})

    expr7_range = parse_cron("0 0 * * 7-7")
    assert expr7_range.days_of_week == frozenset({0})

    with pytest.raises(CronParseError):
        parse_cron("0 0 * * 7-5")

    with pytest.raises(CronParseError):
        parse_cron("* \u00b2 * * *")


def test_invalid_expressions_raise_cron_parse_error() -> None:
    for bad in [
        "",
        "* * * *",
        "* * * * * *",
        "60 * * * *",
        "0 24 * * *",
        "0 0 32 * *",
        "0 0 * 13 *",
        "0 0 * * 8",
        "*/0 * * * *",
        "10-5 * * * *",
        "0 0 * FOO *",
    ]:
        with pytest.raises(CronParseError):
            parse_cron(bad)


def test_impossible_calendar_dates() -> None:
    assert has_impossible_calendar_date(parse_cron("0 0 30 2 *"))
    assert has_impossible_calendar_date(parse_cron("0 0 31 4,6,9,11 *"))
    # Feb 29 IS possible (leap years)
    assert not has_impossible_calendar_date(parse_cron("0 0 29 2 *"))
    assert not has_impossible_calendar_date(parse_cron("0 0 31 1,4 *"))


def test_posix_dom_dow_or_semantics() -> None:
    # 13th of month OR Friday (in March 2026: Mar 6 is Fri, Mar 13 is Fri, Mar 20 is Fri)
    expr = parse_cron("0 9 13 3 5")
    assert expr.dom_restricted and expr.dow_restricted
    runs = list(iter_wall_clock(expr, datetime(2026, 3, 1, 0, 0), datetime(2026, 3, 22, 0, 0)))
    assert runs == [
        datetime(2026, 3, 6, 9, 0),
        datetime(2026, 3, 13, 9, 0),
        datetime(2026, 3, 20, 9, 0),
    ]

    # 1st of month OR Sunday in March 2026 (Mar 1 is Sun, Mar 8 is Sun)
    expr2 = parse_cron("0 9 15 3 0")
    runs2 = list(iter_wall_clock(expr2, datetime(2026, 3, 1, 0, 0), datetime(2026, 3, 16, 0, 0)))
    # Sun Mar 1, Sun Mar 8, Sun Mar 15
    assert datetime(2026, 3, 1, 9, 0) in runs2
    assert datetime(2026, 3, 15, 9, 0) in runs2


def test_min_interval_minutes_and_describe() -> None:
    assert min_interval_minutes(parse_cron("* * * * *")) == 1
    assert min_interval_minutes(parse_cron("*/5 * * * *")) == 5
    assert min_interval_minutes(parse_cron("0 * * * *")) == 60
    assert min_interval_minutes(parse_cron("0 0 * * *")) == 1440
    assert min_interval_minutes(parse_cron("@reboot")) is None
    assert min_interval_minutes(parse_cron("0,59 0,23 * * 1")) == 59
    assert "POSIX OR" in describe_cron(parse_cron("0 9 13 * 5"))
