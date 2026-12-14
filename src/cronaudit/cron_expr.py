"""Strict 5-field POSIX/Vixie cron expression parser, validator, and occurrence generator."""

from __future__ import annotations

import calendar
from collections.abc import Iterator
from datetime import date, datetime, timedelta

from .exceptions import CronParseError
from .models import CronExpression

MACROS: dict[str, str] = {
    "@yearly": "0 0 1 1 *",
    "@annually": "0 0 1 1 *",
    "@monthly": "0 0 1 * *",
    "@weekly": "0 0 * * 0",
    "@daily": "0 0 * * *",
    "@midnight": "0 0 * * *",
    "@hourly": "0 * * * *",
}

MONTH_NAMES: dict[str, int] = {
    "jan": 1,
    "feb": 2,
    "mar": 3,
    "apr": 4,
    "may": 5,
    "jun": 6,
    "jul": 7,
    "aug": 8,
    "sep": 9,
    "oct": 10,
    "nov": 11,
    "dec": 12,
}

DOW_NAMES: dict[str, int] = {
    "sun": 0,
    "mon": 1,
    "tue": 2,
    "wed": 3,
    "thu": 4,
    "fri": 5,
    "sat": 6,
}

MAX_DAYS_IN_MONTH: dict[int, int] = {
    1: 31,
    2: 29,  # Leap years allow Feb 29
    3: 31,
    4: 30,
    5: 31,
    6: 30,
    7: 31,
    8: 31,
    9: 30,
    10: 31,
    11: 30,
    12: 31,
}


def _parse_atom(
    token: str,
    low: int,
    high: int,
    names: dict[str, int] | None,
    *,
    allow_seven_as_zero: bool = False,
) -> int:
    cleaned = token.strip().lower()
    if not cleaned:
        raise CronParseError("Empty cron field token")
    if names and cleaned in names:
        return names[cleaned]
    if not (cleaned.isascii() and cleaned.isdigit()):
        raise CronParseError(f"Invalid cron token: {token!r}")
    val = int(cleaned)
    if allow_seven_as_zero and val == 7:
        return 0
    if val < low or val > high:
        raise CronParseError(f"Cron value {val} out of bounds [{low}, {high}]")
    return val


def _parse_field(
    field_str: str,
    low: int,
    high: int,
    *,
    names: dict[str, int] | None = None,
    allow_seven_as_zero: bool = False,
) -> tuple[frozenset[int], bool]:
    """Parse a single cron field into (allowed_values, is_restricted)."""
    raw = field_str.strip()
    if not raw:
        raise CronParseError("Empty cron field")

    if raw == "*":
        return frozenset(range(low, high + 1)), False

    values: set[int] = set()
    for part in raw.split(","):
        part = part.strip()
        if not part:
            raise CronParseError(f"Empty list item in cron field {field_str!r}")

        if "/" in part:
            pieces = part.split("/")
            step_str = pieces[1].strip() if len(pieces) == 2 else ""
            if len(pieces) != 2 or not (step_str.isascii() and step_str.isdigit()):
                raise CronParseError(f"Invalid step syntax in cron field {field_str!r}")
            step = int(step_str)
            if step <= 0:
                raise CronParseError(f"Step must be positive in cron field {field_str!r}")
            base = pieces[0].strip()
        else:
            step = 1
            base = part

        if base == "*":
            start, end = low, high
        elif "-" in base:
            bounds = base.split("-")
            if len(bounds) != 2:
                raise CronParseError(f"Invalid range syntax in cron field {field_str!r}")
            if allow_seven_as_zero and bounds[0].strip() == "7":
                start = 7
            else:
                start = _parse_atom(
                    bounds[0], low, high, names, allow_seven_as_zero=allow_seven_as_zero
                )
            # Special case for DOW ranges like FRI-SUN (5-7) or 5-7
            if allow_seven_as_zero and bounds[1].strip() == "7":
                end = 7
            else:
                end = _parse_atom(
                    bounds[1], low, high, names, allow_seven_as_zero=allow_seven_as_zero
                )
                if (
                    allow_seven_as_zero
                    and end == 0
                    and start > 0
                    and bounds[1].strip().lower() == "sun"
                ):
                    end = 7
            if start > end:
                raise CronParseError(
                    f"Range start {start} exceeds end {end} in cron field {field_str!r}"
                )
        else:
            start = _parse_atom(base, low, high, names, allow_seven_as_zero=allow_seven_as_zero)
            end = high if "/" in part else start

        for v in range(start, end + 1, step):
            values.add(0 if (allow_seven_as_zero and v == 7) else v)

    is_restricted = not (raw == "*" or (len(values) == (high - low + 1) and raw.startswith("*")))
    return frozenset(values), is_restricted


def parse_cron(expression: str) -> CronExpression:
    """Parse a 5-field cron expression or standard Vixie @macro."""
    if not isinstance(expression, str):
        raise CronParseError(f"Cron expression must be a string, got {type(expression).__name__}")
    cleaned = expression.strip()
    if not cleaned:
        raise CronParseError("Cron expression cannot be empty")

    lowered = cleaned.lower()
    if lowered == "@reboot":
        return CronExpression(
            raw=cleaned,
            minutes=frozenset(),
            hours=frozenset(),
            days_of_month=frozenset(),
            months=frozenset(),
            days_of_week=frozenset(),
            dom_restricted=False,
            dow_restricted=False,
            is_reboot=True,
        )

    expanded = MACROS.get(lowered, cleaned)
    fields = expanded.split()
    if len(fields) != 5:
        raise CronParseError(
            f"Expected 5 cron fields (minute hour dom month dow), got {len(fields)} in {expression!r}"
        )

    minutes, _ = _parse_field(fields[0], 0, 59)
    hours, _ = _parse_field(fields[1], 0, 23)
    doms, dom_restricted = _parse_field(fields[2], 1, 31)
    months, _ = _parse_field(fields[3], 1, 12, names=MONTH_NAMES)
    dows, dow_restricted = _parse_field(fields[4], 0, 6, names=DOW_NAMES, allow_seven_as_zero=True)

    return CronExpression(
        raw=cleaned,
        minutes=minutes,
        hours=hours,
        days_of_month=doms,
        months=months,
        days_of_week=dows,
        dom_restricted=dom_restricted,
        dow_restricted=dow_restricted,
        is_reboot=False,
    )


def has_impossible_calendar_date(expr: CronExpression) -> bool:
    """Return True if the expression's month/day-of-month combination can never occur.

    When both DOM and DOW are restricted, POSIX cron uses OR semantics, so the DOW
    branch can still fire even if the DOM branch is impossible; we still flag an
    impossible DOM/month pair when DOM is restricted and no selected (month, dom)
    pair exists on any calendar (including leap years).
    """
    if expr.is_reboot or not expr.dom_restricted:
        return False
    for month in expr.months:
        max_day = MAX_DAYS_IN_MONTH[month]
        if any(day <= max_day for day in expr.days_of_month):
            return False
    return True


def _python_weekday_to_cron(py_weekday: int) -> int:
    """Convert Python weekday (Mon=0..Sun=6) to cron DOW (Sun=0..Sat=6)."""
    return (py_weekday + 1) % 7


def date_matches(expr: CronExpression, d: date) -> bool:
    """Evaluate POSIX/Vixie date matching (including DOM-OR-DOW rule)."""
    if expr.is_reboot:
        return False
    if d.month not in expr.months:
        return False
    dom_match = d.day in expr.days_of_month
    dow_match = _python_weekday_to_cron(d.weekday()) in expr.days_of_week
    if expr.dom_restricted and expr.dow_restricted:
        return dom_match or dow_match
    return dom_match and dow_match


def matches_wall_clock(expr: CronExpression, dt: datetime) -> bool:
    """Return True if a wall-clock datetime matches the cron expression."""
    if expr.is_reboot:
        return False
    return dt.minute in expr.minutes and dt.hour in expr.hours and date_matches(expr, dt.date())


def iter_wall_clock(
    expr: CronExpression,
    start: datetime,
    end: datetime,
) -> Iterator[datetime]:
    """Yield naive wall-clock datetimes matching `expr` in `[start, end)`.

    `start` and `end` should be naive datetimes representing local wall-clock bounds.
    """
    if expr.is_reboot or start >= end:
        return
    if has_impossible_calendar_date(expr) and not expr.dow_restricted:
        return

    sorted_hours = sorted(expr.hours)
    sorted_minutes = sorted(expr.minutes)

    # Align start up to the next minute boundary if seconds/microseconds > 0
    cursor_start = start.replace(second=0, microsecond=0)
    if start.second > 0 or start.microsecond > 0:
        cursor_start += timedelta(minutes=1)

    current_day = cursor_start.date()
    end_day = end.date()

    while current_day <= end_day:
        if current_day.month not in expr.months:
            # Jump directly to the 1st of the next month
            if current_day.month == 12:
                current_day = date(current_day.year + 1, 1, 1)
            else:
                current_day = date(current_day.year, current_day.month + 1, 1)
            continue

        if date_matches(expr, current_day):
            for hour in sorted_hours:
                for minute in sorted_minutes:
                    candidate = datetime(
                        current_day.year, current_day.month, current_day.day, hour, minute
                    )
                    if candidate < cursor_start:
                        continue
                    if candidate >= end:
                        return
                    yield candidate

        current_day += timedelta(days=1)


def min_interval_minutes(expr: CronExpression) -> int | None:
    """Compute the minimum interval in minutes between consecutive wall-clock runs.

    Returns None for @reboot or expressions that never fire within a 4-year cycle.
    """
    if expr.is_reboot:
        return None
    if has_impossible_calendar_date(expr) and not expr.dow_restricted:
        return None

    # Fast path: within a single hour
    sorted_mins = sorted(expr.minutes)
    if len(sorted_mins) >= 2:
        min_gap = min(b - a for a, b in zip(sorted_mins, sorted_mins[1:], strict=False))
        # Also check wrap-around if consecutive hours exist
        sorted_hrs = sorted(expr.hours)
        has_consec_hours = any(
            (b - a) == 1 for a, b in zip(sorted_hrs, sorted_hrs[1:], strict=False)
        )
        wrap_gap = (60 - sorted_mins[-1]) + sorted_mins[0]
        if wrap_gap < min_gap:
            if has_consec_hours:
                min_gap = wrap_gap
            elif 0 in expr.hours and 23 in expr.hours:
                if not (expr.dom_restricted or expr.dow_restricted or len(expr.months) < 12):
                    min_gap = wrap_gap
                else:
                    # Only wrap across midnight if consecutive days can both match
                    d = date(2024, 1, 1)
                    end_d = date(2025, 1, 2)
                    prev_matched = False
                    while d <= end_d:
                        matched = date_matches(expr, d)
                        if prev_matched and matched:
                            min_gap = wrap_gap
                            break
                        prev_matched = matched
                        d += timedelta(days=1)
        return min_gap

    # Sample up to 400 days (or 5 years for leap-day schedules) to find exact min gap
    start = datetime(2024, 1, 1, 0, 0)  # 2024 is a leap year
    end = datetime(2029, 1, 1, 0, 0)
    prev: datetime | None = None
    best: int | None = None
    for count, dt in enumerate(iter_wall_clock(expr, start, end), start=1):
        if prev is not None:
            gap = int((dt - prev).total_seconds() // 60)
            if best is None or gap < best:
                best = gap
            if best == 1:
                return 1
        prev = dt
        if count >= 64 and best is not None:
            break
    return best


def describe_cron(expr: CronExpression) -> str:
    """Return a concise human-readable summary of a parsed cron expression."""
    if expr.is_reboot:
        return "Once at system boot (@reboot)"

    parts: list[str] = []
    if len(expr.minutes) == 60 and len(expr.hours) == 24:
        parts.append("Every minute")
    elif len(expr.hours) == 24:
        mins = ",".join(f":{m:02d}" for m in sorted(expr.minutes)[:6])
        if len(expr.minutes) > 6:
            mins += ",..."
        parts.append(f"Every hour at {mins}")
    else:
        times = [f"{h:02d}:{m:02d}" for h in sorted(expr.hours) for m in sorted(expr.minutes)]
        preview = ", ".join(times[:4])
        if len(times) > 4:
            preview += f" (+{len(times) - 4} more)"
        parts.append(f"At {preview}")

    if expr.dom_restricted and expr.dow_restricted:
        dom_s = ",".join(str(d) for d in sorted(expr.days_of_month))
        dow_names = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"]
        dow_s = ",".join(dow_names[d] for d in sorted(expr.days_of_week))
        parts.append(f"on day-of-month {dom_s} OR weekday {dow_s} (POSIX OR)")
    elif expr.dom_restricted:
        dom_s = ",".join(str(d) for d in sorted(expr.days_of_month))
        parts.append(f"on day {dom_s}")
    elif expr.dow_restricted:
        dow_names = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"]
        dow_s = ",".join(dow_names[d] for d in sorted(expr.days_of_week))
        parts.append(f"on {dow_s}")

    if len(expr.months) < 12:
        month_labels = [calendar.month_abbr[m] for m in sorted(expr.months)]
        parts.append(f"in {','.join(month_labels)}")

    return " ".join(parts)
