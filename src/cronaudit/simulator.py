"""Exact IANA zoneinfo DST anomaly detector and UTC fleet timeline simulator."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from .cron_expr import iter_wall_clock, matches_wall_clock, parse_cron
from .exceptions import ScheduleValidationError, require_positive_int
from .models import CollisionBucket, CronExpression, DSTAnomaly, ScheduleJob


@dataclass(frozen=True)
class DSTTransition:
    """Exact local wall-clock transition window for a timezone."""

    kind: str  # "spring_forward" | "fall_back"
    local_start: datetime  # naive local start of gap or fold
    local_end: datetime  # naive local end of gap or fold
    delta_minutes: int


def get_zoneinfo(tz_name: str) -> ZoneInfo:
    """Load and validate an IANA timezone name."""
    if not tz_name or not isinstance(tz_name, str):
        raise ScheduleValidationError(f"Invalid timezone name: {tz_name!r}")
    try:
        return ZoneInfo(tz_name)
    except (ZoneInfoNotFoundError, ValueError, KeyError) as exc:
        raise ScheduleValidationError(f"Unknown IANA timezone: {tz_name!r}") from exc


def timezone_observes_dst(tz_name: str, year: int) -> bool:
    """Return True if the IANA timezone has any DST transitions in `year`."""
    return len(find_dst_transitions(tz_name, year)) > 0


def find_dst_transitions(tz_name: str, year: int) -> list[DSTTransition]:
    """Find all DST spring-forward and fall-back transitions for `tz_name` in `year`."""
    require_positive_int(year, "year", min_value=1970, max_value=2100)
    tz = get_zoneinfo(tz_name)
    transitions: list[DSTTransition] = []

    cursor_utc = datetime(year, 1, 1, 0, 0, tzinfo=timezone.utc)
    end_utc = datetime(year + 1, 1, 1, 0, 0, tzinfo=timezone.utc)
    prev_offset = cursor_utc.astimezone(tz).utcoffset()

    step = timedelta(hours=6)
    while cursor_utc < end_utc:
        next_utc = min(cursor_utc + step, end_utc)
        curr_offset = next_utc.astimezone(tz).utcoffset()
        if curr_offset != prev_offset and prev_offset is not None and curr_offset is not None:
            # Binary search to the exact minute of transition
            lo = cursor_utc
            hi = next_utc
            while (hi - lo) > timedelta(minutes=1):
                mid = lo + (hi - lo) // 2
                mid = mid.replace(second=0, microsecond=0)
                if mid <= lo:
                    mid = lo + timedelta(minutes=1)
                if mid.astimezone(tz).utcoffset() == prev_offset:
                    lo = mid
                else:
                    hi = mid

            # Transition happens between lo (old offset) and hi (new offset)
            delta = int((curr_offset - prev_offset).total_seconds() // 60)
            before_wall = lo.astimezone(tz).replace(tzinfo=None) + timedelta(minutes=1)
            after_wall = hi.astimezone(tz).replace(tzinfo=None)

            if delta > 0:
                # Spring forward: [before_wall, after_wall) never exists on wall clock
                transitions.append(
                    DSTTransition(
                        kind="spring_forward",
                        local_start=before_wall,
                        local_end=after_wall,
                        delta_minutes=delta,
                    )
                )
            else:
                # Fall back: [after_wall, before_wall) occurs twice on wall clock
                transitions.append(
                    DSTTransition(
                        kind="fall_back",
                        local_start=after_wall,
                        local_end=before_wall,
                        delta_minutes=delta,
                    )
                )
            prev_offset = curr_offset
        cursor_utc = next_utc

    return transitions


def detect_dst_anomalies(
    expr: CronExpression,
    tz_name: str,
    year: int,
) -> list[DSTAnomaly]:
    """Detect spring-forward skipped runs and fall-back double runs for `expr` in `year`."""
    require_positive_int(year, "year", min_value=1970, max_value=2100)
    tz = get_zoneinfo(tz_name)
    if expr.is_reboot:
        return []
    anomalies: list[DSTAnomaly] = []

    for trans in find_dst_transitions(tz_name, year):
        cursor = trans.local_start
        while cursor < trans.local_end:
            if matches_wall_clock(expr, cursor):
                if trans.kind == "spring_forward":
                    anomalies.append(
                        DSTAnomaly(
                            kind="spring_forward_skip",
                            timezone=tz_name,
                            local_wall_time=cursor.strftime("%Y-%m-%d %H:%M"),
                            utc_occurrences=(),
                            detail=(
                                f"Wall-clock time {cursor.strftime('%Y-%m-%d %H:%M')} does not exist "
                                f"in {tz_name} due to +{trans.delta_minutes}m DST spring-forward; "
                                "schedulers like busybox crond, systemd, and Kubernetes CronJob skip it."
                            ),
                        )
                    )
                else:
                    occ0 = cursor.replace(tzinfo=tz, fold=0).astimezone(timezone.utc)
                    occ1 = cursor.replace(tzinfo=tz, fold=1).astimezone(timezone.utc)
                    anomalies.append(
                        DSTAnomaly(
                            kind="fall_back_double",
                            timezone=tz_name,
                            local_wall_time=cursor.strftime("%Y-%m-%d %H:%M"),
                            utc_occurrences=(
                                occ0.strftime("%Y-%m-%dT%H:%MZ"),
                                occ1.strftime("%Y-%m-%dT%H:%MZ"),
                            ),
                            detail=(
                                f"Wall-clock time {cursor.strftime('%Y-%m-%d %H:%M')} occurs twice "
                                f"in {tz_name} ({occ0.strftime('%H:%MZ')} and {occ1.strftime('%H:%MZ')}) "
                                "due to DST fall-back; jobs may execute twice."
                            ),
                        )
                    )
            cursor += timedelta(minutes=1)

    return anomalies


def _wall_clock_to_utc_instants(wall_dt: datetime, tz: ZoneInfo) -> list[datetime]:
    """Convert a naive local wall-clock datetime to 0 (gap), 1 (normal), or 2 (fold) UTC instants."""
    dt0 = wall_dt.replace(tzinfo=tz, fold=0)
    dt1 = wall_dt.replace(tzinfo=tz, fold=1)
    utc0 = dt0.astimezone(timezone.utc)
    utc1 = dt1.astimezone(timezone.utc)

    # Check if wall_dt is in a spring-forward gap (round-trip back to local differs)
    if utc0.astimezone(tz).replace(tzinfo=None) != wall_dt:
        return []
    if utc0 != utc1:
        return [utc0, utc1]
    return [utc0]


def next_occurrences_utc(
    expr: CronExpression,
    tz_name: str,
    start_utc: datetime,
    count: int = 5,
    max_days: int = 400,
) -> list[datetime]:
    """Return the next `count` UTC firing instants for `expr` starting at `start_utc`."""
    require_positive_int(count, "count", min_value=1, max_value=1000)
    tz = get_zoneinfo(tz_name)
    if start_utc.tzinfo is None:
        start_utc = start_utc.replace(tzinfo=timezone.utc)
    else:
        start_utc = start_utc.astimezone(timezone.utc)

    local_start = (start_utc - timedelta(hours=2)).astimezone(tz).replace(tzinfo=None)
    local_end = (start_utc + timedelta(days=max_days)).astimezone(tz).replace(tzinfo=None)

    results: list[datetime] = []
    cutoff_local: datetime | None = None
    for wall_dt in iter_wall_clock(expr, local_start, local_end):
        if cutoff_local is not None and wall_dt > cutoff_local + timedelta(hours=2):
            break
        for utc_dt in _wall_clock_to_utc_instants(wall_dt, tz):
            if utc_dt >= start_utc:
                results.append(utc_dt)
        if len(results) >= count:
            cutoff_utc = sorted(results)[count - 1]
            cutoff_local = cutoff_utc.astimezone(tz).replace(tzinfo=None)
    return sorted(results)[:count]


def simulate_timeline(
    jobs: list[ScheduleJob],
    start_utc: datetime,
    end_utc: datetime,
    *,
    default_tz: str = "UTC",
    herd_threshold: int = 3,
) -> list[CollisionBucket]:
    """Simulate UTC firing instants across `jobs` in `[start_utc, end_utc)` and detect herds."""
    require_positive_int(herd_threshold, "herd_threshold", min_value=2)
    get_zoneinfo(default_tz)

    if start_utc.tzinfo is None:
        start_utc = start_utc.replace(tzinfo=timezone.utc)
    else:
        start_utc = start_utc.astimezone(timezone.utc)
    if end_utc.tzinfo is None:
        end_utc = end_utc.replace(tzinfo=timezone.utc)
    else:
        end_utc = end_utc.astimezone(timezone.utc)

    if start_utc >= end_utc:
        raise ScheduleValidationError("Simulation start_utc must be before end_utc")

    buckets: dict[datetime, list[ScheduleJob]] = defaultdict(list)

    for job in jobs:
        if job.suspended:
            continue
        expr = parse_cron(job.schedule)
        if expr.is_reboot:
            continue
        tz_name = job.timezone or default_tz
        tz = get_zoneinfo(tz_name)

        # Pad local window by +/-2 hours to capture UTC boundary crossings and DST folds cleanly
        local_start = (start_utc - timedelta(hours=2)).astimezone(tz).replace(tzinfo=None)
        local_end = (end_utc + timedelta(hours=2)).astimezone(tz).replace(tzinfo=None)

        for wall_dt in iter_wall_clock(expr, local_start, local_end):
            for utc_dt in _wall_clock_to_utc_instants(wall_dt, tz):
                if start_utc <= utc_dt < end_utc:
                    buckets[utc_dt].append(job)

    collisions: list[CollisionBucket] = []
    for utc_dt, firing_jobs in buckets.items():
        if len(firing_jobs) >= herd_threshold:
            collisions.append(
                CollisionBucket(
                    utc_timestamp=utc_dt.strftime("%Y-%m-%dT%H:%MZ"),
                    job_names=tuple(j.name for j in firing_jobs),
                    source_paths=tuple(sorted({j.source_path for j in firing_jobs})),
                )
            )

    collisions.sort(key=lambda b: (-b.count, b.utc_timestamp))
    return collisions
