"""Command-line interface for cronaudit."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from datetime import datetime, timezone
from typing import TextIO

from .cron_expr import describe_cron, has_impossible_calendar_date, min_interval_minutes, parse_cron
from .diff import diff_reports
from .exceptions import CronAuditError, ScheduleValidationError, require_positive_int
from .formatters import (
    format_diff_json,
    format_diff_markdown,
    format_diff_text,
    format_report_json,
    format_report_markdown,
    format_report_sarif,
    format_report_text,
)
from .models import Severity
from .rules import audit_paths
from .simulator import detect_dst_anomalies, get_zoneinfo, next_occurrences_utc

__version__ = "0.1.0"


def _parse_fail_on(raw: str) -> Severity | None:
    lowered = raw.strip().lower()
    if lowered == "none":
        return None
    mapping = {
        "error": Severity.ERROR,
        "warning": Severity.WARNING,
        "info": Severity.INFO,
    }
    if lowered not in mapping:
        raise ScheduleValidationError(
            f"Invalid --fail-on value {raw!r}; expected one of: error, warning, info, none"
        )
    return mapping[lowered]


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cronaudit",
        description=(
            "Audit crontab, Kubernetes CronJob, systemd timer, and GitHub Actions schedules "
            "for DST skips/double-runs, thundering herds, and POSIX traps."
        ),
    )
    parser.add_argument("--version", action="version", version=f"cronaudit {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    # audit subcommand
    audit_p = subparsers.add_parser("audit", help="Audit schedule files or directories.")
    audit_p.add_argument("paths", nargs="+", help="Files or directories to scan.")
    audit_p.add_argument("--tz", default="UTC", help="Default IANA timezone (default: UTC).")
    audit_p.add_argument("--year", type=int, default=2026, help="Simulation year for DST checks.")
    audit_p.add_argument(
        "--window-hours",
        type=int,
        default=24,
        help="Timeline window in hours for collision detection (default: 24).",
    )
    audit_p.add_argument(
        "--herd-threshold",
        type=int,
        default=3,
        help="Minimum simultaneous jobs to flag a thundering herd (default: 3).",
    )
    audit_p.add_argument(
        "--format",
        choices=["text", "json", "sarif", "markdown"],
        default="text",
        help="Output format (default: text).",
    )
    audit_p.add_argument(
        "--fail-on",
        default="error",
        choices=["error", "warning", "info", "none"],
        help="Minimum severity that causes a non-zero exit code (default: error).",
    )
    audit_p.add_argument(
        "--ignore",
        default="",
        help="Comma-separated rule IDs to suppress (e.g. CA011,CA012).",
    )

    # explain subcommand
    explain_p = subparsers.add_parser(
        "explain", help="Explain a single cron expression, its next runs, and DST risks."
    )
    explain_p.add_argument("expression", help="5-field cron expression or @macro.")
    explain_p.add_argument("--tz", default="UTC", help="IANA timezone (default: UTC).")
    explain_p.add_argument("--year", type=int, default=2026, help="Year for DST analysis.")
    explain_p.add_argument(
        "--next",
        dest="next_count",
        type=int,
        default=5,
        help="Number of upcoming UTC runs to show (default: 5).",
    )
    explain_p.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
        help="Output format (default: text).",
    )

    # diff subcommand
    diff_p = subparsers.add_parser(
        "diff", help="Compare two schedule directories or files for newly introduced risks."
    )
    diff_p.add_argument("before", help="Baseline schedule file or directory.")
    diff_p.add_argument("after", help="Updated schedule file or directory.")
    diff_p.add_argument("--tz", default="UTC", help="Default IANA timezone (default: UTC).")
    diff_p.add_argument("--year", type=int, default=2026, help="Simulation year.")
    diff_p.add_argument("--window-hours", type=int, default=24, help="Simulation window hours.")
    diff_p.add_argument("--herd-threshold", type=int, default=3, help="Herd threshold.")
    diff_p.add_argument("--ignore", default="", help="Comma-separated rule IDs to ignore.")
    diff_p.add_argument(
        "--format",
        choices=["text", "json", "markdown"],
        default="text",
        help="Output format (default: text).",
    )
    diff_p.add_argument(
        "--fail-on-regression",
        action="store_true",
        help="Exit 1 if new errors or warnings were introduced.",
    )

    return parser


def _run_audit(args: argparse.Namespace, out: TextIO) -> int:
    ignore_rules = [r.strip() for r in args.ignore.split(",") if r.strip()]
    report = audit_paths(
        args.paths,
        default_tz=args.tz,
        year=args.year,
        window_hours=args.window_hours,
        herd_threshold=args.herd_threshold,
        ignore_rules=ignore_rules,
    )
    if args.format == "json":
        out.write(format_report_json(report))
    elif args.format == "sarif":
        out.write(format_report_sarif(report, version=__version__))
    elif args.format == "markdown":
        out.write(format_report_markdown(report))
    else:
        out.write(format_report_text(report))

    fail_on = _parse_fail_on(args.fail_on)
    return 1 if report.has_failures(fail_on) else 0


def _run_explain(args: argparse.Namespace, out: TextIO) -> int:
    require_positive_int(args.year, "year", min_value=1970, max_value=2100)
    get_zoneinfo(args.tz)
    require_positive_int(args.next_count, "next", min_value=1, max_value=1000)
    expr = parse_cron(args.expression)
    impossible = has_impossible_calendar_date(expr)
    gap = min_interval_minutes(expr)
    anomalies = detect_dst_anomalies(expr, args.tz, args.year)
    now_utc = datetime(args.year, 1, 1, 0, 0, tzinfo=timezone.utc)
    upcoming = (
        []
        if (expr.is_reboot or (impossible and not expr.dow_restricted))
        else next_occurrences_utc(expr, args.tz, now_utc, count=args.next_count)
    )

    payload = {
        "expression": expr.raw,
        "description": describe_cron(expr),
        "timezone": args.tz,
        "year": args.year,
        "min_interval_minutes": gap,
        "impossible_calendar_date": impossible,
        "posix_dom_dow_or_trap": expr.dom_restricted and expr.dow_restricted,
        "dst_anomalies": [a.to_dict() for a in anomalies],
        "sample_runs_utc": [dt.strftime("%Y-%m-%dT%H:%MZ") for dt in upcoming],
    }

    if args.format == "json":
        out.write(json.dumps(payload, indent=2, allow_nan=False) + "\n")
        return 0

    lines = [
        f"Expression: {expr.raw}",
        f"Summary:    {payload['description']}",
        f"Timezone:   {args.tz} (year {args.year})",
        f"Min gap:    {f'{gap} minute(s)' if gap is not None else 'n/a'}",
    ]
    if impossible:
        lines.append("WARNING:    Impossible calendar date (never fires on selected month/day).")
    if payload["posix_dom_dow_or_trap"]:
        lines.append(
            "WARNING:    POSIX DOM+DOW OR trap (runs when EITHER day-of-month OR weekday matches)."
        )
    if anomalies:
        lines.append(f"DST risks ({len(anomalies)}):")
        for a in anomalies:
            lines.append(f"  - [{a.kind}] {a.local_wall_time}: {a.detail}")
    else:
        lines.append("DST risks:  None")
    if upcoming:
        lines.append(f"First {len(upcoming)} runs in {args.year} (UTC):")
        for dt in upcoming:
            lines.append(f"  - {dt.strftime('%Y-%m-%dT%H:%MZ')}")
    out.write("\n".join(lines) + "\n")
    return 0


def _run_diff(args: argparse.Namespace, out: TextIO) -> int:
    ignore_rules = [r.strip() for r in args.ignore.split(",") if r.strip()]
    before = audit_paths(
        [args.before],
        default_tz=args.tz,
        year=args.year,
        window_hours=args.window_hours,
        herd_threshold=args.herd_threshold,
        ignore_rules=ignore_rules,
    )
    after = audit_paths(
        [args.after],
        default_tz=args.tz,
        year=args.year,
        window_hours=args.window_hours,
        herd_threshold=args.herd_threshold,
        ignore_rules=ignore_rules,
    )
    diff = diff_reports(before, after, before_root=args.before, after_root=args.after)

    if args.format == "json":
        out.write(format_diff_json(diff))
    elif args.format == "markdown":
        out.write(format_diff_markdown(diff))
    else:
        out.write(format_diff_text(diff))

    if args.fail_on_regression and any(
        f.severity in (Severity.ERROR, Severity.WARNING) for f in diff.added_findings
    ):
        return 1
    return 0


def main(
    argv: Sequence[str] | None = None,
    *,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    """Library-callable CLI entry point (does not mutate global sys.stdout/sys.stderr)."""
    out = stdout if stdout is not None else sys.stdout
    err = stderr if stderr is not None else sys.stderr
    parser = _build_parser()

    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2

    try:
        if args.command == "audit":
            code = _run_audit(args, out)
        elif args.command == "explain":
            code = _run_explain(args, out)
        elif args.command == "diff":
            code = _run_diff(args, out)
        else:
            code = 2
        out.flush()
        return code
    except BrokenPipeError:
        return 0
    except CronAuditError as exc:
        try:
            err.write(f"cronaudit error: {exc}\n")
            err.flush()
        except BrokenPipeError:
            pass
        return 2


def entrypoint() -> None:
    """Console script entry point."""
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    raise SystemExit(main())
