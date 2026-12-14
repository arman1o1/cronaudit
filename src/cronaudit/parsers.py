"""Zero-dependency parsers for crontab, Kubernetes CronJob, systemd .timer, and GitHub Actions."""

from __future__ import annotations

import re
from pathlib import Path

from .exceptions import ScheduleValidationError
from .models import ScheduleJob, SourceFormat

_LOCK_PATTERNS = re.compile(r"(?:^|[;&|(\s])(?:flock|solo|lockrun|run-one|with-lock-ex)\b")
_DISCARD_OUTPUT_PATTERNS = re.compile(
    r"(?:>\s*/dev/null\s+2>&1|&>\s*/dev/null|2>&1\s+>\s*/dev/null)"
)
_ENV_LINE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$")

_SYSTEMD_SHORTHANDS: dict[str, str] = {
    "minutely": "* * * * *",
    "hourly": "0 * * * *",
    "daily": "0 0 * * *",
    "weekly": "0 0 * * 1",
    "monthly": "0 0 1 * *",
    "yearly": "0 0 1 1 *",
    "annually": "0 0 1 1 *",
    "quarterly": "0 0 1 1,4,7,10 *",
    "semiannually": "0 0 1 1,7 *",
}

_SYSTEMD_DOW_MAP: dict[str, str] = {
    "sun": "SUN",
    "mon": "MON",
    "tue": "TUE",
    "wed": "WED",
    "thu": "THU",
    "fri": "FRI",
    "sat": "SAT",
}


def _read_text_utf8_sig(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError) as exc:
        raise ScheduleValidationError(f"Failed to read {path}: {exc}") from exc


def _strip_yaml_scalar(raw: str) -> str:
    """Strip surrounding quotes and unquoted inline comments from a YAML scalar."""
    s = raw.strip()
    if not s:
        return ""
    if s[0] in ("'", '"'):
        quote = s[0]
        end_idx = s.find(quote, 1)
        if end_idx != -1:
            return s[1:end_idx]
        return s.strip(quote)
    # Unquoted scalar: strip inline comment preceded by whitespace
    comment_idx = s.find(" #")
    if comment_idx != -1:
        s = s[:comment_idx]
    return s.strip()


def _parse_duration_seconds(raw: str) -> int | None:
    """Parse systemd duration strings like '30s', '5m', '1h', '120' into seconds."""
    text = raw.strip().lower()
    if not text:
        return None
    if text.isascii() and text.isdigit():
        return int(text)
    total = 0
    matched_any = False
    for num_str, unit in re.findall(r"(\d+)\s*([a-z]+)", text):
        matched_any = True
        num = int(num_str)
        if unit in ("s", "sec", "second", "seconds"):
            total += num
        elif unit in ("m", "min", "minute", "minutes"):
            total += num * 60
        elif unit in ("h", "hr", "hour", "hours"):
            total += num * 3600
        elif unit in ("d", "day", "days"):
            total += num * 86400
        elif unit in ("ms", "msec"):
            total += max(0, num // 1000)
    return total if matched_any else None


def _derive_crontab_job_name(command: str, prev_comment: str | None, line_no: int) -> str:
    if prev_comment:
        cleaned = re.sub(r"^(?:job|name|task)\s*:\s*", "", prev_comment, flags=re.I).strip()
        if cleaned and len(cleaned) <= 60:
            return cleaned
    tokens = command.strip().split()
    for tok in tokens:
        if "=" in tok and not tok.startswith("-"):
            continue
        if tok in ("flock", "-n", "-w", "nice", "ionice", "timeout", "env", "sudo"):
            continue
        if tok.startswith("-"):
            continue
        base = Path(tok).name
        if base:
            return f"{base} (L{line_no})"
    return f"cron-job-L{line_no}"


def parse_crontab_text(
    text: str,
    source_path: str = "<crontab>",
    *,
    has_user_field: bool = False,
) -> list[ScheduleJob]:
    """Parse a standard user crontab or /etc/cron.d crontab into ScheduleJob items."""
    jobs: list[ScheduleJob] = []
    current_tz: str | None = None
    explicit_tz = False
    prev_comment: str | None = None

    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            prev_comment = None
            continue
        if line.startswith("#"):
            comment_body = line.lstrip("#").strip()
            if comment_body:
                prev_comment = comment_body
            continue

        env_match = _ENV_LINE.match(line)
        if env_match and not line.startswith("@"):
            key, val = env_match.group(1), _strip_yaml_scalar(env_match.group(2))
            if key in ("CRON_TZ", "TZ"):
                current_tz = val or None
                explicit_tz = bool(current_tz)
            continue

        parts = line.split()
        if parts[0].startswith("@"):
            if len(parts) < 2:
                prev_comment = None
                continue
            schedule = parts[0]
            cmd_start = 2 if (has_user_field and len(parts) >= 3) else 1
            command = " ".join(parts[cmd_start:])
        else:
            min_parts = 7 if has_user_field else 6
            if len(parts) < min_parts:
                prev_comment = None
                continue
            schedule = " ".join(parts[:5])
            cmd_start = 6 if has_user_field else 5
            command = " ".join(parts[cmd_start:])

        name = _derive_crontab_job_name(command, prev_comment, line_no)
        jobs.append(
            ScheduleJob(
                name=name,
                schedule=schedule,
                source_format=SourceFormat.CRONTAB,
                source_path=source_path,
                line_number=line_no,
                timezone=current_tz,
                explicit_timezone=explicit_tz,
                command=command,
                has_overlap_guard=bool(_LOCK_PATTERNS.search(command)),
                discards_output=bool(_DISCARD_OUTPUT_PATTERNS.search(command)),
            )
        )
        prev_comment = None

    return jobs


def parse_kubernetes_cronjobs_text(
    text: str,
    source_path: str = "<kubernetes.yaml>",
) -> list[ScheduleJob]:
    """Parse one or more Kubernetes CronJob manifests from multi-doc YAML text."""
    jobs: list[ScheduleJob] = []

    kind: str | None = None
    name: str | None = None
    namespace: str | None = None
    schedule: str | None = None
    schedule_line = 1
    timezone: str | None = None
    concurrency_policy: str | None = None
    starting_deadline: int | None = None
    suspended = False
    section: str | None = None
    section_indent = -1
    child_indent: int | None = None

    def _flush_doc() -> None:
        nonlocal kind, name, namespace, schedule, schedule_line, timezone
        nonlocal concurrency_policy, starting_deadline, suspended
        nonlocal section, section_indent, child_indent
        if kind == "CronJob" and schedule:
            tz_prefix = re.match(r"^(?:CRON_TZ|TZ)=(\S+)\s+(.+)$", schedule)
            if tz_prefix:
                if not timezone:
                    timezone = tz_prefix.group(1)
                schedule = tz_prefix.group(2).strip()
            full_name = f"{namespace}/{name}" if namespace and name else (name or "unnamed-cronjob")
            jobs.append(
                ScheduleJob(
                    name=full_name,
                    schedule=schedule,
                    source_format=SourceFormat.KUBERNETES,
                    source_path=source_path,
                    line_number=schedule_line,
                    timezone=timezone,
                    explicit_timezone=bool(timezone),
                    has_overlap_guard=concurrency_policy in ("Forbid", "Replace"),
                    concurrency_policy=concurrency_policy,
                    starting_deadline_seconds=starting_deadline,
                    suspended=suspended,
                )
            )
        kind = None
        name = None
        namespace = None
        schedule = None
        schedule_line = 1
        timezone = None
        concurrency_policy = None
        starting_deadline = None
        suspended = False
        section = None
        section_indent = -1
        child_indent = None

    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        if re.match(r"^---\s*(?:#.*)?$", raw_line):
            _flush_doc()
            schedule_line = line_no + 1
            continue
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))

        if indent == 0:
            section = None
            section_indent = -1
            child_indent = None
            if ":" in stripped:
                k, v = stripped.split(":", 1)
                k = k.strip()
                v = _strip_yaml_scalar(v)
                if k == "kind":
                    kind = v
                elif k in ("metadata", "spec") and not v:
                    section = k
                    section_indent = indent
            continue

        if section is not None and indent <= section_indent:
            section = None
            section_indent = -1
            child_indent = None

        if section is None or ":" not in stripped or stripped.startswith("-"):
            continue

        if child_indent is None:
            child_indent = indent
        if indent != child_indent:
            continue

        k, v = stripped.split(":", 1)
        k = k.strip()
        v = _strip_yaml_scalar(v)

        if section == "metadata":
            if k == "name":
                name = v
            elif k == "namespace":
                namespace = v
        elif section == "spec":
            if k == "schedule":
                schedule = v
                schedule_line = line_no
            elif k == "timeZone":
                timezone = v or None
            elif k == "concurrencyPolicy":
                concurrency_policy = v or None
            elif k == "startingDeadlineSeconds":
                if v.isascii() and v.isdigit():
                    starting_deadline = int(v)
            elif k == "suspend":
                suspended = v.lower() == "true"

    _flush_doc()
    return jobs


def _convert_systemd_dow(raw_dow: str) -> str:
    """Convert systemd weekday tokens (e.g. 'Mon..Fri', 'Mon,Wed') to cron DOW."""
    converted_parts: list[str] = []
    for part in raw_dow.split(","):
        part = part.strip()
        if ".." in part:
            start_s, end_s = part.split("..", 1)
            s_key = start_s.strip().lower()[:3]
            e_key = end_s.strip().lower()[:3]
            if s_key not in _SYSTEMD_DOW_MAP or e_key not in _SYSTEMD_DOW_MAP:
                raise ScheduleValidationError(f"Unsupported systemd weekday range: {raw_dow!r}")
            converted_parts.append(f"{_SYSTEMD_DOW_MAP[s_key]}-{_SYSTEMD_DOW_MAP[e_key]}")
        else:
            key = part.lower()[:3]
            if key not in _SYSTEMD_DOW_MAP:
                raise ScheduleValidationError(f"Unsupported systemd weekday: {raw_dow!r}")
            converted_parts.append(_SYSTEMD_DOW_MAP[key])
    return ",".join(converted_parts)


def _convert_systemd_field(token: str) -> str:
    """Convert a single systemd OnCalendar field (e.g. '00/15', '1..5', '*') to cron."""
    t = token.strip()
    if t == "*":
        return "*"
    t = t.replace("..", "-")
    try:
        if "/" in t:
            base, step = t.split("/", 1)
            if not (step.strip().isascii() and step.strip().isdigit()):
                raise ValueError("non-ascii or non-digit step")
            step_int = int(step)
            if step_int <= 0:
                raise ValueError("step must be positive")
            if base in ("*", "0", "00"):
                return f"*/{step_int}"
            if "-" in base:
                lo, hi = base.split("-", 1)
                return f"{int(lo)}-{int(hi)}/{step_int}"
            return f"{int(base)}/{step_int}"
        if "," in t:
            return ",".join(_convert_systemd_field(p) for p in t.split(","))
        if "-" in t:
            lo, hi = t.split("-", 1)
            return f"{int(lo)}-{int(hi)}"
        return str(int(t))
    except ValueError as exc:
        raise ScheduleValidationError(f"Unsupported systemd OnCalendar field: {token!r}") from exc


def systemd_oncalendar_to_cron(spec: str) -> tuple[str, str | None]:
    """Convert a systemd OnCalendar= specification into (5-field cron, optional timezone)."""
    cleaned = spec.strip()
    if not cleaned:
        raise ScheduleValidationError("systemd OnCalendar specification cannot be empty")
    lowered = cleaned.lower()
    if lowered in _SYSTEMD_SHORTHANDS:
        return _SYSTEMD_SHORTHANDS[lowered], None

    tokens = cleaned.split()
    tz: str | None = None
    dow = "*"

    # Trailing timezone (e.g. UTC or America/New_York)
    if (
        len(tokens) >= 2
        and ":" not in tokens[-1]
        and tokens[-1][0].isalpha()
        and ("/" in tokens[-1] or tokens[-1].upper() == "UTC")
    ):
        tz = tokens.pop()

    # Leading weekday (e.g. Mon..Fri)
    if tokens and not any(ch in tokens[0] for ch in ("-", ":")):
        first_lower = tokens[0].lower()
        if any(first_lower.startswith(d) for d in _SYSTEMD_DOW_MAP):
            dow = _convert_systemd_dow(tokens.pop(0))

    if not tokens:
        raise ScheduleValidationError(f"Unsupported systemd OnCalendar specification: {spec!r}")

    date_part = "*-*-*"
    time_part = "00:00:00"
    for tok in tokens:
        if "-" in tok:
            date_part = tok
        elif ":" in tok:
            time_part = tok
        else:
            raise ScheduleValidationError(
                f"Unsupported systemd OnCalendar token {tok!r} in {spec!r}"
            )

    date_fields = date_part.split("-")
    if len(date_fields) == 3:
        _, month_raw, dom_raw = date_fields
    elif len(date_fields) == 2:
        month_raw, dom_raw = date_fields
    else:
        raise ScheduleValidationError(f"Unsupported systemd OnCalendar date: {spec!r}")

    time_fields = time_part.split(":")
    if len(time_fields) < 2:
        raise ScheduleValidationError(f"Unsupported systemd OnCalendar time: {spec!r}")
    hour_raw, minute_raw = time_fields[0], time_fields[1]

    minute = _convert_systemd_field(minute_raw)
    hour = _convert_systemd_field(hour_raw)
    dom = _convert_systemd_field(dom_raw)
    month = _convert_systemd_field(month_raw)
    return f"{minute} {hour} {dom} {month} {dow}", tz


def parse_systemd_timer_text(
    text: str,
    source_path: str = "<unit.timer>",
) -> list[ScheduleJob]:
    """Parse a systemd .timer unit file into ScheduleJob items."""
    section = ""
    description: str | None = None
    unit_name: str | None = None
    on_calendars: list[tuple[int, str]] = []
    persistent: bool | None = None
    randomized_delay: int | None = None

    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip()
            continue
        if "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()

        if section == "Unit" and key == "Description":
            description = val
        elif section == "Timer":
            if key == "OnCalendar" and val:
                on_calendars.append((line_no, val))
            elif key == "Persistent":
                persistent = val.lower() in ("true", "yes", "1", "on")
            elif key == "RandomizedDelaySec":
                randomized_delay = _parse_duration_seconds(val)
            elif key == "Unit":
                unit_name = val

    base_name = unit_name or Path(source_path).stem
    jobs: list[ScheduleJob] = []
    for idx, (line_no, raw_cal) in enumerate(on_calendars):
        cron_str, tz = systemd_oncalendar_to_cron(raw_cal)
        job_name = base_name if len(on_calendars) == 1 else f"{base_name}[{idx + 1}]"
        jobs.append(
            ScheduleJob(
                name=job_name,
                schedule=cron_str,
                source_format=SourceFormat.SYSTEMD,
                source_path=source_path,
                line_number=line_no,
                timezone=tz,
                explicit_timezone=bool(tz),
                command=description or base_name,
                has_overlap_guard=True,  # systemd timers never overlap the same unit
                randomized_delay_seconds=randomized_delay,
                persistent=persistent,
                metadata={"raw_on_calendar": raw_cal},
            )
        )
    return jobs


def parse_github_actions_text(
    text: str,
    source_path: str = "<workflow.yml>",
) -> list[ScheduleJob]:
    """Parse scheduled cron triggers from a GitHub Actions workflow YAML file."""
    lines = text.splitlines()
    workflow_name = Path(source_path).stem
    has_concurrency = False
    has_timeout = False
    cron_entries: list[tuple[int, str]] = []

    in_schedule = False
    schedule_indent = -1

    for idx, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))

        if indent == 0:
            if stripped.startswith("name:"):
                parsed = _strip_yaml_scalar(stripped.split(":", 1)[1])
                if parsed:
                    workflow_name = parsed
            elif stripped.startswith("concurrency:"):
                has_concurrency = True

        if stripped.startswith("timeout-minutes:"):
            has_timeout = True

        if in_schedule and indent <= schedule_indent and not stripped.startswith("-"):
            in_schedule = False

        if stripped == "schedule:" or stripped.startswith("schedule:"):
            in_schedule = True
            schedule_indent = indent
            continue

        if in_schedule:
            cron_match = re.match(r"^-?\s*cron\s*:\s*(.+)$", stripped)
            if cron_match:
                expr = _strip_yaml_scalar(cron_match.group(1))
                if expr:
                    cron_entries.append((idx, expr))

    jobs: list[ScheduleJob] = []
    for i, (line_no, expr) in enumerate(cron_entries):
        name = workflow_name if len(cron_entries) == 1 else f"{workflow_name} (schedule #{i + 1})"
        jobs.append(
            ScheduleJob(
                name=name,
                schedule=expr,
                source_format=SourceFormat.GITHUB_ACTIONS,
                source_path=source_path,
                line_number=line_no,
                timezone="UTC",
                explicit_timezone=True,
                has_overlap_guard=has_concurrency,
                has_timeout=has_timeout,
            )
        )
    return jobs


def detect_format(path: Path, text: str) -> SourceFormat | None:
    """Detect the schedule file format from filename and content signatures."""
    suffix = path.suffix.lower()
    name_lower = path.name.lower()
    path_parts = [p.lower() for p in path.parts]

    if suffix == ".timer":
        return SourceFormat.SYSTEMD

    if suffix in (".yml", ".yaml"):
        if re.search(r"(?m)^kind\s*:\s*['\"]?CronJob\b['\"]?", text):
            return SourceFormat.KUBERNETES
        if (".github" in path_parts and "workflows" in path_parts) or (
            re.search(r"(?m)^\s*schedule\s*:", text) and re.search(r"cron\s*:", text)
        ):
            return SourceFormat.GITHUB_ACTIONS
        return None

    if suffix in (".cron", ".crontab") or "crontab" in name_lower or "cron.d" in path_parts:
        return SourceFormat.CRONTAB

    return None


def parse_file(path: Path) -> list[ScheduleJob]:
    """Parse a single schedule file, auto-detecting its format."""
    text = _read_text_utf8_sig(path)
    fmt = detect_format(path, text)
    if fmt is None:
        return []
    source_str = str(path)
    if fmt == SourceFormat.CRONTAB:
        has_user = (
            "cron.d" in [p.lower() for p in path.parts]
            or path.name == "crontab"
            and "etc" in path.parts
        )
        return parse_crontab_text(text, source_path=source_str, has_user_field=has_user)
    if fmt == SourceFormat.KUBERNETES:
        return parse_kubernetes_cronjobs_text(text, source_path=source_str)
    if fmt == SourceFormat.SYSTEMD:
        return parse_systemd_timer_text(text, source_path=source_str)
    if fmt == SourceFormat.GITHUB_ACTIONS:
        return parse_github_actions_text(text, source_path=source_str)
    return []


def discover_jobs(paths: list[str | Path]) -> list[ScheduleJob]:
    """Recursively discover and parse schedule files from a list of files or directories."""
    if not paths:
        raise ScheduleValidationError("At least one file or directory path is required")

    jobs: list[ScheduleJob] = []
    seen_files: set[Path] = set()

    for raw in paths:
        if isinstance(raw, str) and not raw.strip():
            raise ScheduleValidationError("Schedule path cannot be empty")
        try:
            p = Path(raw)
            if not p.exists():
                raise ScheduleValidationError(f"Path does not exist: {p}")
            if p.is_file():
                resolved = p.resolve()
                if resolved not in seen_files:
                    seen_files.add(resolved)
                    jobs.extend(parse_file(p))
            elif p.is_dir():
                for child in sorted(p.rglob("*")):
                    if not child.is_file():
                        continue
                    rel_parts = child.relative_to(p).parts
                    if any(
                        part in (".git", ".venv", "node_modules", "__pycache__")
                        for part in rel_parts
                    ):
                        continue
                    resolved = child.resolve()
                    if resolved not in seen_files:
                        seen_files.add(resolved)
                        jobs.extend(parse_file(child))
        except ScheduleValidationError:
            raise
        except (OSError, ValueError) as exc:
            raise ScheduleValidationError(f"Invalid or inaccessible path {raw!r}: {exc}") from exc

    return jobs
