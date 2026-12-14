# cronaudit

Zero-dependency Python library and CLI for auditing scheduled jobs across **crontab**, **Kubernetes `CronJob`**, **`systemd` `.timer`**, and **GitHub Actions** workflows.

Scheduled jobs fail quietly in production: a `02:30` job silently vanishes on DST spring-forward, a `01:30` billing sweep runs twice on DST fall-back, a `0 9 13 * 5` schedule fires every Friday *and* every 13th (POSIX `OR` semantics), or a dozen services pile onto `00:00 UTC` at once. `cronaudit` catches these failure modes statically in CI using Python's built-in `zoneinfo` database – with zero runtime dependencies.

## Features

- **4 native schedule formats:** `crontab` / `/etc/cron.d`, multi-doc Kubernetes `CronJob` YAML, `systemd` `.timer` (`OnCalendar=`), and GitHub Actions `.github/workflows/*.yml`.
- **Exact IANA DST simulation:** Pinpoints spring-forward skipped runs (`CA002`) and fall-back duplicate runs (`CA003`) for any IANA timezone and year.
- **Fleet-wide thundering-herd simulator:** Normalizes every job's timezone to UTC and flags simultaneous firing bursts (`CA006`).
- **Scheduler-specific hygiene rules (`CA001`–`CA012`):** Impossible calendar dates (Feb 30), POSIX DOM/DOW `OR` traps, missing `flock` / `concurrencyPolicy` / `startingDeadlineSeconds`, GitHub Actions sub-5-minute throttling, `systemd` `RandomizedDelaySec` / `Persistent=true`, and silent `/dev/null` output discards.
- **CI-native outputs & diffing:** Terminal text, strict JSON, **SARIF 2.1.0** (for GitHub Code Scanning), Markdown PR summaries, and `cronaudit diff` for PR regression gates.

## Installation

Requires Python 3.10+. On Windows, install `tzdata` if your Python environment does not bundle IANA timezone data.

```bash
python -m pip install -e ".[dev]"
```

## Quickstart

### Audit a mixed schedule fleet

```bash
cronaudit audit examples/ --year 2026 --fail-on error
```

Emit SARIF 2.1.0 for GitHub Code Scanning or JSON for custom pipelines:

```bash
cronaudit audit examples/ --format sarif --fail-on none > cronaudit.sarif
cronaudit audit examples/ --format json --ignore CA011,CA012
```

### Explain a single cron expression and its DST risks

```bash
cronaudit explain "30 2 * * *" --tz America/New_York --year 2026
```

### Diff two schedule snapshots in CI

```bash
cronaudit diff path/to/before path/to/after --year 2026 --fail-on-regression
```

## Python API

```python
from cronaudit import Severity, audit_paths, detect_dst_anomalies, parse_cron

# Audit files or directories across all 4 formats
report = audit_paths(["examples/"], default_tz="UTC", year=2026, herd_threshold=3)
print(f"Jobs: {len(report.jobs)}, Errors: {report.error_count}, Peak herd: {report.peak_concurrency}")

for finding in report.findings:
    if finding.severity == Severity.ERROR:
        print(f"{finding.rule_id} [{finding.job_name}]: {finding.message}")

# Inspect exact DST anomalies for a single expression
expr = parse_cron("30 1 * * *")
for anomaly in detect_dst_anomalies(expr, "America/New_York", 2026):
    print(anomaly.kind, anomaly.local_wall_time, anomaly.utc_occurrences)
```

## Rule Reference

| Rule | Severity | Description |
| :--- | :--- | :--- |
| `CA001` | `error` | Invalid cron syntax, invalid timezone, or impossible calendar date (e.g. Feb 30, Apr 31) |
| `CA002` | `error` | DST spring-forward skipped execution in local timezone |
| `CA003` | `warning` | DST fall-back duplicate/ambiguous execution in local timezone |
| `CA004` | `warning` | POSIX DOM + DOW `OR` trap (both day-of-month and day-of-week restricted) |
| `CA005` | `warning` | High-frequency job (`<= 5m`) missing overlap guard (`flock` / `concurrencyPolicy` / `concurrency:`) |
| `CA006` | `warning` | Fleet-wide thundering herd (`>= N` jobs firing at the exact same UTC minute) |
| `CA007` | `info` | Midnight (`00:00`) execution with no jitter (`RandomizedDelaySec`) |
| `CA008` | `warning` | Kubernetes `CronJob` missing `concurrencyPolicy` or `startingDeadlineSeconds` |
| `CA009` | `warning` | GitHub Actions schedule faster than 5m minimum or at peak `00:00 UTC` |
| `CA010` | `info` | `systemd` `.timer` missing `RandomizedDelaySec=` or `Persistent=true` (daily+ timers) |
| `CA011` | `info` | Implicit local timezone when auditing against a DST-observing default timezone |
| `CA012` | `info` | Crontab command discards both stdout and stderr (`>/dev/null 2>&1`) |

## Architecture

```text
src/cronaudit/
├── cron_expr.py   # Strict 5-field POSIX/Vixie parser, macros, impossible-date & interval checks
├── parsers.py     # Zero-dep parsers for crontab, K8s CronJob, systemd .timer, GitHub Actions
├── simulator.py   # IANA zoneinfo DST transition solver & UTC fleet collision timeline
├── rules.py       # CA001-CA012 rule engine & directory discovery runner
├── diff.py        # Multiset finding & peak-concurrency regression differ
├── formatters.py  # Text, strict JSON (allow_nan=False), SARIF 2.1.0, and Markdown formatters
├── cli.py         # Library-callable CLI (audit, explain, diff)
└── models.py      # Frozen dataclasses for expressions, jobs, findings, and reports
```

## Development

```bash
ruff check src tests
ruff format --check src tests
pytest -v
```

## License

MIT – see [LICENSE](LICENSE).
