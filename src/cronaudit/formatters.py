"""Output formatters for terminal text, strict JSON, SARIF 2.1.0, and Markdown."""

from __future__ import annotations

import json
from typing import Any

from .models import AuditReport, DiffReport, Severity
from .rules import RULE_CATALOG

_SARIF_LEVEL: dict[Severity, str] = {
    Severity.ERROR: "error",
    Severity.WARNING: "warning",
    Severity.INFO: "note",
}


def format_report_text(report: AuditReport) -> str:
    """Format an AuditReport for readable terminal output."""
    lines: list[str] = [
        f"cronaudit report ({len(report.jobs)} jobs, tz={report.default_timezone}, "
        f"year={report.simulation_year}, window={report.window_hours}h)",
        f"Summary: {report.error_count} error(s), {report.warning_count} warning(s), "
        f"{report.info_count} info(s) | peak collision: {report.peak_concurrency} job(s)",
    ]

    if not report.findings:
        lines.append("No issues found.")
        return "\n".join(lines) + "\n"

    lines.append("")
    for f in report.findings:
        sev = f.severity.value.upper().ljust(7)
        lines.append(f"[{sev}] {f.rule_id} {f.source_path}:{f.line_number} ({f.job_name})")
        lines.append(f"  {f.message}")
        if f.hint:
            lines.append(f"  Hint: {f.hint}")

    if report.collisions:
        lines.append("")
        lines.append(f"Top thundering-herd windows (>= {report.herd_threshold} jobs):")
        for bucket in report.collisions[:5]:
            preview = ", ".join(bucket.job_names[:5])
            suffix = f" (+{bucket.count - 5} more)" if bucket.count > 5 else ""
            lines.append(f"  - {bucket.utc_timestamp}: {bucket.count} jobs -> {preview}{suffix}")

    return "\n".join(lines) + "\n"


def format_report_json(report: AuditReport) -> str:
    """Serialize an AuditReport as strict JSON (NaN/Infinity disallowed)."""
    return json.dumps(report.to_dict(), indent=2, allow_nan=False) + "\n"


def format_report_sarif(report: AuditReport, version: str = "0.1.0") -> str:
    """Serialize an AuditReport as SARIF 2.1.0 for GitHub Code Scanning."""
    rules: list[dict[str, Any]] = []
    for rule_id, (sev, desc) in sorted(RULE_CATALOG.items()):
        rules.append(
            {
                "id": rule_id,
                "shortDescription": {"text": desc},
                "defaultConfiguration": {"level": _SARIF_LEVEL[sev]},
            }
        )

    results: list[dict[str, Any]] = []
    for f in report.findings:
        uri = f.source_path.replace("\\", "/")
        results.append(
            {
                "ruleId": f.rule_id,
                "level": _SARIF_LEVEL[f.severity],
                "message": {"text": f"{f.message} {f.hint}".strip()},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                            "region": {"startLine": max(1, f.line_number)},
                        }
                    }
                ],
            }
        )

    sarif: dict[str, Any] = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "cronaudit",
                        "version": version,
                        "informationUri": "https://github.com/arman1o1/cronaudit",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2, allow_nan=False) + "\n"


def format_report_markdown(report: AuditReport) -> str:
    """Format an AuditReport as a concise Markdown summary for PR comments."""
    lines: list[str] = [
        "## cronaudit Summary",
        "",
        f"- **Jobs audited:** {len(report.jobs)}",
        f"- **Errors:** {report.error_count} | **Warnings:** {report.warning_count} | **Info:** {report.info_count}",
        f"- **Peak simultaneous firing:** {report.peak_concurrency} job(s)",
        "",
    ]
    if not report.findings:
        lines.append("No schedule issues detected.")
        return "\n".join(lines) + "\n"

    lines.extend(
        [
            "| Severity | Rule | Location | Job | Message |",
            "| :--- | :--- | :--- | :--- | :--- |",
        ]
    )
    for f in report.findings:
        msg = f.message.replace("|", "\\|")
        loc = f"`{f.source_path}:{f.line_number}`"
        lines.append(
            f"| {f.severity.value.upper()} | `{f.rule_id}` | {loc} | {f.job_name} | {msg} |"
        )
    return "\n".join(lines) + "\n"


def format_diff_text(diff: DiffReport) -> str:
    """Format a DiffReport for terminal display."""
    lines: list[str] = [
        "cronaudit diff",
        f"Jobs: +{len(diff.added_jobs)} added, -{len(diff.removed_jobs)} removed",
        f"Findings: +{len(diff.added_findings)} added, -{len(diff.resolved_findings)} resolved "
        f"(errors delta: {diff.errors_delta:+d}, warnings delta: {diff.warnings_delta:+d})",
        f"Peak concurrency: {diff.peak_concurrency_before} -> {diff.peak_concurrency_after} "
        f"({diff.peak_concurrency_delta:+d})",
    ]
    if diff.added_findings:
        lines.append("")
        lines.append("New findings:")
        for f in diff.added_findings:
            lines.append(
                f"  + [{f.severity.value.upper()}] {f.rule_id} ({f.job_name}): {f.message}"
            )
    if diff.resolved_findings:
        lines.append("")
        lines.append("Resolved findings:")
        for f in diff.resolved_findings:
            lines.append(
                f"  - [{f.severity.value.upper()}] {f.rule_id} ({f.job_name}): {f.message}"
            )
    return "\n".join(lines) + "\n"


def format_diff_json(diff: DiffReport) -> str:
    """Serialize a DiffReport as strict JSON."""
    return json.dumps(diff.to_dict(), indent=2, allow_nan=False) + "\n"


def format_diff_markdown(diff: DiffReport) -> str:
    """Format a DiffReport as Markdown."""
    lines = [
        "## cronaudit Diff",
        "",
        f"- **Jobs:** +{len(diff.added_jobs)} / -{len(diff.removed_jobs)}",
        f"- **Findings:** +{len(diff.added_findings)} new / -{len(diff.resolved_findings)} resolved",
        f"- **Peak concurrency:** {diff.peak_concurrency_before} -> {diff.peak_concurrency_after} ({diff.peak_concurrency_delta:+d})",
    ]
    if diff.added_findings:
        lines.append("")
        lines.append("### New Findings")
        for f in diff.added_findings:
            lines.append(
                f"- **{f.rule_id}** ({f.severity.value.upper()}, `{f.job_name}`): {f.message}"
            )
    if diff.resolved_findings:
        lines.append("")
        lines.append("### Resolved Findings")
        for f in diff.resolved_findings:
            lines.append(f"- ~~**{f.rule_id}** ({f.job_name}): {f.message}~~")
    return "\n".join(lines) + "\n"
