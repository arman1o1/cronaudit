"""Diffing utility to compare two AuditReport snapshots (e.g. PR base vs head)."""

from __future__ import annotations

import os
from collections import Counter
from pathlib import Path

from .models import AuditReport, DiffReport, Finding


def _infer_common_root(paths: list[str]) -> Path | None:
    """Infer a common parent directory for a report's file paths."""
    real_paths = [Path(p) for p in paths if p and not p.startswith("<")]
    if not real_paths:
        return None
    parents = [p.parent for p in real_paths]
    if len(parents) == 1:
        return parents[0]
    try:
        return Path(os.path.commonpath([str(p) for p in parents]))
    except ValueError:
        return None


def _normalize_source_path(source_path: str, root: Path | None) -> str:
    if not source_path or source_path.startswith("<"):
        return source_path
    p = Path(source_path)
    if root is not None:
        try:
            rel = p.resolve().relative_to(root.resolve())
            return rel.as_posix()
        except (OSError, ValueError):
            try:
                rel = p.relative_to(root)
                return rel.as_posix()
            except ValueError:
                pass
    return p.name


def _finding_key(finding: Finding, root: Path | None) -> tuple[str, str, str, str]:
    return (
        finding.rule_id,
        finding.severity.value,
        _normalize_source_path(finding.source_path, root),
        finding.job_name,
    )


def _diff_findings(
    before: tuple[Finding, ...],
    after: tuple[Finding, ...],
    *,
    before_root: Path | None,
    after_root: Path | None,
) -> tuple[tuple[Finding, ...], tuple[Finding, ...]]:
    """Compute added and resolved findings using path-normalized multiset fingerprints."""
    before_counts: Counter[tuple[str, str, str, str]] = Counter(
        _finding_key(f, before_root) for f in before
    )
    after_counts: Counter[tuple[str, str, str, str]] = Counter(
        _finding_key(f, after_root) for f in after
    )

    added: list[Finding] = []
    remaining_before = Counter(before_counts)
    for f in after:
        fp = _finding_key(f, after_root)
        if remaining_before[fp] > 0:
            remaining_before[fp] -= 1
        else:
            added.append(f)

    resolved: list[Finding] = []
    remaining_after = Counter(after_counts)
    for f in before:
        fp = _finding_key(f, before_root)
        if remaining_after[fp] > 0:
            remaining_after[fp] -= 1
        else:
            resolved.append(f)

    return tuple(added), tuple(resolved)


def diff_reports(
    before: AuditReport,
    after: AuditReport,
    *,
    before_root: str | Path | None = None,
    after_root: str | Path | None = None,
) -> DiffReport:
    """Compare two AuditReport instances and return a structured DiffReport."""
    b_root = (
        Path(before_root)
        if before_root is not None
        else _infer_common_root([j.source_path for j in before.jobs])
    )
    a_root = (
        Path(after_root)
        if after_root is not None
        else _infer_common_root([j.source_path for j in after.jobs])
    )
    # If root points to a single file rather than a directory, use its parent
    try:
        if b_root is not None and b_root.is_file():
            b_root = b_root.parent
        if a_root is not None and a_root.is_file():
            a_root = a_root.parent
    except OSError:
        pass

    before_names = {j.name for j in before.jobs}
    after_names = {j.name for j in after.jobs}

    added_jobs = tuple(sorted(after_names - before_names))
    removed_jobs = tuple(sorted(before_names - after_names))
    added_findings, resolved_findings = _diff_findings(
        before.findings,
        after.findings,
        before_root=b_root,
        after_root=a_root,
    )

    return DiffReport(
        added_jobs=added_jobs,
        removed_jobs=removed_jobs,
        added_findings=added_findings,
        resolved_findings=resolved_findings,
        peak_concurrency_before=before.peak_concurrency,
        peak_concurrency_after=after.peak_concurrency,
        errors_delta=after.error_count - before.error_count,
        warnings_delta=after.warning_count - before.warning_count,
    )
