"""Custom exceptions and shared validation helpers for cronaudit."""

from __future__ import annotations

import math


class CronAuditError(ValueError):
    """Base error for cronaudit parsing, validation, and auditing failures."""


class CronParseError(CronAuditError):
    """Raised when a cron or calendar expression cannot be parsed."""


class ScheduleValidationError(CronAuditError):
    """Raised when a schedule file, timezone, or CLI numeric parameter is invalid."""


def require_finite_float(
    value: float,
    name: str,
    *,
    min_value: float | None = None,
    max_value: float | None = None,
) -> float:
    """Validate that a numeric value is finite and within optional bounds."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ScheduleValidationError(f"{name} must be a finite number, got {value!r}")
    numeric = float(value)
    if not math.isfinite(numeric):
        raise ScheduleValidationError(f"{name} must be finite, got {value!r}")
    if min_value is not None and numeric < min_value:
        raise ScheduleValidationError(f"{name} must be >= {min_value}, got {numeric}")
    if max_value is not None and numeric > max_value:
        raise ScheduleValidationError(f"{name} must be <= {max_value}, got {numeric}")
    return numeric


def require_positive_int(
    value: int,
    name: str,
    *,
    min_value: int = 1,
    max_value: int | None = None,
) -> int:
    """Validate that an integer parameter is within bounds."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ScheduleValidationError(f"{name} must be an integer, got {value!r}")
    if value < min_value:
        raise ScheduleValidationError(f"{name} must be >= {min_value}, got {value}")
    if max_value is not None and value > max_value:
        raise ScheduleValidationError(f"{name} must be <= {max_value}, got {value}")
    return value
