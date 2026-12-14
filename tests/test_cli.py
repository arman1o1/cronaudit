"""End-to-end CLI tests for audit, explain, diff, and error handling."""

from __future__ import annotations

import io
import json
from pathlib import Path

from cronaudit.cli import main


def test_cli_audit_json_and_sarif_and_exit_codes(tmp_path: Path) -> None:
    cron_file = tmp_path / "prod.crontab"
    cron_file.write_text(
        "CRON_TZ=America/New_York\n30 2 * * * /usr/local/bin/nightly.sh\n",
        encoding="utf-8",
    )

    out = io.StringIO()
    err = io.StringIO()
    code = main(
        ["audit", str(cron_file), "--year", "2026", "--format", "json", "--fail-on", "error"],
        stdout=out,
        stderr=err,
    )
    assert code == 1
    assert err.getvalue() == ""
    data = json.loads(out.getvalue())
    assert data["summary"]["errors"] == 1
    assert data["findings"][0]["rule_id"] == "CA002"

    # With --fail-on none, exit code is 0
    out_sarif = io.StringIO()
    code_sarif = main(
        ["audit", str(cron_file), "--year", "2026", "--format", "sarif", "--fail-on", "none"],
        stdout=out_sarif,
        stderr=io.StringIO(),
    )
    assert code_sarif == 0
    sarif = json.loads(out_sarif.getvalue())
    assert sarif["version"] == "2.1.0"


def test_cli_explain_text_and_json() -> None:
    out = io.StringIO()
    code = main(
        ["explain", "30 1 * * *", "--tz", "America/New_York", "--year", "2026", "--format", "json"],
        stdout=out,
        stderr=io.StringIO(),
    )
    assert code == 0
    payload = json.loads(out.getvalue())
    assert len(payload["dst_anomalies"]) == 1
    assert payload["dst_anomalies"][0]["kind"] == "fall_back_double"
    assert len(payload["sample_runs_utc"]) == 5

    out_text = io.StringIO()
    code_text = main(
        ["explain", "0 9 13 * 5", "--tz", "UTC", "--year", "2026"],
        stdout=out_text,
        stderr=io.StringIO(),
    )
    assert code_text == 0
    assert "POSIX DOM+DOW OR trap" in out_text.getvalue()


def test_cli_diff_fail_on_regression(tmp_path: Path) -> None:
    before_dir = tmp_path / "before"
    after_dir = tmp_path / "after"
    before_dir.mkdir()
    after_dir.mkdir()

    (before_dir / "app.crontab").write_text("CRON_TZ=UTC\n15 4 * * * /bin/ok\n", encoding="utf-8")
    (after_dir / "app.crontab").write_text(
        "CRON_TZ=America/New_York\n30 2 * * * /bin/risky\n", encoding="utf-8"
    )

    out = io.StringIO()
    code = main(
        ["diff", str(before_dir), str(after_dir), "--year", "2026", "--fail-on-regression"],
        stdout=out,
        stderr=io.StringIO(),
    )
    assert code == 1
    assert "CA002" in out.getvalue()


def test_cli_invalid_path_and_invalid_tz_return_exit_2() -> None:
    err = io.StringIO()
    code = main(["audit", "/nonexistent/path/cron"], stdout=io.StringIO(), stderr=err)
    assert code == 2
    assert "cronaudit error:" in err.getvalue()

    err2 = io.StringIO()
    code2 = main(
        ["explain", "0 0 * * *", "--tz", "Invalid/Zone"], stdout=io.StringIO(), stderr=err2
    )
    assert code2 == 2
    assert "Unknown IANA timezone" in err2.getvalue()

    # @reboot and impossible-date validation should still reject invalid year/tz/next
    for bad_argv in [
        ["explain", "@reboot", "--year", "0"],
        ["explain", "@reboot", "--tz", "Invalid/Zone"],
        ["explain", "@reboot", "--next", "0"],
        ["explain", "0 0 30 2 *", "--next", "-1"],
        ["audit", ""],
        ["audit", "bad<path>|*?\n"],
    ]:
        err_bad = io.StringIO()
        assert main(bad_argv, stdout=io.StringIO(), stderr=err_bad) == 2
        assert "cronaudit error:" in err_bad.getvalue()
