#!/usr/bin/env python3
"""ScreenLink Independent Opaque-Box E2E Test Runner (`tests/e2e/run_e2e.py`).

Pure Python 3 stdlib CLI runner enforcing:
- Progressive Tier 1..4 execution (`--tier 1|2|3|4|all`) + `--self-test` + `--list`
- Strict fail-closed execution & forbidden-skip interception (`unittest.SkipTest` -> FAIL)
- Per-test SIGALRM timeout enforcement & post-test orphan process cleanup
- Minimum tier threshold & 36/36 Feature ID coverage verification (when unfiltered)
- Structured console summary table & UTF-8 JSON gate report (`--json-out`)

Exit codes:
  0: All executed tests passed (total > 0, failed == 0, errors == 0, skipped == 0)
     and threshold/coverage invariants satisfied.
  1: One or more tests failed, errored, attempted a skip, or thresholds unmet.
  2: Invalid CLI arguments or 0 matched tests.
"""

from __future__ import annotations

import argparse
import datetime
import json
import math
import os
import platform
import signal
import sys
import tempfile
import time
import traceback
import unittest
from pathlib import Path
from typing import Any, Optional

# Ensure `tests.e2e.*` imports work regardless of CWD
_THIS_FILE = Path(__file__).resolve()
_REPO_ROOT = _THIS_FILE.parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from tests.e2e.lib import harness  # noqa: E402
from tests.e2e.lib.harness import (  # noqa: E402
    ALL_36_FEATURES,
    E2EFailure,
    ForbiddenSkipError,
    TestContext,
    TestRegistry,
    TestSpec,
    TestTimeoutError,
)
from tests.e2e.self_test import register_self_tests  # noqa: E402
from tests.e2e.tier1_features import register_tier1  # noqa: E402
from tests.e2e.tier2_boundaries import register_tier2  # noqa: E402
from tests.e2e.tier3_combinations import register_tier3  # noqa: E402
from tests.e2e.tier4_scenarios import register_tier4  # noqa: E402

TIER_MIN_THRESHOLDS: dict[str, int] = {
    "self-test": 15,
    "1": 36,
    "2": 20,
    "3": 8,
    "4": 10,
    "all": 74,
}


def build_registry() -> TestRegistry:
    reg = TestRegistry()
    register_self_tests(reg)
    register_tier1(reg)
    register_tier2(reg)
    register_tier3(reg)
    register_tier4(reg)
    return reg


def select_specs(
    reg: TestRegistry,
    *,
    self_test: bool,
    tier: str,
    filter_substr: Optional[str],
) -> list[TestSpec]:
    if self_test:
        specs = reg.specs(tier=0)
    elif tier == "all":
        specs = [s for s in reg.specs() if s.tier in (1, 2, 3, 4)]
    else:
        specs = reg.specs(tier=int(tier))

    if filter_substr:
        needle = filter_substr.lower()
        specs = [
            s
            for s in specs
            if needle in s.test_id.lower()
            or needle in s.name.lower()
            or any(needle in f.lower() for f in s.features)
        ]
    return specs


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="run_e2e.py",
        description="ScreenLink independent opaque-box E2E test suite runner.",
    )
    parser.add_argument(
        "--tier",
        choices=("1", "2", "3", "4", "all"),
        default="all",
        help="Tier(s) to execute or list (ignored when --self-test is set). Default: all.",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run independent crypto/protocol/harness self-tests (no host binary required).",
    )
    parser.add_argument(
        "--list",
        action="store_true",
        help="List matching tests and feature coverage without executing them.",
    )
    parser.add_argument(
        "--host-bin",
        default=None,
        help="Explicit path to screenlink-host binary (fails closed if missing/invalid).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=None,
        help="Global per-test timeout override in seconds (must be > 0).",
    )
    parser.add_argument(
        "--json-out",
        default=None,
        help="Write structured UTF-8 JSON report to this path.",
    )
    parser.add_argument(
        "--filter",
        default=None,
        help="Case-insensitive substring filter matching test_id, name, or Feature ID.",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Print per-test diagnostic notes and metrics even on PASS.",
    )
    parser.add_argument(
        "-x",
        "--fail-fast",
        action="store_true",
        help="Stop immediately after the first FAIL or ERROR.",
    )
    args = parser.parse_args(argv)
    if args.timeout is not None and (not math.isfinite(args.timeout) or args.timeout <= 0):
        parser.error("--timeout must be a finite number > 0")
    return args


def _alarm_handler(_signum: int, _frame: Any) -> None:
    raise TestTimeoutError("Per-test SIGALRM timeout exceeded")


def execute_single_test(
    spec: TestSpec,
    *,
    ports: harness.PortAllocator,
    android: harness.AndroidHelper,
    cargo: harness.CargoHelper,
    xvfb: harness.XvfbHelper,
    host_bin_override: Optional[str],
    timeout_override: Optional[float],
) -> dict[str, Any]:
    timeout_sec = timeout_override if timeout_override is not None else spec.default_timeout
    t0 = time.monotonic()
    status = "PASS"
    error_type: Optional[str] = None
    message = ""
    diagnostic_excerpt = ""
    was_skip_attempt = False

    with tempfile.TemporaryDirectory(prefix=f"sl_e2e_{spec.test_id}_") as td:
        ctx = TestContext(
            spec=spec,
            repo_root=_REPO_ROOT,
            tmp_dir=Path(td),
            ports=ports,
            android=android,
            cargo=cargo,
            xvfb=xvfb,
            host_bin_override=host_bin_override,
            deadline=t0 + timeout_sec,
        )

        prev_handler = signal.signal(signal.SIGALRM, _alarm_handler)
        signal.setitimer(signal.ITIMER_REAL, timeout_sec)
        try:
            spec.fn(ctx)
        except unittest.SkipTest as exc:
            status = "FAIL"
            was_skip_attempt = True
            error_type = "ForbiddenSkipError"
            message = f"Forbidden skip attempted: {exc}"
        except TestTimeoutError:
            status = "FAIL"
            error_type = "TestTimeoutError"
            message = f"Test {spec.test_id} exceeded timeout of {timeout_sec:.1f}s"
        except E2EFailure as exc:
            status = "FAIL"
            error_type = type(exc).__name__
            message = str(exc)
        except (AssertionError, Exception) as exc:  # noqa: BLE001
            # ProtocolError / HttpApiError / WebSocketError / AssertionError -> FAIL; unexpected bugs -> ERROR
            if isinstance(exc, (AssertionError, ConnectionError)) or type(exc).__name__ in {
                "ProtocolError",
                "ConnectionClosedError",
                "AeadAuthError",
                "CryptoSpecError",
                "HttpApiError",
                "WebSocketError",
                "WebSocketClosed",
                "TimeoutError",
            }:
                status = "FAIL"
            else:
                status = "ERROR"
            error_type = type(exc).__name__
            message = str(exc)
            diagnostic_excerpt = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))[-2000:]
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, prev_handler)
            reaped = harness.cleanup_all_active_hosts()
            if reaped > 0 and status == "PASS":
                status = "FAIL"
                error_type = "ProcessLeakError"
                message = f"Test leaked {reaped} unclosed screenlink-host process(es)"

        dur_ms = round((time.monotonic() - t0) * 1000.0, 2)
        if not diagnostic_excerpt and ctx.notes:
            diagnostic_excerpt = "\n".join(ctx.notes[-20:])

        return {
            "id": spec.test_id,
            "test_id": spec.test_id,
            "name": spec.name,
            "tier": spec.tier,
            "features": list(spec.features),
            "mode": spec.mode,
            "status": status,
            "duration_ms": dur_ms,
            "error_type": error_type,
            "message": message,
            "diagnostic_excerpt": diagnostic_excerpt,
            "metrics": dict(ctx.metrics),
            "notes": list(ctx.notes),
            "_skip_attempt": was_skip_attempt,
        }


def build_report(
    *,
    args: argparse.Namespace,
    results: list[dict[str, Any]],
    total_duration_ms: float,
) -> tuple[dict[str, Any], int]:
    mode = "self-test" if args.self_test else "tier"
    requested_key = "self-test" if args.self_test else args.tier

    total = len(results)
    passed = sum(1 for r in results if r["status"] == "PASS")
    failed = sum(1 for r in results if r["status"] == "FAIL")
    errors = sum(1 for r in results if r["status"] == "ERROR")
    skipped = sum(1 for r in results if r.get("_skip_attempt"))
    unfiltered = not bool(args.filter) and not (bool(args.fail_fast) and (failed + errors) > 0)

    # Per-tier tallies
    tiers_map: dict[str, dict[str, Any]] = {}
    for r in results:
        tk = "self-test" if r["tier"] == 0 else f"tier{r['tier']}"
        entry = tiers_map.setdefault(
            tk, {"total": 0, "passed": 0, "failed": 0, "errors": 0, "skipped": 0, "duration_ms": 0.0}
        )
        entry["total"] += 1
        if r["status"] == "PASS":
            entry["passed"] += 1
        elif r["status"] == "FAIL":
            entry["failed"] += 1
        else:
            entry["errors"] += 1
        if r.get("_skip_attempt"):
            entry["skipped"] += 1
        entry["duration_ms"] = round(entry["duration_ms"] + r["duration_ms"], 2)

    features_covered = sorted({f for r in results for f in r["features"]})
    feature_coverage: dict[str, list[str]] = {fid: [] for fid in ALL_36_FEATURES}
    for r in results:
        for fid in r["features"]:
            if fid in feature_coverage:
                feature_coverage[fid].append(f"{r['test_id']}:{r['status']}")

    # Threshold & 36/36 feature coverage check (when unfiltered)
    threshold_notes: list[str] = []
    threshold_met = True
    if unfiltered:
        min_req = TIER_MIN_THRESHOLDS.get(requested_key, 1)
        if total < min_req:
            threshold_met = False
            threshold_notes.append(f"Executed {total} tests < minimum threshold {min_req} for {requested_key}")
        if requested_key in ("1", "all"):
            missing_feats = [f for f in ALL_36_FEATURES if f not in features_covered]
            if missing_feats:
                threshold_met = False
                threshold_notes.append(f"Missing Feature ID coverage: {missing_feats}")

    verdict_ok = (
        total > 0
        and passed == total
        and failed == 0
        and errors == 0
        and skipped == 0
        and threshold_met
    )
    verdict = "PASS" if verdict_ok else "FAIL"
    exit_code = 0 if verdict_ok else 1

    clean_results = [{k: v for k, v in r.items() if not k.startswith("_")} for r in results]
    report = {
        "schema_version": 1,
        "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "mode": mode,
        "requested_tier": requested_key,
        "tier": requested_key,
        "filter": args.filter,
        "host_bin_arg": args.host_bin,
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "display": os.environ.get("DISPLAY", ""),
            "android_home": os.environ.get("ANDROID_HOME", ""),
        },
        "total": total,
        "passed": passed,
        "failed": failed,
        "errors": errors,
        "skipped": skipped,
        "duration_ms": round(total_duration_ms, 2),
        "threshold_met": threshold_met,
        "threshold_notes": threshold_notes,
        "summary": {
            "total": total,
            "passed": passed,
            "failed": failed,
            "errors": errors,
            "skipped": skipped,
            "duration_ms": round(total_duration_ms, 2),
            "threshold_met": threshold_met,
            "verdict": verdict,
        },
        "tiers": tiers_map,
        "features_covered": features_covered,
        "feature_coverage": feature_coverage,
        "results": clean_results,
    }
    return report, exit_code


def write_json_report(path_str: Optional[str], report: dict[str, Any]) -> None:
    if not path_str:
        return
    out_path = Path(path_str)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def print_summary_table(report: dict[str, Any]) -> None:
    print()
    print("=" * 84)
    print(f"{'Tier':<12} {'Total':>6} {'Passed':>7} {'Failed':>7} {'Errors':>7} {'Skipped':>8} {'Duration':>12}")
    print("-" * 84)
    for tk, row in report["tiers"].items():
        print(
            f"{tk:<12} {row['total']:>6} {row['passed']:>7} {row['failed']:>7} "
            f"{row['errors']:>7} {row['skipped']:>8} {row['duration_ms']:>10.1f}ms"
        )
    s = report["summary"]
    print("-" * 84)
    print(
        f"{'TOTAL':<12} {s['total']:>6} {s['passed']:>7} {s['failed']:>7} "
        f"{s['errors']:>7} {s['skipped']:>8} {s['duration_ms']:>10.1f}ms"
    )
    print("=" * 84)
    if report["threshold_notes"]:
        for note in report["threshold_notes"]:
            print(f"THRESHOLD VIOLATION: {note}")
    print(f"VERDICT: {s['verdict']}  (features covered: {len(report['features_covered'])}/36)")


def main(argv: Optional[list[str]] = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    reg = build_registry()
    specs = select_specs(
        reg,
        self_test=args.self_test,
        tier=args.tier,
        filter_substr=args.filter,
    )

    if not specs:
        print(
            f"ERROR: 0 tests matched (self_test={args.self_test}, tier={args.tier}, filter={args.filter!r})",
            file=sys.stderr,
        )
        return 2

    if args.list:
        covered: set[str] = set()
        for sp in specs:
            covered.update(sp.features)
            tier_lbl = "ST" if sp.tier == 0 else f"T{sp.tier}"
            feats = ",".join(sp.features)
            print(f"{sp.test_id:<7} [{tier_lbl}] ({sp.mode:<20}) [{feats}]  {sp.name}")
        print(f"\nListed {len(specs)} test(s); Feature IDs covered: {len(covered)}/{len(ALL_36_FEATURES)}")
        return 0

    ports = harness.PortAllocator()
    android = harness.AndroidHelper(_REPO_ROOT)
    cargo = harness.CargoHelper(_REPO_ROOT)
    xvfb = harness.XvfbHelper()

    results: list[dict[str, Any]] = []
    suite_t0 = time.monotonic()
    interrupted_sig: Optional[int] = None

    def _handle_term(signum: int, _frame: Any) -> None:
        nonlocal interrupted_sig
        interrupted_sig = signum
        harness.cleanup_all_active_hosts()
        raise KeyboardInterrupt(f"Received signal {signum}")

    prev_int = signal.signal(signal.SIGINT, _handle_term)
    prev_term = signal.signal(signal.SIGTERM, _handle_term)

    try:
        for sp in specs:
            res = execute_single_test(
                sp,
                ports=ports,
                android=android,
                cargo=cargo,
                xvfb=xvfb,
                host_bin_override=args.host_bin,
                timeout_override=args.timeout,
            )
            results.append(res)
            feats_s = ",".join(res["features"])
            print(
                f"[{res['status']:<5}] {res['test_id']:<7} ({res['duration_ms']:>7.1f} ms) "
                f"[{feats_s}]  {res['name']}",
                flush=True,
            )
            if res["status"] != "PASS":
                print(f"        {res['error_type']}: {res['message']}", flush=True)
                if args.verbose and res["diagnostic_excerpt"]:
                    for ln in res["diagnostic_excerpt"].splitlines()[:25]:
                        print(f"          | {ln}", flush=True)
                if args.fail_fast:
                    break
            elif args.verbose and (res["notes"] or res["metrics"]):
                if res["metrics"]:
                    print(f"        metrics={res['metrics']}", flush=True)
                for n in res["notes"]:
                    print(f"        note: {n}", flush=True)
    except KeyboardInterrupt:
        harness.cleanup_all_active_hosts()
        total_ms = (time.monotonic() - suite_t0) * 1000.0
        report, _ = build_report(args=args, results=results, total_duration_ms=total_ms)
        write_json_report(args.json_out, report)
        print_summary_table(report)
        return 143 if interrupted_sig == signal.SIGTERM else 130
    finally:
        signal.signal(signal.SIGINT, prev_int)
        signal.signal(signal.SIGTERM, prev_term)
        harness.cleanup_all_active_hosts()

    total_ms = (time.monotonic() - suite_t0) * 1000.0
    report, exit_code = build_report(args=args, results=results, total_duration_ms=total_ms)
    write_json_report(args.json_out, report)
    print_summary_table(report)
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
