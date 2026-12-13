"""Regression checks for the session driver's pass/fail decisions. No live peers."""

import runpy
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

driver = runpy.run_path(str(Path(__file__).with_name("hillclimb-session.py")))


class SessionWorkspaceTests(unittest.TestCase):
    def test_record_uses_private_workspace_even_with_a_linked_checkout(self):
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp).absolute()
            linked = workspace / "plugged-in"
            linked.symlink_to(Path(__file__).resolve().parents[1], target_is_directory=True)
            script = runpy.run_path(str(linked / "scripts/hillclimb-session.py"))
            bench = workspace / "fairly-certain-internal/products/plugged-in/benchmarks"
            self.assertEqual(script["RESULTS_JSONL"], bench / "results.jsonl")
            self.assertEqual(script["RUNS_DIR"], bench / "runs")
            self.assertEqual(script["RATCHETS_JSON"], bench / "ratchets.json")
            errors = StringIO()
            with redirect_stderr(errors), self.assertRaises(SystemExit):
                script["main"](["--record"])
            self.assertIn("requires the private benchmark checkout", errors.getvalue())
            self.assertFalse(bench.exists())


class SessionVerdictTests(unittest.TestCase):
    def test_one_failed_frame_survives_aggregation(self):
        good = {"psnr_db": 39, "barcode_ok": True, "passes_lan_gate": True}
        for bad in [{"psnr_db": 26, "passes_lan_gate": False}, {"barcode_ok": False}]:
            runs = [{"static_visual": score} for score in [good, good, good | bad]]
            combined = driver["aggregate_static_visual"](runs)
            self.assertEqual(combined["psnr_db"], 39)
            self.assertEqual(
                driver["gate_failures"]({"static_visual": combined}, False),
                ["STATIC_VISUAL_FAILED"],
            )
        self.assertEqual(driver["gate_failures"]({}, False), [])

    def test_legacy_hover_echo_has_no_zone_evidence(self):
        run = {"hover_oracle": {"matched": 20}}
        self.assertEqual(
            driver["aggregate_hover_oracle"]([run])["matched_with_zone"], 0
        )

    def test_cleanup_never_converts_failure_to_success(self):
        run = driver["run_legacy_session"]
        node = driver["parse_node_spec"]("local")
        args = SimpleNamespace(
            duration=1,
            runs=1,
            dry_run=False,
            mode="session-e2e",
            source="synthetic",
            workload="static_idle",
            real_injector=False,
            netem=None,
        )
        with tempfile.TemporaryDirectory() as tmp:
            for outcome in ("clean", "nonzero", "timeout", "spawn_error"):
                with self.subTest(outcome=outcome):
                    listener = Mock(returncode=0)
                    listener.poll.return_value = 0
                    listener.communicate.return_value = ("", "")
                    dialer = Mock(returncode=int(outcome == "nonzero"))
                    dialer.poll.return_value = dialer.returncode
                    dialer.communicate.return_value = ("", "")
                    if outcome == "timeout":
                        dialer.communicate.side_effect = subprocess.TimeoutExpired(
                            "dialer", 1
                        )
                    spawn = Mock(
                        side_effect=[
                            listener,
                            OSError("unavailable")
                            if outcome == "spawn_error"
                            else dialer,
                        ]
                    )
                    cleanup = Mock()
                    with (
                        patch.dict(
                            run.__globals__,
                            {
                                "build_role_command": Mock(return_value=[]),
                                "spawn_on_node": spawn,
                                "terminate_proc": Mock(return_value=("", "")),
                                "cleanup_remote_node": cleanup,
                            },
                        ),
                        patch("time.sleep"),
                        redirect_stdout(StringIO()),
                        redirect_stderr(StringIO()),
                    ):
                        passed = run(
                            args=args,
                            run_idx=1,
                            run_dir=Path(tmp),
                            direction="viewer-dials-host",
                            host_node=node,
                            viewer_node=node,
                            host_bin="",
                            viewer_bin="",
                            host_bind="",
                            host_dial="",
                            viewer_bind="",
                            viewer_dial="",
                            listen_port=0,
                            host_trace_remote="",
                            viewer_trace_remote="",
                            host_flight_remote=None,
                            viewer_flight_remote=None,
                            analyzer_bin=Path("unused"),
                            adb_bin=None,
                            adb_serials={},
                        )
                    self.assertEqual(cleanup.call_count, 2)
                    self.assertEqual(passed, outcome == "clean")

    def test_compare_scorecards_catches_fake_speedup_regressions(self):
        compare = driver["compare_scorecards"]
        base = {
            "handshake_ms": 120.0,
            "time_to_first_frame_ms": 400.0,
            "static_visual": {
                "psnr_db": 40.0,
                "ssim": 0.999,
                "barcode_ok": True,
                "passes_lan_gate": True,
            },
            "domain_audit": {
                "viewer_received_frames": 300,
                "viewer_presented_frames": 300,
                "unattributed_drops": 0,
            },
            "hover_oracle": {
                "reaction_p50_ms": 40.0,
                "reaction_p95_ms": 55.0,
                "wrong_matches": 0,
                "p95_censored_by_misses": False,
            },
        }
        # Genuine TTFF improvement with all guardrails intact passes.
        better = {
            **base,
            "time_to_first_frame_ms": 280.0,
        }
        res_ok = compare(base, better)
        self.assertFalse(res_ok["has_regression"])
        ttff_row = next(m for m in res_ok["metrics"] if m["metric"] == "time_to_first_frame_ms")
        self.assertEqual(ttff_row["status"], "WIN")

        # SSIM below 0.97 fails even though 0.96 vs 0.999 is under 5% relative diff.
        bad_ssim = {
            **better,
            "static_visual": {**base["static_visual"], "ssim": 0.96},
        }
        self.assertTrue(compare(base, bad_ssim)["has_regression"])

        # Dropping presented frames, unattributed drops, or censored hover p95 fails.
        for bad_cand in (
            {**better, "domain_audit": {**base["domain_audit"], "viewer_presented_frames": 250}},
            {**better, "domain_audit": {**base["domain_audit"], "unattributed_drops": 1}},
            {**better, "hover_oracle": {**base["hover_oracle"], "p95_censored_by_misses": True}},
            {**better, "telemetry_gap": True},
        ):
            self.assertTrue(compare(base, bad_cand)["has_regression"])


if __name__ == "__main__":
    unittest.main()
