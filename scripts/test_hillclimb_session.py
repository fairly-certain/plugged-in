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


if __name__ == "__main__":
    unittest.main()
