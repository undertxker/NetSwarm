from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import subprocess
import unittest
from unittest.mock import Mock, patch

from upkeep import Recovery


FAILED = {"measured": True, "ok": False}
HEALTHY = {"measured": True, "ok": True}
TARGET = "127.0.0.1:8080"


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.args = SimpleNamespace(state_dir=Path(directory.name), restart_user_unit="example.service")
        self.events = Mock()
        self.persist = Mock()
        self.recovery = Recovery(self.args, TARGET, {}, self.events)

    @patch("upkeep.subprocess.run")
    def test_only_three_measured_failures_trigger_restart_and_probe_confirms(self, restart):
        self.recovery.update(FAILED, self.persist)
        self.recovery.update(FAILED, self.persist)
        self.recovery.update({"measured": False, "ok": False}, self.persist)
        self.recovery.update(FAILED, self.persist)
        self.recovery.update(FAILED, self.persist)
        restart.assert_not_called()
        self.recovery.update(FAILED, self.persist)
        self.assertEqual(restart.call_args.args[0][-2:], ["restart", "example.service"])
        self.assertEqual(self.recovery.status["state"], "verifying")
        self.recovery.update(HEALTHY, self.persist)
        self.events.assert_any_call("recovery_confirmed", unit="example.service", attempt=1)
        self.assertEqual(self.recovery.status["attempts"], 0)

    @patch("upkeep.subprocess.run")
    def test_pause_and_persistent_restart_budget(self, restart):
        self.recovery.pause.touch()
        for _ in range(4):
            self.recovery.update(FAILED, self.persist)
        self.assertEqual(self.recovery.status["state"], "paused")
        restart.assert_not_called()
        self.recovery.pause.unlink()
        for _ in range(6):
            self.recovery.update(FAILED, self.persist)
        restart.assert_called_once()
        restored = Recovery(self.args, TARGET, {"recovery": self.recovery.status, "target": TARGET}, self.events)
        for _ in range(3):
            restored.update(FAILED, self.persist)
        self.assertEqual(restored.status["attempts"], 1)
        restart.assert_called_once()

    @patch("upkeep.subprocess.run", side_effect=subprocess.CalledProcessError(1, "systemctl", stderr="error"))
    def test_rejected_restart_does_not_claim_recovery(self, restart):
        for _ in range(3):
            self.recovery.update(FAILED, self.persist)
        self.assertEqual(self.recovery.status["state"], "restart_failed")
        self.recovery.update(HEALTHY, self.persist)
        self.assertEqual(self.recovery.status["state"], "restored")


if __name__ == "__main__":
    unittest.main()
