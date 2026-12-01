from pathlib import Path, PureWindowsPath
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import upkeep
import windows_tasks


class InstalledWindowsPath(PureWindowsPath):
    def is_file(self):
        return self.name == "pythonw.exe"


class WindowsUpkeepTests(unittest.TestCase):
    def test_task_actions_quote_windows_paths_with_spaces(self):
        fields = windows_tasks.installation_fields(
            PureWindowsPath(r"C:\Net Lab\Agent"), InstalledWindowsPath(r"C:\Program Files\Python\python.exe"),
            PureWindowsPath(r"C:\User Data\Upkeep"), "0.0.0.0", 18080,
            ["--wire-profile", r"C:\Net Lab\Profiles\pc-a.json"],
        )
        self.assertEqual(fields["NETSWARM_PY"], r"C:\Program Files\Python\pythonw.exe")
        self.assertEqual(fields["NETSWARM_DEMO_ARGS"],
                         r'-B "C:\Net Lab\Agent\probe.py" serve --bind 0.0.0.0 --port 18080')
        self.assertEqual(fields["NETSWARM_AGENT_ARGS"], r'-B "C:\Net Lab\Agent\upkeep.py" run '
                         r'--state-dir "C:\User Data\Upkeep" --port 18080 --restart-windows-demo '
                         r'--wire-profile "C:\Net Lab\Profiles\pc-a.json"')

    @patch("windows_tasks.run")
    def test_windows_recovery_uses_the_fixed_demo_task_after_three_failures(self, run):
        with TemporaryDirectory() as folder:
            events = Mock()
            recovery = upkeep.Recovery(SimpleNamespace(restart_user_unit=None, state_dir=Path(folder)),
                                       "127.0.0.1:18080", {}, events)
            for _ in range(2):
                recovery.update({"measured": True, "ok": False}, Mock())
            run.assert_not_called()
            recovery.update({"measured": True, "ok": False}, Mock())
            run.assert_called_once_with(windows_tasks.RESTART, timeout=9)
            self.assertEqual(recovery.status["unit"], "NetSwarm-DemoHttp")
            self.assertEqual(recovery.status["state"], "verifying")
            recovery.update({"measured": True, "ok": True}, Mock())
            self.assertEqual(recovery.status["state"], "recovered")


if __name__ == "__main__":
    unittest.main()
