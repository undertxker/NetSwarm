import unittest

from transit_lab import isolation_status, message_integrity


class TransitTests(unittest.TestCase):
    def test_timeout_without_counter_does_not_confirm_block(self):
        self.assertEqual(isolation_status("success", "success", "timeout", "success", 0), "unknown")

    def test_both_control_paths_must_work(self):
        self.assertEqual(isolation_status("success", "timeout", "timeout", "success", 1), "unknown")
        self.assertEqual(isolation_status("timeout", "success", "timeout", "success", 1), "unknown")
        self.assertEqual(isolation_status("success", "success", "timeout", "timeout", 1), "unknown")

    def test_certificate_rejection_still_confirms_the_firewall_was_crossed(self):
        self.assertEqual(isolation_status("success", "success", "certificate_rejected", "success", 0), "attention")

    def test_corroborated_drop_passes(self):
        self.assertEqual(isolation_status("success", "success", "timeout", "success", 1), "pass")

    def test_integrity_and_replay_are_independent(self):
        self.assertEqual(message_integrity(), {"original": "accepted", "changed": "integrity_rejected", "repeat": "replay_rejected"})
