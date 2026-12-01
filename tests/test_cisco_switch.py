from contextlib import contextmanager
import unittest
from unittest.mock import Mock, patch

from cisco_switch import CiscoError, login_error, parse_table, read_table, validate_endpoint


MODERN = """
          Mac Address Table
-------------------------------------------
Vlan    Mac Address       Type        Ports
----    -----------       --------    -----
 All    0180.c200.0000    STATIC      CPU
  10    00aa.00bb.00cc    DYNAMIC     Gi1/0/2
  11    00aa.00bb.00cc    DYNAMIC     Gi1/0/3
  20    aaaa.bbbb.cccc    STATIC      Gi1/0/8,
                                      Gi1/0/9
Total Mac Addresses for this criterion: 4
"""

LEGACY = """
Dynamic Addresses Count: 1
Total MAC addresses: 2
Non-static Address Table:
Destination Address  Address Type  VLAN  Destination Port
-------------------  ------------  ----  --------------------
0011.2233.4455         Dynamic       1   FastEthernet0/3
Static Address Table:
Destination Address  Address Type  VLAN  Destination Port
-------------------  ------------  ----  --------------------
0180.c200.0000         Self          1   Vlan1
"""


class TableTests(unittest.TestCase):
    def test_modern_table_preserves_vlan_and_multiple_ports(self):
        report = parse_table(MODERN)
        self.assertTrue(report["recognized"])
        self.assertEqual(report["reported"], 4)
        self.assertEqual(report["unparsed"], 0)
        self.assertEqual([row["vlan"] for row in report["entries"]], ["All", "10", "11", "20"])
        self.assertEqual(report["entries"][1]["mac"], report["entries"][2]["mac"])
        self.assertEqual(report["entries"][-1]["ports"], ["Gi1/0/8", "Gi1/0/9"])

    def test_legacy_table_supports_header_order_and_counter_before_rows(self):
        report = parse_table(LEGACY)
        self.assertEqual(report["reported"], 2)
        self.assertEqual(report["unparsed"], 0)
        self.assertEqual(report["entries"][0], {"mac": "0011.2233.4455", "type": "DYNAMIC", "vlan": "1",
                                               "ports": ["FastEthernet0/3"]})

    def test_empty_and_unsupported_outputs_are_distinct(self):
        empty = parse_table("Vlan Mac Address Type Ports\n----\nTotal Mac Addresses for this criterion: 0")
        self.assertTrue(empty["recognized"])
        self.assertEqual(empty["entries"], [])
        unknown = parse_table("Different table format\n01:02:03:04:05:06")
        self.assertFalse(unknown["recognized"])
        partial = parse_table(MODERN + "more entries in a different format")
        self.assertEqual(partial["unparsed"], 1)
        self.assertEqual(partial["reported"], 4)

    def test_rejects_endpoint_arguments_and_distinguishes_ssh_trust(self):
        validate_endpoint("fe80::2%en0", "lab-reader", 22)
        validate_endpoint("switch.lab.example", "lab-reader", 2222)
        with self.assertRaises(CiscoError):
            validate_endpoint("-oProxyCommand=", "someone", 22)
        with self.assertRaises(CiscoError):
            validate_endpoint("localhost", "-x", 22)
        self.assertIn("неизвестен", login_error("Host key verification failed."))
        self.assertIn("изменился", login_error("WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!"))

    def test_fallback_follows_unsupported_syntax_only(self):
        session = Mock(prompt="Switch#")

        @contextmanager
        def connect(*_):
            yield session

        with patch("cisco_switch.ssh_session", connect):
            session.command.side_effect = ["", "% Invalid input detected at '^' marker.", LEGACY]
            report = read_table("switch.lab.example", "reader", 22)
            self.assertEqual(report["command"], "show mac-address-table")
            self.assertEqual([call.args[0] for call in session.command.call_args_list],
                             ["terminal length 0", "show mac address-table", "show mac-address-table"])
            session.command.reset_mock(side_effect=True)
            session.command.side_effect = ["", "% Command authorization failed."]
            with self.assertRaisesRegex(CiscoError, "отказал"):
                read_table("switch.lab.example", "reader", 22)
            self.assertEqual(session.command.call_count, 2)


if __name__ == "__main__":
    unittest.main()
