from contextlib import contextmanager
import unittest
from unittest.mock import Mock, patch

from cisco_switch import (
    CiscoError,
    login_error,
    parse_interfaces,
    parse_table,
    read_interfaces,
    read_table,
    set_description,
    validate_endpoint,
)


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

INTERFACES = """Interface                      Status         Protocol Description
Gi1/0/2                        up             up       PC   lab
Gi0/0/0.10                     admin down     down     Old link
Vl20                           up             down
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


class InterfaceTests(unittest.TestCase):
    def setUp(self):
        self.session = Mock(prompt="Cisco#", exec_prompt="Cisco#")
        self.session.command.side_effect = self.command
        self.before = INTERFACES
        self.after = None
        self.has_written = False
        self.entered = "Cisco(config-subif)#"

        @contextmanager
        def connect(*_):
            yield self.session

        connection = patch("cisco_switch.ssh_session", connect)
        connection.start()
        self.addCleanup(connection.stop)
        self.endpoint = ("cisco.lab.example", "operator", 22)

    def command(self, command, _timeout, *, transition=False):
        if command in ("terminal length 0", "terminal width 511"):
            return ""
        if command == "show interfaces description":
            return self.after if self.has_written and self.after is not None else self.before
        if command == "configure terminal" and transition:
            self.session.prompt = "Cisco(config)#"
            return ""
        if command == "interface Gi0/0/0.10" and transition:
            self.session.prompt = self.entered
            return ""
        if command in ("description New link", "no description"):
            self.has_written = True
            return ""
        if command == "end" and transition:
            self.session.prompt = self.session.exec_prompt
            return ""
        raise AssertionError(f"Unexpected Cisco command {command!r}")

    def test_interfaces_parses_status_and_blanks_and_counts_unknown_rows(self):
        rows, unparsed = parse_interfaces(INTERFACES + "extra output\n" + "vl20 up up Duplicate\n")
        self.assertEqual(unparsed, 2)
        self.assertEqual(rows[0]["description"], "PC   lab")
        self.assertEqual(rows[1], {"name": "Gi0/0/0.10", "status": "admin down",
                                  "protocol": "down", "description": "Old link"})
        self.assertEqual(rows[2]["description"], "")
        with self.assertRaises(CiscoError):
            parse_interfaces("% Invalid input")

    def test_read_only_and_partial_results_remain_visible(self):
        self.session.prompt = "Cisco>"
        read_only = read_interfaces(*self.endpoint)
        self.assertFalse(read_only["canEdit"])
        self.assertEqual(len(read_only["interfaces"]), 3)
        self.session.prompt = "Cisco#"
        self.before += "extra output\n"
        partial = read_interfaces(*self.endpoint)
        self.assertFalse(partial["canEdit"])
        self.assertEqual(partial["unparsed"], 1)

    def test_write_and_remove_read_back_the_exact_interface(self):
        self.after = INTERFACES.replace("Old link", "New link")
        report = set_description(*self.endpoint, "Gi0/0/0.10", "Old link", "  New link  ")
        self.assertEqual(report["change"], {"interface": "Gi0/0/0.10", "before": "Old link", "after": "New link"})
        self.assertEqual([call.args[0] for call in self.session.command.call_args_list],
                         ["terminal length 0", "terminal width 511", "show interfaces description", "configure terminal",
                          "interface Gi0/0/0.10", "description New link", "end", "show interfaces description"])
        self.has_written = False
        self.before, self.after = self.after, INTERFACES.replace("Old link", "")
        self.session.command.reset_mock()
        cleared = set_description(*self.endpoint, "Gi0/0/0.10", "New link", "")
        self.assertEqual(cleared["interfaces"][1]["description"], "")
        self.assertIn("no description", [call.args[0] for call in self.session.command.call_args_list])

    def test_stale_partial_or_wrong_context_sends_no_description_command(self):
        with self.assertRaisesRegex(CiscoError, "Текущее описание изменилось"):
            set_description(*self.endpoint, "Gi0/0/0.10", "Stale", "New link")
        self.assertEqual(self.session.command.call_count, 3)
        self.before += "extra output\n"
        with self.assertRaisesRegex(CiscoError, "не полностью"):
            set_description(*self.endpoint, "Gi0/0/0.10", "Old link", "New link")
        self.before = INTERFACES
        self.entered = "Cisco(config)#"
        with self.assertRaisesRegex(CiscoError, "не открыл режим настройки"):
            set_description(*self.endpoint, "Gi0/0/0.10", "Old link", "New link")
        self.assertFalse(self.has_written)

    def test_invalid_input_is_rejected_before_cli(self):
        for interface, previous, desired in [("range Gi1/0/1 - 2", "", "New link"),
                                             ("Gi1/0/2", "", "x\nexit"),
                                             ("Gi1/0/2", "Принтер", "New link"),
                                             ("Gi1/0/2", "", "x" * 241)]:
            with self.subTest(interface=interface, previous=previous, desired=desired):
                with self.assertRaises(CiscoError):
                    set_description(*self.endpoint, interface, previous, desired)
        self.session.command.assert_not_called()

    def test_noop_and_unconfirmed_write_are_distinct(self):
        noop = set_description(*self.endpoint, "Gi0/0/0.10", "Old link", "Old link")
        self.assertNotIn("change", noop)
        self.assertFalse(self.has_written)
        with self.assertRaisesRegex(CiscoError, "Изменение не подтверждено"):
            set_description(*self.endpoint, "Gi0/0/0.10", "Old link", "New link")
        self.assertTrue(self.has_written)


if __name__ == "__main__":
    unittest.main()
