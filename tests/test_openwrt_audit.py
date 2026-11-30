import unittest

from openwrt_audit import audit_firewall


BASE = b"""package firewall
config defaults
 option input REJECT
 option forward DROP
config zone
 option name wan
 option input REJECT
config zone
 option name lan
config zone
 option name guest
"""
PROFILE = {"external": ["wan"], "protected": ["lan"], "isolated": ["guest"]}


class FirewallAuditTests(unittest.TestCase):
    def test_disabled_forward_does_not_change_path(self):
        source = BASE + b"""config forwarding
 option src guest
 option dest lan
 option enabled 0
"""
        result = audit_firewall(source, PROFILE)
        self.assertEqual([row["status"] for row in result["paths"]], ["pass", "pass"])

    def test_forward_exception_has_name_and_family(self):
        source = BASE + b"""config rule
 option name 'IPv6 control traffic'
 option src wan
 option dest '*'
 option target ACCEPT
 option proto icmp
 option family ipv6
"""
        result = audit_firewall(source, PROFILE)
        self.assertEqual(result["paths"][0]["status"], "attention")
        exception, = result["exceptions"]
        self.assertEqual(exception["name"], "IPv6 control traffic")
        self.assertEqual(exception["family"], "ipv6")

    def test_includes_do_not_prove_isolation(self):
        source = BASE + b"""config include
 option path '/does-not-exist/firewall.nft'
"""
        result = audit_firewall(source, PROFILE)
        self.assertEqual([row["status"] for row in result["paths"]], ["unknown", "unknown"])

    def test_publication_without_zone_is_not_assumed_local(self):
        source = BASE + b"""config redirect
 option src wan
 option dest_ip 192.0.2.10
 option src_dport 10443
"""
        result = audit_firewall(source, PROFILE)
        self.assertEqual(result["paths"][0]["status"], "unknown")
        self.assertEqual(result["exceptions"][0]["destination"], "Зона не указана")

    def test_missing_zone_is_unknown_and_overlap_is_rejected(self):
        report = audit_firewall(BASE, {**PROFILE, "isolated": ["iot"]})
        self.assertEqual(report["paths"][-1]["status"], "unknown")
        with self.assertRaises(ValueError):
            audit_firewall(BASE, {**PROFILE, "isolated": ["lan"]})
