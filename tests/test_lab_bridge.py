import unittest
from unittest.mock import patch

from dashboard import lab_bridge


def running_nodes():
    return {lab_bridge.container(node): ("running", node) for node in lab_bridge.NODES}


def interfaces_by_node():
    interfaces = {node: {f"{node}:lo": ({"UP"}, 1, None)} for node in lab_bridge.NODES}
    for index, (first, second) in enumerate(lab_bridge.LINKS.values(), start=10):
        interfaces[first.split(":")[0]][first] = ({"UP"}, index * 2, index * 2 + 1)
        interfaces[second.split(":")[0]][second] = ({"UP"}, index * 2 + 1, index * 2)
    return interfaces


class LabRecoveryTests(unittest.TestCase):
    def test_restores_stopped_nodes_and_only_missing_links_and_configuration(self):
        states = running_nodes()
        states[lab_bridge.container("r2")] = ("exited", "r2")
        interfaces = interfaces_by_node()
        del interfaces["r4"]["r4:eth3"]
        del interfaces["server"]["server:eth1"]

        routes = {
            "10.77.4.0/24": "10.77.4.0/24 via 10.77.1.1 dev eth1\n",
            "10.77.1.0/24": "",
        }

        def execute(command, *_args, **_kwargs):
            if "show" in command:
                return routes[command[-1]]
            return ""

        with patch.object(lab_bridge, "inspect_ports", side_effect=interfaces.get), \
             patch.object(lab_bridge, "ipv4_addresses", side_effect=[
                 {"client:eth1": ["10.77.1.2/24"]}, {}
             ]), patch.object(lab_bridge, "run_required", side_effect=execute) as run:
            lab_bridge.restore_topology(states)

        changes = [args[0] for args, _ in run.call_args_list if "show" not in args[0]]
        self.assertEqual(changes, [
            ("docker", "start", "clab-netswarm-r2"),
            ("containerlab", "tools", "veth", "create", "-a", "clab-netswarm-r4:eth3", "-b",
             "clab-netswarm-server:eth1"),
            ("docker", "exec", "clab-netswarm-server", "ip", "addr", "replace",
             "10.77.4.2/24", "dev", "eth1"),
            ("docker", "exec", "clab-netswarm-server", "ip", "route", "replace",
             "10.77.1.0/24", "via", "10.77.4.1", "dev", "eth1"),
        ])

    def test_preserves_an_already_wired_topology_and_existing_host_routes(self):
        addresses = {"client": {"client:eth1": ["10.77.1.3/24"]}, "server": {"server:eth1": ["10.77.4.2/24"]}}
        with patch.object(lab_bridge, "inspect_ports", side_effect=interfaces_by_node().get), \
             patch.object(lab_bridge, "ipv4_addresses", side_effect=addresses.get), \
             patch.object(lab_bridge, "run_required", return_value="existing route\n") as run:
            lab_bridge.restore_topology(running_nodes())
        self.assertEqual([entry.args[0][4:] for entry in run.call_args_list], [
            ("-4", "route", "show", "exact", "10.77.4.0/24"),
            ("-4", "route", "show", "exact", "10.77.1.0/24"),
        ])

    def test_reports_conflicting_ports_before_changing_any_link(self):
        for orphan in (True, False):
            with self.subTest(orphan=orphan):
                interfaces = interfaces_by_node()
                if orphan:
                    del interfaces["r4"]["r4:eth3"]
                else:
                    interfaces["r4"]["r4:eth3"] = ({"UP"}, 99, 98)
                with patch.object(lab_bridge, "inspect_ports", side_effect=interfaces.get), \
                     patch.object(lab_bridge, "run_required") as run:
                    with self.assertRaisesRegex(RuntimeError, "r4:eth3.*server:eth1"):
                        lab_bridge.restore_topology(running_nodes())
                run.assert_not_called()

    def test_reports_missing_containers_before_starting_anything(self):
        states = running_nodes()
        del states[lab_bridge.container("r3")]
        with patch.object(lab_bridge, "run_required") as run:
            with self.assertRaisesRegex(RuntimeError, "отсутствуют контейнеры r3"):
                lab_bridge.restore_topology(states)
        run.assert_not_called()
