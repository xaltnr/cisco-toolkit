import ipaddress
import tempfile
import unittest
from pathlib import Path

from diagnostics import (
    Evidence,
    diagnose_ping,
    find_route,
    parse_evidence_file,
    parse_interface_brief,
    parse_ospf_neighbors,
    parse_routes,
    ping_result,
)
from gui import finding_change


class CliParserTests(unittest.TestCase):
    def test_parse_connected_and_learned_routes_and_select_longest_match(self):
        routes = parse_routes(
            """\
Gateway of last resort is not set
C    10.0.12.0/30 is directly connected, GigabitEthernet0/1
O    192.168.0.0/16 [110/2] via 10.0.12.2, 00:00:12, GigabitEthernet0/1
O    192.168.20.0/24 [110/2] via 10.0.12.2, 00:00:12, GigabitEthernet0/1
"""
        )
        selected = find_route(routes, ipaddress.IPv4Address("192.168.20.11"))
        self.assertEqual(len(routes), 3)
        self.assertIsNotNone(selected)
        assert selected is not None
        self.assertEqual(str(selected.network), "192.168.20.0/24")
        self.assertEqual(selected.next_hop, "10.0.12.2")

    def test_parse_interface_status_and_ospf_adjacency(self):
        interfaces = parse_interface_brief(
            """\
Interface              IP-Address      OK? Method Status                Protocol
GigabitEthernet0/0      10.0.12.1       YES manual up                    up
GigabitEthernet0/1      unassigned      YES unset  administratively down down
"""
        )
        neighbors = parse_ospf_neighbors(
            """\
Neighbor ID     Pri   State           Dead Time   Address         Interface
2.2.2.2           1   FULL/DR         00:00:38    10.0.12.2       Gi0/1
"""
        )
        self.assertEqual(len(interfaces), 2)
        self.assertEqual(interfaces[1]["status"], "administratively down")
        self.assertEqual(interfaces[1]["protocol"], "down")
        self.assertEqual(neighbors[0]["state"], "FULL/DR")

    def test_parse_file_metadata_and_ios_prompt(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "cli.txt"
            path.write_text(
                "# DEVICE: R1\n# COMMAND: show ip route\nC 10.0.0.0/24 is directly connected, Gi0/0\n",
                encoding="utf-8",
            )
            evidence = parse_evidence_file(path)
            self.assertEqual(evidence[0].device, "R1")
            self.assertEqual(evidence[0].command, "show ip route")
            self.assertIn("10.0.0.0/24", evidence[0].output)

            path.write_text(
                "SW1#show ip interface brief\n"
                "Interface IP-Address OK? Method Status Protocol\n"
                "Vlan1 10.0.0.2 YES manual up up\n",
                encoding="utf-8",
            )
            evidence = parse_evidence_file(path)
            self.assertEqual(evidence[0].device, "SW1")
            self.assertEqual(evidence[0].command, "show ip interface brief")

    def test_running_config_file_uses_filename_for_default_hostname(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "SW-1.txt"
            path.write_text(
                "Switch#show running-config\n"
                "Current configuration : 20 bytes\n"
                "hostname Switch\n"
                "interface FastEthernet0/1\n",
                encoding="utf-8",
            )
            evidence = parse_evidence_file(path)
        self.assertEqual(evidence[0].device, "SW-1")
        self.assertEqual(evidence[0].command, "show running-config")

    def test_ping_result_does_not_count_unreachable_reply_as_success(self):
        result, _ = ping_result("Reply from 10.0.0.1: Destination host unreachable.")
        self.assertEqual(result, "failed")


class DiagnosisTests(unittest.TestCase):
    def test_removed_issue_is_marked_as_resolved(self):
        previous = {
            "severity": "Kritik",
            "explanation": "No route found",
        }
        current = {
            "severity": "Bilgi",
            "explanation": "The issue no longer appears",
        }
        self.assertEqual(finding_change(previous, current), "Düzeltildi")

    def test_missing_route_suggests_static_route_using_observed_peer_ip(self):
        evidence = [
            Evidence("R1", "show ip route", """\
C 192.168.10.0/24 is directly connected, GigabitEthernet0/0
C 10.0.12.0/30 is directly connected, GigabitEthernet0/1
"""),
            Evidence("R1", "show ip interface brief", """\
GigabitEthernet0/0 192.168.10.1 YES manual up up
GigabitEthernet0/1 10.0.12.1 YES manual up up
"""),
            Evidence("R2", "show ip route", """\
C 10.0.12.0/30 is directly connected, GigabitEthernet0/1
C 192.168.20.0/24 is directly connected, GigabitEthernet0/0
"""),
            Evidence("R2", "show ip interface brief", """\
GigabitEthernet0/1 10.0.12.2 YES manual up up
GigabitEthernet0/0 192.168.20.1 YES manual up up
"""),
        ]
        result = diagnose_ping("192.168.10.11", "192.168.20.11",
                               "R1#ping 192.168.20.11\nSuccess rate is 0 percent (0/5)",
                               evidence)
        route_finding = next(
            finding for finding in result["findings"]
            if finding["key"] == "missing-route-R1-192.168.20.11"
        )
        self.assertIn("ip route 192.168.20.0 255.255.255.0 10.0.12.2",
                      route_finding["commands"])

    def test_down_interface_gets_interface_specific_recommendation(self):
        result = diagnose_ping(
            "R1", "192.168.20.11", "Success rate is 0 percent (0/5)",
            [Evidence(
                "R1",
                "show ip interface brief",
                "GigabitEthernet0/2 10.0.20.1 YES manual administratively down down",
            )],
        )
        down = next(
            finding for finding in result["findings"]
            if finding["key"] == "interface-R1-GigabitEthernet0/2"
        )
        self.assertIn("interface GigabitEthernet0/2\n no shutdown", down["commands"])

    def test_unassigned_unused_interface_is_not_assumed_to_be_a_fault(self):
        result = diagnose_ping(
            "R1", "192.168.20.11", "Success rate is 0 percent (0/5)",
            [Evidence(
                "R1",
                "show ip interface brief",
                "GigabitEthernet0/2 unassigned YES unset administratively down down",
            )],
        )
        self.assertFalse(any(finding["key"] == "interface-R1-GigabitEthernet0/2"
                             for finding in result["findings"]))

    def test_ospf_without_full_neighbor_is_reported(self):
        result = diagnose_ping(
            "R1", "192.168.20.11", ".....",
            [Evidence(
                "R1",
                "show ip ospf neighbor",
                "Neighbor ID Pri State Dead Time Address Interface\n"
                "2.2.2.2 1 INIT/- 00:00:35 10.0.12.2 Gi0/1",
            )],
        )
        ospf = next(finding for finding in result["findings"]
                    if finding["key"] == "ospf-neighbor-R1")
        self.assertIn("INIT/-", ospf["explanation"])
        self.assertIn("show ip ospf interface", ospf["commands"])

    def test_invalid_target_is_rejected(self):
        with self.assertRaises(ValueError):
            diagnose_ping("PC1", "not-an-ip", ".....", [])


if __name__ == "__main__":
    unittest.main()
