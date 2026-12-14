from contextlib import redirect_stdout
from io import StringIO
import json
import shutil
import tempfile
import unittest
from pathlib import Path

import main


class ConfigParserTests(unittest.TestCase):
    def test_parser_separates_global_vty_interface_and_ospf(self):
        config = """\
hostname R1
enable secret safely-hidden
!
interface GigabitEthernet0/0
 ip address 10.0.0.1 255.255.255.252
 no shutdown
!
line vty 0 4
 transport input ssh
 login local
!
router ospf 1
 network 10.0.0.0 0.0.0.3 area 0
"""
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "R1.txt"
            path.write_text(config, encoding="utf-8")
            parsed = main.parse_config(path)

        self.assertEqual(parsed["hostname"], "R1")
        self.assertIn("enable secret safely-hidden", parsed["global"])
        self.assertEqual(parsed["interfaces"]["GigabitEthernet0/0"][0],
                         "ip address 10.0.0.1 255.255.255.252")
        self.assertEqual(parsed["vty_blocks"], [["transport input ssh", "login local"]])
        self.assertEqual(parsed["ospf"], ["network 10.0.0.0 0.0.0.3 area 0"])

    def test_first_four_rules_pass_and_telnet_fails_vty_rule(self):
        rule_data = main.load_yaml(main.ROOT / "rules.yaml")
        parsed = {
            "hostname": "R1",
            "global": [
                "enable secret test",
                "service password-encryption",
                "banner motd #Authorized users only#",
            ],
            "vty_blocks": [["transport input telnet"]],
            "interfaces": {},
            "ospf": [],
        }
        findings = main.audit_device(parsed, {"role": "router", "interfaces": []},
                                    rule_data["rules"])
        by_id = {finding["id"]: finding for finding in findings}

        self.assertEqual(by_id["enable-secret"]["status"], "passed")
        self.assertEqual(by_id["password-encryption"]["status"], "passed")
        self.assertEqual(by_id["vty-ssh"]["status"], "failed")
        self.assertEqual(by_id["banner-motd"]["status"], "passed")
        self.assertEqual(by_id["rsa-key"]["status"], "unknown")

    def test_unused_interface_and_access_port_security_are_checked(self):
        parsed = {
            "hostname": "SW1",
            "global": [],
            "vty_blocks": [],
            "interfaces": {
                "FastEthernet0/1": ["switchport mode access"],
                "FastEthernet0/2": ["shutdown"],
            },
            "ospf": [],
        }
        findings = main.audit_device(
            parsed,
            {
                "role": "switch",
                "interfaces": [
                    {"name": "FastEthernet0/1", "used": True, "role": "access"},
                    {"name": "FastEthernet0/2", "used": False, "role": "access"},
                ],
            },
            [],
        )
        by_id = {finding["id"]: finding for finding in findings}

        self.assertEqual(by_id["port-security-FastEthernet0/1"]["status"], "failed")
        self.assertEqual(by_id["unused-FastEthernet0/2"]["status"], "passed")


class CrossDeviceTests(unittest.TestCase):
    def test_detects_duplicate_addresses_and_subnet_mismatch(self):
        def device(hostname, ip, mask, spec_role="router"):
            return {
                "hostname": hostname,
                "spec": {"role": spec_role},
                "findings": [],
                "parsed": {
                    "interfaces": {
                        "GigabitEthernet0/0": [f"ip address {ip} {mask}"],
                    },
                    "ospf": ["network 10.0.0.0 0.0.0.255 area 0"],
                },
            }

        first = device("R1", "10.0.0.1", "255.255.255.0")
        second = device("R2", "10.0.0.1", "255.255.255.252")
        main.add_cross_device_findings(
            [first, second],
            [{
                "a": {"device": "R1", "interface": "GigabitEthernet0/0"},
                "b": {"device": "R2", "interface": "GigabitEthernet0/0"},
            }],
        )

        first_findings = {finding["id"]: finding for finding in first["findings"]}
        self.assertEqual(first_findings["duplicate-ip-10.0.0.1"]["status"], "failed")
        self.assertEqual(
            first_findings["link-subnet-R1-R2"]["status"],
            "failed",
        )
        self.assertIn("ospf-GigabitEthernet0/0", first_findings)

    def test_layer_two_links_are_not_treated_as_ip_subnet_links(self):
        device = {
            "hostname": "SW1",
            "spec": {"role": "switch"},
            "findings": [],
            "parsed": {"interfaces": {"GigabitEthernet0/1": ["switchport mode trunk"]},
                       "ospf": []},
        }
        main.add_cross_device_findings(
            [device],
            [{
                "a": {"device": "SW1", "interface": "GigabitEthernet0/1"},
                "b": {"device": "missing", "interface": "GigabitEthernet0/1"},
                "check_subnet": False,
            }],
        )
        self.assertEqual(device["findings"], [])


class GenerationTests(unittest.TestCase):
    def test_generation_outputs_router_on_a_stick_and_telnet_lab_config(self):
        data = main.load_yaml(main.ROOT / "devices.yaml")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "templates").mkdir()
            template = main.ROOT / "templates" / "device_config.j2"
            (root / "templates" / template.name).write_text(
                template.read_text(encoding="utf-8"), encoding="utf-8"
            )
            main.generate_configs(data, root)
            router = (root / "generated" / "R1.txt").read_text(encoding="utf-8")
            switch = (root / "generated" / "SW1.txt").read_text(encoding="utf-8")
            (root / "configs").mkdir()
            (root / "reports").mkdir()
            (root / "templates" / "report.html.j2").write_text(
                (main.ROOT / "templates" / "report.html.j2").read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            shutil.copyfile(main.ROOT / "rules.yaml", root / "rules.yaml")
            shutil.copyfile(main.ROOT / "devices.yaml", root / "devices.yaml")
            for generated in (root / "generated").glob("*.txt"):
                shutil.copyfile(generated, root / "configs" / generated.name)
            main.audit_configs("integration", root)
            report = json.loads(
                (root / "reports" / "integration.json").read_text(encoding="utf-8")
            )

        self.assertIn("encapsulation dot1Q 10", router)
        self.assertIn("router ospf 1", router)
        self.assertIn("transport input telnet", router)
        self.assertIn("switchport access vlan 10", switch)
        self.assertNotIn("enable secret", router)
        devices = {device["hostname"]: device for device in report["devices"]}
        r1_findings = {finding["id"]: finding for finding in devices["R1"]["findings"]}
        self.assertEqual(r1_findings["vty-ssh"]["status"], "failed")
        self.assertEqual(r1_findings["link-subnet-R1-R2"]["status"], "passed")


class ReportComparisonTests(unittest.TestCase):
    def test_compare_reports_marks_fixed_and_new_failures(self):
        before = {
            "devices": [{
                "hostname": "R1",
                "findings": [
                    {"id": "ssh", "status": "failed"},
                    {"id": "banner", "status": "passed"},
                ],
            }]
        }
        after = {
            "devices": [{
                "hostname": "R1",
                "findings": [
                    {"id": "ssh", "status": "passed"},
                    {"id": "banner", "status": "failed"},
                ],
            }]
        }
        with tempfile.TemporaryDirectory() as directory:
            reports = Path(directory) / "reports"
            reports.mkdir()
            (reports / "before.json").write_text(json.dumps(before), encoding="utf-8")
            (reports / "after.json").write_text(json.dumps(after), encoding="utf-8")
            output = StringIO()
            with redirect_stdout(output):
                main.compare_reports("before", "after", Path(directory))

        self.assertIn("DÜZELTİLDİ: R1 — ssh", output.getvalue())
        self.assertIn("KALDI/YENİ HATA: R1 — banner", output.getvalue())


if __name__ == "__main__":
    unittest.main()
