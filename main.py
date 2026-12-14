from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
from pathlib import Path
from typing import Any

import yaml
from jinja2 import Environment, FileSystemLoader, StrictUndefined, select_autoescape


ROOT = Path(__file__).resolve().parent
SEVERITY_WEIGHT = {"Kritik": 25, "Orta": 10, "Düşük": 5}
STATUS_LABEL = {"passed": "GEÇTİ", "failed": "KALDI", "unknown": "DOĞRULANAMADI"}


def load_yaml(path: Path) -> dict[str, Any]:
    """Load a YAML mapping and report malformed or empty input clearly."""
    with path.open(encoding="utf-8") as file:
        data = yaml.safe_load(file)
    if not isinstance(data, dict):
        raise ValueError(f"{path} geçerli bir YAML nesnesi içermiyor.")
    return data


def parse_config(path: Path) -> dict[str, Any]:
    """Parse the config sections needed by this project's audit rules."""
    parsed: dict[str, Any] = {
        "hostname": None,
        "global": [],
        "vty_blocks": [],
        "interfaces": {},
        "ospf": [],
    }
    section: str | None = None
    current_interface: str | None = None
    current_vty: list[str] | None = None

    with path.open(encoding="utf-8", errors="replace") as file:
        for raw_line in file:
            command = raw_line.strip()
            if not command or command.startswith("!"):
                section = None
                current_interface = None
                current_vty = None
                continue

            if command.lower().startswith("interface "):
                current_interface = command.split(maxsplit=1)[1]
                parsed["interfaces"].setdefault(current_interface, [])
                section = "interface"
                current_vty = None
                continue

            if command.lower().startswith("line vty"):
                current_vty = []
                parsed["vty_blocks"].append(current_vty)
                section = "vty"
                current_interface = None
                continue

            if command.lower().startswith("router ospf"):
                section = "ospf"
                current_interface = None
                current_vty = None
                continue

            if command.lower().startswith(("line ", "router ")):
                section = "other"
                current_interface = None
                current_vty = None
                continue

            if raw_line[:1].isspace():
                if section == "interface" and current_interface:
                    parsed["interfaces"][current_interface].append(command)
                elif section == "vty" and current_vty is not None:
                    current_vty.append(command)
                elif section == "ospf":
                    parsed["ospf"].append(command)
                continue

            section = None
            current_interface = None
            current_vty = None
            parsed["global"].append(command)
            hostname_match = re.match(r"hostname\s+(\S+)", command, re.IGNORECASE)
            if hostname_match:
                parsed["hostname"] = hostname_match.group(1)

    return parsed


def make_finding(
    finding_id: str,
    name: str,
    status: str,
    severity: str,
    message: str,
    remediation: str,
) -> dict[str, Any]:
    if status not in STATUS_LABEL:
        raise ValueError(f"Geçersiz bulgu durumu: {status}")
    return {
        "id": finding_id,
        "name": name,
        "status": status,
        "status_label": STATUS_LABEL[status],
        "severity": severity,
        "message": message,
        "remediation": remediation,
    }


def audit_device(
    parsed: dict[str, Any],
    device_spec: dict[str, Any],
    rules: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []

    for rule in rules:
        check = rule["check"]
        if check == "external_evidence":
            status = "unknown"
            message = (
                "RSA anahtarları genellikle running-config içinde görünmez. "
                "Packet Tracer CLI'da belirtilen show komutunun çıktısını ayrıca doğrulayın."
            )
        elif check == "vty_ssh":
            blocks = parsed["vty_blocks"]
            status = (
                "passed"
                if blocks
                and all(
                    any(re.fullmatch(rule["pattern"], command, re.IGNORECASE) for command in block)
                    for block in blocks
                )
                else "failed"
            )
            message = (
                "Tüm VTY bloklarında SSH taşıması etkin."
                if status == "passed"
                else "En az bir VTY bloğunda yalnızca SSH etkin değil."
            )
        else:
            commands = parsed.get(rule["scope"], [])
            matched = re.search(
                rule["pattern"],
                "\n".join(commands),
                flags=re.IGNORECASE | re.MULTILINE,
            ) is not None
            status = "passed" if matched else "failed"
            message = (
                "Gerekli yapılandırma bulundu."
                if matched
                else "Gerekli yapılandırma bulunamadı."
            )

        findings.append(make_finding(
            rule["id"], rule["name"], status, rule["severity"],
            message, rule["remediation"],
        ))

    hostname = parsed["hostname"]
    is_default_hostname = not hostname or hostname.lower() in {"router", "switch"}
    findings.append(make_finding(
        "hostname",
        "Varsayılan hostname kullanılmıyor",
        "failed" if is_default_hostname else "passed",
        "Düşük",
        f"Hostname: {hostname or 'tanımlı değil'}",
        "hostname <CIHAZ_ADI>",
    ))

    configured_interfaces = parsed["interfaces"]
    for interface in device_spec.get("interfaces", []):
        interface_name = interface["name"]
        commands = configured_interfaces.get(interface_name, [])
        role = interface.get("role", "")

        if not interface.get("used", False):
            is_shutdown = any(command.lower() == "shutdown" for command in commands)
            findings.append(make_finding(
                f"unused-{interface_name}",
                f"Kullanılmayan arayüz {interface_name} kapalı",
                "passed" if is_shutdown else "failed",
                "Orta",
                (
                    "Arayüz shutdown durumda."
                    if is_shutdown
                    else "Arayüz kapalı değil veya running-config içinde shutdown yok."
                ),
                f"interface {interface_name} ardından shutdown",
            ))

        if device_spec.get("role") == "switch" and role == "access" and interface.get("used"):
            port_security = any(
                re.match(r"switchport port-security(?:\s|$)", command, re.IGNORECASE)
                for command in commands
            )
            findings.append(make_finding(
                f"port-security-{interface_name}",
                f"{interface_name} port-security etkin",
                "passed" if port_security else "failed",
                "Orta",
                (
                    "Port-security bulundu."
                    if port_security
                    else "Port-security bulunamadı."
                ),
                f"interface {interface_name} ardından switchport port-security",
            ))

    return findings


def get_interface_ip(commands: list[str]) -> ipaddress.IPv4Interface | None:
    for command in commands:
        match = re.match(r"ip address\s+(\S+)\s+(\S+)", command, re.IGNORECASE)
        if match:
            try:
                return ipaddress.IPv4Interface(f"{match.group(1)}/{match.group(2)}")
            except ipaddress.AddressValueError as error:
                raise ValueError(f"Geçersiz arayüz IP adresi: {command}") from error
    return None


def ospf_network_matches(address: ipaddress.IPv4Address, command: str) -> bool:
    match = re.match(
        r"network\s+(\S+)\s+(\S+)\s+area\s+\S+",
        command,
        re.IGNORECASE,
    )
    if not match:
        return False
    try:
        network = int(ipaddress.IPv4Address(match.group(1)))
        wildcard = int(ipaddress.IPv4Address(match.group(2)))
    except ipaddress.AddressValueError:
        return False
    mask = (~wildcard) & 0xFFFFFFFF
    return (int(address) & mask) == (network & mask)


def add_cross_device_findings(devices: list[dict[str, Any]], links: list[dict[str, Any]]) -> None:
    address_owners: dict[str, list[dict[str, Any]]] = {}
    devices_by_name = {device["hostname"]: device for device in devices}

    for device in devices:
        for interface_name, commands in device["parsed"]["interfaces"].items():
            address = get_interface_ip(commands)
            if address:
                address_owners.setdefault(str(address.ip), []).append({
                    "device": device,
                    "interface": interface_name,
                })

    for ip, owners in address_owners.items():
        if len(owners) < 2:
            continue
        for owner in owners:
            owner["device"]["findings"].append(make_finding(
                f"duplicate-ip-{ip}",
                "Cihazlar arasında IP adresi benzersiz",
                "failed",
                "Kritik",
                f"{ip} birden fazla arayüzde kullanılıyor.",
                "Çakışan arayüzlere benzersiz IP adresleri atayın.",
            ))

    for device in devices:
        if device["spec"].get("role") != "router":
            continue
        for interface_name, commands in device["parsed"]["interfaces"].items():
            address = get_interface_ip(commands)
            if not address:
                continue
            matched = any(
                ospf_network_matches(address.ip, command)
                for command in device["parsed"]["ospf"]
            )
            device["findings"].append(make_finding(
                f"ospf-{interface_name}",
                f"OSPF network arayüzü kapsıyor: {interface_name}",
                "passed" if matched else "failed",
                "Orta",
                (
                    "Arayüz IP'si bir OSPF network komutuyla eşleşiyor."
                    if matched
                    else "Arayüz IP'sini kapsayan OSPF network komutu bulunamadı."
                ),
                "router ospf <PID> altında uygun network ve wildcard komutu ekleyin.",
            ))

    for link in links:
        if not link.get("check_subnet", True):
            continue
        endpoints: list[ipaddress.IPv4Interface | None] = []
        missing_endpoint = False
        for endpoint_key in ("a", "b"):
            endpoint = link[endpoint_key]
            device = devices_by_name.get(endpoint["device"])
            if device is None:
                missing_endpoint = True
                break
            commands = device["parsed"]["interfaces"].get(endpoint["interface"], [])
            endpoints.append(get_interface_ip(commands))

        same_subnet = (
            not missing_endpoint
            and len(endpoints) == 2
            and all(endpoints)
            and endpoints[0].network == endpoints[1].network
        )
        status = "passed" if same_subnet else "failed"
        message = (
            "Bağlantının iki ucu aynı IP subnet'inde."
            if same_subnet
            else "Bağlantı uçlarından IP bilgisi eksik veya subnet'ler farklı."
        )
        for endpoint_key in ("a", "b"):
            device = devices_by_name.get(link[endpoint_key]["device"])
            if device is not None:
                device["findings"].append(make_finding(
                    f"link-subnet-{link['a']['device']}-{link['b']['device']}",
                    "Bağlı arayüzler aynı subnet'te",
                    status,
                    "Kritik",
                    message,
                    "Bağlantının iki ucunda uyumlu IP adresi ve subnet mask kullanın.",
                ))


def calculate_score(findings: list[dict[str, Any]]) -> int:
    penalty = sum(
        SEVERITY_WEIGHT.get(finding["severity"], 0)
        for finding in findings
        if finding["status"] == "failed"
    )
    return max(0, 100 - penalty)


def summarize_findings(findings: list[dict[str, Any]]) -> dict[str, int]:
    return {
        status: sum(finding["status"] == status for finding in findings)
        for status in STATUS_LABEL
    }


def make_environment(template_dir: Path, *, html: bool = False) -> Environment:
    return Environment(
        loader=FileSystemLoader(template_dir),
        undefined=StrictUndefined,
        autoescape=select_autoescape(["html"]) if html else False,
        trim_blocks=True,
        lstrip_blocks=True,
    )


def generate_configs(device_data: dict[str, Any], root: Path = ROOT) -> None:
    devices = device_data.get("devices")
    if not isinstance(devices, list) or not devices:
        raise ValueError("devices.yaml içinde boş olmayan bir 'devices' listesi olmalı.")
    env = make_environment(root / "templates")
    template = env.get_template("device_config.j2")
    output_dir = root / "generated"
    output_dir.mkdir(parents=True, exist_ok=True)

    for device in devices:
        output = template.render(device=device).strip() + "\n"
        target = output_dir / f"{device['hostname']}.txt"
        target.write_text(output, encoding="utf-8")
        print(f"Üretildi: {target.relative_to(root)}")


def audit_configs(label: str, root: Path = ROOT) -> None:
    rule_data = load_yaml(root / "rules.yaml")
    device_data = load_yaml(root / "devices.yaml")
    rules = rule_data.get("rules")
    specs = device_data.get("devices")
    if not isinstance(rules, list) or not isinstance(specs, list):
        raise ValueError("rules.yaml ve devices.yaml beklenen listeleri içermiyor.")
    specs_by_hostname = {spec["hostname"]: spec for spec in specs}
    config_dir = root / "configs"
    config_files = sorted(config_dir.glob("*.txt"))
    if not config_files:
        raise FileNotFoundError(f"{config_dir} içinde denetlenecek .txt config bulunamadı.")

    results: list[dict[str, Any]] = []
    for config_path in config_files:
        parsed = parse_config(config_path)
        hostname = parsed["hostname"] or config_path.stem
        spec = specs_by_hostname.get(hostname, {
            "hostname": hostname,
            "role": "unknown",
            "interfaces": [],
        })
        results.append({
            "hostname": hostname,
            "parsed": parsed,
            "spec": spec,
            "findings": audit_device(parsed, spec, rules),
        })

    add_cross_device_findings(results, device_data.get("links", []))
    for device in results:
        device["score"] = calculate_score(device["findings"])
        device["counts"] = summarize_findings(device["findings"])
        for finding in device["findings"]:
            print(f"[{finding['status_label']}] {device['hostname']}: {finding['name']}")

    report_devices = [
        {
            "hostname": device["hostname"],
            "score": device["score"],
            "counts": device["counts"],
            "findings": device["findings"],
        }
        for device in results
    ]
    report_dir = root / "reports"
    report_dir.mkdir(parents=True, exist_ok=True)
    html = make_environment(root / "templates", html=True).get_template(
        "report.html.j2"
    ).render(devices=report_devices)
    (report_dir / f"{label}.html").write_text(html, encoding="utf-8")
    (report_dir / f"{label}.json").write_text(
        json.dumps({"devices": report_devices}, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    print(f"HTML raporu: reports/{label}.html")


def compare_reports(before_label: str, after_label: str, root: Path = ROOT) -> None:
    reports_dir = root / "reports"
    before_path = reports_dir / f"{before_label}.json"
    after_path = reports_dir / f"{after_label}.json"
    before = json.loads(before_path.read_text(encoding="utf-8"))
    after = json.loads(after_path.read_text(encoding="utf-8"))

    def statuses(report: dict[str, Any]) -> dict[tuple[str, str], str]:
        return {
            (device["hostname"], finding["id"]): finding["status"]
            for device in report["devices"]
            for finding in device["findings"]
        }

    old_statuses = statuses(before)
    new_statuses = statuses(after)
    for key in sorted(old_statuses.keys() | new_statuses.keys()):
        old = old_statuses.get(key, "yok")
        new = new_statuses.get(key, "yok")
        if old == new:
            continue
        if old != "passed" and new == "passed":
            result = "DÜZELTİLDİ"
        elif new == "failed":
            result = "KALDI/YENİ HATA"
        else:
            result = "DURUM DEĞİŞTİ"
        print(f"{result}: {key[0]} — {key[1]} ({old} -> {new})")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Cisco Packet Tracer config üretici ve denetleyici"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    subparsers.add_parser("generate", help="devices.yaml üzerinden komut üret")
    audit_parser = subparsers.add_parser("audit", help="configs/*.txt dosyalarını denetle")
    audit_parser.add_argument("--label", default="latest", help="Rapor dosya adı etiketi")
    compare_parser = subparsers.add_parser("compare", help="İki denetim raporunu karşılaştır")
    compare_parser.add_argument("before", help="Önceki rapor etiketi")
    compare_parser.add_argument("after", help="Sonraki rapor etiketi")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "generate":
        generate_configs(load_yaml(ROOT / "devices.yaml"))
    elif args.command == "audit":
        audit_configs(args.label)
    elif args.command == "compare":
        compare_reports(args.before, args.after)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, KeyError, yaml.YAMLError) as error:
        print(f"Hata: {error}", file=sys.stderr)
        raise SystemExit(1) from error
