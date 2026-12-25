from __future__ import annotations

from dataclasses import dataclass
import ipaddress
from pathlib import Path
import re
from typing import Any


COMMANDS = (
    "show ip interface brief",
    "show ip route",
    "show ip ospf neighbor",
    "show ip ospf interface",
    "show ip protocols",
    "show vlan brief",
    "show interfaces trunk",
    "show running-config",
)


@dataclass(frozen=True)
class Evidence:
    device: str
    command: str
    output: str
    source: str = "Yapıştırıldı"


@dataclass(frozen=True)
class Route:
    protocol: str
    network: ipaddress.IPv4Network
    next_hop: str | None
    interface: str | None


def normalize_command(command: str) -> str:
    command = command.strip()
    command = re.sub(r"^[\w.-]+[>#]\s*", "", command)
    command = re.sub(r"\s+", " ", command).strip().lower()
    aliases = {
        "show ip int brief": "show ip interface brief",
        "show ip int br": "show ip interface brief",
        "show int trunk": "show interfaces trunk",
        "show ip ospf nei": "show ip ospf neighbor",
    }
    return aliases.get(command, command)


def parse_evidence_file(path: Path) -> list[Evidence]:
    """Read metadata-tagged CLI output, prompt-prefixed output, or running-config."""
    text = path.read_text(encoding="utf-8-sig", errors="replace")
    device: str | None = None
    command: str | None = None
    content_lines: list[str] = []
    for line in text.splitlines():
        device_match = re.match(r"\s*#?\s*(?:device|cihaz)\s*:\s*(.+)", line, re.I)
        command_match = re.match(r"\s*#?\s*(?:command|komut)\s*:\s*(.+)", line, re.I)
        if device_match:
            device = device_match.group(1).strip()
        elif command_match:
            command = normalize_command(command_match.group(1))
        else:
            content_lines.append(line)
    body = "\n".join(content_lines).strip()

    if device and command:
        return [Evidence(device, command, body, path.name)]

    filename_device, filename_command = _parse_filename(path)
    command = command or filename_command

    prompt_device: str | None = None
    if command is None:
        prompt_lines = body.splitlines()
        if prompt_lines:
            prompt_match = re.match(
                r"\s*([\w.-]+)[>#]\s*(show\s+.+)\s*$",
                prompt_lines[0],
                re.I,
            )
            if prompt_match:
                prompt_device = prompt_match.group(1)
                command = normalize_command(prompt_match.group(2))
                body = "\n".join(prompt_lines[1:]).strip()

    if command is None and _looks_like_running_config(body):
        command = "show running-config"
    device = device or prompt_device or filename_device or _hostname_from_config(body)
    if device is None:
        device = path.stem
    if device.casefold() in {"router", "switch"} and filename_device:
        device = filename_device
    if command is None:
        raise ValueError(
            f"{path.name}: komut tanınamadı. Dosyanın başına "
            "'# DEVICE: R1' ve '# COMMAND: show ip route' satırlarını ekleyin."
        )
    return [Evidence(device, command, body, path.name)]


def _parse_filename(path: Path) -> tuple[str | None, str | None]:
    if "__" not in path.stem:
        return path.stem or None, None
    device, encoded_command = path.stem.split("__", maxsplit=1)
    command = normalize_command(encoded_command.replace("_", " "))
    return device or None, command


def _looks_like_running_config(text: str) -> bool:
    lowered = text.lower()
    return (
        "hostname " in lowered
        and ("interface " in lowered or "current configuration" in lowered)
    )


def _hostname_from_config(text: str) -> str | None:
    match = re.search(r"^\s*hostname\s+(\S+)", text, re.I | re.M)
    return match.group(1) if match else None


def parse_routes(output: str) -> list[Route]:
    routes: list[Route] = []
    for line in output.splitlines():
        match = re.match(
            r"^\s*([A-Z*]+)\s+(\d{1,3}(?:\.\d{1,3}){3}/\d{1,2})\s+(.*)$",
            line,
        )
        if not match:
            continue
        protocol, prefix, remainder = match.groups()
        try:
            network = ipaddress.IPv4Network(prefix, strict=False)
        except ipaddress.AddressValueError:
            continue
        next_hop_match = re.search(r"\bvia\s+(\d{1,3}(?:\.\d{1,3}){3})", remainder)
        interface_match = re.search(
            r"\b(?:directly connected,\s*|via\s+\d{1,3}(?:\.\d{1,3}){3},\s*"
            r"[^,]+,\s*)([A-Za-z][\w./-]*)\s*$",
            remainder,
        )
        routes.append(Route(
            protocol=protocol,
            network=network,
            next_hop=next_hop_match.group(1) if next_hop_match else None,
            interface=interface_match.group(1) if interface_match else None,
        ))
    return routes


def find_route(routes: list[Route], address: ipaddress.IPv4Address) -> Route | None:
    matches = [route for route in routes if address in route.network]
    return max(matches, key=lambda route: route.network.prefixlen) if matches else None


def parse_interface_brief(output: str) -> list[dict[str, str]]:
    interfaces: list[dict[str, str]] = []
    for line in output.splitlines():
        match = re.match(
            r"^\s*(\S+)\s+(unassigned|\d{1,3}(?:\.\d{1,3}){3})\s+"
            r"(?:YES|NO)\s+\S+\s+(.+?)\s*$",
            line,
            re.I,
        )
        if not match:
            continue
        name, address, state = match.groups()
        state_parts = state.split()
        if len(state_parts) < 2:
            continue
        interfaces.append({
            "name": name,
            "ip": address,
            "status": " ".join(state_parts[:-1]).lower(),
            "protocol": state_parts[-1].lower(),
        })
    return interfaces


def parse_ospf_neighbors(output: str) -> list[dict[str, str]]:
    neighbors: list[dict[str, str]] = []
    for line in output.splitlines():
        match = re.match(
            r"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+\d+\s+"
            r"(\S+)\s+\S+\s+\d{1,3}(?:\.\d{1,3}){3}\s+(\S+)\s*$",
            line,
        )
        if match:
            neighbors.append({
                "id": match.group(1),
                "state": match.group(2),
                "interface": match.group(3),
            })
    return neighbors


def ping_result(output: str) -> tuple[str, str]:
    lowered = output.lower()
    rate = re.search(r"success rate is\s+(\d+)\s*percent", lowered)
    if rate:
        percent = int(rate.group(1))
        if percent == 100:
            return "success", "Ping başarılı (%100)."
        if percent > 0:
            return "partial", f"Ping kısmen başarılı (%{percent}); paket kaybı var."
        return "failed", "Ping başarısız (%0 başarı)."

    loss = re.search(r"\((\d+)%\s*loss\)", lowered)
    if loss:
        percent_lost = int(loss.group(1))
        if percent_lost == 0:
            return "success", "Ping başarılı; paket kaybı yok."
        if percent_lost < 100:
            return "partial", f"Ping kısmen başarılı (%{percent_lost} paket kaybı)."
        return "failed", "Ping başarısız; tüm paketler kayıp."

    if re.search(r"destination (?:host|network) unreachable|request timed out", lowered):
        return "failed", "Hedefe erişilemiyor veya ping zaman aşımına uğruyor."
    if re.search(r"reply from\s+\d{1,3}(?:\.\d{1,3}){3}", lowered):
        return "success", "En az bir ping yanıtı alındı; tam paket kaybı oranı belirtilmemiş."
    if "!!!!!" in output:
        return "success", "Cisco ping çıktısında yanıt alınmış."
    if re.search(r"\.{3,}", output):
        return "failed", "Cisco ping çıktısında yanıt alınamamış (nokta işaretleri)."
    return "unknown", "Ping sonucu metinden anlaşılamadı."


def _finding(
    severity: str,
    device: str,
    title: str,
    explanation: str,
    commands: str,
    key: str,
) -> dict[str, str]:
    return {
        "severity": severity,
        "device": device,
        "title": title,
        "explanation": explanation,
        "commands": commands,
        "key": key,
    }


def diagnose_ping(
    source: str,
    target: str,
    ping_output: str,
    evidence: list[Evidence],
) -> dict[str, Any]:
    """Use supplied ping text and CLI evidence to identify likely connectivity faults."""
    if not source.strip():
        raise ValueError("Ping kaynağı olarak cihaz adını veya kaynak IP'yi girin.")
    try:
        target_ip = ipaddress.IPv4Address(target.strip())
    except ipaddress.AddressValueError as error:
        raise ValueError("Hedef alanına geçerli bir IPv4 adresi girin.") from error
    if not ping_output.strip():
        raise ValueError("Ping komutunu ve çıktısını ekleyin.")

    result, summary = ping_result(ping_output)
    grouped: dict[str, dict[str, str]] = {}
    for item in evidence:
        device_name = item.device.strip()
        if not device_name:
            continue
        device = grouped.setdefault(device_name, {})
        device[normalize_command(item.command)] = item.output

    findings: list[dict[str, str]] = []
    if result == "success":
        findings.append(_finding(
            "Bilgi", source, "Ping yanıt veriyor", summary,
            "Şu an için bağlantı hatası görünmüyor.", "ping-success",
        ))
        return {"result": result, "summary": summary, "findings": findings}

    if result == "unknown":
        findings.append(_finding(
            "Bilgi", source, "Ping sonucu belirlenemedi", summary,
            "Ping çıktısının tamamını, özellikle success rate veya timeout satırını ekleyin.",
            "ping-unknown",
        ))
        return {"result": result, "summary": summary, "findings": findings}

    findings.append(_finding(
        "Kritik" if result == "failed" else "Orta",
        source,
        "Ping başarısız" if result == "failed" else "Ping paket kaybediyor",
        summary,
        "Önce kaynak PC'de IP/mask/gateway'i, sonra router route ve arayüz durumunu kontrol edin.",
        "ping-failed",
    ))

    route_tables: dict[str, list[Route]] = {}
    interface_tables: dict[str, list[dict[str, str]]] = {}
    for device_name, commands in grouped.items():
        if "show ip route" in commands:
            route_tables[device_name] = parse_routes(commands["show ip route"])
        if "show ip interface brief" in commands:
            interface_tables[device_name] = parse_interface_brief(
                commands["show ip interface brief"]
            )

    source_device = next(
        (name for name in grouped if name.casefold() == source.strip().casefold()),
        None,
    )
    source_ip: ipaddress.IPv4Address | None = None
    try:
        source_ip = ipaddress.IPv4Address(source.strip())
    except ipaddress.AddressValueError:
        pass

    if source_device is None and source_ip is not None:
        source_candidates: list[str] = []
        for device_name, routes in route_tables.items():
            if any(
                route.protocol == "C" and source_ip in route.network
                for route in routes
            ):
                source_candidates.append(device_name)
        if len(source_candidates) == 1:
            source_device = source_candidates[0]
        elif len(source_candidates) > 1:
            findings.append(_finding(
                "Orta", source, "Kaynak gateway birden fazla cihazda eşleşiyor",
                "Kaynak IP birden fazla cihazın connected ağına uyuyor; hangi router'ın gateway olduğu net değil.",
                "Kaynak IP'nin varsayılan gateway adresini girin veya gerçek gateway cihazını belirtin.",
                "source-ambiguous",
            ))

    for device_name, interfaces in interface_tables.items():
        for interface in interfaces:
            if interface["status"] == "up" and interface["protocol"] == "up":
                continue
            if interface["ip"].lower() == "unassigned":
                continue
            state = f"{interface['status']}/{interface['protocol']}"
            if "administratively down" in interface["status"]:
                fix = f"interface {interface['name']}\n no shutdown"
            else:
                fix = (
                    f"show running-config\n"
                    f"interface {interface['name']}\n"
                    "Kontrol: iki uçtaki portlar, kablo ve shutdown durumu."
                )
            findings.append(_finding(
                "Kritik", device_name,
                f"{interface['name']} arayüzü aktif değil",
                f"{interface['ip']} adresli arayüz durumu {state}.",
                fix,
                f"interface-{device_name}-{interface['name']}",
            ))

    source_routes = route_tables.get(source_device or "")
    if source_device and source_routes is None:
        findings.append(_finding(
            "Orta", source_device, "Kaynak router route tablosu yok",
            "Bu cihaz için show ip route çıktısı eklenmedi; hedef ağa rota olup olmadığı doğrulanamadı.",
            f"show ip route {target_ip}",
            f"route-evidence-{source_device}",
        ))
    elif source_device and source_routes is not None:
        route = find_route(source_routes, target_ip)
        if route is None:
            peer_route = _find_peer_route(
                source_device, target_ip, grouped, route_tables, interface_tables
            )
            if peer_route:
                destination_route, next_hop_device, next_hop_ip = peer_route
                prefix = destination_route.network
                mask = ipaddress.IPv4Address(prefix.netmask)
                route_command = (
                    f"ip route {prefix.network_address} {mask} {next_hop_ip}"
                )
                explanation = (
                    f"{source_device} route tablosunda {target_ip} için yol yok; "
                    f"{next_hop_device} cihazında {prefix} ağı görülüyor. "
                    f"Bu aday statik rota ancak next-hop bağlantısını doğruladıktan sonra kullanın."
                )
                command = (
                    f"show ip route {target_ip}\n"
                    f"interface <LAN_ARAYÜZÜ>\n"
                    "end\n"
                    f"{route_command}"
                )
            else:
                explanation = (
                    f"{source_device} cihazının show ip route çıktısında "
                    f"{target_ip} adresini kapsayan bir rota yok; diğer cihazlardan "
                    "uygun hedef ağı/next-hop bilgisi alınamadı."
                )
                command = (
                    f"show ip route {target_ip}\n"
                    "show ip ospf neighbor\n"
                    "show ip protocols\n"
                    "Aday statik rota biçimi: ip route <HEDEF_AGI> <SUBNET_MASK> <NEXT_HOP_IP>"
                )
            findings.append(_finding(
                "Kritik", source_device, "Hedef ağa rota bulunamadı",
                explanation, command, f"missing-route-{source_device}-{target_ip}",
            ))
        else:
            route_description = f"{route.protocol} {route.network}"
            if route.next_hop:
                route_description += f" via {route.next_hop}"
            if route.interface:
                route_description += f", {route.interface}"
            findings.append(_finding(
                "Bilgi", source_device, "Hedef için rota mevcut",
                f"En uzun eşleşen rota: {route_description}. Ping yine başarısızsa dönüş rotasını ve ACL/VLAN yolunu da kontrol edin.",
                (
                    f"show ip route {target_ip}\n"
                    f"ping {target_ip}\n"
                    "Uzak router'da kaynak ağ için dönüş rotasını kontrol edin."
                ),
                f"route-found-{source_device}-{target_ip}",
            ))
            findings.append(_finding(
                "Orta", source_device, "Yönlendirme var; sonraki katmanı kontrol et",
                "Kaynak router hedef için rota biliyor. Ping yine başarısızsa switch VLAN/trunk, hedef gateway'i, ACL ve uzak router'daki dönüş yolunu incele.",
                (
                    "show ip route " + str(target_ip) + "\n"
                    "show vlan brief\n"
                    "show interfaces trunk\n"
                    "Uzak router'da kaynak ağ için show ip route çıktısını kontrol edin."
                ),
                f"next-layer-{source_device}-{target_ip}",
            ))

    for device_name, commands in grouped.items():
        ospf_output = commands.get("show ip ospf neighbor")
        if ospf_output is None:
            continue
        neighbors = parse_ospf_neighbors(ospf_output)
        if neighbors and all("FULL" in neighbor["state"].upper() for neighbor in neighbors):
            continue
        if neighbors:
            states = ", ".join(
                f"{neighbor['id']}={neighbor['state']}" for neighbor in neighbors
            )
            explanation = f"OSPF komşuları FULL değil: {states}."
        else:
            explanation = "Çıktıda FULL durumunda OSPF komşusu görünmüyor."
        findings.append(_finding(
            "Kritik", device_name, "OSPF komşuluğu kurulamamış",
            explanation,
            (
                "show ip interface brief\n"
                "show ip ospf interface\n"
                "show running-config\n"
                "İki uçta IP/subnet, area, hello/dead timer ve OSPF etkinliğini karşılaştırın."
            ),
            f"ospf-neighbor-{device_name}",
        ))

    if source_device is None:
        findings.append(_finding(
            "Orta", source, "Kaynak router belirlenemedi",
            "Kaynak cihaz adı CLI çıktılarındaki cihazla eşleşmiyor veya kaynak IP hiçbir router'ın connected ağına uymuyor.",
            "Kaynak alanına gateway router adını ya da PC'nin IPv4 adresini girin; gateway router için show ip route ve show ip interface brief ekleyin.",
            "source-device-unknown",
        ))

    if len(findings) == 1:
        findings.append(_finding(
            "Orta", source, "Daha fazla CLI kanıtı gerekli",
            "Mevcut çıktılarda doğrudan down arayüz veya eksik rota saptanmadı. Teşhis için router'ların durum ve routing çıktıları eksik olabilir.",
            (
                "Her router'da: show ip interface brief\n"
                "Her router'da: show ip route\n"
                "OSPF kullanıyorsanız: show ip ospf neighbor"
            ),
            "more-evidence",
        ))

    return {"result": result, "summary": summary, "findings": findings}


def _find_peer_route(
    source_device: str,
    target_ip: ipaddress.IPv4Address,
    grouped: dict[str, dict[str, str]],
    route_tables: dict[str, list[Route]],
    interface_tables: dict[str, list[dict[str, str]]],
) -> tuple[Route, str, str] | None:
    source_routes = route_tables.get(source_device, [])
    source_interfaces = interface_tables.get(source_device, [])
    for peer_name, peer_routes in route_tables.items():
        if peer_name == source_device:
            continue
        peer_route = find_route(peer_routes, target_ip)
        if not peer_route or peer_route.protocol not in {"C", "L"} or peer_route.network.prefixlen == 32:
            continue
        peer_interfaces = interface_tables.get(peer_name, [])
        for local_route in source_routes:
            if local_route.protocol != "C":
                continue
            local_ip = _interface_address(source_interfaces, local_route.interface)
            peer_ip = _address_in_network(peer_interfaces, local_route.network)
            if local_ip and peer_ip and peer_ip != local_ip and peer_name in grouped:
                return peer_route, peer_name, peer_ip
    return None


def _interface_address(
    interfaces: list[dict[str, str]], interface_name: str | None
) -> str | None:
    if not interface_name:
        return None
    for interface in interfaces:
        if interface["name"].casefold() == interface_name.casefold():
            if interface["ip"].lower() != "unassigned":
                return interface["ip"]
    return None


def _address_in_network(
    interfaces: list[dict[str, str]], network: ipaddress.IPv4Network
) -> str | None:
    for interface in interfaces:
        if interface["ip"].lower() == "unassigned":
            continue
        try:
            address = ipaddress.IPv4Address(interface["ip"])
        except ipaddress.AddressValueError:
            continue
        if address in network:
            return str(address)
    return None
