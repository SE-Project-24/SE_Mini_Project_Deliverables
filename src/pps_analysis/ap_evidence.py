"""Normalize Wi-Fi management frames for the custom Zeek AP detector (FR-08).

This module supplies evidence only; the allowlist comparison and notices live in
Zeek. SSIDs are byte strings and are hex-escaped before entering Zeek source.
"""

import json
import math
import re
from pathlib import Path

from scapy.all import Dot11, Dot11Beacon, Dot11Elt, Dot11ProbeResp, PcapReader

MAC = re.compile(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\Z")


def zeek_string(value: bytes) -> str:
    return '"' + ''.join(f"\\x{b:02x}" for b in value) + '"'


def load_allowlist(path: Path | None) -> dict[bytes, list[str]]:
    """Read an operator-controlled JSON object: SSID -> list of approved BSSIDs."""
    if path is None:
        return {}
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise TypeError("AP allowlist must be a JSON object")
    result = {}
    for ssid, addresses in data.items():
        encoded = ssid.encode("utf-8")
        if not 1 <= len(encoded) <= 32 or not isinstance(addresses, list) or not addresses:
            raise ValueError("Each AP allowlist SSID needs 1-32 UTF-8 bytes and a nonempty BSSID list")
        if any(not isinstance(mac, str) or not MAC.fullmatch(mac) for mac in addresses):
            raise ValueError("Invalid BSSID in AP allowlist")
        result[encoded] = [mac.lower() for mac in addresses]
    return result


def write_ap_evidence(pcap: Path, target: Path, allowlist: dict[bytes, list[str]]) -> None:
    """Stream capture observations into a fixed Zeek event handler, without shell input."""
    with target.open("w", encoding="ascii") as output:
        output.write("event zeek_init() &priority=-10\n    {\n")
        for ssid, addresses in allowlist.items():
            for mac in addresses:
                output.write(f"    PPS::approve_ap({zeek_string(ssid)}, {zeek_string(mac.encode())});\n")
        if allowlist:
            with PcapReader(str(pcap)) as packets:
                for packet in packets:
                    if not packet.haslayer(Dot11):
                        continue
                    if not (packet.haslayer(Dot11Beacon) or packet.haslayer(Dot11ProbeResp)):
                        continue
                    bssid = packet[Dot11].addr3
                    if not bssid or not MAC.fullmatch(bssid):
                        continue
                    element = packet.getlayer(Dot11Elt)
                    while isinstance(element, Dot11Elt) and element.ID != 0:
                        element = element.payload
                    if not isinstance(element, Dot11Elt):
                        continue
                    ssid = bytes(element.info)
                    timestamp = float(packet.time)
                    if ssid not in allowlist or not math.isfinite(timestamp) or timestamp < 0:
                        continue
                    output.write(
                        f"    PPS::observe_ap(double_to_time({timestamp:.9f}), "
                        f"{zeek_string(ssid)}, {zeek_string(bssid.lower().encode())});\n"
                    )
        output.write("    }\n")
