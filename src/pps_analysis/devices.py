"""Device inventory with OUI manufacturer lookup (SRS FR-16, SAD A-08).

Extracts unique devices seen across captured traffic records and PCAP files.
Each device is keyed by its MAC address (for Ethernet/Wi-Fi frames) or by IP
address when no MAC is available. The OUI (first 24 bits of the MAC) is looked
up against a compact built-in table to resolve a manufacturer name.

The built-in OUI table is populated from a hand-curated subset of the public
IEEE MA-L registry (https://regauth.standards.ieee.org/standards-auth/pub/view.html#registries).
Only the most common vendors are included for size reasons; unknown OUIs return
``"Unknown"``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from scapy.all import ARP, IP, Dot11, Ether, IPv6, rdpcap

from pps_agent.at_rest import decrypted_temp_file

from pps_analysis.traffic import TrafficRecord

# ---------------------------------------------------------------------------
# Compact OUI table (first 6 hex chars of MAC, upper-case, no colons/dashes)
# Populated from IEEE MA-L public registry — common vendors only.
# Duplicate OUI prefixes are resolved to the most common vendor.
# ---------------------------------------------------------------------------
_OUI_RAW: dict[str, str] = {
    # Apple
    "000393": "Apple",
    "0017F2": "Apple",
    "001C42": "Apple",
    "001CB3": "Apple",
    "001EC2": "Apple",
    "0021E9": "Apple",
    "002332": "Apple",
    "002436": "Apple",
    "002500": "Apple",
    "00265B": "Apple",
    "003EE1": "Apple",
    "0050E4": "Apple",
    "006171": "Apple",
    "00617D": "Apple",
    "006D52": "Apple",
    "007040": "Apple",
    "0090A9": "Apple",
    "00A045": "Apple",
    "00F4B9": "Apple",
    "040CCE": "Apple",
    "04159C": "Apple",
    "043D98": "Apple",
    "04E536": "Apple",
    "08006B": "Apple",
    "088566": "Apple",
    "0C4DE9": "Apple",
    "10DD79": "Apple",
    "14109F": "Apple",
    "181EFF": "Apple",
    "18AF61": "Apple",
    "1C1AC0": "Apple",
    "1C5CF2": "Apple",
    "1C9110": "Apple",
    "20A2E4": "Apple",
    "2CAF7E": "Apple",
    "2CE411": "Apple",
    "30900A": "Apple",
    "34363B": "Apple",
    "3451C9": "Apple",
    "388625": "Apple",
    "38C986": "Apple",
    "3C0754": "Apple",
    "3C15C2": "Apple",
    "3CEF8C": "Apple",
    "40331A": "Apple",
    "405D82": "Apple",
    "40A6D9": "Apple",
    "441051": "Apple",
    "44D884": "Apple",
    "4831B7": "Apple",
    "484BAA": "Apple",
    "48746E": "Apple",
    "4CA6E1": "Apple",
    "50185C": "Apple",
    "505BC7": "Apple",
    "50E141": "Apple",
    "54EAA8": "Apple",
    "581FAA": "Apple",
    "5C5948": "Apple",
    "5C969D": "Apple",
    "5CF7E6": "Apple",
    "601944": "Apple",
    "60330F": "Apple",
    "60FB42": "Apple",
    "64200C": "Apple",
    "64A3CB": "Apple",
    "6C70AD": "Apple",
    "6C8D37": "Apple",
    "6CE8EE": "Apple",
    "6CF049": "Apple",
    "708312": "Apple",
    "709C2B": "Apple",
    "70DEE2": "Apple",
    "70E72C": "Apple",
    "74818A": "Apple",
    "749EC8": "Apple",
    "74E2F5": "Apple",
    "7831C1": "Apple",
    "78D75F": "Apple",
    "7C04D0": "Apple",
    "7C11BE": "Apple",
    "7C6D62": "Apple",
    "7CF05F": "Apple",
    "80006E": "Apple",
    "80929F": "Apple",
    "80E650": "Apple",
    "84789C": "Apple",
    "84B153": "Apple",
    "8806AB": "Apple",
    "888396": "Apple",
    "8C00FF": "Apple",
    "8C2DAA": "Apple",
    "8C7B9D": "Apple",
    "8C8EF2": "Apple",
    "8CFAAD": "Apple",
    "906073": "Apple",
    "90B21F": "Apple",
    "9060F1": "Apple",
    "908D6C": "Apple",
    "90FD61": "Apple",
    "940C6D": "Apple",
    "940D71": "Apple",
    "9463D1": "Apple",
    "98B8E3": "Apple",
    "98E0D9": "Apple",
    "98F0AB": "Apple",
    "9C04EB": "Apple",
    "9C207B": "Apple",
    "9C35EB": "Apple",
    "9CF387": "Apple",
    "A05195": "Apple",
    "A0EDCD": "Apple",
    "A45B5F": "Apple",
    "A4B197": "Apple",
    "A4C361": "Apple",
    "A4D18C": "Apple",
    "A4FCB1": "Apple",
    "A82066": "Apple",
    "A8607C": "Apple",
    "A8667F": "Apple",
    "A8968A": "Apple",
    "A8BB5D": "Apple",
    "A88ED1": "Apple",
    "AC293A": "Apple",
    "ACE4B5": "Apple",
    "B065BD": "Apple",
    "B06EBF": "Apple",
    "B0481A": "Apple",
    "B07747": "Apple",
    "B41712": "Apple",
    "B48B19": "Apple",
    "B4F0AB": "Apple",
    "B8098A": "Apple",
    "B817C2": "Apple",
    "B88D12": "Apple",
    "B8E856": "Apple",
    "BC3BAF": "Apple",
    "BC4CC4": "Apple",
    "BC926B": "Apple",
    "BCD122": "Apple",
    "C04E31": "Apple",
    "C0CEDA": "Apple",
    "C0D018": "Apple",
    "C41297": "Apple",
    "C44193": "Apple",
    "C4B301": "Apple",
    "C82A14": "Apple",
    "C89CD1": "Apple",
    "CC08E0": "Apple",
    "CC25EF": "Apple",
    "CC290A": "Apple",
    "D021F9": "Apple",
    "D02B20": "Apple",
    "D0817A": "Apple",
    "D0A637": "Apple",
    "D40D29": "Apple",
    "D49C28": "Apple",
    "D4F46F": "Apple",
    "D8004D": "Apple",
    "D88196": "Apple",
    "D8BB2C": "Apple",
    "D8D1CB": "Apple",
    "DC2B61": "Apple",
    "DC37E3": "Apple",
    "DC2B2A": "Apple",
    "DC86D8": "Apple",
    "E0B9BA": "Apple",
    "E0C767": "Apple",
    "E4178D": "Apple",
    "E49A79": "Apple",
    "E8040B": "Apple",
    "E80688": "Apple",
    "E89BAB": "Apple",
    "EC3586": "Apple",
    "F0184D": "Apple",
    "F0B479": "Apple",
    "F0DCE2": "Apple",
    "F4F15A": "Apple",
    "F8038C": "Apple",
    "F81EDF": "Apple",
    "F87EFC": "Apple",
    "FC253F": "Apple",
    "FC5265": "Apple",
    "FCFC48": "Apple",
    # Samsung
    "001599": "Samsung",
    "0021D1": "Samsung",
    "002339": "Samsung",
    "0024E9": "Samsung",
    "0026E2": "Samsung",
    "002839": "Samsung",
    "001B5B": "Samsung",
    "2C0E3D": "Samsung",
    "38D40B": "Samsung",
    "40F73D": "Samsung",
    "50A4C8": "Samsung",
    "5494BB": "Samsung",
    "600084": "Samsung",
    "6C0268": "Samsung",
    "7425EA": "Samsung",
    "84A466": "Samsung",
    "8425DB": "Samsung",
    "8C71F8": "Samsung",
    "98E7F4": "Samsung",
    "A00798": "Samsung",
    "A00CC4": "Samsung",
    "B4AEF6": "Samsung",
    "B4BC01": "Samsung",
    "CC07AB": "Samsung",
    "D04D2C": "Samsung",
    "E4E0C5": "Samsung",
    "FC4A02": "Samsung",
    # Intel / Intel Wi-Fi
    "000732": "Intel",
    "001B21": "Intel",
    "0021C2": "Intel",
    "002655": "Intel",
    "00AAFA": "Intel",
    "041569": "Intel",
    "049F81": "Intel",
    "085D51": "Intel",
    "0C8BFD": "Intel",
    "1CDF0F": "Intel",
    "204E7F": "Intel",
    "288A1C": "Intel",
    "34029B": "Intel",
    "40F201": "Intel",
    "4CA646": "Intel",
    "502B73": "Intel",
    "5404A6": "Intel",
    "5C514F": "Intel",
    "60F102": "Intel",
    "64D4DA": "Intel",
    "68FE6B": "Intel",
    "6C8814": "Intel",
    "7C7635": "Intel",
    "807EB8": "Intel",
    "84F7E0": "Intel",
    "8C882B": "Intel",
    "98EE8A": "Intel",
    "A4342B": "Intel",
    "B4B676": "Intel",
    "B8627C": "Intel",
    "C88D83": "Intel",
    "D46651": "Intel",
    "D4BED9": "Intel",
    "D8614C": "Intel",
    "DC21E2": "Intel",
    "E87D3A": "Intel",
    "F0761C": "Intel",
    # Qualcomm / Atheros
    "00037F": "Atheros",
    "000CF1": "Atheros",
    "0014A4": "Qualcomm",
    "205C5E": "Qualcomm",
    "600DF1": "Qualcomm",
    # Broadcom
    "0026B9": "Broadcom",
    "002275": "Broadcom",
    "009096": "Broadcom",
    "001018": "Broadcom",
    "003048": "Broadcom",
    # Raspberry Pi / Raspberry Pi Trading
    "B827EB": "Raspberry Pi",
    "DC0E4B": "Raspberry Pi",
    "DC84B0": "Raspberry Pi",
    "E45F01": "Raspberry Pi",
    "28CDA4": "Raspberry Pi",
    # Google / Nest
    "001A11": "Google",
    "54607E": "Google",
    "F4F5E8": "Google",
    "0CF918": "Google Nest",
    "18B430": "Google Nest",
    "204157": "Google",
    # Amazon / Echo / Ring
    "4C5B9F": "Amazon",
    "506441": "Amazon",
    "680C45": "Amazon",
    "68EC27": "Amazon",
    "74C246": "Amazon",
    "7C3129": "Amazon",
    "88718D": "Amazon",
    "8CB319": "Amazon",
    "B47C9C": "Amazon",
    "F09FC2": "Amazon",
    "FC6516": "Amazon",
    # Cisco
    "000142": "Cisco",
    "000B46": "Cisco",
    "001120": "Cisco",
    "00188B": "Cisco",
    "001B2B": "Cisco",
    "001E13": "Cisco",
    "001E6B": "Cisco",
    "001F9E": "Cisco",
    "001FA7": "Cisco",
    "002113": "Cisco",
    "002197": "Cisco",
    "0023EB": "Cisco",
    "002611": "Cisco",
    "002767": "Cisco",
    "00306B": "Cisco",
    "00E024": "Cisco",
    "206062": "Cisco",
    "3C0EA4": "Cisco",
    "4424D7": "Cisco",
    "5CA1A1": "Cisco",
    "7035E9": "Cisco",
    "70B3D5": "Cisco",
    "848669": "Cisco",
    "8CB64F": "Cisco",
    "9C17A5": "Cisco",
    "A00BB9": "Cisco",
    "A02BB8": "Cisco",
    "A43885": "Cisco",
    "A4F8A3": "Cisco",
    "AC7E8A": "Cisco",
    "BC167E": "Cisco",
    "C077F7": "Cisco",
    "C4143C": "Cisco",
    "CC98F4": "Cisco",
    "D094C1": "Cisco",
    "DC4F22": "Cisco",
    "E4D3F1": "Cisco",
    "E8B748": "Cisco",
    "F0768A": "Cisco",
    "F0B232": "Cisco",
    # TP-Link
    "001740": "TP-Link",
    "0025D2": "TP-Link",
    "005452": "TP-Link",
    "14CC20": "TP-Link",
    "18D61C": "TP-Link",
    "2C9D46": "TP-Link",
    "3CEA4F": "TP-Link",
    "4037F1": "TP-Link",
    "44ADA4": "TP-Link",
    "50C7BF": "TP-Link",
    "546A1D": "TP-Link",
    "5C628B": "TP-Link",
    "60A4B7": "TP-Link",
    "6466B3": "TP-Link",
    "6CB015": "TP-Link",
    "70CB87": "TP-Link",
    "74DADA": "TP-Link",
    "784476": "TP-Link",
    "90F652": "TP-Link",
    "989048": "TP-Link",
    "A0F3C1": "TP-Link",
    "B4B024": "TP-Link",
    "C006C3": "TP-Link",
    "C46E1F": "TP-Link",
    "C8D3A3": "TP-Link",
    "CC32E5": "TP-Link",
    "D46E5C": "TP-Link",
    "D8EB97": "TP-Link",
    "E848B8": "TP-Link",
    "EC086B": "TP-Link",
    "F403B5": "TP-Link",
    "F4B7E2": "TP-Link",
    "F8D111": "TP-Link",
    # D-Link
    "000B7A": "D-Link",
    "000D88": "D-Link",
    "001040": "D-Link",
    "001195": "D-Link",
    "001346": "D-Link",
    "001B11": "D-Link",
    "001C4A": "D-Link",
    "001CF0": "D-Link",
    "001E58": "D-Link",
    "0021E8": "D-Link",
    "002401": "D-Link",
    "0025A1": "D-Link",
    "0026B8": "D-Link",
    "0030C1": "D-Link",
    "14D64D": "D-Link",
    "28107B": "D-Link",
    "34A84E": "D-Link",
    "4400B9": "D-Link",
    "4C0082": "D-Link",
    "509399": "D-Link",
    "6045CB": "D-Link",
    "681F73": "D-Link",
    "6C192A": "D-Link",
    "78542E": "D-Link",
    "84C9B2": "D-Link",
    "90841F": "D-Link",
    "9C804E": "D-Link",
    "ACCF85": "D-Link",
    "B8A386": "D-Link",
    "BCEE7B": "D-Link",
    "C8BE19": "D-Link",
    "D860AA": "D-Link",
    "E47CF9": "D-Link",
    "F07D68": "D-Link",
    # NETGEAR
    "001B2F": "NETGEAR",
    "001E2A": "NETGEAR",
    "002196": "NETGEAR",
    "20E52A": "NETGEAR",
    "2C3033": "NETGEAR",
    "2CD02D": "NETGEAR",
    "30469A": "NETGEAR",
    "3497F6": "NETGEAR",
    "44946E": "NETGEAR",
    "487B6B": "NETGEAR",
    "4CF5DC": "NETGEAR",
    "50D4F7": "NETGEAR",
    "60382E": "NETGEAR",
    "74448B": "NETGEAR",
    "80A1D7": "NETGEAR",
    "84163E": "NETGEAR",
    "9C3DCF": "NETGEAR",
    "A040A0": "NETGEAR",
    "C8D15E": "NETGEAR",
    "E0CB4E": "NETGEAR",
    "E091F5": "NETGEAR",
    # Ubiquiti
    "00156D": "Ubiquiti",
    "0418D6": "Ubiquiti",
    "18E829": "Ubiquiti",
    "241EA1": "Ubiquiti",
    "44D9E7": "Ubiquiti",
    "60A4B3": "Ubiquiti",
    "68722D": "Ubiquiti",
    "788A20": "Ubiquiti",
    "802AA8": "Ubiquiti",
    "B4FBE4": "Ubiquiti",
    "DC9FDB": "Ubiquiti",
    "E063DA": "Ubiquiti",
    # Xiaomi
    "00EC0A": "Xiaomi",
    "28E31F": "Xiaomi",
    "34CE00": "Xiaomi",
    "382DD1": "Xiaomi",
    "5817BF": "Xiaomi",
    "64B473": "Xiaomi",
    "7851CE": "Xiaomi",
    "8C97EA": "Xiaomi",
    "9C99A0": "Xiaomi",
    "AC5765": "Xiaomi",
    "B4BF4F": "Xiaomi",
    "C4F28C": "Xiaomi",
    "D4970B": "Xiaomi",
    "D8A811": "Xiaomi",
    "F48B32": "Xiaomi",
    "FC38FA": "Xiaomi",
    # Huawei
    "004775": "Huawei",
    "00E0FC": "Huawei",
    "1C8779": "Huawei",
    "28CB97": "Huawei",
    "2CFF65": "Huawei",
    "3C47C9": "Huawei",
    "40CB00": "Huawei",
    "482C6A": "Huawei",
    "4C1FCC": "Huawei",
    "5489C6": "Huawei",
    "5C1071": "Huawei",
    "601389": "Huawei",
    "64B798": "Huawei",
    "684518": "Huawei",
    "7CB7AF": "Huawei",
    "848D26": "Huawei",
    "8CB228": "Huawei",
    "9003B7": "Huawei",
    "9C74F3": "Huawei",
    "A0F479": "Huawei",
    "A8CA88": "Huawei",
    "ACBD62": "Huawei",
    "B4430D": "Huawei",
    "B8D54E": "Huawei",
    "C84C0A": "Huawei",
    "CC53B5": "Huawei",
    "D4207B": "Huawei",
    "D46AA8": "Huawei",
    "E4C2D1": "Huawei",
    "E8085E": "Huawei",
    "FC3D93": "Huawei",
    # Dell
    "001372": "Dell",
    "002219": "Dell",
    "00215A": "Dell",
    "001B78": "Dell",
    "18DBF2": "Dell",
    "24B6FD": "Dell",
    "44A842": "Dell",
    "488085": "Dell",
    "4CEB42": "Dell",
    "50E54D": "Dell",
    "5C26E3": "Dell",
    "5CBA37": "Dell",
    "60103B": "Dell",
    "788483": "Dell",
    "847716": "Dell",
    "8C8D28": "Dell",
    "90B11C": "Dell",
    "B083FE": "Dell",
    "B49691": "Dell",
    "B8AC6F": "Dell",
    "B8BE3A": "Dell",
    "C8606C": "Dell",
    "D067E5": "Dell",
    "E4BEED": "Dell",
    "EC9A74": "Dell",
    "F0EF86": "Dell",
    "F4CE46": "Dell",
    "F83946": "Dell",
    # Lenovo
    "04BFB0": "Lenovo",
    "108CCF": "Lenovo",
    "10929F": "Lenovo",
    "103018": "Lenovo",
    "201A06": "Lenovo",
    "28D244": "Lenovo",
    "3085A9": "Lenovo",
    "3C97AE": "Lenovo",
    "5491BA": "Lenovo",
    "54EEE3": "Lenovo",
    "60D9A4": "Lenovo",
    "688888": "Lenovo",
    "6CAE8B": "Lenovo",
    "7447C9": "Lenovo",
    "70720D": "Lenovo",
    "88699A": "Lenovo",
    "8C77B4": "Lenovo",
    "90484E": "Lenovo",
    "98EB94": "Lenovo",
    "A44C11": "Lenovo",
    "C0BFC0": "Lenovo",
    "C4694B": "Lenovo",
    "C8DEA8": "Lenovo",
    "DC0EA1": "Lenovo",
    "E8338A": "Lenovo",
    "F8BC12": "Lenovo",
    # Microsoft
    "0050F2": "Microsoft",
    "0025AE": "Microsoft",
    "2CFD55": "Microsoft",
    "485073": "Microsoft",
    "7C1E52": "Microsoft",
    "7C5F00": "Microsoft",
    "C8B3AC": "Microsoft",
    "DC3A5E": "Microsoft",
    # VMware / VirtualBox
    "000C29": "VMware",
    "000569": "VMware",
    "001C14": "VMware",
    "080027": "VirtualBox",
    # Espressif (ESP8266/ESP32 — IoT)
    "001985": "Espressif",
    "0845D8": "Espressif",
    "18FE34": "Espressif",
    "240AC4": "Espressif",
    "2462AB": "Espressif",
    "3C71BF": "Espressif",
    "485519": "Espressif",
    "4CEBD6": "Espressif",
    "549226": "Espressif",
    "5CCF7F": "Espressif",
    "60019F": "Espressif",
    "840D8E": "Espressif",
    "886F53": "Espressif",
    "8C4B14": "Espressif",
    "9097D5": "Espressif",
    "A020A6": "Espressif",
    "A4CF12": "Espressif",
    "A4E57C": "Espressif",
    "A84E3F": "Espressif",
    "AC0BFB": "Espressif",
    "B0E235": "Espressif",
    "BCDDC2": "Espressif",
    "C44F33": "Espressif",
    "C89A97": "Espressif",
    "D8BFC0": "Espressif",
    "E09806": "Espressif",
    "E0E2E6": "Espressif",
    "F4CFA2": "Espressif",
    "FCAAFD": "Espressif",
}

# Normalise the table keys at import time (strip spaces, uppercase)
_OUI: dict[str, str] = {k.replace(" ", "").upper(): v for k, v in _OUI_RAW.items()}

_MAC_RE = re.compile(
    r"^([0-9A-Fa-f]{2})[:\-\.]([0-9A-Fa-f]{2})[:\-\.]([0-9A-Fa-f]{2})"
)


def _oui_prefix(mac: str) -> str | None:
    """Return the uppercase 6-hex-char OUI prefix for a MAC, or None."""
    mac = mac.upper().strip()
    m = _MAC_RE.match(mac)
    if m:
        return "".join(m.groups())
    # Compact form without separators (12 hex chars)
    plain = re.sub(r"[^0-9A-Fa-f]", "", mac)
    if len(plain) >= 6:
        return plain[:6].upper()
    return None


def lookup_manufacturer(mac: str) -> str:
    """Return the manufacturer name for a MAC address, or 'Unknown'."""
    prefix = _oui_prefix(mac)
    if prefix and prefix in _OUI:
        return _OUI[prefix]
    return "Unknown"


# ---------------------------------------------------------------------------
# Device model
# ---------------------------------------------------------------------------

_MAC_PATTERN = re.compile(
    r"^([0-9A-Fa-f]{2}[:\-]){5}[0-9A-Fa-f]{2}$"
)


def _is_mac(addr: str) -> bool:
    return bool(_MAC_PATTERN.match(addr.strip()))


def _normalise_mac(mac: str) -> str:
    return mac.upper().strip()


@dataclass
class Device:
    """A unique network device observed in captured traffic."""

    mac: str | None
    """Primary identifier: MAC address if known, else None."""

    ips: set[str] = field(default_factory=set)
    """IP addresses seen associated with this device."""

    sessions: set[str] = field(default_factory=set)
    """Session IDs in which this device was observed."""

    manufacturer: str = "Unknown"
    """OUI-resolved manufacturer name."""

    first_seen: float = 0.0
    """UNIX timestamp of the earliest observation."""

    last_seen: float = 0.0
    """UNIX timestamp of the most recent observation."""

    def to_dict(self) -> dict:
        return {
            "mac": self.mac,
            "manufacturer": self.manufacturer,
            "ip_addresses": sorted(self.ips),
            "sessions": sorted(self.sessions),
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
        }


# ---------------------------------------------------------------------------
# Inventory builder
# ---------------------------------------------------------------------------


class DeviceInventory:
    """Collect and de-duplicate devices from traffic records and PCAP files."""

    def __init__(self) -> None:
        self._by_mac: dict[str, Device] = {}  # normalised MAC -> Device
        self._by_ip: dict[str, Device] = {}   # IP -> Device (no MAC known yet)

    def _get_or_create(self, mac: str) -> Device:
        key = _normalise_mac(mac)
        if key not in self._by_mac:
            self._by_mac[key] = Device(
                mac=key,
                manufacturer=lookup_manufacturer(key),
            )
        return self._by_mac[key]

    def _touch(
        self,
        device: Device,
        ip: str | None,
        session_id: str,
        ts: float,
    ) -> None:
        if ip and ip not in ("0.0.0.0", "::"):
            device.ips.add(ip)
        if session_id:
            device.sessions.add(session_id)
        if ts > 0:
            if device.first_seen == 0.0 or ts < device.first_seen:
                device.first_seen = ts
            device.last_seen = max(device.last_seen, ts)

    def ingest(self, records: list[TrafficRecord]) -> None:
        """Process a list of TrafficRecords, updating the device table."""
        for r in records:
            ts = r.timestamp.timestamp() if r.timestamp else 0.0
            session_id = r.session_id or ""

            for addr in (r.src_addr, r.dst_addr):
                if not addr or addr.lower() in (
                    "unknown",
                    "0.0.0.0",
                    "::",
                    "00:00:00:00:00:00",
                    "ff:ff:ff:ff:ff:ff",
                ):
                    continue
                if _is_mac(addr):
                    dev = self._get_or_create(addr)
                    self._touch(dev, None, session_id, ts)
                else:
                    # IP address — check if we already have a MAC for it
                    mac_dev = next(
                        (d for d in self._by_mac.values() if addr in d.ips), None
                    )
                    if mac_dev:
                        self._touch(mac_dev, addr, session_id, ts)
                    else:
                        ip_dev = self._by_ip.get(addr) or Device(mac=None)
                        self._touch(ip_dev, addr, session_id, ts)
                        self._by_ip[addr] = ip_dev

    def ingest_pcap(self, pcap_path: Path | str, session_id: str = "") -> None:
        """Parse raw Ethernet/Wi-Fi frames to harvest MAC addresses."""
        path = Path(pcap_path)
        if not path.is_file():
            return

        try:
            with decrypted_temp_file(path) as readable_path:
                packets = rdpcap(str(readable_path))
        except Exception:  # noqa: BLE001
            return

        for pkt in packets:
            ts = float(pkt.time)

            # Ethernet source / destination MACs
            if pkt.haslayer(Ether):
                for side, mac in (("src", pkt[Ether].src), ("dst", pkt[Ether].dst)):
                    if mac and _is_mac(mac) and mac.lower() != "ff:ff:ff:ff:ff:ff":
                        dev = self._get_or_create(mac)
                        ip: str | None = None
                        if pkt.haslayer(IP):
                            ip = pkt[IP].src if side == "src" else pkt[IP].dst
                        elif pkt.haslayer(IPv6):
                            ip = pkt[IPv6].src if side == "src" else pkt[IPv6].dst
                        self._touch(dev, ip, session_id, ts)
                        # Merge any pre-existing IP-only entry
                        if ip and ip in self._by_ip:
                            ip_only = self._by_ip.pop(ip)
                            dev.ips.update(ip_only.ips)
                            dev.sessions.update(ip_only.sessions)

            # ARP: harvest sender mapping
            if pkt.haslayer(ARP):
                mac = pkt[ARP].hwsrc
                ip_addr = pkt[ARP].psrc
                if mac and _is_mac(mac):
                    dev = self._get_or_create(mac)
                    self._touch(dev, ip_addr or None, session_id, ts)

            # Wi-Fi frames (Dot11)
            if pkt.haslayer(Dot11):
                for mac in (pkt[Dot11].addr1, pkt[Dot11].addr2, pkt[Dot11].addr3):
                    if mac and _is_mac(mac) and mac.lower() not in (
                        "ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"
                    ):
                        dev = self._get_or_create(mac)
                        self._touch(dev, None, session_id, ts)

    def ingest_ble(self, results_root: Path | str) -> None:
        """Parse host BLE observations from persisted scans to harvest Bluetooth MACs."""
        import json
        from datetime import datetime

        root = Path(results_root)
        for path in sorted(root.glob("ble/*/observations.jsonl")):
            try:
                content = path.read_text(encoding="utf-8")
            except OSError:
                continue
            for line in content.splitlines():
                if not line.strip():
                    continue
                try:
                    record = json.loads(line)
                    addr = record.get("address")
                    if not addr or not _is_mac(addr):
                        continue
                    if addr.lower() in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"):
                        continue
                    ts = 0.0
                    time_val = record.get("time")
                    if time_val:
                        ts = datetime.fromisoformat(time_val).timestamp()
                    dev = self._get_or_create(addr)
                    self._touch(dev, None, session_id="ble", ts=ts)
                except (ValueError, KeyError, TypeError):
                    continue

    def devices(self) -> list[dict]:
        """Return all discovered devices as a list of dicts, sorted by first_seen."""
        result: list[dict] = [d.to_dict() for d in self._by_mac.values()]
        # Include IP-only devices that were never matched to a MAC
        result += [d.to_dict() for d in self._by_ip.values() if d.ips]
        result.sort(key=lambda d: d["first_seen"])
        return result
