"""Linux monitor-mode Wi-Fi acquisition (FR-01, SAD A-03).

The operator configures a monitor interface; PPS never changes host networking.
All delivered frames have a Radiotap header (PCAPNG link type 127).
"""

import platform
import re
import subprocess
from collections.abc import Mapping
from uuid import UUID

from scapy.all import Dot11, RadioTap, conf
from scapy.interfaces import resolve_iface

from pps_capture.ethernet import CapturePermissionError, CaptureStartError, EthernetAdapter

LINK_TYPE_RADIOTAP = 127


class MonitorModeError(ValueError):
    """Monitor capture is unsupported, unavailable, or needs host configuration."""


def _windows_rfmon(interface: str) -> bool:
    """Query an inactive Npcap handle, releasing it on every outcome."""
    from ctypes import POINTER, c_int, create_string_buffer

    from scapy.libs import winpcapy

    device = resolve_iface(interface).network_name.encode("utf-8")
    error = create_string_buffer(256)
    handle = winpcapy.pcap_create(device, error)
    if not handle:
        raise OSError(error.value.decode(errors="replace") or "Npcap could not open the adapter")
    try:
        query = winpcapy._lib.pcap_can_set_rfmon
        query.argtypes = [POINTER(winpcapy.pcap_t)]
        query.restype = c_int
        status = query(handle)
        if status < 0:
            raise OSError("Npcap could not determine monitor-mode support")
        return status == 1
    finally:
        winpcapy.pcap_close(handle)


def monitor_capability(interface: str) -> dict:
    """Inspect the selected interface and its PHY without modifying either."""
    result = {"supported": False, "ready": False, "message": ""}
    if platform.system() == "Windows":
        try:
            if not conf.use_npcap:
                raise OSError("Install Npcap with Support raw 802.11 traffic enabled")
            supported = _windows_rfmon(interface)
            result.update(supported=supported, ready=supported)
            result["message"] = ("Npcap monitor capture supported; starting may disconnect Wi-Fi."
                                 if supported else "This Windows adapter/driver does not support monitor mode; use PCAP import.")
        except (OSError, ImportError, AttributeError, ValueError) as exc:
            result["message"] = f"Windows monitor capture unavailable: {exc}"
        return result
    if platform.system() != "Linux":
        result["message"] = "Live monitor capture requires Linux/iw or Windows/Npcap; use PCAP import on this host."
        return result
    try:
        info = subprocess.run(["iw", "dev", interface, "info"], capture_output=True,
                              text=True, timeout=5, check=False)
        if info.returncode:
            result["message"] = f"{interface} is not an accessible Wi-Fi interface: {info.stderr.strip()}"
            return result
        phy = re.search(r"^\s*wiphy (\d+)\s*$", info.stdout, re.MULTILINE)
        mode = re.search(r"^\s*type (\S+)\s*$", info.stdout, re.MULTILINE)
        if not phy or not mode:
            result["message"] = "Cannot determine Wi-Fi PHY and interface mode from iw."
            return result
        modes = subprocess.run(["iw", "phy", f"phy{phy[1]}", "info"], capture_output=True,
                               text=True, timeout=5, check=False)
        if modes.returncode:
            result["message"] = "Cannot query Wi-Fi adapter capabilities: " + modes.stderr.strip()
            return result
        # Match the capability section, never another occurrence of 'monitor'.
        section = re.search(r"Supported interface modes:\n((?:\s+\*[^\n]*\n?)+)", modes.stdout)
        supported = bool(section and re.search(r"\* monitor\s*$", section[1], re.MULTILINE))
        result.update(supported=supported, ready=supported and mode[1] == "monitor")
        result["message"] = (
            "Monitor capture available; bring the interface up before starting."
            if result["ready"] else
            "Adapter supports monitor mode; configure a monitor interface first (see docs/WiFi_Capture.md)."
            if supported else "This adapter does not advertise monitor-mode support; use PCAP import."
        )
    except FileNotFoundError:
        result["message"] = "iw is not installed; install iw to detect Wi-Fi monitor-mode support."
    except (OSError, subprocess.TimeoutExpired) as exc:
        result["message"] = f"Cannot inspect Wi-Fi capabilities: {exc}"
    return result


class WiFiAdapter(EthernetAdapter):
    """Reuse capture lifecycle while requiring monitor mode and 802.11 frames."""

    def capabilities(self) -> Mapping[str, object]:
        return {"modes": ("wifi",), "link_types": (LINK_TYPE_RADIOTAP,),
                "options": (), "requires": "Linux iw/monitor interface or Windows Npcap/raw 802.11"}

    def start(self, session_id: UUID, interface_id: str, options: Mapping[str, object]) -> None:
        if options:
            raise ValueError("Wi-Fi monitor capture accepts no capture options")
        capability = monitor_capability(interface_id)
        if not capability["ready"]:
            raise MonitorModeError(capability["message"])
        super().start(session_id, interface_id, {"promiscuous": False})

    @staticmethod
    def _open_socket(interface_id: str, promiscuous: bool):
        if platform.system() == "Windows":
            try:
                sock = conf.L2listen(iface=interface_id, promisc=False, monitor=True)
            except PermissionError as exc:
                raise CapturePermissionError("Run PPS as Administrator for Npcap monitor capture") from exc
            except OSError as exc:
                raise CaptureStartError(f"Npcap monitor capture failed: {exc}") from exc
        else:
            sock = EthernetAdapter._open_socket(interface_id, promiscuous)
        if getattr(sock, "LL", None) not in (RadioTap, Dot11):
            sock.close()
            raise CaptureStartError("Interface did not open as 802.11/Radiotap; check monitor mode.")
        return sock

    def _deliver(self, session_id: UUID, packet) -> None:
        if not packet.haslayer(Dot11):
            return
        if packet.haslayer(RadioTap):
            super()._deliver(session_id, packet)
        else:
            # Normalize bare 802.11 to the recorder's declared Radiotap link type.
            normalized = RadioTap() / packet
            normalized.wirelen = max(getattr(packet, "wirelen", None) or len(packet), len(packet)) + 8
            super()._deliver(session_id, normalized)
