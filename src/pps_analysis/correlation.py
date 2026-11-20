"""Probable cross-interface device correlation (SRS FR-17, SAD A-08, section 6.4).

Two observations on different interfaces of the same agent are reported as a
*probable* match when their addresses resolve to the same recognised vendor and
their first/last-seen intervals overlap. Vendor equality is weak evidence, so
the original observations are never merged and every match is labelled
"probable" with the evidence that produced it. Cross-agent candidates are not
produced: clock quality between agents is not yet defined (SAD OI-03).
"""

import json
import math
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from scapy.all import Dot11, Ether, PcapReader
from scapy.config import conf
from scapy.error import Scapy_Exception

from pps_agent.at_rest import decrypted_temp_file

METHOD = "vendor-time-overlap/1"
LABEL = "probable"

MAC = re.compile(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\Z")
MULTICAST_BIT = 0x01
LOCALLY_ADMINISTERED_BIT = 0x02

VendorLookup = Callable[[str], str | None]


@dataclass(frozen=True)
class DeviceObservation:
    """One address seen on one interface between ``first_seen`` and ``last_seen`` (UTC)."""

    agent_id: str
    interface: str
    protocol: str
    address: str
    first_seen: datetime
    last_seen: datetime
    address_type: str | None = None  # BLE only: "public" or "random" when the host reports it

    def to_dict(self) -> dict:
        return {
            "agent_id": self.agent_id, "interface": self.interface, "protocol": self.protocol,
            "address": self.address, "address_type": self.address_type,
            "first_seen": self.first_seen.isoformat(), "last_seen": self.last_seen.isoformat(),
        }


def normalize_address(address: str) -> str | None:
    """Lower-case colon form of a MAC/BLE address, or None if it is not one."""
    candidate = address.strip().lower().replace("-", ":")
    return candidate if MAC.fullmatch(candidate) else None


def scapy_vendor(address: str) -> str | None:
    """Vendor from Scapy's bundled manufacturer database; None when unassigned."""
    vendor = conf.manufdb.lookup(address)[1]
    return None if vendor == address else vendor


def vendor_of(
    observation: DeviceObservation, lookup: VendorLookup = scapy_vendor
) -> str | None:
    """Vendor for an address whose OUI lookup is meaningful, else None.

    Multicast, locally administered (randomised) and BLE addresses not known to
    be public carry no manufacturer identity and are never given a vendor.
    """
    address = normalize_address(observation.address)
    if address is None:
        return None
    first_octet = int(address[:2], 16)
    if first_octet & (MULTICAST_BIT | LOCALLY_ADMINISTERED_BIT):
        return None
    if observation.protocol == "BLE" and observation.address_type != "public":
        return None
    vendor = (lookup(address) or "").strip()
    return vendor or None


def _overlap(a: DeviceObservation, b: DeviceObservation) -> tuple[datetime, datetime] | None:
    start, end = max(a.first_seen, b.first_seen), min(a.last_seen, b.last_seen)
    return (start, end) if start <= end else None


def correlate(
    observations: Iterable[DeviceObservation], lookup: VendorLookup = scapy_vendor
) -> list[dict]:
    """Return probable matches between observations on different interfaces.

    Same-vendor pairs on one agent whose seen intervals overlap are matched;
    pairs on the same interface, on different agents, with an unknown vendor or
    with disjoint intervals are not. Output is ordered deterministically.
    """
    vendors = [(o, vendor_of(o, lookup)) for o in observations]
    known = [(o, v) for o, v in vendors if v is not None]
    matches = []
    for i, (a, vendor_a) in enumerate(known):
        for b, vendor_b in known[i + 1:]:
            if a.agent_id != b.agent_id or a.interface == b.interface:
                continue
            if vendor_a.casefold() != vendor_b.casefold():
                continue
            window = _overlap(a, b)
            if window is None:
                continue
            pair = sorted((a, b), key=lambda o: (o.interface, o.address, o.first_seen))
            matches.append({
                "label": LABEL, "method": METHOD, "agent_id": a.agent_id, "vendor": vendor_a,
                "observations": [o.to_dict() for o in pair],
                "evidence": {
                    "vendor_match": True,
                    "same_address": normalize_address(a.address) == normalize_address(b.address),
                    "overlap_start": window[0].isoformat(), "overlap_end": window[1].isoformat(),
                    "overlap_seconds": (window[1] - window[0]).total_seconds(),
                },
            })
    matches.sort(key=lambda m: (m["agent_id"], m["vendor"], m["evidence"]["overlap_start"],
                                [o["interface"] + o["address"] for o in m["observations"]]))
    return matches


def _widen(seen: dict, key: tuple, moment: datetime) -> None:
    first, last = seen.get(key, (moment, moment))
    seen[key] = (min(first, moment), max(last, moment))


def pcap_observations(
    pcap: Path | str, agent_id: str, interface: str
) -> list[DeviceObservation]:
    """Transmitter addresses seen in a capture: 802.11 addr2 or Ethernet source."""
    seen: dict[tuple[str, str], tuple[datetime, datetime]] = {}
    with decrypted_temp_file(pcap) as readable_capture:
        with PcapReader(str(readable_capture)) as packets:
            for packet in packets:
                timestamp = float(packet.time)
                if not math.isfinite(timestamp) or timestamp < 0:
                    continue
                if packet.haslayer(Dot11):
                    protocol, raw = "Wi-Fi", packet[Dot11].addr2
                elif packet.haslayer(Ether):
                    protocol, raw = "Ethernet", packet[Ether].src
                else:
                    continue
                address = normalize_address(raw) if raw else None
                if address:
                    _widen(seen, (protocol, address), datetime.fromtimestamp(timestamp, UTC))
    return [DeviceObservation(agent_id, interface, protocol, address, first, last)
            for (protocol, address), (first, last) in sorted(seen.items())]


def ble_observations(results_root: Path | str, agent_id: str) -> list[DeviceObservation]:
    """Per-address seen intervals from every persisted BLE scan under ``results_root``."""
    seen: dict[tuple[str, str | None], tuple[datetime, datetime]] = {}
    for path in sorted(Path(results_root).glob("ble/*/observations.jsonl")):
        for line in path.read_text(encoding="utf-8").splitlines():
            try:
                record = json.loads(line)
                address = normalize_address(record["address"])
                moment = datetime.fromisoformat(record["time"]).astimezone(UTC)
            except (ValueError, KeyError, TypeError, AttributeError):
                continue
            if address:
                _widen(seen, (address, record.get("address_type")), moment)
    return [DeviceObservation(agent_id, "ble", "BLE", address, first, last, address_type)
            for (address, address_type), (first, last) in sorted(seen.items(), key=str)]


def session_observations(sessions: Iterable) -> list[DeviceObservation]:
    """Observations from retained sessions whose capture file is still available."""
    observations = []
    for session in sessions:
        if session.artifacts_expired or not Path(session.file_path).is_file():
            continue
        try:
            observations += pcap_observations(session.file_path, session.agent_id, session.interface)
        except (OSError, ValueError, Scapy_Exception):  # unreadable or corrupt capture: skip, do not fail the view
            continue
    return observations
