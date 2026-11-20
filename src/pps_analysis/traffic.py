"""Traffic extraction and multi-criteria filtering (SRS FR-14, Test TC-07, SAD 8.2).

Allows operators to filter capture traffic by protocol, address, time range,
and agent. Filters combine using logical AND.
"""

import json
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path

from scapy.all import ARP, DNS, ICMP, IP, TCP, UDP, IPv6, rdpcap

from pps_agent.at_rest import decrypted_temp_file, read_text


@dataclass(frozen=True)
class TrafficRecord:
    """Normalized summary of a network observation or packet."""

    timestamp: datetime
    protocol: str
    src_addr: str
    dst_addr: str
    length_bytes: int = 0
    src_port: int | None = None
    dst_port: int | None = None
    transport_protocol: str | None = None
    agent_id: str = "local"
    session_id: str = ""
    info: str = ""

    def to_dict(self) -> dict:
        data = asdict(self)
        data["timestamp"] = self.timestamp.isoformat()
        return data

    @classmethod
    def from_dict(cls, data: dict) -> "TrafficRecord":
        ts = datetime.fromisoformat(data["timestamp"]).astimezone(UTC)
        return cls(**{**data, "timestamp": ts})


@dataclass
class TrafficFilter:
    """Multi-criteria filter for traffic observations. All specified criteria must match (AND)."""

    protocol: str | None = None
    address: str | None = None
    start_time: datetime | None = None
    end_time: datetime | None = None
    agent_id: str | None = None

    def matches(self, record: TrafficRecord) -> bool:
        if self.protocol:
            p = self.protocol.strip().lower()
            record_proto = record.protocol.lower()
            record_trans = (record.transport_protocol or "").lower()
            if p not in (record_proto, record_trans):
                return False

        if self.address:
            addr = self.address.strip().lower()
            if addr not in (record.src_addr.lower(), record.dst_addr.lower()):
                return False

        if self.start_time:
            st = self.start_time
            if st.tzinfo is None:
                st = st.replace(tzinfo=UTC)
            if record.timestamp < st:
                return False

        if self.end_time:
            et = self.end_time
            if et.tzinfo is None:
                et = et.replace(tzinfo=UTC)
            if record.timestamp > et:
                return False

        return not (self.agent_id and record.agent_id != self.agent_id)


def filter_traffic(
    records: Sequence[TrafficRecord],
    protocol: str | None = None,
    address: str | None = None,
    start_time: datetime | None = None,
    end_time: datetime | None = None,
    agent_id: str | None = None,
) -> list[TrafficRecord]:
    """Filter records by protocol, address, time range, and agent (combining with AND)."""
    flt = TrafficFilter(
        protocol=protocol,
        address=address,
        start_time=start_time,
        end_time=end_time,
        agent_id=agent_id,
    )
    return [r for r in records if flt.matches(r)]


def extract_traffic_from_pcap(
    pcap_path: Path | str,
    session_id: str = "",
    agent_id: str = "local",
) -> list[TrafficRecord]:
    """Parse packets from a PCAP/PCAPNG file into normalized TrafficRecords."""
    path = Path(pcap_path)
    if not path.is_file():
        return []

    with decrypted_temp_file(path) as readable_path:
        packets = rdpcap(str(readable_path))
    records: list[TrafficRecord] = []

    for pkt in packets:
        ts = datetime.fromtimestamp(float(pkt.time), UTC)
        length = len(pkt)
        src_addr, dst_addr = "unknown", "unknown"
        src_port, dst_port = None, None
        protocol = "ETHER"
        transport = None
        info = pkt.summary()

        if pkt.haslayer(IP):
            src_addr = pkt[IP].src
            dst_addr = pkt[IP].dst
            protocol = "IP"
        elif pkt.haslayer(IPv6):
            src_addr = pkt[IPv6].src
            dst_addr = pkt[IPv6].dst
            protocol = "IPv6"
        elif pkt.haslayer(ARP):
            src_addr = pkt[ARP].psrc or pkt[ARP].hwsrc
            dst_addr = pkt[ARP].pdst or pkt[ARP].hwdst
            protocol = "ARP"

        if pkt.haslayer(TCP):
            transport = "TCP"
            src_port = int(pkt[TCP].sport)
            dst_port = int(pkt[TCP].dport)
            if 80 in (src_port, dst_port) or 8080 in (src_port, dst_port):
                protocol = "HTTP"
            elif 443 in (src_port, dst_port):
                protocol = "TLS"
            else:
                protocol = "TCP"
        elif pkt.haslayer(UDP):
            transport = "UDP"
            src_port = int(pkt[UDP].sport)
            dst_port = int(pkt[UDP].dport)
            if pkt.haslayer(DNS) or 53 in (src_port, dst_port):
                protocol = "DNS"
            else:
                protocol = "UDP"
        elif pkt.haslayer(ICMP):
            protocol = "ICMP"
            transport = "ICMP"

        records.append(
            TrafficRecord(
                timestamp=ts,
                protocol=protocol,
                src_addr=src_addr,
                dst_addr=dst_addr,
                length_bytes=length,
                src_port=src_port,
                dst_port=dst_port,
                transport_protocol=transport,
                agent_id=agent_id,
                session_id=session_id,
                info=info,
            )
        )

    return records


def extract_traffic_from_zeek(
    zeek_dir: Path | str,
    session_id: str = "",
    agent_id: str = "local",
) -> list[TrafficRecord]:
    """Parse Zeek conn.log JSON lines into normalized TrafficRecords."""
    zeek_root = Path(zeek_dir)
    conn_log = zeek_root / "conn.log"
    if not conn_log.is_file():
        conn_log = zeek_root / "conn.log.enc"
    if not conn_log.is_file():
        return []

    records: list[TrafficRecord] = []
    for line in read_text(conn_log, encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue

        ts = datetime.fromtimestamp(entry["ts"], UTC)
        proto = entry.get("proto", "ip").upper()
        service = entry.get("service")
        protocol = service.upper() if service else proto
        orig_bytes = entry.get("orig_bytes") or 0
        resp_bytes = entry.get("resp_bytes") or 0
        total_bytes = orig_bytes + resp_bytes

        records.append(
            TrafficRecord(
                timestamp=ts,
                protocol=protocol,
                src_addr=entry.get("id.orig_h", ""),
                dst_addr=entry.get("id.resp_h", ""),
                src_port=entry.get("id.orig_p"),
                dst_port=entry.get("id.resp_p"),
                length_bytes=total_bytes,
                transport_protocol=proto,
                agent_id=agent_id,
                session_id=session_id,
                info=f"{entry.get('conn_state', '')} {entry.get('history', '')}".strip(),
            )
        )

    return records


def load_session_traffic(
    results_root: Path | str,
    session_id: str,
    agent_id: str = "local",
) -> list[TrafficRecord]:
    """Load traffic records for a session from Zeek logs or raw capture file."""
    root = Path(results_root)
    sdir = root / session_id
    if not sdir.is_dir():
        return []

    # Try Zeek logs first
    zeek_dir = sdir / "zeek"
    if (zeek_dir / "conn.log").is_file() or (zeek_dir / "conn.log.enc").is_file():
        zeek_records = extract_traffic_from_zeek(zeek_dir, session_id, agent_id)
        if zeek_records:
            return zeek_records

    # Fallback to PCAP/PCAPNG in session folder
    for suffix in (".pcap", ".pcapng"):
        for candidate in (sdir / f"capture{suffix}", sdir / f"capture{suffix}.enc"):
            if candidate.is_file():
                return extract_traffic_from_pcap(candidate, session_id, agent_id)

    return []
