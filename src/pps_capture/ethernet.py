"""Ethernet capture adapter (FR-03, SAD A-03): promiscuous capture on a host interface.

The adapter owns acquisition only. Each raw link-layer frame is handed to a sink
callback, which is where recording (``SessionRecorder``) happens.
"""

from collections.abc import Callable, Mapping
from threading import Lock
from uuid import UUID

from scapy.all import ETH_P_ALL, AsyncSniffer, conf, get_if_list

from pps_capture.base import CaptureAdapter

LINK_TYPE_ETHERNET = 1
SUPPORTED_OPTIONS = frozenset({"promiscuous"})

# Called with (session_id, frame bytes, original wire length).
FrameSink = Callable[[UUID, bytes, int], None]


class CapturePermissionError(PermissionError):
    """The host denied raw packet access to the capture interface."""


class CaptureStartError(RuntimeError):
    """The interface could not be opened for capture."""


def list_interfaces() -> list[str]:
    """Names of the host interfaces available for capture."""
    return sorted(set(get_if_list()))


class EthernetAdapter(CaptureAdapter):
    def __init__(self, sink: FrameSink) -> None:
        self._sink = sink
        self._lock = Lock()
        self._active: dict[UUID, tuple[AsyncSniffer, object]] = {}

    def capabilities(self) -> Mapping[str, object]:
        return {
            "modes": ("ethernet",),
            "link_types": (LINK_TYPE_ETHERNET,),
            "promiscuous": True,
            "options": tuple(sorted(SUPPORTED_OPTIONS)),
        }

    def start(
        self, session_id: UUID, interface_id: str, options: Mapping[str, object]
    ) -> None:
        unknown = set(options) - SUPPORTED_OPTIONS
        if unknown:
            raise ValueError(f"Unsupported capture options: {', '.join(sorted(unknown))}")
        if interface_id not in list_interfaces():
            raise ValueError(f"Unknown network interface: {interface_id}")
        promiscuous = bool(options.get("promiscuous", True))

        with self._lock:
            if session_id in self._active:
                raise ValueError(f"Session {session_id} is already capturing")
            # Opening the socket here (not inside the sniffer thread) makes a
            # missing privilege fail synchronously instead of silently.
            sock = self._open_socket(interface_id, promiscuous)
            try:
                sniffer = AsyncSniffer(
                    opened_socket=sock,
                    prn=lambda packet: self._deliver(session_id, packet),
                    store=False,
                )
                sniffer.start()
            except BaseException:
                sock.close()
                raise
            self._active[session_id] = (sniffer, sock)

    def stop(self, session_id: UUID) -> None:
        with self._lock:
            try:
                sniffer, sock = self._active.pop(session_id)
            except KeyError:
                raise KeyError(f"No running capture session: {session_id}") from None
        try:
            if sniffer.running:
                sniffer.stop()
        finally:
            sock.close()

    @staticmethod
    def _open_socket(interface_id: str, promiscuous: bool):
        try:
            return conf.L2listen(type=ETH_P_ALL, iface=interface_id, promisc=promiscuous)
        except PermissionError as exc:
            raise CapturePermissionError(
                f"Not permitted to capture on {interface_id}. Run the agent with raw-socket "
                "privileges: as root or with CAP_NET_RAW (Linux), or as Administrator with "
                "Npcap installed (Windows)."
            ) from exc
        except OSError as exc:
            raise CaptureStartError(f"Could not open {interface_id} for capture: {exc}") from exc

    def _deliver(self, session_id: UUID, packet) -> None:
        frame = bytes(packet)
        wire_length = max(getattr(packet, "wirelen", None) or len(frame), len(frame))
        self._sink(session_id, frame, wire_length)
