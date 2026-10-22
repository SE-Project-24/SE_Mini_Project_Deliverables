"""Manage independent live capture sessions for dashboard interface controls."""

from pathlib import Path
from threading import RLock
from uuid import UUID

from scapy.all import AsyncSniffer, get_if_list

from pps_agent.recorder import SessionRecorder
from pps_agent.session_store import SessionStore


class CaptureManager:
    """Start and stop independent packet captures by network interface."""

    def __init__(
        self,
        store: SessionStore,
        results_root: Path | str = "results",
    ) -> None:
        self.store = store
        self.results_root = Path(results_root)
        self._lock = RLock()
        self._active: dict[str, dict] = {}

    def interfaces(self) -> list[dict]:
        """Return interfaces available to Scapy and their capture status."""
        names = sorted(set(get_if_list()))
        with self._lock:
            return [
                {
                    "name": name,
                    "status": (
                        "running"
                        if any(
                            item["interface"] == name
                            for item in self._active.values()
                        )
                        else "stopped"
                    ),
                    "session_id": next(
                        (
                            sid
                            for sid, item in self._active.items()
                            if item["interface"] == name
                        ),
                        None,
                    ),
                }
                for name in names
            ]

    def start(self, interface: str) -> dict:
        """Start capture on one interface without affecting other interfaces."""
        interface = interface.strip()
        if not interface:
            raise ValueError("An interface name is required")

        available = set(get_if_list())
        if interface not in available:
            raise ValueError(f"Unknown network interface: {interface}")

        with self._lock:
            if any(
                item["interface"] == interface
                for item in self._active.values()
            ):
                raise ValueError(f"Capture is already running on {interface}")

            recorder = SessionRecorder(interface, self.results_root)
            recorder.session.status = "running"

            def record_packet(packet) -> None:
                try:
                    frame = bytes(packet)
                    recorder.write_frame(
                        frame,
                        original_length=len(packet),
                    )
                    recorder.session.packet_count += 1
                    recorder.session.byte_count += len(frame)
                except (OSError, RuntimeError, ValueError):
                    # A packet arriving during shutdown must not crash the UI.
                    pass

            sniffer = AsyncSniffer(
                iface=interface,
                prn=record_packet,
                store=False,
            )

            try:
                sniffer.start()
                session = recorder.session
                self.store.save(session)
                self._active[str(session.id)] = {
                    "interface": interface,
                    "recorder": recorder,
                    "sniffer": sniffer,
                }
            except Exception:
                try:
                    if sniffer.running:
                        sniffer.stop()
                except (OSError, RuntimeError, ValueError) as cleanup_error:
                    import warnings

                    warnings.warn(
                        f"Capture cleanup failed: {cleanup_error}",
                        RuntimeWarning,
                        stacklevel=2,
                    )
                finally:
                    recorder.stop()
                raise

            return session.to_dict()

    def stop(self, session_id: str) -> dict:
        """Stop only the requested capture session."""
        try:
            sid = str(UUID(session_id))
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError("Invalid session ID") from exc

        with self._lock:
            item = self._active.get(sid)
            if item is None:
                raise KeyError(f"No running capture session: {sid}")

            sniffer = item["sniffer"]
            recorder = item["recorder"]

            try:
                if sniffer.running:
                    sniffer.stop()
            except Exception as exc:
                raise RuntimeError(
                    f"Could not stop capture on {item['interface']}: {exc}"
                ) from exc

            session = recorder.stop()
            session.status = "completed"
            self.store.save(session)
            del self._active[sid]
            return session.to_dict()
