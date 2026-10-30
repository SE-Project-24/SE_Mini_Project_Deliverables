"""Manage independent live capture sessions for dashboard interface controls."""

from pathlib import Path
from threading import RLock
from uuid import UUID

from pps_agent.recorder import SessionRecorder
from pps_agent.session_store import SessionStore
from pps_capture import EthernetAdapter, list_interfaces
from pps_capture.wifi import LINK_TYPE_RADIOTAP, WiFiAdapter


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
        self._adapter = EthernetAdapter(self._record_frame)
        self._wifi_adapter = WiFiAdapter(self._record_frame)

    def _record_frame(self, session_id: UUID, frame: bytes, wire_length: int) -> None:
        item = self._active.get(str(session_id))
        if item is None:
            return
        recorder = item["recorder"]
        try:
            recorder.write_frame(frame, original_length=wire_length)
            recorder.session.packet_count += 1
            recorder.session.byte_count += len(frame)
        except (OSError, RuntimeError, ValueError):
            # A packet arriving during shutdown must not crash the UI.
            pass

    def interfaces(self) -> list[dict]:
        """Return interfaces available to Scapy and their capture status."""
        names = list_interfaces()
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

    def start(self, interface: str, mode: str = "ethernet") -> dict:
        """Start capture on one interface without affecting other interfaces."""
        if mode not in ("ethernet", "wifi"):
            raise ValueError("Capture mode must be ethernet or wifi")
        interface = interface.strip()
        if not interface:
            raise ValueError("An interface name is required")

        if interface not in list_interfaces():
            raise ValueError(f"Unknown network interface: {interface}")

        with self._lock:
            if any(
                item["interface"] == interface
                for item in self._active.values()
            ):
                raise ValueError(f"Capture is already running on {interface}")

            adapter = self._wifi_adapter if mode == "wifi" else self._adapter
            recorder = (SessionRecorder(interface, self.results_root, link_type=LINK_TYPE_RADIOTAP)
                        if mode == "wifi" else SessionRecorder(interface, self.results_root))
            recorder.session.status = "running"
            session = recorder.session
            sid = str(session.id)
            # Registered first so frames arriving right after start are not lost.
            self._active[sid] = {"interface": interface, "recorder": recorder, "adapter": adapter}

            try:
                adapter.start(session.id, interface, {} if mode == "wifi" else {"promiscuous": True})
                self.store.save(session)
            except Exception:
                self._active.pop(sid, None)
                try:
                    adapter.stop(session.id)
                except KeyError:
                    pass  # the adapter never started this session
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

            recorder = item["recorder"]

            try:
                item["adapter"].stop(UUID(sid))
            except Exception as exc:
                raise RuntimeError(
                    f"Could not stop capture on {item['interface']}: {exc}"
                ) from exc

            session = recorder.stop()
            session.status = "completed"
            self.store.save(session)
            del self._active[sid]
            return session.to_dict()
