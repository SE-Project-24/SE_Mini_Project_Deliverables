"""Test Plan ID: TC-01 — Start Packet Capture."""

from collections.abc import Mapping
from uuid import UUID

from pps_capture import CaptureAdapter


def test_tc01_capture_adapter_reports_capabilities_and_lifecycle():
    """Verify a concrete adapter can start and stop a capture session."""

    class FakeAdapter(CaptureAdapter):
        def __init__(self):
            self.active = set()

        def capabilities(self) -> Mapping[str, object]:
            return {"modes": ("ethernet",), "link_types": (1,)}

        def start(
            self,
            session_id: UUID,
            interface_id: str,
            options: Mapping[str, object],
        ) -> None:
            self.active.add(session_id)

        def stop(self, session_id: UUID) -> None:
            self.active.remove(session_id)

    from uuid import uuid4

    adapter = FakeAdapter()
    session_id = uuid4()

    assert adapter.capabilities()["modes"] == ("ethernet",)
    adapter.start(session_id, "eth0", {"promiscuous": True})
    assert session_id in adapter.active

    adapter.stop(session_id)
    assert session_id not in adapter.active