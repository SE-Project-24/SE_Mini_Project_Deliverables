
"""Automated TC-01 checks for the capture-adapter contract."""

from collections.abc import Mapping
from uuid import UUID, uuid4

import pytest

from pps_capture import CaptureAdapter


def test_tc01_capture_adapter_requires_all_operations():
    """Verify that every required capture operation is abstract."""
    for missing in ("capabilities", "start", "stop"):
        methods = {
            name: lambda *args, **kwargs: None
            for name in ("capabilities", "start", "stop")
            if name != missing
        }
        incomplete_adapter = type(
            f"IncompleteAdapterMissing{missing}",
            (CaptureAdapter,),
            methods,
        )

        with pytest.raises(TypeError, match=missing):
            incomplete_adapter()


def test_tc01_fake_adapter_starts_and_stops_a_session():
    """Verify session start/stop behavior using a fake adapter."""

    class FakeAdapter(CaptureAdapter):
        def __init__(self):
            self.active = {}

        def capabilities(self) -> Mapping[str, object]:
            return {"modes": ("ethernet",), "link_types": (1,)}

        def start(
            self,
            session_id: UUID,
            interface_id: str,
            options: Mapping[str, object],
        ) -> None:
            self.active[session_id] = (interface_id, dict(options))

        def stop(self, session_id: UUID) -> None:
            del self.active[session_id]

    adapter = FakeAdapter()
    session_id = uuid4()

    adapter.start(session_id, "eth0", {"promiscuous": True})

    assert adapter.active[session_id] == ("eth0", {"promiscuous": True})

    adapter.stop(session_id)

    assert session_id not in adapter.active
