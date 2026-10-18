"""Contract tests for the capture-adapter stub (issue #5)."""

from collections.abc import Mapping
from uuid import UUID, uuid4

import pytest

from pps_capture import CaptureAdapter


@pytest.mark.parametrize("missing", ["capabilities", "start", "stop"])
def test_adapter_requires_every_operation(missing):
    methods = {
        name: lambda *args, **kwargs: None
        for name in ("capabilities", "start", "stop")
        if name != missing
    }
    incomplete_adapter = type("IncompleteAdapter", (CaptureAdapter,), methods)

    with pytest.raises(TypeError, match=missing):
        incomplete_adapter()


def test_base_adapter_is_abstract():
    with pytest.raises(TypeError):
        CaptureAdapter()


def test_concrete_adapter_can_implement_session_lifecycle():
    class FakeAdapter(CaptureAdapter):
        def __init__(self):
            self.active = {}

        def capabilities(self) -> Mapping[str, object]:
            return {"modes": ("ethernet",), "link_types": (1,)}

        def start(
            self, session_id: UUID, interface_id: str, options: Mapping[str, object]
        ) -> None:
            self.active[session_id] = (interface_id, dict(options))

        def stop(self, session_id: UUID) -> None:
            del self.active[session_id]

    adapter = FakeAdapter()
    first, second = uuid4(), uuid4()
    assert adapter.capabilities()["modes"] == ("ethernet",)

    adapter.start(first, "eth0", {"promiscuous": True})
    adapter.start(second, "eth1", {})
    assert adapter.active[first] == ("eth0", {"promiscuous": True})
    adapter.stop(first)
    assert first not in adapter.active
    assert second in adapter.active
    adapter.stop(second)
    assert not adapter.active
