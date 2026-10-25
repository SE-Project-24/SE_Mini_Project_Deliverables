"""Capture adapters (SAD 6.1, `pps-capture`): component A-03.

Adapters implement the common CaptureAdapter interface.
"""

from pps_capture.base import CaptureAdapter
from pps_capture.ethernet import (
    CapturePermissionError,
    CaptureStartError,
    EthernetAdapter,
    list_interfaces,
)

__all__ = [
    "CaptureAdapter",
    "CapturePermissionError",
    "CaptureStartError",
    "EthernetAdapter",
    "list_interfaces",
]
