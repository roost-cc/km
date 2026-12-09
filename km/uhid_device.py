"""The kernel side of ``km key``: a FIDO HID device made through ``/dev/uhid``.

:func:`open_device` creates a USB HID device with the FIDO report descriptor
(CTAP 2.1 §11.2.8.1), so a browser lists it like a plugged-in security key,
and gives the packet transport that :class:`km.ctaphid.Framer` reads. The
device is gone when the context ends, and the kernel also removes it when
km's ``/dev/uhid`` descriptor closes, so a killed km leaves nothing behind.

This is the only module that imports ``hidtools`` (Linux only), so km
installs and runs on other systems.
"""

from __future__ import annotations

import collections
import contextlib
import select
import time
from collections.abc import Iterator

from fido2.hid.base import FIDO_USAGE, FIDO_USAGE_PAGE

from km.ctaphid import PACKET_SIZE
from km.errors import describe_error

SETUP_HINT = 'see the "Security key" section of km\'s README'


class DeviceError(OSError):
    """``/dev/uhid`` cannot be opened, the device cannot be made, or
    ``hid-tools`` cannot be imported. The message names the README's
    "Security key" section."""


# hid-tools installs only on Linux (pyproject.toml): without it, importing
# this module raises DeviceError, which ``km key`` reports like a closed
# ``/dev/uhid``.
try:
    from hidtools.uhid import UHIDDevice
    from hidtools.util import BusType
except ImportError as err:
    raise DeviceError(f"cannot import hid-tools ({describe_error(err)}); {SETUP_HINT}") from None

NAME = "km security key"
# The pid.codes test vendor and product ids.
_VENDOR_ID = 0x1209
_PRODUCT_ID = 0x0001

# The FIDO report descriptor: 64-byte input and output reports, no report id.
_REPORT_DESCRIPTOR = bytes(
    [
        0x06, *FIDO_USAGE_PAGE.to_bytes(2, "little"),  # Usage Page (FIDO Alliance, 0xF1D0)
        0x09, FIDO_USAGE,  # Usage (CTAPHID)
        0xA1, 0x01,  # Collection (Application)
        0x09, 0x20,  #   Usage (Input Report Data)
        0x15, 0x00,  #   Logical Minimum (0)
        0x26, 0xFF, 0x00,  #   Logical Maximum (255)
        0x75, 0x08,  #   Report Size (8)
        0x95, PACKET_SIZE,  #   Report Count (64)
        0x81, 0x02,  #   Input (Data, Variable, Absolute)
        0x09, 0x21,  #   Usage (Output Report Data)
        0x15, 0x00,  #   Logical Minimum (0)
        0x26, 0xFF, 0x00,  #   Logical Maximum (255)
        0x75, 0x08,  #   Report Size (8)
        0x95, PACKET_SIZE,  #   Report Count (64)
        0x91, 0x02,  #   Output (Data, Variable, Absolute)
        0xC0,  # End Collection
    ]
)  # fmt: skip


class _SecurityKeyDevice(UHIDDevice):
    def __init__(self) -> None:
        super().__init__()
        self.name = NAME
        self.info = (BusType.USB, _VENDOR_ID, _PRODUCT_ID)
        self.rdesc = _REPORT_DESCRIPTOR
        self._packets: collections.deque[bytes] = collections.deque()

    def output_report(self, data: list[int], size: int, rtype: int) -> None:
        packet = bytes(data[:size])
        # A hidraw write starts with the report number, 0 for a device
        # without report ids, and uhid passes that byte on.
        if len(packet) == PACKET_SIZE + 1:
            packet = packet[1:]
        self._packets.append(packet)

    def read_packet(self, timeout: float) -> bytes | None:
        deadline = time.monotonic() + timeout
        while not self._packets:
            left = deadline - time.monotonic()
            if left <= 0:
                return None
            if select.select([self.fd], [], [], left)[0]:
                self.dispatch(0)
        return self._packets.popleft()

    def write_packet(self, packet: bytes) -> None:
        self.call_input_event(packet)


@contextlib.contextmanager
def open_device() -> Iterator[_SecurityKeyDevice]:
    """Create the device; yield its transport; destroy the device."""
    try:
        device = _SecurityKeyDevice()
    except OSError as err:
        raise DeviceError(f"cannot open /dev/uhid ({describe_error(err)}); {SETUP_HINT}") from None
    with device:
        device.create_kernel_device()
        yield device
