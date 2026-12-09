"""An in-memory CTAPHID link: python-fido2's client at one end, km's framer
(:mod:`km.ctaphid`) at the other. Shared by the framer, handler and
``km key`` unit tests."""

from __future__ import annotations

import contextlib
import queue
import threading
from collections.abc import Callable, Iterator

from fido2.ctap2 import Ctap2
from fido2.hid import CTAPHID, CtapHidDevice
from fido2.hid.base import CtapHidConnection, HidDescriptor

from km import ctaphid

DESCRIPTOR = HidDescriptor("memory", 0x1209, 0x0001, 64, 64, "km security key", None)
READ_TIMEOUT = 5


class Pipe:
    """Two packet queues: host to device and device to host."""

    def __init__(self) -> None:
        self.to_device: queue.Queue[bytes] = queue.Queue()
        self.to_host: queue.Queue[bytes] = queue.Queue()


class HostConnection(CtapHidConnection):
    """The client's end, as python-fido2 reads and writes a hidraw node."""

    def __init__(self, pipe: Pipe) -> None:
        self._pipe = pipe

    def read_packet(self) -> bytes:
        return self._pipe.to_host.get(timeout=READ_TIMEOUT)

    def write_packet(self, data: bytes) -> None:
        self._pipe.to_device.put(bytes(data))

    def close(self) -> None:
        pass


class DeviceTransport:
    """The device's end: the transport that :class:`km.ctaphid.Framer` takes."""

    def __init__(self, pipe: Pipe) -> None:
        self._pipe = pipe

    def read_packet(self, timeout: float) -> bytes | None:
        try:
            return self._pipe.to_device.get(timeout=timeout)
        except queue.Empty:
            return None

    def write_packet(self, packet: bytes) -> None:
        assert len(packet) == ctaphid.PACKET_SIZE
        self._pipe.to_host.put(packet)


def client(pipe: Pipe) -> CtapHidDevice:
    """python-fido2's HID device on ``pipe`` (it sends ``INIT`` at once)."""
    return CtapHidDevice(DESCRIPTOR, HostConnection(pipe))


@contextlib.contextmanager
def serving(
    framer: ctaphid.Framer, handle: Callable[[bytes], bytes] | None = None
) -> Iterator[None]:
    """Run ``framer`` in a thread until the block ends, answering each
    ``CBOR`` request with ``handle(payload)``."""
    stop = threading.Event()
    failures: list[BaseException] = []

    def loop() -> None:
        try:
            while not stop.is_set():
                request = framer.receive(0.02)
                if request is not None and request.cmd == CTAPHID.CBOR and handle:
                    framer.send(request.cid, CTAPHID.CBOR, handle(request.payload))
        except BaseException as err:  # noqa: BLE001 -- reported by the test thread
            failures.append(err)

    thread = threading.Thread(target=loop, daemon=True)
    thread.start()
    try:
        yield
    finally:
        stop.set()
        thread.join(READ_TIMEOUT)
    if failures:
        raise failures[0]


def ctap2(pipe: Pipe) -> Ctap2:
    return Ctap2(client(pipe))
