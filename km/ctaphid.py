"""The device side of CTAPHID: the FIDO USB HID framing (CTAP 2.1 §11.2.4).

A CTAPHID message travels in 64-byte packets. The first (init) packet holds
the channel id, the command and the message length; each continuation packet
holds the channel id and a sequence number. :class:`Framer` rebuilds a
request from its packets and splits a reply the same way. It answers
``INIT`` and ``PING`` itself and gives the caller each ``CBOR`` request and
each ``CANCEL`` of the request in progress.

Why km frames by hand (operator approval, S-1146, 2026-12-09): CTAPHID
framing is the FIDO standard, and no maintained Python library frames it on
the device side. ``fido2`` frames only as a client, in private code;
``soft-fido2`` is an application with its own passkey files and PIN model and
no hook for km's storage or approval; ``ctap-keyring-device`` has had no
release since 2021. The unit tests check this framer against python-fido2's
client framing on every run (``test/ctaphid_unit_test.py``).
"""

from __future__ import annotations

import struct
import time
from typing import NamedTuple, Protocol

from fido2.ctap import STATUS, CtapError
from fido2.hid import CAPABILITY, CTAPHID, TYPE_INIT

PACKET_SIZE = 64
BROADCAST = 0xFFFFFFFF
_INIT_DATA = PACKET_SIZE - 7  # channel (4), command (1), length (2)
_CONT_DATA = PACKET_SIZE - 5  # channel (4), sequence (1)
MAX_MESSAGE = _INIT_DATA + 128 * _CONT_DATA  # 7609 bytes
_NONCE_SIZE = 8  # the INIT request is its nonce
_PROTOCOL_VERSION = 2
_DEVICE_VERSION = (0, 0, 1)
_CAPABILITIES = CAPABILITY.CBOR | CAPABILITY.NMSG


class Transport(Protocol):
    def read_packet(self, timeout: float) -> bytes | None:
        """The next packet, or None when none arrives within ``timeout`` seconds."""

    def write_packet(self, packet: bytes) -> None: ...


class Request(NamedTuple):
    """A whole message for the caller: ``CTAPHID.CBOR`` with its payload, or
    ``CTAPHID.CANCEL`` (empty payload) for the request in progress."""

    cid: int
    cmd: int
    payload: bytes


class _Partial:
    """A message whose continuation packets are still to come."""

    def __init__(self, cid: int, cmd: int, length: int, data: bytes) -> None:
        self.cid, self.cmd, self.length, self.data = cid, cmd, length, data
        self.seq = 0


class Framer:
    """CTAPHID on ``transport``. One request is in progress at a time: from
    the moment :meth:`receive` returns a ``CBOR`` request until :meth:`send`
    answers it, a new request from any channel gets ``ERR_CHANNEL_BUSY``.
    An ``INIT`` on that request's channel reaches the caller as a ``CANCEL``.
    A packet on a channel that no broadcast ``INIT`` gave out gets
    ``ERR_INVALID_CHANNEL``, and an ``INIT`` whose nonce is not 8 bytes gets
    ``ERR_INVALID_LENGTH``."""

    def __init__(self, transport: Transport) -> None:
        self._transport = transport
        self._partial: _Partial | None = None
        self._active: int | None = None
        self._reset = False  # an INIT reset the request in progress
        self._channels: set[int] = set()  # the channels a broadcast INIT gave out
        self._next_cid = 1

    def receive(self, timeout: float) -> Request | None:
        """Read packets until a whole ``CBOR`` request or a ``CANCEL`` of the
        request in progress arrives, or until ``timeout`` seconds pass (None).
        Packets that the framer answers itself (``PING``, ``INIT``, errors)
        do not extend the wait. A message still in parts stays for the next
        call."""
        deadline = time.monotonic() + timeout
        while True:
            packet = self._transport.read_packet(max(0.0, deadline - time.monotonic()))
            if packet is None:
                return None
            request = self._packet(packet[:PACKET_SIZE].ljust(PACKET_SIZE, b"\0"))
            if request is not None:
                return request
            if time.monotonic() >= deadline:
                return None

    def send(self, cid: int, cmd: int, data: bytes) -> None:
        """Send ``data`` as command ``cmd`` on channel ``cid``, split into
        packets. A ``CBOR`` reply on the channel in progress ends its
        request; if an ``INIT`` reset that request, the reply is not sent."""
        if cmd == CTAPHID.CBOR and cid == self._active:
            self._active = None
            if self._reset:
                self._reset = False
                return
        header = struct.pack(">IBH", cid, TYPE_INIT | cmd, len(data))
        chunk, rest = data[:_INIT_DATA], data[_INIT_DATA:]
        self._write(header + chunk)
        seq = 0
        while rest:
            chunk, rest = rest[:_CONT_DATA], rest[_CONT_DATA:]
            self._write(struct.pack(">IB", cid, seq) + chunk)
            seq += 1

    def send_error(self, cid: int, code: int) -> None:
        self.send(cid, CTAPHID.ERROR, bytes([code]))

    def send_keepalive(self, cid: int, status: STATUS) -> None:
        self._write(struct.pack(">IBHB", cid, TYPE_INIT | CTAPHID.KEEPALIVE, 1, status))

    def _write(self, packet: bytes) -> None:
        self._transport.write_packet(packet.ljust(PACKET_SIZE, b"\0"))

    def _packet(self, packet: bytes) -> Request | None:
        (cid,) = struct.unpack_from(">I", packet)
        is_init = bool(packet[4] & TYPE_INIT)
        cmd = packet[4] & ~TYPE_INIT
        # Only an INIT may use the broadcast channel; every other packet
        # needs a channel that a broadcast INIT gave out.
        broadcast_init = is_init and cmd == CTAPHID.INIT and cid == BROADCAST
        if cid not in self._channels and not broadcast_init:
            self.send_error(cid, CtapError.ERR.INVALID_CHANNEL)
            return None
        if is_init:
            (length,) = struct.unpack_from(">H", packet, 5)
            return self._init_packet(cid, cmd, length, packet[7:])
        return self._continuation(cid, packet[4], packet[5:])

    def _init_packet(self, cid: int, cmd: int, length: int, data: bytes) -> Request | None:
        if cmd == CTAPHID.INIT:
            if length != _NONCE_SIZE:
                self.send_error(cid, CtapError.ERR.INVALID_LENGTH)
                return None
            return self._init(cid, data[:_NONCE_SIZE])
        if cmd == CTAPHID.CANCEL:
            return Request(cid, cmd, b"") if cid == self._active else None
        partial = self._partial
        if self._active is not None or (partial is not None and partial.cid != cid):
            self.send_error(cid, CtapError.ERR.CHANNEL_BUSY)
            return None
        if partial is not None:  # a new init packet before the last continuation
            self._partial = None
            self.send_error(cid, CtapError.ERR.INVALID_SEQ)
            return None
        if cmd not in (CTAPHID.PING, CTAPHID.CBOR):
            self.send_error(cid, CtapError.ERR.INVALID_COMMAND)
            return None
        if length > MAX_MESSAGE:
            self.send_error(cid, CtapError.ERR.INVALID_LENGTH)
            return None
        if length > len(data):
            self._partial = _Partial(cid, cmd, length, data)
            return None
        return self._message(cid, cmd, data[:length])

    def _continuation(self, cid: int, seq: int, data: bytes) -> Request | None:
        partial = self._partial
        if partial is None:
            return None  # a stray continuation packet is ignored
        if cid != partial.cid:
            self.send_error(cid, CtapError.ERR.CHANNEL_BUSY)
            return None
        if seq != partial.seq:
            self._partial = None
            self.send_error(cid, CtapError.ERR.INVALID_SEQ)
            return None
        partial.seq += 1
        partial.data += data
        if len(partial.data) < partial.length:
            return None
        self._partial = None
        return self._message(cid, partial.cmd, partial.data[: partial.length])

    def _message(self, cid: int, cmd: int, data: bytes) -> Request | None:
        if cmd == CTAPHID.PING:
            self.send(cid, CTAPHID.PING, data)
            return None
        self._active = cid
        return Request(cid, cmd, data)

    def _init(self, cid: int, nonce: bytes) -> Request | None:
        """Answer ``INIT``: on the broadcast channel, with a new channel id;
        on a channel, by dropping that channel's message in parts. On the
        channel of the request in progress, it also resets that request:
        the caller gets a ``CANCEL``, the channel stays busy until the
        caller's reply, and :meth:`send` drops that reply."""
        if cid == BROADCAST:
            new_cid = self._next_cid
            self._next_cid += 1
            self._channels.add(new_cid)
        else:
            new_cid = cid
            if self._partial is not None and self._partial.cid == cid:
                self._partial = None
        reply = nonce + struct.pack(
            ">IB3BB", new_cid, _PROTOCOL_VERSION, *_DEVICE_VERSION, _CAPABILITIES
        )
        self.send(cid, CTAPHID.INIT, reply)
        if cid == self._active and not self._reset:
            self._reset = True
            return Request(cid, CTAPHID.CANCEL, b"")
        return None
