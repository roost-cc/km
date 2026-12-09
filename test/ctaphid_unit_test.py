"""Unit tests for the CTAPHID framer (`km/ctaphid.py`), against python-fido2's
client framing and against packets built by hand."""

from __future__ import annotations

import os
import struct
import time

import _ctap_pair as pair
import pytest
from fido2.ctap import CtapError
from fido2.hid import CAPABILITY, CTAPHID, TYPE_INIT

from km import ctaphid

ERR = CtapError.ERR


def _init_packet(cid: int, cmd: int, length: int, data: bytes = b"") -> bytes:
    return struct.pack(">IBH", cid, TYPE_INIT | cmd, length) + data


def _cont_packet(cid: int, seq: int, data: bytes = b"") -> bytes:
    return struct.pack(">IB", cid, seq) + data


class _Raw:
    """The framer driven in the test's thread, with hand-built packets."""

    def __init__(self) -> None:
        self.pipe = pair.Pipe()
        self.framer = ctaphid.Framer(pair.DeviceTransport(self.pipe))

    def send(self, *packets: bytes) -> ctaphid.Request | None:
        """Queue ``packets``; read them until one gives the caller a request
        (``receive(0)`` reads one packet a call)."""
        for packet in packets:
            self.pipe.to_device.put(packet.ljust(ctaphid.PACKET_SIZE, b"\0"))
        request = None
        while request is None and not self.pipe.to_device.empty():
            request = self.framer.receive(0)
        return request

    def replies(self) -> list[tuple[int, int, bytes]]:
        """Each reply as ``(cid, cmd, payload)``; continuation packets joined."""
        out: list[tuple[int, int, bytes, int]] = []  # with the length to cut the padding at
        while not self.pipe.to_host.empty():
            packet = self.pipe.to_host.get()
            cid = struct.unpack_from(">I", packet)[0]
            if packet[4] & TYPE_INIT:
                length = struct.unpack_from(">H", packet, 5)[0]
                out.append((cid, packet[4] & ~TYPE_INIT, packet[7:], length))
            else:
                c, cmd, data, length = out[-1]
                assert c == cid and packet[4] == (len(data) - 57) // 59
                out[-1] = (c, cmd, data + packet[5:], length)
        return [(cid, cmd, data[:length]) for cid, cmd, data, length in out]

    def channel(self) -> int:
        nonce = os.urandom(8)
        self.send(_init_packet(ctaphid.BROADCAST, CTAPHID.INIT, 8, nonce))
        [(cid, cmd, data)] = self.replies()
        assert (cid, cmd, data[:8]) == (ctaphid.BROADCAST, CTAPHID.INIT, nonce)
        return struct.unpack_from(">I", data, 8)[0]


def test_init_on_the_broadcast_channel_gives_a_channel_and_the_capabilities() -> None:
    pipe = pair.Pipe()
    with pair.serving(ctaphid.Framer(pair.DeviceTransport(pipe))):
        first, second = pair.client(pipe), pair.client(pipe)
    assert first._channel_id not in (0, ctaphid.BROADCAST)
    assert second._channel_id != first._channel_id
    assert first.version == 2
    assert first.capabilities == CAPABILITY.CBOR | CAPABILITY.NMSG


def test_a_ping_split_over_several_packets_echoes() -> None:
    pipe = pair.Pipe()
    payload = os.urandom(200)
    with pair.serving(ctaphid.Framer(pair.DeviceTransport(pipe))):
        assert pair.client(pipe).ping(payload) == payload


def test_a_cbor_message_split_over_several_packets_reaches_the_caller() -> None:
    raw = _Raw()
    cid = raw.channel()
    payload = os.urandom(150)  # 57 + 59 + 34 bytes
    request = raw.send(
        _init_packet(cid, CTAPHID.CBOR, 150, payload[:57]),
        _cont_packet(cid, 0, payload[57:116]),
        _cont_packet(cid, 1, payload[116:]),
    )
    assert request == ctaphid.Request(cid, CTAPHID.CBOR, payload)


def test_a_long_reply_splits_into_packets_the_client_joins() -> None:
    raw = _Raw()
    cid = raw.channel()
    payload = os.urandom(ctaphid.MAX_MESSAGE)
    raw.framer.send(cid, CTAPHID.CBOR, payload)
    assert raw.replies() == [(cid, CTAPHID.CBOR, payload)]


def test_a_wrong_sequence_number_gets_invalid_seq() -> None:
    raw = _Raw()
    cid = raw.channel()
    assert raw.send(_init_packet(cid, CTAPHID.PING, 100, b"x" * 57), _cont_packet(cid, 1)) is None
    assert raw.replies() == [(cid, CTAPHID.ERROR, bytes([ERR.INVALID_SEQ]))]
    # The message is dropped: its next continuation packet is ignored.
    raw.send(_cont_packet(cid, 2))
    assert raw.replies() == []


def test_another_channel_during_a_message_gets_channel_busy() -> None:
    raw = _Raw()
    first, second = raw.channel(), raw.channel()
    raw.send(_init_packet(first, CTAPHID.PING, 100, b"a" * 57))
    raw.send(_init_packet(second, CTAPHID.PING, 3, b"bbb"), _cont_packet(second, 0))
    assert raw.replies() == [
        (second, CTAPHID.ERROR, bytes([ERR.CHANNEL_BUSY])),
        (second, CTAPHID.ERROR, bytes([ERR.CHANNEL_BUSY])),
    ]
    raw.send(_cont_packet(first, 0, b"a" * 43))
    assert raw.replies() == [(first, CTAPHID.PING, b"a" * 100)]


def test_a_request_in_progress_makes_other_requests_busy_until_its_reply() -> None:
    raw = _Raw()
    first, second = raw.channel(), raw.channel()
    assert raw.send(_init_packet(first, CTAPHID.CBOR, 1, b"\x04")) is not None
    raw.send(_init_packet(second, CTAPHID.CBOR, 1, b"\x04"))
    assert raw.replies() == [(second, CTAPHID.ERROR, bytes([ERR.CHANNEL_BUSY]))]
    raw.framer.send(first, CTAPHID.CBOR, b"\0")
    raw.replies()
    assert raw.send(_init_packet(second, CTAPHID.CBOR, 1, b"\x04")) is not None


def test_cancel_reaches_the_caller_only_for_the_request_in_progress() -> None:
    raw = _Raw()
    first, second = raw.channel(), raw.channel()
    assert raw.send(_init_packet(first, CTAPHID.CANCEL, 0)) is None
    raw.send(_init_packet(first, CTAPHID.CBOR, 1, b"\x01"))
    assert raw.send(_init_packet(second, CTAPHID.CANCEL, 0)) is None
    assert raw.send(_init_packet(first, CTAPHID.CANCEL, 0)) == ctaphid.Request(
        first, CTAPHID.CANCEL, b""
    )
    assert raw.replies() == []  # CANCEL gets no reply


def test_init_on_a_channel_drops_its_message_in_parts() -> None:
    raw = _Raw()
    cid = raw.channel()
    raw.send(_init_packet(cid, CTAPHID.PING, 100, b"x" * 57))
    nonce = os.urandom(8)
    raw.send(_init_packet(cid, CTAPHID.INIT, 8, nonce))
    [(reply_cid, cmd, data)] = raw.replies()
    assert (reply_cid, cmd, data[:8]) == (cid, CTAPHID.INIT, nonce)
    assert struct.unpack_from(">I", data, 8)[0] == cid
    raw.send(_cont_packet(cid, 0, b"x" * 43))
    assert raw.replies() == []


@pytest.mark.parametrize(
    ("event", "cancels"),
    [("INIT on its channel", True), ("INIT on another channel", False), ("CBOR again", False)],
)
def test_init_during_approval_cannot_answer_a_replacement_request(
    event: str, cancels: bool
) -> None:
    """While the caller waits on a request (an approval), no event lets a
    second request on that channel through before the caller's reply, and
    the caller's reply reaches the host only for a request still open."""
    raw = _Raw()
    first, second = raw.channel(), raw.channel()
    assert raw.send(_init_packet(first, CTAPHID.CBOR, 3, b"old")) is not None
    packet = {
        "INIT on its channel": _init_packet(first, CTAPHID.INIT, 8, b"n" * 8),
        "INIT on another channel": _init_packet(second, CTAPHID.INIT, 8, b"n" * 8),
        "CBOR again": _init_packet(first, CTAPHID.CBOR, 3, b"new"),
    }[event]
    got = raw.send(packet)
    assert got == (ctaphid.Request(first, CTAPHID.CANCEL, b"") if cancels else None)
    raw.replies()
    # The replacement request waits until the caller answers the old one.
    assert raw.send(_init_packet(first, CTAPHID.CBOR, 3, b"new")) is None
    assert raw.replies() == [(first, CTAPHID.ERROR, bytes([ERR.CHANNEL_BUSY]))]
    raw.framer.send(first, CTAPHID.CBOR, b"\x2d")  # the old request's answer
    assert raw.replies() == ([] if cancels else [(first, CTAPHID.CBOR, b"\x2d")])
    assert raw.send(_init_packet(first, CTAPHID.CBOR, 3, b"new")) == ctaphid.Request(
        first, CTAPHID.CBOR, b"new"
    )


def test_init_after_a_cancel_is_answered_does_not_cancel_again() -> None:
    raw = _Raw()
    cid = raw.channel()
    raw.send(_init_packet(cid, CTAPHID.CBOR, 3, b"old"))
    assert raw.send(_init_packet(cid, CTAPHID.CANCEL, 0)) == ctaphid.Request(
        cid, CTAPHID.CANCEL, b""
    )
    raw.framer.send(cid, CTAPHID.CBOR, b"\x2d")
    assert raw.replies() == [(cid, CTAPHID.CBOR, b"\x2d")]
    assert raw.send(_init_packet(cid, CTAPHID.INIT, 8, b"n" * 8)) is None


@pytest.mark.parametrize("cmd", [CTAPHID.MSG, CTAPHID.WINK, CTAPHID.LOCK, CTAPHID.VENDOR_FIRST])
def test_other_commands_get_invalid_cmd(cmd: int) -> None:
    raw = _Raw()
    cid = raw.channel()
    raw.send(_init_packet(cid, cmd, 1, b"\0"))
    assert raw.replies() == [(cid, CTAPHID.ERROR, bytes([ERR.INVALID_COMMAND]))]


def test_a_message_longer_than_the_framing_allows_gets_invalid_len() -> None:
    raw = _Raw()
    cid = raw.channel()
    raw.send(_init_packet(cid, CTAPHID.CBOR, ctaphid.MAX_MESSAGE + 1))
    assert raw.replies() == [(cid, CTAPHID.ERROR, bytes([ERR.INVALID_LENGTH]))]


@pytest.mark.parametrize("cid", [0, ctaphid.BROADCAST])
def test_a_request_on_a_reserved_channel_gets_invalid_channel(cid: int) -> None:
    raw = _Raw()
    raw.send(_init_packet(cid, CTAPHID.PING, 1, b"x"))
    assert raw.replies() == [(cid, CTAPHID.ERROR, bytes([ERR.INVALID_CHANNEL]))]


_UNALLOCATED = 42
_B = ctaphid.BROADCAST


@pytest.mark.parametrize(
    ("packet", "reply_cid", "code"),
    [
        (lambda cid: _init_packet(_UNALLOCATED, CTAPHID.PING, 1, b"x"), _UNALLOCATED, "channel"),
        (lambda cid: _init_packet(_UNALLOCATED, CTAPHID.CBOR, 1, b"\4"), _UNALLOCATED, "channel"),
        (lambda cid: _init_packet(_UNALLOCATED, CTAPHID.CANCEL, 0), _UNALLOCATED, "channel"),
        (
            lambda cid: _init_packet(_UNALLOCATED, CTAPHID.INIT, 8, b"n" * 8),
            _UNALLOCATED,
            "channel",
        ),
        (lambda cid: _cont_packet(_UNALLOCATED, 0, b"x"), _UNALLOCATED, "channel"),
        (lambda cid: _init_packet(_B, CTAPHID.INIT, 0), _B, "length"),
        (lambda cid: _init_packet(_B, CTAPHID.INIT, 7, b"n" * 7), _B, "length"),
        (lambda cid: _init_packet(_B, CTAPHID.INIT, 9, b"n" * 9), _B, "length"),
        (lambda cid: _init_packet(cid, CTAPHID.INIT, 0), None, "length"),
    ],
    ids=[
        "PING on an unallocated channel",
        "CBOR on an unallocated channel",
        "CANCEL on an unallocated channel",
        "INIT on an unallocated channel",
        "continuation on an unallocated channel",
        "broadcast INIT without a nonce",
        "broadcast INIT with a short nonce",
        "broadcast INIT with a long nonce",
        "channel INIT without a nonce",
    ],
)
def test_framer_rejects_unallocated_channel_and_invalid_init_length(
    packet, reply_cid: int | None, code: str
) -> None:
    raw = _Raw()
    cid = raw.channel()
    assert cid != _UNALLOCATED
    assert raw.send(packet(cid)) is None
    error = ERR.INVALID_CHANNEL if code == "channel" else ERR.INVALID_LENGTH
    assert raw.replies() == [(reply_cid or cid, CTAPHID.ERROR, bytes([error]))]
    # A rejected broadcast INIT gives out no channel.
    assert _UNALLOCATED not in raw.framer._channels and len(raw.framer._channels) == 1


class _Stream:
    """A host that does not stop: it sends ``first``, then ``repeat`` every
    millisecond, 1000 times (so a framer that ignores its deadline fails
    the test instead of hanging it)."""

    def __init__(self, first: list[bytes], repeat: bytes) -> None:
        self._first = [p.ljust(ctaphid.PACKET_SIZE, b"\0") for p in first]
        self._repeat = repeat.ljust(ctaphid.PACKET_SIZE, b"\0")
        self.reads = 0

    def read_packet(self, timeout: float) -> bytes | None:
        self.reads += 1
        if self._first:
            return self._first.pop(0)
        if self.reads > 1000:
            return None
        time.sleep(0.001)
        return self._repeat

    def write_packet(self, packet: bytes) -> None:
        pass


_NEW_CHANNEL = _init_packet(ctaphid.BROADCAST, CTAPHID.INIT, 8, b"n" * 8)


@pytest.mark.parametrize(
    ("first", "repeat"),
    [
        ([_NEW_CHANNEL], _init_packet(1, CTAPHID.PING, 1, b"x")),
        ([], _NEW_CHANNEL),
        ([_NEW_CHANNEL], _init_packet(1, CTAPHID.INIT, 8, b"n" * 8)),
        ([_NEW_CHANNEL, _NEW_CHANNEL, _init_packet(1, CTAPHID.CBOR, 1, b"\4")],
         _init_packet(2, CTAPHID.CBOR, 1, b"\4")),
        ([_NEW_CHANNEL], _cont_packet(1, 0, b"x")),
        ([], _init_packet(_UNALLOCATED, CTAPHID.PING, 1, b"x")),
    ],
    ids=["PING", "broadcast INIT", "channel INIT", "busy channel", "stray continuation",
         "unallocated channel"],
)  # fmt: skip
def test_ping_stream_cannot_extend_receive_deadline(first: list[bytes], repeat: bytes) -> None:
    stream = _Stream(first, repeat)
    framer = ctaphid.Framer(stream)
    for _ in first:
        framer.receive(0)  # one packet a call
    stream.reads = 0
    started = time.monotonic()
    assert framer.receive(0.02) is None
    assert time.monotonic() - started < 0.5
    assert stream.reads < 100


def test_keepalive_is_one_packet_with_the_status() -> None:
    raw = _Raw()
    cid = raw.channel()
    raw.framer.send_keepalive(cid, 2)
    assert raw.replies() == [(cid, CTAPHID.KEEPALIVE, b"\x02")]
