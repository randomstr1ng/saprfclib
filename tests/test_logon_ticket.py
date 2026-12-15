# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.
"""Logon with an SAP logon ticket (MYSAPSSO2), against logon_ticket_request.json (#78).

A live reference-client logon on kernel 916: the ticket travels in record 0x0670,
single-byte and verbatim, where the user (0x0111) and password (0x0117) records
would be. Its value in the fixture is an equal-length placeholder.
"""

from __future__ import annotations

import json
import socket
from pathlib import Path

import pytest

from saprfclib.connection import Connection, connect, connect_async
from saprfclib.exceptions import LogonError
from saprfclib.invoke import _iter_tlv_records
from saprfclib.session import Session
from saprfclib.trace import redact
from tests.conftest import GOLDEN_ROOT, load_fixture

FX = json.loads(
    (Path(__file__).parent / "golden" / "framing" / "logon_ticket_request.json").read_text()
)
REQUEST = bytes.fromhex(FX["request_hex"])
RECORDS = dict(_iter_tlv_records(REQUEST[92:]))
TICKET = RECORDS[0x0670].decode("ascii")


def _no_socket(host: str, port: int) -> socket.socket:
    raise AssertionError("a refused ticket must not open a socket")


def test_the_logon_carries_the_ticket_where_the_reference_client_does() -> None:
    tlv = Connection._build_logon_request(
        client="001",
        user=None,
        passwd=None,
        session_token=RECORDS[0x0514],
        mysapsso2=TICKET,
    )
    ours = list(_iter_tlv_records(tlv))
    assert [f"0x{t:04x}" for t, _ in ours] == FX["request_records"]
    assert dict(ours)[0x0670] == RECORDS[0x0670]
    assert 0x0111 not in dict(ours) and 0x0117 not in dict(ours)


def test_a_ticket_long_enough_takes_the_extended_length_form() -> None:
    tlv = Connection._build_logon_request(
        client="001", user=None, passwd=None, mysapsso2="A" * 70000
    )
    # handshake.md, "Extended TLV length in the logon": 06 70 FF FF 00 01 11 70.
    assert bytes.fromhex("0670ffff00011170") in tlv
    assert dict(_iter_tlv_records(tlv))[0x0670] == b"A" * 70000


@pytest.mark.parametrize(
    "extra",
    [
        {"user": "DEVELOPER"},
        {"passwd": "secret"},
        {"user": "DEVELOPER", "passwd": "secret"},
        {"wshost": "host1", "wsport": 50001},
        {"snc_partnername": "p:CN=A4H"},
    ],
    ids=["user", "passwd", "both", "websocket", "snc"],
)
def test_what_a_ticket_logon_cannot_carry_is_refused_before_connecting(extra: dict) -> None:
    with pytest.raises(ValueError) as ei:
        connect("198.51.100.9", "00", "001", mysapsso2=TICKET, socket_factory=_no_socket, **extra)
    assert TICKET not in str(ei.value)


@pytest.mark.parametrize(
    "ticket", ["", "tickét", "tick et\n"], ids=["empty", "non-ascii", "control"]
)
def test_a_ticket_that_is_not_cookie_text_is_refused(ticket: str) -> None:
    with pytest.raises(ValueError, match="mysapsso2"):
        connect("198.51.100.9", "00", "001", mysapsso2=ticket, socket_factory=_no_socket)


async def test_connect_async_refuses_the_same() -> None:
    with pytest.raises(ValueError, match="no user and no passwd"):
        await connect_async("198.51.100.9", "00", "001", user="DEVELOPER", mysapsso2=TICKET)


def test_a_refused_ticket_is_a_logon_error() -> None:
    handshake = GOLDEN_ROOT / "handshake"
    sess = Session()
    sess.start()
    for name in ("ni_version_response", "gw_connect_response", "gw_done_server"):
        sess.feed(load_fixture(handshake, name).payload_bytes)
    with pytest.raises(LogonError, match="Name or password is incorrect"):
        sess.feed(bytes.fromhex(FX["refused_reply_hex"]))


def test_the_ticket_logon_stays_on_the_handshake_for_a_reconnect() -> None:
    import inspect

    from saprfclib.connection import AsyncConnection

    # A transactional retry reopens the connection with the stored handshake
    # arguments; without the ticket there it would log on anonymously.
    src = inspect.getsource(AsyncConnection._handshake)
    assert '"mysapsso2": mysapsso2' in src


def test_a_trace_never_holds_the_ticket() -> None:
    safe = redact(REQUEST)
    assert len(safe) == len(REQUEST)
    assert dict(_iter_tlv_records(safe[92:]))[0x0670] == bytes(len(RECORDS[0x0670]))
