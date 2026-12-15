# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.
"""A WebSocket RFC session the server closed says so, and a wRFC trace records it (#135).

A send after the server closed the session used to fail with "WebSocket send failed:
LocalProtocolError", the name of a wsproto exception, and nothing else. The structure
layout lookups of the metadata bootstrap made that the usual case: they caught every
exception, so the close surfaced as a warning in the log, and the next lookup or the call
itself then failed to send into the closed session.
"""

from __future__ import annotations

import socket
import threading
from pathlib import Path

import pytest
from wsproto import ConnectionType
from wsproto.connection import Connection as WsConnection
from wsproto.events import BytesMessage, CloseConnection

from saprfclib.exceptions import WebSocketError
from saprfclib.trace import RfcTrace
from saprfclib.ws import WsTransport


def _pair() -> tuple[socket.socket, socket.socket]:
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    accepted: list[socket.socket] = []
    t = threading.Thread(target=lambda: accepted.append(listener.accept()[0]), daemon=True)
    t.start()
    client = socket.create_connection(("127.0.0.1", listener.getsockname()[1]))
    t.join(1.0)
    listener.close()
    return client, accepted[0]


def _session(trace: RfcTrace | None = None) -> tuple[WsTransport, socket.socket, WsConnection]:
    client, server = _pair()
    transport = WsTransport(
        client, WsConnection(ConnectionType.CLIENT), ws_ping_interval=0.0, trace=trace
    )
    return transport, server, WsConnection(ConnectionType.SERVER)


def test_a_send_after_a_drained_close_names_the_close() -> None:
    # The reproduction from #135: a reply and a close in one write.
    t, server, peer = _session()
    server.sendall(
        peer.send(BytesMessage(data=b"reply"))
        + peer.send(CloseConnection(code=1000, reason="session over"))
    )
    assert t.recv_message() == b"reply"
    assert t.drain_queued_close() is not None
    with pytest.raises(WebSocketError) as ei:
        t.send_message(b"next call")
    text = str(ei.value)
    assert "code 1000" in text and "session over" in text and "REMOTE_CLOSING" in text
    assert "LocalProtocolError" not in text


def test_a_send_after_a_close_raised_by_recv_names_the_close() -> None:
    # What the bootstrap did: the receive raised the close, and something sent anyway.
    t, server, peer = _session()
    server.sendall(peer.send(CloseConnection(code=1011, reason="internal error")))
    with pytest.raises(WebSocketError, match="code 1011"):
        t.recv_message()
    with pytest.raises(WebSocketError, match=r"already closed .*code 1011.*internal error"):
        t.send_message(b"next call")


def test_a_send_with_no_close_names_the_state_and_the_wsproto_reason() -> None:
    t, _server, _peer = _session()
    t._ws.send(CloseConnection(code=1000))  # the client closed it itself
    with pytest.raises(WebSocketError) as ei:
        t.send_message(b"next call")
    text = str(ei.value)
    assert "LOCAL_CLOSING" in text and "cannot be sent" in text


@pytest.mark.parametrize(
    "failure",
    [
        WebSocketError("WebSocket closed by peer (code 1011)"),
        EOFError("connection closed after 0/4 bytes"),
    ],
    ids=["websocket-close", "classic-eof"],
)
def test_a_layout_lookup_that_loses_the_connection_ends_the_bootstrap(
    failure: Exception,
) -> None:
    from tests.test_metadata_bootstrap import GOLDEN, _conn_with

    conn = _conn_with((GOLDEN / "gfi_compressed_params_response.bin").read_bytes())
    attempted: list[str] = []

    def lookup(tabname: str) -> object:
        attempted.append(tabname)
        raise failure

    conn._call_struct_bootstrap = lookup  # type: ignore[method-assign]
    with pytest.raises(type(failure)) as ei:
        conn._call_bootstrap("BAPI_USER_GET_DETAIL")
    assert ei.value is failure
    # Nothing more was sent into the closed session.
    assert len(attempted) == 1


def test_a_wrfc_trace_records_both_directions_and_never_the_password(tmp_path: Path) -> None:
    from saprfclib.connection import _build_ws_logon_message
    from saprfclib.invoke import _iter_tlv_records

    path = tmp_path / "ws.trc"
    trace = RfcTrace(str(path))
    t, server, peer = _session(trace)
    logon, _token = _build_ws_logon_message(
        func_name="STFC_CONNECTION",
        user="DEVELOPER",
        passwd="Secret#Pass1",
        client="001",
        seed=0x11223344,
    )
    scrambled = dict(_iter_tlv_records(logon))[0x0117]
    t.send_message(logon)
    server.sendall(peer.send(BytesMessage(data=b"\x05\x00\x00\x00\x05\x00")))
    t.recv_message()
    trace.close()

    text = path.read_text()
    assert text.count("Writing") == 1 and text.count("Read") == 1
    # The dump is hex: the scrambled record must not be there in any grouping.
    dump = "".join(
        line.split("|")[1].replace(" ", "") for line in text.splitlines() if line.count("|") >= 2
    ).lower()
    assert scrambled.hex() not in dump
    assert "Secret#Pass1" not in text
