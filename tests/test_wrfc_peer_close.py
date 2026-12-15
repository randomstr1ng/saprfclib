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
import time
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


def _events_from(server: socket.socket, peer: WsConnection) -> list[object]:
    server.settimeout(2.0)
    peer.receive_data(server.recv(65536))
    return list(peer.events())


def test_close_sends_a_close_frame_with_code_1000() -> None:
    # Live, kernel 916, ws://: the reference client ends a session with a close frame,
    # code 1000, and the server answers with 1000. saprfclib sent none.
    t, server, peer = _session()
    t.close()
    closes = [e for e in _events_from(server, peer) if isinstance(e, CloseConnection)]
    assert [c.code for c in closes] == [1000]


def test_close_answers_the_servers_close_with_its_code() -> None:
    t, server, peer = _session()
    server.sendall(peer.send(CloseConnection(code=1011, reason="internal error")))
    with pytest.raises(WebSocketError):
        t.recv_message()
    t.close()
    closes = [e for e in _events_from(server, peer) if isinstance(e, CloseConnection)]
    assert [c.code for c in closes] == [1011]


def test_the_keepalive_thread_ends_quietly_after_the_server_closed() -> None:
    errors: list[BaseException] = []
    previous = threading.excepthook
    threading.excepthook = lambda args: errors.append(args.exc_value)  # type: ignore[assignment]
    try:
        client, server = _pair()
        peer = WsConnection(ConnectionType.SERVER)
        t = WsTransport(client, WsConnection(ConnectionType.CLIENT), ws_ping_interval=0.05)
        server.sendall(peer.send(CloseConnection(code=1000)))
        with pytest.raises(WebSocketError):
            t.recv_message()
        assert t._thread is not None
        t._thread.join(timeout=2.0)
        assert not t._thread.is_alive()
        t.close()
    finally:
        threading.excepthook = previous
    # wsproto refuses a ping once the session left OPEN; that used to escape the
    # thread as an "Exception in thread saprfclib-ws-ping" traceback.
    assert errors == []


def test_a_lost_connection_in_the_lookup_retires_the_session() -> None:
    from saprfclib.session import SessionState
    from tests.test_metadata_bootstrap import GOLDEN, _conn_with

    conn = _conn_with((GOLDEN / "gfi_compressed_params_response.bin").read_bytes())

    def lookup(tabname: str) -> object:
        raise WebSocketError("WebSocket closed by peer (code 1011)")

    conn._call_struct_bootstrap = lookup  # type: ignore[method-assign]
    with pytest.raises(WebSocketError) as ei:
        conn.call("BAPI_USER_GET_DETAIL", USERNAME="X")
    assert any("BAPI_USER_GET_DETAIL" in n for n in getattr(ei.value, "__notes__", []))
    assert conn._session.state is SessionState.BROKEN
    # The next call is refused with the cause, not sent into the closed session.
    with pytest.raises(Exception, match="code 1011"):
        conn.call("BAPI_USER_GET_DETAIL", USERNAME="X")


class _Captured(Exception):
    pass


@pytest.mark.parametrize(
    ("given", "expected"),
    [
        ({}, {"timeout": 10.0, "read_timeout": None}),
        ({"connect_timeout": 3.0, "read_timeout": 30.0}, {"timeout": 3.0, "read_timeout": 30.0}),
        ({"timeout": 7.0, "read_timeout": 30.0}, {"timeout": 7.0, "read_timeout": 7.0}),
    ],
    ids=["defaults", "explicit", "deprecated-timeout-sets-both"],
)
def test_connect_hands_wrfc_the_same_timeouts_as_classic_rfc(
    monkeypatch: pytest.MonkeyPatch, given: dict, expected: dict
) -> None:
    import saprfclib.ws
    from saprfclib.connection import connect

    seen: dict = {}

    def fake_connect_ws(*args: object, **kwargs: object) -> None:
        seen.update(kwargs)
        raise _Captured

    monkeypatch.setattr(saprfclib.ws, "connect_ws", fake_connect_ws)
    with pytest.raises(_Captured):
        connect("", "00", "001", user="U", passwd="p", wshost="host1", **given)
    assert {k: seen[k] for k in expected} == expected


def test_close_waits_for_the_server_to_end_the_stream() -> None:
    # Closing at once left the server's answer arriving on a closed socket, which the
    # client answered with a TCP reset; the reference client waits for the server.
    client, server = _pair()
    peer = WsConnection(ConnectionType.SERVER)
    t = WsTransport(
        client, WsConnection(ConnectionType.CLIENT), ws_ping_interval=0.0, close_timeout=2.0
    )

    answered = threading.Event()

    def answer() -> None:
        server.settimeout(2.0)
        peer.receive_data(server.recv(65536))
        time.sleep(0.3)  # the server takes its time to answer
        answered.set()
        for event in peer.events():
            if isinstance(event, CloseConnection):
                server.sendall(peer.send(event.response()))
        server.shutdown(socket.SHUT_WR)

    th = threading.Thread(target=answer, daemon=True)
    th.start()
    t.close()
    # close() returned only once the server had answered and ended the stream. An
    # ordering check, not a timing one: Windows clocks tick in ~15 ms steps.
    assert answered.is_set()
    th.join(2.0)


async def test_connect_async_hands_its_trace_to_the_classic_transport(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import saprfclib.connection
    from saprfclib.connection import connect_async

    seen: dict = {}

    async def fake_connect_tcp_async(*args: object, **kwargs: object) -> None:
        seen.update(kwargs)
        raise _Captured

    monkeypatch.setattr(saprfclib.connection, "connect_tcp_async", fake_connect_tcp_async)
    trace = RfcTrace(str(tmp_path / "a.trc"))
    with pytest.raises(_Captured):
        await connect_async("198.51.100.9", "00", "001", user="U", passwd="p", trace=trace)
    trace.close()
    assert seen["trace"] is trace


async def test_connect_async_hands_its_trace_to_the_websocket_route(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import saprfclib.ws
    from saprfclib.connection import connect_async

    seen: dict = {}

    def fake_connect_ws(*args: object, **kwargs: object) -> None:
        seen.update(kwargs)
        raise _Captured

    monkeypatch.setattr(saprfclib.ws, "connect_ws", fake_connect_ws)
    trace = RfcTrace(str(tmp_path / "w.trc"))
    with pytest.raises(_Captured):
        await connect_async("", "00", "001", user="U", passwd="p", wshost="host1", trace=trace)
    trace.close()
    assert seen["trace"] is trace
