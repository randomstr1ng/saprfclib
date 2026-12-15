# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

"""WebSocket RFC over plain HTTP (``ws://``, #129).

An ICM port that serves HTTP answers the upgrade on /sap/bc/rfc like the HTTPS one
(live, ABAP Platform 2025, 2026-12-15). ``connect_ws(tls=False)`` and
``connect(ws_tls=False)`` reach it; TLS stays the default, and turning it off warns
and logs because credentials then cross the network in clear.
"""

from __future__ import annotations

import base64
import hashlib
import inspect
import logging
import socket
import ssl
import threading
import warnings

import pytest

from saprfclib import connect
from saprfclib.ws import connect_ws

_GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


class _PlainUpgradeServer:
    """A plain-TCP peer that answers one WebSocket upgrade with 101."""

    def __init__(self, close_after: bytes = b"") -> None:
        self.close_after = close_after
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        self.request = b""
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self) -> None:
        conn, _ = self.listener.accept()
        with conn:
            while b"\r\n\r\n" not in self.request:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                self.request += chunk
            key = next(
                line.split(b":", 1)[1].strip()
                for line in self.request.split(b"\r\n")
                if line.lower().startswith(b"sec-websocket-key:")
            )
            accept = base64.b64encode(hashlib.sha1(key + _GUID).digest())
            conn.sendall(
                b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                b"Connection: Upgrade\r\nSec-WebSocket-Accept: " + accept + b"\r\n\r\n"
            )
            if self.close_after:
                # A close frame, unmasked as a server sends it: code, then the reason.
                body = (1001).to_bytes(2, "big") + self.close_after
                conn.sendall(bytes((0x88, len(body))) + body)
            conn.recv(1)  # hold the connection until the client closes

    def close(self) -> None:
        self.listener.close()


def test_tls_false_upgrades_over_plain_http(caplog: pytest.LogCaptureFixture) -> None:
    server = _PlainUpgradeServer()
    try:
        with caplog.at_level(logging.WARNING, logger="saprfclib.ws"):
            with pytest.warns(UserWarning, match="UNENCRYPTED"):
                transport = connect_ws(
                    "127.0.0.1", server.port, tls=False, user="U", passwd="s3cret", timeout=5
                )
        transport.close()
    finally:
        server.close()
    # The upgrade went out in clear, Basic auth included: what the warning says.
    assert server.request.startswith(b"GET /sap/bc/rfc")
    assert b"authorization: basic" in server.request.lower()
    assert any("UNENCRYPTED" in r.getMessage() for r in caplog.records)
    assert not any("s3cret" in r.getMessage() for r in caplog.records)


def test_tls_stays_the_default_and_refuses_a_plain_port() -> None:
    assert inspect.signature(connect_ws).parameters["tls"].default is True
    assert inspect.signature(connect).parameters["ws_tls"].default is True
    server = _PlainUpgradeServer()
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            with pytest.raises((ssl.SSLError, OSError)):
                connect_ws("127.0.0.1", server.port, verify=False, timeout=1)
    finally:
        server.close()


def test_plain_http_needs_the_port_named() -> None:
    with pytest.raises(ValueError, match="wsport"):
        connect(ashost="", sysnr="00", client="001", wshost="icm.example", ws_tls=False)


def test_connect_forwards_the_switch() -> None:
    src = inspect.getsource(connect)
    call = src[src.index("connect_ws(") :]
    assert "tls=ws_tls" in call[: call.index(")")]


def test_a_close_on_a_plain_session_names_the_server_setting() -> None:
    from saprfclib.exceptions import WebSocketError

    server = _PlainUpgradeServer(close_after=b"TH: WebSocket server session aborted")
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            transport = connect_ws("127.0.0.1", server.port, tls=False, timeout=5)
        with pytest.raises(WebSocketError, match="rfc/allow_not_secured_wsrfc"):
            transport.recv_message()
        transport.close()
    finally:
        server.close()
