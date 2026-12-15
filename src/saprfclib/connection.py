# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

# saprfclib — sync Connection facade
#
# Binds a Transport (plan 03-01) to a Session (plan 03-02), drives the documented
# direct-TCP handshake to READY, and exposes the user-facing surface:
#
#     connect(...)                    -- open + handshake, return a ready Connection
#     ping() -> bool                  -- RFC-level RFCPING liveness probe (TRANS-05)
#     close() -> None                 -- graceful close, safe in ANY state (TRANS-06)
#     get_connection_attributes()     -- negotiated ConnectionAttributes (TRANS-07)
#     call(func, **params)            -- RFC invoke (CLIENT-01..07; implemented Phase 4)
#
# Single in-flight call at a time (CPIC single-conversation, TRANS-04): a
# threading.Lock plus the Session IN_CALL state guard reject a re-entrant call.
#
# The Session is sans-I/O: it consumes one server frame per feed() and returns
# the NEXT bytes to send (b"" when the facade must supply them). The facade owns
# the socket seam and the GW_CONNECT / GW_DONE / logon request frames that the
# pure state machine does not synthesize (session.py notes these are emitted by
# the facade).
#
# Password scrambling (handshake.md logon TLV tag 0x0117): RESOLVED — see
# docs/protocol/handshake.md §"Password scrambling". The 0x0117
# value is NOT a hash — it is SAP's reversible byte cipher with a
# 4-byte client-random seed prefix: ``seed(4B) + scramble(password, seed)``.
# ``_scramble_password`` below reproduces it byte-for-byte (stdlib only). The
# plaintext password is never logged or echoed (threat T-04-CRED / T-03-CRED2).
# A live logon (Plan 04-01 Task 3 checkpoint) is the byte-for-byte truth-check;
# all facade logic here is proven offline via MockTransport.
from __future__ import annotations

import asyncio
import contextlib
import datetime
import functools
import logging
import os
import random
import re
import socket
import socket as _socket_module
import struct
import threading
import time
import uuid
import warnings
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Literal, TypeVar, cast

from saprfclib.columns import (
    FORMAT_PLAIN,
    FORMAT_ZLIB,
    TAG_COLUMNS_LAST,
    TAG_COLUMNS_MORE,
    as_classic,
)
from saprfclib.exceptions import (
    AbapApplicationError,
    AbapSystemFailure,
    CallCancelledError,
    CommunicationError,
    LogonError,
    RetryExhausted,
    TransactionalError,
    WebSocketError,
)
from saprfclib.invoke import (
    _ARFC_DEST_SHIP,
    _BGRFC_DEST_SHIP,
    _TRFC_HDR_CAPS,
    _TRFC_HDR_CODEPAGE,
    CallLimits,
    TrfcOrigin,
    _decode_error_text,
    _extract_name_value_pairs,
    _iter_tlv_records,
    bgrfc_ship_params,
    bgrfc_unit_id_bytes,
    bgrfc_unit_kind,
    build_bgrfc_sdata,
    build_invoke_request,
    build_trfc_call,
    build_trfc_confirm_request,
    build_trfc_request,
    decompress_table_stream,
    dm_table_ids,
    drop_unknown_fields,
    drop_unknown_parameters,
    extract_server_duration,
    parse_invoke_response,
    raise_for_rfc_error,
    snapshot_params,
    tlv_record,
    tlv_stream_status,
    unit_state_from_wire,
    unknown_fields,
    unknown_parameters,
)
from saprfclib.language import normalize_logon_language
from saprfclib.metadata import (
    _CHAR_LIKE_TYPES,
    _DATATYPE_TO_RFCTYPE,
    _DOUBLED_DATATYPES,
    _EXID_TO_RFCTYPE,
    _MAX_RECURSION_DEPTH,
    RFCTYPE_CHAR,
    RFCTYPE_STRUCTURE,
    RFCTYPE_TABLE,
    MetadataCache,
    _parse_params_row,
    get_function_desc,
    is_exception_row,
)
from saprfclib.session import ConnectionAttributes, Session, SessionState
from saprfclib.stores import TidStore, UnitState, UnitStore
from saprfclib.trace import RfcTrace
from saprfclib.transport import (
    DEFAULT_CONNECT_TIMEOUT,
    DEFAULT_READ_TIMEOUT,
    AsyncTransport,
    Transport,
    connect_tcp,
    connect_tcp_async,
)
from saprfclib.xmlparam import ELEMENTARY_LINE

if TYPE_CHECKING:
    from saprfclib.krb5.client import Principal
    from saprfclib.krb5.login import KerberosLogin
    from saprfclib.secgss import SecGssInitiator, SecGssKerberosInitiator, SncCredential

from saprfclib.types import (
    RFC_EXPORT,
    RFC_IMPORT,
    FieldDesc,
    FunctionDesc,
    TypeDesc,
)

_T = TypeVar("_T")
_logger = logging.getLogger(__name__)

__all__ = ["Connection", "AsyncConnection", "connect", "connect_async"]

# RFCTYPE constants for DATE/TIME post-processing (D-24).
# The codec returns str for DATE ("YYYYMMDD") and TIME ("HHMMSS"); call() converts
# these at the response boundary to datetime.date/time, leaving the codec unchanged.
_RFCTYPE_DATE = 1
_RFCTYPE_TIME = 3


# RFCPING probe (handshake.md line 181): the logon TLV ends with a call to the
# pseudo-function "RFCPING" (tag 0x0102). ping() reuses that probe as a minimal
# RFC call frame; the server replies with a return-code TLV (0x0420 == 0 = live).
_TAG_FUNCTION = 0x0102
_TAG_RETURN_CODE = 0x0420
_TAG_TERMINATOR = 0xFFFF
_TAG_CLIENT = 0x0114
_TAG_USER = 0x0111
_TAG_PASSWORD = 0x0117
# SAP logon ticket (MYSAPSSO2): the ticket text, single-byte, as the caller gave it,
# in place of 0x0111 and 0x0117. Live reference-client logons, kernel 916,
# 2026-12-15 (tests/golden/framing/logon_ticket_request.json).
_TAG_LOGON_TICKET = 0x0670
# Empty record the reference client adds to an SNC logon that uses a password
# (absent when it logs on with the SNC identity). Golden fixture
# snc/snc_logon_tlvs.json.
_TAG_SNC_PASSWORD_LOGON = 0x0675
_RFCPING_NAME = b"RFCPING"

# ---------------------------------------------------------------------------
# GW frame header constants — field tables in docs/protocol/framing.md
# ---------------------------------------------------------------------------
# The 80-byte header shared by ALL GW frames, as observed across every committed
# capture under tests/golden/ (offsets are into the GW payload, i.e. past the
# 4-byte NI length prefix):
#   [0]     = 0x06   high byte of the frame type; 0x06 in every frame observed
#   [1]     = type low byte (0x01/0x05/0x09/0x0F/0xCB — see types below)
#   [2]     = 0x02   protocol version; 0x02 in every frame observed
#   [3]     = 0x00
#   [4:6]   = 0xffff flags high word
#   [6:8]   = 0x0000 flags low word
#   [40:48] = GW handle, 8-byte ASCII, assigned by the gateway
_GW_TYPE_CONNECT = 0x0601  # From gw_connect_response.bin, server_registration_request.bin
_GW_TYPE_DONE = 0x0605  # From gw_done_client.bin, gw_done_server.bin
# No committed capture holds a GW_INFO frame, so this value rests on behaviour
# rather than bytes: the handshake this library drives completes against a live
# gateway with 0x060F here.
_GW_TYPE_INFO = 0x060F
_GW_TYPE_RFC = 0x06CB  # RFC data frame (logon + calls). From framing/logon_request.bin
# Continuation frames of a chunked reply carry 0x0609 — see _join_response_frames,
# which drives reassembly off the TLV terminator rather than the frame type.
# From framing/multiframe_middle_frame.bin, framing/multiframe_final_frame.bin
# Version field [2:4]: byte [2] = 0x02, byte [3] = 0x00. Written as one BE uint16.
_GW_VERSION = 0x0200
# Flags [4:8]: [4:6] = 0xffff, [6:8] = 0x0000. Combined = 0xFFFF0000.
_GW_FLAGS = 0xFFFF0000
# GW header fields [24:32] — constant across all frames in every captured session.
# Wire-verified: ALL golden requests AND responses carry identical values (logon +
# stfc_connection + rfc_read_table + stfc_changing + stfc_structure + stfc_deep_table).
# [24:28] = 0x00000008: APPC header version, and the server checks it. Sending
#   zeros instead draws an immediate 80-byte 0x06CE rejection, whose text is
#   "client with wrong appc header version rejected" — so the field is required
#   and 8 is what NW 7.x wants. Behavioural probe against a live gateway.
# [28:32] = 0x0000050c (=1292): max-message/buffer-size negotiated at CPIC allocate phase.
#   Same value in client requests AND server responses; constant for NW 7.x.
_GW_HDR_APPC_VER = 0x00000008  # GW[24:28]: APPC header version (must be 8 for NW 7.x)
_GW_HDR_MAX_LEN = 0x0000050C  # GW[28:32]: CPIC max message length = 1292 (NW 7.x)
# 8-byte footer appended to every CLIENT invoke TLV body (inside NI frame, after TERMINATOR).
# Wire-verified in 5 golden request captures (stfc_connection, stfc_changing, stfc_structure,
# stfc_deep_table, rfc_read_table). Absent from server responses. Format:
#   [0:2]  0x0000      reserved
#   [2:4]  TLV length  uint16 BE = len(tlv_body) before footer
#   [4:6]  0x0000      reserved
#   [6:8]  0x8500      constant (CPIC NI frame tag/version — exact meaning TBD)
# Cross-check: stfc_connection TLV body=648B=0x0288 → footer=0000028800008500 ✓
#
# The length field is 32 bits, not 16. Every capture has a zero high half because
# every captured body is small, so [0:2]=0x0000 reads equally well as "reserved"
# — but packing it as uint16 raises struct.error above 64 KB, and the reference client
# sends bodies far larger than that (a multi-megabyte ABAP program through
# /SAPDS/RFC_ABAP_INSTALL_RUN, for one). Verified across all nine request
# fixtures: the BE uint32 at [0:4] equals len(tlv_body) exactly in each.
_INVOKE_FOOTER_MAGIC = b"\x00\x00\x85\x00"  # bytes [4:8] of footer — constant
# The invoke frame around a request body: the 80-byte GW header (76 bytes + the
# RFC marker) before it and the 8-byte footer after it (_build_invoke_frame).
_GW_HEADER_SIZE = 80
_INVOKE_FOOTER_SIZE = 8
# Client tail at [76:80] of every client frame after GW_CONNECT: FF FF followed by
# the connection index the gateway assigned (see _client_tail). These two are only
# the fallbacks for frames built without a live session -- the values earlier
# releases always sent, which gateways accepted. Do not validate on them.
_GW_CLIENT_TAIL = 0xFFFF0004
_GW_CLIENT_TAIL_SNC = 0xFFFF0009

# RFC logon frame tail and header. From framing/logon_request.bin.
# _RFC_MARKER sits at frame[76:80]; see the note on _GW_CLIENT_TAIL for why its
# low half is not a value to check incoming frames against.
# _COM_HEAD: EBCDIC "RFC000000000" = 0xD9 0xC6 0xC3 = EBCDIC R/F/C, 0xF0*9 = EBCDIC '0'*9.
_RFC_MARKER = b"\xff\xff\x00\x04"


def _client_tail(conn_idx: int | None, *, snc: bool = False) -> int:
    """Value of GW header bytes [76:80] on client frames after GW_CONNECT.

    ``FF FF`` followed by the connection index the gateway assigned in its CONNECT
    reply. Golden fixture snc/snc_frame_headers.json ("connection_index"):
    three parallel connections, plain and SNC, each echo their own assigned index
    (3/0/1 and 1/0/3). When the index is not known — frames built outside a live
    session — the values earlier releases sent are kept; gateways accept them.
    """
    if conn_idx is None:
        return _GW_CLIENT_TAIL_SNC if snc else _GW_CLIENT_TAIL
    return 0xFFFF0000 | (conn_idx & 0xFFFF)


_COM_HEAD = b"\xd9\xc6\xc3\xf0\xf0\xf0\xf0\xf0\xf0\xf0\xf0\xf0"  # EBCDIC "RFC000000000"

# Fixed logon TLV values, taken from the PKT 14 wire capture and checked by live
# logon success against a real system. That is evidence they are accepted, not an
# account of what each byte means -- the internal structure of these descriptors is
# not established. Settling it means substituting one field at a time against a live
# server and recording what it still accepts, the method that settled the wRFC LOGON
# shape; reading it out of the SDK binary is not a route this repository can cite.
_TLV_CAPS = b"\x03\x01\x01\x01\x01\x01\x00\x00"  # tag 0x0101: RFC capability flags
_TLV_VER = b"\x00\x00\x0e\x0b"  # tag 0x0103: RFC protocol version (14.11)
_TLV_CP = b"\x04\x01\x00\x03\x00\x0a\x02\x00\x00\x00\x23"  # tag 0x0106: codepage descriptor
_TLV_PROG = b"<unknown>"  # tag 0x0006: caller program name
_DEFAULT_LANG = "E"  # tag 0x0115: logon language when the caller gives none
# The function a server context reset calls (reference client capture; framing.md).
_RESET_SERVER_CONTEXT = "SYSTEM_RESET_RFC_SERVER"
_TLV_REL = b"754"  # tags 0x0012/0x0013/0x000B: SAP release

# wRFC-specific static TLV values (pcap-verified frames 108/169; different from NI/TCP)
# 0x0101/0x0106 as sent by a reference client whose LOGON this server accepts.
# Replayed verbatim these are accepted; the previous values were never seen to
# work against an on-premise system. Opaque -- their internal structure is not
# established, only that these bytes are what a working LOGON carries.
# Release this client reports as its own in 0x0012/0x0013/0x000b.
_WS_OWN_RELEASE = "754"
_WS_TLV_CAPS = bytes.fromhex("0301010101010000")  # 0x0101: wRFC caps
_WS_TLV_CP = bytes.fromhex("04010003000a0200000023")  # 0x0106: wRFC codepage


# Password-scramble key table (64 bytes). Verified two ways: a live logon with it
# reaches READY, and it turns the 0x0117 record of seven reference-client logons
# (pyrfc on the NW RFC SDK 7.50, 2026-11-12, each with its own seed) back into the
# known password.
# See docs/protocol/handshake.md §"Password scrambling".
_AB_SCRAMBLE_KT = bytes.fromhex(
    "f0ed53b83244f1f876c67959fd4f13a2"
    "c15195ec5483c234774943a27de26596"
    "5e5398789a17a33cd383a8b829fbdca5"
    "55d7027784 13acddf9b8311 6610e6dfa".replace(" ", "")
)


# --- Large requests: split into GW frames of at most 28000 payload bytes --------
#
# A gateway resets the connection when one client frame carries a TLV stream of
# more than 28000 bytes: probed live, a 27998-byte stream (plus the 8-byte footer)
# is accepted in one frame and a 28002-byte one is reset. The reference client
# sends a larger request the TLV stream, without the 8-byte footer, in frames
# of type 0x0608 carrying up to 28000 bytes each, followed by an 80-byte header-only
# frame of type 0x0609. In the 0x0608 headers [24:32] are zero and [48:52] is the
# payload length; the 0x0609 header carries 0x00000100 at [28:32] and 28000 at
# [48:52] (whether that is the chunk size or a leftover is not established; it is
# what the reference sends). Golden fixtures framing/multiframe_request_*.
_GW_TYPE_REQUEST_CHUNK = 0x0608
_GW_TYPE_REQUEST_END = 0x0609
_GW_REQUEST_CHUNK = 28000


def _gw_request_frames(frame: bytes) -> list[bytes]:
    """Split one GW-framed request into the frames the gateway accepts."""
    if len(frame) - 88 <= _GW_REQUEST_CHUNK:  # 80-byte header, 8-byte footer
        return [frame]
    header, body = frame[:80], frame[80:-8]  # the footer is not sent when chunked
    out: list[bytes] = []
    for i in range(0, len(body), _GW_REQUEST_CHUNK):
        chunk = body[i : i + _GW_REQUEST_CHUNK]
        h = bytearray(header)
        struct.pack_into(">H", h, 0, _GW_TYPE_REQUEST_CHUNK)
        h[24:32] = bytes(8)
        struct.pack_into(">I", h, 48, len(chunk))
        out.append(bytes(h) + chunk)
    end = bytearray(header)
    struct.pack_into(">H", end, 0, _GW_TYPE_REQUEST_END)
    end[24:28] = bytes(4)
    struct.pack_into(">I", end, 28, 0x100)
    struct.pack_into(">I", end, 48, _GW_REQUEST_CHUNK)
    out.append(bytes(end))
    return out


def _tlv(tag: int, value: bytes) -> bytes:
    """Build one TLV record: tag(2B BE) + length(2B BE) + value."""
    return tag.to_bytes(2, "big") + len(value).to_bytes(2, "big") + value


def _encode_logon_language(lang: str) -> bytes:
    """Return the wire bytes for logon TLV tag 0x0115, the logon language.

    The wire carries the one-character SAP language code as a single ASCII byte
    (golden fixture tests/golden/framing/logon_request.bin: b"E" for English).

    A two-character ISO code is converted to that one character first, matching
    what the SAP RFC SDK does with its LANG connection option (see
    saprfclib.language). A one-character code keeps its case: SAP codes are
    case-sensitive, and the reference client sends ``"a"`` as ``a`` (#66).
    """
    return normalize_logon_language(lang).encode("ascii")


# Record 0x0011: the sender's RFC type, "E" for an external program -- what the
# reference client sends whatever the logon language; ABAP's own calls carry "3".
# It is not a language (docs/protocol/handshake.md).
_RFC_TYPE_EXTERNAL = b"E"

# Record 0x0160: the serialization format a client offers in its logon and the server
# echoes when it agrees (columns.py; live 2026-11-30: 21 d1 offered and echoed).
_TAG_SERIALIZATION_FORMAT = 0x0160
_SERIALIZATIONS = ("classic", "columns", "columns-zlib")
# What each serialization offers in the logon (0x0160).
_SERIALIZATION_OFFER = {"columns": FORMAT_PLAIN, "columns-zlib": FORMAT_ZLIB}


_Serialization = Literal["classic", "columns", "columns-zlib"]


def _agreed_format(session: Session) -> int:
    """The column-wise format the logon reply echoed, or 0 when it agreed on none."""
    echo = session.logon_reply_tags.get(_TAG_SERIALIZATION_FORMAT, b"")
    if len(echo) != 2:
        return 0
    fmt = int.from_bytes(echo, "big")
    return fmt if fmt in (FORMAT_PLAIN, FORMAT_ZLIB) else FORMAT_PLAIN


def _check_serialization(value: str) -> _Serialization:
    if value in _SERIALIZATIONS:
        return cast(_Serialization, value)
    raise ValueError(f"serialization must be one of {_SERIALIZATIONS}, not {value!r}")


# Logon record 0x0007: the client address the logon reports (golden
# logon_request.bin). The real address is not sent.
_LOGON_CLIENT_IP = b"127.0.0.1"
_LOGON_PROGRAM = b"python3"  # logon record 0x0130, the calling program


def _logon_hostname() -> bytes:
    """The host name the logon reports in record 0x0008."""
    try:
        return _socket_module.gethostname().encode("ascii", "replace")
    except Exception:
        return b"saprfclib"


def _trfc_origin(session: Session) -> TrfcOrigin:
    """The header of a tRFC call: this connection's logon and the server's reply.

    See TrfcOrigin for which logon record feeds which header record.
    """
    tags = session.logon_reply_tags

    def text(tag: int) -> str:
        v = tags.get(tag, b"")
        enc = "utf-16-le" if len(v) % 2 == 0 else "ascii"
        return v.decode(enc, "replace").rstrip("\x00")

    return TrfcOrigin(
        session_token=session.logon_token,
        client_ip=_LOGON_CLIENT_IP.decode("ascii"),
        rfc_type=_RFC_TYPE_EXTERNAL.decode("ascii"),
        client_release=_TLV_REL.decode("ascii"),
        client_host=_logon_hostname().decode("ascii"),
        program=_LOGON_PROGRAM.decode("ascii"),
        partner_kernel=text(0x0013),
        partner_ip=text(0x0018),
        partner_host=text(0x0006),
    )


# --------------------------------------------------------------------------- #
# Cancelling a call (#82)
# --------------------------------------------------------------------------- #
# Live capture of the reference client cancelling two long-running calls (a busy
# loop and a WAIT), ABAP Platform 2025, 2026-11-26 (tests/golden/framing/cancel.json):
# the client sends one 80-byte GW frame of type 0x06D5 on the call's socket, the
# gateway answers with type 0x06D6 and closes the connection. Both cancel frames were
# the same apart from the handle: type and version 06 D5 02 00, FF FF 00 00 at [4:8],
# 08 00 00 00 at [16:20], 00 00 01 00 at [28:32], the GW handle at
# [40:48], the client tail at [76:80]. The module stopped: it never reached the
# database write at its end.
_GW_TYPE_CANCEL = b"\x06\xd5\x02\x00"
_GW_TYPE_CANCEL_ACK = b"\x06\xd6"
_CANCEL_FIELD_16 = b"\x08\x00\x00\x00"  # [16:20], as captured
_CANCEL_FIELD_28 = b"\x00\x00\x01\x00"  # [28:32], as captured


def _build_cancel_frame(handle: bytes, conn_idx: int | None) -> bytes:
    frame = bytearray(80)
    frame[0:4] = _GW_TYPE_CANCEL
    frame[4:8] = b"\xff\xff\x00\x00"
    frame[16:20] = _CANCEL_FIELD_16
    frame[28:32] = _CANCEL_FIELD_28
    frame[40:48] = handle
    struct.pack_into(">I", frame, 76, _client_tail(conn_idx))
    return bytes(frame)


# --------------------------------------------------------------------------- #
# Callbacks from the server (DESTINATION 'BACK', #79)
# --------------------------------------------------------------------------- #
# Live capture, ABAP Platform 2025, 2026-11-26 (tests/golden/framing/callback.json):
# a function module calling CALL FUNCTION ... DESTINATION 'BACK' sends, where the
# client waits for its reply, a request shaped like a call to a server: 0x0502, the
# release, 0x0102 the function name, 0x0130 the calling program, the session token,
# 0x0420 0, 0x0512, 0x0205 declarations, 0x0201/0x0203 values. A reply opens with
# 0x0500 instead. The client answers in the same conversation and then keeps
# waiting for the reply to its own call.
#
# A callback to a function with no handler is answered as a server answers a call
# to a function it does not have: the ABAP exception FU_NOT_FOUND, 0x0500, 0x0415
# "FL", 0x0416 "E", 0x0417 "046", 0x0411 the function name, 0x0401 "FU_NOT_FOUND"
# (that form: captured server replies, invoke._TAG_EXCEPTION_*). Live, 2026-11-26:
# the calling ABAP caught it (EXCEPTIONS OTHERS, sy-subrc 3), finished, and the
# connection stayed usable. The reference client sends no answer at all; it drops
# the connection and fails the outer call with RFC_NOT_FOUND.
#
# A handler that raises is answered as the reference SDK's server answers a failing
# handler (same capture date): the client's header records (0x0101, 0x0103, 0x0106,
# 0x0007, 0x0011, 0x0012, 0x0013, 0x0130) and 0x0402 with a message; ABAP receives it
# as SYSTEM_FAILURE. A system failure ends the conversation, and a callback runs on
# the caller's own conversation, so the outer call is lost with it (live: the gateway
# then sends an empty frame); the call raises and the connection is retired.
_TAG_CALLBACK_START = 0x0502
_TAG_ERROR_KEY = 0x0403
_TAG_ERROR_TEXT = 0x0402
_CALLBACK_HDR_VERSION = bytes.fromhex("00000e0b")  # 0x0103 in those answers
_MAX_CALLBACKS_PER_CALL = 10_000  # a bound on a peer looping, not a wire value


def _is_callback_request(tlv: bytes) -> bool:
    return len(tlv) >= 2 and struct.unpack_from(">H", tlv, 0)[0] == _TAG_CALLBACK_START


def _callback_function_name(tlv: bytes) -> str:
    for tag, value in _iter_records(tlv):
        if tag == 0x0102:
            return value.decode("utf-16-le", "replace").rstrip("\x00 ")
    return ""


def _callback_not_found_tlv(name: str) -> bytes:
    def u(text: str) -> bytes:
        return text.encode("utf-16-le")

    return b"".join(
        [
            tlv_record(0x0500),
            tlv_record(0x0415, u("FL")),
            tlv_record(0x0416, u("E")),
            tlv_record(0x0417, u("046")),
            tlv_record(0x0411, u(name)),
            tlv_record(0x0401, u("FU_NOT_FOUND")),
            tlv_record(0xFFFF),
        ]
    )


def _callback_failure_tlv(session: Session, message: str, key: str | None = None) -> bytes:
    origin = _trfc_origin(session)

    def u(text: str) -> bytes:
        return text.encode("utf-16-le")

    parts = [
        tlv_record(0x0101, _TRFC_HDR_CAPS),
        tlv_record(0x0103, _CALLBACK_HDR_VERSION),
        tlv_record(0x0106, _TRFC_HDR_CODEPAGE),
        tlv_record(0x0007, u(origin.client_ip)),
        tlv_record(0x0011, u(origin.rfc_type)),
        tlv_record(0x0012, u(origin.client_release)),
        tlv_record(0x0013, u(origin.partner_kernel + origin.partner_ip)),
        tlv_record(0x0130, u(origin.program)),
    ]
    if key is not None:
        parts.append(tlv_record(_TAG_ERROR_KEY, u(key)))
    parts.append(tlv_record(_TAG_ERROR_TEXT, u(message.splitlines()[0][:255] if message else "")))
    parts.append(tlv_record(0xFFFF))
    return b"".join(parts)


def _bgrfc_request_tlv(
    session: Session,
    ship: FunctionDesc,
    uid: str,
    unit_type: str,
    queues: list[str],
    calls: list[tuple[str, FunctionDesc, dict[str, Any]]],
) -> bytes:
    """The BGRFC_DEST_SHIP request of a unit, from the current session (#34).

    Each call is serialized as a tRFC call is (build_trfc_call) with this session's
    logon header, so a retry on a new connection carries the new one.
    """
    origin = _trfc_origin(session)
    records = [
        (name.upper(), build_trfc_call(name.upper(), desc, params, origin))
        for name, desc, params in calls
    ]
    attrs = session.attributes
    sdata = build_bgrfc_sdata(records, attrs.codepage if attrs is not None else "4103")
    params = bgrfc_ship_params(
        uid,
        unit_type,
        queues,
        sdata,
        caller_user=attrs.user if attrs is not None else "",
        caller_program=origin.program,
        caller_host=origin.client_host,
        sending_time=datetime.datetime.now(datetime.UTC).strftime("%Y%m%d%H%M%S"),
    )
    return build_invoke_request(_BGRFC_DEST_SHIP, ship, params)


def _tlv_ext(tag: int, value: bytes) -> bytes:
    """Extended TLV: tag(2B) + len(2B) + value + tag(2B) — live wire format."""
    t = tag.to_bytes(2, "big")
    return t + len(value).to_bytes(2, "big") + value + t


def _ab_scramble(buf: bytearray, seed: int) -> None:
    """SAP's reversible password-scramble byte cipher, applied in place.

    Symmetric XOR stream keyed by ``seed`` and the 64-byte ``_AB_SCRAMBLE_KT``
    table. Applying it twice with the same seed is the identity — it is its own
    inverse, which is how the server recovers the password. ``seed`` is a
    32-bit value.

    This is obfuscation, not encryption: the seed travels in the clear next to
    the ciphertext. See docs/protocol/handshake.md.
    """
    seed &= 0xFFFFFFFF
    k = (((seed >> 5) ^ ((seed * 2) & 0xFFFFFFFF)) ^ seed) & 0x3F
    ck = 0xFFFFFFFF
    for i in range(len(buf)):
        ks = (ck * i) & 0xFFFFFFFF
        kb = (ks ^ _AB_SCRAMBLE_KT[k]) & 0xFF
        buf[i] ^= kb
        k = (k + 1) & 0x3F
        ck = (ck + seed) & 0xFFFFFFFF


def _scramble_password(passwd: str, *, seed: int | None = None) -> bytes:
    """Build the 0x0117 value: ``seed(4B LE) + scramble(password, seed)``.

    The seed is stored in native **little-endian** byte order, and the server
    reads the same 4 bytes back as LE to recover it. Big-endian (an earlier,
    wrong assumption) yields a different k-index and therefore a wrong
    keystream; a live logon confirmed LE — seed bytes 96 4d 05 30 → 0x30054d96.

    ``seed`` is injectable for deterministic tests; production uses a fresh
    ``os.urandom`` 4-byte client nonce interpreted as LE (no server salt —
    T-04-SALT).  The plaintext ``passwd`` is never logged or returned (T-04-CRED).
    """
    if seed is None:
        seed = int.from_bytes(os.urandom(4), "little")
    seed &= 0xFFFFFFFF
    body = bytearray(_password_bytes(passwd))
    _ab_scramble(body, seed)
    return struct.pack("<I", seed) + bytes(body)


def _logon_text(value: str, what: str) -> bytes:
    """A logon text field (user, client) as the logon sends it: ISO-8859-1.

    This replaced ``ascii`` with ``"replace"``, which turned a user name such as
    ``MÜLLER`` into ``M?LLER`` and logged on as somebody else. The reference client
    sends the user one byte per character in ISO-8859-1 (behavioural probe: ``Ü``
    arrives as ``0xDC`` in 0x0111) and refuses a character outside it before sending
    the logon (``RFC_CONVERSION_FAILURE``). A user name is not a secret, but the
    message still leaves the value out: it may be logged next to the password field.
    """
    try:
        return value.encode("latin-1")
    except UnicodeEncodeError:
        pass
    raise ValueError(
        f"the logon {what} contains a character outside ISO-8859-1 (Latin-1), which a "
        f"logon cannot carry; the logon was not sent"
    ) from None


def _password_bytes(passwd: str) -> bytes:
    """The password as the logon sends it: one byte per character, ISO-8859-1.

    A character outside ISO-8859-1 cannot be sent. Replacing it (with ``?``) would
    log on with a different password, a failure that counts against the user's
    failed-logon limit. The reference client refuses such a password before sending
    anything (behavioural probe: ``RFC_CONVERSION_FAILURE``, "Could not convert from
    4103 codepage to 1100 codepage", and no logon request on the wire), and so does
    this.

    The error names neither the character nor its position, and is raised without
    the ``UnicodeEncodeError`` as its cause: that exception carries the whole
    password in its ``object`` attribute, where a traceback formatter or an error
    reporter could pick it up.
    """
    try:
        return passwd.encode("latin-1")
    except UnicodeEncodeError:
        pass
    raise ValueError(
        "the password contains a character that a logon cannot carry: only ISO-8859-1 "
        "(Latin-1) characters can be sent; the logon was not sent"
    ) from None


def _scramble_password_ws(passwd: str, *, seed: int | None = None) -> bytes:
    """0x0117 for wRFC: seed(4B LE) + scramble(passwd, seed), SINGLE-BYTE.

    The password is encoded one byte per character, like every other string in a
    wRFC request. This read UTF-16LE and produced a field twice the right width,
    which the server answered with "Name or password is incorrect" -- an error
    about the credential rather than about the encoding, and one that says nothing
    about which of the two is wrong.

    Confirmed against a reference client's accepted LOGON: its 0x0117 is 17 bytes,
    a 4-byte seed and a 13-byte body. Thirteen is odd, so the body cannot be
    UTF-16 at all, and descrambling it with this same cipher yields 13 printable
    characters. Substituting a UTF-16 field into an otherwise byte-identical frame
    is the only change that turns an accepted LOGON into a rejected one.

    Never logs the plaintext (T-07-CRED).
    """
    if seed is None:
        seed = int.from_bytes(os.urandom(4), "little")
    seed &= 0xFFFFFFFF
    # One byte per character, refused rather than substituted (see _password_bytes).
    body = bytearray(_password_bytes(passwd))
    _ab_scramble(body, seed)
    return struct.pack("<I", seed) + bytes(body)


def _build_ws_logon_message(
    *,
    func_name: str,
    user: str,
    passwd: str,
    client: str,
    lang: str = _DEFAULT_LANG,
    local_ip: str = "127.0.0.1",
    seed: int | None = None,
    prog_name: str = "PYTHON",
) -> tuple[bytes, bytes]:
    """Build the wRFC LOGON frame, in the shape a server actually accepts.

    Returns ``(msg_bytes, session_token)``. The token is empty: the 0x0514 record
    is not sent, for the reason given at its former place in the record list.

    This was rewritten after a reference client was observed opening a session
    against a system where this library could not. Replaying that client's frame
    byte-for-byte from this library's own transport is accepted, which localises
    the entire fault to the frame: the HTTP upgrade, the WebSocket layer and the
    TLS are all fine. Substituting one field at a time then showed which records
    the server inspects.

    What the previous shape got wrong:

    * **It wrapped the call in a 0x5001 ngrfc record.** A working LOGON has none.
      The function to run is named in 0x0102 and the record set ends. The server
      was being told to receive RFC data that was not there, and answered
      CALL_FUNCTION_RECEIVE_ERROR -- which describes exactly that. Removing the
      record is necessary but not sufficient: on its own it produces silence
      rather than an error, because the rest of the frame is wrong too.
    * **It encoded every string UTF-16LE.** A wRFC request is single-byte; only
      the response is UTF-16LE. The reply carries 0x0016 = "1100", a single-byte
      codepage, while the session's negotiated codepage is 4103 -- the LOGON is
      exchanged in 1100 and the session moves to 4103 afterwards.
    * **It sent twenty-three records a working client does not**, including
      0x0420, 0x0503 and 0x0512, which are response markers appearing in a
      request.

    Fields confirmed free, by substitution into an otherwise accepted frame:
    0x0130 (client program name) and 0x0102 (function name). 0x0514 is optional --
    omitting it is accepted, and the reply then omits it too. 0x0117 is not free:
    a wrongly encoded password is answered with "Name or password is incorrect".

    [ASSUMED] that this is the only accepted shape. The previous one cited a
    capture not in this tree, possibly from the BTP ABAP Environment, and there is
    no BTP system here to check whether it needs the other dialect. What is
    established is that this shape works on-premise and the previous one did not.
    """
    fname = func_name.upper()
    # The old builder padded the name to a fixed width and rejected anything
    # longer as a side effect of that. This shape sends it unpadded, so the check
    # has to be made deliberately: a function module name cannot exceed 30
    # characters whatever the framing, and one silently truncated on the wire
    # would invoke a different function than the caller asked for.
    if len(fname) > _MAX_FUNC_NAME_LEN:
        raise ValueError(
            f"function name {func_name!r} is {len(fname)} characters; "
            f"the maximum is {_MAX_FUNC_NAME_LEN}"
        )

    # Single-byte throughout: this is a request. latin-1 raises rather than
    # substituting, so a value that cannot be represented fails here instead of
    # reaching the server as something else.
    def _b(text: str) -> bytes:
        return text.encode("latin-1")

    # 0x0514 is deliberately NOT sent.
    #
    # A reference client sends 16 bytes there, but they are not random: across two
    # runs minutes apart the first 9 were identical (a host- or
    # installation-derived prefix) and only the following bytes moved. Filling the
    # field with os.urandom(16) puts a value in it that no server has ever been
    # observed to accept, and the observed symptom matched -- the server stopped
    # answering rather than objecting, which is what it does for a frame it cannot
    # make sense of.
    #
    # Omitting the record is confirmed to work: a LOGON with 0x0514 removed
    # entirely was accepted, and the reply then omits it too, which is how it was
    # established the client proposes the token rather than the server issuing it.
    # Sending nothing is better evidenced than sending a guess, and it costs
    # nothing here -- the token is only a correlation handle.
    #
    # [ASSUMED] that no later frame needs it. Only the LOGON was tested without
    # it; if an invoke turns out to require the correlation, this is where it
    # would have to be constructed, and how the reference derives it is unknown.
    pw_tlv = _scramble_password_ws(passwd, seed=seed)

    parts: list[bytes] = [
        _tlv_ext(0x0101, _WS_TLV_CAPS),
        _tlv_ext(0x0103, _TLV_VER),
        _tlv_ext(0x0106, _WS_TLV_CP),
        _tlv_ext(0x0114, _b(client)),
        _tlv_ext(0x0111, _b(user)),
        _tlv_ext(0x0117, pw_tlv),
        # One ASCII byte, via the same normaliser the classic logon uses. Calling
        # .upper() instead sent "EN" as two bytes whenever a caller passed an ISO
        # code -- which connect() does by default -- and the server rejected the
        # logon without saying which field was wrong.
        _tlv_ext(0x0115, _encode_logon_language(lang)),
        _tlv_ext(0x0501, b"\x01"),
        _tlv_ext(0x0007, _b(local_ip)),
        _tlv_ext(0x0011, _RFC_TYPE_EXTERNAL),
        _tlv_ext(0x0012, _b(_WS_OWN_RELEASE)),
        _tlv_ext(0x0013, _b(_WS_OWN_RELEASE)),
        _tlv_ext(0x0008, _b(socket.gethostname()[:32])),
        _tlv_ext(0x0006, _b("<unknown>")),
        _tlv_ext(0x0130, _b(prog_name)),
        _tlv_ext(0x0502, b""),
        _tlv_ext(0x000B, _b(_WS_OWN_RELEASE)),
        _tlv_ext(0x0102, _b(fname)),
        struct.pack(">HH", 0xFFFF, 0) + struct.pack(">H", 0xFFFF),
    ]
    return b"".join(parts), b""


def _ws_logon_failure(logon_resp: bytes) -> AbapSystemFailure | None:
    """The exception a wRFC LOGON reply carries, or None if it carried none.

    A wRFC LOGON reply is not success-or-error: it can be both at once. The auth
    tags (0x0450-0x0453) are filled in whether or not the function call embedded
    in the LOGON succeeded, so a reply that authenticates and then reports
    CALL_FUNCTION_RECEIVE_ERROR looks, to a reader that only checks for a sys_id,
    exactly like a clean logon. That is what happened here: the library read the
    attributes, declared the session READY, sent an invoke into it, and the work
    process took a short dump.

    Observed on A4H kernel 793 -- the 1118-byte LOGON reply carries:

        0x0450 'A4H'                            auth, filled in
        0x0418 ';W=SAPLSYSU,E=163,H=3,N=3;S=RFCPING,...'
        0x0415 '00'   0x0416 'X'   0x0417 '341'
        0x0403 / 0x0411 'CALL_FUNCTION_RECEIVE_ERROR'
        0x0402 'Error when receiving data for an RFC.'

    0x0418 is the ABAP call-stack breadcrumb, and ``E=163`` inside it is where the
    number in issue #14 actually comes from. It had been hardcoded in two places
    rather than read, which is how a correct value can still be a defect: nothing
    was consulting the field, so a different code would have been reported as 163.
    """
    tags = Session._parse_tlv(logon_resp)
    key = _decode_error_text(tags.get(0x0403)) or _decode_error_text(tags.get(0x0411))
    text = _decode_error_text(tags.get(0x0402))
    if not key and not text:
        return None

    breadcrumb = _decode_error_text(tags.get(0x0418))
    match = re.search(r"\bE=(\d+)", breadcrumb) if breadcrumb else None
    code = match.group(1) if match else None

    parts = [p for p in (code, key, text) if p]
    if not key and 0x0450 in tags and 0x0420 not in tags:
        # The shape of a sign-on the server refused after authenticating the HTTP
        # upgrade: a text, the system id, no exception key, no return code. Live
        # 2026-12-15, kernel 916: every wRFC LOGON got it, "Name or password is
        # incorrect (repeat logon)", for the reference client too and for users that
        # log on over classic RFC, until rfc/websocket/external_active = 1 (or a UCON
        # WebSocket RFC activation for the client) let the same LOGON through
        # (wrfc_logon_repeat_logon.json, wrfc_plain_http_session.json).
        parts.append(
            "if every user is refused here but logs on over classic RFC, WebSocket RFC "
            "is not activated for this client on the server (profile parameter "
            "rfc/websocket/external_active, UCON WebSocket RFC activation)"
        )
    return AbapSystemFailure(
        msg_class=_decode_error_text(tags.get(0x0415)) or None,
        msg_type=_decode_error_text(tags.get(0x0416)) or None,
        msg_number=_decode_error_text(tags.get(0x0417)) or None,
        message=(
            f"the wRFC LOGON authenticated but the function call embedded in it "
            f"failed: {': '.join(parts)}"
        ),
    )


def _ws_parse_logon_response(data: bytes) -> ConnectionAttributes:
    """Parse wRFC server response TLV stream; return ConnectionAttributes.

    wRFC responses arrive as raw WebSocket binary messages (no GW header).
    All string TLVs are decoded as UTF-16LE (wRFC wire convention). Auth tags
    (0x0450 SID through 0x0453 host) are present in BOTH success and error
    responses — if the SID is populated, auth succeeded even if the connect-time
    function call (RFCPING) failed.  Only raises ValueError when auth itself
    failed (no SID in response). Never echoes password (T-07-CRED).
    """
    tags = Session._parse_tlv(data)
    # The reply says how wide its text is, in 0x0016: kernel 793 wrote it, and every
    # string, in UTF-16LE ("1100", wrfc_logon_receive_error.json), kernel 916 in one
    # byte per character ("1101", wrfc_logon_repeat_logon.json, live 2026-12-15).
    # Decoding by trial was wrong: '916 ' decodes as UTF-16 without an error.
    codepage = tags.get(0x0016, b"")
    wide = len(codepage) >= 2 and codepage[1::2] == bytes(len(codepage) // 2)

    def _d16(v: bytes | None) -> str:
        if not v:
            return ""
        if wide:
            return v.decode("utf-16-le", errors="replace").rstrip("\x00 ")
        return v.decode("latin-1").rstrip("\x00 ")

    sys_id = _d16(tags.get(0x0450))
    if sys_id:
        # Auth succeeded — return attrs regardless of any function-call error in 0x0402.
        # The connect-time function call (RFCPING / RFC_SYSTEM_INFO) may fail for reasons
        # unrelated to auth; the session is still usable for get_connection_attributes().
        return ConnectionAttributes(
            sys_id=sys_id,
            sys_number=_d16(tags.get(0x0452)),
            partner_host=_d16(tags.get(0x0453)),
            client="",
            user="",
            language="",
            # UTF-16LE, like every other string on this wire. These two were
            # decoded as ASCII, which does not fail on UTF-16 input -- it returns
            # the NULs interleaved, so kernel_rel read '7\x009\x003' instead of
            # '793'. A wrong charset that raises is a bug you find; one that
            # returns a plausible-looking string is one you ship.
            partner_rel=_d16(tags.get(0x0012)),
            kernel_rel=_d16(tags.get(0x0013)),
            codepage="4103",
            unicode_mode=True,
        )

    # No SID — auth itself failed.
    err = tags.get(0x0402)
    if err is not None:
        try:
            msg = err.decode("utf-8", errors="replace")
        except Exception:
            msg = err.hex()
        raise LogonError(f"wRFC logon failed: {msg}")

    raise ValueError("wRFC logon response missing system ID (0x0450)")


# --------------------------------------------------------------------------- #


# Hardcoded FunctionDescs for standard functions whose interface is stable and well-known.
# Used by _ws_direct_logon_call: when wRFC WS_PENDING and the target function is in this
# dict, the LOGON frame embeds the actual function (not GFI). This matches the pcap pattern
# (frame 108: BAPI_USER_GET_DETAIL directly in LOGON, never GFI) and avoids the GFI path
# which requires an ABAP work-process dispatch that may time out on busy/test systems.
# All field sizes from the ABAP system (CHAR255 = SY-MSEG type, standard since NW 7.x).
def _make_wrfc_builtin_descs() -> dict[str, FunctionDesc]:
    """Build hardcoded FunctionDesc map for standard wRFC functions (direct-LOGON path).

    Interface sizes are ABAP-canonical (SY-MSEG = CHAR(255), nuc=255, uc=510).
    These descriptors are used when WS_PENDING so the LOGON frame embeds the actual
    function call instead of GFI — matching the pcap pattern (frame 108: BAPI_USER_GET_DETAIL
    directly in LOGON). This avoids a GFI work-process round-trip that times out on busy
    systems and reduces latency from 2 round-trips (GFI + invoke) to 1 (LOGON = invoke).
    """
    _char255 = {
        "rfctype": 0,
        "nuc_length": 255,
        "nuc_offset": 0,
        "uc_length": 510,
        "uc_offset": 0,
        "decimals": 0,
        "unicode_mode": True,
    }
    stfc = FunctionDesc(
        name="STFC_CONNECTION",
        parameters=[
            FieldDesc(name="REQUTEXT", direction=RFC_IMPORT, **_char255),  # type: ignore[arg-type]
            FieldDesc(name="ECHOTEXT", direction=RFC_EXPORT, **_char255),  # type: ignore[arg-type]
            FieldDesc(name="RESPTEXT", direction=RFC_EXPORT, **_char255),  # type: ignore[arg-type]
        ],
    )
    return {stfc.name: stfc}


_WRFC_BUILTIN_DESCS: dict[str, FunctionDesc] = _make_wrfc_builtin_descs()


def _metadata_reply_succeeded(response: bytes) -> bool:
    """Did a metadata reply report success, independently of how many rows it had?

    An interface with no parameters is legal -- RFC_PING has none -- so an empty
    PARAMS table proves nothing on its own. The reply says whether it worked:
    0x0503 marks a result, 0x0417 marks an exception, and 0x0420 carries the
    return code. Asking those separates "this function takes no arguments" from
    "we could not read the answer", which a row count cannot.

    A live reply still carries its 80-byte GW header (76B header + 4B RFC
    marker); its first byte is 0x06, so _parse_tlv would read the header type
    0x06CB with the following 0x0200 as a bogus tag/length and raise
    "malformed TLV". Strip it first. _strip_gw_header is a no-op on the bare TLV
    that the row parser and the unit tests pass, so the same call serves both.
    This mirrors _parse_gfi_params_rows, which already strips before parsing;
    this path was the one that forgot, so a parameterless function (RFC_PING)
    crashed here rather than returning an empty descriptor.
    From pyrfc/saprfclib RFC_PING captures, server GFI reply frame begins
    00000203 06cb 0200 ... (NI len prefix removed by transport, GW header next).
    """
    tags = Session._parse_tlv(_strip_gw_header(response))
    if 0x0417 in tags:
        return False
    rc_raw = tags.get(0x0420)
    if rc_raw is not None and len(rc_raw) == 4 and struct.unpack(">I", rc_raw)[0]:
        return False
    return 0x0503 in tags or 0x0420 in tags


def _build_ws_invoke_frame(
    func_name: str,
    desc: FunctionDesc,
    params: dict[str, Any],
) -> bytes:
    """The wRFC invoke frame: a classic invoke TLV stream, sent without a GW header.

    There is no wRFC-specific invoke format. A reference client's invoke over
    WebSocket is byte-for-byte what ``build_invoke_request`` already produces for
    classic RFC -- the same tags in the same order with the same lengths:

        0502            request marker
        000b  UTF-16LE  release
        0102  UTF-16LE  function name
        0512            marker
        0205  UTF-16LE  one per EXPORTING parameter (declarations)
        0201  UTF-16LE  parameter name      | one pair per
        0203  UTF-16LE  parameter value     | IMPORTING parameter
        ffff            terminator

    What this replaces sent none of the parameters at all. It built a 0x5001
    record holding an "ngrfc" body with Q-markers and a 0x0136 session key, and
    added 0x0503, 0x0420 and 0x0130 -- 0x0503 and 0x0420 being response markers
    appearing in a request. The server answered it with silence, the same way it
    answered the malformed LOGON.

    Note that the invoke is UTF-16LE while the LOGON is single-byte. That is not
    an inconsistency to tidy away: the LOGON is exchanged in codepage 1100, which
    its reply reports in 0x0016, and the session moves to 4103 once it is
    established.

    From a reference-client capture, A4H kernel 793.
    """
    return build_invoke_request(func_name, desc, params)


def _convert_date_time_fields(result: dict[str, Any], desc: FunctionDesc) -> dict[str, Any]:
    """Convert DATE/TIME string results to datetime.date/time at the response boundary.

    The Phase 2 codec returns str for DATE ("YYYYMMDD") and TIME ("HHMMSS").
    Phase 4 converts these at the call() boundary so the public API returns
    datetime objects (CLIENT-03/D-24). Empty/initial values ("00000000"/"000000")
    map to None.

    The codec is NOT modified — conversion is a response-boundary concern.
    """
    param_map = {f.name.upper(): f for f in desc.parameters}
    converted = {}
    for key, value in result.items():
        field = param_map.get(key.upper())
        if field is None or not isinstance(value, str):
            converted[key] = value
            continue
        if field.rfctype == _RFCTYPE_DATE:
            stripped = value.strip()
            if not stripped or stripped == "00000000":
                converted[key] = None
            else:
                try:
                    converted[key] = datetime.datetime.strptime(stripped, "%Y%m%d").date()
                except ValueError:
                    converted[key] = value  # non-conforming — leave as str
        elif field.rfctype == _RFCTYPE_TIME:
            stripped = value.strip()
            if not stripped or stripped == "000000":
                converted[key] = None
            else:
                try:
                    converted[key] = datetime.datetime.strptime(stripped, "%H%M%S").time()
                except ValueError:
                    converted[key] = value  # non-conforming — leave as str
        else:
            converted[key] = value
    return converted


def _strip_gw_header(resp: bytes) -> bytes:
    """Strip the 80-byte GW header (76B header + 4B RFC marker) from a live server response.

    Live RFC responses are GW frames: [GW header 76B][RFC marker 4B][TLV…].
    All GW frames have first byte 0x06 (all GW builders set *(ptr+0x50)=6).
    TLV invoke responses always start with tag 0x05xx (e.g. 0x0500 call-end marker)
    and MockTransport responses are raw TLV — neither starts with 0x06, so the
    first-byte check discriminates GW frames from bare TLV safely.
    Note: 0x06CB is the typical RFC data frame type but the server may use variants
    (e.g. 0x06CE observed in live STFC_CONNECTION responses) — checking only the
    first byte handles all GW frame variants.
    """
    if resp and resp[0] == 0x06:
        return resp[80:]  # skip GW header (76B) + RFC marker (4B)
    return resp


def _check_logon_ticket(
    mysapsso2: str | None,
    *,
    user: str | None,
    passwd: str | None,
    wshost: str | None,
    snc: bool,
) -> None:
    """Refuse a logon ticket the logon cannot carry, before any socket is opened.

    The ticket names the user. Given a user or a password as well, the reference
    client sends neither and logs on as the ticket's user, even when the user
    given is another one (live, kernel 916, 2026-12-15). Doing the same silently
    would log on as someone the caller did not name, so both are refused.

    WebSocket RFC and SNC logons with a ticket have not been captured, so they are
    refused rather than guessed (docs/protocol/handshake.md, Known Gaps).

    The ticket goes out as given: the reference client sends it verbatim, and the
    server took both the cookie form (with ``%xx`` escapes) and its URL-decoded
    form. The message never quotes the ticket: it is a credential.
    """
    if mysapsso2 is None:
        return
    if not isinstance(mysapsso2, str) or not mysapsso2:
        raise ValueError("mysapsso2 must be the logon ticket as a non-empty string")
    if not (mysapsso2.isascii() and mysapsso2.isprintable()):
        raise ValueError(
            "mysapsso2 holds characters a logon ticket does not: pass the MYSAPSSO2 "
            "cookie value as received"
        )
    if user is not None or passwd is not None:
        raise ValueError("mysapsso2 names the user: pass no user and no passwd with a logon ticket")
    if wshost is not None:
        raise ValueError("a logon ticket is not supported over WebSocket RFC")
    if snc:
        raise ValueError("a logon ticket is not supported with SNC")


def _resolve_credentials(
    user: str | None,
    passwd: str | None,
    *,
    snc_lib: str | None,
    ashost: str,
    snc: bool | None = None,
) -> tuple[str | None, str | None]:
    """Decide whether this connection carries credentials, and sanity-check them.

    Supplying neither a user nor a password, and no SNC library, is taken as a
    deliberate anonymous attempt: the logon frame goes out without the user and
    password records. Some systems answer a small set of function modules that way;
    a hardened one refuses below the RFC layer, which now reports as a
    CommunicationError naming the CPIC message rather than an unreadable response.

    Supplying exactly one of the two is rejected. That is not a request to connect
    anonymously, it is a missing environment variable or a typo, and turning it into
    a silent anonymous attempt would replace a clear error with a confusing one.
    """
    # Refuse what the logon cannot carry before any socket is opened (see _logon_text
    # and _password_bytes): nothing is sent, so no failed attempt is counted.
    if user is not None:
        _logon_text(user, "user")
    if passwd is not None:
        _password_bytes(passwd)
    if snc or (snc is None and snc_lib is not None):
        return user, passwd
    if user is None and passwd is None:
        _logger.warning(
            "connecting to %s without credentials: no user, no password and no "
            "snc_lib were given, so the logon frame will omit the user and password "
            "records. Most systems refuse this.",
            ashost,
        )
        return None, None
    if user is None or passwd is None:
        missing = "user" if user is None else "passwd"
        raise ValueError(
            f"{missing} is missing while the other credential was supplied. Pass both "
            f"to authenticate, or neither to attempt an anonymous connection."
        )
    return user, passwd


def _builtin_snc_mechanism(
    partner_name: str,
    *,
    snc_myname: str | None,
    snc_pse: str | os.PathLike[str] | None,
    snc_pse_pin: str | None,
    snc_credential: SncCredential | None,
) -> SecGssInitiator:
    """Build the pure-Python SNC initiator from a PSE file or an explicit credential.

    ``snc_myname``, when given, must name the own certificate: it is checked
    against the certificate subject with the same rules the server applies to the
    partner name, so a mismatch fails here instead of at the server.

    Security: the PSE path, PIN and names never reach a log or exception message.
    """
    from saprfclib.pse import load_pse, load_secudir_credential, pin_for_pse
    from saprfclib.secgss import SecGssInitiator, own_name_matches

    if snc_pse is not None and snc_credential is not None:
        raise ValueError("pass at most one of snc_pse or snc_credential for built-in SNC")
    if snc_credential is None:
        if snc_pse is None:
            # Neither given: pick the credential from SECUDIR the way CommonCryptoLib
            # does (cred_v2 entry matching snc_myname, else the first usable one).
            snc_credential = load_secudir_credential(myname=snc_myname)
        else:
            pin = snc_pse_pin if snc_pse_pin is not None else pin_for_pse(snc_pse)
            with open(snc_pse, "rb") as fh:
                snc_credential = load_pse(fh.read(), pin)
    if snc_myname is not None and not own_name_matches(snc_credential, snc_myname):
        raise ValueError("snc_myname does not match the certificate in the SNC credential")
    return SecGssInitiator(snc_credential, partner_name)


_OID_CN = "2.5.4.3"  # X.520 commonName, as parse_snc_name reports it


def kerberos_service_principal(partner_name: str) -> Principal:
    """The Kerberos principal written in a Kerberos SNC name ``p:CN=<name>@<REALM>``.

    The SNC name of a Kerberos service is a single ``CN`` holding a principal in
    ``name@REALM`` form. See :func:`kerberos_service_principals` for the principals
    a ticket is requested for.
    """
    from saprfclib.krb5.client import Principal
    from saprfclib.secgss import parse_snc_name

    rdns = parse_snc_name(partner_name)
    if len(rdns) != 1 or rdns[0][0] != _OID_CN or "@" not in rdns[0][1]:
        raise ValueError("a Kerberos SNC partner name has the form p:CN=<service>@<REALM>")
    return Principal.parse(rdns[0][1])


def kerberos_service_principals(partner_name: str) -> tuple[Principal, ...]:
    """The principals to request a ticket for, in order, for a Kerberos SNC partner.

    For ``p:CN=<name>@<REALM>`` with a single-component ``<name>``, SAP's own
    Kerberos SNC client requests a ticket for the service principal
    ``SAP/<name>@<REALM>`` (observed: its TGS-REQ for partner ``CN=A4H@<REALM>``
    names ``SAP/A4H``, NT-SRV-INST), which is the SPN SAP has administrators
    register on the service account. That is tried first. ``<name>@<REALM>``
    itself follows, since Active Directory also issues a ticket for the service
    account's own name (observed live), so partner names that name the account
    keep working. A ``<name>`` that already has an instance (``SAP/A4H``) is used
    as written.
    """
    from saprfclib.krb5.client import Principal
    from saprfclib.krb5.messages import NT_SRV_INST

    written = kerberos_service_principal(partner_name)
    if len(written.components) > 1:
        return (written,)
    spn = Principal(("SAP", *written.components), written.realm, NT_SRV_INST)
    return (spn, written)


def _builtin_kerberos_mechanism(
    partner_name: str,
    *,
    snc_myname: str | None,
    login: KerberosLogin | None,
    timeout: float | None,
) -> SecGssKerberosInitiator:
    """Get a service ticket for the partner and build the Kerberos SNC initiator.

    ``snc_myname``, when given, must name the ticket's client principal
    (``p:CN=<user>@<REALM>``, compared case-insensitively), so a mismatch fails here.

    Security: the password, keys and tickets never reach a log or exception message.
    """
    from saprfclib.krb5.login import KerberosLogin, obtain_service_ticket
    from saprfclib.secgss import SecGssKerberosInitiator, parse_snc_name

    services = kerberos_service_principals(partner_name)
    ticket = obtain_service_ticket(
        login or KerberosLogin(), services, timeout=timeout if timeout is not None else 10.0
    )
    if snc_myname is not None:
        mine = parse_snc_name(snc_myname)
        want = ((_OID_CN, str(ticket.client)),)
        if [(k, v.upper()) for k, v in mine] != [(k, v.upper()) for k, v in want]:
            raise ValueError("snc_myname does not match the Kerberos client principal")
    return SecGssKerberosInitiator(ticket)


def _filter_call_params(
    func_name: str,
    desc: FunctionDesc,
    params: dict[str, Any],
    *,
    strict: bool,
    seen: set[tuple[str, tuple[str, ...]]],
) -> dict[str, Any]:
    """Apply the connection's unknown-parameter policy to one call's arguments.

    ``strict=True`` leaves ``params`` untouched, so build_invoke_request raises and
    names what it did not recognise. ``strict=False`` drops the unrecognised names
    and returns the rest, matching what callers porting from pyrfc expect when they
    pass a superset of kwargs across differing SAP releases.

    Dropping an argument is not free - the function then runs without it and returns
    a result the caller did not ask for, with nothing in the response to say so - so
    lenient mode is noisy on purpose. The first occurrence of each
    (function, dropped-names) combination logs at WARNING and later repeats drop to
    DEBUG, which keeps a long-running loop from flooding its log while still leaving
    a record that the arguments never reached the server.
    """
    unknown = unknown_parameters(desc, params)
    # Keys inside structures and table rows follow the same policy (PARAM-FIELD paths).
    unknown_nested = unknown_fields(desc, params)
    if not (unknown or unknown_nested) or strict:
        return params

    names = unknown + unknown_nested
    key = (func_name.upper(), tuple(names))
    message = (
        "%s: dropping parameter(s) %s - not in the function interface "
        "(strict_params=False). The call proceeds without them."
    )
    if key in seen:
        _logger.debug(message, func_name.upper(), ", ".join(names))
    else:
        seen.add(key)
        _logger.warning(message, func_name.upper(), ", ".join(names))
    kept = drop_unknown_parameters(desc, params)
    return drop_unknown_fields(desc, kept) if unknown_nested else kept


def _classic_reply(response: bytes) -> bytes:
    """A reply with its column-wise values (0x5000 / 0x5001) as classic records.

    Once a connection has agreed on the column-wise serialization the server answers
    every call that way, metadata lookups included (live 2026-11-30); the readers of
    those replies take classic records. A reply without a container is returned as
    it is.
    """
    body = _strip_gw_header(response)
    try:
        records = list(_iter_tlv_records(body))
    except ValueError:
        return response
    if not any(t in (TAG_COLUMNS_MORE, TAG_COLUMNS_LAST) for t, _ in records):
        return response
    return b"".join(tlv_record(t, v) for t, v in as_classic(records)) + tlv_record(0xFFFF)


def _table_row_buffers(response: bytes, table: str = "") -> list[bytes]:
    """Split a fixed-width result table out of a response into row buffers.

    Shared by every reader of a fixed-width result table — the GFI PARAMS table and
    the RFC_GET_STRUCTURE_DEFINITION FIELDS table both arrive this way, and both were
    previously readable only in the uncompressed form.

    The server uses two different shapes and they cannot be handled the same way:

    * **Per-row records** (0x0303 / 0x0304) — each record is exactly one row, at the
      row's *used* width. The 0x0302 stride may be larger: a structure-definition
      response in the same session declared row_size 140 while every record was 138
      bytes. Concatenating these and re-slicing by the declared stride would
      misalign every row after the first, so each record is taken as-is.

    * **One compressed stream** (0x0305) — the records are fragments of a single
      SAPCOMPRESS stream and carry no row boundaries at all, so the decompressed
      blob must be sliced by the stride from 0x0302. BAPI_USER_GET_DETAIL declares
      row_size 404 for the 12-column layout that occupies 402 bytes; the extra 2
      bytes are alignment padding, and the response reports the used width
      separately in tag 0x0310.

    The server switches to compression once a table passes roughly 8 KB, so this is
    not an exotic path: it is every function module with enough parameters, which
    includes most BAPIs. Handling only 0x0303 left all of them with an empty
    descriptor and no diagnostic.
    """
    response = _classic_reply(response)
    row_size = 0
    row_count = 0
    per_record: list[bytes] = []
    lz_chunks: list[bytes] = []

    pos, n = 0, len(response)
    while pos + 4 <= n:
        tag, length = struct.unpack_from(">HH", response, pos)
        pos += 4
        if tag == 0xFFFF:
            break
        if length == 0xFFFF:
            if pos + 4 > n:
                break
            length = struct.unpack_from(">I", response, pos)[0]
            pos += 4
        end = pos + length
        if end > n:
            break
        data = response[pos:end]
        pos = end
        # Skip the optional repeated-tag suffix used in extended TLV format.
        if pos + 2 <= n and struct.unpack_from(">H", response, pos)[0] == tag:
            pos += 2

        if tag == 0x0302 and length == 8:
            row_size, row_count = struct.unpack_from(">II", data, 0)
        elif tag in (0x0303, 0x0304):
            per_record.append(data)
        elif tag == 0x0305:
            lz_chunks.append(data)

    if lz_chunks:
        try:
            blob = decompress_table_stream(lz_chunks, table)
        except ValueError as exc:
            _logger.warning(
                "could not decompress the %s result table; metadata unavailable: %s",
                table or "result",
                exc,
            )
            return []
        # Stride from the row COUNT, not the row_size beside it. row_size carries
        # the DDIC layout width and can exceed what was actually serialized -- the
        # structure-definition case above declared 140 over 138-byte records --
        # so dividing the blob by the number of rows in it is the only figure
        # that cannot disagree with the serializer.
        if row_count > 0 and len(blob) % row_count == 0:
            stride = len(blob) // row_count
        elif row_size > 0:
            stride = row_size
        else:
            _logger.warning(
                "the %s result table gave neither a usable row count nor a row "
                "size; metadata unavailable",
                table or "result",
            )
            return []
        return [blob[i : i + stride] for i in range(0, len(blob) - stride + 1, stride)]

    # Per-row records: one row each, at whatever width the server used. No width
    # arithmetic at all -- the record boundaries are the row boundaries. A short
    # or malformed record is dropped by the row parser, which guards each row.
    return [r for r in per_record if r]


def _parse_gfi_params_rows(
    response: bytes,
    *,
    unicode_mode: bool = True,
) -> list[dict[str, Any]]:
    """Extract RFC_GET_FUNCTION_INTERFACE PARAMS rows from a response TLV stream.

    Walks the TLV for 0x0303 tags; each is one PARAMS row (402 bytes UTF-16LE) with
    the confirmed 12-column layout (META-01, wire-captured 2026-06-28):

        PARAMCLASS  1 char  (2 B)   — 'I'/'E'/'C'/'T'
        PARAMETER  30 chars (60 B)  — parameter name
        TABNAME    30 chars (60 B)  — structure/table type name
        FIELDNAME  30 chars (60 B)  — field name (empty for top-level params)
        EXID        1 char  (2 B)   — type code ('C'/'I'/'u'/…)
        POSITION    INT4 LE (4 B)   — parameter position (1-based)
        OFFSET      INT4 LE (4 B)   — NUC byte offset inside structure
        INTLENGTH   INT4 LE (4 B)   — NUC char/byte count (see note below)
        DECIMALS    INT4 LE (4 B)   — BCD decimal places
        DEFAULT    21 chars (42 B)  — default value
        PARAMTEXT  79 chars (158 B) — parameter description text
        OPTIONAL    1 char  (2 B)   — 'X' if optional
        Total: 402 bytes

    Wire encoding note: OFFSET/INTLENGTH arrive in the character width the connection
    itself uses. On a Unicode connection they are already Unicode byte counts and are
    passed straight to _parse_params_row, which expects uc (unicode byte) values;
    scaling them again produced parameter values twice their declared width, which the
    server silently discarded. Binary/numeric types (I b B 8 F P X u h v e) are byte
    counts either way.

    Falls back to an empty list on any parse error (DoS guard: rogue peer returns
    malformed rows — skip them rather than crash).
    """
    # Strip GW header if the response is a raw GW frame (live server path).
    response = _strip_gw_header(response)

    # EXID char-like codes whose width depends on the connection's character size.
    # Mirror of metadata._CHAR_LIKE_TYPES keyed by EXID string codes.
    _CHAR_LIKE_EXID = frozenset("CDTNg")

    rows: list[dict[str, Any]] = []
    for data in _table_row_buffers(response, "PARAMS"):
        try:
            off = 0

            def _u16(count: int, _d: bytes = data) -> str:
                nonlocal off
                raw = _d[off : off + count * 2]
                off += count * 2
                return raw.decode("utf-16-le").rstrip(" \x00")

            def _i4(_d: bytes = data) -> int:
                nonlocal off
                val = struct.unpack_from("<I", _d, off)[0]
                off += 4
                return int(val)

            paramclass = _u16(1)
            parameter = _u16(30)
            tabname = _u16(30)
            fieldname = _u16(30)
            exid = _u16(1)
            position = _i4()
            offset_nuc = _i4()
            intlen_nuc = _i4()
            decimals = _i4()
            default = _u16(21)
            paramtext = _u16(79)
            optional = _u16(1)
        except Exception:
            continue  # skip malformed row

        # OFFSET / INTLENGTH arrive in the character width the *connection* uses, so
        # on a Unicode connection they are already Unicode byte counts and must be
        # passed through untouched. _parse_params_row expects uc_* values and derives
        # the nuc_* pair by halving char-like types.
        #
        # Golden fixture tests/golden/framing/rfc_read_table_request.bin —
        # RFC_READ_TABLE.QUERY_TABLE is DD02L-TABNAME, CHAR(30), and the captured
        # 0x0203 value is 60 bytes (30 chars); DELIMITER is SONV-FLAG, CHAR(1), and
        # its captured value is 2 bytes. A Unicode-connection GFI reports 60 and 2 for
        # those, so doubling them emitted 120- and 4-byte values, which the server
        # rejected (observed live on kernel 793: RFC_READ_TABLE raised
        # TABLE_NOT_AVAILABLE because QUERY_TABLE never arrived intact).
        if exid in _CHAR_LIKE_EXID and not unicode_mode:
            # Doubling NUC counts to reach the uc_* representation the codec uses.
            #
            # This carried an uncertainty label because no non-Unicode capture
            # exists to confirm it. It is now unreachable on a live connection
            # instead: the handshake refuses any codepage that is not the 4103
            # Unicode wire mode, because the codec would decode such a
            # connection's character fields as UTF-16BE and silently produce
            # mojibake. Non-Unicode systems are out of scope -- SAP ended support
            # for them with NetWeaver 7.5.
            #
            # The branch stays for offline descriptors built without a negotiated
            # codepage, where unicode_mode is false by construction rather than
            # by observation.
            uc_length = intlen_nuc * 2
            uc_offset = offset_nuc * 2
        else:
            uc_length = intlen_nuc
            uc_offset = offset_nuc

        rows.append(
            {
                "PARAMCLASS": paramclass,
                "PARAMETER": parameter,
                "TABNAME": tabname,
                "FIELDNAME": fieldname,
                "EXID": exid,
                "POSITION": position,
                "OFFSET": uc_offset,
                "INTLENGTH": uc_length,
                "DECIMALS": decimals,
                "DEFAULT": default,
                "PARAMTEXT": paramtext,
                "OPTIONAL": optional,
            }
        )

    return rows


def _parse_dfies_rows(response: bytes) -> list[tuple[Any, ...]]:
    """Parse DFIES rows (138B each) from RFC_GET_STRUCTURE_DEFINITION response.

    Wire-confirmed row layout (138B UC mode, live RFCTEST decode 2026-06-29):
      [0:60]   TABNAME   C(30) UTF-16LE padded
      [60:120] FIELDNAME C(30) UTF-16LE padded
      [120:122] POSITION  INT2_LE (1-based field index)
      [122:124] reserved  0x0000
      [124:126] UC_OFFSET INT2_LE (byte offset in UC structure layout)
      [126:128] reserved  0x0000
      [128:130] UC_INTLEN INT2_LE (byte length in UC structure layout)
      [130:132] reserved  0x0000
      [132:134] DECIMALS  INT2_LE (16 for RFCFLOAT ABAP precision; 0 for others)
      [134:136] reserved  0x0000
      [136:138] EXID      C(1) UTF-16LE (SAP type code: 'C','F','I','s','b',...)

    The server sends UC_OFFSET / UC_INTLEN directly — no NUC computation needed for
    unicode-mode (unicode_mode=True) connections. NUC values are derived at build time.

    Returns list of (fieldname, position, uc_offset, uc_intlen, decimals, exid) tuples.
    Skips rows with unknown EXID or parse errors.
    """
    response = _strip_gw_header(response)

    rows: list[tuple[Any, ...]] = []
    for data in _table_row_buffers(response, "FIELDS"):
        try:
            fieldname = data[60:120].decode("utf-16-le").rstrip(" \x00")
            position = struct.unpack_from("<H", data, 120)[0]
            uc_offset = struct.unpack_from("<H", data, 124)[0]
            uc_intlen = struct.unpack_from("<H", data, 128)[0]
            decimals = struct.unpack_from("<H", data, 132)[0]
            exid = data[136:138].decode("utf-16-le").rstrip(" \x00")
        except Exception:
            continue

        if not fieldname or exid not in _EXID_TO_RFCTYPE:
            continue
        rows.append((fieldname, position, uc_offset, uc_intlen, decimals, exid))

    return rows


def _build_type_desc_from_dfies(tabname: str, dfies_rows: list[tuple[Any, ...]]) -> TypeDesc:
    """Build TypeDesc from DFIES rows returned by RFC_GET_STRUCTURE_DEFINITION.

    The server provides UC_OFFSET and UC_INTLEN directly (wire-confirmed 2026-06-29
    for RFCTEST: RFCCHAR4 UC_OFFSET=14, RFCINT4=24, … total UC=264). No need to
    compute UC layout. NUC values are derived: CHAR-like halve, binary types same.

    Verified: all 12 RFCTEST fields decode to UC offsets matching the golden
    stfc_structure_request.bin (264B IMPORTSTRUCT encoding).
    """
    if not dfies_rows:
        raise ValueError(f"no DFIES rows for {tabname!r}")

    sorted_rows = sorted(dfies_rows, key=lambda r: r[1])  # sort by position

    fields: list[FieldDesc] = []
    for fieldname, _position, uc_offset, uc_intlen, decimals, exid in sorted_rows:
        rfctype = _EXID_TO_RFCTYPE[exid]
        if rfctype in _CHAR_LIKE_TYPES:
            nuc_intlen = uc_intlen // 2
        else:
            nuc_intlen = uc_intlen
        fields.append(
            FieldDesc(
                name=fieldname,
                rfctype=rfctype,
                nuc_length=nuc_intlen,
                nuc_offset=uc_offset // 2 if rfctype in _CHAR_LIKE_TYPES else uc_offset,
                uc_length=uc_intlen,
                uc_offset=uc_offset,
                decimals=decimals,
                unicode_mode=True,
                direction=RFC_IMPORT,
            )
        )

    nuc_size = sum(f.nuc_length for f in fields)
    uc_size = max((f.uc_offset + f.uc_length) for f in fields) if fields else 0
    return TypeDesc(name=tabname, fields=fields, nuc_size=nuc_size, uc_size=uc_size)


# --------------------------------------------------------------------------- #
# DDIC layout via DDIF_FIELDINFO_GET (META-04, reference-lib path)
#
# The NW RFC reference library resolves a DDIC structure's field layout with
# DDIF_FIELDINFO_GET, not RFC_GET_STRUCTURE_DEFINITION. Both exist; the
# reference client (pyrfc / libsapnwrfc 750 PL18) calls DDIF_FIELDINFO_GET, and
# some servers -- including the HoneySAP emulator this was found against --
# answer RFC_GET_STRUCTURE_DEFINITION with rc 0 and an *empty* FIELDS table
# while DDIF_FIELDINFO_GET returns the real fields. Using DDIF matches the
# reference behaviour and works where RFC_GET_STRUCTURE_DEFINITION comes back
# empty; RFC_GET_STRUCTURE_DEFINITION is kept as a fallback.
#
# DFIES_TAB row layout, wire-derived from live DDIF_FIELDINFO_GET replies. The
# row is 1350 bytes of UTF-16LE DFIES columns; only the columns needed to place
# a field are read. Byte offsets into the row:
#   [60:120]   FIELDNAME  C(30)
#   [122:130]  POSITION   N(4)   1-based field index (as text)
#   [130:142]  OFFSET     N(6)   field offset in the structure, reply's own unit
#   [322:334]  LENG       N(6)   EXTERNAL length: character count for char types,
#                                byte count for binary types
#   [334:346]  INTLEN     N(6)   INTERNAL byte length in the reply's own unit
#   [358:370]  DECIMALS   N(6)
#   [370:378]  DATATYPE   C(4)   DDIC data type name: CHAR/INT4/DATS/DEC/FLTP/...
#   [378:380]  INTTYPE    C(1)   ABAP internal type code (not used to type a field)
#
# WHY WE TYPE FROM DATATYPE, NOT INTTYPE
# --------------------------------------
# INTTYPE is ambiguous: DD03L and a 29,454-structure export report INT4/INT2/INT1
# and RAW all as INTTYPE 'X' (a live DDIF reply happens to use 'I' for INT4, but
# the two conventions disagree and DATATYPE is the one that is always right).
# Typing by INTTYPE would decode integers as raw bytes. The 4-character DATATYPE
# disambiguates them, via _DATATYPE_TO_RFCTYPE.
#
# HOW THE LAYOUT IS BUILT
# -----------------------
# ALL_TYPES='X' makes the server FLATTEN nested substructures into DFIES_TAB as
# leaf fields with absolute offsets (verified: SYST comes back as 171 leaf rows,
# no STRU/TTYP markers), so no client-side recursion into nested types is needed.
#
# A live DDIF reply carries the true offsets INCLUDING alignment padding -- on
# SYST, MODNO (INT4) sits at 204 though LANGU ends at 202 (2 bytes to reach a
# 4-byte boundary), and DEBUG (char) at 194 though the previous field ends at 193.
# So when the reply is in Unicode units (a char field's INTLEN == 2 x LENG), the
# server OFFSET/INTLEN are used directly: they already encode alignment and the
# flattened nested layout, and matched the server on all 171 SYST fields.
#
# The one wrinkle is the length UNIT. Most replies are Unicode, but a
# non-conformant peer (the HoneySAP emulator) sent NUC (single-byte) lengths for
# 35 of 36 structures. Since saprfclib only supports Unicode connections and that
# emulator never returns populated structure VALUES to decode, the NUC branch just
# packs widths derived from LENG (char -> 2 x LENG, else INTLEN) without alignment
# -- correct enough for a descriptor that is never used to slice real bytes, while
# the Unicode branch is exact for every real system.
# Live DDIF_FIELDINFO_GET (SYST, BAPI_USER_GET_DETAIL) + DD03L + the
# Z_HONEYSAP_EXPORT dump, 2026-09-30. Golden fixtures ..._rfcsi_response.bin
# (UC) and ..._bapilogond_response.bin (NUC).
# --------------------------------------------------------------------------- #

_DDIF_FIELDNAME = slice(60, 120)
_DDIF_POSITION = slice(122, 130)
_DDIF_OFFSET = slice(130, 142)
# [202:262] ROLLNAME C(30): for a STRU or TTYP component, the DDIC name of its type
# (live DDIF_FIELDINFO_GET reply for a deep structure, 2026-11-26: a component typed
# ZSAPRFCLIB_FLAT and one typed BAPIRET2_T carried exactly those names here).
_DDIF_ROLLNAME = slice(202, 262)
_DDIF_LENG = slice(322, 334)
_DDIF_INTLEN = slice(334, 346)
_DDIF_DECIMALS = slice(358, 370)
_DDIF_DATATYPE = slice(370, 378)  # DDIC DATATYPE, C(4): CHAR/INT4/DATS/...
_DDIF_INTTYPE = slice(378, 380)  # kept for width-unit fallback only
_DDIF_MIN_ROW = 380  # a row shorter than this cannot hold DATATYPE/INTTYPE


def _slice_named_table(response: bytes, name: str) -> bytes:
    """Return the TLV bytes of one named result table, from its 0x0301 to the next.

    A DDIF_FIELDINFO_GET reply carries more than one table (DFIES_TAB and
    FIXED_VALUES), so the shared _table_row_buffers walker -- which keys off the
    last 0x0302 stride and every 0x0305 chunk it sees -- would mix them: the
    empty FIXED_VALUES 0x0302 overwrites the DFIES_TAB row count. Cutting the
    single table's byte range out first keeps that walker correct without
    teaching it about table names. The slice starts after the 0x0301 name record
    and ends at the next 0x0301 (start of the following table) or the end of the
    stream, whichever comes first.
    """
    pos, n = 0, len(response)
    start: int | None = None
    while pos + 4 <= n:
        tag, length = struct.unpack_from(">HH", response, pos)
        header = pos
        pos += 4
        if tag == 0xFFFF:
            break
        if length == 0xFFFF:
            if pos + 4 > n:
                break
            length = struct.unpack_from(">I", response, pos)[0]
            pos += 4
        if pos + length > n:
            break
        value = response[pos : pos + length]
        pos += length
        if pos + 2 <= n and struct.unpack_from(">H", response, pos)[0] == tag:
            pos += 2
        if tag == 0x0301:
            current = value.decode("utf-16-le", errors="replace").rstrip("\x00 ")
            if current == name:
                start = pos
            elif start is not None:
                return response[start:header]
    return response[start:] if start is not None else b""


def _parse_ddif_dfies_rows(response: bytes) -> list[tuple[Any, ...]]:
    """Parse the DFIES_TAB rows of a DDIF_FIELDINFO_GET reply.

    Returns (fieldname, position, offset, leng, intlen, decimals, datatype,
    rollname) per field. ``offset``/``intlen`` are the server's field placement in the reply's
    own length unit; ``leng`` is the external length (character count for char
    types); ``datatype`` is the DDIC type name that types the field (INTTYPE is not
    enough -- INT4/RAW share it). _build_type_desc_from_ddif turns these into a
    layout. A row whose DATATYPE is unknown is skipped.
    """
    body = _strip_gw_header(_classic_reply(response))
    segment = _slice_named_table(body, "DFIES_TAB")
    rows: list[tuple[Any, ...]] = []
    for data in _table_row_buffers(segment, "DFIES_TAB"):
        if len(data) < _DDIF_MIN_ROW:
            continue
        try:
            fieldname = data[_DDIF_FIELDNAME].decode("utf-16-le").rstrip(" \x00")
            position = int(data[_DDIF_POSITION].decode("utf-16-le").strip() or "0")
            offset = int(data[_DDIF_OFFSET].decode("utf-16-le").strip() or "0")
            leng = int(data[_DDIF_LENG].decode("utf-16-le").strip() or "0")
            intlen = int(data[_DDIF_INTLEN].decode("utf-16-le").strip() or "0")
            decimals = int(data[_DDIF_DECIMALS].decode("utf-16-le").strip() or "0")
            datatype = data[_DDIF_DATATYPE].decode("utf-16-le").rstrip(" \x00")
            rollname = data[_DDIF_ROLLNAME].decode("utf-16-le").strip(" \x00")
        except (UnicodeDecodeError, ValueError):
            continue
        if not fieldname or datatype not in _DATATYPE_TO_RFCTYPE:
            continue
        rows.append((fieldname, position, offset, leng, intlen, decimals, datatype, rollname))
    return rows


# Alignment of a field in a Unicode structure, by DDIC DATATYPE. A structure's width
# is the end of its last field rounded up to the largest alignment among its fields:
# the reference client sends ARFCRDATA rows 1918 bytes wide, though its last field
# ends at 1917 (tRFC capture, tests/golden/trfc/trfc_reference.json). The rule was
# checked against X030L-TABLEN, the width the server itself reports, on a live S/4HANA
# system on 2026-11-12: 357 flat structures of a random sample (18 of them padded),
# plus up to 40 structures for each type below that the sample lacked (all matched
# except two holding object references, REF, which are not flat). The alignment
# of each type is its gcd of field offsets across those structures; D34* (16) and the
# string references (4) were found that way, not assumed. LRAW is 2 the same way (79
# fields in 78 structures, ABAP Platform 2025, 2026-11-27); every one directly follows
# its INT2 length field, so 1 and 2 give the same layout.
_DATATYPE_ALIGNMENT: dict[str, int] = {
    **dict.fromkeys(
        ("CHAR", "CLNT", "LANG", "CUKY", "UNIT", "NUMC", "DATS", "TIMS", "DATN", "TIMN"), 2
    ),
    **dict.fromkeys(("LCHR", "ACCP", "INT2", "PREC"), 2),
    "INT4": 4,
    **dict.fromkeys(("FLTP", "INT8", "UTCL", "D16D", "D16R", "D16N"), 8),
    **dict.fromkeys(("D34D", "D34R", "D34N"), 16),
    **dict.fromkeys(("STRG", "SSTR", "RSTR"), 4),
    **dict.fromkeys(("DEC", "CURR", "QUAN", "RAW", "INT1"), 1),
    "LRAW": 2,
    # The gcd of the field offsets DDIF_FIELDINFO_GET reports on ABAP Platform 2025,
    # 2026-11-27: D16S 8 (7 structures), D34S 16 (9), GGM1 4 (21, 25 fields).
    "D16S": 8,
    "D34S": 16,
    "GGM1": 4,
}


def _build_type_desc_from_ddif(
    tabname: str,
    ddif_rows: list[tuple[Any, ...]],
    resolve: Callable[[str], TypeDesc | None] | None = None,
) -> TypeDesc:
    """Build a TypeDesc from DDIF_FIELDINFO_GET DFIES rows.

    Types come from the DDIC DATATYPE (INTTYPE is ambiguous -- INT4 and RAW share
    it). Layout: a Unicode reply (a char field's INTLEN == 2 x LENG) carries the
    true offsets, including alignment padding and the flattened nested layout that
    ALL_TYPES='X' produces, so its OFFSET/INTLEN are used directly. A NUC reply
    (only the HoneySAP emulator, which never returns structure values to decode)
    has no such offsets, so widths are derived from LENG and packed tight. See the
    module comment for the evidence.

    Named components. With ALL_TYPES='X' a component typed by another structure
    arrives as a STRU row followed by that structure's own components, each at its
    offset in the outer structure; a table-typed component arrives as one TTYP row
    and nothing else. Live DDIF reply for a deep structure, 2026-11-26: a STRU row
    at offset 32 with INTLEN 144 was followed by its 14 components at offsets 32 to
    160, then the next component of the outer structure at 176. So the components
    that sit inside a STRU row's [OFFSET, OFFSET + INTLEN) belong to it, and are
    rebuilt as a nested structure with offsets relative to it. A TTYP row's line
    type is looked up by its ROLLNAME through ``resolve``; with no resolver, or
    when the lookup finds nothing, its layout stays unresolved. Structures whose
    substructures are includes (SYST) have no STRU rows, and stay flat.
    """
    if not ddif_rows:
        raise ValueError(f"no DFIES rows for {tabname!r}")

    rows = sorted(ddif_rows, key=lambda r: r[1])

    # Reply length unit: a doubled-type field whose INTLEN is twice its LENG is a
    # Unicode reply (CHAR1 -> 2 bytes). Otherwise treat it as NUC.
    unicode_reply = True
    for row in rows:
        leng, intlen, datatype = row[3], row[4], row[6]
        if datatype in _DOUBLED_DATATYPES and leng > 0:
            unicode_reply = intlen == leng * 2
            break

    if not unicode_reply:
        return _packed_type_desc_from_ddif(tabname, rows)
    fields, _next, align = _ddif_tree(rows, 0, None, 0, resolve, 0)
    max_end = max((f.uc_offset + f.uc_length for f in fields), default=0)
    nuc_size = sum(f.nuc_length for f in fields)
    # Trailing padding to the structure's alignment (see _DATATYPE_ALIGNMENT).
    uc_size = -(-max_end // align) * align
    return TypeDesc(name=tabname, fields=fields, nuc_size=nuc_size, uc_size=uc_size)


# --------------------------------------------------------------------------- #
# Detecting a changed interface (#112)
# --------------------------------------------------------------------------- #
# Live probe, ABAP Platform 2025 (kernel 916), 2026-11-26, docs/protocol/framing.md:
# RFC_METADATA_GET with GET_TIMESTAMPS='X' reports a function's change date
# (FUNCTIONNAMES-UDAT/UTIME), and for the DDIC types named in DATATYPES each type's
# DATATYPESCONT-TIMESTAMP, nested types included. Changing only a structure the
# function uses left UDAT/UTIME where they were and moved the timestamp of that
# structure and of every structure containing it. So a function's stamp is its date
# and the timestamps of its types together.


def _descriptor_type_names(desc: FunctionDesc) -> list[str]:
    """The DDIC names of the layouts a descriptor uses, nested ones included."""
    names: list[str] = []
    stack = [f.type_desc for f in desc.parameters if f.type_desc is not None]
    seen: set[int] = set()
    while stack:
        td = stack.pop()
        if td is None or id(td) in seen:
            continue
        seen.add(id(td))
        if td.name and td.name not in names:
            names.append(td.name)
        stack.extend(f.type_desc for f in td.fields if f.type_desc is not None)
    return sorted(names)


def _metadata_stamp(reply: dict[str, Any]) -> tuple[Any, ...] | None:
    """A function's change stamp from an RFC_METADATA_GET reply; None if it is gone."""
    if reply.get("FUNC_ERRORS"):
        return None
    functions = reply.get("FUNCTIONNAMES") or []
    if not functions:
        return None
    head = functions[0]
    types = sorted(
        {
            (str(row.get("TYPENAME", "")), str(row.get("TIMESTAMP", "")))
            for row in reply.get("DATATYPESCONT") or []
        }
    )
    return (str(head.get("UDAT", "")), str(head.get("UTIME", "")), tuple(types))


def _gfi_basxml(response: bytes) -> bool:
    """Whether a RFC_GET_FUNCTION_INTERFACE reply marks the module for basXML.

    The reply carries REMOTE_BASXML_SUPPORTED as a 0x0201/0x0203 pair, "X" or blank
    (live capture 2026-11-30, tests/golden/serialization/basxml.json).
    """
    records = list(_iter_tlv_records(_strip_gw_header(_classic_reply(response))))
    for (tag, value), (next_tag, next_value) in zip(records, records[1:], strict=False):
        if tag == 0x0201 and next_tag == 0x0203:
            if value.decode("utf-16-le", errors="replace") == "REMOTE_BASXML_SUPPORTED":
                return next_value.decode("utf-16-le", errors="replace").strip() == "X"
    return False


def _metadata_get_params(name: str, desc: FunctionDesc) -> dict[str, Any]:
    return {
        "FUNCTIONNAMES": [{"FUNCTIONNAME": name}],
        "DATATYPES": [{"TABNAME": t} for t in _descriptor_type_names(desc)],
        "GET_TIMESTAMPS": "X",
    }


def _record_stamp(cache: MetadataCache, key: str, name: str, stamp: tuple[Any, ...] | None) -> bool:
    """Store a fresh stamp; True when it differs from a recorded one (a change)."""
    before = cache.stamp(key, name)
    if stamp is None:
        cache.invalidate(name, sys_id=key)
        return True
    cache.set_stamp(key, name, stamp)
    if before is not None and before != stamp:
        cache.invalidate(name, sys_id=key)
        return True
    return False


def _reframe_parked(parked: bytes, session: Session) -> bytes:
    """A parked request, framed for the session it is re-sent on (#115).

    A parked request is the whole invoke frame its first connection built: GW
    header with that connection's handle and index, the request body, the 8-byte
    footer. Sent on any later connection as it is, the gateway refuses it --
    "Conversation NNNN not found" -- whether or not the first send had reached the
    server (live probe, ABAP Platform 2025, 2026-11-26; docs/protocol/trfc.md). So the
    body is kept and the frame around it rebuilt from the current session. The body
    itself, including the logon header of the serialized calls in it, is re-sent
    unchanged: a resubmit framed this way ran once, or was recognised as already run,
    in that probe.
    """
    if len(parked) < _GW_HEADER_SIZE + _INVOKE_FOOTER_SIZE or parked[:1] != b"\x06":
        raise ValueError(f"a parked request of {len(parked)} bytes is not an invoke frame")
    body = parked[_GW_HEADER_SIZE:-_INVOKE_FOOTER_SIZE]
    footer = parked[-_INVOKE_FOOTER_SIZE:]
    if struct.unpack(">I", footer[:4])[0] != len(body) or footer[4:] != _INVOKE_FOOTER_MAGIC:
        raise ValueError("a parked request does not end with the invoke footer for its body")
    handle = session.handle or b"        "
    return Connection._build_invoke_frame(handle, body, conn_idx=session.conn_idx)


def _ddif_table_types(rows: list[tuple[Any, ...]]) -> list[str]:
    """ROLLNAMEs of the table-typed (TTYP) components among DFIES rows, in order."""
    names: list[str] = []
    for row in rows:
        if row[6] == "TTYP" and len(row) > 7 and row[7] and row[7] not in names:
            names.append(row[7])
    return names


def _parse_ddif_wa(response: bytes) -> tuple[str, str, int, int, int] | None:
    """(DATATYPE, ROLLNAME, LENG, INTLEN, DECIMALS) of a reply's DFIES_WA, if it has one.

    DFIES_WA is one DFIES row (same offsets as DFIES_TAB). For a table type it
    describes the line: DATATYPE STRU with the row structure in ROLLNAME, or the
    elementary type of the rows. Live replies, 2026-11-26: BAPIRET2_T -> STRU
    BAPIRET2; STRING_TABLE -> STRG; XSTRING_TABLE -> RSTR; SDMI_TABNAMES -> CHAR,
    LENG 30; SRT_INT_TAB -> INT4 (tests/golden/serialization/deep/ddif_wa_*).
    """
    recs = list(_iter_records(_strip_gw_header(response)))
    for i in range(len(recs) - 1):
        tag, value = recs[i]
        if tag != 0x0201 or value.decode("utf-16-le", "replace").rstrip("\x00 ") != "DFIES_WA":
            continue
        tag2, data = recs[i + 1]
        if tag2 != 0x0203 or len(data) < _DDIF_MIN_ROW:
            return None
        try:
            datatype = data[_DDIF_DATATYPE].decode("utf-16-le").rstrip(" \x00")
            rollname = data[_DDIF_ROLLNAME].decode("utf-16-le").strip(" \x00")
            leng = int(data[_DDIF_LENG].decode("utf-16-le").strip() or "0")
            intlen = int(data[_DDIF_INTLEN].decode("utf-16-le").strip() or "0")
            decimals = int(data[_DDIF_DECIMALS].decode("utf-16-le").strip() or "0")
        except (UnicodeDecodeError, ValueError):
            return None
        return datatype, rollname, leng, intlen, decimals
    return None


def _elementary_line(
    tabname: str, datatype: str, leng: int, intlen: int, decimals: int
) -> TypeDesc:
    """The row layout of a table whose rows are not structures: one unnamed field."""
    doubled = datatype in _DOUBLED_DATATYPES
    field = FieldDesc(
        name=ELEMENTARY_LINE,
        rfctype=_DATATYPE_TO_RFCTYPE[datatype],
        nuc_length=leng if doubled else intlen,
        nuc_offset=0,
        uc_length=leng * 2 if doubled else intlen,
        uc_offset=0,
        decimals=decimals,
        unicode_mode=True,
        direction=RFC_IMPORT,
    )
    return TypeDesc(
        name=tabname, fields=[field], nuc_size=field.nuc_length, uc_size=field.uc_length
    )


def _iter_records(data: bytes) -> Iterator[tuple[int, bytes]]:
    """TLV records of a reply, stopping quietly at a malformed one."""
    try:
        yield from _iter_tlv_records(_strip_gw_header(_classic_reply(data)))
    except ValueError:
        return


def _ddif_tree(
    rows: list[tuple[Any, ...]],
    i: int,
    end: int | None,
    base: int,
    resolve: Callable[[str], TypeDesc | None] | None,
    depth: int,
) -> tuple[list[FieldDesc], int, int]:
    """Components of one structure level: (fields, next row index, alignment)."""
    if depth > _MAX_RECURSION_DEPTH:
        raise ValueError(f"DDIC structure nested deeper than {_MAX_RECURSION_DEPTH} levels")
    fields: list[FieldDesc] = []
    align = 1
    while i < len(rows):
        fieldname, _pos, offset, leng, intlen, decimals, datatype, *rest = rows[i]
        if end is not None and offset >= end:
            break
        i += 1
        rollname = rest[0] if rest else ""
        align = max(align, _DATATYPE_ALIGNMENT.get(datatype, 1))
        rfctype = _DATATYPE_TO_RFCTYPE[datatype]
        doubled = datatype in _DOUBLED_DATATYPES
        type_desc: TypeDesc | None = None
        nuc_len = leng if doubled else intlen
        if datatype == "STRU":
            children, i, sub_align = _ddif_tree(
                rows, i, offset + intlen, offset, resolve, depth + 1
            )
            align = max(align, sub_align)
            nuc_len = sum(c.nuc_length for c in children)
            type_desc = TypeDesc(
                name=rollname or fieldname, fields=children, nuc_size=nuc_len, uc_size=intlen
            )
        elif datatype == "TTYP" and resolve is not None and rollname:
            type_desc = resolve(rollname)
        fields.append(
            FieldDesc(
                name=fieldname,
                rfctype=rfctype,
                nuc_length=nuc_len,
                nuc_offset=0,  # the NUC layout is not used on a Unicode connection
                uc_length=leng * 2 if doubled else intlen,
                uc_offset=offset - base,
                decimals=decimals,
                unicode_mode=True,
                type_desc=type_desc,
                direction=RFC_IMPORT,
            )
        )
    return fields, i, align


def _packed_type_desc_from_ddif(tabname: str, rows: list[tuple[Any, ...]]) -> TypeDesc:
    """The NUC-reply layout: widths from LENG, packed tight (see the module comment)."""
    fields: list[FieldDesc] = []
    packed_nuc = 0
    packed_uc = 0
    for fieldname, _position, _offset, leng, intlen, decimals, datatype, *_rest in rows:
        doubled = datatype in _DOUBLED_DATATYPES
        nuc_len = leng if doubled else intlen
        uc_len = leng * 2 if doubled else intlen
        fields.append(
            FieldDesc(
                name=fieldname,
                rfctype=_DATATYPE_TO_RFCTYPE[datatype],
                nuc_length=nuc_len,
                nuc_offset=packed_nuc,
                uc_length=uc_len,
                uc_offset=packed_uc,
                decimals=decimals,
                unicode_mode=True,
                direction=RFC_IMPORT,
            )
        )
        packed_nuc += nuc_len
        packed_uc += uc_len
    return TypeDesc(name=tabname, fields=fields, nuc_size=packed_nuc, uc_size=packed_uc)


def _build_ddif_fieldinfo_desc(unicode_mode: bool, *, with_wa: bool = False) -> FunctionDesc:
    """The DDIF_FIELDINFO_GET interface, hardcoded to break the bootstrap cycle.

    Mirrors the reference client's call byte-for-byte in tag order: the three
    returned tables/structures are declared with 0x0205 (DDOBJTYPE, DFIES_TAB,
    FIXED_VALUES), then the importing scalars carry values -- ALL_TYPES='X' asks
    the server to expand substructures, and TABNAME names the type to resolve.
    FIELDNAME empty means "the whole structure". Live DDIF_FIELDINFO_GET
    request capture 2026-09-30 (pyrfc reference client).
    """

    def _f(name: str, direction: int, uc_length: int) -> FieldDesc:
        return FieldDesc(
            name=name,
            rfctype=RFCTYPE_CHAR,
            nuc_length=uc_length // 2,
            nuc_offset=0,
            uc_length=uc_length,
            uc_offset=0,
            decimals=0,
            unicode_mode=unicode_mode,
            direction=direction,
        )

    return FunctionDesc(
        name="DDIF_FIELDINFO_GET",
        parameters=[
            # 0x0205 declarations, in the reference client's order.
            _f("DDOBJTYPE", RFC_EXPORT, 12),
            # DFIES_WA describes a table type's line, which DFIES_TAB leaves empty;
            # asked for only then, so the ordinary request stays as captured.
            *([_f("DFIES_WA", RFC_EXPORT, 0)] if with_wa else []),
            _f("DFIES_TAB", RFC_EXPORT, 0),
            _f("FIXED_VALUES", RFC_EXPORT, 0),
            # 0x0201/0x0203 importing values, in the reference client's order.
            _f("ALL_TYPES", RFC_IMPORT, 2),
            _f("FIELDNAME", RFC_IMPORT, 60),
            _f("GROUP_NAMES", RFC_IMPORT, 2),
            _f("LANGU", RFC_IMPORT, 2),
            _f("TABNAME", RFC_IMPORT, 60),
        ],
    )


def _ddif_fieldinfo_params(tabname: str) -> dict[str, Any]:
    """Importing values for DDIF_FIELDINFO_GET: 'X' to expand, the type name, blanks."""
    return {"ALL_TYPES": "X", "FIELDNAME": "", "GROUP_NAMES": "", "LANGU": "", "TABNAME": tabname}


class _SyncToAsyncTransport:
    """Async-seam shim wrapping a sync Transport (or MockTransport in tests).

    Used by connect() so the AsyncConnection + _LoopThread architecture works
    with patched sync transports in existing tests (backward compatibility,
    Rule 1 fix for D-07 delegate refactor).  For true non-blocking I/O over
    real asyncio sockets, use connect_async() which calls connect_tcp_async().

    The shim's send/recv call the sync methods on the `_LoopThread`'s dedicated
    thread, which is safe because each Connection owns exactly one loop thread.
    """

    def __init__(self, sync_transport: Transport) -> None:
        self._inner = sync_transport

    # Minimal _writer-like interface so _handshake can extract local_ip.
    class _FakeWriter:
        def __init__(self, sock: object = None) -> None:
            self._sock = sock

        def get_extra_info(self, key: str, default: object = None) -> object:
            if key == "socket" and self._sock is not None:
                return self._sock
            return default

    @property
    def _writer(self) -> _FakeWriter:
        sock = getattr(self._inner, "_sock", None)
        return self._FakeWriter(sock)

    async def send_message(self, payload: bytes) -> None:
        self._inner.send_message(payload)

    async def recv_message(self) -> bytes:
        return self._inner.recv_message()

    async def close(self) -> None:
        self._inner.close()


class _LoopThread:
    """Persistent daemon event loop on a background thread for the sync facade (D-07).

    Each classic-TCP Connection holds one _LoopThread.  The asyncio stream objects
    created during connect_tcp_async are bound to the loop alive at creation time;
    using asyncio.run() per call would create a new loop each time, raising
    "Task got Future attached to a different loop" (Pitfall 1).

    run(coro) dispatches the coroutine via run_coroutine_threadsafe and blocks the
    calling thread until it completes — no nested-loop RuntimeError even when called
    from inside a running event loop.  close() stops the daemon thread.
    """

    def __init__(self) -> None:
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(
            target=self._loop.run_forever,
            name="saprfclib-conn-loop",
            daemon=True,
        )
        self._thread.start()

    def run(self, coro: object, timeout: float | None = None) -> Any:
        """Schedule *coro* on the background loop and block until it returns."""
        import concurrent.futures

        fut: concurrent.futures.Future[Any] = asyncio.run_coroutine_threadsafe(
            coro,  # type: ignore[arg-type]
            self._loop,
        )
        return fut.result(timeout)

    def close(self) -> None:
        """Stop the background loop, join the thread and release the loop.

        Closing matters, not just stopping: a stopped-but-unclosed event loop keeps
        its selector and the file descriptors behind it, so every sync classic
        connection leaked one until the interpreter collected it. Python 3.14
        surfaces that as a ResourceWarning from BaseEventLoop.__del__; the cost is
        real on any version, and accumulates in a long-running process that opens
        connections through the pool.

        Only closed once the thread has actually stopped — closing a running loop
        raises. If the join times out the loop is left alone rather than risking
        that, since a leaked descriptor beats an exception during cleanup.
        """
        self._loop.call_soon_threadsafe(self._loop.stop)
        self._thread.join(timeout=5.0)
        if not self._thread.is_alive():
            try:
                self._loop.close()
            except RuntimeError:  # pragma: no cover - loop already closed
                pass


# An ABAP function module name is at most 30 characters. The wRFC call-name
# fields pad to a fixed width with '=' and then append "FT", so an over-long name
# does not truncate — the pad count goes negative, `"=" * -1` yields the empty
# string, and the field comes out too LONG. A 31-character name produced a
# 33-character call-begin field where the format requires 32, with nothing
# raising anywhere.
_MAX_FUNC_NAME_LEN = 30


def _pad_call_name(func_name: str, width: int) -> str:
    """``NAME`` + ``=`` padding + ``FT``, at exactly ``width`` + 2 characters."""
    if len(func_name) > width:
        raise ValueError(
            f"function module name {func_name!r} is {len(func_name)} characters; "
            f"ABAP allows at most {_MAX_FUNC_NAME_LEN} and this field pads to {width}"
        )
    return func_name + "=" * (width - len(func_name)) + "FT"


def _flag(name: str, value: object) -> bool:
    """A yes/no connection parameter as a bool.

    ``True``/``False``, ``1``/``0`` and the NW RFC SDK's string forms ``"1"``/``"0"``
    (what pyrfc callers pass) are accepted. Anything else is refused: a truthiness
    test would read ``"0"`` or ``"false"`` as *on*, which for ``snc_sso`` silently
    drops the password and logs on with the SNC identity instead (issue #64).
    """
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    if isinstance(value, str) and value.strip() in ("0", "1"):
        return value.strip() == "1"
    raise TypeError(
        f"{name} must be True or False (or '1'/'0' as in the NW RFC SDK), "
        f"not a {type(value).__name__} with another value"
    )


def _validate_sysnr(sysnr: str | int) -> int:
    """Return the system number as an int, or explain why it is not one.

    A system number is two digits: SAP's port table derives sapdp<NN>, sapgw<NN>
    and the rest from it, all with two-digit fields. Anything outside 0-99 breaks
    in two places at once — the gateway port becomes something that is not a
    gateway, and the eight-byte service field in the GW connect frame overflows,
    resizing the frame. Neither reports itself: the frame simply stops being
    parseable by the peer.
    """
    try:
        value = int(sysnr)
    except (TypeError, ValueError):
        raise ValueError(
            f"system number {sysnr!r} is not a number; it is the two-digit instance "
            f"number, e.g. 0 or '00'"
        ) from None
    if not 0 <= value <= 99:
        raise ValueError(
            f"system number {value} is outside 0-99. SAP derives sapdp<NN>/sapgw<NN> "
            f"from it with two-digit fields, so a larger value produces both a "
            f"non-gateway port and a malformed connect frame."
        )
    return value


def _kernel_rel(session: Session) -> str | None:
    """The partner's kernel release from the logon reply, if the session has one."""
    attrs = session.attributes
    return attrs.kernel_rel if attrs is not None else None


@dataclass(frozen=True)
class CallStats:
    """What one RFC call cost, measured by this client.

    ``duration_s`` and the byte counts are measured locally: our clock, our socket.
    ``server_duration_s`` is the server's own figure, read from tag 0x0667 of the
    response, and it is the one number that separates server time from network
    time. A call taking 3 s of wall clock is a different problem depending on
    whether the server spent 2.99 s of that (the ABAP is slow) or 40 ms (the
    network, the gateway, or a queue is).

    ``server_duration_s`` is ``None`` whenever the field was not in the response,
    and that is deliberately distinct from ``0.0``. No release rule requiring the
    tag has been established, so absence means unknown; recording it as zero would
    put a fabricated number into a metrics series where it would read as an
    impossibly fast call rather than as missing data. It is also ``None`` on a
    failed call that never got a parseable response.

    Source for the 0x0667 reading: behavioural probe against A4H kernel 793 --
    see :func:`saprfclib.invoke.extract_server_duration` and
    docs/protocol/framing.md.
    """

    func_name: str
    duration_s: float
    request_bytes: int
    response_bytes: int
    failed: bool = False
    server_duration_s: float | None = None


class ConnectionMetrics:
    """Running totals for one connection, for exporting to a metrics system.

    Deliberately not a global registry: a connection is owned by one thread or
    task at a time (the pool is the concurrency boundary), so these need no
    locking, and a caller aggregating across a pool can sum them itself.

    Latency is kept as a total plus a count rather than a list of samples: an
    unbounded sample list on a long-running connection is a slow memory leak, and
    a mean plus a max is what a dashboard actually plots.
    """

    __slots__ = (
        "calls",
        "failures",
        "total_duration_s",
        "max_duration_s",
        "request_bytes",
        "response_bytes",
        "total_server_duration_s",
        "server_timed_calls",
        "last",
    )

    def __init__(self) -> None:
        self.calls = 0
        self.failures = 0
        self.total_duration_s = 0.0
        self.max_duration_s = 0.0
        self.request_bytes = 0
        self.response_bytes = 0
        # Server-reported time, and the count of calls that actually reported it.
        # Kept separate because the mean must divide by the calls that carried a
        # measurement, not by every call -- averaging over calls whose field was
        # absent would silently understate server time by whatever share of the
        # traffic omits the tag.
        self.total_server_duration_s = 0.0
        self.server_timed_calls = 0
        self.last: CallStats | None = None

    def record(self, stats: CallStats) -> None:
        self.calls += 1
        if stats.failed:
            self.failures += 1
        self.total_duration_s += stats.duration_s
        self.max_duration_s = max(self.max_duration_s, stats.duration_s)
        self.request_bytes += stats.request_bytes
        self.response_bytes += stats.response_bytes
        if stats.server_duration_s is not None:
            self.total_server_duration_s += stats.server_duration_s
            self.server_timed_calls += 1
        self.last = stats

    @property
    def mean_duration_s(self) -> float:
        """Mean call latency, or 0.0 before any call has been made."""
        return self.total_duration_s / self.calls if self.calls else 0.0

    @property
    def mean_server_duration_s(self) -> float:
        """Mean server-side time over the calls that reported one, else 0.0.

        Divides by ``server_timed_calls``, not by ``calls``. A response without
        tag 0x0667 carries no measurement, and folding it in as zero would
        understate server time by whatever share of the traffic omits the field.
        """
        return (
            self.total_server_duration_s / self.server_timed_calls
            if self.server_timed_calls
            else 0.0
        )

    @property
    def server_time_fraction(self) -> float:
        """Share of wall-clock time the server accounts for, over timed calls.

        The number this whole field exists for. Near 1.0 means latency is the
        ABAP; near 0.0 means it is the network, the gateway, or a queue. 0.0 when
        nothing reported a server time, which is why ``server_timed_calls``
        is exposed alongside it -- an unqualified 0.0 would otherwise read as
        "the server is instant" rather than "nothing was measured".
        """
        if not self.server_timed_calls or self.total_duration_s <= 0.0:
            return 0.0
        return self.total_server_duration_s / self.total_duration_s

    def as_dict(self) -> dict[str, float | int]:
        """A flat mapping, shaped for a metrics exporter."""
        return {
            "calls": self.calls,
            "failures": self.failures,
            "total_duration_s": self.total_duration_s,
            "mean_duration_s": self.mean_duration_s,
            "max_duration_s": self.max_duration_s,
            "request_bytes": self.request_bytes,
            "response_bytes": self.response_bytes,
            "total_server_duration_s": self.total_server_duration_s,
            "mean_server_duration_s": self.mean_server_duration_s,
            "server_timed_calls": self.server_timed_calls,
            "server_time_fraction": self.server_time_fraction,
        }

    def __repr__(self) -> str:
        return (
            f"ConnectionMetrics(calls={self.calls}, failures={self.failures}, "
            f"mean={self.mean_duration_s * 1000:.1f}ms, "
            f"max={self.max_duration_s * 1000:.1f}ms)"
        )


# A response too large for one gateway frame arrives as several. The cap is a
# guard, not a protocol fact: the observed case used two frames, and no rule
# limiting the count has been established. It exists so a peer that never sends
# a terminator cannot hold a caller forever.
_MAX_RESPONSE_FRAMES = 256


def _frame_reports_itself_final(raw: bytes) -> bool | None:
    """Does this frame's GW header say it completes the response?

    Bytes 60-63, BE uint32: 1 on the frame that ends a response, 0 on one that
    continues. Confirmed across a 22-frame reply on A4H kernel 793 -- twenty-one
    continuing frames all read 0, the last read 1 -- and again on a separate
    two-frame capture.

    Returns None when the frame carries no GW header to ask, which is the case
    for raw-TLV transports and offline doubles. A caller must treat None as "no
    opinion" rather than as either answer.

    This is deliberately NOT what drives reassembly. The same field reads 0 on
    signon_incomplete_752_response.bin and cpic_logon_error_response.bin, which
    are complete terminal replies with nothing following, so a loop keyed on it
    would wait forever on a refused logon. It is useful in the other direction:
    a frame that claims to be final while the stream is still short is a genuine
    inconsistency, and reading on would consume the next call's reply.
    """
    if len(raw) >= 64 and raw[:1] == b"\x06":
        return bool(struct.unpack_from(">I", raw, 60)[0] == 1)
    return None


def _join_response_frames(read_frame: Callable[[], bytes], func_name: str) -> bytes:
    """Read frames until the TLV stream terminates, and return the joined body.

    Reassembly is driven by the stream's own 0xFFFF terminator rather than by a
    header flag. Two header fields looked like "more follows" markers -- bytes
    17-20 and bytes 60-63 -- and both are wrong: they are the same signal, and
    both also fire on complete terminal replies (a refused logon, an incomplete
    signon), so a loop trusting either would wait forever on a failed logon for a
    frame that is never coming. See invoke.tlv_stream_status.

    Only a buffer that parsed at least one record and then ran off the end reads
    more. A body that is not a TLV stream at all -- a CPIC-layer refusal is
    EBCDIC, so its first record claims 50629 bytes inside a 97-byte frame --
    is handed straight to the parser, which reports it properly instead of
    blocking on a continuation that does not exist.
    """
    raw = read_frame()
    tlv = _strip_gw_header(raw)
    frames = 1
    while tlv_stream_status(tlv) == "truncated":
        if _frame_reports_itself_final(raw) is True:
            # The server says this frame ends the response and the stream says
            # it does not. Reading on would consume the next call's reply, so
            # the mismatch is reported here instead of becoming a swap later.
            raise ValueError(
                f"{func_name}: frame {frames} reports itself as the last of the "
                f"response, but the TLV stream is still short at {len(tlv)} bytes"
            )
        if frames >= _MAX_RESPONSE_FRAMES:
            raise ValueError(
                f"{func_name}: response still incomplete after {frames} frames "
                f"({len(tlv)} bytes); refusing to read further"
            )
        raw = read_frame()
        part = _strip_gw_header(raw)
        if not part:
            # An 80-byte frame is a bare GW header with no TLV payload. It adds
            # nothing, so continuing would spin to the cap rather than make
            # progress; stop and let the parser report what is actually missing.
            raise ValueError(
                f"{func_name}: response truncated after {frames} frame(s) and the "
                f"next frame carried no payload"
            )
        tlv += part
        frames += 1
    return tlv


async def _join_response_frames_async(
    read_frame: Callable[[], Awaitable[bytes]], func_name: str
) -> bytes:
    """Async twin of :func:`_join_response_frames`; same rule, same reasoning."""
    raw = await read_frame()
    tlv = _strip_gw_header(raw)
    frames = 1
    while tlv_stream_status(tlv) == "truncated":
        if _frame_reports_itself_final(raw) is True:
            raise ValueError(
                f"{func_name}: frame {frames} reports itself as the last of the "
                f"response, but the TLV stream is still short at {len(tlv)} bytes"
            )
        if frames >= _MAX_RESPONSE_FRAMES:
            raise ValueError(
                f"{func_name}: response still incomplete after {frames} frames "
                f"({len(tlv)} bytes); refusing to read further"
            )
        raw = await read_frame()
        part = _strip_gw_header(raw)
        if not part:
            raise ValueError(
                f"{func_name}: response truncated after {frames} frame(s) and the "
                f"next frame carried no payload"
            )
        tlv += part
        frames += 1
    return tlv


def _rollback_quietly(session: Session, rollback: Callable[[], Any]) -> None:
    """Roll back after a failed transaction block, without hiding the block's error."""
    if session.state is SessionState.BROKEN:
        return
    try:
        rollback()
    except Exception as exc:  # noqa: BLE001 - the original error wins
        _logger.warning(
            "transaction: rollback after a failed block also failed (%s)", type(exc).__name__
        )


def _raise_for_bapi_return(func_name: str, ret: Any) -> None:
    """Raise if a BAPIRET2 ``RETURN`` reports an error (TYPE ``E`` or ``A``).

    ``BAPI_TRANSACTION_COMMIT`` reports a failed commit through ``RETURN`` rather
    than an RFC exception; an empty TYPE is success (live call, kernel 793).
    """
    if not isinstance(ret, dict) or str(ret.get("TYPE", "")).strip() not in ("E", "A"):
        return

    def text(key: str) -> str | None:
        return str(ret.get(key, "")).strip() or None

    raise AbapApplicationError(
        key=func_name,
        msg_class=text("ID"),
        msg_type=text("TYPE"),
        msg_number=text("NUMBER"),
        msg_v1=text("MESSAGE_V1"),
        msg_v2=text("MESSAGE_V2"),
        msg_v3=text("MESSAGE_V3"),
        msg_v4=text("MESSAGE_V4"),
        message=text("MESSAGE"),
    )


@contextlib.contextmanager
def _retire_on_lost_connection(session: Session, func_name: str) -> Iterator[None]:
    """Retire the session when the metadata lookup for a call loses the connection.

    Wraps the interface and layout lookups that run before a call is sent. A lost
    connection there (a WebSocket close, a closed socket) leaves nothing to call
    on: the session is marked BROKEN, so the next call is refused with this cause
    instead of being sent into the closed session (#135). An ABAP refusal of a
    lookup is an answer, not a lost connection, and passes through untouched.
    """
    try:
        yield
    except (CommunicationError, WebSocketError, OSError, EOFError) as exc:
        session.mark_broken(f"{func_name}: {exc}")
        exc.add_note(f"saprfclib: while looking up the interface of {func_name}")
        raise


@contextlib.contextmanager
def _fail_closed(session: Session, func_name: str) -> Iterator[None]:
    """Retire the session if a reply could not be read to its end.

    Wraps the send-and-read-reply half of a call, not the whole of it. Inside this
    block the request is already on the wire, so any failure other than a clean
    parse leaves the socket holding an unknown number of unread bytes.

    The failed call is not the problem -- it raises, so the caller sees it. The
    next call on the same connection is: it would read whatever remains of the
    previous reply and hand back an answer belonging to different arguments, with
    nothing to indicate the swap. Marking the session BROKEN turns that silent
    mismatch into a refusal that names the original cause.

    ABAP-level failures are deliberately let through untouched. An application
    error or a system failure means the response frame parsed correctly and the
    server is reporting a business or runtime outcome; the stream is intact and
    the connection stays usable. Retiring on those would mean a pooled application
    reconnecting on every ABAP short dump.
    """
    try:
        yield
    except (AbapApplicationError, AbapSystemFailure):
        raise
    except (OSError, EOFError) as exc:
        # asyncio.IncompleteReadError subclasses EOFError and TimeoutError
        # subclasses OSError, so the async paths are covered by these two.
        session.mark_broken(f"{func_name}: {exc}")
        raise CommunicationError(str(exc), original_exception=exc) from exc
    except Exception as exc:
        session.mark_broken(f"{func_name}: {type(exc).__name__}: {exc}")
        raise


def _drop_stale_layouts(conn: Any) -> None:
    """Empty the connection's DDIC layout cache if its metadata cache was invalidated.

    The layouts are cached per connection while a descriptor is fetched (META-04),
    so ``invalidate_metadata()`` on a pool cannot reach them directly: other
    threads own those connections. It bumps the shared cache's generation instead,
    and each connection drops its layouts here, the next time it fetches (#80).
    """
    generation = conn._cache.generation
    if getattr(conn, "_layout_generation", 0) != generation:
        conn._struct_desc_cache.clear()
        conn._layout_generation = generation


class Connection:
    """Sync RFC Connection facade binding a Transport to a Session (TRANS-04/05/06).

    Construct with a Transport, then drive the handshake via ``_handshake`` (the
    public ``connect`` factory does this for you). Once READY, ``ping`` /
    ``get_connection_attributes`` are available; ``close`` is safe in any state.
    """

    def __init__(
        self,
        transport: Transport,
        *,
        strict_params: bool = False,
        allow_restricted_logon: bool = False,
        call_limits: CallLimits | None = None,
        basxml: bool = True,
        serialization: Literal["classic", "columns", "columns-zlib"] = "classic",
        metadata_cache: MetadataCache | None = None,
        metadata_cache_key: str | None = None,
    ) -> None:
        self._transport = transport
        # Unknown-parameter policy (issue #24). Default False mirrors what callers
        # porting from pyrfc expect; set True to have call() reject an argument the
        # function interface does not declare.
        self._strict_params = strict_params
        # Call a module marked for basXML in basXML, as the reference client does
        # (basxml.py); False keeps every call on the classic records.
        self._basxml = basxml
        # "columns": offer the column-wise serialization in the logon (columns.py).
        self._serialization = _check_serialization(serialization)
        self._allow_restricted_logon = allow_restricted_logon
        # Caller-side bounds on what one call may send (#86); None means unbounded.
        self._call_limits = call_limits
        self._dropped_params_seen: set[tuple[str, tuple[str, ...]]] = set()
        self._session = Session(allow_restricted_logon=allow_restricted_logon)
        self._lock = threading.Lock()
        # A descriptor describes the system, not this socket, so the cache can be
        # shared: a pool passes one in and its connections stop each paying for
        # the same interfaces. Falls back to a private cache when none is given.
        self._cache = metadata_cache if metadata_cache is not None else MetadataCache()
        # Used in place of sys_id when the system sends none. A pool supplies one
        # shared value, since its connections were opened from identical
        # parameters and therefore reach the same system by construction.
        self._anon_cache_key: str | None = metadata_cache_key
        self._metrics = ConnectionMetrics()
        self._struct_desc_cache: dict[str, TypeDesc] = {}  # tabname → TypeDesc (META-04)
        self._line_types_pending: set[str] = set()  # table types being resolved
        self._snc_mode: bool = False
        self._snc_sso: bool = False
        # 16 bytes proposed by this client in the LOGON's 0x0514 and echoed in the
        # reply, so a caller can correlate the session.
        self._ws_session_token: bytes = b""
        # Server-reported duration of the most recent call (tag 0x0667, seconds).
        # The async core has its own; this one serves the wRFC and SNC paths,
        # which do not delegate.
        self._last_server_duration_s: float | None = None
        self._ws_auth: dict[str, Any] | None = None  # stored by _ws_begin for deferred LOGON
        # Async delegation (set by connect() for classic TCP paths, D-07).
        # None for SNC/wRFC paths which keep the existing sync transport code unchanged.
        self._async_conn: AsyncConnection | None = None
        self._loop_thread: _LoopThread | None = None

    @classmethod
    def _from_async(
        cls,
        async_conn: AsyncConnection,
        loop_thread: _LoopThread,
    ) -> Connection:
        """Create a Connection in async-delegation mode for the classic TCP path (D-07).

        The resulting Connection holds an AsyncConnection + _LoopThread and delegates
        every public method (call/ping/close/get_connection_attributes/sys_id) to the
        async core.  SNC/wRFC paths are NOT affected — they use the regular __init__.
        """
        inst = object.__new__(cls)
        inst._transport = async_conn._transport  # type: ignore[assignment]
        inst._session = async_conn._session
        inst._lock = threading.Lock()
        inst._cache = async_conn._cache
        inst._struct_desc_cache = async_conn._struct_desc_cache
        inst._line_types_pending = getattr(async_conn, "_line_types_pending", set())
        inst._snc_mode = False
        inst._snc_sso = False
        inst._ws_auth = None
        inst._async_conn = async_conn
        inst._loop_thread = loop_thread
        inst._strict_params = async_conn._strict_params
        inst._basxml = getattr(async_conn, "_basxml", True)
        inst._serialization = getattr(async_conn, "_serialization", "classic")
        inst._allow_restricted_logon = async_conn._allow_restricted_logon
        inst._call_limits = getattr(async_conn, "_call_limits", None)
        inst._dropped_params_seen = async_conn._dropped_params_seen
        return inst

    # ------------------------------------------------------------------ #
    # Handshake
    # ------------------------------------------------------------------ #
    def _ws_begin(
        self,
        *,
        client: str,
        user: str,
        passwd: str,
        lang: str = _DEFAULT_LANG,
        sysnr: str = "00",
    ) -> None:
        """Store wRFC auth params and advance to WS_PENDING; no LOGON frame sent.

        The RFC LOGON is deferred to the first call() (Track 2 lazy-LOGON design).
        _call_bootstrap() sends the combined LOGON+RFC_GET_FUNCTION_INTERFACE frame
        when the session is still WS_PENDING.  Never logs credentials (T-07-CRED).
        """
        try:
            peer = self._transport._sock.getpeername()
            local = self._transport._sock.getsockname()
            local_ip = local[0]
            local_port = local[1]
            server_host = peer[0]
            server_port = peer[1]
        except Exception:
            local_ip = "127.0.0.1"
            local_port = 0
            server_host = "127.0.0.1"
            server_port = 443

        self._ws_auth = {
            "user": user,
            "passwd": passwd,
            "client": client,
            "lang": lang,
            "local_ip": local_ip,
            "local_port": local_port,
            "server_host": server_host,
            "server_port": server_port,
            "sysnr": sysnr,
        }
        self._session.begin_ws_session()

    def _ws_handshake(
        self,
        *,
        client: str,
        user: str,
        passwd: str,
        lang: str = _DEFAULT_LANG,
        sysnr: str = "00",
    ) -> None:
        """Deferred wRFC LOGON setup: store auth, advance to WS_PENDING, wait for first call.

        wRFC connect defers the RFC LOGON to the first call(): the LOGON frame names
        the function to run in 0x0102, so there is nothing to send until a caller
        says which function that is. The frame carries no separate call body -- see
        _build_ws_logon_message for the shape and the evidence behind it.

        Never logs credentials (T-07-CRED).
        """
        try:
            peer = self._transport._sock.getpeername()
            local = self._transport._sock.getsockname()
            local_ip = local[0]
            local_port = local[1]
            server_host = peer[0]
            server_port = peer[1]
        except Exception:
            local_ip = "127.0.0.1"
            local_port = 0
            server_host = "127.0.0.1"
            server_port = 443

        # Store auth so _call_bootstrap (WS_PENDING / Track 2 path) can build the LOGON.
        self._ws_auth = {
            "user": user,
            "passwd": passwd,
            "client": client,
            "lang": lang,
            "local_ip": local_ip,
            "local_port": local_port,
            "server_host": server_host,
            "server_port": server_port,
            "sysnr": sysnr,
        }
        # DISCONNECTED → WS_PENDING; the LOGON frame is deferred to the first call().
        self._session.begin_ws_session()

    def _handshake(
        self,
        *,
        client: str,
        user: str | None,
        passwd: str | None,
        ashost: str = "0.0.0.0",
        sysnr: int = 0,
        lang: str = _DEFAULT_LANG,
        gwhost: str | None = None,
        mysapsso2: str | None = None,
    ) -> None:
        """Drive the NI/GW/logon handshake to READY (or raise on failure).

        ``gwhost`` is the gateway host written into the GW frames; it defaults to
        ``ashost``. They differ only when the TCP destination is not the name the
        gateway resolves — e.g. a virtual host reached through a SOCKS5 proxy /
        Cloud Connector (issue #51).

        The Session emits the NI-version request; for GW-connect, GW-info,
        GW-done, and logon legs the facade supplies the request bytes (the pure
        state machine does not own credential/handle framing). We loop, feeding
        each server frame and sending the facade-supplied frames, until READY.
        """
        gwhost = gwhost or ashost
        # wRFC path: bypass NI/GW entirely; use RFC app-layer TLVs over WebSocket.
        try:
            from saprfclib.ws import WsTransport

            if isinstance(self._transport, WsTransport):
                if user is None or passwd is None:
                    # wRFC authenticates over HTTP on the WebSocket upgrade, so an
                    # anonymous attempt has nowhere to go — the credentials are not
                    # carried in the RFC logon frame at all.
                    raise ValueError(
                        "WebSocket RFC requires a user and password: the credentials "
                        "are sent on the HTTP upgrade, so there is no anonymous form "
                        "of this connection"
                    )
                self._ws_handshake(
                    client=client,
                    user=user,
                    passwd=passwd,
                    lang=lang,
                    sysnr=f"{sysnr:02d}",
                )
                return
        except ImportError:
            pass

        try:
            local_ip: str = self._transport._sock.getsockname()[0]
        except AttributeError:
            # SncTransport has no _sock directly — proxy through inner.
            try:
                local_ip = self._transport._inner._sock.getsockname()[0]  # type: ignore[attr-defined]
            except Exception:
                local_ip = "127.0.0.1"
        except Exception:
            local_ip = "127.0.0.1"

        if self._session.state is SessionState.DISCONNECTED:
            # Standard path: begin NI exchange; loop below receives NI response.
            self._transport.send_message(self._session.start(local_ip=local_ip))
        elif self._session.state is SessionState.NI_VERSIONED:
            # SNC path: NI exchange already completed on the plain inner channel;
            # GW connect is the first frame needed (still plain — SNC activates
            # after GW_DONE; see activate_snc() call in the loop below).
            for req in self._build_leg_requests(
                SessionState.CONNECTED,
                client=client,
                user=user,
                passwd=passwd,
                gwhost=gwhost,
                sysnr=sysnr,
                local_ip=local_ip,
                lang=lang,
                mysapsso2=mysapsso2,
            ):
                self._transport.send_message(req)

        while self._session.state is not SessionState.READY:
            resp = self._transport.recv_message()
            prev_state = self._session.state
            out = self._session.feed(resp)
            if out:
                self._transport.send_message(out)
            else:
                # SNC: after GW_DONE server response (prev=GW_CONNECTED) run
                # the GSS handshake so the RFC logon goes over the encrypted
                # channel. Wire-capture confirmed: GW_INFO+GW_DONE go plain;
                # SNC FR_INIT/FR_ACCEPT happen inside 0x06CB GW frames AFTER
                # GW_DONE (not between GW_CONNECT and GW_INFO, as first assumed).
                if prev_state is SessionState.GW_CONNECTED:
                    if hasattr(self._transport, "activate_snc"):
                        self._transport.activate_snc(self._session.handle, self._session.conn_idx)
                for req in self._build_leg_requests(
                    prev_state,
                    client=client,
                    user=user,
                    passwd=passwd,
                    gwhost=gwhost,
                    sysnr=sysnr,
                    local_ip=local_ip,
                    lang=lang,
                    mysapsso2=mysapsso2,
                ):
                    self._transport.send_message(req)

    def _build_leg_requests(
        self,
        prev_state: SessionState,
        *,
        client: str,
        user: str | None,
        passwd: str | None,
        gwhost: str,
        sysnr: int,
        local_ip: str,
        lang: str = _DEFAULT_LANG,
        mysapsso2: str | None = None,
    ) -> list[bytes]:
        """Return the facade-owned frame(s) for the leg just advanced past.

        NI_VERSIONED → GW_CONNECTED: sends GW_INFO then GW_DONE_CLIENT as two
        separate frames (GW_INFO has no server response, so both are sent in the
        same iteration before the next recv).
        """
        handle = self._session.handle or b"00000000"
        match prev_state:
            case SessionState.CONNECTED:
                return [self._build_gw_connect_request(gwhost, sysnr, snc=self._snc_mode)]
            case SessionState.NI_VERSIONED:
                return [
                    self._build_gw_info(
                        handle, gwhost, snc=self._snc_mode, conn_idx=self._session.conn_idx
                    ),
                    self._build_gw_done_client(
                        handle, snc=self._snc_mode, conn_idx=self._session.conn_idx
                    ),
                ]
            case SessionState.GW_CONNECTED:
                self._session.logon_token = os.urandom(16)
                self._session.logon_language = lang
                tlv = self._build_logon_request(
                    client=client,
                    user=user,
                    passwd=passwd,
                    local_ip=local_ip,
                    lang=lang,
                    snc_password_logon=self._snc_mode and not self._snc_sso,
                    session_token=self._session.logon_token,
                    serialization_format=(_SERIALIZATION_OFFER.get(self._serialization)),
                    mysapsso2=mysapsso2,
                )
                if self._snc_mode:
                    # SNC: encrypt only the RFC application data (COM_HEAD + TLV).
                    # Outer GW-SNC header (80B) is added by SncTransport._build_gw_snc_frame.
                    # The protected data is COM_HEAD + TLV, no GW header (behavioural: A4H
                    # accepts exactly this in every live SNC logon).
                    return [_COM_HEAD + tlv]
                return [self._build_logon_frame(handle, tlv, conn_idx=self._session.conn_idx)]
            case _:
                return []

    # ------------------------------------------------------------------ #
    # GW frame builders (facade-owned; Session does not synthesize these)
    # ------------------------------------------------------------------ #

    @staticmethod
    def _build_gw_connect_request(gwhost: str, sysnr: int, *, snc: bool = False) -> bytes:
        """Build the 453-byte GW_CONNECT_REQUEST payload (PKT 8 capture).

        ``gwhost`` is the gateway/application-server host written into the frame —
        the name the *gateway* resolves, which for a direct connection is the same
        as ``ashost`` but through a proxy/Cloud Connector is the internal host, not
        the virtual host used for the TCP tunnel (issue #51 live capture: a virtual
        ``ashost`` here makes the gateway answer ``hostname '…' unknown``).

        Fields (live capture, golden fixture framing/server_registration_request.bin):
          [0:2]   type = 0x0601
          [2:4]   version = 0x0200
          [4:8]   flags = 0xFFFF0000  [4:6]=0xffff, [6:8]=0 (memset)
          [10]    0x01 plain / 0x21 SNC (bit 0x20 marks SNC; behavioural: every live
                  SNC connection is opened with it)
          [16]    0xC0
          [21]    0x04  (a standard client; the registration ACK comes back 0x06)
          [22]    0x00
          [40:48] "        "  no handle outbound — the gateway assigns one
          [48:56] "NWRFC   "  remote partner LU name, 8 bytes, net/ASCII
          [73]    0x01
          [76:78] 0x0000
          [78:80] 0xffff  (the ACK flips this to 0x0004)

        Every fixed byte above is read off the committed capture
        tests/golden/framing/server_registration_request.bin.
        Remaining bytes: wire-captured from PKT 8 (golden fixture validated).
        """
        payload = bytearray(453)
        struct.pack_into(">H", payload, 0, _GW_TYPE_CONNECT)
        struct.pack_into(">H", payload, 2, _GW_VERSION)
        struct.pack_into(">I", payload, 4, _GW_FLAGS)
        payload[8:28] = (
            b"\x00\x00\x01\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x04\x00\x00\x00\x00\x01\x75"
        )
        if snc:
            payload[10] |= 0x20  # bit 0x20 = SNC capability
        payload[28:36] = b"\x00\x00\x05\x00\x00\x00\x00\x00"
        payload[40:48] = b"        "  # no handle in outbound request
        payload[48:56] = b"NWRFC   "  # remote LU name = RFC gateway partner
        payload[56:64] = gwhost[:8].ljust(8).encode("ascii")  # IP prefix
        # Two-digit field: "sapdp" + NN + one space is exactly 8 bytes. A value
        # above 99 used to make it 9 and grow the whole frame by a byte.
        payload[64:72] = f"sapdp{_validate_sysnr(sysnr):02d} ".encode("ascii")
        payload[72:80] = (
            b"\x49\x01\x00\x00\x00\x00\xff\xff"  # [73]=1, [76:78]=0, [78:80]=0xffff (confirmed)
        )
        payload[80:85] = b"NWRFC"
        payload[85:112] = b" " * 27
        payload[112:114] = b"\x01\x01"
        payload[114:118] = b"CPIC"
        # CPIC session ID (32-byte ASCII hex, session-specific)
        payload[122:154] = os.urandom(16).hex().upper().encode("ascii")
        payload[156:172] = b"\x00\x01\xff\xff\xff\xfe\xff\xff\xff\xfe\x02\x00\x00\x00\x00\x00"
        # Server IP null-terminated at payload[185]
        ip_b = gwhost.encode("ascii") + b"\x00"
        payload[185 : 185 + min(len(ip_b), 16)] = ip_b[:16]
        # Client hostname null-terminated at payload[329]
        try:
            hn = _socket_module.gethostname().encode("ascii", "replace") + b"\x00"
        except Exception:
            hn = b"saprfclib\x00"
        payload[329 : 329 + min(len(hn), 16)] = hn[:16]
        # Service null-terminated at payload[389]
        svc = f"sapdp{sysnr:02d}\x00".encode("ascii")
        payload[389 : 389 + min(len(svc), 8)] = svc[:8]
        return bytes(payload)

    @staticmethod
    def _build_gw_info(
        handle: bytes, gwhost: str, *, snc: bool = False, conn_idx: int | None = None
    ) -> bytes:
        """Build the 224-byte GW_INFO payload (PKT 10 capture; no server response).

        ``gwhost`` is the gateway host written into the frame (see
        :meth:`_build_gw_connect_request`). The gateway resolves this field — issue
        #51 live capture shows a virtual ``ashost`` here is rejected with
        ``hostname '…' unknown`` and the conversation is then torn down.

        Fields (live capture, golden fixture handshake/gw_info_proxy.bin, 224 bytes):
          [0:2]   type = 0x060F
          [4:8]   flags = 0xFFFF0000  ([4:6] = 0xffff, [6:8] = 0x0000)
          [27]    0x90
          [30]    0x04
          [40:48] handle  the 8-byte ASCII handle the gateway assigned
          [76:78] 0xFFFF
          [78:80] the connection index from the gateway's CONNECT reply
        payload[8:12], [24:28], [28:32]: wire-captured from PKT 10 golden fixture.
        ``snc=True`` selects _GW_CLIENT_TAIL_SNC (live pyrfc SNC capture D-24).
        """
        payload = bytearray(224)
        struct.pack_into(">H", payload, 0, _GW_TYPE_INFO)
        struct.pack_into(">H", payload, 2, _GW_VERSION)
        struct.pack_into(">I", payload, 4, _GW_FLAGS)
        payload[8:12] = b"\x00\x00\x01\x00"
        payload[24:28] = b"\x00\x00\x00\x90"  # [27]=0x90 confirmed (confirmed)
        payload[28:32] = b"\x00\x00\x04\x00"  # [30]=4 confirmed (confirmed)
        payload[40:48] = handle
        payload[48:56] = gwhost[:8].ljust(8).encode("ascii")
        struct.pack_into(">I", payload, 56, len(gwhost))
        struct.pack_into(">I", payload, 76, _client_tail(conn_idx, snc=snc))
        # Server IP padded with spaces to 112 bytes at payload[80]
        ip_b = gwhost.encode("ascii")
        padded = ip_b + b" " * (112 - len(ip_b))
        payload[80:192] = padded[:112]
        return bytes(payload)

    @staticmethod
    def _build_gw_done_client(
        handle: bytes, *, snc: bool = False, conn_idx: int | None = None
    ) -> bytes:
        """Build the 80-byte GW_DONE_CLIENT payload (golden fixture + confirmed).

        Fields (live capture, golden fixture handshake/gw_done_client.bin, 80 bytes;
        gw_done_server.bin for the gateway's reply):
          [0:2]   type = 0x0605
          [4:8]   flags = 0xFFFF0000  ([4:6] = 0xffff, [6:8] = 0x0000)
          [30]    0x01
          [40:48] handle  the 8-byte ASCII handle the gateway assigned
          [76:78] 0xFFFF
          [78:80] the connection index from the gateway's CONNECT reply
        ``snc=True`` selects _GW_CLIENT_TAIL_SNC (live pyrfc SNC capture D-24).
        """
        payload = bytearray(80)
        struct.pack_into(">H", payload, 0, _GW_TYPE_DONE)
        struct.pack_into(">H", payload, 2, _GW_VERSION)
        struct.pack_into(">I", payload, 4, _GW_FLAGS)
        payload[28:32] = b"\x00\x00\x01\x00"  # [30]=1 confirmed
        payload[40:48] = handle
        struct.pack_into(">I", payload, 76, _client_tail(conn_idx, snc=snc))
        return bytes(payload)

    @staticmethod
    def _build_logon_frame(
        handle: bytes, tlv_body: bytes, *, snc: bool = False, conn_idx: int | None = None
    ) -> bytes:
        """Wrap TLV body in the RFC logon frame: GW header (76B) + RFC marker + COM_HEAD + TLV.

        Byte layout from stfc_connection.pcapng PKT 14 hex dump:
          [0:4]   0x06CB 0x0200    type + version (all GW builders set [0]=6, [1]=type_lsb)
          [4:8]   0xFFFF0000       flags ([4:6]=0xffff hardcoded, [6:8]=0 from memset)
          [24:28] 0x00000008       APPC header version (must be 8 for NW 7.x) — _GW_HDR_APPC_VER
          [28:32] 0x0000050C       CPIC max message length = 1292 — _GW_HDR_MAX_LEN
          [40:48] handle           8-byte ASCII GW handle
          [76:80] RFC_MARKER       FF FF 00 04 (plain) / FF FF 00 09 (SNC)
          [80:92] COM_HEAD         EBCDIC "RFC000000000"
          [92:]   TLV body
        """
        gw = bytearray(76)
        struct.pack_into(">H", gw, 0, _GW_TYPE_RFC)
        struct.pack_into(">H", gw, 2, _GW_VERSION)
        struct.pack_into(">I", gw, 4, _GW_FLAGS)
        struct.pack_into(">I", gw, 24, _GW_HDR_APPC_VER)
        struct.pack_into(">I", gw, 28, _GW_HDR_MAX_LEN)
        gw[40:48] = handle
        marker = struct.pack(">I", _client_tail(conn_idx, snc=snc))
        return bytes(gw) + marker + _COM_HEAD + tlv_body

    @staticmethod
    def _build_invoke_frame(
        handle: bytes, tlv_body: bytes, *, conn_idx: int | None = None
    ) -> bytes:
        """Wrap TLV body in an RFC invoke frame: GW header (76B) + RFC marker + TLV.

        Invoke frames omit COM_HEAD (present only in the logon frame). Shown by
        comparing stfc_connection_request.bin golden (client invoke request) against
        _build_logon_frame: the invoke frame has no EBCDIC COM_HEAD between the RFC
        marker and the TLV body.

        Wire layout (wire-captured from stfc_connection_request.bin):
          [0:4]   0x06CB 0x0200    type + version (same as logon frame)
          [4:8]   0xFFFF0000       flags
          [24:28] 0x00000008       APPC header version (must be 8 for NW 7.x)
          [28:32] 0x0000050C       CPIC max message length = 1292 (NW 7.x)
          [40:48] handle           8-byte ASCII GW handle
          [76:80] RFC_MARKER       FF FF 00 04
          [80:]   TLV body         (NO COM_HEAD — invoke frames only)

        Omitting GW[24:32] causes immediate 80B 0x06CE rejection from the server
        ("client with wrong appc header version rejected").

        Footer: every invoke frame ends with an 8-byte trailer inside the NI frame:
          [0:4] uint32 BE len(tlv_body) | [4:6] 0x0000 | [6:8] 0x8500
        Wire-verified in all nine request fixtures; absent from server responses
        (responses carry a 0x0667 timing double instead). The length is 32-bit: a
        uint16 fits every capture only because every captured body is small, and
        overflows for bodies above 64 KB. See _INVOKE_FOOTER_MAGIC.
        """
        gw = bytearray(76)
        struct.pack_into(">H", gw, 0, _GW_TYPE_RFC)
        struct.pack_into(">H", gw, 2, _GW_VERSION)
        struct.pack_into(">I", gw, 4, _GW_FLAGS)
        struct.pack_into(">I", gw, 24, _GW_HDR_APPC_VER)
        struct.pack_into(">I", gw, 28, _GW_HDR_MAX_LEN)
        gw[40:48] = handle
        footer = struct.pack(">I", len(tlv_body)) + _INVOKE_FOOTER_MAGIC
        marker = struct.pack(">I", _client_tail(conn_idx))
        return bytes(gw) + marker + tlv_body + footer

    def _send_invoke_frame(self, frame: bytes) -> None:
        """Send an RFC invoke frame to the transport.

        For SNC, strip the outer 80B GW header (76B header + 4B RFC_MARKER) —
        SncTransport._build_gw_snc_frame builds its own GW envelope, so the
        encrypted payload must be only TLV+footer, as for the logon (behavioural: A4H
        accepts exactly this in every live SNC call).
        For non-SNC, send the full GW-framed bytes unchanged.

        This method is the classic/SNC GW path ONLY. The wRFC transport bypasses it
        entirely: _call_bootstrap / call() / _call_struct_bootstrap send raw wRFC
        frames directly via self._transport.send_message when self._is_ws() is true,
        so no WsTransport branch is needed here.
        """
        if self._snc_mode:
            if len(frame) - 88 > _GW_REQUEST_CHUNK and hasattr(self._transport, "send_chunked"):
                # The SNC transport wraps each chunk of the TLV stream (no footer)
                # separately; see SncTransport.send_chunked.
                self._transport.send_chunked(frame[80:-8], _GW_REQUEST_CHUNK)
            else:
                self._transport.send_message(frame[80:])
        else:
            for part in _gw_request_frames(frame):
                self._transport.send_message(part)

    @staticmethod
    def _build_logon_request(
        *,
        client: str,
        user: str | None,
        passwd: str | None,
        seed: int | None = None,
        local_ip: str = "127.0.0.1",
        program_name: bytes = _LOGON_PROGRAM,
        lang: str = _DEFAULT_LANG,
        snc_password_logon: bool = False,
        session_token: bytes | None = None,
        serialization_format: int | None = None,
        mysapsso2: str | None = None,
    ) -> bytes:
        """Build the RFC logon TLV body in extended wire format (tag+len+val+tag).

        ``mysapsso2`` logs on with an SAP logon ticket: record 0x0670 carries it,
        single-byte and verbatim, where the user and password records would be
        (connect() refuses a user or password alongside it).

        ``serialization_format`` offers the column-wise serialization (columns.py) in
        record 0x0160, after 0x0106, where the reference client puts it.

        ``snc_password_logon`` marks an SNC connection that logs on with user and
        password rather than with its SNC identity: the reference client then adds
        an empty tag 0x0675 after the language record (golden fixture
        snc/snc_logon_tlvs.json). An SNC-identity logon (``snc_sso``) passes
        ``passwd=None`` and leaves the flag off, which omits 0x0117 and 0x0675.

        Emits the scrambled password record (tag 0x0117), ``seed(4B) +
        scramble(password, seed)``, verified against reference-client logons (see
        _AB_SCRAMBLE_KT). The
        plaintext ``passwd`` is scrambled, never emitted plaintext and never
        logged (threat T-04-CRED / T-03-CRED2). ``seed`` is injectable so offline
        tests are deterministic; production uses a fresh per-call client nonce.
        """
        hn = _logon_hostname()
        if session_token is None:
            session_token = os.urandom(16)

        parts = [
            _tlv_ext(0x0101, _TLV_CAPS),
            _tlv_ext(0x0103, _TLV_VER),
            _tlv_ext(0x0106, _TLV_CP),
            *(
                [_tlv_ext(_TAG_SERIALIZATION_FORMAT, struct.pack(">H", serialization_format))]
                if serialization_format is not None
                else []
            ),
            _tlv_ext(0x0514, session_token),
            _tlv_ext(_TAG_CLIENT, _logon_text(client, "client")),
        ]
        # No credentials: omit the user and password records rather than sending
        # empty ones. An empty password is still a password attempt as far as the
        # server is concerned, and repeated attempts against a real account name
        # count towards lockout; omitting the fields cannot.
        if user is not None:
            parts.append(_tlv_ext(_TAG_USER, _logon_text(user, "user")))
        if passwd is not None:
            parts.append(_tlv_ext(_TAG_PASSWORD, _scramble_password(passwd, seed=seed)))
        if mysapsso2 is not None:
            # tlv_record: a ticket of 65535 bytes or more takes the extended length
            # form (handshake.md, "Extended TLV length in the logon").
            parts.append(tlv_record(_TAG_LOGON_TICKET, mysapsso2.encode("ascii")))
        parts += [
            # 0x0115 carries the logon language (golden logon_request.bin: b"E").
            _tlv_ext(0x0115, _encode_logon_language(lang)),
            *([_tlv_ext(_TAG_SNC_PASSWORD_LOGON, b"")] if snc_password_logon else []),
            _tlv_ext(0x0501, b"\x01"),
            _tlv_ext(0x0007, _LOGON_CLIENT_IP),
            _tlv_ext(0x0011, _RFC_TYPE_EXTERNAL),
            _tlv_ext(0x0012, _TLV_REL),
            _tlv_ext(0x0013, _TLV_REL),
            _tlv_ext(0x0008, hn),
            _tlv_ext(0x0006, _TLV_PROG),
            _tlv_ext(0x0130, program_name),
            _tlv_ext(0x0502, b""),
            _tlv_ext(0x000B, _TLV_REL),
            _tlv_ext(_TAG_FUNCTION, _RFCPING_NAME),
            # Terminator: no repeated tag
            _TAG_TERMINATOR.to_bytes(2, "big") + b"\x00\x00",
        ]
        # Close the terminator with FF FF, then the invoke footer: BE32 body length,
        # 00 00, 85 00. The length counts everything after the 80-byte GW header and
        # marker up to the footer, COM_HEAD included: the reference client's logon
        # frames carry 0xf9, 0xfb and 0xec for frames of 341, 339 and 324 bytes,
        # always frame length - 88 (tests/golden/framing/logon_request.bin and live
        # reference logons with other user and password lengths, 2026-11-12). It was
        # a constant 0xf8 before, right only for one user/password length.
        body = len(_COM_HEAD) + len(b"".join(parts)) + 2
        parts.append(b"\xff\xff" + struct.pack(">I", body) + _INVOKE_FOOTER_MAGIC)
        return b"".join(parts)

    # ------------------------------------------------------------------ #
    # Public surface
    # ------------------------------------------------------------------ #
    @property
    def metrics(self) -> ConnectionMetrics:
        """Per-connection call counters and latency.

        Delegates to the async core for classic TCP connections (D-07), so the
        numbers are the same object whichever facade the caller holds.
        """
        if self._async_conn is not None:
            return self._async_conn.metrics
        return self._metrics

    @property
    def _metadata_cache_key(self) -> str | None:
        """Key this connection's cached descriptors live under; None to not cache.

        Normally the system ID, so every connection to the same system shares one
        set of descriptors. But the logon response does not always carry one: a
        7.52 system answers with no 0x0450/0x0452/0x0453 at all, leaving sys_id
        empty. Caching under "" would file every such system in one bucket, and a
        process holding connections to two of them would be served the wrong
        system's descriptor for a same-named function module — silently, since a
        FunctionDesc carries no system of origin.

        So an unidentified system falls back to a token unique to this connection.
        Repeat calls on the connection still skip the round-trip; nothing is
        shared between systems that never identified themselves.
        """
        sys_id = self.sys_id
        if sys_id is None:
            return None  # not READY — nothing to key on yet
        if sys_id:
            return sys_id
        if self._anon_cache_key is None:
            # NUL prefix: a real SID is 3 alphanumerics, so this cannot collide.
            self._anon_cache_key = f"\x00anon-{uuid.uuid4().hex}"
        return self._anon_cache_key

    @property
    def sys_id(self) -> str | None:
        """System ID from the negotiated ConnectionAttributes; None if not READY.

        Used by get_function_desc as the cache key ((sys_id, func_name) tuple).
        Delegates to async core for classic TCP connections (D-07).
        """
        if self._async_conn is not None:
            return self._async_conn.sys_id
        attrs = self._session.attributes
        return attrs.sys_id if attrs is not None else None

    def _ensure_ws_session(self) -> None:
        """Complete the deferred wRFC LOGON, if it has not happened yet.

        A wRFC connection does the HTTP upgrade in ``connect()`` and defers the
        LOGON to the first call, so it sits in WS_PENDING until something needs
        the session. That is a reasonable design and a poor one to expose: a
        caller who opened a connection and asked to ``ping()`` it got
        ``operation not allowed in state 'WS_PENDING'``, which describes the
        library's internal bookkeeping rather than anything they did wrong, and
        offers no way forward.

        The LOGON names RFCPING in its own 0x0102 and the server runs it, so
        completing the session here is itself the liveness check ``ping()`` was
        asking for -- there is no extra round trip.

        No-op on any other transport or state, so callers can invoke it
        unconditionally.
        """
        if not self._is_ws() or self._session.state is not SessionState.WS_PENDING:
            return
        auth = self._ws_auth or {}
        logon_msg, session_token = _build_ws_logon_message(
            func_name="RFCPING",
            user=auth["user"],
            passwd=auth["passwd"],
            client=auth["client"],
            lang=auth["lang"],
            local_ip=auth["local_ip"],
        )
        self._ws_session_token = session_token
        with _fail_closed(self._session, "RFCPING"):
            self._transport.send_message(logon_msg)
            logon_resp = _join_response_frames(self._transport.recv_message, "LOGON")
            attrs_ws = _ws_parse_logon_response(logon_resp)
            failure = _ws_logon_failure(logon_resp)
        if failure is not None:
            self._ws_logon_refused(failure, attrs_ws, logon_resp)
            return
        self._session.complete_ws_first_call(attributes=attrs_ws, codepage="4103")

    def _ws_logon_refused(
        self,
        failure: AbapSystemFailure,
        attrs: ConnectionAttributes | None,
        logon_resp: bytes,
    ) -> None:
        """Raise the failure of a wRFC LOGON whose embedded call failed (#130).

        The attributes the reply carries are kept, so get_connection_attributes()
        still works. ``allow_restricted_logon`` does not keep such a session, unlike
        the classic logon: in both refusals on record the session is dead. On kernel
        793 an invoke sent into it made the work process dump
        (wrfc_logon_receive_error.json); on kernel 916 the server closed the
        WebSocket at the next call (wrfc_logon_repeat_logon.json, live 2026-12-15).
        """
        if attrs and attrs.sys_id:
            self._session.complete_ws_first_call(attributes=attrs, codepage="4103")
        raise failure

    def get_connection_attributes(self) -> ConnectionAttributes:
        """Return the negotiated ConnectionAttributes (populated at READY, TRANS-07).

        Delegates to async core for classic TCP connections (D-07).
        """
        if self._async_conn is not None:
            return self._async_conn.get_connection_attributes()
        # On wRFC the attributes only exist once the LOGON has run, and the LOGON
        # is deferred. Asking for them is a reasonable way to say "establish the
        # session", so do that rather than reporting an internal state.
        self._ensure_ws_session()
        attrs = self._session.attributes
        if attrs is None:
            raise ValueError("connection is not in READY state")
        return attrs

    def _is_ws(self) -> bool:
        """True if the transport is a wRFC WebSocket transport (lazy import).

        Mirrors the lazy-import guard used at handshake time. wRFC carries the same
        invoke TLV stream as classic RFC but without the GW header, so the only
        thing this decides is whether to wrap a frame in that header -- the
        builders and parsers are shared. Returns False if the optional ws module
        is unavailable.
        """
        try:
            from saprfclib.ws import WsTransport
        except ImportError:
            return False
        return isinstance(self._transport, WsTransport)

    def _call_bootstrap(self, func_name: str) -> FunctionDesc:
        """Bootstrap invoke to fetch FunctionDesc via RFC_GET_FUNCTION_INTERFACE (D-21).

        Sends the RFC_GET_FUNCTION_INTERFACE TLV using the bootstrap descriptor
        (BOOTSTRAP_GET_FUNCTION_INTERFACE) to avoid the chicken-and-egg problem:
        we cannot call get_function_desc for RFC_GET_FUNCTION_INTERFACE because
        that would require RFC_GET_FUNCTION_INTERFACE's own metadata.

        This method is NOT protected by the single-in-flight lock because it is
        always called from within call() which already holds the lock. It accesses
        the transport directly (below the CPIC state machine).

        Parses the PARAMS TABLE from the response using a simplified path that
        walks 0x0201/0x0203 pairs to extract the table rows as dicts with the
        confirmed 12-column layout (META-01 columns confirmed 2026-06-27).

        On wRFC the same request TLV is sent without a GW header; on classic and
        SNC it is wrapped in one. Nothing else differs between the two paths.

        OSError/EOFError propagate to call()'s CommunicationError wrapper.
        """
        # Classic TCP path: delegate to the async core (D-07), as every other
        # method on this class does. Without this the bootstrap ran its sync body
        # against _SyncToAsyncTransport, whose send/recv are coroutines: the frame
        # was never sent and the "response" was a coroutine object, surfacing as
        # "TypeError: 'coroutine' object is not subscriptable". That made the
        # public metadata.get_function_desc() unusable on any classic connection.
        if self._async_conn is not None and self._loop_thread is not None:
            return cast(
                FunctionDesc,
                self._loop_thread.run(self._async_conn._call_bootstrap(func_name)),
            )
        attrs = self._session.attributes
        unicode_mode = attrs.unicode_mode if attrs else True

        # Build the bootstrap invoke request (FUNCNAME = func_name, EXPORTING = PARAMS).
        # We add PARAMS as an EXPORTING param decl so the server sends it back.
        # The bootstrap descriptor knows FUNCNAME; we add PARAMS manually.
        bootstrap_params = [
            FieldDesc(
                name="FUNCNAME",
                rfctype=0,  # RFCTYPE_CHAR
                nuc_length=30,
                nuc_offset=0,
                uc_length=60,
                uc_offset=0,
                decimals=0,
                unicode_mode=unicode_mode,
                direction=RFC_IMPORT,
            ),
            # PARAMS is an EXPORTING TABLE param, declared so the server sends it
            # back. Only the declaration goes out -- an EXPORT param carries no
            # value from the client -- and the 12-column reply is parsed above.
            # Declared, as the reference client declares it first, so the server
            # says whether the module takes basXML (live capture 2026-11-30,
            # tests/golden/serialization/basxml.json).
            FieldDesc(
                name="REMOTE_BASXML_SUPPORTED",
                rfctype=0,  # RFCTYPE_CHAR
                nuc_length=1,
                nuc_offset=0,
                uc_length=2,
                uc_offset=0,
                decimals=0,
                unicode_mode=unicode_mode,
                direction=RFC_EXPORT,
            ),
            FieldDesc(
                name="PARAMS",
                rfctype=5,  # RFCTYPE_TABLE
                nuc_length=0,
                nuc_offset=0,
                uc_length=0,
                uc_offset=0,
                decimals=0,
                unicode_mode=unicode_mode,
                direction=RFC_EXPORT,
            ),
        ]
        bootstrap_desc = FunctionDesc(
            name="RFC_GET_FUNCTION_INTERFACE",
            parameters=bootstrap_params,
        )

        _ws_pending_path = False
        if self._is_ws():
            if self._session.state is SessionState.WS_PENDING:
                # 2-step lazy LOGON (Track 2):
                # Step 1: LOGON, with RFCPING as the function it runs.
                # The LOGON frame is built to the shape a server accepts: no
                # 0x5001 record, single-byte strings, and the function to run
                # named in 0x0102. See _build_ws_logon_message for how that was
                # established and what the previous shape got wrong.
                _ws_pending_path = True
                auth = self._ws_auth or {}
                logon_msg, session_token = _build_ws_logon_message(
                    func_name="RFCPING",
                    user=auth["user"],
                    passwd=auth["passwd"],
                    client=auth["client"],
                    lang=auth["lang"],
                    local_ip=auth["local_ip"],
                )
                self._ws_session_token = session_token
                self._transport.send_message(logon_msg)
                logon_resp = _join_response_frames(self._transport.recv_message, "LOGON")
                # Auth: extract ConnectionAttributes from 0x0450/0x0452/0x0453.
                attrs_ws = _ws_parse_logon_response(logon_resp)
                # ... and then check whether the call embedded in that LOGON
                # actually ran. The auth tags are filled in either way, so a reply
                # that authenticated and then failed reads as a clean logon to
                # anything that only looks for a sys_id. Sending an invoke into
                # that session is what makes the work process take a short dump.
                if (logon_failure := _ws_logon_failure(logon_resp)) is not None:
                    self._ws_logon_refused(logon_failure, attrs_ws, logon_resp)
                elif close_exc := self._transport.drain_queued_close():  # type: ignore[attr-defined]
                    if attrs_ws and attrs_ws.sys_id:
                        # Auth succeeded (0x0450/sys_id present) and the server then
                        # closed the WebSocket. Complete the attributes so
                        # get_connection_attributes() still works, and report what
                        # the close actually said.
                        #
                        # This used to raise a hardcoded "163: Error when receiving
                        # data for an RFC." The value was right and the sourcing was
                        # not: the server does send E=163, inside the 0x0418
                        # call-stack breadcrumb, and nothing was reading it. A
                        # hardcoded constant that happens to match is still a defect
                        # -- it reports 163 for every failure, including the ones
                        # that are not 163. _ws_logon_failure now parses the field.
                        self._session.complete_ws_first_call(attributes=attrs_ws, codepage="4103")
                        raise AbapSystemFailure(
                            message=(
                                f"the server authenticated the wRFC LOGON and then closed "
                                f"the WebSocket: {close_exc}"
                            )
                        ) from close_exc
                    raise close_exc
                self._session.complete_ws_first_call(attributes=attrs_ws, codepage="4103")
                # Step 2: INVOKE+RFC_GET_FUNCTION_INTERFACE (now in READY state).
                frame = _build_ws_invoke_frame(
                    "RFC_GET_FUNCTION_INTERFACE",
                    bootstrap_desc,
                    {"FUNCNAME": func_name},
                )
                self._transport.send_message(frame)
                try:
                    response = _join_response_frames(
                        self._transport.recv_message, "RFC_GET_FUNCTION_INTERFACE"
                    )
                except WebSocketError as ws_exc:
                    # The server closed the WebSocket instead of answering
                    # RFC_GET_FUNCTION_INTERFACE. Auth already completed, so this is
                    # a function-level failure rather than a transport one -- but
                    # report the close the server actually sent rather than a
                    # constant standing in for it.
                    raise AbapSystemFailure(
                        message=(
                            f"the server closed the WebSocket without answering "
                            f"RFC_GET_FUNCTION_INTERFACE: {ws_exc}"
                        )
                    ) from ws_exc
            else:
                # Subsequent bootstrap: connection already established, use invoke format.
                frame = _build_ws_invoke_frame(
                    "RFC_GET_FUNCTION_INTERFACE",
                    bootstrap_desc,
                    {"FUNCNAME": func_name},
                )
                self._transport.send_message(frame)
                response = _join_response_frames(
                    self._transport.recv_message, "RFC_GET_FUNCTION_INTERFACE"
                )
        else:
            request_tlv = build_invoke_request(
                "RFC_GET_FUNCTION_INTERFACE",
                bootstrap_desc,
                {"FUNCNAME": func_name},
            )
            # Wrap TLV in a GW invoke frame (GW header + RFC marker, no COM_HEAD).
            # Raw TLV cannot be sent directly — server validates the GW header and
            # rejects the frame with "wrong apppc header version" if bare TLV is sent.
            handle = self._session.handle or b"        "
            frame = self._build_invoke_frame(handle, request_tlv, conn_idx=self._session.conn_idx)
            self._send_invoke_frame(frame)
            # A function interface can be large -- 44 parameters already fill 2342
            # bytes -- so this reply chunks like any other.
            response = _join_response_frames(
                self._transport.recv_message, "RFC_GET_FUNCTION_INTERFACE"
            )

        # Parse the response TLV to extract PARAMS table rows.
        # We use a direct walker rather than parse_invoke_response because we need
        # to interpret the raw bytes as PARAMS rows without a TypeDesc descriptor.
        # A function module that is not remote-enabled answers GFI with a normal ABAP
        # exception (FL/046/FU_NOT_FOUND), and an exception reply carries no 0x0420 —
        # so the return-code check never fires and we used to hand back an empty
        # descriptor instead. Classify before parsing rows, on every path.
        raise_for_rfc_error(_strip_gw_header(response))

        rows = _parse_gfi_params_rows(response, unicode_mode=unicode_mode)
        if not rows and not _metadata_reply_succeeded(response):
            # An empty PARAMS table is only worth reporting when the reply did not
            # say it succeeded. A function module with no parameters is legal --
            # RFC_PING has none -- so warning on the row count alone cried wolf on
            # every parameterless function while saying its descriptor was broken.
            _logger.warning(
                "no parameter rows parsed from the %s metadata response (%d bytes), "
                "and the reply carries no success marker; the descriptor will be "
                "empty and calls will reject all arguments",
                func_name.upper(),
                len(response),
            )

        # An empty PARAMS table is not a failure. RFC_PING takes no parameters, so
        # its interface legitimately has no rows, and treating "no rows" as an
        # error made every parameterless function uncallable over wRFC while
        # reporting something that had not happened.
        #
        # Whether the fetch failed is a question the reply already answers:
        # 0x0417 marks an exception and 0x0420 carries the return code. Ask those
        # rather than inferring from the row count.
        if _ws_pending_path and not rows:
            # Strip the live GW header before walking TLV, as above: a raw reply
            # begins 0x06CB and _parse_tlv would misread the header as a record.
            _tlv_map = Session._parse_tlv(_strip_gw_header(response))
            _rc_raw = _tlv_map.get(0x0420) or b""
            _rc = struct.unpack(">I", _rc_raw)[0] if len(_rc_raw) == 4 else 0
            _is_exception = 0x0417 in _tlv_map
            if _is_exception or _rc:
                _exc_raw = _tlv_map.get(0x0411) or b""
                _exc_name = (
                    _exc_raw.decode("utf-16-le", errors="replace").rstrip("\x00 ")
                    if _exc_raw
                    else ""
                )
                _err_msg = _decode_error_text(_tlv_map.get(0x0402))
                _detail = _exc_name or _err_msg or "RFC_GET_FUNCTION_INTERFACE failed"
                raise AbapSystemFailure(message=f"{_rc}: {_detail}" if _rc else _detail)

        # Build FunctionDesc from the parsed rows. Track STRUCTURE params needing
        # a secondary RFC_GET_STRUCTURE_DEFINITION bootstrap (META-04).
        parameters = []
        struct_lookups: list[tuple[FieldDesc, str]] = []

        for row in rows:
            try:
                fd = _parse_params_row(row)
                parameters.append(fd)
                # TABLE params need the row layout just as much as STRUCTURE params
                # do: _parse_params_row promotes PARAMCLASS 'T' rows to RFCTYPE_TABLE
                # (see metadata._parse_params_row), so gating this lookup on
                # STRUCTURE alone would leave every TABLES param with type_desc=None
                # and make build_invoke_request refuse to encode its rows.
                if fd.rfctype in (RFCTYPE_STRUCTURE, RFCTYPE_TABLE):
                    tabname = row.get("TABNAME", "")
                    if tabname:
                        struct_lookups.append((fd, tabname))
            except ValueError as exc:
                # Exception rows are expected here and are not parameters.
                if is_exception_row(row):
                    continue
                # A parameter we cannot parse is a real problem: it will be missing
                # from the descriptor, so build_invoke_request will reject any value
                # the caller passes for it and the server will never return it.
                # Never drop one without saying so (T-03-META: the row is untrusted,
                # so keep parsing the rest rather than aborting the whole call).
                _logger.warning(
                    "ignoring unparseable metadata row for %s parameter %r: %s",
                    func_name.upper(),
                    row.get("PARAMETER", "<unnamed>"),
                    exc,
                )
                continue

        # Secondary bootstrap: fetch TypeDesc for each STRUCTURE param's row layout.
        # Uses _call_struct_bootstrap which calls RFC_GET_STRUCTURE_DEFINITION.
        # Results cached in _struct_desc_cache keyed by TABNAME (META-04).
        _drop_stale_layouts(self)
        for fd, tabname in struct_lookups:
            if tabname not in self._struct_desc_cache:
                try:
                    self._struct_desc_cache[tabname] = self._call_struct_bootstrap(tabname)
                except (CommunicationError, WebSocketError, OSError, EOFError):
                    # The connection itself failed: going on would send the next
                    # lookup or the call into a closed session, and the caller would
                    # see that send fail instead of this (#135).
                    raise
                except Exception as exc:
                    # Leaving type_desc=None makes encode/decode fail later with no
                    # hint as to which lookup went wrong, so record it here.
                    _logger.warning(
                        "could not fetch the layout of DDIC type %r; parameter %r "
                        "cannot be encoded or decoded: %s",
                        tabname,
                        fd.name,
                        exc,
                    )
            td = self._struct_desc_cache.get(tabname)
            if td is not None:
                fd.type_desc = td

        return FunctionDesc(
            name=func_name.upper(), parameters=parameters, basxml=_gfi_basxml(response)
        )

    def _struct_via_ddif(self, tabname: str, unicode_mode: bool) -> TypeDesc | None:
        """Resolve a DDIC type's layout via DDIF_FIELDINFO_GET (the reference path).

        Returns a TypeDesc, or None when the reply carried no usable field rows so
        the caller can fall back to RFC_GET_STRUCTURE_DEFINITION. Sends over the
        classic invoke path only; the wRFC path is left on the fallback because it
        has no DDIF capture behind it. OSError/EOFError propagate.
        """
        desc = _build_ddif_fieldinfo_desc(unicode_mode)
        request_tlv = build_invoke_request(
            "DDIF_FIELDINFO_GET", desc, _ddif_fieldinfo_params(tabname)
        )
        handle = self._session.handle or b"        "
        frame = self._build_invoke_frame(handle, request_tlv, conn_idx=self._session.conn_idx)
        self._send_invoke_frame(frame)
        response = _join_response_frames(self._transport.recv_message, "DDIF_FIELDINFO_GET")
        raise_for_rfc_error(_strip_gw_header(response))
        rows = _parse_ddif_dfies_rows(response)
        if not rows:
            return self._table_type_via_ddif(tabname, unicode_mode)
        lines: dict[str, TypeDesc | None] = {}
        for line_type in _ddif_table_types(rows):
            lines[line_type] = self._line_type(line_type)
        return _build_type_desc_from_ddif(tabname, rows, lines.get)

    def _table_type_via_ddif(self, tabname: str, unicode_mode: bool) -> TypeDesc | None:
        """The row layout of a table type, from DDIF_FIELDINFO_GET's DFIES_WA.

        A table type has no DFIES_TAB rows (ddif_ttyp_response.bin). Asked again with
        DFIES_WA declared, the reply names its line: a structure, resolved like any
        other, or an elementary type. None when neither, so the caller falls back.
        """
        desc = _build_ddif_fieldinfo_desc(unicode_mode, with_wa=True)
        request_tlv = build_invoke_request(
            "DDIF_FIELDINFO_GET", desc, _ddif_fieldinfo_params(tabname)
        )
        handle = self._session.handle or b"        "
        frame = self._build_invoke_frame(handle, request_tlv, conn_idx=self._session.conn_idx)
        self._send_invoke_frame(frame)
        response = _join_response_frames(self._transport.recv_message, "DDIF_FIELDINFO_GET")
        raise_for_rfc_error(_strip_gw_header(response))
        wa = _parse_ddif_wa(response)
        if wa is None:
            return None
        datatype, rollname, leng, intlen, decimals = wa
        if datatype == "STRU" and rollname:
            return self._line_type(rollname)
        if datatype in _DATATYPE_TO_RFCTYPE and datatype not in ("STRU", "TTYP"):
            return _elementary_line(tabname, datatype, leng, intlen, decimals)
        return None

    def _line_type(self, name: str) -> TypeDesc | None:
        """The row layout of a table type named by a TTYP component, cached per name.

        Resolved through _call_struct_bootstrap like any other type. For a table type,
        DDIF_FIELDINFO_GET answers with no field rows; _table_type_via_ddif then reads
        its line from DFIES_WA. RFC_GET_STRUCTURE_DEFINITION, the last fallback, does
        answer some table types with their line's fields (BAPIRET2_T) but refuses others
        (DDFIELDS: TABLE_NOT_ACTIVE, live 2026-11-26). A lookup that fails leaves the
        component unresolved, so a value for it is refused with IncompleteDescriptorError
        rather than guessed.
        """
        if name in self._struct_desc_cache:
            return self._struct_desc_cache[name]
        if name in self._line_types_pending:
            raise ValueError(f"DDIC type {name!r} contains itself")
        self._line_types_pending.add(name)
        try:
            td: TypeDesc | None = self._call_struct_bootstrap(name)
        except (AbapApplicationError, AbapSystemFailure, ValueError) as exc:
            _logger.warning("could not fetch the line type of table type %r: %s", name, exc)
            td = None
        finally:
            self._line_types_pending.discard(name)
        if td is not None:
            self._struct_desc_cache[name] = td
        return td

    def _call_struct_bootstrap(self, tabname: str) -> TypeDesc:
        """Fetch a DDIC type's field layout for a STRUCTURE/TABLE parameter (META-04).

        Secondary bootstrap called from _call_bootstrap when GFI returns STRUCTURE
        params (EXID='u'). Uses hardcoded FunctionDescs to avoid the chicken-and-egg
        problem. Not protected by the in-flight lock (always called from _call_bootstrap
        which is called from call() which already holds the lock).

        The reference library resolves DDIC layouts with DDIF_FIELDINFO_GET, so we
        try that first (classic path). RFC_GET_STRUCTURE_DEFINITION is kept as a
        fallback for connections where DDIF is unavailable or answers with an ABAP
        exception, and is the only path used over wRFC.

        RFC_GET_STRUCTURE_DEFINITION interface (confirmed 2026-06-29 via live GFI):
          TABNAME (I, CHAR C30 = 60B UC) — structure name to look up
          FIELDS  (T, STRUCTURE, 140B/row) — DFIES rows with field layout

        FIELDS rows are parsed by _parse_dfies_rows (140B wire-confirmed layout).
        UC offsets are computed by _build_type_desc_from_dfies (alignment rules
        verified against RFCTEST golden stfc_structure_request.bin).

        OSError/EOFError propagate to call()'s CommunicationError wrapper.
        """
        attrs = self._session.attributes
        unicode_mode = attrs.unicode_mode if attrs else True

        if not self._is_ws():
            try:
                td = self._struct_via_ddif(tabname, unicode_mode)
            except (AbapApplicationError, AbapSystemFailure) as exc:
                _logger.debug(
                    "DDIF_FIELDINFO_GET for %r raised %s; falling back to "
                    "RFC_GET_STRUCTURE_DEFINITION",
                    tabname,
                    exc,
                )
            else:
                if td is not None:
                    return td
                _logger.debug(
                    "DDIF_FIELDINFO_GET for %r returned no field rows; falling back "
                    "to RFC_GET_STRUCTURE_DEFINITION",
                    tabname,
                )

        # Hardcoded FunctionDesc for RFC_GET_STRUCTURE_DEFINITION:
        # TABNAME=IMPORT CHAR(30), FIELDS=EXPORT TABLE (get 0x0205 decl so server returns it).
        rsd_desc = FunctionDesc(
            name="RFC_GET_STRUCTURE_DEFINITION",
            parameters=[
                FieldDesc(
                    name="TABNAME",
                    rfctype=RFCTYPE_CHAR,
                    nuc_length=30,
                    nuc_offset=0,
                    uc_length=60,
                    uc_offset=0,
                    decimals=0,
                    unicode_mode=unicode_mode,
                    direction=RFC_IMPORT,
                ),
                FieldDesc(
                    name="FIELDS",
                    rfctype=RFCTYPE_TABLE,
                    nuc_length=0,
                    nuc_offset=0,
                    uc_length=0,
                    uc_offset=0,
                    decimals=0,
                    unicode_mode=unicode_mode,
                    direction=RFC_EXPORT,
                ),
            ],
        )

        if self._is_ws():
            # wRFC: route STRUCTURE lookups through the raw-TLV invoke builder so
            # STRUCTURE params over wRFC are attempted, not silently dropped.
            frame = _build_ws_invoke_frame(
                "RFC_GET_STRUCTURE_DEFINITION", rsd_desc, {"TABNAME": tabname}
            )
            self._transport.send_message(frame)
        else:
            request_tlv = build_invoke_request(
                "RFC_GET_STRUCTURE_DEFINITION",
                rsd_desc,
                {"TABNAME": tabname},
            )
            handle = self._session.handle or b"        "
            frame = self._build_invoke_frame(handle, request_tlv, conn_idx=self._session.conn_idx)
            self._send_invoke_frame(frame)

        # A DDIC structure definition is a table of field rows and can exceed one
        # frame for a wide structure.
        response = _join_response_frames(
            self._transport.recv_message, "RFC_GET_STRUCTURE_DEFINITION"
        )

        raise_for_rfc_error(_strip_gw_header(response))
        dfies_rows = _parse_dfies_rows(response)
        return _build_type_desc_from_dfies(tabname, dfies_rows)

    @staticmethod
    def _reset_request_tlv() -> bytes:
        """The invoke TLV of a server context reset: ``SYSTEM_RESET_RFC_SERVER``, no params.

        This is what the reference client sends for ``reset_server_context()``: an
        ordinary zero-parameter call of that function, without a metadata lookup
        first (live capture; docs/protocol/framing.md, "Resetting the server
        context").
        """
        return build_invoke_request(
            _RESET_SERVER_CONTEXT, FunctionDesc(name=_RESET_SERVER_CONTEXT, parameters=[]), {}
        )

    @staticmethod
    def _rfcping_request_tlv() -> bytes:
        """Build the RFCPING invoke TLV body.

        RFCPING is an ordinary zero-parameter function call, not a special frame —
        the logon TLV itself ends with one (tag 0x0102, see handshake.md). Building
        it through ``build_invoke_request`` keeps it on the capture-confirmed invoke
        path instead of hand-rolling a second TLV writer.
        """
        return build_invoke_request("RFCPING", FunctionDesc(name="RFCPING", parameters=[]), {})

    @contextlib.contextmanager
    def transaction(self, *, wait: bool = True) -> Iterator[Connection]:
        """Commit the calls made inside the block as one BAPI transaction (#83).

        On a normal exit ``BAPI_TRANSACTION_COMMIT`` is called (with ``WAIT='X'``
        unless ``wait=False``) and its ``RETURN`` checked: an error there raises
        :class:`AbapApplicationError`. If the block raises, ``BAPI_TRANSACTION_ROLLBACK``
        is called and the original exception propagates. A connection that retired
        itself (its session is BROKEN) cannot carry the rollback, so none is sent;
        the commit was not sent either.

        ::

            with conn.transaction():
                conn.call("BAPI_USER_CHANGE", ...)
        """
        try:
            yield self
        except BaseException:
            _rollback_quietly(self._session, lambda: self.call("BAPI_TRANSACTION_ROLLBACK"))
            raise
        ret = self.call("BAPI_TRANSACTION_COMMIT", WAIT="X" if wait else "")
        _raise_for_bapi_return("BAPI_TRANSACTION_COMMIT", ret.get("RETURN"))

    def add_callback(
        self,
        func_name: str,
        handler: Callable[[dict[str, Any]], dict[str, Any]],
        desc: FunctionDesc | None = None,
    ) -> None:
        """Serve ``func_name`` when the server calls back during a call (#79).

        See :meth:`AsyncConnection.add_callback`. Classic TCP connections only: over
        SNC or WebSocket RFC no callback exchange has been captured.
        """
        if self._async_conn is None:
            raise NotImplementedError(
                "server callbacks are handled on classic TCP connections only; none has "
                "been captured over SNC or WebSocket RFC"
            )
        self._async_conn.add_callback(func_name, handler, desc)

    def cancel(self) -> bool:
        """Cancel the call in flight on this connection, from another thread (#82).

        The call raises :class:`~saprfclib.CallCancelledError` and the server stops
        the function module; the connection is closed by the gateway and retired.
        Returns False when no call was in flight. Classic TCP connections only.
        """
        ac = self._async_conn
        if ac is None or self._loop_thread is None:
            raise NotImplementedError(
                "cancel() is available on classic TCP connections only; the cancel "
                "frame has not been captured over SNC or WebSocket RFC"
            )
        inner = getattr(ac._transport, "_inner", None)
        if inner is None:
            return bool(self._loop_thread.run(ac.cancel()))
        # The call blocks the loop thread in a socket read (a sync transport behind
        # the async shim), so the loop cannot run a cancel coroutine until the call
        # is over. Write the frame from this thread instead: one thread may send on a
        # socket while another is blocked reading it.
        if ac._in_flight is None or ac._cancel_sent:
            return False
        ac._cancel_sent = True
        handle = ac._session.handle or b"        "
        inner.send_message(_build_cancel_frame(handle, ac._session.conn_idx))
        return True

    def check_metadata(self) -> list[str]:
        """Invalidate cached interfaces the server reports as changed (#112).

        For each function cached for this system, asks ``RFC_METADATA_GET`` for its
        change date and for the timestamps of the DDIC types it uses -- one round
        trip per cached function -- and compares them with what the previous check
        recorded. A function whose stamp moved, or that no longer exists, is
        invalidated as by :meth:`invalidate_metadata`, and its name returned.

        The first check of a function only records its stamp: a change made before
        it is not seen. Both parts of the stamp are needed: changing only a
        structure a function uses leaves the function's own date unchanged (live
        probe, docs/protocol/framing.md). As after :meth:`invalidate_metadata`, call
        :meth:`reset_server_context` before calling a changed function; a pool with
        ``metadata_check_interval`` does both.
        """
        key = self._metadata_cache_key
        if not key:
            return []
        changed: list[str] = []
        for name in self._cache.names(key):
            desc = self._cache.get(key, name)
            if desc is None:
                continue
            reply = self.call("RFC_METADATA_GET", **_metadata_get_params(name, desc))
            if _record_stamp(self._cache, key, name, _metadata_stamp(reply)):
                changed.append(name)
        return changed

    def invalidate_metadata(self, name: str | None = None) -> int:
        """Forget cached function metadata for this connection's system (#80).

        Call it after a function module, or a structure or table type it uses, was
        changed and activated in the system. Descriptors are cached for the life of
        the process, and a stale one encodes values at the old offsets: the call is
        then refused at best and receives shifted fields at worst. The next call
        fetches the interface again; the connection stays open.

        ``name`` forgets one function module; ``None`` forgets every function of
        this system. DDIC type layouts are refetched in both cases, since a changed
        structure is what usually moves the offsets. Returns how many function
        descriptors were dropped. No round trip; safe to call at any time.

        The server session behind this connection keeps running the version of the
        function group it loaded before the change, and reads a longer value cut to
        the old length without an error (live probe, docs/protocol/framing.md,
        "Metadata and the server's loaded version"). Call
        :meth:`reset_server_context` next, or open a new connection, before calling
        the changed function. A pool does that for its connections.

        The cache may be shared (a pool's connections share one). Invalidating
        through any of them invalidates it for all.
        """
        key = self._metadata_cache_key
        # Not logged on yet: nothing of this system can be cached, but the call still
        # has to invalidate layouts. "" is never a bucket (get_function_desc refuses
        # an empty key), so it drops no other system's descriptors.
        return self._cache.invalidate(name, sys_id=key or "")

    def reset_server_context(self) -> None:
        """Discard the ABAP session state behind this connection.

        Function-group globals, buffers and anything a stateful call sequence left
        behind are dropped; the connection itself, its logon and its metadata cache
        stay. Equivalent to the reference client's ``reset_server_context()``: the
        same call goes on the wire (``SYSTEM_RESET_RFC_SERVER``), and a probe module
        holding a value in its function group reads it back empty afterwards, then
        keeps state again from the next call on (docs/protocol/framing.md).

        Raises:
            NotImplementedError: over WebSocket RFC, where no reset was captured.
            CommunicationError: the transport failed; the connection is retired.
            AbapApplicationError / AbapSystemFailure: the server refused it.
        """
        if self._async_conn is not None and self._loop_thread is not None:
            self._loop_thread.run(self._async_conn.reset_server_context())
            return
        if self._is_ws():
            raise NotImplementedError(
                "reset_server_context over WebSocket RFC: no capture of a reset over a "
                "WebSocket connection exists, so it is not sent"
            )
        with self._lock:
            self._session._require_state(SessionState.READY)
            self._session.mark_in_call()
            try:
                handle = self._session.handle or b"        "
                request = self._build_invoke_frame(
                    handle, self._reset_request_tlv(), conn_idx=self._session.conn_idx
                )
                with _fail_closed(self._session, _RESET_SERVER_CONTEXT):
                    self._send_invoke_frame(request)
                    response = _join_response_frames(
                        self._transport.recv_message, _RESET_SERVER_CONTEXT
                    )
                raise_for_rfc_error(_strip_gw_header(response))
            finally:
                if self._session.state is SessionState.IN_CALL:
                    self._session.mark_ready()

    def ping(self) -> bool:
        """Issue an RFC-level RFCPING and report liveness (TRANS-05).

        Under the single-in-flight lock: require READY, flip to IN_CALL, send the
        RFCPING invoke frame, read the response, and check the return-code TLV
        (0x0420 == 0). Always restores READY in ``finally`` (TRANS-04).
        Delegates to the async core via _LoopThread for classic TCP connections (D-07).

        The probe is a fully framed invoke — GW header, RFC marker, TLV body and
        footer — exactly like any other call. A bare TLV body reaches the gateway as
        a malformed frame and draws a plain-text error back instead of a response.
        """
        if self._async_conn is not None and self._loop_thread is not None:
            return bool(self._loop_thread.run(self._async_conn.ping()))
        with self._lock:
            # On wRFC this both establishes the session and answers the question:
            # the LOGON names RFCPING and the server runs it.
            if self._is_ws() and self._session.state is SessionState.WS_PENDING:
                self._ensure_ws_session()
                return True
            self._session._require_state(SessionState.READY)
            self._session.mark_in_call()
            try:
                request_tlv = self._rfcping_request_tlv()
                if self._is_ws():
                    frame = _build_ws_invoke_frame(
                        "RFCPING", FunctionDesc(name="RFCPING", parameters=[]), {}
                    )
                    self._transport.send_message(frame)
                else:
                    handle = self._session.handle or b"        "
                    self._send_invoke_frame(
                        self._build_invoke_frame(
                            handle, request_tlv, conn_idx=self._session.conn_idx
                        )
                    )
                with _fail_closed(self._session, "RFCPING"):
                    resp = _join_response_frames(self._transport.recv_message, "RFCPING")
                    return self._rfcping_ok(resp)
            finally:
                # Guarded: a failed ping leaves the session BROKEN, and mark_ready
                # refuses any state but IN_CALL. Without the guard the finally
                # would raise over the top of the real error and hide it.
                if self._session.state is SessionState.IN_CALL:
                    self._session.mark_ready()

    @staticmethod
    def _rfcping_ok(resp: bytes) -> bool:
        """Parse the RFCPING response; True iff the return-code TLV 0x0420 == 0.

        Walks the same wire dialect every other reader in the tree handles — a
        live response is a GW frame, its records use the extended-length form for
        payloads >= 0xFFFF, and each record is followed by a repeated close tag
        (session._parse_tlv, invoke._extract_name_value_pairs,
        _parse_gfi_params_rows all do this).  Skipping the close tag is not
        optional: without it the walk desynchronises by two bytes after the first
        record and every subsequent tag and length is read out of garbage, which
        surfaces as a bogus "length exceeds remaining payload" on any response
        that does not happen to put 0x0420 first.
        """
        resp = _strip_gw_header(resp)
        pos = 0
        n = len(resp)
        while pos + 4 <= n:
            tag = int.from_bytes(resp[pos : pos + 2], "big")
            length = int.from_bytes(resp[pos + 2 : pos + 4], "big")
            pos += 4
            if tag == _TAG_TERMINATOR:
                break
            if length == 0xFFFF:
                # Extended form: 4B BE length follows the 0xFFFF marker.
                if pos + 4 > n:
                    raise ValueError(
                        f"malformed RFCPING response: tag 0x{tag:04x} extended form "
                        f"but buffer too short for ext_len ({n - pos} bytes remain)"
                    )
                length = int.from_bytes(resp[pos : pos + 4], "big")
                pos += 4
            end = pos + length
            if end > n:
                raise ValueError(
                    f"malformed RFCPING response: tag 0x{tag:04x} length {length} "
                    f"exceeds remaining payload ({n - pos} bytes)"
                )
            if tag == _TAG_RETURN_CODE:
                if length != 4:
                    raise ValueError(f"RFCPING return code TLV has length {length}, expected 4")
                return int.from_bytes(resp[pos:end], "big") == 0
            pos = end
            # Skip the optional repeated-tag suffix used in extended TLV format.
            if pos + 2 <= n and int.from_bytes(resp[pos : pos + 2], "big") == tag:
                pos += 2
        raise ValueError("RFCPING response missing return-code TLV 0x0420")

    def _ws_classic_fallback(
        self,
        func_name: str,
        desc: FunctionDesc,
        params: dict[str, Any],
        attrs_ws: ConnectionAttributes,
    ) -> dict[str, Any]:
        """Classic RFC fallback when the wRFC session cannot be completed.

        The wRFC LOGON shape is settled (issue #14): no 0x5001 record, single-byte
        strings, the function to run named in 0x0102. A server that accepts it
        needs no fallback. This path is for the ones that do not -- the LOGON reply
        carries an exception instead of a result, or the server closes the
        WebSocket after authenticating. The auth tags are filled in either way, so
        such a reply reads as a clean logon to anything that only checks for a
        sys_id; reading the result is what catches it.

        The call is then re-run over a classic TCP RFC connection derived from the
        LOGON response, transparently to the caller:

          1. Extract partner_host (0x0453) and sys_number (0x0452) from attrs_ws.
          2. Open a classic TCP connection to partner_host:3300+sysnr.
          3. Drive the full NI/GW/logon handshake to READY.
          4. Execute func_name via the classic RFC invoke path.
          5. Permanently replace self._transport + self._session with the classic
             ones so future calls on this Connection continue to work; _is_ws()
             will return False after this method returns.

        It is announced, with a warning and a log record: the caller asked for
        WebSocket RFC, and this sends the credentials and the call over classic RFC
        instead, without TLS unless the system wraps it. Live on kernel 916 every
        wRFC LOGON to /sap/bc/rfc was refused ("repeat logon", also for the
        reference client), and calls succeeded only through this fallback, which
        hid the refusal (#130).

        Never logs credentials (T-07-CRED).
        """
        auth = self._ws_auth or {}
        _message = (
            f"saprfclib wRFC: the WebSocket session could not be used for {func_name}; "
            f"continuing over classic RFC (port 3300 + sysnr), NOT over the WebSocket "
            f"connection that was asked for"
        )
        warnings.warn(_message, stacklevel=3)
        _logger.warning("%s", _message)
        partner_host = (attrs_ws.partner_host or "").strip() or auth.get("server_host", "")
        sys_number = (attrs_ws.sys_number or "").strip() or auth.get("sysnr", "00")
        sysnr_int = int(sys_number) if sys_number.isdigit() else 0

        # Close dead wRFC transport (best-effort).
        try:
            self._transport.close()
        except Exception:
            pass

        # Classic TCP connection + full NI/GW/logon handshake.
        tcp = connect_tcp(partner_host, 3300 + sysnr_int)
        classic = Connection(tcp)
        classic._handshake(
            client=auth.get("client", ""),
            user=auth.get("user", ""),
            passwd=auth.get("passwd", ""),
            ashost=partner_host,
            sysnr=sysnr_int,
        )

        # Pre-populate cache with the builtin desc to skip GFI round-trip.
        classic_key = classic._metadata_cache_key
        if classic_key:
            classic._cache.put(classic_key, desc)

        result = classic.call(func_name, **params)

        # Permanently downgrade: steal classic transport+session+cache.
        # After this self._is_ws() == False; subsequent calls use classic RFC.
        self._transport = classic._transport
        self._session = classic._session
        self._cache = classic._cache
        self._ws_auth = None

        return result

    def _ws_direct_logon_call(
        self, func_name: str, desc: FunctionDesc, params: dict[str, Any]
    ) -> dict[str, Any]:
        """WS_PENDING: LOGON+RFCPING then INVOKE+func_name (two round-trips).

        Two-step protocol:
          Step 1: LOGON frame naming RFCPING as the function to run -- authenticates
                  and establishes the wRFC session. RFCPING takes no parameters, so
                  the frame carries declarations only.
          Step 2: INVOKE frame with func_name + params. A wRFC invoke is byte-for-byte
                  a classic invoke TLV stream sent without a GW header, so this is
                  build_invoke_request's output unchanged.

        Transitions WS_PENDING → READY (via complete_ws_first_call) between step 1 and 2.
        Caller must hold self._lock.  Called only when state is WS_PENDING.

        If the server refuses the LOGON or closes the WebSocket after it, the call
        is re-run over classic TCP RFC instead (transparent to the caller).
        """
        auth = self._ws_auth or {}

        # Step 1: LOGON, with RFCPING as the function it runs.
        logon_msg, session_token = _build_ws_logon_message(
            func_name="RFCPING",
            user=auth["user"],
            passwd=auth["passwd"],
            client=auth["client"],
            lang=auth["lang"],
            local_ip=auth["local_ip"],
        )
        self._ws_session_token = session_token
        try:
            self._transport.send_message(logon_msg)
            logon_resp = _join_response_frames(self._transport.recv_message, "LOGON")
        except (OSError, EOFError) as exc:
            raise CommunicationError(str(exc), original_exception=exc) from exc
        # Extract auth (0x0450 → sys_id, etc.) — raises ValueError on auth failure.
        attrs_ws = _ws_parse_logon_response(logon_resp)
        if _ws_logon_failure(logon_resp) is not None:
            # The reply authenticated and reported that the call embedded in the
            # LOGON failed. Going on to send the invoke anyway is what makes the
            # work process take a short dump -- so this path used to provoke a
            # RABAX on the server, catch the resulting WebSocket close, and only
            # then fall back. Reading the failure here skips the doomed frame
            # entirely: same outcome for the caller, one fewer entry in ST22 per
            # connection attempt.
            return self._ws_classic_fallback(func_name, desc, params, attrs_ws)
        if self._transport.drain_queued_close():  # type: ignore[attr-defined]
            # Auth passed and the server then closed the WebSocket. The frame shape
            # is the accepted one, so this is the server declining to carry the
            # session rather than a malformed request. Fall back to classic TCP.
            return self._ws_classic_fallback(func_name, desc, params, attrs_ws)
        self._session.complete_ws_first_call(attributes=attrs_ws, codepage="4103")
        # Cache the descriptor now that the attributes are on the session.
        ws_key = self._metadata_cache_key
        if ws_key:
            self._cache.put(ws_key, desc)

        # Step 2: the invoke. No session key -- a reference client's invoke carries
        # no 0x0136, and the server never issued one to echo.
        invoke_msg = _build_ws_invoke_frame(func_name, desc, params)
        try:
            self._transport.send_message(invoke_msg)
            invoke_resp = _join_response_frames(self._transport.recv_message, func_name)
        except (OSError, EOFError) as exc:
            raise CommunicationError(str(exc), original_exception=exc) from exc
        except WebSocketError:
            # WS close arrived after step 1 (different TCP segment than LOGON response).
            # Same root cause; fall back to classic RFC.
            return self._ws_classic_fallback(func_name, desc, params, attrs_ws)
        # A wRFC response is a classic response TLV stream without the GW header,
        # so the classic parser reads it. Confirmed against reference captures:
        # the metadata reply, the logon reply and a UCON rejection all parse, the
        # last one surfacing as the ABAP error it is.
        # The request registers each table with a DM id, as on the classic path, so
        # the server may answer with the changes to it (0x0333/0x0334/0x0336)
        # instead of the table: live 2026-12-15, kernel 916, STFC_STRUCTURE's
        # RFCTABLE over WebSocket. Without the ids and the rows sent the changes
        # were dropped and the table was missing from the result.
        result = parse_invoke_response(invoke_resp, desc, dm_table_ids(desc, params), params)
        return _convert_date_time_fields(result, desc)

    def call(self, func_name: str, **params: object) -> dict[str, Any]:
        """Invoke an RFC function module and return a native-typed dict (CLIENT-01..07).

        Protocol:
          1. Acquire the single-in-flight lock (TRANS-04).
          2. Require READY state; flip to IN_CALL.
          3. Resolve sys_id from session attributes for the cache key.
          4. Fetch the FunctionDesc via the metadata cache or bootstrap invoke (D-21).
          5. Build the invoke TLV (build_invoke_request, direction-routed).
          6. Send + recv via the transport seam.
          7. Parse the response (parse_invoke_response) → dict.
          8. Apply DATE/TIME post-processing (D-24): str → datetime.date/time or None.
          9. Always restore READY in finally (even on exception).

        Raises:
            AbapApplicationError: propagated from parse_invoke_response.
            AbapSystemFailure: propagated from parse_invoke_response.
            CommunicationError: wraps OSError and EOFError from the transport (CLIENT-06).
            ValueError: propagated for malformed response TLV.

        Credentials are never logged (threat T-04-CRED).
        For classic TCP connections, delegates to the async core via _LoopThread (D-07).
        """
        if self._async_conn is not None and self._loop_thread is not None:
            return cast(
                dict[str, Any], self._loop_thread.run(self._async_conn.call(func_name, **params))
            )
        # Copied and bounded before anything else (#86). The delegated path above
        # does the same in the async core.
        params = snapshot_params(params, self._call_limits)
        with self._lock:
            # WS lazy-LOGON: in WS_PENDING the first call sends LOGON+GFI combined
            # (inside _call_bootstrap), then sends the actual function as a subsequent
            # invoke.  In all other states the normal READY guard applies.
            ws_pending = self._is_ws() and self._session.state is SessionState.WS_PENDING
            if not ws_pending:
                self._session._require_state(SessionState.READY)
                self._session.mark_in_call()
            # Metrics were recorded only on the async core, which classic TCP
            # delegates to. The wRFC and SNC paths run here instead, so a
            # ConnectionMetrics on either reported zero calls however many were
            # made -- a metric that is quietly absent is worse than one that is
            # obviously missing, because a dashboard showing nothing looks like
            # an idle connection rather than a broken counter.
            _started = time.perf_counter()
            self._last_server_duration_s = None
            _sent_before = getattr(self._transport, "bytes_sent", 0)
            _received_before = getattr(self._transport, "bytes_received", 0)
            _failed = True
            try:
                # WS_PENDING fast-path: if the target function is in _WRFC_BUILTIN_DESCS,
                # name it in the LOGON frame directly -- the LOGON runs the function
                # it names, so this avoids GFI and answers in one round-trip.
                if ws_pending:
                    builtin = _WRFC_BUILTIN_DESCS.get(func_name.upper())
                    if builtin is not None:
                        _direct = self._ws_direct_logon_call(
                            func_name.upper(), builtin, dict(params)
                        )
                        _failed = False
                        return _direct

                # Fetch FunctionDesc (cache or bootstrap round-trip, D-21).
                # In WS_PENDING, _call_bootstrap sends LOGON+RFC_GET_FUNCTION_INTERFACE
                # and advances the session to READY before returning.
                with _retire_on_lost_connection(self._session, func_name):
                    desc = get_function_desc(self, func_name, cache=self._cache)

                # After get_function_desc, session is READY regardless of the ws_pending
                # path.  Mark IN_CALL now for the actual function invoke that follows.
                if ws_pending:
                    self._session.mark_in_call()

                if self._is_ws():
                    # wRFC: raw-TLV invoke over WebSocket (no GW header, no COM_HEAD).
                    ws_params = dict(params)
                    frame = _build_ws_invoke_frame(func_name, desc, ws_params)
                    with _fail_closed(self._session, func_name):
                        self._transport.send_message(frame)
                        response = _join_response_frames(self._transport.recv_message, func_name)
                        self._last_server_duration_s = extract_server_duration(
                            response, _kernel_rel(self._session)
                        )
                        # Table changes, as on the classic path (see _ws_direct_logon_call).
                        result = parse_invoke_response(
                            response, desc, dm_table_ids(desc, ws_params), ws_params
                        )
                else:
                    # Classic GW-framed invoke (TCP / SNC).
                    call_params = _filter_call_params(
                        func_name,
                        desc,
                        dict(params),
                        strict=self._strict_params,
                        seen=self._dropped_params_seen,
                    )
                    request_tlv = build_invoke_request(
                        func_name,
                        desc,
                        call_params,
                        basxml=desc.basxml and self._basxml,
                        columns=_agreed_format(self._session),
                    )
                    dm_names = dm_table_ids(desc, call_params)
                    handle = self._session.handle or b"        "
                    request = self._build_invoke_frame(
                        handle, request_tlv, conn_idx=self._session.conn_idx
                    )
                    with _fail_closed(self._session, func_name):
                        self._send_invoke_frame(request)
                        tlv_response = _join_response_frames(
                            self._transport.recv_message, func_name
                        )
                        self._last_server_duration_s = extract_server_duration(
                            tlv_response, _kernel_rel(self._session)
                        )
                        result = parse_invoke_response(tlv_response, desc, dm_names, call_params)

                result = _convert_date_time_fields(result, desc)
                _failed = False
                return result
            except (OSError, EOFError) as exc:
                raise CommunicationError(str(exc), original_exception=exc) from exc
            finally:
                # Recorded on the failure path too: a view that counts only
                # successes hides exactly the trend worth alerting on.
                self.metrics.record(
                    CallStats(
                        func_name=func_name,
                        duration_s=time.perf_counter() - _started,
                        request_bytes=getattr(self._transport, "bytes_sent", 0) - _sent_before,
                        response_bytes=(
                            getattr(self._transport, "bytes_received", 0) - _received_before
                        ),
                        failed=_failed,
                        server_duration_s=self._last_server_duration_s,
                    )
                )
                # Only flip IN_CALL → READY; skip if state is WS_PENDING (auth failed
                # before mark_in_call was ever called) or READY (post-exception cleanup).
                if self._session.state is SessionState.IN_CALL:
                    self._session.mark_ready()

    # ------------------------------------------------------------------ #
    # Transactional RFC (tRFC / qRFC) client methods — TRFC-01/02/04    #
    # D-06: all client methods live on Connection directly.              #
    # ------------------------------------------------------------------ #

    def create_tid(self) -> str:
        """Generate a 24-character Transaction ID (TID) for tRFC / qRFC calls.

        Uses local UUID generation: this method does NOT require an open connection and may be called before
        ``connect()`` or after the connection is closed.

        The returned TID is ``uuid4().hex[:24].upper()``: 24 uppercase hex characters,
        the same length and character set as every TID seen live (the TIDs SAP itself
        issues are uppercase hex fields, docs/protocol/trfc.md). A server also runs calls
        under TIDs of the other characters saprfclib accepts (live probe, 2026-11-27).

        Returns:
            A 24-character uppercase string suitable for use as a TID.
        """
        return uuid.uuid4().hex[:24].upper()

    def call_transactional(
        self,
        func_name: str,
        *,
        tid: str,
        queue: str | None = None,
        **params: object,
    ) -> None:
        """Submit ``func_name(**params)`` as a tRFC call, or a qRFC call into ``queue``.

        The call is serialized and sent inside ``ARFC_DEST_SHIP`` under ``tid``, as
        the reference client sends it (docs/protocol/trfc.md). The server runs it
        once per TID: a resubmit with the same TID after a lost reply is not run
        again. Nothing comes back -- success is the absence of an exception.

        Never confirms (Pitfall 3 / D-04): call ``confirm_tid(tid)`` once the
        submit has returned, which lets the server forget the TID.

        Args:
            func_name:  The function module to run, e.g. ``"STFC_CONNECTION"``.
            tid:        24-character TID, e.g. from ``create_tid()``.
            queue:      qRFC queue name (1-24 characters); None for tRFC.
            **params:   The function module's importing, changing and tables
                        parameters, as for ``call()``.

        Raises:
            ValueError:          ``tid`` or ``queue`` is malformed, or ``params``
                                 names a parameter the module does not have.
            NotImplementedError: over WebSocket RFC, which has no tRFC capture.
            CommunicationError:  the transport failed.
            AbapApplicationError / AbapSystemFailure: the server refused it.
        """
        # Classic TCP path: delegate to async core for retry behaviour (D-07).
        if self._async_conn is not None and self._loop_thread is not None:
            self._loop_thread.run(
                self._async_conn.call_transactional(func_name, tid=tid, queue=queue, **params)
            )
            return
        params = snapshot_params(params, self._call_limits)  # #86, as in call()
        if self._is_ws():
            raise NotImplementedError(
                "tRFC over WebSocket RFC: no capture of a submit over a WebSocket "
                "connection exists, so its framing is unknown (docs/protocol/trfc.md)"
            )
        with self._lock:
            self._session._require_state(SessionState.READY)
            self._session.mark_in_call()
            try:
                with _retire_on_lost_connection(self._session, func_name):
                    desc = get_function_desc(self, func_name, cache=self._cache)
                ship = get_function_desc(self, _ARFC_DEST_SHIP, cache=self._cache)
                call_params = _filter_call_params(
                    func_name,
                    desc,
                    dict(params),
                    strict=self._strict_params,
                    seen=self._dropped_params_seen,
                )
                origin = _trfc_origin(self._session)
                payload = build_trfc_call(func_name.upper(), desc, call_params, origin)
                request_tlv = build_trfc_request(
                    tid, [(func_name.upper(), payload)], ship, origin, queue=queue
                )
                handle = self._session.handle or b"        "
                request = self._build_invoke_frame(
                    handle, request_tlv, conn_idx=self._session.conn_idx
                )
                # A failed send or an unread reply leaves the stream out of step:
                # retire the session instead of handing it back READY (#75).
                with _fail_closed(self._session, func_name):
                    self._send_invoke_frame(request)
                    response = _join_response_frames(self._transport.recv_message, func_name)
                raise_for_rfc_error(_strip_gw_header(response))
            finally:
                if self._session.state is SessionState.IN_CALL:
                    self._session.mark_ready()

    def confirm_tid(self, tid: str) -> None:
        """Confirm a TID after its submit returned (TRFC-02 / D-04).

        Sends ``API_CLEAR_TID``, as the reference client does
        (docs/protocol/trfc.md). The server then forgets the TID, and with it the
        protection against running the call a second time -- so confirm only a TID
        whose ``call_transactional`` returned without an exception.

        Separate from ``call_transactional`` on purpose (Pitfall 3 / D-04):
        bundling submit and confirm breaks exactly-once delivery when the reply to
        the submit is lost.

        Raises:
            ValueError:          ``tid`` is malformed.
            CommunicationError:  the transport failed.
        """
        # Classic TCP path: delegate to async core (D-07).
        if self._async_conn is not None and self._loop_thread is not None:
            self._loop_thread.run(self._async_conn.confirm_tid(tid))
            return
        with self._lock:
            self._session._require_state(SessionState.READY)
            self._session.mark_in_call()
            try:
                request_tlv = build_trfc_confirm_request(tid)
                handle = self._session.handle or b"        "
                request = self._build_invoke_frame(
                    handle, request_tlv, conn_idx=self._session.conn_idx
                )
                # A failed send or an unread reply leaves the stream out of step:
                # retire the session instead of handing it back READY (#75).
                with _fail_closed(self._session, "API_CLEAR_TID"):
                    self._send_invoke_frame(request)
                    response = _join_response_frames(self._transport.recv_message, "API_CLEAR_TID")
                raise_for_rfc_error(_strip_gw_header(response))
            finally:
                if self._session.state is SessionState.IN_CALL:
                    self._session.mark_ready()

    # ------------------------------------------------------------------ #
    # bgRFC client methods — TRFC-05/06                                   #
    # D-06: all client methods live on Connection directly.              #
    # ------------------------------------------------------------------ #

    def create_unit(
        self,
        uid: str | None = None,
        queues: list[str] | None = None,
    ) -> _UnitHandle:
        """Create a bgRFC unit context manager (TRFC-05 / D-05).

        Returns a one-shot context manager (``_UnitHandle``) that buffers
        ``unit.call("FM", **params)`` invocations.  On ``__exit__`` with no
        exception, the buffered calls are submitted as a single atomic LUW
        via BGRFC_DEST_SHIP.  On exception inside the with-block, the unit
        is abandoned and NO submit frame is sent (Pitfall 6).

        Unit type (Pitfall 5):
          - ``'T'`` when ``queues`` is empty or None (synchronous unit)
          - ``'Q'`` when ``queues`` is non-empty (queued unit)
        The type is stored on the handle so ``confirm_unit`` / ``get_unit_state``
        can pass the correct ``RFC_UNIT_IDENTIFIER`` to the backend.

        UnitID generation: when ``uid`` is None, generates a 32-char uppercase
        hex UnitID via ``uuid4().hex.upper()``: the display form of the 16-byte unit ID
        that travels on the wire (live bgRFC submit, docs/protocol/trfc.md).

        Args:
            uid:    32-char uppercase hex UnitID; generated if None.
            queues: List of queue names. Empty/None → unit_type 'T'.

        Returns:
            ``_UnitHandle`` context manager.  Use as::

                with conn.create_unit(queues=["Q1"]) as unit:
                    unit.call("FM1", PARAM=val)
                    unit.call("FM2", PARAM=val)
                # On clean exit → BGRFC_DEST_SHIP frame submitted atomically.
                # On exception → unit abandoned, no submit.

        Mirrors the NW RFC SDK's public unit API (RfcCreateUnit, RfcInvokeInUnit,
        RfcSubmitUnit) as a context manager, D-05.
        """
        if uid is None:
            uid = uuid.uuid4().hex.upper()
        unit_type = "Q" if (queues and len(queues) > 0) else "T"
        return _UnitHandle(
            connection=self,
            uid=uid,
            unit_type=unit_type,
            queues=queues or [],
        )

    def _submit_unit(
        self,
        uid: str,
        unit_type: str,
        queues: list[str],
        buffered_calls: list[tuple[str, dict[str, Any]]],
    ) -> None:
        """Internal: submit the buffered unit as a BGRFC_DEST_SHIP call.

        Called by ``_UnitHandle.__exit__`` on clean exit (no exception).
        Reuses the lock envelope + ``_build_invoke_frame`` — same pattern as
        ``call_transactional``.

        Raises:
            CommunicationError:  Wraps OSError/EOFError from the transport.
        """
        # Classic TCP path: delegate to async core for retry behaviour (D-07).
        if self._async_conn is not None and self._loop_thread is not None:
            self._loop_thread.run(
                self._async_conn._submit_unit(uid, unit_type, queues, buffered_calls)
            )
            return
        with self._lock:
            self._session._require_state(SessionState.READY)
            self._session.mark_in_call()
            try:
                ship = get_function_desc(self, _BGRFC_DEST_SHIP, cache=self._cache)
                calls = []
                for func_name, params in buffered_calls:
                    with _retire_on_lost_connection(self._session, func_name):
                        desc = get_function_desc(self, func_name, cache=self._cache)
                    calls.append(
                        (
                            func_name,
                            desc,
                            _filter_call_params(
                                func_name,
                                desc,
                                dict(params),
                                strict=self._strict_params,
                                seen=self._dropped_params_seen,
                            ),
                        )
                    )
                request_tlv = _bgrfc_request_tlv(self._session, ship, uid, unit_type, queues, calls)
                handle = self._session.handle or b"        "
                request = self._build_invoke_frame(
                    handle, request_tlv, conn_idx=self._session.conn_idx
                )
                # A failed send or an unread reply leaves the stream out of step:
                # retire the session instead of handing it back READY (#75).
                with _fail_closed(self._session, "BGRFC_DEST_SHIP"):
                    self._send_invoke_frame(request)
                    response = _join_response_frames(
                        self._transport.recv_message, "BGRFC_DEST_SHIP"
                    )
                # The submit has no EXPORTING params, but the reply still reports
                # whether the backend took the unit. Reading one frame and
                # discarding it, as this did, hid two failures: a refusal read as
                # success, and a reply spanning more than one frame left the rest
                # in the socket for the next call to parse as TLV -- which is how
                # a later RFC_READ_TABLE came back as "malformed TLV: tag 0x2a45",
                # the ASCII of an error string.
                raise_for_rfc_error(_strip_gw_header(response))
            finally:
                if self._session.state is SessionState.IN_CALL:
                    self._session.mark_ready()

    def confirm_unit(self, unit_id: str, unit_type: str = "T") -> None:
        """Confirm a bgRFC unit as a distinct lifecycle step (TRFC-06 / D-05).

        Sends BGRFC_DEST_CONFIRM to the backend.  After this call the backend
        can clean up the unit state.  The ``unit_type`` must match the type
        used at submit time (Pitfall 5).

        ``RFC_UNIT_NOT_FOUND`` after confirm means the backend already cleaned
        up — treat as success (anti-pattern: never resend on NOT_FOUND after
        confirm, T-06-U04).

        Args:
            unit_id:   32-char uppercase hex UnitID.
            unit_type: 'T' or 'Q' (must match submit-time unit_type, Pitfall 5).

        Raises:
            ValueError:          If ``unit_id`` is not a valid 32-char hex UnitID.
            CommunicationError:  Wraps OSError/EOFError from the transport.

        ``BGRFC_DEST_CONFIRM`` is a remote-enabled function module on A4H; its
        parameters are those the server's metadata declares (docs/protocol/trfc.md).
        """
        # Classic TCP path: delegate to async core (D-07).
        if self._async_conn is not None and self._loop_thread is not None:
            self._loop_thread.run(self._async_conn.confirm_unit(unit_id, unit_type))
            return
        # Driven through the ordinary call path. This module's signature is one
        # the dictionary describes -- UNIT_ID as BYTE(16), UNIT_KIND as INT4 --
        # so the normal encoder handles it. The bespoke builder this replaced
        # sent parameters that do not exist: BGRFC_UNIT_ID as 32 hex characters
        # in UTF-16LE, and BGRFC_UNIT_TYPE as the character 'T' or 'Q'.
        self.call(
            "BGRFC_DEST_CONFIRM",
            UNIT_ID=bgrfc_unit_id_bytes(unit_id),
            UNIT_KIND=bgrfc_unit_kind(unit_type),
        )

    def rollback_unit(self, unit_id: str, unit_type: str = "T") -> None:
        """Signal that a bgRFC unit should be rolled back (TRFC-06).

        Informs the backend that the unit should be treated as rolled back
        (re-send may be required).  This is distinct from ``confirm_unit``
        and does NOT remove the unit from the backend's state tables.

        Args:
            unit_id:   32-char uppercase hex UnitID.
            unit_type: 'T' or 'Q' (must match submit-time unit_type, Pitfall 5).

        Raises:
            ValueError:          If ``unit_id`` is not a valid 32-char hex UnitID.
            CommunicationError:  Wraps OSError/EOFError from the transport.

        Mirrors the NW RFC SDK's public RfcDestroyUnit; D-05.
        """
        # Classic TCP path: delegate to async core (D-07).
        if self._async_conn is not None and self._loop_thread is not None:
            self._loop_thread.run(self._async_conn.rollback_unit(unit_id, unit_type))
            return
        # bgRFC rollback from the client side sends a state query/notification;
        # the authoritative rollback happens on the server side (server-side
        # on_rollback callback).  Client-side rollback records intent and does NOT
        # submit (consistent with Pitfall 3 — never bundle submit+rollback).
        # This call is a no-op over the wire when the transport is not live
        # (OG-06-02 gate); the pattern is documented here for completeness.
        # There is no client-side rollback module. A state query is issued so the
        # unit id is validated against the backend and the caller learns where the
        # unit actually stands, which is the only honest thing available here.
        self.get_unit_state(unit_id, unit_type)

    def get_unit_state(self, unit_id: str, unit_type: str = "T") -> UnitState:
        """Query the current state of a bgRFC unit on the backend (TRFC-06).

        Sends BGRFC_CHECK_UNIT_STATE_SERVER and maps the response to a
        ``UnitState`` enum value.

        ``RFC_UNIT_NOT_FOUND`` after a confirmed unit is treated as success
        (state is already ``CONFIRMED`` — do not resend, T-06-U04).

        Args:
            unit_id:   32-char uppercase hex UnitID.
            unit_type: 'T' or 'Q' (must match submit-time unit_type, Pitfall 5).

        Returns:
            A ``UnitState`` enum value.

        Raises:
            ValueError:          If ``unit_id`` is not a valid 32-char hex UnitID.
            CommunicationError:  Wraps OSError/EOFError from the transport.

        ``BGRFC_CHECK_UNIT_STATE_SERVER`` is a remote-enabled function module on A4H;
        its parameters are those the server's metadata declares (docs/protocol/trfc.md).
        """
        # Classic TCP path: delegate to async core (D-07).
        if self._async_conn is not None and self._loop_thread is not None:
            return cast(
                UnitState,
                self._loop_thread.run(self._async_conn.get_unit_state(unit_id, unit_type)),
            )
        # Driven through the ordinary call path. This module's signature is one
        # the dictionary describes -- UNIT_ID as BYTE(16), UNIT_KIND as INT4 --
        # so the normal encoder handles it. The bespoke builder this replaced
        # sent parameters that do not exist: BGRFC_UNIT_ID as 32 hex characters
        # in UTF-16LE, and BGRFC_UNIT_TYPE as the character 'T' or 'Q'.
        result = self.call(
            "BGRFC_CHECK_UNIT_STATE_SERVER",
            UNIT_ID=bgrfc_unit_id_bytes(unit_id),
            UNIT_KIND=bgrfc_unit_kind(unit_type),
        )
        raw = result.get("STATE")
        if not isinstance(raw, int):
            raise TransactionalError(
                f"BGRFC_CHECK_UNIT_STATE_SERVER returned no integer STATE for {unit_id}; "
                f"got {type(raw).__name__}"
            )
        name, recognised = unit_state_from_wire(raw)
        if not recognised:
            raise TransactionalError(
                f"BGRFC_CHECK_UNIT_STATE_SERVER answered STATE={raw} for {unit_id}, a "
                "value this library has no meaning for. Reported rather than guessed: "
                "the parser this replaced answered NOT_FOUND for anything it could not "
                "read, so an unrecognised state was indistinguishable from a unit the "
                "backend has no record of."
            )
        return UnitState[name]

    @staticmethod
    def _parse_unit_state_response(response: bytes) -> UnitState:
        """Parse a BGRFC_CHECK_UNIT_STATE_SERVER response into a UnitState enum.

        The backend returns the state as a CHAR parameter (BGRFC_STATE) in the
        response TLV.  Map the string value to UnitState.
        When no recognisable state is found (offline or unknown value), return
        UnitState.NOT_FOUND (safe default — caller can treat as not yet committed).

        Mapping (RFC_UNIT_STATE → UnitState):
          0 / 'NOT_FOUND'  → UnitState.NOT_FOUND
          1 / 'IN_PROCESS' → UnitState.IN_PROCESS
          2 / 'COMMITTED'  → UnitState.COMMITTED
          3 / 'ROLLED_BACK'→ UnitState.ROLLED_BACK
          4 / 'CONFIRMED'  → UnitState.CONFIRMED
        """
        if not response:
            return UnitState.NOT_FOUND
        from saprfclib.invoke import _decode_utf16le

        try:
            for name, val in _extract_name_value_pairs(response):
                if name.upper() in ("BGRFC_STATE", "STATE", "UNIT_STATE"):
                    state_str = _decode_utf16le(val).strip()
                    _state_map = {
                        "0": UnitState.NOT_FOUND,
                        "NOT_FOUND": UnitState.NOT_FOUND,
                        "1": UnitState.IN_PROCESS,
                        "IN_PROCESS": UnitState.IN_PROCESS,
                        "2": UnitState.COMMITTED,
                        "COMMITTED": UnitState.COMMITTED,
                        "3": UnitState.ROLLED_BACK,
                        "ROLLED_BACK": UnitState.ROLLED_BACK,
                        "4": UnitState.CONFIRMED,
                        "CONFIRMED": UnitState.CONFIRMED,
                    }
                    return _state_map.get(state_str.upper(), UnitState.NOT_FOUND)
        except Exception:
            pass
        return UnitState.NOT_FOUND

    def retry_parked(self, tid: str) -> None:
        """Re-send a parked tRFC call from the durable store (D-03b — sync delegation).

        Delegates to :meth:`AsyncConnection.retry_parked` via the background event
        loop (D-07).  Only available for classic TCP connections (``_async_conn`` is
        set).  Raises :class:`~saprfclib.exceptions.TransactionalError` for SNC/wRFC
        paths where no async core is present.
        """
        from saprfclib.exceptions import TransactionalError

        if self._async_conn is not None and self._loop_thread is not None:
            self._loop_thread.run(self._async_conn.retry_parked(tid))
            return
        raise TransactionalError("retry_parked is only available on classic TCP connections")

    def retry_parked_unit(self, unit_id: str, unit_type: str = "T") -> None:
        """Re-send a parked bgRFC unit from the durable store (D-03b — sync delegation).

        Delegates to :meth:`AsyncConnection.retry_parked_unit` via the background
        event loop (D-07).  Only available for classic TCP connections.
        """
        from saprfclib.exceptions import TransactionalError

        if self._async_conn is not None and self._loop_thread is not None:
            self._loop_thread.run(self._async_conn.retry_parked_unit(unit_id, unit_type))
            return
        raise TransactionalError("retry_parked_unit is only available on classic TCP connections")

    def __enter__(self) -> Connection:
        """Enter a ``with`` block; the connection is already open.

        AsyncConnection has had ``__aenter__``/``__aexit__`` since it was written.
        Without the sync pair every caller writes the same ``try/finally: close()``,
        and the one who forgets leaks a connection and the gateway conversation with
        it. close() is idempotent, so an early close inside the block is harmless.
        """
        return self

    def __exit__(self, *exc: object) -> None:
        """Close on the way out, whether or not the block raised."""
        self.close()

    def close(self) -> None:
        """Close the connection; safe to call in ANY state including partial/error.

        Suppresses every exception from the (future) RFC-layer close frame, then
        unconditionally marks the session CLOSED and closes the transport
        (TRANS-06). Idempotent: closing an already-closed connection never raises.
        For classic TCP connections, delegates to the async core then stops the
        background event loop (D-07).
        """
        if self._async_conn is not None and self._loop_thread is not None:
            try:
                self._loop_thread.run(self._async_conn.close())
            except Exception:
                pass
            finally:
                self._loop_thread.close()
                self._async_conn = None
                self._loop_thread = None
                # Mark session CLOSED so subsequent ping/call raise ValueError.
                self._session._state = SessionState.CLOSED
            return
        try:
            # Phase 4 will send an RFC-layer close frame here when in a clean state.
            pass
        except Exception:
            pass
        finally:
            self._session._state = SessionState.CLOSED
            self._transport.close()


class _UnitHandle:
    """One-shot bgRFC unit context manager (D-05 / TRFC-05).

    Created by ``Connection.create_unit()``.  Buffers ``unit.call()`` invocations
    and submits them atomically via BGRFC_DEST_SHIP on ``__exit__`` (no exception).
    On exception inside the with-block, the unit is abandoned — nothing is submitted.

    This is intentionally a one-shot context manager: after ``__exit__``, the
    handle is consumed and must not be reused.  Create a new unit for each
    logical unit of work (LUW).

    Public surface:
      ``unit_id``   — the 32-char uppercase hex UnitID.
      ``unit_type`` — 'T' (no queues) or 'Q' (queues given).
      ``unit.call(func_name, **params)`` — buffer a call (returns None, Pitfall 6).
    """

    def __init__(
        self,
        connection: Connection,
        uid: str,
        unit_type: str,
        queues: list[str],
    ) -> None:
        self._connection = connection
        self._uid = uid
        self._unit_type = unit_type
        self._queues = queues
        # Each entry is (func_name, params_dict) — buffered via unit.call()
        self._buffered: list[tuple[str, dict[str, Any]]] = []
        self._submitted: bool = False

    @property
    def unit_id(self) -> str:
        """The 32-char uppercase hex UnitID (RFC_UNITID_LN=32)."""
        return self._uid

    @property
    def unit_type(self) -> str:
        """Unit type: 'T' (no queues) or 'Q' (queues given)."""
        return self._unit_type

    def call(self, func_name: str, **params: object) -> None:
        """Buffer a call to the given function module (RfcInvokeInUnit).

        Nothing executes at this point — the call is serialized into the unit's
        internal buffer.  Execution occurs atomically when the with-block exits
        cleanly (``__exit__`` with no exception) by ``_submit_unit``.

        Returns None always (Pitfall 6: the call is buffered, not executed; there
        is no result to return here).

        Args:
            func_name: The ABAP function module name to call.
            **params:  Key/value params for the function module.
        """
        # A copy, not dict(params): the unit is sent later, and rows the caller changes
        # in between must not change what is sent (#86).
        self._buffered.append(
            (func_name, snapshot_params(params, getattr(self._connection, "_call_limits", None)))
        )
        return None

    def __enter__(self) -> _UnitHandle:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: object,
    ) -> Literal[False]:
        """Submit the unit on clean exit; abandon on exception.

        On no exception (``exc_type is None``): hands the buffered calls to
        ``Connection._submit_unit``, which serializes them into BGRFC_DEST_SHIP's
        SDATA against the server's metadata (#34). Exactly ONE submit frame is emitted
        (atomic LUW).

        On exception: the unit is abandoned.  No submit frame is sent.
        ``exc_type is not None`` → do NOT suppress the exception (return False).

        Mirrors the NW RFC SDK's public RfcSubmitUnit.
        """
        if exc_type is not None:
            # Exception inside with-block: abandon unit, do not submit.
            # Return False so the exception propagates.
            return False

        if self._submitted:
            # Already submitted (shouldn't happen with one-shot design, but guard).
            return False

        self._submitted = True

        # Serialized at submit, against the server's metadata (#34).

        self._connection._submit_unit(
            self._uid,
            self._unit_type,
            self._queues,
            self._buffered,
        )
        return False


class _AsyncUnitHandle:
    """One-shot async bgRFC unit context manager for AsyncConnection (D-05 / TRFC-05).

    Created by :meth:`AsyncConnection.create_unit`.  Buffers ``unit.call()``
    invocations and submits them atomically via BGRFC_DEST_SHIP on ``__aexit__``
    with no exception.  On exception inside the async with-block, the unit is
    abandoned — nothing is submitted.

    Public surface:
      ``unit_id``    — the 32-char uppercase hex UnitID.
      ``unit_type``  — 'T' (no queues) or 'Q' (queues given).
      ``unit.call(func_name, **params)`` — buffer a call (returns None, Pitfall 6).
    """

    def __init__(
        self,
        connection: AsyncConnection,
        uid: str,
        unit_type: str,
        queues: list[str],
    ) -> None:
        self._connection = connection
        self._uid = uid
        self._unit_type = unit_type
        self._queues = queues
        self._buffered: list[tuple[str, dict[str, Any]]] = []
        self._submitted: bool = False

    @property
    def unit_id(self) -> str:
        """The 32-char uppercase hex UnitID (RFC_UNITID_LN=32)."""
        return self._uid

    @property
    def unit_type(self) -> str:
        """Unit type: 'T' (no queues) or 'Q' (queues given)."""
        return self._unit_type

    def call(self, func_name: str, **params: object) -> None:
        """Buffer a call to the given function module (RfcInvokeInUnit).

        Nothing executes at this point — the call is serialized into the unit's
        internal buffer.  Execution occurs atomically when the async with-block
        exits cleanly (``__aexit__`` with no exception) by ``_submit_unit``.

        Returns None always (Pitfall 6).
        """
        # A copy, not dict(params): the unit is sent later, and rows the caller changes
        # in between must not change what is sent (#86).
        self._buffered.append(
            (func_name, snapshot_params(params, getattr(self._connection, "_call_limits", None)))
        )
        return None

    async def __aenter__(self) -> _AsyncUnitHandle:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: object,
    ) -> bool:
        """Submit the unit on clean exit; abandon on exception.

        Mirrors :meth:`_UnitHandle.__exit__` but awaits :meth:`AsyncConnection._submit_unit`.
        On exception: unit abandoned, exc_type is not None → return False.
        On clean exit: serialize buffered calls → await _submit_unit (retry loop).
        Returns False to not suppress exceptions.
        """
        if exc_type is not None:
            return False

        if self._submitted:
            return False

        self._submitted = True

        await self._connection._submit_unit(
            self._uid,
            self._unit_type,
            self._queues,
            self._buffered,
        )
        return False


# --------------------------------------------------------------------------- #
# SOCKS5 proxy wiring (issue #51, D-39/40/41)                                  #
# --------------------------------------------------------------------------- #
def _validate_proxy_args(
    proxy_type: str | None,
    proxy_host: str | None,
    proxy_port: int | None,
    socket_factory: Callable[[str, int], socket.socket] | None,
    *,
    wshost: str | None,
    gwhost: str | None = None,
) -> None:
    """Reject contradictory proxy configuration before any connection is opened.

    ``proxy_type`` and ``socket_factory`` are two spellings of the same seam
    (D-39), so only one may be set. SOCKS5 belongs to the raw-TCP paths; the
    WebSocket (wRFC) path has its own HTTP CONNECT proxy via ``ws_proxy_*``.

    Emits a warning when a SOCKS5 proxy is used without ``gwhost`` — through a
    Cloud Connector ``ashost`` is usually a virtual host the gateway cannot
    resolve, which fails mid-handshake with ``hostname '…' unknown`` (issue #51).
    """
    if proxy_type is not None and socket_factory is not None:
        raise ValueError("pass either proxy_type or socket_factory, not both")
    if wshost is not None and (proxy_type is not None or socket_factory is not None):
        raise ValueError(
            "proxy_type/socket_factory do not apply to the wRFC (wshost) path; "
            "use ws_proxy_host/ws_proxy_port for an HTTP CONNECT proxy there"
        )
    if proxy_type is not None:
        if proxy_type != "socks5":
            raise ValueError(f"unsupported proxy_type {proxy_type!r}; only 'socks5' is supported")
        if proxy_host is None or proxy_port is None:
            raise ValueError("proxy_host and proxy_port are required when proxy_type='socks5'")
        if gwhost is None:
            warnings.warn(
                "connecting through a SOCKS5 proxy without gwhost: if ashost is a "
                "virtual host (e.g. a Cloud Connector vhost) the SAP gateway cannot "
                "resolve it and the handshake fails with \"hostname '...' unknown\". "
                "Set gwhost to the SAP system's internal hostname. See "
                "docs/protocol/socks5.md.",
                stacklevel=3,
            )


def _resolve_proxy_jwt(
    proxy_jwt: str | None,
    proxy_client_id: str | None,
    proxy_client_secret: str | None,
    proxy_token_url: str | None,
    *,
    connect_timeout: float | None,
) -> str | None:
    """Return the JWT for the SAP 0x80 SOCKS5 method, or ``None`` for no-auth (0x00).

    An explicit ``proxy_jwt`` wins. Otherwise, if any of the OAuth triple is given,
    all three are required and a ``client_credentials`` token is fetched (D-41).
    When nothing is supplied the trusted-mode no-authentication path is used.

    The secret is never logged; see :func:`saprfclib.socks5.fetch_connectivity_token`.
    """
    if proxy_jwt is not None:
        return proxy_jwt
    if proxy_client_id or proxy_client_secret or proxy_token_url:
        if not (proxy_client_id and proxy_client_secret and proxy_token_url):
            raise ValueError(
                "proxy_client_id, proxy_client_secret and proxy_token_url must be "
                "set together to fetch a SOCKS5 JWT"
            )
        from saprfclib.socks5 import fetch_connectivity_token

        return fetch_connectivity_token(
            proxy_token_url,
            proxy_client_id,
            proxy_client_secret,
            timeout=connect_timeout if connect_timeout is not None else 10.0,
        )
    return None


def _make_socks5_socket_factory(
    proxy_host: str,
    proxy_port: int,
    *,
    jwt: str | None,
    scc_location_id: str,
    connect_timeout: float | None,
    read_timeout: float | None,
) -> Callable[[str, int], socket.socket]:
    """Build a ``socket_factory`` that reaches ``(host, port)`` through a SOCKS5 proxy."""
    from saprfclib.socks5 import socks5_connect

    def _factory(host: str, port: int) -> socket.socket:
        return socks5_connect(
            proxy_host,
            proxy_port,
            host,
            port,
            jwt=jwt,
            scc_location_id=scc_location_id,
            connect_timeout=connect_timeout,
            read_timeout=read_timeout,
        )

    return _factory


def connect(
    ashost: str,
    sysnr: str | int,
    client: str,
    user: str | None = None,
    passwd: str | None = None,
    *,
    lang: str = _DEFAULT_LANG,
    mysapsso2: str | None = None,
    strict_params: bool = False,
    allow_restricted_logon: bool = False,
    call_limits: CallLimits | None = None,
    basxml: bool = True,
    serialization: Literal["classic", "columns", "columns-zlib"] = "classic",
    timeout: float | None = None,
    connect_timeout: float | None = DEFAULT_CONNECT_TIMEOUT,
    read_timeout: float | None = DEFAULT_READ_TIMEOUT,
    metadata_cache: MetadataCache | None = None,
    metadata_cache_key: str | None = None,
    saprouter: str | None = None,
    mshost: str | None = None,
    msserv: int | str | None = None,
    ms_http_port: int | str | None = None,
    ms_use_http: bool = True,
    sysid: str | None = None,
    group: str | None = None,
    port: int | None = None,
    wshost: str | None = None,
    wsport: int | None = None,
    ws_path: str | None = None,
    ws_proxy_host: str | None = None,
    ws_proxy_port: int | None = None,
    ws_proxy_user: str | None = None,
    ws_proxy_pass: str | None = None,
    ws_tls_verify: bool = True,
    ws_tls: bool = True,
    proxy_type: str | None = None,
    proxy_host: str | None = None,
    proxy_port: int | None = None,
    proxy_jwt: str | None = None,
    proxy_scc_location_id: str | None = None,
    proxy_client_id: str | None = None,
    proxy_client_secret: str | None = None,
    proxy_token_url: str | None = None,
    socket_factory: Callable[[str, int], socket.socket] | None = None,
    gwhost: str | None = None,
    trace: RfcTrace | None = None,
    snc_lib: str | None = None,
    snc_partnername: str | None = None,
    snc_myname: str | None = None,
    snc_qop: int | None = None,
    snc_sso: bool | None = None,
    snc_pse: str | os.PathLike[str] | None = None,
    snc_pse_pin: str | None = None,
    snc_credential: SncCredential | None = None,
    snc_kerberos: bool | KerberosLogin | None = None,
    max_retries: int = 3,
    retry_delay: float = 1.0,
    tid_store: TidStore | None = None,
    unit_store: UnitStore | None = None,
) -> Connection:
    """Open and return a ready Connection (blocking).

    Four transport paths:
      - message server: ``mshost`` set → resolve the least-loaded app server via
        MessageServerClient.resolve(group), then direct-TCP connect (TRANS-03).
      - SAProuter: ``saprouter`` set → prepend the NI_ROUTE prefix before the
        direct-TCP handshake (TRANS-02).
      - wRFC (WebSocket RFC over TLS): ``wshost`` set → route through
        ``connect_ws`` (SEC-05, D-16/D-17). ``wsport`` defaults to 443 and
        ``ws_path`` to ``/sap/bc/rfc`` (D-19). Optional ``ws_proxy_*`` params
        tunnel the connection through an HTTP CONNECT forward proxy (D-20).
      - SNC (Secure Network Communications): ``snc_pse``, ``snc_credential`` or
        ``snc_lib`` set (and ``wshost`` absent) → wrap the direct-TCP transport in an
        :class:`~saprfclib.snc.SncTransport` that drives the GSS-API handshake to
        COMPLETE before any data is sent (SEC-02/03/04/06, D-13). ``snc_partnername``
        is required. With ``snc_pse`` (a PSE file, unlocked with ``snc_pse_pin``) or
        ``snc_credential`` the built-in X.509 mechanism (:mod:`saprfclib.secgss`) is
        used and no SAP library is needed; with ``snc_lib`` the named GSS-API library
        is loaded instead. ``snc_kerberos`` selects the built-in Kerberos key exchange
        instead: ``True`` takes the ticket from the FILE ticket cache, a
        :class:`saprfclib.krb5.KerberosLogin` from a password, keytab or named cache;
        ``snc_partnername`` is then ``p:CN=<service>@<REALM>``. ``snc_sso`` defaults to
        False (D-12). ``wshost`` takes precedence: SNC-over-wRFC is out of scope.

        ``snc_qop`` selects the protection level and defaults to 3. Accepted
        values are 1 (authentication only), 2 (integrity), 3 (privacy),
        8 (the system default) and 9 (the maximum available); anything else
        raises ``ValueError`` rather than picking a level, because the value
        decides whether payloads are encrypted.

        **8 is an approximation.** SAP defines it as "apply the system's default
        protection", which comes from the server's ``snc/data_protection/use``
        profile parameter. This library does not read that parameter, so 8 is
        treated exactly as 3. That errs toward more protection rather than less,
        which is the only direction it is safe to approximate in — but it is an
        approximation, not a negotiated answer. Pass 1, 2 or 3 if you need to know
        precisely what is applied.
      - direct: ``port = 3300 + int(sysnr)`` (gateway port unless ``port`` is
        given), connect_tcp, handshake.

    ``proxy_type="socks5"`` routes the raw-TCP connection through a SOCKS5 proxy —
    the interface the SAP BTP Connectivity Proxy exposes so Kyma/Kubernetes
    workloads reach on-premise systems via SAP Cloud Connector (issue #51, D-39).
    ``proxy_host`` and ``proxy_port`` are required (no default is assumed). SAP
    uses two SOCKS5 authentication methods and never RFC 1929 user/password (D-40):

      - **no authentication** (method 0x00) when none of the JWT parameters are
        set — the Connectivity Proxy in trusted mode
        (``enableProxyAuthorization=false``, the default for in-cluster workloads).
      - **SAP JWT** (method 0x80) when ``proxy_jwt`` is supplied, or when
        ``proxy_client_id``/``proxy_client_secret``/``proxy_token_url`` are all set
        — then a ``client_credentials`` token is fetched (D-41). An optional
        ``proxy_scc_location_id`` selects a specific Cloud Connector location.

    ``socket_factory`` is the generic form of the same seam: a
    ``Callable[[host, port], socket]`` that returns an already-connected socket. It
    is mutually exclusive with ``proxy_type``. Neither applies to the wRFC
    (``wshost``) path, which proxies via ``ws_proxy_*``.

    ``gwhost`` is the gateway host written into the GW handshake frames, which the
    **server-side gateway resolves**. It defaults to ``ashost`` and should be left
    unset for a direct connection. Set it for a proxy / Cloud Connector path:
    ``ashost`` is then the *virtual* host used only to open the TCP tunnel (resolved
    by the proxy), while ``gwhost`` must be the SAP system's own internal hostname —
    the name the gateway resolves to itself. A virtual ``gwhost`` makes the gateway
    reject the connection with ``hostname '…' unknown`` (issue #51).

    ``lang`` is the logon language. Accepts the one-character SAP code ('E' English,
    'D' German, 'S' Spanish, …) or the two-character ISO code ('EN', 'DE', 'ES'); an
    ISO code is converted before the logon frame is built, matching the SDK's LANG
    option.

    ``user`` and ``passwd`` may both be omitted. That is read as a deliberate
    anonymous attempt and the logon frame goes out without the user and password
    records — some systems answer a small set of function modules that way, while a
    hardened one refuses below the RFC layer and raises ``CommunicationError``.
    Supplying exactly one of the two raises ``ValueError``, since that is a missing
    setting rather than a request to connect anonymously. SNC connections are
    unaffected: ``snc_lib`` carries its own credentials.

    ``mysapsso2`` logs on with an SAP logon ticket instead of a password: the
    ``MYSAPSSO2`` cookie value, passed as received. The ticket names the user, so
    ``user`` and ``passwd`` must be omitted; it is refused over WebSocket RFC and
    with SNC, neither of which has been captured with a ticket. The ticket is never
    logged, and an ``RfcTrace`` zeroes it.

    ``strict_params`` controls what ``call()`` does with a keyword argument the
    function interface does not declare. The default (False) drops it and logs a
    warning, which is what callers porting from pyrfc expect when they pass a
    superset of kwargs across differing SAP releases. Set True to raise ValueError
    instead — worth doing when a dropped argument would change the result, since the
    server has no way to tell you an argument never arrived.

    ``basxml`` (default True): a function module whose interface is marked for basXML
    (``REMOTE_BASXML_SUPPORTED``) is called with its values as one binary basXML
    document, as the reference client calls it. False sends every call with the classic
    records, like the NW RFC SDK's ``NO_BASXML``.

    ``allow_restricted_logon`` (default False) governs a logon that AUTHENTICATED
    but whose embedded RFCPING the server rejected — typically S_RFC
    (``RFC_NO_AUTHORITY``) for a low-privilege user (e.g. ``TMSADM``). By default
    that raises :class:`~saprfclib.exceptions.AbapApplicationError` with the
    server's exception, matching the reference client. Set True to return a usable
    connection instead: authentication and function authorization are separate, and
    the session is ready for the caller's own authorized calls. Intended for tools
    that enumerate restricted RFC destinations (issue #38).

    ``trace`` attaches an :class:`~saprfclib.trace.RfcTrace`, which writes an
    SDK-format trace file of every frame. It is a parameter rather than an
    environment variable on purpose: the SDK reads ``RFC_TRACE`` from the
    environment, but a process that starts writing traffic to disk because of a
    variable it inherited is a surprise, and the file — though credential-redacted
    — still contains everything else that crossed the wire. Turning it on should
    be visible at the call site.

    The SAProuter and message-server wire formats were live-verified after this
    docstring first called them unverified: the NI_ROUTE payload is byte-exact
    against a capture (``tests/golden/router/ni_route_payload.bin``), a router
    that accepts a route answers ``NI_PONG`` and one that refuses answers
    ``NI_RTERR``, and the message server answers the binary attach and
    server-list frames as ``MSG_SERVER``. What remains unconfirmed is narrower and
    sits in ``router.py``: some field boundaries inside a server-list entry, and
    whether the entry count is carried in the header or only implied by the
    payload length. ``passwd``, ``mysapsso2``,
    ``ws_proxy_pass``, ``proxy_jwt``, ``proxy_client_secret``, ``snc_lib``,
    ``snc_pse``, ``snc_pse_pin``, ``snc_credential``, ``snc_kerberos``,
    ``snc_partnername`` and ``snc_myname`` are never logged or echoed into any log
    message or exception string (threats T-03-CRED2 / T-07-CRED / T-07-PROXY-CRED).
    """
    # Yes/no parameters: refuse values a truthiness test would misread (issue #64).
    strict_params = _flag("strict_params", strict_params)
    basxml = _flag("basxml", basxml)
    serialization = _check_serialization(serialization)
    if serialization != "classic" and wshost:
        # The WebSocket logon carries no 0x0160 offer; no capture shows one.
        raise ValueError(f"serialization={serialization!r} is not available over WebSocket RFC")
    allow_restricted_logon = _flag("allow_restricted_logon", allow_restricted_logon)
    ws_tls_verify = _flag("ws_tls_verify", ws_tls_verify)
    ws_tls = _flag("ws_tls", ws_tls)
    if not ws_tls and wshost is not None and wsport is None:
        # 443 is the TLS default; a plain-HTTP ICM port differs per system.
        raise ValueError("ws_tls=False needs wsport: the ICM's HTTP port")
    if snc_sso is not None:
        snc_sso = _flag("snc_sso", snc_sso)
    if isinstance(snc_kerberos, (bool, int, str)):  # a KerberosLogin passes as is
        snc_kerberos = _flag("snc_kerberos", snc_kerberos)
    ms_use_http = _flag("ms_use_http", ms_use_http)
    # Imported lazily so the direct-TCP facade carries no hard dependency on the
    # alternate-transport layer (router.py, plan 03-03 Task 2).
    from saprfclib.router import (
        first_hop_address,
        open_route,
        open_route_async,
        parse_route_string,
    )

    # A partner name alone switches SNC on, as it does in the NW RFC SDK: silently
    # connecting without SNC to a system the caller named an SNC partner for would
    # be the wrong way to fail.
    snc_enabled = (
        snc_lib is not None
        or snc_pse is not None
        or snc_credential is not None
        or bool(snc_kerberos)
        or snc_partnername is not None
    )
    if snc_sso and not snc_enabled:
        raise ValueError("snc_sso logs on with the SNC identity; it needs SNC (snc_pse or snc_lib)")
    if snc_sso and passwd is not None:
        # Same as the reference client: with SNC logon the password is not sent.
        _logger.warning("snc_sso is set: the password is ignored and not sent")
        passwd = None
    _check_logon_ticket(mysapsso2, user=user, passwd=passwd, wshost=wshost, snc=snc_enabled)
    if mysapsso2 is None:
        user, passwd = _resolve_credentials(
            user, passwd, snc_lib=snc_lib, ashost=ashost, snc=snc_enabled
        )

    # SOCKS5 proxy (issue #51, D-39/40/41). Build a socket_factory once; it reaches
    # the gateway through the proxy and everything above the socket is unchanged.
    _validate_proxy_args(
        proxy_type, proxy_host, proxy_port, socket_factory, wshost=wshost, gwhost=gwhost
    )
    if proxy_type == "socks5":
        _proxy_jwt = _resolve_proxy_jwt(
            proxy_jwt,
            proxy_client_id,
            proxy_client_secret,
            proxy_token_url,
            connect_timeout=connect_timeout,
        )
        socket_factory = _make_socks5_socket_factory(
            proxy_host,  # type: ignore[arg-type]  # validated non-None above
            proxy_port,  # type: ignore[arg-type]
            jwt=_proxy_jwt,
            scc_location_id=proxy_scc_location_id or "",
            connect_timeout=connect_timeout,
            read_timeout=read_timeout,
        )

    if mshost is not None:
        # Message-server group logon: resolve to a concrete (ashost, sysnr).
        ashost, sysnr = _resolve_via_message_server(
            mshost,
            group=group,
            sysid=sysid,
            msserv=msserv,
            ms_http_port=ms_http_port,
            use_http=ms_use_http,
            timeout=timeout,
            connect_timeout=connect_timeout,
            read_timeout=read_timeout,
        )

    # Gateway port. Per SAP's "TCP/IP Ports of All SAP Products":
    #   Gateway          sapgw<NN>    3300   range 3300-3399   33<NN>
    #   Gateway secured  sapgw<NN>s   4800   range 4800-4899   48<NN>
    # <NN> is the application server's own instance number here, unlike the
    # message server. Also confirmed live: the A4H message server reports
    # RFC=3300 and RFCS=4800 for a sysnr-00 application server.
    sysnr = _validate_sysnr(sysnr)
    # An explicit port replaces the derivation entirely. The convention holds for a
    # gateway reachable at its own address; it does not survive NAT, a port-forward
    # or a jump host, and there the caller knows the port and the library cannot
    # derive it. When None nothing changes, so the SNC branch still defaults to 4800.
    port = port if port is not None else (4800 if snc_enabled else 3300) + sysnr

    # SAProuter: the TCP connection goes to the FIRST router; the NI_ROUTE frame
    # names the remaining routers and, last, the gateway (ashost:port). The route
    # is opened before anything else is sent on the socket. Golden fixtures
    # router/ni_route_two_hops*.bin (reference client through two routers).
    route_hops = parse_route_string(saprouter) if saprouter is not None else None
    if route_hops is not None and wshost is not None:
        raise ValueError("saprouter cannot be combined with wshost (WebSocket RFC)")
    tcp_host, tcp_port = first_hop_address(route_hops) if route_hops else (ashost, port)

    # ------------------------------------------------------------------ #
    # Transport routing (Phase 7): wRFC first, then SNC, then plain TCP.  #
    # Both branches are additive — when ``wshost`` and ``snc_lib`` are    #
    # None the plain connect_tcp path below is byte-for-byte unchanged    #
    # (SEC-01 / T-07-REGRESSION). ``wshost`` wins over ``snc_lib`` because #
    # SNC-over-wRFC is out of scope for Phase 7 (D-13).                    #
    # ------------------------------------------------------------------ #
    if wshost is not None:
        # wRFC over TLS (SEC-05, D-16/D-17). Lazy import mirrors the
        # router lazy import above so a bare ``import saprfclib`` never hard-
        # depends on the WebSocket stack at import time.
        from saprfclib.ws import connect_ws

        # The same timeouts as classic RFC (transport.open_transport): the deprecated
        # ``timeout`` sets both, else ``connect_timeout`` bounds the connect and the
        # upgrade. Only ``timeout`` reached connect_ws before, so by default a wRFC
        # connect had no time limit at all, and the close handshake had none to wait
        # with (#135).
        if timeout is not None:
            connect_timeout = read_timeout = timeout
        transport = connect_ws(
            wshost,
            wsport or 443,
            ws_path=ws_path or "/sap/bc/rfc?sap-apc-stateful=true",
            ws_proxy_host=ws_proxy_host,
            ws_proxy_port=ws_proxy_port,
            ws_proxy_user=ws_proxy_user,
            ws_proxy_pass=ws_proxy_pass,
            user=user,
            passwd=passwd,
            sap_client=client,
            verify=ws_tls_verify,
            tls=ws_tls,
            timeout=connect_timeout,
            read_timeout=read_timeout,
            trace=trace,
        )
        conn = Connection(
            transport,  # type: ignore[arg-type]
            strict_params=strict_params,
            basxml=basxml,
            serialization=serialization,
            allow_restricted_logon=allow_restricted_logon,
            call_limits=call_limits,
            metadata_cache=metadata_cache,
            metadata_cache_key=metadata_cache_key,
        )
    elif snc_enabled:
        # SNC (SEC-02/03/04/06, D-13): SAP protocol order requires the NI
        # version exchange to complete on the plain channel BEFORE the GSS
        # frames are sent. SncTransport then drives FR_INIT/FR_ACCEPT to
        # COMPLETE; GW connect and logon flow through the encrypted channel.
        #
        # T-07-CRED: snc_lib / snc_partnername / snc_myname are passed
        # straight through — never placed into a log or an exception string.
        from saprfclib.snc import SncTransport, validate_snc_qop

        if snc_partnername is None:
            raise ValueError("SNC needs snc_partnername, the server's SNC name (p:CN=...)")
        _mech: SecGssInitiator | SecGssKerberosInitiator | None
        if snc_kerberos:
            if snc_lib is not None or snc_pse is not None or snc_credential is not None:
                raise ValueError(
                    "snc_kerberos selects the built-in Kerberos mechanism; it cannot be "
                    "combined with snc_lib, snc_pse or snc_credential"
                )
            _mech = _builtin_kerberos_mechanism(
                snc_partnername,
                snc_myname=snc_myname,
                login=None if snc_kerberos is True else snc_kerberos,
                timeout=connect_timeout,
            )
        elif snc_lib is not None:
            _mech = None
        else:
            _mech = _builtin_snc_mechanism(
                snc_partnername,
                snc_myname=snc_myname,
                snc_pse=snc_pse,
                snc_pse_pin=snc_pse_pin,
                snc_credential=snc_credential,
            )

        _inner = connect_tcp(
            tcp_host,
            tcp_port,
            timeout=timeout,
            connect_timeout=connect_timeout,
            read_timeout=read_timeout,
            trace=trace,
            socket_factory=socket_factory,
        )
        if route_hops is not None:
            # The route comes first: routers forward everything after NI_PONG
            # unchanged, so the SNC session runs end to end through them.
            open_route(_inner, route_hops, ashost, str(port))

        # Step 1: NI version exchange on the plain inner transport.
        _snc_sess = Session(allow_restricted_logon=allow_restricted_logon)
        try:
            _snc_lip = _inner._sock.getsockname()[0]
        except Exception:
            _snc_lip = "127.0.0.1"
        _inner.send_message(_snc_sess.start(local_ip=_snc_lip))
        _snc_sess.feed(_inner.recv_message())
        # _snc_sess is now NI_VERSIONED.

        # Step 2: GSS handshake on the versioned channel.
        transport = SncTransport(  # type: ignore[assignment]
            _inner,
            snc_lib=snc_lib,
            snc_partnername=snc_partnername,
            snc_myname=snc_myname,
            snc_qop=validate_snc_qop(snc_qop or 3),  # D-12: privacy is the default QOP
            gss_binding=_mech,
        )

        # Step 3: Connection with the pre-versioned session so _handshake()
        # resumes from NI_VERSIONED (skips the NI leg, starts at GW connect).
        conn = Connection(
            transport,  # type: ignore[arg-type]
            strict_params=strict_params,
            basxml=basxml,
            serialization=serialization,
            allow_restricted_logon=allow_restricted_logon,
            call_limits=call_limits,
            metadata_cache=metadata_cache,
            metadata_cache_key=metadata_cache_key,
        )
        _snc_sess.gw_header_stripped = True
        conn._session = _snc_sess
        conn._snc_mode = True
        conn._snc_sso = bool(snc_sso)
    else:
        # ------------------------------------------------------------------ #
        # Classic async-core path (D-06/D-07): direct TCP / SAProuter /       #
        # message-server connections all use AsyncConnection + _LoopThread.   #
        # SAProuter NI_ROUTE is prepended inside the async setup coroutine.   #
        # Returns early — the shared saprouter/handshake lines below are for  #
        # SNC / wRFC paths only (scope boundary — Phase 9).                   #
        # ------------------------------------------------------------------ #
        loop_thread = _LoopThread()

        # Capture locals for the async closure (avoid late-binding issues).
        _ashost = ashost
        _port = port
        _tcp_host = tcp_host
        _tcp_port = tcp_port
        _route_hops = route_hops
        _timeout = timeout
        _connect_timeout = connect_timeout
        _read_timeout = read_timeout
        _metadata_cache = metadata_cache
        _metadata_cache_key = metadata_cache_key
        _client = client
        _user = user
        _passwd = passwd
        _mysapsso2 = mysapsso2
        _lang = lang
        _strict = strict_params
        _allow_restricted = allow_restricted_logon
        _call_limits = call_limits
        _sysnr = int(sysnr)
        _max_retries = max_retries
        _retry_delay = retry_delay
        _tid_store = tid_store
        _unit_store = unit_store
        _socket_factory = socket_factory
        _gwhost = gwhost

        async def _open_transport() -> _SyncToAsyncTransport:
            # Use connect_tcp (sync, patchable in tests) wrapped in a thin async shim.
            # connect_async() uses real asyncio open_connection for non-blocking I/O.
            # This keeps the existing test suite (which patches connect_tcp) green (D-07).
            sync_t = connect_tcp(
                _tcp_host,
                _tcp_port,
                timeout=_timeout,
                connect_timeout=_connect_timeout,
                read_timeout=_read_timeout,
                trace=trace,
                socket_factory=_socket_factory,
            )
            at: _SyncToAsyncTransport = _SyncToAsyncTransport(sync_t)
            if _route_hops is not None:
                await open_route_async(at, _route_hops, _ashost, str(_port))
            return at

        async def _async_setup() -> AsyncConnection:
            at = await _open_transport()
            ac = AsyncConnection(
                at,  # type: ignore[arg-type]
                max_retries=_max_retries,
                retry_delay=_retry_delay,
                tid_store=_tid_store,
                unit_store=_unit_store,
                strict_params=_strict,
                basxml=basxml,
                serialization=serialization,
                allow_restricted_logon=_allow_restricted,
                call_limits=_call_limits,
                metadata_cache=_metadata_cache,
                metadata_cache_key=_metadata_cache_key,
            )
            await ac._handshake(
                client=_client,
                user=_user,
                passwd=_passwd,
                ashost=_ashost,
                sysnr=_sysnr,
                lang=_lang,
                gwhost=_gwhost,
                mysapsso2=_mysapsso2,
            )
            # A transactional retry reopens the same route (#75).
            ac._reopen = _open_transport
            return ac

        try:
            async_conn = loop_thread.run(_async_setup())
        except Exception:
            loop_thread.close()
            raise
        return Connection._from_async(async_conn, loop_thread)

    conn._handshake(
        client=client,
        user=user,
        passwd=passwd,
        ashost=ashost,
        sysnr=int(sysnr),
        lang=lang,
        gwhost=gwhost,
    )
    return conn


# Message-server ports. Per SAP's "TCP/IP Ports of All SAP Products"
# (help.sap.com, Security guide), cross-checked against a live scan of A4H.
#
# There is deliberately NO numeric default, and the documentation is why.
#
# The table gives the message server TWO different rows:
#
#   Application Server ABAP   Message server   sapmsSID    3600   36<NN>
#       "Relevant only for systems that have been installed prior to
#        SAP NetWeaver 7.0 with a central instance (CI)."
#
#   SAP Central Services (SCS)   Message server port   sapms<SID>   9310
#       range 0-65535, formula: None
#       "Configure the message server port with profile parameter rdisp/msserv."
#
# So the 36<NN> formula applies only to pre-NetWeaver-7.0 central-instance
# systems. On anything modern — an ASCS/SCS layout, which is every current
# install — the port is whatever rdisp/msserv says, over the whole port range,
# with a documented default of 9310. There is no formula to apply.
#
# That makes any numeric default wrong in a different way for each layout: 3600
# for a legacy CI, 9310 for a default SCS, and on the A4H test system 3601 (a
# 36<NN> port with NN=01, since sapstartsrv answers on both 50013 and 50113 —
# 5<NN>13 — so instances 00 and 01 both exist and the message server is on 01).
# A wrong port is not a failure the caller can interpret, so nothing is guessed.
#
# The instance number is instead read from where the documentation says it lives:
# the sapms<SID> entry in /etc/services. The same table notes "You can reassign
# service names to an arbitrary value after installation in /etc/services", which
# makes that file the client-side source of record rather than a convention. When
# it is absent, the caller is asked for `msserv`.
#
# The HTTP interface is 81<NN> (range 8100-8199, profile ms/http_port_<n>) and is
# documented as "Not active by default" — which is why the HTTP resolver reports
# its absence as a configuration fact rather than an error.
_MS_BINARY_BASE = 3600
_MS_HTTP_BASE = 8100


def _resolve_via_message_server(
    mshost: str,
    *,
    group: str | None,
    sysid: str | None,
    msserv: int | str | None,
    ms_http_port: int | str | None,
    use_http: bool,
    timeout: float | None,
    connect_timeout: float | None,
    read_timeout: float | None,
) -> tuple[str, int]:
    """Resolve a logon group to a concrete (ashost, sysnr).

    Prefers the message server's HTTP interface, which is line-oriented and was
    checked against a live server (tests/golden/router/ms_http_logon_v12.txt).
    ``ms_use_http=False`` uses the binary protocol in router.py instead, which was
    reproduced against a live server from a SAP GUI capture
    (tests/golden/router/sapms_*.bin, docs/protocol/message_server.md).
    """
    from saprfclib.router import MessageServerClient, resolve_rfc_server_http

    if use_http:
        http_port = _ms_http_port(sysid, ms_http_port if ms_http_port is not None else msserv)
        host, rfc_port = resolve_rfc_server_http(mshost, http_port, group=group)
        # The list gives an RFC port; the rest of connect() wants a system number.
        # 3300 + sysnr is the confirmed gateway convention. Anything else is a
        # non-standard port that cannot be expressed as a system number, so say so
        # rather than truncating it into a wrong one.
        sysnr = rfc_port - 3300
        if not 0 <= sysnr <= 99:
            raise ValueError(
                f"message server returned RFC port {rfc_port} for group "
                f"{group or 'PUBLIC'}, which is not 3300 + a system number. Connect to "
                f"{host}:{rfc_port} directly with ashost/sysnr instead."
            )
        _logger.debug(
            "message server %s resolved group %s to %s (sysnr %02d)",
            mshost,
            group or "PUBLIC",
            host,
            sysnr,
        )
        return host, sysnr

    ms_transport = connect_tcp(
        mshost,
        _ms_port(sysid, msserv),
        timeout=timeout,
        connect_timeout=connect_timeout,
        read_timeout=read_timeout,
    )
    try:
        return MessageServerClient(ms_transport).resolve(group or "PUBLIC")
    finally:
        ms_transport.close()


def _ms_instance_from_services(sysid: str | None) -> int | None:
    """Recover the message server's instance number from ``sapms<SID>``.

    This is the mechanism SAP tooling uses to find the message server, and it is
    the only client-side source that states the instance number rather than
    assuming it. Returns None when the entry is absent, which is common on hosts
    that were never configured as SAP clients.
    """
    if not sysid:
        return None
    try:
        port = _socket_module.getservbyname(f"sapms{sysid.upper()}")
    except OSError:
        return None
    instance = port - _MS_BINARY_BASE
    return instance if 0 <= instance <= 99 else None


def _resolve_ms_service(msserv: int | str | None) -> int | None:
    """Turn an explicit port or service name into a port number; None if unset."""
    if msserv is None:
        return None
    if isinstance(msserv, int):
        return msserv
    text = msserv.strip()
    if text.isdigit():
        return int(text)
    try:
        return _socket_module.getservbyname(text)
    except OSError:
        # A name /etc/services does not know is a configuration mistake, not
        # something to paper over by connecting somewhere else.
        raise ValueError(
            f"message-server service {msserv!r} is not in /etc/services; give the "
            f"port number instead (for example msserv=3601)"
        ) from None


def _ms_port_or_raise(sysid: str | None, msserv: int | str | None, base: int, what: str) -> int:
    """Resolve a message-server port, or explain why it cannot be resolved."""
    explicit = _resolve_ms_service(msserv)
    if explicit is not None:
        return explicit
    instance = _ms_instance_from_services(sysid)
    if instance is not None:
        return base + instance
    raise ValueError(
        f"cannot determine the {what} message-server port: no msserv was given and "
        f"there is no sapms{(sysid or '<SID>').upper()} entry in /etc/services. The "
        f"port is {base} + the message server's instance number, which is NOT the "
        f"application server's system number and cannot be derived from it — on a "
        f"system with a separate ASCS they differ. Pass msserv explicitly (a port "
        f"such as msserv={base + 1}, or the service name msserv='sapms"
        f"{(sysid or 'SID').upper()}')."
    )


def _ms_port(sysid: str | None, msserv: int | str | None = None) -> int:
    """Binary message-server port (36<nn>, nn = message-server instance number)."""
    return _ms_port_or_raise(sysid, msserv, _MS_BINARY_BASE, "binary")


def _ms_http_port(sysid: str | None = None, msserv: int | str | None = None) -> int:
    """HTTP message-server port (81<nn>, nn = message-server instance number)."""
    return _ms_port_or_raise(sysid, msserv, _MS_HTTP_BASE, "HTTP")


# ---------------------------------------------------------------------------
# AsyncConnection — real asyncio RFC client (D-06/D-08)
# ---------------------------------------------------------------------------


class AsyncConnection:
    """Real asyncio RFC Connection for classic TCP paths (D-06/D-08).

    Owns an AsyncTransport (or any async-seam double with send_message/recv_message
    coroutines) and a sans-I/O Session; drives the NI/GW/logon handshake and the
    RFC invoke path entirely via await.  The Session/codec/invoke layer is reused
    verbatim from the sync path — only the send/recv seam becomes await.

    Usage (via connect_async factory):
        async with await connect_async(ashost=..., sysnr=..., client=...,
                                       user=..., passwd=...) as conn:
            result = await conn.call("STFC_CONNECTION", REQUTEXT="hi")

    Thread safety: asyncio.Lock serialises single-in-flight (TRANS-04 parity).
    CancelledError always propagates — never caught in I/O methods (Pitfall 7).
    """

    def __init__(
        self,
        transport: AsyncTransport,
        *,
        max_retries: int = 3,
        retry_delay: float = 1.0,
        tid_store: TidStore | None = None,
        unit_store: UnitStore | None = None,
        strict_params: bool = False,
        allow_restricted_logon: bool = False,
        call_limits: CallLimits | None = None,
        basxml: bool = True,
        serialization: Literal["classic", "columns", "columns-zlib"] = "classic",
        metadata_cache: MetadataCache | None = None,
        metadata_cache_key: str | None = None,
    ) -> None:
        self._transport = transport
        self._session = Session(allow_restricted_logon=allow_restricted_logon)
        self._lock = asyncio.Lock()
        # Server-reported duration of the most recent call (tag 0x0667, seconds),
        # handed to CallStats by call(). None until a response carries one.
        self._last_server_duration_s: float | None = None
        # Unknown-parameter policy (issue #24) - see Connection.__init__.
        self._strict_params = strict_params
        # Call a module marked for basXML in basXML, as the reference client does
        # (basxml.py); False keeps every call on the classic records.
        self._basxml = basxml
        # "columns": offer the column-wise serialization in the logon (columns.py).
        self._serialization = _check_serialization(serialization)
        self._allow_restricted_logon = allow_restricted_logon
        # Caller-side bounds on what one call may send (#86); None means unbounded.
        self._call_limits = call_limits
        self._dropped_params_seen: set[tuple[str, tuple[str, ...]]] = set()
        self.metrics = ConnectionMetrics()
        # Shareable across connections to one system — see Connection.__init__.
        self._cache = metadata_cache if metadata_cache is not None else MetadataCache()
        self._anon_cache_key: str | None = metadata_cache_key
        self._struct_desc_cache: dict[str, TypeDesc] = {}
        self._line_types_pending: set[str] = set()
        # Server callbacks (DESTINATION 'BACK', #79): name -> (handler, descriptor).
        self._callbacks: dict[
            str, tuple[Callable[[dict[str, Any]], dict[str, Any]], FunctionDesc | None]
        ] = {}
        # The call a cancel() would cut off (#82); None between calls.
        self._in_flight: str | None = None
        self._cancel_sent = False
        self._callback_failed: str | None = None
        # Retry + durable-store attributes (D-01/D-02/D-03/D-03b)
        self._max_retries = max_retries  # max auto-retry attempts (D-02)
        self._retry_delay = retry_delay  # base backoff delay in seconds (D-02)
        self._tid_store = tid_store  # TidStore | None for tRFC/qRFC parking
        self._unit_store = unit_store  # UnitStore | None for bgRFC parking
        # How to open a fresh transport to the same server (route included), and the
        # handshake parameters, so a transactional retry can reconnect instead of
        # resending on a stream that is no longer in step (#75). Set by connect() and
        # connect_async(); None for a connection built any other way, which then
        # cannot retry. The parameters include the password, held for the lifetime of
        # the connection as the caller's own arguments are; it is never logged.
        self._reopen: Callable[[], Awaitable[Any]] | None = None
        self._handshake_kwargs: dict[str, Any] | None = None

    async def _reconnect(self) -> None:
        """Replace the transport and the session with a freshly logged-on pair.

        The old transport is closed first: whatever it still holds belongs to a
        request whose reply was not read to its end. The session object is reset in
        place rather than replaced, because the pool and the sync Connection wrapper
        hold a reference to it and judge the connection by its state.

        Raises:
            CommunicationError: the connection cannot be reopened, or reopening failed
                at the transport level. A logon refusal raises as usual.
        """
        if self._reopen is None or self._handshake_kwargs is None:
            raise CommunicationError(
                "the connection broke and cannot be reopened: it was not opened by "
                "connect() or connect_async()"
            )
        try:
            await self._transport.close()
        except Exception:  # noqa: BLE001 - the old stream is dead either way
            pass
        allow_restricted = self._session._allow_restricted_logon
        self._session.__dict__.clear()
        self._session.__init__(allow_restricted_logon=allow_restricted)  # type: ignore[misc]  # reset in place, see docstring
        try:
            self._transport = await self._reopen()
            await self._handshake(**self._handshake_kwargs)
        except (OSError, EOFError, asyncio.IncompleteReadError, TimeoutError) as exc:
            self._session.mark_broken(f"reconnect: {exc}")
            raise CommunicationError(f"reconnect failed: {exc}", original_exception=exc) from exc
        except BaseException:
            if self._session.state is not SessionState.READY:
                self._session.mark_broken("reconnect failed")
            raise

    # ------------------------------------------------------------------ #
    # Handshake (classic direct-TCP path — SNC/wRFC use sync Connection)  #
    # ------------------------------------------------------------------ #

    async def _handshake(
        self,
        *,
        client: str,
        user: str | None,
        passwd: str | None,
        ashost: str = "0.0.0.0",
        sysnr: int = 0,
        lang: str = _DEFAULT_LANG,
        gwhost: str | None = None,
        mysapsso2: str | None = None,
    ) -> None:
        """Drive the NI/GW/logon handshake to READY (classic TCP path, async).

        ``gwhost`` is the gateway host written into the GW frames (defaults to
        ``ashost``); it differs only for a proxy/Cloud-Connector path (issue #51).

        Mirrors Connection._handshake for the DISCONNECTED → READY path.
        Facade-owned frames (GW_CONNECT, GW_INFO+GW_DONE_CLIENT, logon) are built
        via Connection's existing @staticmethod builders and sent with await.
        SNC and WebSocket RFC connections never reach this method: connect_async()
        serves them with the synchronous implementation on a worker thread.

        Credentials are never logged (T-09-03-CRED).
        """
        self._handshake_kwargs = {
            "client": client,
            "user": user,
            "passwd": passwd,
            "ashost": ashost,
            "sysnr": sysnr,
            "lang": lang,
            "gwhost": gwhost,
            "mysapsso2": mysapsso2,
        }
        gwhost = gwhost or ashost
        local_ip = "127.0.0.1"
        try:
            sock = self._transport._writer.get_extra_info("socket")
            if sock is not None:
                local_ip = sock.getsockname()[0]
        except Exception:
            pass

        # NI-version request — begins DISCONNECTED → CONNECTED transition.
        await self._transport.send_message(self._session.start(local_ip=local_ip))

        while self._session.state is not SessionState.READY:
            resp = await self._transport.recv_message()
            prev_state = self._session.state
            out = self._session.feed(resp)
            if out:
                await self._transport.send_message(out)
            else:
                handle = self._session.handle or b"00000000"
                match prev_state:
                    case SessionState.CONNECTED:
                        await self._transport.send_message(
                            Connection._build_gw_connect_request(gwhost, sysnr, snc=False)
                        )
                    case SessionState.NI_VERSIONED:
                        # GW_INFO has no server response; send both in the same iteration.
                        await self._transport.send_message(
                            Connection._build_gw_info(
                                handle, gwhost, snc=False, conn_idx=self._session.conn_idx
                            )
                        )
                        await self._transport.send_message(
                            Connection._build_gw_done_client(
                                handle, snc=False, conn_idx=self._session.conn_idx
                            )
                        )
                    case SessionState.GW_CONNECTED:
                        self._session.logon_token = os.urandom(16)
                        self._session.logon_language = lang
                        tlv = Connection._build_logon_request(
                            client=client,
                            user=user,
                            passwd=passwd,
                            local_ip=local_ip,
                            lang=lang,
                            session_token=self._session.logon_token,
                            serialization_format=(_SERIALIZATION_OFFER.get(self._serialization)),
                            mysapsso2=mysapsso2,
                        )
                        await self._transport.send_message(
                            Connection._build_logon_frame(
                                handle, tlv, conn_idx=self._session.conn_idx
                            )
                        )

    # ------------------------------------------------------------------ #
    # Async metadata bootstrap (classic TCP path — no wRFC, no SNC)       #
    # ------------------------------------------------------------------ #

    async def _call_bootstrap(self, func_name: str) -> FunctionDesc:
        """Async RFC_GET_FUNCTION_INTERFACE bootstrap for metadata (META-01, classic path).

        Mirrors Connection._call_bootstrap for the non-wRFC non-SNC branch.
        Always called from inside call() which already holds self._lock.
        OSError/IncompleteReadError propagate to call()'s CommunicationError wrapper.
        """
        attrs = self._session.attributes
        unicode_mode = attrs.unicode_mode if attrs else True

        bootstrap_params = [
            FieldDesc(
                name="FUNCNAME",
                rfctype=0,  # RFCTYPE_CHAR
                nuc_length=30,
                nuc_offset=0,
                uc_length=60,
                uc_offset=0,
                decimals=0,
                unicode_mode=unicode_mode,
                direction=RFC_IMPORT,
            ),
            # Declared, as the reference client declares it first, so the server
            # says whether the module takes basXML (live capture 2026-11-30,
            # tests/golden/serialization/basxml.json).
            FieldDesc(
                name="REMOTE_BASXML_SUPPORTED",
                rfctype=0,  # RFCTYPE_CHAR
                nuc_length=1,
                nuc_offset=0,
                uc_length=2,
                uc_offset=0,
                decimals=0,
                unicode_mode=unicode_mode,
                direction=RFC_EXPORT,
            ),
            FieldDesc(
                name="PARAMS",
                rfctype=5,  # RFCTYPE_TABLE
                nuc_length=0,
                nuc_offset=0,
                uc_length=0,
                uc_offset=0,
                decimals=0,
                unicode_mode=unicode_mode,
                direction=RFC_EXPORT,
            ),
        ]
        bootstrap_desc = FunctionDesc(
            name="RFC_GET_FUNCTION_INTERFACE",
            parameters=bootstrap_params,
        )

        request_tlv = build_invoke_request(
            "RFC_GET_FUNCTION_INTERFACE",
            bootstrap_desc,
            {"FUNCNAME": func_name},
        )
        handle = self._session.handle or b"        "
        frame = Connection._build_invoke_frame(handle, request_tlv, conn_idx=self._session.conn_idx)
        await self._send_request(frame)
        response = await self._transport.recv_message()

        # A function module that is not remote-enabled answers GFI with a normal ABAP
        # exception (FL/046/FU_NOT_FOUND), and an exception reply carries no 0x0420 —
        # so the return-code check never fires and we used to hand back an empty
        # descriptor instead. Classify before parsing rows, on every path.
        raise_for_rfc_error(_strip_gw_header(response))

        rows = _parse_gfi_params_rows(response, unicode_mode=unicode_mode)
        if not rows and not _metadata_reply_succeeded(response):
            # An empty PARAMS table is only worth reporting when the reply did not
            # say it succeeded. A function module with no parameters is legal --
            # RFC_PING has none -- so warning on the row count alone cried wolf on
            # every parameterless function while saying its descriptor was broken.
            _logger.warning(
                "no parameter rows parsed from the %s metadata response (%d bytes), "
                "and the reply carries no success marker; the descriptor will be "
                "empty and calls will reject all arguments",
                func_name.upper(),
                len(response),
            )

        parameters: list[FieldDesc] = []
        struct_lookups: list[tuple[FieldDesc, str]] = []
        for row in rows:
            try:
                fd = _parse_params_row(row)
                parameters.append(fd)
                # TABLE params need the row layout just as much as STRUCTURE params
                # do: _parse_params_row promotes PARAMCLASS 'T' rows to RFCTYPE_TABLE
                # (see metadata._parse_params_row), so gating this lookup on
                # STRUCTURE alone would leave every TABLES param with type_desc=None
                # and make build_invoke_request refuse to encode its rows.
                if fd.rfctype in (RFCTYPE_STRUCTURE, RFCTYPE_TABLE):
                    tabname = row.get("TABNAME", "")
                    if tabname:
                        struct_lookups.append((fd, tabname))
            except ValueError as exc:
                # Exception rows are expected here and are not parameters.
                if is_exception_row(row):
                    continue
                # A parameter we cannot parse is a real problem: it will be missing
                # from the descriptor, so build_invoke_request will reject any value
                # the caller passes for it and the server will never return it.
                # Never drop one without saying so (T-03-META: the row is untrusted,
                # so keep parsing the rest rather than aborting the whole call).
                _logger.warning(
                    "ignoring unparseable metadata row for %s parameter %r: %s",
                    func_name.upper(),
                    row.get("PARAMETER", "<unnamed>"),
                    exc,
                )
                continue

        _drop_stale_layouts(self)
        for fd, tabname in struct_lookups:
            if tabname not in self._struct_desc_cache:
                try:
                    self._struct_desc_cache[tabname] = await self._call_struct_bootstrap(tabname)
                except (CommunicationError, WebSocketError, OSError, EOFError):
                    # The connection itself failed: going on would send the next
                    # lookup or the call into a closed session, and the caller would
                    # see that send fail instead of this (#135).
                    raise
                except Exception as exc:
                    # Leaving type_desc=None makes encode/decode fail later with no
                    # hint as to which lookup went wrong, so record it here.
                    _logger.warning(
                        "could not fetch the layout of DDIC type %r; parameter %r "
                        "cannot be encoded or decoded: %s",
                        tabname,
                        fd.name,
                        exc,
                    )
            td = self._struct_desc_cache.get(tabname)
            if td is not None:
                fd.type_desc = td

        return FunctionDesc(
            name=func_name.upper(), parameters=parameters, basxml=_gfi_basxml(response)
        )

    async def _struct_via_ddif(self, tabname: str, unicode_mode: bool) -> TypeDesc | None:
        """Async DDIF_FIELDINFO_GET resolution; None when the reply had no field rows."""
        desc = _build_ddif_fieldinfo_desc(unicode_mode)
        request_tlv = build_invoke_request(
            "DDIF_FIELDINFO_GET", desc, _ddif_fieldinfo_params(tabname)
        )
        handle = self._session.handle or b"        "
        frame = Connection._build_invoke_frame(handle, request_tlv, conn_idx=self._session.conn_idx)
        await self._send_request(frame)
        # A deep structure's reply runs to tens of kilobytes (27 KB for a 25-row
        # layout, live 2026-11-26), so it may arrive in more than one frame.
        response = await _join_response_frames_async(
            self._transport.recv_message, "DDIF_FIELDINFO_GET"
        )
        raise_for_rfc_error(_strip_gw_header(response))
        rows = _parse_ddif_dfies_rows(response)
        if not rows:
            return await self._table_type_via_ddif(tabname, unicode_mode)
        lines: dict[str, TypeDesc | None] = {}
        for line_type in _ddif_table_types(rows):
            lines[line_type] = await self._line_type(line_type)
        return _build_type_desc_from_ddif(tabname, rows, lines.get)

    async def _table_type_via_ddif(self, tabname: str, unicode_mode: bool) -> TypeDesc | None:
        """Async twin of Connection._table_type_via_ddif."""
        desc = _build_ddif_fieldinfo_desc(unicode_mode, with_wa=True)
        request_tlv = build_invoke_request(
            "DDIF_FIELDINFO_GET", desc, _ddif_fieldinfo_params(tabname)
        )
        handle = self._session.handle or b"        "
        frame = Connection._build_invoke_frame(handle, request_tlv, conn_idx=self._session.conn_idx)
        await self._send_request(frame)
        response = await _join_response_frames_async(
            self._transport.recv_message, "DDIF_FIELDINFO_GET"
        )
        raise_for_rfc_error(_strip_gw_header(response))
        wa = _parse_ddif_wa(response)
        if wa is None:
            return None
        datatype, rollname, leng, intlen, decimals = wa
        if datatype == "STRU" and rollname:
            return await self._line_type(rollname)
        if datatype in _DATATYPE_TO_RFCTYPE and datatype not in ("STRU", "TTYP"):
            return _elementary_line(tabname, datatype, leng, intlen, decimals)
        return None

    async def _line_type(self, name: str) -> TypeDesc | None:
        """Async twin of Connection._line_type."""
        if name in self._struct_desc_cache:
            return self._struct_desc_cache[name]
        if name in self._line_types_pending:
            raise ValueError(f"DDIC type {name!r} contains itself")
        self._line_types_pending.add(name)
        try:
            td: TypeDesc | None = await self._call_struct_bootstrap(name)
        except (AbapApplicationError, AbapSystemFailure, ValueError) as exc:
            _logger.warning("could not fetch the line type of table type %r: %s", name, exc)
            td = None
        finally:
            self._line_types_pending.discard(name)
        if td is not None:
            self._struct_desc_cache[name] = td
        return td

    async def _call_struct_bootstrap(self, tabname: str) -> TypeDesc:
        """Async DDIC layout bootstrap (META-04, classic path).

        DDIF_FIELDINFO_GET first (the reference library's path), then
        RFC_GET_STRUCTURE_DEFINITION as a fallback — see the sync twin for why.
        """
        attrs = self._session.attributes
        unicode_mode = attrs.unicode_mode if attrs else True

        try:
            td = await self._struct_via_ddif(tabname, unicode_mode)
        except (AbapApplicationError, AbapSystemFailure) as exc:
            _logger.debug(
                "DDIF_FIELDINFO_GET for %r raised %s; falling back to RFC_GET_STRUCTURE_DEFINITION",
                tabname,
                exc,
            )
        else:
            if td is not None:
                return td
            _logger.debug(
                "DDIF_FIELDINFO_GET for %r returned no field rows; falling back "
                "to RFC_GET_STRUCTURE_DEFINITION",
                tabname,
            )

        rsd_desc = FunctionDesc(
            name="RFC_GET_STRUCTURE_DEFINITION",
            parameters=[
                FieldDesc(
                    name="TABNAME",
                    rfctype=RFCTYPE_CHAR,
                    nuc_length=30,
                    nuc_offset=0,
                    uc_length=60,
                    uc_offset=0,
                    decimals=0,
                    unicode_mode=unicode_mode,
                    direction=RFC_IMPORT,
                ),
                FieldDesc(
                    name="FIELDS",
                    rfctype=RFCTYPE_TABLE,
                    nuc_length=0,
                    nuc_offset=0,
                    uc_length=0,
                    uc_offset=0,
                    decimals=0,
                    unicode_mode=unicode_mode,
                    direction=RFC_EXPORT,
                ),
            ],
        )

        request_tlv = build_invoke_request(
            "RFC_GET_STRUCTURE_DEFINITION",
            rsd_desc,
            {"TABNAME": tabname},
        )
        handle = self._session.handle or b"        "
        frame = Connection._build_invoke_frame(handle, request_tlv, conn_idx=self._session.conn_idx)
        await self._send_request(frame)
        response = await self._transport.recv_message()
        raise_for_rfc_error(_strip_gw_header(response))
        dfies_rows = _parse_dfies_rows(response)
        return _build_type_desc_from_dfies(tabname, dfies_rows)

    # ------------------------------------------------------------------ #
    # Public async call surface (CLIENT-01..07, D-08)                     #
    # ------------------------------------------------------------------ #

    @property
    def _metadata_cache_key(self) -> str | None:
        """Key this connection's cached descriptors live under; None to not cache.

        Normally the system ID, so every connection to the same system shares one
        set of descriptors. But the logon response does not always carry one: a
        7.52 system answers with no 0x0450/0x0452/0x0453 at all, leaving sys_id
        empty. Caching under "" would file every such system in one bucket, and a
        process holding connections to two of them would be served the wrong
        system's descriptor for a same-named function module — silently, since a
        FunctionDesc carries no system of origin.

        So an unidentified system falls back to a token unique to this connection.
        Repeat calls on the connection still skip the round-trip; nothing is
        shared between systems that never identified themselves.
        """
        sys_id = self.sys_id
        if sys_id is None:
            return None  # not READY — nothing to key on yet
        if sys_id:
            return sys_id
        if self._anon_cache_key is None:
            # NUL prefix: a real SID is 3 alphanumerics, so this cannot collide.
            self._anon_cache_key = f"\x00anon-{uuid.uuid4().hex}"
        return self._anon_cache_key

    async def _send_request(self, frame: bytes) -> None:
        """Send a GW-framed request, split into chunk frames when it is large."""
        for part in _gw_request_frames(frame):
            await self._transport.send_message(part)

    @property
    def sys_id(self) -> str | None:
        """System ID from negotiated ConnectionAttributes; None if not READY."""
        attrs = self._session.attributes
        return attrs.sys_id if attrs is not None else None

    def get_connection_attributes(self) -> ConnectionAttributes:
        """Return negotiated ConnectionAttributes (CLIENT-07 / TRANS-07)."""
        attrs = self._session.attributes
        if attrs is None:
            raise ValueError("AsyncConnection is not in READY state")
        return attrs

    async def call(self, func_name: str, **params: object) -> dict[str, Any]:
        """Await an RFC function module call; return a native-typed dict (CLIENT-01..07).

        Only the classic GW-framed TCP path is implemented (scope boundary: SNC/wRFC
        remain on the sync Connection path). CancelledError propagates (Pitfall 7).
        Credentials are never logged (T-09-03-CRED).
        """
        # Copied before the first await (#86): a caller who changes their objects
        # while this call waits for the connection lock or for metadata cannot
        # change what is sent.
        params = snapshot_params(params, self._call_limits)
        started = time.perf_counter()
        sent_before = getattr(self._transport, "bytes_sent", 0)
        received_before = getattr(self._transport, "bytes_received", 0)
        failed = True
        try:
            result = await self._call_instrumented(func_name, params)
            failed = False
            return result
        finally:
            # Recorded on the failure path too: a metrics view that counts only
            # successes hides exactly the trend worth alerting on.
            self.metrics.record(
                CallStats(
                    func_name=func_name,
                    duration_s=time.perf_counter() - started,
                    request_bytes=getattr(self._transport, "bytes_sent", 0) - sent_before,
                    response_bytes=(
                        getattr(self._transport, "bytes_received", 0) - received_before
                    ),
                    failed=failed,
                    server_duration_s=self._last_server_duration_s,
                )
            )

    async def _call_instrumented(self, func_name: str, params: dict[str, object]) -> dict[str, Any]:
        """The call itself; :meth:`call` wraps it to time and count."""
        # Cleared up front, not merely overwritten on success. A call that fails
        # before reading a response must not inherit the previous call's timing
        # and report it as its own -- that is a wrong number wearing the shape of
        # a right one, which is worse in a metrics series than a gap.
        self._last_server_duration_s = None
        async with self._lock:
            self._session._require_state(SessionState.READY)
            self._session.mark_in_call()
            try:
                # Metadata: cache hit or async bootstrap (META-03/D-21).
                cache_key = self._metadata_cache_key
                desc = self._cache.get(cache_key, func_name) if cache_key is not None else None
                if desc is None:
                    generation = self._cache.generation
                    with _retire_on_lost_connection(self._session, func_name):
                        try:
                            desc = await self._call_bootstrap(func_name)
                        except (
                            OSError,
                            asyncio.IncompleteReadError,
                            EOFError,
                            TimeoutError,
                        ) as exc:
                            raise CommunicationError(str(exc), original_exception=exc) from exc
                    if cache_key is not None:
                        self._cache.put(cache_key, desc, generation=generation)

                # Classic GW-framed invoke.
                call_params = _filter_call_params(
                    func_name,
                    desc,
                    dict(params),
                    strict=self._strict_params,
                    seen=self._dropped_params_seen,
                )
                request_tlv = build_invoke_request(
                    func_name,
                    desc,
                    call_params,
                    basxml=desc.basxml and self._basxml,
                    columns=_agreed_format(self._session),
                )
                dm_names = dm_table_ids(desc, call_params)
                handle = self._session.handle or b"        "
                request = Connection._build_invoke_frame(
                    handle, request_tlv, conn_idx=self._session.conn_idx
                )
                await self._resolve_callback_descs()
                with _fail_closed(self._session, func_name):
                    self._in_flight = func_name
                    self._cancel_sent = False
                    try:
                        await self._send_request(request)
                        tlv_response = await self._read_reply(func_name)
                    finally:
                        self._in_flight = None
                    # Read the server's timing before parsing, so a call that
                    # raises an ABAP error still reports how long the server spent
                    # on it -- that is often the interesting case.
                    self._last_server_duration_s = extract_server_duration(
                        tlv_response, _kernel_rel(self._session)
                    )
                    result = parse_invoke_response(tlv_response, desc, dm_names, call_params)
                result = _convert_date_time_fields(result, desc)
                return result
            finally:
                if self._session.state is SessionState.IN_CALL:
                    self._session.mark_ready()

    @contextlib.asynccontextmanager
    async def transaction(self, *, wait: bool = True) -> AsyncIterator[AsyncConnection]:
        """Commit the calls made inside the block as one BAPI transaction (async parity).

        See :meth:`Connection.transaction`.
        """
        try:
            yield self
        except BaseException:
            if self._session.state is not SessionState.BROKEN:
                try:
                    await self.call("BAPI_TRANSACTION_ROLLBACK")
                except Exception as exc:  # noqa: BLE001 - the original error wins
                    _logger.warning(
                        "transaction: rollback after a failed block also failed (%s)",
                        type(exc).__name__,
                    )
            raise
        ret = await self.call("BAPI_TRANSACTION_COMMIT", WAIT="X" if wait else "")
        _raise_for_bapi_return("BAPI_TRANSACTION_COMMIT", ret.get("RETURN"))

    def add_callback(
        self,
        func_name: str,
        handler: Callable[[dict[str, Any]], dict[str, Any]],
        desc: FunctionDesc | None = None,
    ) -> None:
        """Serve ``func_name`` when the server calls back during a call (#79).

        ABAP's ``CALL FUNCTION ... DESTINATION 'BACK'`` asks the caller to run a
        function in the middle of its own call. ``handler`` gets the callback's
        importing values as a dict and returns its exporting values, as for an
        :class:`~saprfclib.RfcServer` handler. ``desc`` is the function's interface;
        without one it is fetched from the server before the next call goes out
        (nothing can be fetched while a call is waiting for its reply). A callback for
        a function with no handler is answered with the ABAP exception
        ``FU_NOT_FOUND``, which the calling ABAP can catch; the call goes on. A
        handler that raises is answered with ``SYSTEM_FAILURE``, which ends the
        server's conversation: the outer call raises ``CommunicationError`` and the
        connection is retired (docs/protocol/framing.md, "Callbacks").
        """
        self._callbacks[func_name.upper()] = (handler, desc)

    async def _resolve_callback_descs(self) -> None:
        for name, (handler, desc) in list(self._callbacks.items()):
            if desc is None:
                self._callbacks[name] = (handler, await self._desc_for(name))

    async def _recv_or_cancelled(self) -> bytes:
        raw = await self._transport.recv_message()
        if raw[:2] == _GW_TYPE_CANCEL_ACK:
            raise CallCancelledError(self._in_flight or "call")
        return raw

    async def _read_reply(self, func_name: str) -> bytes:
        """The reply to the call in flight, serving the server's callbacks on the way."""
        self._callback_failed = None
        for _ in range(_MAX_CALLBACKS_PER_CALL + 1):
            tlv = await _join_response_frames_async(self._recv_or_cancelled, func_name)
            if self._callback_failed is not None and not tlv:
                raise CommunicationError(
                    f"{func_name}: the handler for the server's callback to "
                    f"{self._callback_failed} raised; the server ended the conversation "
                    "(a failed callback is a SYSTEM_FAILURE for the whole call)"
                )
            if not _is_callback_request(tlv):
                return tlv
            answer = self._answer_callback(tlv)
            handle = self._session.handle or b"        "
            await self._send_request(
                Connection._build_invoke_frame(handle, answer, conn_idx=self._session.conn_idx)
            )
        raise CommunicationError(
            f"{func_name}: the server called back more than {_MAX_CALLBACKS_PER_CALL} times"
        )

    def _answer_callback(self, tlv: bytes) -> bytes:
        from saprfclib.server import RfcServer, _response_tlv

        name = _callback_function_name(tlv)
        entry = self._callbacks.get(name.upper())
        if entry is None or entry[1] is None:
            _logger.info("server callback to %s: no handler, answered FU_NOT_FOUND", name)
            return _callback_not_found_tlv(name)
        handler, desc = entry
        try:
            request = RfcServer._deserialize_request(tlv, desc)
            result = handler(request) or {}
            return _response_tlv(desc, result)
        except Exception as exc:  # noqa: BLE001 - reported to ABAP, as the SDK does
            _logger.warning("server callback to %s failed: %s", name, type(exc).__name__)
            self._callback_failed = name
            return _callback_failure_tlv(self._session, f"{name}: {type(exc).__name__}: {exc}")

    async def cancel(self) -> bool:
        """Cancel the call in flight, from another task (#82).

        Sends the gateway's cancel frame on the call's connection. The call then
        raises :class:`~saprfclib.CallCancelledError`, the server stops the function
        module (live probe, docs/protocol/framing.md), and the gateway closes the
        connection, so it is retired; a pool replaces it. Returns False when no
        call was in flight (nothing was sent).
        """
        if self._in_flight is None or self._cancel_sent:
            return False
        self._cancel_sent = True
        handle = self._session.handle or b"        "
        await self._transport.send_message(_build_cancel_frame(handle, self._session.conn_idx))
        return True

    async def check_metadata(self) -> list[str]:
        """Async twin of :meth:`Connection.check_metadata`."""
        key = self._metadata_cache_key
        if not key:
            return []
        changed: list[str] = []
        for name in self._cache.names(key):
            desc = self._cache.get(key, name)
            if desc is None:
                continue
            reply = await self.call("RFC_METADATA_GET", **_metadata_get_params(name, desc))
            if _record_stamp(self._cache, key, name, _metadata_stamp(reply)):
                changed.append(name)
        return changed

    def invalidate_metadata(self, name: str | None = None) -> int:
        """Forget cached function metadata for this connection's system (#80).

        Call it after a function module, or a structure or table type it uses, was
        changed and activated in the system. Descriptors are cached for the life of
        the process, and a stale one encodes values at the old offsets: the call is
        then refused at best and receives shifted fields at worst. The next call
        fetches the interface again; the connection stays open. A plain method,
        not a coroutine: it does no I/O.

        ``name`` forgets one function module; ``None`` forgets every function of
        this system. DDIC type layouts are refetched in both cases, since a changed
        structure is what usually moves the offsets. Returns how many function
        descriptors were dropped. No round trip; safe to call at any time.

        The server session behind this connection keeps running the version of the
        function group it loaded before the change, and reads a longer value cut to
        the old length without an error (live probe, docs/protocol/framing.md,
        "Metadata and the server's loaded version"). Call
        :meth:`reset_server_context` next, or open a new connection, before calling
        the changed function. A pool does that for its connections.

        The cache may be shared (a pool's connections share one). Invalidating
        through any of them invalidates it for all.
        """
        key = self._metadata_cache_key
        # Not logged on yet: nothing of this system can be cached, but the call still
        # has to invalidate layouts. "" is never a bucket (get_function_desc refuses
        # an empty key), so it drops no other system's descriptors.
        return self._cache.invalidate(name, sys_id=key or "")

    async def reset_server_context(self) -> None:
        """Discard the ABAP session state behind this connection (async parity).

        See :meth:`Connection.reset_server_context`.
        """
        async with self._lock:
            self._session._require_state(SessionState.READY)
            self._session.mark_in_call()
            try:
                handle = self._session.handle or b"        "
                frame = Connection._build_invoke_frame(
                    handle, Connection._reset_request_tlv(), conn_idx=self._session.conn_idx
                )
                with _fail_closed(self._session, _RESET_SERVER_CONTEXT):
                    await self._send_request(frame)
                    response = await _join_response_frames_async(
                        self._transport.recv_message, _RESET_SERVER_CONTEXT
                    )
                raise_for_rfc_error(_strip_gw_header(response))
            finally:
                if self._session.state is SessionState.IN_CALL:
                    self._session.mark_ready()

    async def ping(self) -> bool:
        """Issue an async RFC-level RFCPING and report liveness (TRANS-05 parity).

        Sends the same fully framed invoke as Connection.ping(); see there for why a
        bare TLV body does not reach the gateway intact.
        """
        async with self._lock:
            self._session._require_state(SessionState.READY)
            self._session.mark_in_call()
            try:
                handle = self._session.handle or b"        "
                frame = Connection._build_invoke_frame(
                    handle, Connection._rfcping_request_tlv(), conn_idx=self._session.conn_idx
                )
                with _fail_closed(self._session, "RFCPING"):
                    await self._send_request(frame)
                    resp = await self._transport.recv_message()
                return Connection._rfcping_ok(resp)
            finally:
                # Guarded: a failed ping leaves the session BROKEN, and mark_ready
                # refuses any state but IN_CALL. Without the guard the finally
                # would raise over the top of the real error and hide it.
                if self._session.state is SessionState.IN_CALL:
                    self._session.mark_ready()

    async def close(self) -> None:
        """Close the async transport (TRANS-06 parity)."""
        await self._transport.close()

    # ------------------------------------------------------------------ #
    # Async transactional RFC methods — tRFC/qRFC/bgRFC (D-01/D-07)      #
    # ------------------------------------------------------------------ #

    def _store_park(
        self,
        tid: str | None,
        unit_id: str | None,
        unit_type: str | None,
        payload: bytes,
    ) -> None:
        """Park ``payload`` in the durable store (sync helper, run under asyncio.to_thread).

        Routes to the TID store for tRFC/qRFC (``tid`` is not None) or the Unit
        store for bgRFC (``unit_id``/``unit_type`` are not None).  Logs a WARNING
        if no store is configured so the caller is not silently dropped
        (T-09-04-LOSS: RetryExhausted is still raised; this is just a best-effort
        parking step).  Credentials and payload bytes are NEVER logged
        (T-09-04-CRED).
        """
        if tid is not None:
            if self._tid_store is not None:
                self._tid_store.park(tid, payload)
            else:
                _logger.warning(
                    "transactional submit tRFC %s exhausted but no tid_store configured "
                    "— payload NOT persisted (T-09-04-LOSS); durable retry requires a store",
                    tid,
                )
        elif unit_id is not None and unit_type is not None:
            if self._unit_store is not None:
                self._unit_store.park(unit_id, unit_type, payload)
            else:
                _logger.warning(
                    "transactional submit bgRFC unit %s exhausted but no unit_store configured "
                    "— payload NOT persisted (T-09-04-LOSS); durable retry requires a store",
                    unit_id,
                )

    async def _submit_with_retry(
        self,
        *,
        tid: str | None = None,
        unit_id: str | None = None,
        unit_type: str | None = None,
        request_bytes: bytes,
        send_coro_factory: object,
        max_retries: int,
        retry_delay: float,
    ) -> object:
        """CommunicationError-only retry loop with exponential backoff + park-on-exhaust.

        Implements D-01 / D-02 / Pattern 3 from RESEARCH.md:

        - Retries ``send_coro_factory()`` on :class:`CommunicationError` up to
          ``max_retries`` times (default 3 attempts = 0, 1, 2, 3 = 4 total).
        - Backoff delays: ``retry_delay * 2**attempt`` ± 10% jitter (D-02).
        - On exhaustion: parks ``request_bytes`` via :meth:`_store_park` (off the
          event loop via ``asyncio.to_thread`` — Pitfall 2), logs WARNING, raises
          :class:`RetryExhausted` chained from the last :class:`CommunicationError`.
        - Retries log at DEBUG; exhaustion logs at WARNING (never credentials —
          T-09-04-CRED).

        Security (T-09-04-DBLEXEC): catches ONLY :class:`CommunicationError`.
        :class:`AbapApplicationError` and :class:`AbapSystemFailure` propagate on
        the first occurrence — they are deterministic; retrying would re-execute
        non-idempotent ABAP logic (Pitfall 4).

        Security (T-09-04-CANCEL): :exc:`asyncio.CancelledError` is a
        ``BaseException`` subclass; it is NOT caught by ``except CommunicationError``
        and propagates immediately (Pitfall 7).
        """
        log_key = tid or unit_id or "?"

        for attempt in range(max_retries + 1):
            try:
                if attempt:
                    # Never resend on the old stream (#75): a partial write or an
                    # unread reply leaves it out of step, so the resend could be read
                    # as the tail of the last frame, or the old reply as the new
                    # answer. The server keeps a TID across connections (a resubmit
                    # on a new connection adds no second ARFCRSTATE entry; live
                    # probe, docs/protocol/trfc.md), so a fresh connection is safe.
                    await self._reconnect()
                    self._session.mark_in_call()
                return await send_coro_factory()  # type: ignore[operator]
            except CommunicationError as exc:
                if self._session.state is not SessionState.BROKEN:
                    self._session.mark_broken(f"transactional submit {log_key}: {exc}")
                if attempt == max_retries:
                    # All retries exhausted: park and raise (T-09-04-LOSS handled inside).
                    await asyncio.to_thread(
                        self._store_park, tid, unit_id, unit_type, request_bytes
                    )
                    _logger.warning(
                        "transactional submit %s exhausted after %d retries: %s",
                        log_key,
                        max_retries,
                        exc,
                    )
                    raise RetryExhausted(
                        tid=tid, unit_id=unit_id, unit_type=unit_type, cause=exc
                    ) from exc

                # Exponential backoff with ±10% jitter (D-02, discretion item).
                delay = retry_delay * (2**attempt)
                delay *= 1.0 + random.uniform(-0.1, 0.1)
                _logger.debug(
                    "transactional submit %s retry %d/%d in %.2fs: %s",
                    log_key,
                    attempt + 1,
                    max_retries,
                    delay,
                    exc,
                )
                await asyncio.sleep(delay)

        # Unreachable — loop always either returns or raises.  Satisfy type checker.
        raise AssertionError("unreachable")  # pragma: no cover

    async def _desc_for(self, func_name: str) -> FunctionDesc:
        """The server's metadata for ``func_name``: cache hit or bootstrap round trip."""
        cache_key = self._metadata_cache_key
        desc = self._cache.get(cache_key, func_name) if cache_key is not None else None
        if desc is None:
            generation = self._cache.generation
            with _retire_on_lost_connection(self._session, func_name):
                try:
                    desc = await self._call_bootstrap(func_name)
                except (OSError, asyncio.IncompleteReadError, EOFError, TimeoutError) as exc:
                    raise CommunicationError(str(exc), original_exception=exc) from exc
            if cache_key is not None:
                self._cache.put(cache_key, desc, generation=generation)
        return desc

    async def call_transactional(
        self,
        func_name: str,
        *,
        tid: str,
        queue: str | None = None,
        **params: object,
    ) -> None:
        """Submit a tRFC (or qRFC) call with CommunicationError auto-retry (D-01).

        Async port of :meth:`Connection.call_transactional` — same exactly-once
        semantics via the SAME ``tid`` resent on every retry (a resubmit of a
        known TID is accepted and not run again — live, docs/protocol/trfc.md).  Routes through
        :meth:`_submit_with_retry` so transient failures are retried up to
        ``self._max_retries`` times before parking and raising
        :class:`RetryExhausted`.

        :class:`AbapApplicationError` / :class:`AbapSystemFailure` propagate on the
        first occurrence (Pitfall 4 — deterministic; never retried).

        Credentials are never logged (T-09-04-CRED).
        """
        params = snapshot_params(
            params, self._call_limits
        )  # #86, before the first await, as in call()
        async with self._lock:
            self._session._require_state(SessionState.READY)
            self._session.mark_in_call()
            try:
                desc = await self._desc_for(func_name)
                ship = await self._desc_for(_ARFC_DEST_SHIP)
                call_params = _filter_call_params(
                    func_name,
                    desc,
                    dict(params),
                    strict=self._strict_params,
                    seen=self._dropped_params_seen,
                )

                def _build() -> bytes:
                    # From the current session: after a reconnect the handle, the
                    # connection index and the logon header in the call all change.
                    origin = _trfc_origin(self._session)
                    payload = build_trfc_call(func_name.upper(), desc, call_params, origin)
                    request_tlv = build_trfc_request(
                        tid, [(func_name.upper(), payload)], ship, origin, queue=queue
                    )
                    handle = self._session.handle or b"        "
                    return Connection._build_invoke_frame(
                        handle, request_tlv, conn_idx=self._session.conn_idx
                    )

                request = _build()

                async def _do_send() -> None:
                    try:
                        await self._send_request(_build())
                        response = await _join_response_frames_async(
                            self._transport.recv_message, func_name
                        )
                    except (OSError, asyncio.IncompleteReadError, EOFError, TimeoutError) as exc:
                        raise CommunicationError(str(exc), original_exception=exc) from exc
                    # This docstring promises AbapApplicationError and
                    # AbapSystemFailure propagate on the first occurrence. While
                    # the reply was discarded neither could: the call reported
                    # success whatever the backend said.
                    raise_for_rfc_error(_strip_gw_header(response))

                await self._submit_with_retry(
                    tid=tid,
                    request_bytes=request,
                    send_coro_factory=_do_send,
                    max_retries=self._max_retries,
                    retry_delay=self._retry_delay,
                )
            finally:
                if self._session.state is SessionState.IN_CALL:
                    self._session.mark_ready()

    async def confirm_tid(self, tid: str) -> None:
        """Confirm a TID as a distinct lifecycle step (TRFC-02 / D-04 — async parity).

        Async port of :meth:`Connection.confirm_tid`.  Sends API_CLEAR_TID
        to the backend.  Should only be called after :meth:`call_transactional`
        succeeded without :class:`CommunicationError`.

        Credentials are never logged (T-09-04-CRED).
        """
        async with self._lock:
            self._session._require_state(SessionState.READY)
            self._session.mark_in_call()
            try:
                request_tlv = build_trfc_confirm_request(tid)
                handle = self._session.handle or b"        "
                request = Connection._build_invoke_frame(
                    handle, request_tlv, conn_idx=self._session.conn_idx
                )
                try:
                    await self._send_request(request)
                    response = await _join_response_frames_async(
                        self._transport.recv_message, "API_CLEAR_TID"
                    )
                except (OSError, asyncio.IncompleteReadError, EOFError, TimeoutError) as exc:
                    raise CommunicationError(str(exc), original_exception=exc) from exc
                raise_for_rfc_error(_strip_gw_header(response))
            finally:
                if self._session.state is SessionState.IN_CALL:
                    self._session.mark_ready()

    def create_unit(
        self,
        uid: str | None = None,
        queues: list[str] | None = None,
    ) -> _AsyncUnitHandle:
        """Create an async bgRFC unit context manager (TRFC-05 / D-05 — async parity).

        Returns a one-shot async context manager (:class:`_AsyncUnitHandle`) that
        buffers ``await unit.call(...)`` invocations.  On ``__aexit__`` with no
        exception, the buffered calls are submitted atomically via
        :meth:`_submit_unit` (which routes through the retry loop).

        Async parity of :meth:`Connection.create_unit`; same UnitID generation
        and type-selection logic.
        """
        if uid is None:
            uid = uuid.uuid4().hex.upper()
        unit_type = "Q" if (queues and len(queues) > 0) else "T"
        return _AsyncUnitHandle(
            connection=self,
            uid=uid,
            unit_type=unit_type,
            queues=queues or [],
        )

    async def _submit_unit(
        self,
        uid: str,
        unit_type: str,
        queues: list[str],
        buffered_calls: list[tuple[str, dict[str, Any]]],
    ) -> None:
        """Submit a bgRFC unit via BGRFC_DEST_SHIP with CommunicationError retry (D-01).

        Async port of :meth:`Connection._submit_unit`.  Routes through
        :meth:`_submit_with_retry` for automatic retry on :class:`CommunicationError`.
        On exhaustion, raises :class:`RetryExhausted` with ``.unit_id`` set.

        Called by :meth:`_AsyncUnitHandle.__aexit__` on clean exit.
        Credentials are never logged (T-09-04-CRED).
        """
        async with self._lock:
            self._session._require_state(SessionState.READY)
            self._session.mark_in_call()
            try:
                ship = await self._desc_for(_BGRFC_DEST_SHIP)
                calls = []
                for func_name, params in buffered_calls:
                    desc = await self._desc_for(func_name)
                    calls.append(
                        (
                            func_name,
                            desc,
                            _filter_call_params(
                                func_name,
                                desc,
                                dict(params),
                                strict=self._strict_params,
                                seen=self._dropped_params_seen,
                            ),
                        )
                    )

                def _frame() -> bytes:
                    # From the current session: after a reconnect the handle, the
                    # connection index and the logon header in SDATA all change (#75).
                    request_tlv = _bgrfc_request_tlv(
                        self._session, ship, uid, unit_type, queues, calls
                    )
                    handle = self._session.handle or b"        "
                    return Connection._build_invoke_frame(
                        handle, request_tlv, conn_idx=self._session.conn_idx
                    )

                request = _frame()

                async def _do_send() -> None:
                    try:
                        await self._send_request(_frame())
                        response = await _join_response_frames_async(
                            self._transport.recv_message, "BGRFC_DEST_SHIP"
                        )
                    except (OSError, asyncio.IncompleteReadError, EOFError, TimeoutError) as exc:
                        raise CommunicationError(str(exc), original_exception=exc) from exc
                    # Inside the retry envelope on purpose: a refusal has to reach
                    # the caller rather than be retried as if it were a transport
                    # fault. See the note in Connection._submit_unit for what
                    # discarding this reply cost.
                    raise_for_rfc_error(_strip_gw_header(response))

                await self._submit_with_retry(
                    unit_id=uid,
                    unit_type=unit_type,
                    request_bytes=request,
                    send_coro_factory=_do_send,
                    max_retries=self._max_retries,
                    retry_delay=self._retry_delay,
                )
            finally:
                if self._session.state is SessionState.IN_CALL:
                    self._session.mark_ready()

    async def confirm_unit(self, unit_id: str, unit_type: str = "T") -> None:
        """Confirm a bgRFC unit as a distinct lifecycle step (TRFC-06 — async parity).

        Async port of :meth:`Connection.confirm_unit`.  Sends BGRFC_DEST_CONFIRM
        to the backend.  ``unit_type`` must match the type used at submit time
        (Pitfall 5).

        Credentials are never logged (T-09-04-CRED).
        """
        # Driven through the ordinary call path. This module's signature is one
        # the dictionary describes -- UNIT_ID as BYTE(16), UNIT_KIND as INT4 --
        # so the normal encoder handles it. The bespoke builder this replaced
        # sent parameters that do not exist: BGRFC_UNIT_ID as 32 hex characters
        # in UTF-16LE, and BGRFC_UNIT_TYPE as the character 'T' or 'Q'.
        await self.call(
            "BGRFC_DEST_CONFIRM",
            UNIT_ID=bgrfc_unit_id_bytes(unit_id),
            UNIT_KIND=bgrfc_unit_kind(unit_type),
        )

    async def rollback_unit(self, unit_id: str, unit_type: str = "T") -> None:
        """Signal bgRFC unit rollback (TRFC-06 — async parity).

        Async port of :meth:`Connection.rollback_unit`.  Sends a state query
        so unit_id validation fires (T-06-U02); full rollback FM is OG-06-02.

        Credentials are never logged (T-09-04-CRED).
        """
        # There is no client-side rollback module -- see Connection.rollback_unit.
        await self.get_unit_state(unit_id, unit_type)

    async def get_unit_state(self, unit_id: str, unit_type: str = "T") -> UnitState:
        """Query the current state of a bgRFC unit on the backend (TRFC-06 — async parity).

        Async port of :meth:`Connection.get_unit_state`.  Returns a
        :class:`~saprfclib.stores.UnitState` enum value.

        Credentials are never logged (T-09-04-CRED).
        """
        # Driven through the ordinary call path. This module's signature is one
        # the dictionary describes -- UNIT_ID as BYTE(16), UNIT_KIND as INT4 --
        # so the normal encoder handles it. The bespoke builder this replaced
        # sent parameters that do not exist: BGRFC_UNIT_ID as 32 hex characters
        # in UTF-16LE, and BGRFC_UNIT_TYPE as the character 'T' or 'Q'.
        result = await self.call(
            "BGRFC_CHECK_UNIT_STATE_SERVER",
            UNIT_ID=bgrfc_unit_id_bytes(unit_id),
            UNIT_KIND=bgrfc_unit_kind(unit_type),
        )
        raw = result.get("STATE")
        if not isinstance(raw, int):
            raise TransactionalError(
                f"BGRFC_CHECK_UNIT_STATE_SERVER returned no integer STATE for {unit_id}; "
                f"got {type(raw).__name__}"
            )
        name, recognised = unit_state_from_wire(raw)
        if not recognised:
            raise TransactionalError(
                f"BGRFC_CHECK_UNIT_STATE_SERVER answered STATE={raw} for {unit_id}, a "
                "value this library has no meaning for. Reported rather than guessed: "
                "the parser this replaced answered NOT_FOUND for anything it could not "
                "read, so an unrecognised state was indistinguishable from a unit the "
                "backend has no record of."
            )
        return UnitState[name]

    async def retry_parked(self, tid: str) -> None:
        """Re-send a parked tRFC call from the durable store (D-03b).

        Reads the parked request bytes for ``tid`` from :attr:`_tid_store` and
        re-sends them through the same send/recv envelope wrapped in
        :meth:`_submit_with_retry`.  On success, removes the parked entry so
        subsequent :meth:`retry_parked` calls for the same TID raise
        :class:`~saprfclib.exceptions.TransactionalError`.

        Does NOT re-marshal the original parameters — re-uses the exact bytes
        from the store (D-03b: no re-marshaling).  The same TID is reused so
        exactly-once delivery is preserved (a resubmit of a known TID is accepted
        and not run again — live, docs/protocol/trfc.md).

        Raises:
            TransactionalError: if no parked call exists for ``tid`` (unknown TID
                or already cleaned up), or if no ``tid_store`` is configured.
            RetryExhausted:     if the re-send exhausts all retries.
            CommunicationError: propagated directly if the call fails without retry.

        Credentials are never logged (T-09-04-CRED).
        """
        from saprfclib.exceptions import TransactionalError

        if self._tid_store is None:
            raise TransactionalError(f"retry_parked: no tid_store configured for {tid}")

        payload = await asyncio.to_thread(self._tid_store.get_parked, tid)
        if payload is None:
            raise TransactionalError(f"no parked call for {tid}")

        # Re-send the stored request without re-marshaling (D-03b), framed for the
        # connection it goes out on (#115, see _reframe_parked).
        async def _do_resend() -> None:
            try:
                await self._send_request(_reframe_parked(payload, self._session))
                response = await _join_response_frames_async(
                    self._transport.recv_message, f"retry {tid}"
                )
            except (OSError, asyncio.IncompleteReadError, EOFError, TimeoutError) as exc:
                raise CommunicationError(str(exc), original_exception=exc) from exc
            # An ABAP error on a re-drive is deterministic: retrying it would
            # re-send the same bytes for the same TID to the same refusal.
            raise_for_rfc_error(_strip_gw_header(response))

        async with self._lock:
            self._session._require_state(SessionState.READY)
            self._session.mark_in_call()
            try:
                await self._submit_with_retry(
                    tid=tid,
                    request_bytes=payload,
                    send_coro_factory=_do_resend,
                    max_retries=self._max_retries,
                    retry_delay=self._retry_delay,
                )
            finally:
                if self._session.state is SessionState.IN_CALL:
                    self._session.mark_ready()

        # On success: remove the parked entry so re-drive is idempotent (D-03b).
        await asyncio.to_thread(self._tid_store.delete_parked, tid)

    async def retry_parked_unit(self, unit_id: str, unit_type: str = "T") -> None:
        """Re-send a parked bgRFC unit from the durable store (D-03b).

        Reads the parked request bytes for ``(unit_id, unit_type)`` from
        :attr:`_unit_store` and re-sends them through the retry loop.  On
        success, removes the parked entry.

        Raises:
            TransactionalError: if no parked unit exists or no ``unit_store`` is
                configured.
            RetryExhausted:     if the re-send exhausts all retries.

        Credentials are never logged (T-09-04-CRED).
        """
        from saprfclib.exceptions import TransactionalError

        if self._unit_store is None:
            raise TransactionalError(f"retry_parked_unit: no unit_store configured for {unit_id}")

        payload = await asyncio.to_thread(
            self._unit_store.get_parked,
            unit_id,
            unit_type,
        )
        if payload is None:
            raise TransactionalError(f"no parked unit for {unit_id} ({unit_type})")

        async def _do_resend() -> None:
            try:
                await self._send_request(_reframe_parked(payload, self._session))
                response = await _join_response_frames_async(
                    self._transport.recv_message, f"retry unit {unit_id}"
                )
            except (OSError, asyncio.IncompleteReadError, EOFError, TimeoutError) as exc:
                raise CommunicationError(str(exc), original_exception=exc) from exc
            raise_for_rfc_error(_strip_gw_header(response))

        async with self._lock:
            self._session._require_state(SessionState.READY)
            self._session.mark_in_call()
            try:
                await self._submit_with_retry(
                    unit_id=unit_id,
                    unit_type=unit_type,
                    request_bytes=payload,
                    send_coro_factory=_do_resend,
                    max_retries=self._max_retries,
                    retry_delay=self._retry_delay,
                )
            finally:
                if self._session.state is SessionState.IN_CALL:
                    self._session.mark_ready()

        await asyncio.to_thread(
            self._unit_store.delete_parked,
            unit_id,
            unit_type,
        )

    # ------------------------------------------------------------------ #
    # Async context manager support (D-08: async with connect_async())    #
    # ------------------------------------------------------------------ #

    async def __aenter__(self) -> AsyncConnection:
        return self

    async def __aexit__(self, *args: object) -> None:
        await self.close()


# ---------------------------------------------------------------------------
# connect_async — public async entry point for classic TCP paths (D-08)
# ---------------------------------------------------------------------------


class _ThreadedAsyncConnection(AsyncConnection):
    """AsyncConnection backed by a synchronous :class:`Connection` (issue #17).

    SNC and WebSocket RFC are implemented once, in the synchronous connection.
    Rather than duplicate that wire logic for asyncio — two implementations of a
    security handshake that can drift apart — this class runs the synchronous
    connection on a dedicated single worker thread and awaits it. The thread owns
    the connection for its whole life, which is the ownership model the library
    already requires (one thread per connection), and the event loop never blocks.

    A cancelled await does not interrupt the operation already running on the
    worker: it finishes there, and the next call queues behind it, so the
    connection's byte stream stays consistent.
    """

    def __init__(self, sync_conn: Connection, executor: ThreadPoolExecutor) -> None:
        # Deliberately not calling AsyncConnection.__init__: there is no async
        # transport or session here; every operation is delegated.
        self._sync = sync_conn
        self._executor = executor
        self._closed = False
        self.metrics = sync_conn.metrics  # same counters as the sync connection

    @classmethod
    async def open(cls, **kwargs: Any) -> _ThreadedAsyncConnection:
        executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="saprfclib-conn")
        loop = asyncio.get_running_loop()
        try:
            sync_conn = await loop.run_in_executor(executor, functools.partial(connect, **kwargs))
        except BaseException:
            executor.shutdown(wait=False)
            raise
        return cls(sync_conn, executor)

    @property
    def _session(self) -> Session:  # type: ignore[override]  # read-only: AsyncConnection assigns it, this class wraps one
        """The wrapped connection's session, so state checks see the real one.

        transaction() and the pool's retired-connection check read ``_session``;
        this connection runs the sync implementation and has none of its own.
        """
        return self._sync._session

    async def _run(self, fn: Callable[..., _T], *args: Any, **kwargs: Any) -> _T:
        if self._closed:
            raise ValueError("connection is closed")
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(self._executor, functools.partial(fn, *args, **kwargs))

    @property
    def sys_id(self) -> str | None:
        return self._sync.sys_id

    def get_connection_attributes(self) -> ConnectionAttributes:
        return self._sync.get_connection_attributes()

    async def call(self, func_name: str, **params: object) -> dict[str, Any]:
        # Copied here, on the event loop, not on the worker (#86): the caller's code
        # keeps running while the worker sends.
        params = snapshot_params(params, getattr(self._sync, "_call_limits", None))
        return await self._run(self._sync.call, func_name, **params)

    async def ping(self) -> bool:
        return await self._run(self._sync.ping)

    async def reset_server_context(self) -> None:
        await self._run(self._sync.reset_server_context)

    def add_callback(
        self,
        func_name: str,
        handler: Callable[[dict[str, Any]], dict[str, Any]],
        desc: FunctionDesc | None = None,
    ) -> None:
        self._sync.add_callback(func_name, handler, desc)

    async def cancel(self) -> bool:
        # Not queued behind the worker: the call it cancels is what occupies it.
        return self._sync.cancel()

    async def check_metadata(self) -> list[str]:
        result: list[str] = await self._run(self._sync.check_metadata)
        return result

    def invalidate_metadata(self, name: str | None = None) -> int:
        # No I/O, and the cache is thread-safe: no need to queue behind the worker.
        return self._sync.invalidate_metadata(name)

    async def close(self) -> None:
        if self._closed:
            return
        try:
            await self._run(self._sync.close)
        finally:
            self._closed = True
            self._executor.shutdown(wait=False)

    async def call_transactional(
        self,
        func_name: str,
        *,
        tid: str,
        queue: str | None = None,
        **params: object,
    ) -> None:
        params = snapshot_params(
            params, getattr(self._sync, "_call_limits", None)
        )  # #86, as in call()
        await self._run(self._sync.call_transactional, func_name, tid=tid, queue=queue, **params)

    async def confirm_tid(self, tid: str) -> None:
        await self._run(self._sync.confirm_tid, tid)

    def create_unit(
        self,
        uid: str | None = None,
        queues: list[str] | None = None,
    ) -> _AsyncUnitHandle:
        handle = self._sync.create_unit(uid, queues)
        return _AsyncUnitHandle(self, handle.unit_id, handle.unit_type, list(queues or []))

    async def _submit_unit(
        self,
        uid: str,
        unit_type: str,
        queues: list[str],
        buffered_calls: list[tuple[str, dict[str, Any]]],
    ) -> None:
        await self._run(self._sync._submit_unit, uid, unit_type, queues, buffered_calls)

    async def confirm_unit(self, unit_id: str, unit_type: str = "T") -> None:
        await self._run(self._sync.confirm_unit, unit_id, unit_type)

    async def rollback_unit(self, unit_id: str, unit_type: str = "T") -> None:
        await self._run(self._sync.rollback_unit, unit_id, unit_type)

    async def get_unit_state(self, unit_id: str, unit_type: str = "T") -> UnitState:
        return await self._run(self._sync.get_unit_state, unit_id, unit_type)

    async def retry_parked(self, tid: str) -> None:
        await self._run(self._sync.retry_parked, tid)

    async def retry_parked_unit(self, unit_id: str, unit_type: str = "T") -> None:
        await self._run(self._sync.retry_parked_unit, unit_id, unit_type)


async def connect_async(
    ashost: str,
    sysnr: str | int,
    client: str,
    user: str | None = None,
    passwd: str | None = None,
    *,
    lang: str = _DEFAULT_LANG,
    mysapsso2: str | None = None,
    strict_params: bool = False,
    allow_restricted_logon: bool = False,
    call_limits: CallLimits | None = None,
    basxml: bool = True,
    serialization: Literal["classic", "columns", "columns-zlib"] = "classic",
    timeout: float | None = None,
    connect_timeout: float | None = DEFAULT_CONNECT_TIMEOUT,
    metadata_cache: MetadataCache | None = None,
    metadata_cache_key: str | None = None,
    saprouter: str | None = None,
    mshost: str | None = None,
    msserv: int | str | None = None,
    ms_http_port: int | str | None = None,
    ms_use_http: bool = True,
    sysid: str | None = None,
    group: str | None = None,
    port: int | None = None,
    snc_lib: str | None = None,
    snc_partnername: str | None = None,
    snc_myname: str | None = None,
    snc_qop: int | None = None,
    snc_sso: bool | None = None,
    snc_pse: str | os.PathLike[str] | None = None,
    snc_pse_pin: str | None = None,
    snc_credential: SncCredential | None = None,
    snc_kerberos: bool | KerberosLogin | None = None,
    wshost: str | None = None,
    wsport: int | None = None,
    ws_path: str | None = None,
    ws_proxy_host: str | None = None,
    ws_proxy_port: int | None = None,
    ws_proxy_user: str | None = None,
    ws_proxy_pass: str | None = None,
    ws_tls_verify: bool = True,
    ws_tls: bool = True,
    read_timeout: float | None = DEFAULT_READ_TIMEOUT,
    proxy_type: str | None = None,
    proxy_host: str | None = None,
    proxy_port: int | None = None,
    proxy_jwt: str | None = None,
    proxy_scc_location_id: str | None = None,
    proxy_client_id: str | None = None,
    proxy_client_secret: str | None = None,
    proxy_token_url: str | None = None,
    socket_factory: Callable[[str, int], socket.socket] | None = None,
    gwhost: str | None = None,
    max_retries: int = 3,
    retry_delay: float = 1.0,
    tid_store: TidStore | None = None,
    unit_store: UnitStore | None = None,
) -> AsyncConnection:
    """Open an async classic-RFC connection and return a ready AsyncConnection.

    Supports direct TCP, SAProuter, and message-server (load-balanced) paths —
    the same three paths as the sync connect() classic branch.

    SNC (``snc_pse`` / ``snc_credential`` / ``snc_lib``) and WebSocket RFC
    (``wshost``) connections are served by the synchronous implementation running on
    a dedicated worker thread that owns the connection; every method is awaited
    without blocking the event loop (issue #17). See :class:`_ThreadedAsyncConnection`.

    Credentials (passwd) are never logged or interpolated into exception messages
    (T-09-03-CRED). Returns a ready AsyncConnection usable as an async context
    manager: ``async with await connect_async(...) as conn: ...``

    Retry parameters (D-01/D-02):
        max_retries:  Maximum number of retry attempts on CommunicationError (default 3).
        retry_delay:  Base backoff delay in seconds; doubles each attempt (default 1.0).
        tid_store:    Pluggable TidStore for durable tRFC/qRFC parking (D-03b).
        unit_store:   Pluggable UnitStore for durable bgRFC parking (D-03b).

    ``lang`` is the logon language — one-character SAP code or two-character ISO
    code, matching saprfclib.connect(). ``strict_params`` likewise mirrors
    saprfclib.connect(): False (default) drops undeclared keyword arguments with a
    warning, True raises.
    """
    # Yes/no parameters: refuse values a truthiness test would misread (issue #64).
    strict_params = _flag("strict_params", strict_params)
    basxml = _flag("basxml", basxml)
    serialization = _check_serialization(serialization)
    if serialization != "classic" and wshost:
        # The WebSocket logon carries no 0x0160 offer; no capture shows one.
        raise ValueError(f"serialization={serialization!r} is not available over WebSocket RFC")
    allow_restricted_logon = _flag("allow_restricted_logon", allow_restricted_logon)
    ws_tls_verify = _flag("ws_tls_verify", ws_tls_verify)
    ws_tls = _flag("ws_tls", ws_tls)
    if not ws_tls and wshost is not None and wsport is None:
        # 443 is the TLS default; a plain-HTTP ICM port differs per system.
        raise ValueError("ws_tls=False needs wsport: the ICM's HTTP port")
    ms_use_http = _flag("ms_use_http", ms_use_http)
    if snc_sso is not None:
        snc_sso = _flag("snc_sso", snc_sso)
    if isinstance(snc_kerberos, (bool, int, str)):  # a KerberosLogin passes as is
        snc_kerberos = _flag("snc_kerberos", snc_kerberos)
    snc_enabled = (
        snc_lib is not None
        or snc_pse is not None
        or snc_credential is not None
        or bool(snc_kerberos)
        or snc_partnername is not None
    )
    _check_logon_ticket(mysapsso2, user=user, passwd=passwd, wshost=wshost, snc=snc_enabled)
    if snc_enabled or wshost is not None:
        return await _ThreadedAsyncConnection.open(
            ashost=ashost,
            sysnr=sysnr,
            client=client,
            user=user,
            passwd=passwd,
            lang=lang,
            strict_params=strict_params,
            basxml=basxml,
            serialization=serialization,
            allow_restricted_logon=allow_restricted_logon,
            call_limits=call_limits,
            timeout=timeout,
            connect_timeout=connect_timeout,
            read_timeout=read_timeout,
            metadata_cache=metadata_cache,
            metadata_cache_key=metadata_cache_key,
            saprouter=saprouter,
            mshost=mshost,
            msserv=msserv,
            ms_http_port=ms_http_port,
            ms_use_http=ms_use_http,
            sysid=sysid,
            group=group,
            port=port,
            wshost=wshost,
            wsport=wsport,
            ws_path=ws_path,
            ws_proxy_host=ws_proxy_host,
            ws_proxy_port=ws_proxy_port,
            ws_proxy_user=ws_proxy_user,
            ws_proxy_pass=ws_proxy_pass,
            ws_tls_verify=ws_tls_verify,
            ws_tls=ws_tls,
            proxy_type=proxy_type,
            proxy_host=proxy_host,
            proxy_port=proxy_port,
            proxy_jwt=proxy_jwt,
            proxy_scc_location_id=proxy_scc_location_id,
            proxy_client_id=proxy_client_id,
            proxy_client_secret=proxy_client_secret,
            proxy_token_url=proxy_token_url,
            socket_factory=socket_factory,
            gwhost=gwhost,
            snc_lib=snc_lib,
            snc_partnername=snc_partnername,
            snc_myname=snc_myname,
            snc_qop=snc_qop,
            snc_sso=snc_sso,
            snc_pse=snc_pse,
            snc_pse_pin=snc_pse_pin,
            snc_credential=snc_credential,
            snc_kerberos=snc_kerberos,
            max_retries=max_retries,
            retry_delay=retry_delay,
            tid_store=tid_store,
            unit_store=unit_store,
        )

    if mysapsso2 is None:
        user, passwd = _resolve_credentials(user, passwd, snc_lib=snc_lib, ashost=ashost)

    # SOCKS5 proxy (issue #51, D-39/40/41). The handshake and the token fetch are
    # blocking; connect_tcp_async runs the socket_factory in a thread executor, and
    # the token fetch is pushed off the loop here with to_thread.
    _validate_proxy_args(
        proxy_type, proxy_host, proxy_port, socket_factory, wshost=wshost, gwhost=gwhost
    )
    if proxy_type == "socks5":
        _proxy_jwt = await asyncio.to_thread(
            _resolve_proxy_jwt,
            proxy_jwt,
            proxy_client_id,
            proxy_client_secret,
            proxy_token_url,
            connect_timeout=connect_timeout,
        )
        socket_factory = _make_socks5_socket_factory(
            proxy_host,  # type: ignore[arg-type]  # validated non-None above
            proxy_port,  # type: ignore[arg-type]
            jwt=_proxy_jwt,
            scc_location_id=proxy_scc_location_id or "",
            connect_timeout=connect_timeout,
            read_timeout=None,
        )

    from saprfclib.router import (
        first_hop_address,
        open_route_async,
        parse_route_string,
    )

    if mshost is not None:
        # Message-server resolve, as connect() does it (HTTP first unless
        # ms_use_http=False): sync I/O, run off the event loop.
        ashost, sysnr = await asyncio.to_thread(
            lambda: _resolve_via_message_server(
                mshost,
                group=group,
                sysid=sysid,
                msserv=msserv,
                ms_http_port=ms_http_port,
                use_http=ms_use_http,
                timeout=timeout,
                connect_timeout=connect_timeout,
                read_timeout=read_timeout,
            )
        )

    # See connect(): an explicit port replaces the derivation.
    port = port if port is not None else 3300 + int(sysnr)
    # SAProuter: connect to the first router; the route names the rest (see connect()).
    route_hops = parse_route_string(saprouter) if saprouter is not None else None
    tcp_host, tcp_port = first_hop_address(route_hops) if route_hops else (ashost, port)

    async def _open_transport() -> AsyncTransport:
        opened = await connect_tcp_async(
            tcp_host,
            tcp_port,
            timeout=timeout,
            connect_timeout=connect_timeout,
            socket_factory=socket_factory,
        )
        if route_hops is not None:
            await open_route_async(opened, route_hops, ashost, str(port))
        return opened

    transport = await _open_transport()

    conn = AsyncConnection(
        transport,
        max_retries=max_retries,
        retry_delay=retry_delay,
        tid_store=tid_store,
        unit_store=unit_store,
        strict_params=strict_params,
        basxml=basxml,
        serialization=serialization,
        allow_restricted_logon=allow_restricted_logon,
        call_limits=call_limits,
        metadata_cache=metadata_cache,
        metadata_cache_key=metadata_cache_key,
    )
    await conn._handshake(
        client=client,
        user=user,
        passwd=passwd,
        ashost=ashost,
        sysnr=int(sysnr),
        lang=lang,
        gwhost=gwhost,
        mysapsso2=mysapsso2,
    )
    # A transactional retry reopens the same route (#75).
    conn._reopen = _open_transport
    return conn
