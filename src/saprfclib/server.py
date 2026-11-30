# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

# saprfclib — RFC server core (sans-I/O dispatch + asyncio serve facade)
#
# RfcServer is "Phase 4's client run backwards": a Python process that registers a
# PROGRAM_ID with an SAP gateway (ServerSession, Plan 05-02) and answers the RFC
# calls the gateway pushes to it. Application code registers handlers by function
# module name; an inbound call frame is deserialized into a typed request dict and
# the handler's return dict is serialized back to the wire.
#
# Requirements (SERVER-01,03,04,05,06):
#   SERVER-01  handler registry + @server.function decorator + set_generic_handler
#   SERVER-03  inbound request deserialize into a typed dict (codec.decode per field)
#   SERVER-04  response serialize (0x0500 + 0x0420=0 + EXPORTING/CHANGING/TABLE pairs)
#   SERVER-05  authentication callback (allow/deny before handler dispatch)
#   SERVER-06  handler-exception isolation + asyncio dispatch + serve_forever facade
#
# Design (CLAUDE.md §"Async vs Sync"): the protocol is a sans-I/O core
# (``dispatch_inbound(frame) -> bytes``) so it is testable byte-for-byte with ZERO
# sockets against the Wave-1 golden fixtures. The asyncio serve loop and the
# ``serve_forever`` background-thread facade wrap that core; this is the repo's
# first asyncio surface (no in-repo analog — D-01/D-02).
#
# Wire reuse (RESEARCH "Don't Hand-Roll"; PATTERNS server.py section): the server
# reuses invoke.py's TLV machinery (``tlv_record`` writer, ``_extract_name_value_pairs``
# reader) and codec.py with directions flipped — it NEVER hand-rolls a second TLV
# parser/writer (Anti-Pattern). Direction inversion (Pitfall 4): the request carries
# the client's IMPORTING values (the server *reads* them); the handler *produces*
# the EXPORTING/CHANGING/TABLE values the server writes back.
#
# Security:
#   T-05-C01  every handler call is wrapped in try/except — one bad handler never
#             crashes the serve loop; the failure becomes a SYSTEM_FAILURE response.
#   T-05-C02  the SYSTEM_FAILURE message carries only str(exc) — never a full
#             traceback and never inbound credentials.
#   T-05-C03  inbound user/passwd are NEVER logged or echoed (T-04-CRED).
#   T-05-C04  all inbound TLV is parsed with the bounds-checked invoke walkers.
#   T-05-C06  the auth callback (if set) runs BEFORE handler dispatch; deny skips
#             the handler and returns an auth-failure SYSTEM_FAILURE.
from __future__ import annotations

import asyncio
import inspect
import logging
import struct
import threading
from collections.abc import Callable
from typing import Any

from saprfclib.basxml import (
    TAG_BXML_HEADER,
    bxml_body,
    bxml_records,
    decode_bxml,
    decode_bxml_parameter,
    encode_bxml,
)
from saprfclib.codec import RFCTYPE_TABLE, decode, encode
from saprfclib.connection import (
    _TAG_PASSWORD,
    _TAG_USER,
    _ab_scramble,
    _strip_gw_header,
)
from saprfclib.invoke import (
    _TID_ALPHABET,
    _TID_LN,
    _TRFC_STATE_TID,
    _decode_utf16le,
    _extract_name_value_pairs,
    _iter_tlv_records,
    _parse_tlv_stream,
    bgrfc_unit_type_from_kind,
    parse_bgrfc_sdata,
    tlv_record,
    unit_state_to_wire,
    xml_parameter_records,
)
from saprfclib.metadata import FunctionDesc
from saprfclib.server_session import _MAX_PROGRAM_ID, ServerSession, check_program_id
from saprfclib.stores import (
    InMemoryTidStore,
    InMemoryUnitStore,
    TidStore,
    UnitState,
    UnitStore,
)
from saprfclib.transport import AsyncTransport, Transport
from saprfclib.types import (
    RFC_CHANGING,
    RFC_EXPORT,
    RFC_TABLES,
    FieldDesc,
)
from saprfclib.xmlparam import decode_xml_parameter, travels_as_xml

__all__ = ["RfcServer", "AsyncRfcServer"]

# --------------------------------------------------------------------------- #
# TLV tags — reuse invoke.py's confirmed constants (no second tag set).
# --------------------------------------------------------------------------- #
_TAG_FUNC_NAME = 0x0102  # function name UTF-16LE (invoke._TAG_FUNC_NAME)
_TAG_PARAM_NAME = 0x0201  # IN/CHANGING/TABLE param name (invoke._TAG_PARAM_NAME)
_TAG_PARAM_VALUE = 0x0203  # param value bytes (invoke._TAG_PARAM_VALUE)
# Server-direction TABLE records — same tags the client uses, with 0x0304 for rows
# (the tag a real SAP server uses in every captured response).
_TAG_TABLE_NAME = 0x0301
_TAG_TABLE_INFO = 0x0302
_TAG_TABLE_ROW = 0x0304
_TAG_DM_TABLE_ID = 0x0330
_TAG_TERMINATOR = 0xFFFF  # stream terminator (invoke._TAG_TERMINATOR)

# Response-only tags (invoke._TAG_RESPONSE_START / _TAG_RETURN_CODE; OQ-3/A4).
_TAG_RESPONSE_START = 0x0500  # empty: response-start marker
_TAG_RETURN_CODE = 0x0420  # 4B BE uint32 return code (0 = success)
_TAG_ERROR_MESSAGE = 0x0402  # error message text (server-direction; from fixture)

_logger = logging.getLogger(__name__)

# Return codes. 0 = OK in the reply's 0x0420 record, as in every successful reply. A
# failure carries no 0x0420 at all (_build_system_failure). 16 is what an on_check /
# check callback returns for a TID or unit already executed, as in the SDK's API; it is
# not sent: such a LUW is answered as one that ran (live probe, trfc_inbound.json).
_RC_OK = 0
_RC_EXECUTED = 16

# How the reference SDK's server answers a call it cannot run (live captures through a
# registered destination, ABAP Platform 2025, 2026-11-26, tests/golden/framing/
# callback.json): no 0x0500 and no 0x0420, but 0x0403 with an error key -- RFC_NOT_FOUND
# for a function it does not have -- and 0x0402 with the message ("Function
# STFC_CONNECTION not found"), or 0x0402 alone after a handler raised. ABAP receives
# either as SYSTEM_FAILURE with that message, and the server goes on serving.
_TAG_ERROR_KEY = 0x0403
_KEY_NOT_FOUND = "RFC_NOT_FOUND"

# System FM names that trigger transactional dispatch.
# ARFC_DEST_SHIP is the tRFC/qRFC call-type discriminator (function name IS the marker).
_ARFC_DEST_SHIP = "ARFC_DEST_SHIP"  # tRFC/qRFC inbound (Plan 06-01)
_ARFC_DEST_CONFIRM = "ARFC_DEST_CONFIRM"  # tRFC confirm
_BGRFC_DEST_SHIP = "BGRFC_DEST_SHIP"  # bgRFC submit
_BGRFC_DEST_CONFIRM = "BGRFC_DEST_CONFIRM"  # bgRFC confirm
_BGRFC_CHECK_UNIT_STATE_SERVER = "BGRFC_CHECK_UNIT_STATE_SERVER"  # bgRFC state query
# SERVER_STATE in BGRFC_DEST_SHIP's answer for a unit that ran: 22202, from the
# reference server (live capture, ABAP Platform 2025, 2026-11-26,
# tests/golden/trfc/bgrfc_inbound.json).
_BGRFC_SERVER_STATE_DONE = 22202


# Directions whose values the SERVER produces on the response (Pitfall 4 mirror of
# invoke.parse_invoke_response: everything that is not pure IMPORTING comes back).
_RESPONSE_DIRECTIONS = frozenset({RFC_EXPORT, RFC_CHANGING, RFC_TABLES})


# --------------------------------------------------------------------------- #
# GW frame builders — sdk_listen.pcap ground truth (PKT4/PKT8/PKT9/PKT10/PKT11)
# --------------------------------------------------------------------------- #


def _build_ni_init(local_ip: bytes, local_host: str, program_id: str) -> bytes:
    """Build the 64B first frame of the registration socket.

    Golden fixture server_ni_init_client_long_progid.bin (13-char
    "ZFTNT_SIGTEST", NW RFC SDK). The body layout is shared with the client NI init
    (client_ni_init_request.bin, program "python3"), which differs only in [0:2]=0203.

    [0:2]=020b [2:6]=local IPv4 [6:10]=zeros [10:20]=program_id[:9], NUL-padded
    [20:24]="1100" [24:28]=zeros [28:30]=0006 [30:38]=hostname[:8], blank-padded
    [38:46]=program_id[:8], blank-padded [46:54]=blanks [54:58]=06cbffff [58:64]=zeros
    """
    prog_id_enc = program_id.encode("ascii")
    # NUL-padded, not blank-padded. From client_ni_init_request.bin has
    # "python3\x00\x00\x00"; up to 0.1.8 this sent "python3\x00  ".
    proc_name_10 = prog_id_enc[:9].ljust(10, b"\x00")
    local_host_8 = local_host[:8].encode("ascii", "replace").ljust(8, b"\x20")
    # Program ID is cut at 8 here; the full ID goes in the 512B TPNAME frame.
    # From long_progid fixture — the SDK sends "ZFTNT_SI" for "ZFTNT_SIGTEST".
    prog_id_8 = prog_id_enc[:8].ljust(8, b"\x20")
    # [46:54] must stay blank. Behavioural probe 2026-10-27 (A4H gateway): any
    # non-blank value here makes the gateway close the handle without a reply and
    # log "REGISTER_TP conv id not initialized" (issue #58). Releases up to 0.1.8
    # wrote program_id[8:16] here, which broke every program ID over 8 characters.
    # The field is the conversation ID: a program the gateway starts sends the ID it
    # was given here (kind 0203), and the gateway then uses it as the conversation ID
    # of that connection. Golden fixture client_ni_init_started_program.bin.
    blank_8 = b"\x20" * 8
    frame = (
        b"\x02\x0b"
        + local_ip
        + b"\x00\x00\x00\x00"
        + proc_name_10
        + b"1100"
        + b"\x00\x00\x00\x00"
        + b"\x00\x06"
        + local_host_8
        + prog_id_8
        + blank_8
        + b"\x06\xcb\xff\xff"
        + b"\x00" * 6
    )
    if len(frame) != 64:
        raise ValueError(f"local_ip must be 4 bytes, got {len(local_ip)}")
    return frame


def _build_reg_waiting() -> bytes:
    """Build 06d1 REG_WAITING (80B) — sent after the 512B TPNAME frame.

    Signals GW "ready to accept CPI-C calls" → SMGW: "Waiting for CPI-C Call".
    GW responds with 06cf assigning a session handle.

    Golden fixture server_reg_waiting.bin (NW RFC SDK, 2026-10-27).
    Layout (80B): [0:2]=06d1 [2:4]=0700 [4:6]=ffff [30]=0x01
    [40:48]=local conv ID "H0000001"  [48:52]=0x50 (frame size)  [76:80]=ffffffff
    """
    frame = bytearray(80)
    frame[0:2] = b"\x06\xd1"
    frame[2:4] = b"\x07\x00"
    frame[4:6] = b"\xff\xff"
    # Earlier releases put this 0x01 at [39] and wrote "\x00H000001" at [40:48];
    # the 2026-10-27 SDK capture has 0x01 at [30] and "H0000001".
    frame[30] = 0x01
    frame[40:48] = b"H0000001"
    frame[48:52] = b"\x00\x00\x00\x50"  # = 80 (frame size)
    frame[76:80] = b"\xff\xff\xff\xff"
    return bytes(frame)


def _build_listen_end() -> bytes:
    """Build 06d0 (80B) — sent once when the server stops, right before closing.

    Golden fixture server_listen_end.bin (NW RFC SDK, 2026-10-27): the SDK
    sends it at shutdown, immediately before FIN, and never after a call. Identical
    to 06d1 except for the type.
    """
    frame = bytearray(_build_reg_waiting())
    frame[0:2] = b"\x06\xd0"
    return bytes(frame)


def _build_post_call_b(gw_handle: bytes) -> bytes:
    """Build 060b GW_MONITOR frame (80B) — sent after 0608 response (PKT9).

    [0:2]=060b [2:4]=0700 [4:6]=ffff [6:40]=zeros
    [40:48]=GW handle  [48:76]=zeros  [76:80]=ffff0001
    """
    frame = bytearray(80)
    frame[0:2] = b"\x06\x0b"
    frame[2:4] = b"\x07\x00"
    frame[4:6] = b"\xff\xff"
    frame[40:48] = gw_handle
    frame[76:78] = b"\xff\xff"
    frame[78:80] = b"\x00\x01"
    return bytes(frame)


def _build_post_call_d2(gw_handle: bytes) -> bytes:
    """Build 06d2 dispatch-done frame (80B) — sent after 060b (PKT10).

    Golden fixture server_dispatch_done.bin (NW RFC SDK, 2026-10-27).
    [30]=0x01  [40:48]=GW handle  [48:52]=0x50  [76:80]=ffff0001
    """
    frame = bytearray(80)
    frame[0:2] = b"\x06\xd2"
    frame[2:4] = b"\x07\x00"
    frame[4:6] = b"\xff\xff"
    frame[30] = 0x01  # was [39] before the 2026-10-27 capture; see _build_reg_waiting
    frame[40:48] = gw_handle
    frame[48:52] = b"\x00\x00\x00\x50"
    frame[76:78] = b"\xff\xff"
    frame[78:80] = b"\x00\x01"
    return bytes(frame)


def _wrap_in_0608(rfc_data: bytes, gw_handle: bytes) -> bytes:
    """Wrap RFC response TLV in 0608 GW frame header (sdk_listen.pcap PKT8).

    80B header: [0:2]=0608 [2:4]=0700 [4:6]=ffff [6:40]=zeros
    [40:48]=GW handle  [48:52]=len(rfc_data) BE  [52:76]=zeros  [76:80]=ffff0001
    Then rfc_data follows.
    """
    import struct as _struct

    frame = bytearray(80)
    frame[0:2] = b"\x06\x08"
    frame[2:4] = b"\x07\x00"
    frame[4:6] = b"\xff\xff"
    frame[40:48] = gw_handle
    _struct.pack_into(">I", frame, 48, len(rfc_data))
    frame[76:78] = b"\xff\xff"
    frame[78:80] = b"\x00\x01"
    return bytes(frame) + rfc_data


def _extract_5001_params(data: bytes) -> dict[str, str]:
    """Parse tag 0x5001 compact param block → IMPORTING CHAR param values.

    [ASSUMED] format — no committed capture contains a 0x5001 block; a capture of SAP
    calling a registered server with IMPORTING CHAR parameters would settle it:
      [0:14]  stream header: '$' magic (0x24) + 'H' (0x48) + 12 bytes flags
      [14..]  Entry stream:
              0x54 [name_len 1B] [name_ascii] = type-spec (EXPORTING from server)
              0x51 [name_len 1B] [name_ascii] = IMPORTING param (value follows)
              0x44 = DDic type descriptor (a variable-length block; not a
                     declaration entry)
              0x45 = end marker
      After 0x44 DDic block: value compMode 0x43 'C' for CHAR type:
              0x43 [len_lo 1B] [0x80] [len bytes ASCII value]
              LE int16 = (0x80<<8)|len_lo = 0x8000|len → high bit = compressed flag,
              N = LE int16 & 0x7FFF bytes of ASCII content.

    Only CHAR-type params are decoded (compMode 0x43 pattern); other types (INT, FLOAT,
    DATE, STRING, TABLE, ...) are not decoded from this block. The request's
    0x0201/0x0203 pairs, when present, are decoded first (``_decode_request``).
    """
    params: dict[str, str] = {}
    pos = 14  # skip 14-byte header
    n = len(data)
    pending: list[str] = []

    while pos + 1 < n:
        entry_type = data[pos]
        if entry_type not in (0x54, 0x51):
            break
        if pos + 2 > n:
            break
        name_len = data[pos + 1]
        pos += 2
        if pos + name_len > n:
            break
        name = data[pos : pos + name_len].decode("ascii", "replace")
        pos += name_len
        if entry_type == 0x51:
            pending.append(name)

    # pos now past all declarations; scan for each pending param's value:
    # pattern: 0x43 [val_len_1B] 0x80 [val_bytes] 0x45
    #
    # Values are consumed in order, so pos only moves forward and the whole loop
    # is linear in the frame -- as long as a failed search stops it. It did not:
    # when no value was found for a name, pos stayed put and the next name
    # rescanned the same bytes to the end, making the cost quadratic in
    # attacker-controlled input. A 269 KB frame carrying 800 declarations and no
    # values took six seconds of CPU, and this runs on every inbound frame a
    # registered server receives.
    #
    # Stopping is also the correct answer, not just the fast one: a search that
    # failed over a region will fail identically for every later name, because it
    # covers exactly the same bytes.
    for name in pending:
        found = False
        i = pos
        while i + 3 < n:
            if data[i] == 0x43 and data[i + 2] == 0x80:
                val_len = data[i + 1]
                val_end = i + 3 + val_len
                if val_end < n and data[val_end] == 0x45:
                    params[name] = data[i + 3 : val_end].decode("ascii", "replace")
                    pos = val_end + 1
                    found = True
                    break
            i += 1
        if not found:
            break

    return params


# Gateway ports, per SAP's "TCP/IP Ports of All SAP Products":
#   Gateway          sapgw<NN>    3300   range 3300-3399   33<NN>
#   Gateway secured  sapgw<NN>s   4800   range 4800-4899   48<NN>
# <NN> is the application server's instance number, so it is 00-99.
_GW_PORT_BASE = 3300
_GW_SNC_PORT_BASE = 4800
_MAX_INSTANCE = 99


def _instance_from_service(name: str, prefix: str) -> int:
    """Parse the instance number out of a ``sapgw00``-style service name.

    Raises rather than falling back. A gateway service name whose instance cannot
    be read is a configuration mistake, and answering it with a plausible default
    connects the server to the wrong gateway — which does not fail visibly, it
    registers somewhere nobody is looking for it.
    """
    suffix = name.strip()[len(prefix) :]
    if not suffix.isdigit():
        raise ValueError(
            f"cannot read an instance number from service name {name!r}: "
            f"expected {prefix}NN with NN a two-digit instance, e.g. {prefix}00"
        )
    instance = int(suffix)
    if not 0 <= instance <= _MAX_INSTANCE:
        raise ValueError(
            f"instance {instance} in service name {name!r} is outside 0-{_MAX_INSTANCE}; "
            f"the documented gateway range is {_GW_PORT_BASE}-{_GW_PORT_BASE + 99}"
        )
    return instance


def _gwserv_port(gwserv: str) -> int:
    """Resolve a SAP gateway service name to a TCP port.

    ``sapgwNN`` becomes 3300+NN; a numeric string is taken as the port; anything
    else is looked up in /etc/services.

    Every unreadable form raises. This used to answer ``sapgwfoo``, a bare
    ``sapgw`` and anything else it could not parse with 3300, and to compute
    ``sapgw999`` as 4299 and ``sapgw-5`` as 3295 — ports that are not gateways at
    all. A server that registers against the wrong gateway does not report an
    error; it simply never receives the calls it is waiting for.
    """
    s = gwserv.strip().lower()
    if s.startswith("sapgw"):
        return _GW_PORT_BASE + _instance_from_service(s, "sapgw")
    if s.isdigit():
        port = int(s)
        if not 0 < port <= 65535:
            raise ValueError(f"gateway port {port} is outside 1-65535")
        return port
    import socket as _sock

    try:
        return _sock.getservbyname(s, "tcp")
    except OSError:
        raise ValueError(
            f"gateway service {gwserv!r} is neither a sapgwNN name, a port number, "
            f"nor an entry in /etc/services"
        ) from None


def _dispatcher_svc_8(gwserv: str) -> bytes:
    """Derive the 8-byte SAP dispatcher service name from the gateway service.

    REGISTER_TP [64:72] uses the DISPATCHER service (e.g. "sapdp00 "), NOT the gateway
    service — even though the connection is made to the gateway port. The gateway requires
    the dispatcher service name here (pcap pkt8 confirmed: gwserv="sapgw00"/3300 but
    REGISTER_TP [64:72] = "sapdp00 "). Gateway port = 3300+sysnr; dispatcher = 3200+sysnr.
    """
    s = gwserv.strip().lower()
    if s.startswith("sapgw"):
        instance = _instance_from_service(s, "sapgw")
    elif s.isdigit():
        port = int(s)
        # Both documented gateway ranges map to an instance: 33<NN> plain and
        # 48<NN> SNC-secured. Taking port-3300 unconditionally turned the SNC
        # gateway 4800 into instance 1500 and produced "sapdp150" — a truncated
        # name for a dispatcher that does not exist.
        if _GW_PORT_BASE <= port <= _GW_PORT_BASE + _MAX_INSTANCE:
            instance = port - _GW_PORT_BASE
        elif _GW_SNC_PORT_BASE <= port <= _GW_SNC_PORT_BASE + _MAX_INSTANCE:
            instance = port - _GW_SNC_PORT_BASE
        else:
            raise ValueError(
                f"gateway port {port} is in neither documented range "
                f"({_GW_PORT_BASE}-{_GW_PORT_BASE + 99} plain, "
                f"{_GW_SNC_PORT_BASE}-{_GW_SNC_PORT_BASE + 99} SNC), so the dispatcher "
                f"service name cannot be derived. Pass gwserv as a sapgwNN name."
            )
    else:
        raise ValueError(
            f"cannot derive a dispatcher service name from gwserv {gwserv!r}: "
            f"expected sapgwNN or a gateway port number"
        )
    return f"sapdp{instance:02d}".ljust(8).encode("ascii")[:8]


def _bgrfc_values(tlv: bytes) -> dict[str, bytes]:
    """Name -> raw value of the 0x0201/0x0203 pairs of an inbound bgRFC call."""
    return {name.upper(): value for name, value in _extract_name_value_pairs(tlv)}


def _bgrfc_unit_of(tlv: bytes) -> tuple[str, str] | None:
    """(unit id as hex, 'T'/'Q') from UNIT_ID and UNIT_KIND values, or None."""
    values = _bgrfc_values(tlv)
    raw_id, raw_kind = values.get("UNIT_ID", b""), values.get("UNIT_KIND", b"")
    if len(raw_id) != 16 or len(raw_kind) != 4:
        return None
    unit_type = bgrfc_unit_type_from_kind(int.from_bytes(raw_kind, "little"))
    if unit_type is None:
        return None
    return raw_id.hex().upper(), unit_type


# --------------------------------------------------------------------------- #
# Inbound tRFC / qRFC (#122)
# --------------------------------------------------------------------------- #
#
# ABAP sends a LUW to a registered server as ARFC_DEST_SHIP with the STATE and DATA
# tables a client submits (docs/protocol/trfc.md, "Inbound tRFC"; live capture,
# ABAP Platform 2025, 2026-11-27, tests/golden/trfc/trfc_inbound.json). The row
# layouts are ARFC_DEST_SHIP's, from the system's metadata (set_trfc_descriptors).


def _rows(raw: bytes, field: FieldDesc, count: int | None) -> list[dict[str, Any]]:
    """A table's rows, decoded at the width they arrived in (codec._decode_table).

    ABAP sends STATE's rows as compressed 0x0304 records, which the table reader has
    already restored to full width (invoke._expand_compressed_row).
    """
    if field.type_desc is None:
        raise ValueError(f"the descriptor has no row layout for {field.name}")
    if not count:
        return []
    rows: list[dict[str, Any]] = decode(RFCTYPE_TABLE, raw, field, count)
    return rows


def _tid_of(row: dict[str, Any]) -> str:
    """The TID from a row's four TID columns (STATE, DATA and CALLID alike)."""
    tid = "".join(str(row.get(name, "")) for name in _TRFC_STATE_TID)
    if len(tid) != _TID_LN or any(c not in _TID_ALPHABET for c in tid):
        raise ValueError(f"TID {tid!r} is not {_TID_LN} characters of the TID alphabet")
    return tid


def _trfc_luw(tlv: bytes, ship: FunctionDesc) -> tuple[str, list[tuple[str, bytes]]]:
    """(TID, [(function, serialized call)]) of an ARFC_DEST_SHIP from ABAP.

    One STATE row per call, numbered by ARFCLUWCNT; the call itself is the DATA rows
    with the same ARFCLUWCNT in ARFCBLCNT order, their ARFCDATAnn columns joined.
    That is the client's layout (build_trfc_request), and it is what ABAP sent.
    """
    tables = {f.name: f for f in ship.parameters if f.type_desc is not None}
    if "STATE" not in tables or "DATA" not in tables:
        raise ValueError("the ARFC_DEST_SHIP descriptor has no STATE / DATA tables")
    counts: dict[str, int] = {}
    raw = {
        name.upper(): value for name, value in _extract_name_value_pairs(tlv, row_counts_out=counts)
    }
    state = _rows(raw.get("STATE", b""), tables["STATE"], counts.get("STATE"))
    data = _rows(raw.get("DATA", b""), tables["DATA"], counts.get("DATA"))
    if not state:
        raise ValueError("the LUW has no STATE rows")
    tids = {_tid_of(row) for row in state} | {_tid_of(row) for row in data}
    if len(tids) != 1:
        raise ValueError(f"the rows carry {len(tids)} TIDs, not one")
    data_layout = tables["DATA"].type_desc
    assert data_layout is not None  # tables holds only fields with a layout
    # The client builds DATA rows from the same ARFCDATAnn columns (build_trfc_request).
    columns = [f.name for f in data_layout.fields if f.name.startswith("ARFCDATA")]
    calls: list[tuple[str, bytes]] = []
    for row in sorted(state, key=lambda r: str(r.get("ARFCLUWCNT", ""))):
        luw = row.get("ARFCLUWCNT")
        blocks = sorted(
            (r for r in data if r.get("ARFCLUWCNT") == luw),
            key=lambda r: bytes(r.get("ARFCBLCNT", b"")),
        )
        if not blocks:
            raise ValueError(f"call {luw} ({row.get('ARFCFNAM', '').strip()}) has no DATA rows")
        record = b"".join(bytes(block[c]) for block in blocks for c in columns if c in block)
        calls.append((str(row.get("ARFCFNAM", "")).strip(), record))
    return tids.pop(), calls


def _trfc_ship_ok(request: bytes) -> bytes:
    """ARFC_DEST_SHIP's answer for a LUW that ran.

    The reference SDK's server answers with STATE and DATA at the widths the request
    declared and no rows (live, trfc_inbound.json); this sends the same tables after
    the return code saprfclib answers every successful call with.
    """
    parts = [
        tlv_record(_TAG_RESPONSE_START),
        tlv_record(_TAG_RETURN_CODE, struct.pack(">I", _RC_OK)),
    ]
    recs = list(_iter_tlv_records(request))
    for i, (tag, value) in enumerate(recs[:-1]):
        nxt_tag, nxt = recs[i + 1]
        if tag == _TAG_TABLE_NAME and nxt_tag == _TAG_TABLE_INFO and len(nxt) >= 4:
            parts.append(tlv_record(_TAG_TABLE_NAME, value))
            parts.append(tlv_record(_TAG_TABLE_INFO, nxt[:4] + b"\0\0\0\0"))
    parts.append(tlv_record(_TAG_TERMINATOR))
    return b"".join(parts)


def _carries_bxml(tlv: bytes) -> bool:
    """Whether an inbound call carries its values as a basXML document (0x4000)."""
    return any(tag == TAG_BXML_HEADER for tag, _ in _iter_tlv_records(tlv))


def _response_tlv(
    func_desc: FunctionDesc | None, result: dict[str, Any], *, basxml: bool = False
) -> bytes:
    """The reply to an inbound call (see RfcServer._build_response); shared with client callbacks.

    ``basxml``: the call came as a basXML document, and is answered with one, as the
    reference server answers it (live capture 2026-11-30, basxml.json).
    """
    result_upper = {k.upper(): v for k, v in result.items()}
    document: list[tuple[FieldDesc, Any]] = []
    dm_ids: list[str] = []  # DM table ids run from 1 in emission order
    parts: list[bytes] = [
        tlv_record(_TAG_RESPONSE_START),
        tlv_record(_TAG_RETURN_CODE, struct.pack(">I", _RC_OK)),
    ]
    if func_desc is not None:
        for field in func_desc.parameters:
            if field.direction not in _RESPONSE_DIRECTIONS:
                continue  # pure IMPORTING — client sent it, server does not echo
            name_upper = field.name.upper()
            if name_upper not in result_upper:
                # Skipping is right — output params are optional — but a handler
                # that meant to fill this one gets no hint: the client just sees
                # the key missing from its result dict.
                _logger.debug(
                    "server: handler for %s returned no value for output parameter "
                    "%s; it will be absent from the client's result",
                    func_desc.name,
                    field.name,
                )
                continue
            value = result_upper[name_upper]
            if basxml:
                document.append((field, value))
                continue
            if travels_as_xml(field):
                # Answered as the reference SDK's server answers (live capture,
                # 2026-11-26): one XML bracket per deep parameter.
                parts.extend(xml_parameter_records(field, value))
                continue
            if field.rfctype == RFCTYPE_TABLE:
                parts.extend(RfcServer._build_table_records(field, value, len(dm_ids) + 1))
                dm_ids.append(field.name)
                continue
            encoded = encode(field.rfctype, value, field)
            parts.append(tlv_record(_TAG_PARAM_NAME, field.name.encode("utf-16-le")))
            parts.append(tlv_record(_TAG_PARAM_VALUE, encoded))
    if basxml:
        parts.extend(bxml_records(encode_bxml(document)))
    parts.append(tlv_record(_TAG_TERMINATOR))
    return b"".join(parts)


class RfcServer:
    """Sans-I/O RFC server: handler registry + inbound dispatch + asyncio serve.

    Usage (sync facade, D-02)::

        server = RfcServer({"program_id": "MY_PROG", "gwhost": "gw", "gwserv": "sapgw00"})

        @server.function("STFC_CONNECTION", stfc_desc)
        def handle(request: dict) -> dict:
            return {"ECHOTEXT": request["REQUTEXT"], "RESPTEXT": "ok"}

        server.serve_forever()   # blocks; runs the asyncio loop in a daemon thread
        # ... server.stop() from another thread to tear down cleanly ...

    The offline-testable core is ``dispatch_inbound(frame) -> bytes`` (frame bytes
    in, response bytes out) — no sockets. ``serve``/``serve_forever`` drive it over
    a live gateway connection.
    """

    def __init__(self, params: dict[str, Any]) -> None:
        # Registration params (program_id/gwhost/gwserv). Shape is discretion; the
        # ServerSession enforces the registration constraints when serve() registers.
        self._params = dict(params)
        if "program_id" in self._params:
            # Loudly here, not later in the serve thread: the gateway accepts the
            # registration of an ID it will never route a call to.
            check_program_id(self._params["program_id"])
        # FM_NAME.upper() -> (FunctionDesc | None, handler) — mirrors MetadataCache keying.
        # func_desc may be None for transactional handlers where dispatch short-circuits
        # before deserialization (no FunctionDesc needed at registration time).
        self._registry: dict[
            str, tuple[FunctionDesc | None, Callable[[dict[str, Any]], dict[str, Any]]]
        ] = {}
        # Generic fallback consulted on a registry miss (D-09); None by default.
        self._generic: (
            Callable[
                [str], tuple[FunctionDesc | None, Callable[[dict[str, Any]], dict[str, Any]]] | None
            ]
            | None
        ) = None
        # Auth callback (SERVER-05); None means "no auth check" (allow all).
        self._auth_check: Callable[..., bool] | None = None
        # TID store (TRFC-03 / D-03): default InMemoryTidStore so a bare server works.
        # Replace with a custom durable store via set_tid_store().
        self._tid_store: TidStore = InMemoryTidStore()
        # Transaction lifecycle callbacks, as in the NW RFC SDK's public API
        # (RfcInstallTransactionHandlers).
        # When set, invoked at the corresponding check→commit/rollback→confirm sequence points.
        # Unset (None) means the store-only default behaviour applies (Task 1 dispatch).
        self._on_check_transaction: Callable[[str], int] | None = None
        self._on_commit_transaction: Callable[[str], None] | None = None
        self._on_rollback_transaction: Callable[[str], None] | None = None
        self._on_confirm_transaction: Callable[[str], None] | None = None
        # ARFC_DEST_SHIP / ARFC_DEST_CONFIRM as the system describes them: the layouts
        # of the STATE / DATA rows and of CALLID that inbound tRFC is read with.
        self._trfc_ship_desc: FunctionDesc | None = None
        self._trfc_confirm_desc: FunctionDesc | None = None
        # bgRFC Unit store (TRFC-07 / D-03): default InMemoryUnitStore so a bare server works.
        # Replace with a custom durable store via set_unit_store().
        self._unit_store: UnitStore = InMemoryUnitStore()
        # bgRFC unit lifecycle callbacks, as in the NW RFC SDK's public API
        # (RfcInstallBgRfcHandlers).
        # Unset (None) means store-only default behaviour applies.
        self._on_check_unit: Callable[..., int] | None = None
        self._on_commit_unit: Callable[..., None] | None = None
        self._on_rollback_unit: Callable[..., None] | None = None
        self._on_confirm_unit: Callable[..., None] | None = None
        self._on_get_unit_state: Callable[..., UnitState] | None = None
        # serve-loop lifecycle (set up by serve_forever).
        self._thread: threading.Thread | None = None
        self._transport: Transport | None = None  # live Transport; set during _serve_blocking
        self._stopped: bool = False
        self._session = ServerSession()

    # --------------------------------------------------------------------- #
    # Registry + decorator (SERVER-01, D-07/D-08/D-09)
    # --------------------------------------------------------------------- #
    def function(
        self, name: str, func_desc: FunctionDesc | None = None
    ) -> Callable[
        [Callable[[dict[str, Any]], dict[str, Any]]], Callable[[dict[str, Any]], dict[str, Any]]
    ]:
        """Decorator registering ``(func_desc, fn)`` under ``name.upper()`` (D-07).

        ``func_desc`` is optional: for transactional handlers where the server
        dispatch short-circuits before deserialization (e.g. duplicate TID returns
        RFC_EXECUTED without deserializing the request), ``FunctionDesc`` is not
        needed at registration time. Pass ``None`` or omit it in that case.

        The wrapped handler is returned unchanged, so the decorated name stays a
        normal callable::

            @server.function("STFC_CONNECTION", desc)  # sync: desc required for deserialization
            def handle(request: dict) -> dict: ...

            @server.function("MY_TRFC_FM")             # transactional: no desc needed at register
            def trfc_handle(request: dict) -> dict: ...
        """
        key = name.upper()

        def _register(
            fn: Callable[[dict[str, Any]], dict[str, Any]],
        ) -> Callable[[dict[str, Any]], dict[str, Any]]:
            self._registry[key] = (func_desc, fn)
            return fn

        return _register

    def set_generic_handler(
        self,
        fn: Callable[[str], tuple[FunctionDesc, Callable[[dict[str, Any]], dict[str, Any]]] | None],
    ) -> None:
        """Register a fallback consulted on a registry miss (D-09).

        ``fn(func_name)`` returns ``(FunctionDesc, handler)`` to serve the call, or
        ``None`` to decline (→ SYSTEM_FAILURE). The default is no generic handler,
        so an unknown FM yields SYSTEM_FAILURE with no information leak about which
        FMs are registered (threat V4 / T-05-C05 — generic handler is explicit
        opt-in and must validate/whitelist).
        """
        self._generic = fn

    def set_authentication_check(self, fn: Callable[..., bool]) -> None:
        """Register an auth callback run before handler dispatch (SERVER-05).

        ``fn`` receives the inbound credentials and returns ``True`` to allow the
        call or ``False`` to deny it. On deny the handler is NOT invoked and an
        auth-failure SYSTEM_FAILURE is returned (T-05-C06). The callback signature
        is invoked as ``fn(user=..., password=...)`` (keyword args); a single
        unhandled credential field is passed as ``None``. Inbound credentials are
        NEVER logged (T-04-CRED / T-05-C03).
        """
        self._auth_check = fn

    def set_trfc_descriptors(self, ship: FunctionDesc, confirm: FunctionDesc) -> None:
        """Give the server ARFC_DEST_SHIP's and ARFC_DEST_CONFIRM's descriptors.

        ABAP sends a tRFC or qRFC LUW as rows of the system's ARFCRSTATE / ARFCRDATA
        tables and confirms it with an ARFCCALLID structure; their layouts come from
        the system, not from this library. Fetch both once with a client connection::

            with saprfclib.connect(...) as conn:
                server.set_trfc_descriptors(
                    saprfclib.get_function_desc(conn, "ARFC_DEST_SHIP"),
                    saprfclib.get_function_desc(conn, "ARFC_DEST_CONFIRM"),
                )

        Without them an inbound tRFC is answered with a failure naming this method,
        and ABAP keeps the LUW to send again.
        """
        self._trfc_ship_desc = ship
        self._trfc_confirm_desc = confirm

    def set_tid_store(self, store: TidStore) -> None:
        """Replace the default InMemoryTidStore with a custom durable store (TRFC-08).

        The custom store is used by ``dispatch_inbound`` for the transactional
        dispatch branch: duplicate-TID detection (``is_executed``), crash-safe
        persistence (``mark_received`` before handler), and lifecycle management
        (``mark_executed`` / ``mark_rolled_back`` / ``confirm``).

        ``store`` must satisfy the :class:`~saprfclib.stores.TidStore` Protocol
        (structural typing, D-01). Optionally validated with isinstance when
        TidStore is @runtime_checkable.

        Example::

            db_store = MyPostgreSQLTidStore(conn)
            server.set_tid_store(db_store)
        """
        if not isinstance(store, TidStore):
            raise TypeError(
                f"store must implement the TidStore Protocol, got {type(store).__name__!r}"
            )
        self._tid_store = store

    def install_transaction_handlers(
        self,
        *,
        on_check: Callable[[str], int] | None = None,
        on_commit: Callable[[str], None] | None = None,
        on_rollback: Callable[[str], None] | None = None,
        on_confirm: Callable[[str], None] | None = None,
    ) -> None:
        """Register the four tRFC transaction lifecycle callbacks (TRFC-03).

        Mirrors the NW RFC SDK's public ``RfcInstallTransactionHandlers``:

        - ``on_check(tid) -> int``: called first; return 0 (RFC_OK) for a new TID
          or 16 (RFC_EXECUTED) if already executed. When set, this callback REPLACES
          the default store-based check (``TidStore.is_executed``).
        - ``on_commit(tid) -> None``: called after the handler succeeds; maps to
          ``TidStore.mark_executed``.
        - ``on_rollback(tid) -> None``: called when the handler raises an exception;
          maps to ``TidStore.mark_rolled_back``.
        - ``on_confirm(tid) -> None``: called as cleanup after commit/rollback;
          maps to ``TidStore.confirm``.

        When unset (None), the corresponding store method is used directly. Setting
        the callbacks enables the full check/commit/rollback/confirm contract.

        Example::

            server.install_transaction_handlers(
                on_check=lambda tid: 16 if my_db.has(tid) else 0,
                on_commit=lambda tid: my_db.commit(tid),
                on_rollback=lambda tid: my_db.rollback(tid),
                on_confirm=lambda tid: my_db.remove(tid),
            )
        """
        self._on_check_transaction = on_check
        self._on_commit_transaction = on_commit
        self._on_rollback_transaction = on_rollback
        self._on_confirm_transaction = on_confirm

    def set_unit_store(self, store: UnitStore) -> None:
        """Replace the default InMemoryUnitStore with a custom durable store (TRFC-08).

        The custom store is used by ``dispatch_inbound`` for the bgRFC unit dispatch
        branch: unit state tracking (``get_unit_state``), persistence (``persist``),
        and lifecycle management (``confirm``).

        ``store`` must satisfy the :class:`~saprfclib.stores.UnitStore` Protocol
        (structural typing, D-02). Optionally validated with isinstance when
        UnitStore is @runtime_checkable.

        Example::

            db_store = MyPostgreSQLUnitStore(conn)
            server.set_unit_store(db_store)
        """
        if not isinstance(store, UnitStore):
            raise TypeError(
                f"store must implement the UnitStore Protocol, got {type(store).__name__!r}"
            )
        self._unit_store = store

    def install_unit_handlers(
        self,
        *,
        check: Callable[..., int] | None = None,
        commit: Callable[..., None] | None = None,
        rollback: Callable[..., None] | None = None,
        confirm: Callable[..., None] | None = None,
        get_state: Callable[..., UnitState] | None = None,
    ) -> None:
        """Register the five bgRFC unit lifecycle callbacks (TRFC-07).

        Mirrors the NW RFC SDK's public ``RfcInstallBgRfcHandlers``:

        - ``check(unit_id, unit_type) -> int``: called first; return 0 (RFC_OK) for a
          new unit or 16 (RFC_EXECUTED) if already known.
        - ``commit(unit_id, unit_type) -> None``: called after handler executes
          successfully; maps to ``UnitStore.persist`` → ``UnitStore.confirm``.
        - ``rollback(unit_id, unit_type) -> None``: called when a handler raises;
          maps to ``UnitState.ROLLED_BACK`` state.
        - ``confirm(unit_id, unit_type) -> None``: called when ABAP confirms the unit
          (``BGRFC_DEST_CONFIRM``, a separate call after the unit ran).
        - ``get_state(unit_id, unit_type) -> UnitState``: called on inbound state
          query; maps to ``UnitStore.get_unit_state``.

        When unset (None), the corresponding store method is used directly.

        Example::

            server.install_unit_handlers(
                check=lambda uid, ut: 16 if db.has_unit(uid) else 0,
                commit=lambda uid, ut: db.commit_unit(uid, ut),
                rollback=lambda uid, ut: db.rollback_unit(uid, ut),
                confirm=lambda uid, ut: db.confirm_unit(uid, ut),
                get_state=lambda uid, ut: db.get_unit_state(uid, ut),
            )
        """
        self._on_check_unit = check
        self._on_commit_unit = commit
        self._on_rollback_unit = rollback
        self._on_confirm_unit = confirm
        self._on_get_unit_state = get_state

    # --------------------------------------------------------------------- #
    # Sans-I/O dispatch core (SERVER-03/04/05/06) — frame bytes in, bytes out
    # --------------------------------------------------------------------- #
    def dispatch_inbound(self, frame: bytes) -> bytes:
        """Deserialize one inbound call, run the handler, serialize the response.

        Pure function of ``frame`` (no I/O) — the offline-testable seam. Steps:

        1. Strip the live GW header if present (``_strip_gw_header``; bare TLV from
           MockTransport passes through — first byte != 0x06).
        2. Read the function name (tag 0x0102, UTF-16LE).

        Phase-6 Pitfall 6 seam: the call-type IS the function name.
        Branch on name BEFORE normal handler lookup (TRFC-03):
          - ``ARFC_DEST_SHIP``    → transactional tRFC/qRFC dispatch (this phase)
          - ``ARFC_DEST_CONFIRM`` → tRFC confirm (Plan 06-05; placeholder SYSTEM_FAILURE)
          - any other name       → synchronous dispatch (existing path, unchanged)

        Synchronous path (unchanged — Pitfall 2 regression guard):
        3. Look up the handler, fall back to generic, then SYSTEM_FAILURE if unknown.
        4. Auth check (SERVER-05) before handler.
        5. Deserialize request (SERVER-03, Pitfall 4).
        6. Handler dispatch, exception-isolated (SERVER-06).
        7. Serialize response (SERVER-04).
        """
        tlv = _strip_gw_header(frame)

        # The function name is the call-type discriminator: ABAP sends a tRFC LUW to a
        # registered server as ARFC_DEST_SHIP and a bgRFC unit as BGRFC_DEST_SHIP
        # (live captures, trfc_inbound.json and bgrfc_inbound.json).
        fname = self._read_func_name(tlv)

        if fname == _ARFC_DEST_SHIP:
            # Transactional tRFC/qRFC inbound dispatch (TRFC-03).
            return self._dispatch_transactional(tlv, fname)

        if fname == _ARFC_DEST_CONFIRM:
            return self._dispatch_trfc_confirm(tlv)

        # bgRFC unit submit (TRFC-07): BGRFC_DEST_SHIP → _dispatch_bgrfc_unit
        if fname == _BGRFC_DEST_SHIP:
            return self._dispatch_bgrfc_unit(tlv)

        # bgRFC confirm: BGRFC_DEST_CONFIRM → confirm the unit in the store
        if fname == _BGRFC_DEST_CONFIRM:
            return self._dispatch_bgrfc_confirm(tlv)

        # bgRFC state query: BGRFC_CHECK_UNIT_STATE_SERVER → return UnitState
        if fname == _BGRFC_CHECK_UNIT_STATE_SERVER:
            return self._dispatch_bgrfc_state_query(tlv)

        # ----- SYNCHRONOUS DISPATCH (unchanged — Pitfall 2 regression guard) -----
        entry = self._registry.get(fname.upper())
        if entry is None and self._generic is not None:
            entry = self._generic(fname)
        if entry is None:
            # No info leak about the registered set (V4 / T-05-C05).
            return self._build_system_failure(f"Function {fname} not found", key=_KEY_NOT_FOUND)
        func_desc, handler = entry

        # --- authentication (SERVER-05 / T-05-C06) — BEFORE handler dispatch ---
        if self._auth_check is not None and not self._check_auth(tlv):
            return self._build_system_failure("authentication failed")

        # --- deserialize request → typed dict (SERVER-03, Pitfall 4) ---
        request = self._deserialize_request(tlv, func_desc)

        # --- handler dispatch, exception-isolated (SERVER-06 / D-03 / T-05-C01) ---
        try:
            result = handler(request)
        except Exception as exc:  # noqa: BLE001 — isolate ALL handler errors
            # str(exc) only — never a full traceback, never credentials (T-05-C02).
            return self._build_system_failure(str(exc))

        if result is None:
            result = {}
        return self._build_response(func_desc, result, basxml=_carries_bxml(tlv))

    def _dispatch_transactional(self, tlv: bytes, fname: str) -> bytes:
        """Transactional (tRFC/qRFC) inbound dispatch — TRFC-03 exactly-once gate.

        ABAP's ARFC_DEST_SHIP (docs/protocol/trfc.md §"Inbound tRFC"): the LUW in the
        STATE and DATA tables, one STATE row per call, as a client submits it.

          1. Read the TID and the calls from STATE / DATA.
          2. on_check(tid), or the TID store: already executed → answer success.
          3. mark_received(tid) BEFORE any call runs (crash-safety, T-06-D01).
          4. Run the calls in order, stopping at the first failure (T-06-D03).
          5. Success → mark_executed + on_commit; failure → mark_rolled_back +
             on_rollback, and the failure is answered.

        on_confirm runs on ABAP's ARFC_DEST_CONFIRM.
        """
        if self._trfc_ship_desc is None:
            return self._build_system_failure(
                "ARFC_DEST_SHIP: a tRFC call arrived, but the server has no descriptor for "
                "ARFC_DEST_SHIP to read its STATE and DATA rows with; call "
                "RfcServer.set_trfc_descriptors() with the system's ARFC_DEST_SHIP and "
                "ARFC_DEST_CONFIRM"
            )
        try:
            tid, calls = _trfc_luw(tlv, self._trfc_ship_desc)
        except ValueError as exc:
            return self._build_system_failure(f"ARFC_DEST_SHIP: {exc}")

        store = self._tid_store
        if self._on_check_transaction is not None:
            rc = self._on_check_transaction(tid)
            already_done = rc == _RC_EXECUTED
        else:
            already_done = store.is_executed(tid)

        if already_done:
            # Answered as a LUW that ran, without running it: ABAP then confirmed it
            # (live probe, trfc_inbound.json "saprfclib_already_executed").
            return _trfc_ship_ok(tlv)

        # --- persist BEFORE execute (crash-safety — Pattern 2, T-06-D01) ---
        store.mark_received(tid)

        # A LUW is one unit of work, and ABAP sends the whole of it again after a
        # failure: stop at the first call that fails rather than run the rest twice.
        error: str | None = None
        for func_name, record in calls:
            try:
                error = self._execute_unit_call(func_name, record)
            except Exception as exc:  # noqa: BLE001 — isolate ALL errors (T-06-D03)
                error = str(exc).splitlines()[0][:512]
            if error is not None:
                break

        if error is not None:
            store.mark_rolled_back(tid)
            if self._on_rollback_transaction is not None:
                try:
                    self._on_rollback_transaction(tid)
                except Exception:  # noqa: BLE001 — a bad callback must not kill the server
                    _logger.exception(
                        "tRFC: on_rollback raised for TID %s; the LUW was rolled back on "
                        "the wire but the callback did not complete",
                        tid,
                    )
            return self._build_system_failure(error)

        # The TID stays in the store as executed, so a resend is recognised; it is
        # confirmed (removed) only on ABAP's ARFC_DEST_CONFIRM.
        store.mark_executed(tid)
        if self._on_commit_transaction is not None:
            try:
                self._on_commit_transaction(tid)
            except Exception:  # noqa: BLE001 — isolate callback errors
                _logger.exception("tRFC: on_commit raised for TID %s", tid)
        return _trfc_ship_ok(tlv)

    def _dispatch_trfc_confirm(self, tlv: bytes) -> bytes:
        """ARFC_DEST_CONFIRM: ABAP is done with a TID (live, trfc_inbound.json).

        ABAP sends it after every LUW: in the same conversation after one that ran,
        in a new one with ERRORSTATUS 1 after one that failed. Either way the TID is
        released, as the reference SDK's server does.
        """
        if self._trfc_confirm_desc is None:
            return self._build_system_failure(
                "ARFC_DEST_CONFIRM: no descriptor for ARFC_DEST_CONFIRM; call "
                "RfcServer.set_trfc_descriptors()"
            )
        callid = self._deserialize_request(tlv, self._trfc_confirm_desc).get("CALLID")
        if not isinstance(callid, dict):
            return self._build_system_failure("ARFC_DEST_CONFIRM: CALLID is missing")
        try:
            tid = _tid_of(callid)
        except ValueError as exc:
            return self._build_system_failure(f"ARFC_DEST_CONFIRM: {exc}")
        self._tid_store.confirm(tid)
        if self._on_confirm_transaction is not None:
            try:
                self._on_confirm_transaction(tid)
            except Exception:  # noqa: BLE001 — cleanup must not fail the confirm
                _logger.exception("tRFC: on_confirm raised for TID %s", tid)
        return self._build_rfc_ok_response()

    # --------------------------------------------------------------------- #
    # bgRFC unit dispatch (TRFC-07) — Plan 06-05
    # --------------------------------------------------------------------- #

    def _dispatch_bgrfc_unit(self, tlv: bytes) -> bytes:
        """bgRFC unit inbound dispatch — TRFC-07 unit callback state machine.

        ABAP's BGRFC_DEST_SHIP (docs/protocol/trfc.md §"Inbound bgRFC"):

          1. Read the unit id and kind from SSTATE, the calls from SDATA.
          2. check_unit(uid, unit_type): already executed → answer success, run nothing.
          3. persist(uid, unit_type) BEFORE any call runs (crash-safety, T-06-U01).
          4. Run the calls in order, stopping at the first failure (T-06-U03).
          5. Success → on_commit, the store records the unit as done, answer success.
          6. Failure → on_rollback, answer the failure; ABAP keeps the unit and resends.

        on_confirm runs later, on ABAP's BGRFC_DEST_CONFIRM.
        """
        # --- the unit, as ABAP sends it (#119) ---
        # Live capture through a registered destination, ABAP Platform 2025,
        # 2026-11-26 (tests/golden/trfc/bgrfc_inbound.json): BGRFC_DEST_SHIP with
        # SSTATE (UNIT_ID 16 raw bytes at 0, UNIT_KIND LE INT4 at 16, QUEUE_NAME at
        # 84 for a 'Q' unit), SUPPORTABILITY_INFO and the calls in SDATA, in the
        # layout the client writes (invoke.parse_bgrfc_sdata).
        values = _bgrfc_values(tlv)
        sstate = values.get("SSTATE", b"")
        if len(sstate) < 20:
            return self._build_system_failure("BGRFC_DEST_SHIP: SSTATE is missing or short")
        unit_id = sstate[:16].hex().upper()
        unit_type = bgrfc_unit_type_from_kind(int.from_bytes(sstate[16:20], "little"))
        if unit_type is None:
            return self._build_system_failure(
                f"BGRFC_DEST_SHIP: unknown UNIT_KIND {int.from_bytes(sstate[16:20], 'little')}"
            )
        try:
            calls = parse_bgrfc_sdata(values.get("SDATA", b""))
        except ValueError as exc:
            return self._build_system_failure(f"BGRFC_DEST_SHIP: {exc}")

        unit_store = self._unit_store

        # --- check_unit: already executed? ---
        if self._on_check_unit is not None:
            rc = self._on_check_unit(unit_id, unit_type)
            already_done = rc == _RC_EXECUTED
        else:
            state = unit_store.get_unit_state(unit_id, unit_type)
            already_done = state in (UnitState.COMMITTED, UnitState.CONFIRMED)

        if already_done:
            # Answered as a unit that ran, without running it: ABAP then confirmed it
            # (live probe, bgrfc_inbound.json "saprfclib_already_executed"). The
            # reference server answers this case with a failure, and ABAP resends.
            return self._build_bgrfc_ship_ok()

        # --- persist BEFORE execute (crash-safety, T-06-U01) ---
        unit_store.persist(unit_id, unit_type)

        # --- execute the calls (exception-isolated, T-06-U03) ---
        # A unit is one LUW: the calls in it either all run or none of them count,
        # and ABAP re-sends the whole unit after a failure. So execution stops at the
        # first error rather than carrying on -- running the remaining calls would
        # double-execute them on the resend.
        call_error: str | None = None
        if not calls:
            call_error = "bgRFC: the unit carries no calls"
        for func_name, record in calls:
            try:
                call_error = self._execute_unit_call(func_name, record)
            except Exception as exc:  # noqa: BLE001 — isolate ALL errors (T-06-U03)
                call_error = str(exc).splitlines()[0][:512]
            if call_error is not None:
                break

        if call_error is not None:
            # Exception in a unit call → rollback path (T-06-U03)
            if self._on_rollback_unit is not None:
                try:
                    self._on_rollback_unit(unit_id, unit_type)
                except Exception:  # noqa: BLE001 — a bad callback must not kill the server
                    # Isolated on purpose, but never silently: a rollback handler that
                    # throws has left the caller's own state half-undone, and that is
                    # the one thing nobody finds out about later.
                    _logger.exception(
                        "bgRFC: on_rollback_unit raised for unit %s (type %s); the unit "
                        "was rolled back on the wire but the callback did not complete",
                        unit_id,
                        unit_type,
                    )
            return self._build_system_failure(call_error)

        # --- success path → on_commit + store committed + on_confirm ---
        if self._on_commit_unit is not None:
            try:
                self._on_commit_unit(unit_id, unit_type)
            except Exception:  # noqa: BLE001 — isolate callback errors
                # Commit callback error: still confirm store (persist-then-commit
                # separation). Logged because the unit is about to be confirmed as
                # done while the caller's commit handler did not finish.
                _logger.exception(
                    "bgRFC: on_commit_unit raised for unit %s (type %s); the unit is "
                    "being confirmed anyway (persist-then-commit separation)",
                    unit_id,
                    unit_type,
                )

        # Recorded as done at once, so a resend is recognised whatever happens to
        # the confirm. on_confirm_unit runs when ABAP's BGRFC_DEST_CONFIRM arrives,
        # on a conversation of its own (live: every committed unit was followed by one).
        unit_store.confirm(unit_id, unit_type)
        return self._build_bgrfc_ship_ok()

    @staticmethod
    def _build_bgrfc_ship_ok() -> bytes:
        """BGRFC_DEST_SHIP's answer for a unit that ran, as the reference server sends it.

        Live capture, same session as the request: after a committed unit the
        reference SDK's server returned these six values, SERVER_STATE 22202 as an LE
        INT4, the retry values zero and blank. The SHUTDOWN_* values are sent though
        the request did not list them among the parameters it wanted.
        """
        values = [
            ("BGRFC_RETRY_DELAY_TIME", struct.pack("<i", 0)),
            ("BGRFC_RETRY_KEY", " ".encode("utf-16-le") * 24),
            ("BGRFC_RETRY_MAX_COUNT", struct.pack("<i", 0)),
            ("SERVER_STATE", struct.pack("<i", _BGRFC_SERVER_STATE_DONE)),
            ("SHUTDOWN_INSTANCE", " ".encode("utf-16-le") * 40),
            ("SHUTDOWN_ACTIVE", " ".encode("utf-16-le")),
        ]
        parts = [
            tlv_record(_TAG_RESPONSE_START),
            tlv_record(_TAG_RETURN_CODE, struct.pack(">I", _RC_OK)),
        ]
        for name, value in values:
            parts.append(tlv_record(_TAG_PARAM_NAME, name.encode("utf-16-le")))
            parts.append(tlv_record(_TAG_PARAM_VALUE, value))
        parts.append(tlv_record(_TAG_TERMINATOR))
        return b"".join(parts)

    def _dispatch_bgrfc_confirm(self, tlv: bytes) -> bytes:
        """Handle BGRFC_DEST_CONFIRM: confirm unit in the store.

        ABAP sends it after a unit's BGRFC_DEST_SHIP, with UNIT_ID (16 raw bytes) and
        UNIT_KIND (LE INT4) as values (live, same capture).
        """
        found = _bgrfc_unit_of(tlv)
        if found is None:
            return self._build_system_failure("BGRFC_DEST_CONFIRM: invalid or missing UNIT_ID")
        unit_id, unit_type = found
        # T-06-U04: NOT_FOUND after confirm = success; do not error.
        self._unit_store.confirm(unit_id, unit_type)
        if self._on_confirm_unit is not None:
            try:
                self._on_confirm_unit(unit_id, unit_type)
            except Exception:  # noqa: BLE001 — cleanup must not fail the unit
                _logger.exception(
                    "bgRFC: on_confirm_unit raised for unit %s (type %s)",
                    unit_id,
                    unit_type,
                )
        return self._build_rfc_ok_response()

    def _dispatch_bgrfc_state_query(self, tlv: bytes) -> bytes:
        """Handle BGRFC_CHECK_UNIT_STATE_SERVER: return unit state.

        [ASSUMED] inbound: ABAP was not seen asking a registered server for a unit's
        state. Read as the client sends it (UNIT_ID, UNIT_KIND), answered with the
        module's STATE (INT4) in the encoding the server uses towards a client.
        """
        found = _bgrfc_unit_of(tlv)
        if found is None:
            return self._build_system_failure(
                "BGRFC_CHECK_UNIT_STATE_SERVER: invalid or missing UNIT_ID"
            )
        unit_id, unit_type = found
        if self._on_get_unit_state is not None:
            try:
                state = self._on_get_unit_state(unit_id, unit_type)
            except Exception as exc:  # noqa: BLE001
                # Answering NOT_FOUND here is the worst available answer: it tells the
                # caller the unit was never seen, so the caller ships it again — and if
                # it had in fact committed, the LUW runs twice. A failed lookup is not
                # an absent unit; report that we do not know.
                _logger.exception(
                    "bgRFC: on_get_unit_state raised for unit %s (type %s)",
                    unit_id,
                    unit_type,
                )
                return self._build_system_failure(
                    f"BGRFC_CHECK_UNIT_STATE_SERVER: state lookup for {unit_id} failed "
                    f"({type(exc).__name__}: {str(exc).splitlines()[0][:200]}) — the "
                    f"state is unknown, not NOT_FOUND"
                )
        else:
            state = self._unit_store.get_unit_state(unit_id, unit_type)
        return b"".join(
            [
                tlv_record(_TAG_RESPONSE_START),
                tlv_record(_TAG_RETURN_CODE, struct.pack(">I", _RC_OK)),
                tlv_record(_TAG_PARAM_NAME, "STATE".encode("utf-16-le")),
                tlv_record(_TAG_PARAM_VALUE, struct.pack("<i", unit_state_to_wire(state.name))),
                tlv_record(_TAG_TERMINATOR),
            ]
        )

    def _execute_unit_call(self, func_name: str, record: bytes) -> str | None:
        """Run one call of a bgRFC unit; None on success, else the error message.

        ``record`` is the serialized call as SDATA carries it: header records, then the
        call (0x0502, 0x0201/0x0203 values, XML brackets for deep parameters), so it is
        decoded like any inbound call against the handler's descriptor.
        """
        if not func_name:
            return "bgRFC: a call in the unit carries no function name"
        entry = self._registry.get(func_name.upper())
        if entry is None and self._generic is not None:
            entry = self._generic(func_name)
        if entry is None:
            return f"Function {func_name} not found"
        func_desc, handler = entry
        request = self._deserialize_request(record, func_desc)
        try:
            handler(request)
        except Exception as exc:  # noqa: BLE001 — isolate (T-06-U03)
            return str(exc).splitlines()[0][:512]
        return None

    # --------------------------------------------------------------------- #
    # Request deserialize (SERVER-03)
    # --------------------------------------------------------------------- #
    @staticmethod
    def _read_func_name(tlv: bytes) -> str:
        """Read the function-module name from tag 0x0102 (UTF-16LE).

        Uses the bounds-checked invoke walker (T-05-C04); returns "" if absent.
        """
        tags = _parse_tlv_stream(tlv)
        raw = tags.get(_TAG_FUNC_NAME)
        if raw is None:
            return ""
        return _decode_utf16le(raw)

    @staticmethod
    def _deserialize_request(tlv: bytes, func_desc: FunctionDesc | None) -> dict[str, Any]:
        """Walk 0x0201/0x0203 pairs and decode each into a typed Python value.

        The request carries the client's IMPORTING values as-is (Pitfall 4); each
        is decoded via ``codec.decode(field.rfctype, raw, field)`` per the
        registered FunctionDesc. Unknown param names are ignored defensively.

        When ``func_desc`` is ``None`` (transactional handler registered without a
        descriptor, or dedup short-circuit caller), returns an empty dict — no
        deserialization is attempted.

        Registered-server inbound path: SAP encodes params in a 0x5001 compact
        block (no 0x0201/0x0203 pairs). When the primary walk finds nothing, fall
        back to ``_extract_5001_params`` which decodes the compact ASCII format.
        """
        if func_desc is None:
            return {}
        name_to_field: dict[str, FieldDesc] = {f.name.upper(): f for f in func_desc.parameters}
        request: dict[str, object] = {}
        xml: dict[str, bytes] = {}
        # A table's rows are read at the width they arrive in, which the codec takes as
        # bytes / declared row count. Without the count it cannot cut them: ABAP sends
        # ARFC_DEST_SHIP's rows at their used width, 1917 and 955 bytes where 0x0302
        # declares 1918 and 972 (live capture, 2026-11-27, trfc_inbound.json).
        row_counts: dict[str, int] = {}
        for name, raw in _extract_name_value_pairs(tlv, basxml_out=xml, row_counts_out=row_counts):
            field = name_to_field.get(name.upper())
            if field is None:
                continue
            if travels_as_xml(field):
                raise ValueError(
                    f"{func_desc.name}: parameter {field.name!r} arrived as a binary value, "
                    "but its type travels as XML; the registered descriptor may not match "
                    "the caller's interface"
                )
            request[field.name] = decode(field.rfctype, raw, field, row_counts.get(name))
        # Deep parameters arrive as XML, exactly as a client sends them (live capture,
        # 2026-11-26: ABAP calling STFC_DEEP_TABLE through a registered destination,
        # docs/protocol/serialization.md).
        for name, payload in xml.items():
            field = name_to_field.get(name.upper())
            if field is None or field.type_desc is None:
                continue
            request[field.name] = decode_xml_parameter(field, payload)

        # A basXML call carries every value in one document (basxml.py; live capture
        # 2026-11-30, ABAP calling a module marked for basXML through a destination
        # with basXML switched on).
        document = bxml_body(_iter_tlv_records(tlv))
        if document is not None:
            for name, node in decode_bxml(document).items():
                field = name_to_field.get(name)
                if field is not None:
                    request[field.name] = decode_bxml_parameter(field, node)

        # Registered-server inbound: 0x5001 compact param block (no 0x0201/0x0203)
        if not request:
            tags = _parse_tlv_stream(tlv)
            raw_5001 = tags.get(0x5001)
            if raw_5001 is not None:
                for name, value_str in _extract_5001_params(raw_5001).items():
                    field = name_to_field.get(name.upper())
                    if field is not None:
                        request[field.name] = value_str

        return request

    # --------------------------------------------------------------------- #
    # Transactional dispatch helpers (TRFC-03)
    # --------------------------------------------------------------------- #

    def _build_rfc_ok_response(self) -> bytes:
        """Build a minimal RFC_OK (return-code 0) response with no output params.

        Used for tRFC success: ARFC_DEST_SHIP has no EXPORTING params (tRFC design).
        Format: 0x0500 empty + 0x0420 = 0 + 0xFFFF.
        """
        return b"".join(
            [
                tlv_record(_TAG_RESPONSE_START),
                tlv_record(_TAG_RETURN_CODE, struct.pack(">I", _RC_OK)),
                tlv_record(_TAG_TERMINATOR),
            ]
        )

    # --------------------------------------------------------------------- #
    # Response serialize (SERVER-04) — mirror build_invoke_request, flipped
    # --------------------------------------------------------------------- #
    def _build_response(
        self, func_desc: FunctionDesc | None, result: dict[str, Any], *, basxml: bool = False
    ) -> bytes:
        """Serialize a handler return dict to the response TLV stream (SERVER-04).

        Mirror of ``invoke.build_invoke_request`` with directions flipped: emit the
        0x0500 response-start marker, the 0x0420 return code (0 = success), then one
        record group per EXPORTING/CHANGING/TABLE param the handler returned, then
        the 0xFFFF terminator. Reuses ``tlv_record`` + ``codec.encode`` — NO second
        TLV writer (RESEARCH Anti-Pattern).

        Scalars and structures use the 0x0201(name)/0x0203(value) pair. A TABLE
        parameter must NOT: it needs the table protocol, exactly as the client side
        does. Emitting a table as a scalar 0x0203 value is the server-direction twin
        of the mistyping that made client calls fail with
        CALL_FUNCTION_ILLEGAL_P_TYPE.

        Server-direction table shape, from the golden captures of a real SAP server
        (tests/golden/framing/rfc_read_table_response.bin, and the compressed
        metadata response): 0x0301(name) 0x0330(dm id) 0x0302(row_size,row_count)
        then one 0x0304 per row. No 0x0306 end tag — in that capture each table runs
        straight into the next 0x0301.

        When ``func_desc`` is ``None`` (handler registered without a descriptor),
        only the success header and terminator are emitted — no output params.
        """
        return _response_tlv(func_desc, result, basxml=basxml)

    @staticmethod
    def _build_table_records(field: FieldDesc, rows: Any, dm_id: int) -> list[bytes]:
        """Serialize one TABLE output parameter using the table protocol.

        An empty table is declared by name only, matching the client side where an
        empty table needs no data block.
        """
        if field.type_desc is None:
            raise ValueError(
                f"cannot encode TABLE parameter {field.name!r}: its row layout is "
                f"missing (type_desc is None)"
            )
        row_list = list(rows) if rows else []
        parts = [tlv_record(_TAG_TABLE_NAME, field.name.encode("utf-16-le"))]
        if not row_list:
            return parts
        row_size = field.type_desc.uc_size if field.unicode_mode else field.type_desc.nuc_size
        all_rows = encode(RFCTYPE_TABLE, row_list, field)
        parts.append(tlv_record(_TAG_DM_TABLE_ID, struct.pack(">I", dm_id)))
        parts.append(tlv_record(_TAG_TABLE_INFO, struct.pack(">II", row_size, len(row_list))))
        for i in range(len(row_list)):
            parts.append(tlv_record(_TAG_TABLE_ROW, all_rows[i * row_size : (i + 1) * row_size]))
        return parts

    def _build_system_failure(self, message: str, key: str | None = None) -> bytes:
        """Serialize an RFC SYSTEM_FAILURE answer (D-03 / T-05-C02).

        The reference SDK's server form (see _TAG_ERROR_KEY): an optional 0x0403 error
        key, then the message in 0x0402 (UTF-16LE). Its header records are left out:
        ABAP read the answer without them (live, 2026-11-26, docs/protocol/framing.md).
        ``message`` is sanitized: it is the caller-supplied ``str(exc)`` only — no
        full traceback and no inbound credentials are ever placed here.
        """
        safe = self._sanitize_message(message)
        parts = [] if key is None else [tlv_record(_TAG_ERROR_KEY, key.encode("utf-16-le"))]
        parts.append(tlv_record(_TAG_ERROR_MESSAGE, safe.encode("utf-16-le")))
        parts.append(tlv_record(_TAG_TERMINATOR))
        return b"".join(parts)

    @staticmethod
    def _sanitize_message(message: str) -> str:
        """Collapse a failure message to a single line (no traceback leakage).

        Only the first line is kept and length-bounded, so a handler that raises
        with an embedded traceback or a multi-line dump cannot leak it onto the
        wire (T-05-C02). Credentials never reach this path (they live only in the
        auth TLV, never in str(exc)).
        """
        if not message:
            return ""
        first_line = message.splitlines()[0]
        return first_line[:512]

    # --------------------------------------------------------------------- #
    # Authentication (SERVER-05) — placeholder until Task 2 wires the callback
    # --------------------------------------------------------------------- #
    def _check_auth(self, tlv: bytes) -> bool:
        """Extract inbound credentials and consult the auth callback (SERVER-05).

        The user (tag 0x0111) and password (tag 0x0117) are read from the inbound
        credential TLV; the secret is unscrambled with the symmetric
        ``_ab_scramble`` (its own inverse). The callback is invoked as
        ``fn(user=..., password=...)``. Neither value is ever written to a log or
        echoed (T-04-CRED / T-05-C03). Returns True when no callback is set
        (allow-all) or the callback returns truthy.
        """
        if self._auth_check is None:
            return True
        user, password = self._extract_credentials(tlv)
        try:
            return bool(self._auth_check(user=user, password=password))
        except TypeError:
            # Tolerate a positional single-arg callback: fn(user).
            return bool(self._auth_check(user))

    @staticmethod
    def _extract_credentials(tlv: bytes) -> tuple[str | None, str | None]:
        """Read user (0x0111) + unscrambled password (0x0117) from inbound TLV.

        Returns ``(user, password)``; either may be ``None`` if the field is
        absent (registration-mode inbound calls may pre-authenticate — A3). The
        password 0x0117 value is ``seed(4B LE) + scramble(passwd, seed)``;
        ``_ab_scramble`` is symmetric so the same routine recovers the plaintext.
        The plaintext is returned to the callback ONLY — never logged (T-05-C03).
        """
        tags = _parse_tlv_stream(tlv)
        user_raw = tags.get(_TAG_USER)
        user = _decode_utf16le(user_raw) if user_raw else None

        pwd_raw = tags.get(_TAG_PASSWORD)
        password: str | None = None
        if pwd_raw and len(pwd_raw) >= 4:
            seed = struct.unpack_from("<I", pwd_raw, 0)[0]
            body = bytearray(pwd_raw[4:])
            _ab_scramble(body, seed)
            password = bytes(body).decode("latin-1", "replace")
        return user, password

    # --------------------------------------------------------------------- #
    # Blocking serve loop + sync facade (SERVER-06, D-01/D-02) — Task 2
    # --------------------------------------------------------------------- #
    def _serve_blocking(self) -> None:  # pragma: no cover - live path
        """Blocking serve loop: register with GW, signal ready, dispatch inbound calls.

        SDK-verified protocol (sdk_reg.pcap + sdk_listen.pcap ground truth):
          1. NI init (64B, type=0x020b) → recv NI response (discard)
          2. 512B hostname+TPNAME frame → SMGW: "Registered Server"
          3. 06d1 REG_WAITING (80B) → SMGW: "Waiting for CPI-C Call"
          4. recv loop: 06cf = conversation ID for the next call at [40:48]
                        0603 = inbound call → 0608 reply, 060b, 06d2, 06d1
                        06ce = idle frame → no reply
          5. on stop(): 06d0, then close
        """
        import socket as _socket

        from saprfclib.transport import connect_tcp

        program_id = self._params["program_id"]
        check_program_id(program_id)
        gwhost = self._params.get("gwhost", "localhost")
        gwserv = self._params["gwserv"]

        transport = connect_tcp(gwhost, _gwserv_port(gwserv))
        self._transport = transport
        registered = False
        try:
            local_ip_str = transport.local_address[0]
            local_ip_bytes = _socket.inet_aton(local_ip_str)

            try:
                local_host = _socket.gethostname()
            except Exception:
                local_host = "saprfclib"

            prog_id_enc = program_id.encode("ascii")

            transport.send_message(_build_ni_init(local_ip_bytes, local_host, program_id))
            transport.recv_message()  # NI response (sdk_reg.pcap PKT5) — discard

            # --- 512B hostname+TPNAME frame (sdk_reg.pcap PKT7) ---
            frame_512 = bytearray(b"\x20" * 512)
            _lh = local_host.encode("ascii", "replace")[:127]
            frame_512[: len(_lh)] = _lh
            frame_512[len(_lh)] = 0
            # Never cuts: build_registration_frame refuses an ID over 63 characters,
            # the gateway's limit (server_session._MAX_PROGRAM_ID).
            _pid = prog_id_enc[:_MAX_PROGRAM_ID]
            frame_512[128 : 128 + len(_pid)] = _pid
            frame_512[128 + len(_pid)] = 0
            transport.send_message(bytes(frame_512))

            # --- 06d1 REG_WAITING (sdk_listen.pcap PKT4) ---
            # RfcListenAndDispatch sends this to signal CMACCP "I'm ready to accept".
            # GW transitions our entry to "Waiting for CPI-C Call" in SMGW.
            transport.send_message(_build_reg_waiting())
            registered = True

            # GW conversation ID for the reply; set by each 06cf (sdk_listen.pcap PKT5).
            gw_handle = b"        "
            _logger.debug("[saprfclib-server] LISTENING — program_id=%r", program_id)

            while not self._stopped:
                try:
                    frame = transport.recv_message()
                except (EOFError, OSError) as _e:
                    _logger.debug("[saprfclib-server] loop exit: %s: %s", type(_e).__name__, _e)
                    break
                if len(frame) < 2:
                    continue
                ft = int.from_bytes(frame[0:2], "big")
                _logger.debug("[saprfclib-server] frame type=0x%04x len=%d", ft, len(frame))
                if ft == 0x06CF:
                    # Precedes each inbound 0603; carries the conversation ID at [40:48].
                    gw_handle = frame[40:48] if len(frame) >= 48 else gw_handle
                    _logger.debug("[saprfclib-server] gw handle=%r", gw_handle)
                elif ft == 0x06CE:
                    # Unprompted idle frame, about every 314 s on an idle registration.
                    # The NW RFC SDK sends no reply and keeps its handle (golden fixture
                    # server_idle_06ce.bin, 2026-10-27). Up to 0.1.8 this was read as a
                    # handle update and overwrote gw_handle with "0000007\x00".
                    _logger.debug("[saprfclib-server] idle frame 0x06ce, no reply")
                elif ft == 0x0603:
                    self._dispatch_and_reply_sync(transport, frame, gw_handle)
                else:
                    _logger.debug("[saprfclib-server] unhandled frame 0x%04x, skip", ft)

            _logger.debug("[saprfclib-server] serve loop exited")
        finally:
            self._transport = None
            # 06d0 only on our own stop: if the gateway closed first there is no
            # one to tell. Sent here, by the thread that owns the socket, so it
            # cannot interleave with a 0608 reply (stop() only shuts down reads).
            if registered and self._stopped:
                try:
                    transport.send_message(_build_listen_end())
                except OSError as e:
                    _logger.debug("[saprfclib-server] 06d0 not sent: %s", e)
            transport.close()

    def _dispatch_and_reply_sync(  # pragma: no cover
        self, transport: Transport, frame: bytes, gw_handle: bytes
    ) -> None:
        """Dispatch one 0603 inbound call and send the 0608 response + cleanup frames.

        sdk_listen.pcap PKT8 (0608 response): 80B GW header with GW handle at [40:48]
        + RFC TLV from dispatch_inbound. Post-call: 060b + 06d2 + 06d1, the order the
        NW RFC SDK sends in rfc_typeT-registered_server.pcap (2026-10-27).
        """
        try:
            response_tlv = self.dispatch_inbound(frame)
            full_response = _wrap_in_0608(response_tlv, gw_handle)
            transport.send_message(full_response)
            _logger.debug(
                "[saprfclib-server] dispatch OK — %dB TLV wrapped in 0608 (%dB)",
                len(response_tlv),
                len(full_response),
            )
            # Post-call cleanup: 060b, 06d2, then 06d1 to wait for the next call.
            # Up to 0.1.8 this sent 06d0 last. The SDK capture sends 06d0 only at
            # shutdown, right before FIN; sent after a call, the gateway delivered no
            # further calls (live test 2026-10-27, issue #58).
            transport.send_message(_build_post_call_b(gw_handle))  # 060b
            transport.send_message(_build_post_call_d2(gw_handle))  # 06d2
            transport.send_message(_build_reg_waiting())  # 06d1 wait for next call
        except Exception as e:  # noqa: BLE001
            _logger.error("[saprfclib-server] dispatch ERROR: %s: %s", type(e).__name__, e)

    def serve_forever(self) -> None:  # pragma: no cover - live path, exercised in Plan 04
        """Blocking facade: run the serve loop in a daemon thread (D-02).

        The caller needs no asyncio knowledge. Call stop()/close() from another
        thread to tear down cleanly (Pitfall 5).
        """
        if self._thread is not None and self._thread.is_alive():
            raise RuntimeError("server already running")

        self._stopped = False
        _exc: list[BaseException] = []

        def _run() -> None:
            try:
                self._serve_blocking()
            except Exception as e:  # noqa: BLE001
                _logger.error("[saprfclib-server] FATAL: %s: %s", type(e).__name__, e)
                _exc.append(e)

        self._thread = threading.Thread(target=_run, name="saprfclib-server", daemon=True)
        self._thread.start()
        self._thread.join()
        if _exc:
            raise _exc[0]

    def stop(self) -> None:  # pragma: no cover - live path
        """Signal the serve loop to stop: set the stopped flag and shut down reads.

        Shutting down the read side unblocks the blocking recv_message() call in
        the serve loop. The serve thread, which owns the socket, then sends 06d0
        and closes it — this thread never writes, so nothing can interleave with a
        reply in flight. Safe to call from any thread (Pitfall 5).
        """
        self._stopped = True
        transport = getattr(self, "_transport", None)
        if transport is not None:
            transport.shutdown_read()

    def close(self) -> None:  # pragma: no cover - live path
        """Tear the server down: stop the loop and join the background thread."""
        self.stop()
        thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=5.0)
        self._thread = None


# --------------------------------------------------------------------------- #
# AsyncRfcServer — asyncio.start_server over the sans-I/O dispatch core (D-08)
# --------------------------------------------------------------------------- #


class AsyncRfcServer(RfcServer):
    """Asyncio-native RFC server: awaits async handlers over asyncio.start_server.

    Subclasses :class:`RfcServer` to inherit the full handler registry surface
    (``@server.function`` decorator, ``set_generic_handler``,
    ``set_authentication_check``, ``set_tid_store``, ``set_unit_store``,
    ``install_transaction_handlers``, ``install_unit_handlers``) and the
    sans-I/O ``dispatch_inbound(frame) -> bytes`` core — which is **not**
    reimplemented here.

    Handlers may be ``async def handler(request: dict) -> dict`` (awaited) or
    plain ``def handler(request: dict) -> dict`` (called directly).  The
    dispatch path checks ``inspect.iscoroutinefunction`` before calling and
    awaits the result if it returns a coroutine.

    Server I/O lifecycle::

        server = AsyncRfcServer(params)

        @server.function("STFC_CONNECTION", stfc_desc)
        async def handle(request: dict) -> dict:
            return {"ECHOTEXT": request["REQUTEXT"], "RESPTEXT": "ok"}

        await server.serve(host="0.0.0.0", port=3300)  # blocks until stop()

    Security (T-09-05-CANCEL / Pitfall 7):
        ``asyncio.CancelledError`` is **never** caught by a broad ``except
        Exception`` in the dispatch or I/O paths; it propagates so that
        ``asyncio.wait_for`` / ``asyncio.Task.cancel`` work correctly.

    Security (T-09-05-LEAK):
        Handler exceptions are isolated to a SYSTEM_FAILURE response carrying
        only the first line of ``str(exc)`` — reuses ``RfcServer._build_system_failure``
        which itself calls ``_sanitize_message`` (first-line, 512-char cap).
    """

    def __init__(self, params: dict[str, Any]) -> None:
        super().__init__(params)
        # asyncio server handle — set by serve(), cleared by stop_async().
        self._async_server: asyncio.AbstractServer | None = None

    # --------------------------------------------------------------------- #
    # Async dispatch — awaits async handlers, isolates exceptions
    # --------------------------------------------------------------------- #

    async def _async_dispatch(self, frame: bytes) -> bytes:
        """Async dispatch: reuse the sans-I/O core and await async handlers.

        For transactional/bgRFC function names the synchronous
        ``dispatch_inbound`` handles everything (TID/Unit store calls are
        synchronous; async store support is documented as a future enhancement
        when ``AsyncTidStore``/``AsyncUnitStore`` are wired).

        For the synchronous-RFC dispatch path:
        1. Parse function name and look up handler.
        2. Auth check (``_check_auth``).
        3. Deserialize the request (``_deserialize_request``).
        4. If handler is ``async def``, **await** it; if plain ``def``, call it.
        5. Isolate exceptions → ``_build_system_failure`` (T-09-05-LEAK).

        ``asyncio.CancelledError`` is ``BaseException`` — not caught by any
        ``except Exception`` block here (Pitfall 7 / T-09-05-CANCEL).
        """
        tlv = _strip_gw_header(frame)
        fname = self._read_func_name(tlv)

        # Transactional and bgRFC branches are fully synchronous: delegate
        # entirely to the inherited dispatch_inbound (sans-I/O core).
        if fname in (
            _ARFC_DEST_SHIP,
            _ARFC_DEST_CONFIRM,
            _BGRFC_DEST_SHIP,
            _BGRFC_DEST_CONFIRM,
            _BGRFC_CHECK_UNIT_STATE_SERVER,
        ):
            return self.dispatch_inbound(frame)

        # ----- Synchronous RFC path with async handler support ---- #
        entry = self._registry.get(fname.upper())
        if entry is None and self._generic is not None:
            entry = self._generic(fname)
        if entry is None:
            return self._build_system_failure(f"Function {fname} not found", key=_KEY_NOT_FOUND)
        func_desc, handler = entry

        # Auth check before handler dispatch (SERVER-05 / T-05-C06).
        if self._auth_check is not None and not self._check_auth(tlv):
            return self._build_system_failure("authentication failed")

        # Deserialize request (Pitfall 4 direction inversion — same as sync).
        request = self._deserialize_request(tlv, func_desc)

        # Dispatch: await async handlers; call sync handlers directly.
        # CancelledError (BaseException) propagates — not caught (Pitfall 7).
        try:
            if inspect.iscoroutinefunction(handler):
                result = await handler(request)
            else:
                result = handler(request)
        except Exception as exc:  # noqa: BLE001 — isolate ALL handler errors
            # str(exc) first-line only — no traceback, no credentials (T-09-05-LEAK).
            return self._build_system_failure(str(exc))

        if result is None:
            result = {}
        return self._build_response(func_desc, result, basxml=_carries_bxml(tlv))

    # --------------------------------------------------------------------- #
    # asyncio.start_server serve loop
    # --------------------------------------------------------------------- #

    async def _handle_client(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        """Handle one inbound TCP connection from a SAP gateway or peer.

        Wraps the (reader, writer) pair in an ``AsyncTransport`` and enters a
        receive loop.  Each inbound 0x0603 call frame is dispatched as a
        separate ``asyncio.Task`` (one Task per inbound call — unbounded by
        default, per plan discretion; add a ``Semaphore(max_concurrent)`` here
        if a bounded deployment is needed later).

        ``asyncio.CancelledError`` exits the loop cleanly (T-09-05-CANCEL).
        """
        transport = AsyncTransport(reader, writer)
        peer = writer.get_extra_info("peername", default=("?", 0))
        _logger.debug("[saprfclib-async-server] client connected from %s:%s", *peer)

        # A set with a done-callback, not a list that only grows.
        #
        # Two reasons. Appending to a list and never removing leaks one Task per
        # call for the lifetime of the connection -- a server handling a million
        # calls retains a million finished Tasks. And asyncio only holds a weak
        # reference to a running task, so something must keep a strong one or the
        # task can be garbage-collected mid-flight; discarding on completion does
        # both jobs at once.
        tasks: set[asyncio.Task[None]] = set()
        try:
            while True:
                try:
                    frame = await transport.recv_message()
                except asyncio.CancelledError:
                    raise  # Pitfall 7 — propagate cancellation
                except (EOFError, OSError) as _e:
                    _logger.debug(
                        "[saprfclib-async-server] client disconnected (%s: %s)",
                        type(_e).__name__,
                        _e,
                    )
                    break

                if len(frame) < 2:
                    continue
                ft = int.from_bytes(frame[0:2], "big")
                _logger.debug("[saprfclib-async-server] frame type=0x%04x len=%d", ft, len(frame))

                if ft == 0x0603:
                    # Inbound RFC call: dispatch as its own Task so the recv
                    # loop is not blocked while the handler runs (D-08 design).
                    task = asyncio.create_task(
                        self._dispatch_and_reply_async(transport, frame),
                        name=f"saprfclib-dispatch-{ft:#06x}",
                    )
                    tasks.add(task)
                    task.add_done_callback(tasks.discard)
                else:
                    _logger.debug("[saprfclib-async-server] unhandled frame 0x%04x, skip", ft)
        except asyncio.CancelledError:
            raise
        finally:
            # Cancel any dispatch still in flight when the client goes away.
            # Iterate a copy: the done-callback mutates the set as tasks finish.
            for t in list(tasks):
                if not t.done():
                    t.cancel()
            # Close the async transport (best-effort; swallow OSError).
            try:
                await transport.close()
            except Exception:  # noqa: BLE001
                pass

    async def _dispatch_and_reply_async(
        self,
        transport: AsyncTransport,
        frame: bytes,
    ) -> None:
        """Dispatch one inbound call frame and send the response asynchronously.

        Isolates both the dispatch and the send so that a handler failure or
        a send error does not crash the whole accept loop (T-09-05-LEAK).
        ``asyncio.CancelledError`` propagates (Pitfall 7 / T-09-05-CANCEL).
        """
        try:
            resp = await self._async_dispatch(frame)
            await transport.send_message(resp)
        except asyncio.CancelledError:
            raise  # Pitfall 7 — never swallow
        except Exception as exc:  # noqa: BLE001 — log, never crash the loop
            _logger.error(
                "[saprfclib-async-server] dispatch ERROR: %s: %s", type(exc).__name__, exc
            )

    async def serve(
        self,
        host: str = "0.0.0.0",
        port: int = 0,
    ) -> None:
        """Start the async server and block until ``stop_async()`` is called.

        Uses ``asyncio.start_server`` to accept TCP connections on ``(host,
        port)`` and spawns ``_handle_client`` for each.  The server runs until
        ``stop_async()`` closes the underlying server handle.

        Example::

            server = AsyncRfcServer(params)

            @server.function("MY_FM", desc)
            async def handler(request):
                return {"OUT_PARAM": request["IN_PARAM"]}

            # In an async context:
            await server.serve(host="0.0.0.0", port=3300)
        """
        self._async_server = await asyncio.start_server(self._handle_client, host, port)
        async with self._async_server:
            await self._async_server.serve_forever()

    async def stop_async(self) -> None:
        """Signal the async serve loop to stop (close the server socket)."""
        srv = self._async_server
        if srv is not None:
            srv.close()
            try:
                await srv.wait_closed()
            except Exception:  # noqa: BLE001
                pass
            self._async_server = None
