# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

# saprfclib — RFC invoke TLV builder and response parser
#
# This module owns the request/response wire format for RFC function calls (D-20).
# It bridges the codec (value bytes) and the connection (transport seam):
#
#   tlv_record(tag, data) -> bytes
#       Full open+close TLV record builder. Every invoke record has a trailing
#       close tag (the TLV closing writer pattern). This is different from session._tlv
#       which emits open-only records — do NOT reuse session._tlv here (Pitfall 1).
#
#   build_invoke_request(func_name, desc, params) -> bytes
#       Builds the RFC invoke TLV payload (bytes from offset 80 onward, NOT the
#       GW header). Routing is direction-based: EXPORTING params get 0x0205 decls;
#       IMPORTING/CHANGING/TABLE params supplied by the caller get 0x0201+0x0203.
#
#   parse_invoke_response(resp, desc) -> dict
#       Walks the response TLV (mirror session._parse_tlv bounds discipline,
#       T-04-RESP), classifies errors via exception TLV tags, and returns a
#       native-typed dict via codec.decode per FieldDesc.
#
# Wire format sources:
#   - docs/protocol/framing.md §"TLV Record Format" + §"RFC Function Call Sequence"
#   - tests/golden/framing/stfc_connection_{request,response}.bin (live captures)
#   - tests/golden/framing/stfc_exception_response.bin (live exception capture)
#
# Security (threat T-04-RESP): bounds-check every TLV record before slicing.
# Security (threat T-04-CRED): passwd never logged; exception fields come only
# from server error TLV tags, never from credential tags.
from __future__ import annotations

import logging
import re
import struct
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from decimal import Decimal
from typing import Any

from saprfclib.basxml import (
    bxml_body,
    bxml_records,
    decode_bxml,
    decode_bxml_parameter,
    encode_bxml,
)
from saprfclib.codec import _default_field_value, decode, encode
from saprfclib.columns import (
    block_value,
    column_payload,
    column_records,
    decode_columns,
    encode_columns,
)
from saprfclib.compress import DecompressError, sapcompress_compress_lzh, sapcompress_decompress
from saprfclib.exceptions import (
    AbapApplicationError,
    AbapSystemFailure,
    CallParameterError,
    CommunicationError,
    IncompleteDescriptorError,
)
from saprfclib.metadata import _MAX_RECURSION_DEPTH
from saprfclib.types import (
    RFC_CHANGING,
    RFC_EXPORT,
    RFC_IMPORT,
    RFC_TABLES,
    FieldDesc,
    FunctionDesc,
)
from saprfclib.xmlparam import (
    XML_CHUNK_BYTES,
    decode_xml_parameter,
    encode_xml_parameter,
    travels_as_xml,
)

# rfctype constant for TABLE (RFCTYPE_TABLE = 5, codec.py): the type code the server's
# metadata reports for TABLE parameters (live: RFC_READ_TABLE's DATA, FIELDS and OPTIONS
# on A4H, 2026-11-12).
_RFCTYPE_TABLE = 5
# rfctype constant for STRUCTURE (RFCTYPE_STRUCTURE = 17, codec.py).
_RFCTYPE_STRUCTURE = 17

__all__ = [
    "CallLimits",
    "snapshot_params",
    "tlv_record",
    "build_invoke_request",
    "parse_invoke_response",
    "TrfcOrigin",
    "build_trfc_call",
    "build_trfc_request",
    "build_trfc_confirm_request",
    "bgrfc_ship_params",
    "bgrfc_unit_type_from_kind",
    "parse_bgrfc_sdata",
    "unit_state_to_wire",
    "build_bgrfc_sdata",
    "bgrfc_unit_id_bytes",
    "bgrfc_unit_kind",
    "unit_state_from_wire",
]

# TLV tag constants (golden fixtures, framing.md)
_TAG_CALL_START = 0x0502  # empty: RFC call-start marker
_TAG_RFC_VERSION = 0x000B  # RFC version string "754" UTF-16LE
_TAG_FUNC_NAME = 0x0102  # function name UTF-16LE
_TAG_PARAM_SECTION = 0x0512  # empty: parameter section start
_TAG_EXPORT_DECL = 0x0205  # EXPORTING param declaration (name UTF-16LE)
_TAG_PARAM_NAME = 0x0201  # IMPORTING/CHANGING/TABLE param name UTF-16LE
_TAG_PARAM_VALUE = 0x0203  # IMPORTING/CHANGING/TABLE param value (codec bytes)
_TAG_TERMINATOR = 0xFFFF  # stream terminator (len=0)

# Table protocol tags (live captures: requests in golden fixtures
# framing/multiframe_request_*.json, responses in framing/rfc_read_table_delta_response.json
# and framing/multiframe_read_table.json; docs/protocol/framing.md)
#
# 0x0301 is the TABLE NAME TAG — it carries the param name UTF-16LE as its value
# and replaces 0x0201 for rfctype==5 params.  There is NO separate empty "begin"
# marker before it.  REQUEST sequence:
#   0x0301(name) → [0x0330(dm_id)] → 0x0302(row_size+row_count) → 0x0303* → 0x0306
# RESPONSE sequence (server uses the same serializer path — symmetric):
#   0x0301(name) → 0x0302(info) → {0x0303|0x0304|0x0305}* → 0x0306
# TABLE param name tag (replaces 0x0201 for TABLE rfctype). The same tag opens a
# table in a response, where it carries the name and the block start together --
# there is no separate begin tag.
_TAG_TABLE_NAME = 0x0301
_TAG_TABLE_INFO = 0x0302  # 8B: [0-3] BE uint32 row_size, [4-7] BE uint32 row_count
_TAG_TABLE_CONTENT = 0x0303  # uncompressed row data
# 0x0304 is also raw, uncompressed row data, read like 0x0303 (live captures, e.g.
# golden fixtures framing/rfc_read_table_delta_response.json and
# gfi_compressed_params_response.json; docs/protocol/framing.md).
_TAG_TABLE_CONTENT_ALT = 0x0304  # raw row data, alternate tag
_TAG_TABLE_CONTENT_LZ = (
    0x0305  # SAPCOMPRESS-compressed rows (golden fixture framing/multiframe_read_table.json)
)
_TAG_TABLE_END = 0x0306  # table-stream end marker. Accepted when reading; never
# written on a request — see build_invoke_request. Server replies carry it
# (gfi_compressed_params_response.bin, ddif_fieldinfo_rfcsi_response.bin); no
# request capture does.
# Server-returned form of a table the CLIENT supplied as input. The table is
# identified by the DM table ID the client assigned it in 0x0330 — NOT by name.
#
# 0x0335 value is 12 bytes: three BE uint32 [opcode=10, dm_table_id, row_count],
# followed by the usual 0x0302 info record and 0x0304 row records, terminated by
# 0x0336 (4 bytes).  Confirmed live (kernel 793) by varying the row count while
# holding the DM id fixed:
#   FIELDS sent with dm_id=1, 2 rows -> 0x0335 = [10, 1, 2]
#   FIELDS sent with dm_id=1, 4 rows -> 0x0335 = [10, 1, 4]
# In the same responses DATA and OPTIONS — tables the client did NOT send — come
# back under 0x0301 carrying their names, with server-assigned 0x0330 ids.
_TAG_TABLE_DELTA = 0x0335
_TAG_TABLE_DELTA_END = 0x0336

# Row-level changes to a table the client sent (live, kernel 793, a purpose-built
# function module editing its TABLES parameter in every way; tests/golden/
# serialization/table_delta.json). The server does not send the table back; it sends
# the edits, in the order they apply, each naming the client's DM table id and a
# 1-based row number:
#   0x0331  [dm]                    a delta section for that table opens
#   0x0333  [op, dm, row] + 0x0334  op 4 append (row = new last row), 6 insert at row,
#                                   7 change row; 0x0334 carries the row
#   0x0332  [5, dm, row]            delete row
#   0x0336  [dm]                    the section closes
# A table with no edits gets an empty section: it comes back as it was sent. A table
# replaced as a whole (sorted, cleared) comes back under 0x0335 instead (above).
_TAG_DELTA_OPEN = 0x0331
_TAG_DELTA_DELETE = 0x0332
_TAG_DELTA_ROW_OP = 0x0333
_TAG_DELTA_ROW = 0x0334
_DELTA_APPEND = 4
_DELTA_DELETE = 5
_DELTA_INSERT = 6
_DELTA_MODIFY = 7
_DELTA_OPCODE = 10  # first uint32 of the 0x0335 header; only value observed
_logger = logging.getLogger(__name__)

# XML-encoded table rows (tags 0x3c02 / 0x3c05).
#
# A table sent this way is bracketed by an empty 0x3c02 pair, with plain-text XML
# carried in 0x3c05 chunks as ASCII — NOT the UTF-16LE every other string-bearing tag
# uses. Confirmed live twice:
#   empty:      0x3c02 | 0x3c05 '<ET_DATA>' | 0x3c05 '</ET_DATA>' | 0x3c02
#   populated:  0x3c05 '<ET_DATA>' | 0x3c05 '<item><LINE>a|b|c</LINE></item></ET_DATA>'
# From tests/golden/framing/rfc_read_table_response.bin and
# basxml_et_data_response.bin (the latter contributed via issue #29).
#
# Not to be confused with binary basXML: a tokenised document beginning with the
# magic "BXML", which travels in its own records, 0x4000 .. 0x4004 (basxml.py). A
# 0x3c05 payload carrying that magic has never been seen; it is refused outright
# rather than fed to the text reader -- see _BASXML_BINARY_MAGIC.
_TAG_BASXML_MARKER = 0x3C02
_TAG_BASXML_DATA = 0x3C05
_BASXML_OPEN = b"<"
# The binary basXML magic. It belongs in 0x4000 .. 0x4004, not in 0x3c05; the text
# reader below would produce nonsense from it, so it is rejected with a clear message.
_BASXML_BINARY_MAGIC = b"BXML"
# Sentinel: inside a BASXML block but the table name has not been read yet. A plain
# string, so `is` comparisons distinguish it from a real table called anything.
_BASXML_PENDING = "\x00pending"

_SAPCOMPRESS_MAGIC = b"\x1f\x9d"  # compress.py header magic, at stream offset 5
_SAPCOMPRESS_HDR = 8  # [4B LE uncompressed length][algo][2B magic][config]
_LZ_WRAPPER = 8  # bytes preceding the SAPCOMPRESS stream in a joined 0x0305 payload
_TAG_DM_TABLE_ID = 0x0330  # 4B BE uint32 DM table tracking ID (getNextDMTableId counter)

# Response-only tags (golden response fixture)
_TAG_RESPONSE_START = 0x0500  # empty: response start marker
_TAG_RETURN_CODE = 0x0420  # 4B BE uint32 return code (0=success)

# Exception tags. 0x0417 doubles as the "this is an exception" marker and the ABAP
# message number; 0x0401 carries the exception name.
#
# Three live exception replies:
#   RFC_READ_TABLE on a table it will not read (kernel 793):
#     0x0415 'DA'  0x0416 'E'  0x0417 '131'  0x0411 'T001'  0x0401 'TABLE_NOT_AVAILABLE'
#   RFC_GET_FUNCTION_INTERFACE for a non-RFC-enabled FM (kernels 793 and 742):
#     0x0415 'FL'  0x0416 'E'  0x0417 '046'  0x0411 '<FM name>'  0x0401 'FU_NOT_FOUND'
#   tests/golden/framing/stfc_exception_response.bin (RAISE with no MESSAGE):
#     0x0417 '000'  0x0401 'EXAMPLE'   — the message fields are simply absent
#
# In each, 0x0415 is the two-character message class, 0x0416 the single-character
# type, 0x0417 the three-digit number and 0x0411 the first message variable. The
# previous 0x0402-0x0408 mapping came from documentation rather than a capture and
# does not match any of them — 0x0402 is the logon/system error message text
# (_TAG_ERROR_MESSAGE), not the message class.
_TAG_EXCEPTION_NUMBER = 0x0417  # ABAP message number, e.g. "046"
_TAG_EXCEPTION_KEY = 0x0401  # exception name, e.g. "FU_NOT_FOUND"
_TAG_EXCEPTION_MSG_CLASS = 0x0415  # message class, e.g. "FL"
_TAG_EXCEPTION_MSG_TYPE = 0x0416  # message type, e.g. "E"
_TAG_EXCEPTION_MSG_NUMBER = 0x0417  # same tag as the marker above
_TAG_EXCEPTION_MSG_V1 = 0x0411  # first message variable
# V2-V4 do follow V1 consecutively. Previously inferred from 0x0411,
# because no capture carried more than one variable. A purpose-built RFM raising
# MESSAGE e398(00) WITH four DISTINCT values put each one in its own tag --
# 'ALPHA1' in 0x0411, 'BRAVO2' in 0x0412, 'CHARLIE3' in 0x0413, 'DELTA4' in
# 0x0414. Distinct values matter: four copies of one string would have parsed
# identically with the tags in any order.
# Golden fixture exception_msg_variables_response.bin, A4H kernel 793.
_TAG_EXCEPTION_MSG_V2 = 0x0412
_TAG_EXCEPTION_MSG_V3 = 0x0413
_TAG_EXCEPTION_MSG_V4 = 0x0414
# 0x040B was carried here as a free-text message tag and is now gone.
#
# It had never appeared in any capture. It was kept, and tried FIRST, on the
# reasoning that dropping an untested fallback is no better evidenced than
# keeping it. That reasoning was sound while nothing had been aimed at it; the
# same probe that confirmed V2-V4 aimed at it directly and settles it.
#
# That exception carries a genuine four-variable message, so it is exactly the
# reply that would populate a free-text tag if one existed. Its full tag set is
# 0x0500, 0x0415, 0x0416, 0x0417, 0x0411-0x0414, 0x0401 -- no 0x040B, and no
# 0x0402 either. Kernel 793 sends NO assembled message text for a classic
# exception at all; the client is expected to build it from the message class,
# number and variables, which needs a T100 lookup this library does not make.
#
# Keeping an unevidenced tag in first position is not neutral: whatever it held
# would be surfaced as the message ahead of 0x0402, which IS confirmed (on 752,
# fixture signon_incomplete_752_response.bin). One untested guess outranking one
# captured fact is the wrong way round.
# Kernel 752 raises the same failure with a different tag set: no 0x0401 at all, the
# name in 0x0403, and the readable text in 0x0402. Captured live from a signon
# refusal (0x0415 '00', 0x0416 'X', 0x0417 '341'):
#     0x0403 'CALL_FUNCTION_SIGNON_INCOMPL'
#     0x0402 'Logon data incomplete.'
# 0x0401 appears to name a RAISEd exception and 0x0403 an X-message abort, but only
# one capture of each exists, so both are read as candidates for the key rather than
# claiming which is which. Without these fallbacks the same error surfaced with
# key=None and message=None while the text sat unread in 0x0402.
_TAG_EXCEPTION_KEY_ALT = 0x0403
_TAG_EXCEPTION_TEXT = 0x0402
# 0x0418 accompanies the 752 refusal with an ABAP call-stack breadcrumb, e.g.
# ";W=SAPMSSY1,E=703,H=2,N=1;S=REMOTE_FUNCTION_CALL,P=S...". Not parsed - the field
# layout is unconfirmed and nothing needs it.

# RFC version string (golden fixture)
_RFC_VERSION = b"754"


# --------------------------------------------------------------------------- #
# Full-record TLV builder (open + close markers)
# --------------------------------------------------------------------------- #


def tlv_record(tag: int, data: bytes = b"") -> bytes:
    """Build one full-record TLV: [tag BE][len BE][data][tag BE].

    Uses the extended form (tag + 0xFFFF + ext-len 4B BE + data + tag) when
    len >= 0xFFFF (65535 bytes), per framing.md §"TLV Record Format"
    (the TLV opening writer / the TLV closing writer).

    This is NOT the same as session._tlv, which emits open-only records.
    Pitfall 1: session._tlv is insufficient for invoke — always use this function.
    """
    t = tag.to_bytes(2, "big")
    n = len(data)
    if n >= 0xFFFF:
        # Extended form: tag(2) + 0xFFFF(2) + ext_len(4 BE) + data + tag(2)
        return t + b"\xff\xff" + struct.pack(">I", n) + data + t
    # Normal form: tag(2) + len(2 BE) + data + tag(2)
    return t + n.to_bytes(2, "big") + data + t


# --------------------------------------------------------------------------- #
# Request builder
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class CallLimits:
    """Bounds on what one call may send, checked before anything is encoded (#86).

    Pass one to ``connect(..., call_limits=...)``. Each limit is off (``None``) by
    default: what a system accepts depends on its configuration and memory, and no
    capture shows a value that would be right for every caller, so the library
    does not pick one. A service passing on input it did not write itself should
    set both.

    - ``max_table_rows``: rows in any one table, nested tables included.
    - ``max_value_bytes``: total size of all text (as UTF-16, as it is sent) and
      binary values in the call.

    A limit is exceeded with :class:`~saprfclib.CallParameterError`, naming the
    path of the value that crossed it.
    """

    max_table_rows: int | None = None
    max_value_bytes: int | None = None

    def __post_init__(self) -> None:
        for name in ("max_table_rows", "max_value_bytes"):
            value = getattr(self, name)
            if value is not None and (isinstance(value, bool) or not isinstance(value, int)):
                raise TypeError(f"{name} must be an int or None")
            if value is not None and value < 0:
                raise ValueError(f"{name} must be >= 0 or None")


# A value cannot be nested deeper than an interface it is encoded against. The
# metadata layer refuses a DDIC type nested deeper than _MAX_RECURSION_DEPTH, and
# each DDIC level costs a value at most two containers (a table is a list of row
# dicts), plus the parameter's own. Anything deeper matches no descriptor; refusing
# it early keeps a hostile or accidental nesting away from the recursion limit.
_MAX_VALUE_DEPTH = 2 * _MAX_RECURSION_DEPTH + 2

# Values passed through unchanged: immutable, so a caller cannot change them later.
_IMMUTABLE_LEAVES = (str, bytes, int, float, bool, type(None))


def snapshot_params(params: Mapping[str, Any], limits: CallLimits | None = None) -> dict[str, Any]:
    """Copy a call's arguments into a form the caller can no longer change (#86).

    Mappings become dicts; lists, tuples and iterators (a generator of rows, say)
    become lists; ``bytearray`` and ``memoryview`` become ``bytes``. Other values
    are kept as they are: dates, decimals and the like are immutable.

    Copying first means a caller who changes their objects while an async call
    is waiting, or while a unit is buffered, cannot change what is sent, and an
    iterator of rows is read once, here, instead of being consumed by the first
    check that walks it.

    Raises :class:`~saprfclib.CallParameterError` for a container that contains
    itself, for nesting deeper than any interface allows, and for a limit in
    ``limits`` that is exceeded, before any of it is encoded.
    """
    max_rows = limits.max_table_rows if limits is not None else None
    max_bytes = limits.max_value_bytes if limits is not None else None
    on_path: set[int] = set()
    total = 0

    def leaf_size(value: Any) -> int:
        if isinstance(value, str):
            # Sent as UTF-16; a character outside the BMP takes two code units.
            return len(value.encode("utf-16-le", "surrogatepass"))
        if isinstance(value, bytes):
            return len(value)
        return 0

    def copy(value: Any, path: str, depth: int) -> Any:
        nonlocal total
        if isinstance(value, (bytearray, memoryview)):
            value = bytes(value)
        if isinstance(value, _IMMUTABLE_LEAVES):
            if max_bytes is not None:
                total += leaf_size(value)
                if total > max_bytes:
                    raise CallParameterError(
                        f"{path}: the call's text and binary values exceed "
                        f"max_value_bytes={max_bytes}",
                        path=path,
                    )
            return value
        is_mapping = isinstance(value, Mapping)
        if not (is_mapping or isinstance(value, (list, tuple, Iterator))):
            return value
        if depth > _MAX_VALUE_DEPTH:
            raise CallParameterError(
                f"{path}: nested deeper than {_MAX_VALUE_DEPTH} levels, more than any "
                "function interface allows",
                path=path,
            )
        marker = id(value)
        if marker in on_path:
            raise CallParameterError(f"{path}: the value contains itself", path=path)
        on_path.add(marker)
        try:
            if is_mapping:
                return {k: copy(v, f"{path}-{k}", depth + 1) for k, v in value.items()}
            rows: list[Any] = []
            for i, item in enumerate(value):
                if max_rows is not None and i >= max_rows:
                    raise CallParameterError(
                        f"{path}: more than max_table_rows={max_rows} rows", path=path
                    )
                rows.append(copy(item, f"{path}[{i}]", depth + 1))
            return rows
        finally:
            on_path.discard(marker)

    return {name: copy(value, name, 1) for name, value in params.items()}


def unknown_parameters(desc: FunctionDesc, params: dict[str, Any]) -> list[str]:
    """Return the caller-supplied names the function interface does not declare.

    Names are matched case-insensitively, as ``build_invoke_request`` matches them.
    Returned in sorted order so messages are stable.
    """
    known = {f.name.upper() for f in desc.parameters}
    return sorted(name for name in params if name.upper() not in known)


def drop_unknown_parameters(desc: FunctionDesc, params: dict[str, Any]) -> dict[str, Any]:
    """Return ``params`` without the names the function interface does not declare."""
    known = {f.name.upper() for f in desc.parameters}
    return {name: value for name, value in params.items() if name.upper() in known}


def unknown_fields(desc: FunctionDesc, params: dict[str, Any]) -> list[str]:
    """Return the structure and table-row keys the caller supplied that the layout lacks.

    The encoder lays out a structure from its descriptor and never looks at a key the
    descriptor does not name, so such a key would be dropped from the request with no
    diagnostic. The reference client refuses one ("field 'X' not found",
    RFC_INVALID_PARAMETER — behavioural probe with STFC_STRUCTURE).

    Keys are matched exactly, as the encoder matches them. Each is reported once as a
    path: ``PARAM-FIELD`` inside a structure, ``PARAM[]-FIELD`` inside table rows, so a
    large table does not produce one entry per row.
    """
    params_upper = {k.upper(): v for k, v in params.items()}
    found: dict[str, None] = {}
    for field in desc.parameters:
        if field.direction == RFC_EXPORT or field.name.upper() not in params_upper:
            continue
        _collect_unknown_fields(field, params_upper[field.name.upper()], field.name, found)
    return list(found)


def drop_unknown_fields(desc: FunctionDesc, params: dict[str, Any]) -> dict[str, Any]:
    """Return ``params`` with the keys ``unknown_fields`` reports removed (copies as needed)."""
    by_name = {f.name.upper(): f for f in desc.parameters}
    out: dict[str, Any] = {}
    for name, value in params.items():
        field = by_name.get(name.upper())
        out[name] = value if field is None else _strip_unknown_fields(field, value)
    return out


def _collect_unknown_fields(
    field: FieldDesc, value: Any, path: str, found: dict[str, None]
) -> None:
    type_desc = field.type_desc
    if type_desc is None:
        return
    children = {c.name: c for c in type_desc.fields}
    if field.rfctype == _RFCTYPE_STRUCTURE and isinstance(value, dict):
        rows, prefix = [value], path
    elif field.rfctype == _RFCTYPE_TABLE and isinstance(value, list):
        rows, prefix = value, f"{path}[]"
    else:
        return
    for row in rows:
        if not isinstance(row, dict):
            continue
        for key, child_value in row.items():
            child = children.get(key)
            if child is None:
                found.setdefault(f"{prefix}-{key}")
            else:
                _collect_unknown_fields(child, child_value, f"{prefix}-{key}", found)


def _strip_unknown_fields(field: FieldDesc, value: Any) -> Any:
    type_desc = field.type_desc
    if type_desc is None:
        return value
    children = {c.name: c for c in type_desc.fields}

    def strip_row(row: Any) -> Any:
        if not isinstance(row, dict):
            return row
        return {
            key: _strip_unknown_fields(children[key], child_value)
            for key, child_value in row.items()
            if key in children
        }

    if field.rfctype == _RFCTYPE_STRUCTURE and isinstance(value, dict):
        return strip_row(value)
    if field.rfctype == _RFCTYPE_TABLE and isinstance(value, list):
        return [strip_row(row) for row in value]
    return value


def dm_table_ids(desc: FunctionDesc, params: dict[str, Any]) -> dict[int, str]:
    """Return ``{dm_table_id: param_name}`` for the tables this call sends with rows.

    The client assigns each outgoing TABLE parameter a DM table ID (tag 0x0330),
    numbered from 1 in parameter order, counting only tables that actually carry
    rows.  The server uses that ID — not the parameter name — to identify the table
    when it sends the data back (tag 0x0335), so the caller must keep the mapping to
    make sense of the response.

    Shares its assignment rule with ``build_invoke_request`` by construction: the
    builder calls this function rather than counting separately.
    """
    params_upper = {k.upper(): v for k, v in params.items()}
    assigned: dict[int, str] = {}
    next_id = 0
    for field in desc.parameters:
        if field.direction == RFC_EXPORT:
            continue
        value = params_upper.get(field.name.upper())
        if field.rfctype != _RFCTYPE_TABLE or not value or travels_as_xml(field):
            continue
        next_id += 1
        assigned[next_id] = field.name
    return assigned


def xml_parameter_records(field: FieldDesc, value: Any) -> list[bytes]:
    """The TLV records of one deep parameter: 0x3c02, the XML in 0x3c05 pieces, 0x3c02.

    The same in a client's request and a server's reply (live captures 2026-11-26: the
    reference client calling, and the reference SDK's server answering, both write one
    bracket per parameter; the client cuts the XML into 16384-byte records).
    """
    document = encode_xml_parameter(field, value)
    records = [tlv_record(_TAG_BASXML_MARKER)]
    for at in range(0, len(document), XML_CHUNK_BYTES):
        records.append(tlv_record(_TAG_BASXML_DATA, document[at : at + XML_CHUNK_BYTES]))
    records.append(tlv_record(_TAG_BASXML_MARKER))
    return records


def build_invoke_request(
    func_name: str,
    desc: FunctionDesc,
    params: dict[str, Any],
    *,
    version: bytes = _RFC_VERSION,
    transactional: bool = False,
    basxml: bool = False,
    columns: int = 0,
) -> bytes:
    """Build the RFC invoke TLV payload (from offset 80 onward, NOT the GW header).

    ``columns`` (the format word the logon agreed on, 0 for none) sends the call
    column-wise (columns.py), as the reference client does once the logon agreed on it: no 0x0205 declarations, the parameters wanted
    back and the values in records 0x5000 / 0x5001 (live capture 2026-11-30,
    tests/golden/serialization/columns.json).

    ``basxml=True`` sends the values as one basXML document (basxml.py) in place of
    the 0x0201/0x0203, table and 0x3c05 records; the declarations stay. That is how
    the reference client calls a module marked for basXML (live capture 2026-11-30,
    tests/golden/serialization/basxml.json).

    ``transactional=True`` builds a call as it travels inside a tRFC submit's DATA
    table: no 0x0512, no 0x0205 declarations (nothing comes back) and no 0x0330 DM
    table ids.
    From tRFC captures of the reference client, tests/golden/trfc/.

    TLV order (framing.md §"RFC Function Call Sequence"; live capture, golden fixture
    framing/stfc_connection_request.bin):
      0x0502 empty: call-start
      0x000b UTF-16LE version string (default "754")
      0x0102 UTF-16LE function name
      0x0512 empty: param section start
      0x0205 per EXPORTING/CHANGING/TABLES param: param name UTF-16LE
             (direction has bit 1 set → the server returns this parameter)
      0x0201 + 0x0203 per supplied IMPORTING/CHANGING scalar param: name + encoded value
      0x0301 + {0x0330 + 0x0302 + 0x0303* + 0x0306} per supplied TABLE param with rows
             (0x0301 carries the param name; 0x0330 = DM table ID counter)
      0xFFFF empty: terminator

    Direction routing (Pitfall 3: caller perspective):
      RFC_EXPORT (0x02): ABAP EXPORTING → server sends back → 0x0205 decl only
      RFC_IMPORT (0x01): ABAP IMPORTING → caller sends → 0x0201+0x0203 (scalar/struct)
      RFC_CHANGING (0x03): caller sends AND receives → 0x0205 decl + 0x0201+0x0203 value
      RFC_TABLES (0x07): tables → 0x0205 decl + 0x0301+table protocol if rows supplied

    TABLE protocol (live captures, see the tag table above):
      - 0x0301 tag carries the param name (replaces 0x0201 for rfctype==5)
      - 0x0330: 4B BE DM table ID (internal per-call counter starting at 1)
      - 0x0302: 8B [BE uint32 row_size][BE uint32 row_count]
      - 0x0303 per row: flat encoded row bytes
      - 0x0306: end of table
      Empty tables: 0x0205 decl only (no 0x0301+data block)

    Param values are encoded via codec.encode(rfctype, value, field) — Pitfall 2:
    let the codec handle UTF-16 length math (code units, not chars).
    """
    # Encode version string as UTF-16LE (golden fixture: b"754" -> 37 00 35 00 34 00)
    if isinstance(version, str):
        version_bytes = version.encode("utf-16-le")
    else:
        version_bytes = version.decode("ascii").encode("utf-16-le")
    parts: list[bytes] = [
        tlv_record(_TAG_CALL_START),
        tlv_record(_TAG_RFC_VERSION, version_bytes),
        tlv_record(_TAG_FUNC_NAME, func_name.encode("utf-16-le")),
    ]
    if not transactional:
        parts.append(tlv_record(_TAG_PARAM_SECTION))

    # Emit 0x0205 decls for params the server should return (EXPORT, CHANGING, TABLES).
    # Direction bit 1 set (0x02, 0x03, 0x07) means the server returns the parameter.
    for field in desc.parameters:
        if transactional or columns:
            break
        if field.direction in (RFC_EXPORT, RFC_CHANGING, RFC_TABLES):
            parts.append(tlv_record(_TAG_EXPORT_DECL, field.name.encode("utf-16-le")))

    # Emit param values for caller-supplied IMPORTING/CHANGING/TABLES params.
    params_upper = {k.upper(): v for k, v in params.items()}

    # A parameter the descriptor does not know cannot be encoded, and the loop below
    # would simply never reach it — the value would be dropped from the request with
    # no diagnostic, and the server would run the function without it. Fail loudly
    # instead: silently omitting an argument the caller passed is the worst outcome.
    unknown = unknown_parameters(desc, params)
    if unknown:
        raise ValueError(
            f"{func_name}: parameter(s) {', '.join(unknown)} are not in the function "
            f"interface; known parameters are "
            f"{', '.join(sorted(f.name for f in desc.parameters)) or '(none)'}"
        )
    # The same for keys inside a structure or table row: the encoder would skip them.
    unknown_nested = unknown_fields(desc, params)
    if unknown_nested:
        raise ValueError(
            f"{func_name}: field(s) {', '.join(unknown_nested)} are not in the "
            f"structure or table row type"
        )
    # DM table IDs assigned by the shared helper so the response parser can map
    # tag 0x0335 back to a parameter name (see dm_table_ids).
    _dm_ids = {name: dm for dm, name in dm_table_ids(desc, params).items()}
    if columns and transactional:
        raise NotImplementedError("a column-wise call inside a tRFC unit has not been captured")
    basxml = basxml and not columns
    if basxml and transactional:
        raise NotImplementedError("a basXML call inside a tRFC unit has not been captured")
    document: list[tuple[FieldDesc, Any]] = []
    for field in desc.parameters:
        if field.direction == RFC_EXPORT:
            continue  # server fills EXPORT params; we only declare, not supply data
        name_upper = field.name.upper()
        if name_upper in params_upper:
            value = params_upper[name_upper]
        elif (
            field.direction == RFC_CHANGING
            and not transactional
            and field.rfctype != _RFCTYPE_TABLE
            and not travels_as_xml(field)
        ):
            # An unsupplied flat CHANGING parameter is sent with its initial value, as
            # the reference client sends it; a deep one is left out, as it leaves it out
            # (live, ABAP Platform 2025, 2026-11-27, changing_unsupplied.json). ABAP
            # treats a declared CHANGING parameter as supplied either way and starts it
            # initial, so the result is the same; the request is now the reference's.
            value = _default_field_value(field)
        else:
            continue  # optional param not supplied by caller — skip

        if basxml or columns:
            document.append((field, value))
        elif travels_as_xml(field):
            # A deep structure, or a table-typed parameter outside TABLES: one XML
            # element between two empty 0x3c02 records, in 0x3c05 records of at most
            # XML_CHUNK_BYTES. An empty table is still sent, as an empty element.
            # Live captures of the reference client, 2026-11-26
            # (tests/golden/serialization/deep_*, xmlparam module docstring).
            # Inside a tRFC/qRFC unit the serialized call carries the same brackets
            # (live capture of the reference client submitting a unit, 2026-11-26).
            parts.extend(xml_parameter_records(field, value))
        elif field.rfctype == _RFCTYPE_TABLE:
            # TABLE protocol: 0x0301(name) + 0x0330(dm_id) + 0x0302(info) + 0x0303*(rows) + 0x0306
            # Empty tables: 0x0205 decl (already emitted above) suffices; no 0x0301 block.
            rows: list[Any] = value if value else []
            if not rows:
                continue
            if field.type_desc is None:
                # Not an assert: assertions vanish under `python -O`, and this one
                # guards a real runtime condition — the RFC_GET_STRUCTURE_DEFINITION
                # lookup for the row type failed, so there is no layout to encode to.
                raise IncompleteDescriptorError(
                    f"cannot encode TABLE parameter {field.name!r}: its row layout "
                    f"was never resolved (type_desc is None). The "
                    f"RFC_GET_STRUCTURE_DEFINITION lookup for its DDIC type did not "
                    f"complete."
                )
            all_row_bytes = encode(_RFCTYPE_TABLE, rows, field)
            # The outbound width is the structure width: the end of the last field
            # rounded up to the structure's alignment, as the server reports it in
            # X030L-TABLEN and as the reference client sends it (the ARFCRDATA rows
            # of a tRFC submit are 1918 bytes; the last field ends at 1917). The
            # layout comes from DDIF_FIELDINFO_GET, see _DATATYPE_ALIGNMENT in
            # connection.py.
            row_size = field.type_desc.uc_size if field.unicode_mode else field.type_desc.nuc_size
            row_count = len(rows)
            parts.append(tlv_record(_TAG_TABLE_NAME, field.name.encode("utf-16-le")))
            if not transactional:
                parts.append(tlv_record(_TAG_DM_TABLE_ID, struct.pack(">I", _dm_ids[field.name])))
            parts.append(tlv_record(_TAG_TABLE_INFO, struct.pack(">II", row_size, row_count)))
            for i in range(row_count):
                row_slice = all_row_bytes[i * row_size : (i + 1) * row_size]
                parts.append(tlv_record(_TAG_TABLE_CONTENT, row_slice))
            # NO end tag. A client-written table is terminated by the next record,
            # not by 0x0306 — no request the reference client sends contains one
            # (every request capture, golden fixtures and tests/golden/trfc/). Emitting one makes the server tear down the gateway
            # conversation: the call returns an 80-byte header-only frame and every
            # subsequent call on that connection fails with
            # "Conversation NNN not found" (verified live on kernel 793 — removing
            # the tag is the single change that turns the failure into a success).
        else:
            # Scalar / structure: 0x0201(name) + 0x0203(value)
            encoded = encode(field.rfctype, value, field)
            parts.append(tlv_record(_TAG_PARAM_NAME, field.name.encode("utf-16-le")))
            parts.append(tlv_record(_TAG_PARAM_VALUE, encoded))

    if basxml:
        # Plain, as ABAP sends it; the reference client deflates (basxml.py).
        parts.extend(bxml_records(encode_bxml(document)))
    if columns:
        wanted = [
            f.name for f in desc.parameters if f.direction in (RFC_EXPORT, RFC_CHANGING, RFC_TABLES)
        ]
        parts.extend(column_records(encode_columns(wanted, document), fmt=columns))

    # Terminator: tag(2) + len(2) + close_tag(2) — golden fixture
    parts.append(tlv_record(_TAG_TERMINATOR))

    return b"".join(parts)


# --------------------------------------------------------------------------- #
# tRFC / qRFC request builders (TRFC-01, TRFC-02, TRFC-04)
# --------------------------------------------------------------------------- #
#
# What the reference client sends, from captures against an S/4HANA system on
# 2026-11-12 (tests/golden/trfc/, provenance in the JSON):
#
#   submit   0x0504, then an ordinary call of ARFC_DEST_SHIP declaring and carrying
#            two TABLES: STATE (ARFCRSTATE), one row per call in the LUW, and DATA
#            (ARFCRDATA), the serialized calls. The TID is the first four STATE
#            columns (ARFCIPID, ARFCPID, ARFCTIME, ARFCTIDCNT); for qRFC the queue
#            name sits in ARFCRESERV.
#   confirm  0x0513, then a call of API_CLEAR_TID with the TID as parameter TID.
#
# Each serialized call is a header (who sent it, from the logon) followed by the
# call itself as build_invoke_request(transactional=True) writes it, and ends with
# the stream terminator FF FF 00 00 FF FF. The bytes are cut into consecutive
# pieces the width of ARFCRDATA's data columns, one DATA row per piece, numbered
# from 1 in ARFCBLCNT; the last piece is zero-padded.
#
# Column layouts are not hardcoded: they come from the server's own metadata for
# ARFC_DEST_SHIP. The column names are the protocol (they are what the server reads).

_TID_LN = 24  # every TID seen live has 24 characters (docs/protocol/trfc.md)
# qRFC queue name: ARFCRESERV holds "I" at character 44 and the name from 45. 24
# characters is the longest a live server accepted (probe 2026-11-12, trfc.md).
_MAX_QUEUE_NAME = 24

# TID character set. A live server ran a tRFC under a TID made of any of these
# characters, and also of lowercase letters, a space or '#' (probe, ABAP Platform 2025,
# 2026-11-27: each recorded as FINISHED in ARFCRSTATE). The set is saprfclib's choice,
# narrower than what the server takes: a TID keys the durable stores, and SAP's own
# TIDs are uppercase hex (docs/protocol/trfc.md).
_TID_ALPHABET: frozenset[str] = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/_=@-")

# tRFC system function modules (live captures above).
_ARFC_DEST_SHIP = "ARFC_DEST_SHIP"
_API_CLEAR_TID = "API_CLEAR_TID"
_TAG_TRFC_SUBMIT = 0x0504  # empty, first record of an ARFC_DEST_SHIP request
_TAG_TRFC_CONFIRM = 0x0513  # empty, first record of an API_CLEAR_TID request

# Values the reference client writes into every STATE row (captures above).
_TRFC_DEST = "EXTERNAL"  # ARFCDEST
_TRFC_QUEUE_FLAG = "I"  # ARFCRESERV[44] of a qRFC call, followed by the queue name
_TRFC_QUEUE_AT = 44  # character offset in ARFCRESERV
_TRFC_STATE_TID = ("ARFCIPID", "ARFCPID", "ARFCTIME", "ARFCTIDCNT")

# Header records of a serialized call (captures above). 0x0101/0x0103/0x0106 carry
# these values in every capture; the rest comes from the connection's logon.
_TRFC_HDR_CAPS = bytes.fromhex("0301010504010003")  # 0x0101
_TRFC_HDR_VERSION = bytes.fromhex("00000e09")  # 0x0103
_TRFC_HDR_CODEPAGE = bytes.fromhex("04010003000a0200000023")  # 0x0106


@dataclass(frozen=True)
class TrfcOrigin:
    """Who sends a tRFC call: the header of every serialized call in DATA.

    Each value mirrors the logon (tRFC captures, tests/golden/trfc/): the
    client's own logon values (0x0007 address, 0x0011 RFC type, 0x0012 release,
    0x0008 host, 0x0130 program) and from the server's logon reply its 0x0013
    kernel release followed by its 0x0018 address (one record, 0x0013) and its
    0x0006 host. Strings travel as UTF-16LE.
    """

    session_token: bytes
    client_ip: str
    rfc_type: str
    client_release: str
    client_host: str
    program: str
    partner_kernel: str
    partner_ip: str
    partner_host: str

    def header(self) -> bytes:
        def u(s: str) -> bytes:
            return s.encode("utf-16-le")

        return b"".join(
            [
                tlv_record(0x0101, _TRFC_HDR_CAPS),
                tlv_record(0x0103, _TRFC_HDR_VERSION),
                tlv_record(0x0106, _TRFC_HDR_CODEPAGE),
                tlv_record(0x0514, self.session_token),
                tlv_record(0x0007, u(self.client_ip)),
                tlv_record(0x0011, u(self.rfc_type)),
                tlv_record(0x0012, u(self.client_release)),
                tlv_record(0x0013, u(self.partner_kernel + self.partner_ip)),
                tlv_record(0x0008, u(self.client_host)),
                tlv_record(0x0006, u(self.partner_host)),
                tlv_record(0x0130, u(self.program)),
            ]
        )


def _validate_tid(tid: str) -> None:
    """Raise ValueError if tid is not 24 characters from the accepted TID set.

    24 characters: every TID seen live. The set: see _TID_ALPHABET.
    """
    if not isinstance(tid, str):
        raise ValueError(f"TID must be a str, got {type(tid).__name__!r}")
    if len(tid) != _TID_LN:
        raise ValueError(f"TID must be exactly {_TID_LN} characters; got {len(tid)}")
    bad = [c for c in tid if c not in _TID_ALPHABET]
    if bad:
        raise ValueError(
            f"TID contains characters not in the RFC alphabet: {bad!r} "
            f"(allowed: ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/_=@-)"
        )


def _validate_queue_name(queue: str) -> None:
    """Raise ValueError if queue name is empty or longer than a server accepts."""
    if not queue:
        raise ValueError("queue name must not be empty")
    if len(queue) > _MAX_QUEUE_NAME:
        raise ValueError(f"queue name too long ({len(queue)} chars; max {_MAX_QUEUE_NAME})")


def build_trfc_call(
    func_name: str, desc: FunctionDesc, params: dict[str, Any], origin: TrfcOrigin
) -> bytes:
    """One serialized call of a tRFC LUW: the origin header, then the call itself."""
    return origin.header() + build_invoke_request(func_name, desc, params, transactional=True)


def _table_param(desc: FunctionDesc, name: str) -> FieldDesc:
    for f in desc.parameters:
        if f.name == name and f.rfctype == _RFCTYPE_TABLE and f.type_desc is not None:
            return f
    raise IncompleteDescriptorError(
        f"{desc.name}: no resolved TABLES parameter {name!r} in the server's metadata"
    )


def _column(field: FieldDesc, name: str) -> FieldDesc:
    assert field.type_desc is not None
    for f in field.type_desc.fields:
        if f.name == name:
            return f
    raise IncompleteDescriptorError(f"{field.type_desc.name}: no column {name!r}")


def build_trfc_request(
    tid: str,
    calls: list[tuple[str, bytes]],
    ship_desc: FunctionDesc,
    origin: TrfcOrigin,
    *,
    queue: str | None = None,
    version: bytes = _RFC_VERSION,
) -> bytes:
    """Build the ARFC_DEST_SHIP request that submits a tRFC (or qRFC) LUW.

    ``calls`` is the LUW in order: (function name, build_trfc_call bytes) each.
    ``ship_desc`` is the server's metadata for ARFC_DEST_SHIP; the STATE and DATA
    row layouts come from it. Layout of the request: see the section comment.
    """
    _validate_tid(tid)
    if queue is not None:
        _validate_queue_name(queue)
    if not calls:
        raise ValueError("a tRFC LUW needs at least one call")
    state = _table_param(ship_desc, "STATE")
    data = _table_param(ship_desc, "DATA")
    assert state.type_desc is not None and data.type_desc is not None

    # The TID, split over the four TID columns by their character lengths.
    tid_cols: dict[str, str] = {}
    pos = 0
    for name in _TRFC_STATE_TID:
        n = _column(state, name).nuc_length
        tid_cols[name] = tid[pos : pos + n]
        pos += n
    if pos != _TID_LN:
        raise IncompleteDescriptorError(
            f"ARFCRSTATE TID columns hold {pos} characters, not {_TID_LN}"
        )

    reserve = origin.program.ljust(_TRFC_QUEUE_AT)[:_TRFC_QUEUE_AT]
    if queue is not None:
        reserve += _TRFC_QUEUE_FLAG + queue
    host_len = _column(state, "ARFCRHOST").nuc_length

    # Data columns: ARFCDATA01, ARFCDATA02, ... in layout order.
    data_cols = [f for f in data.type_desc.fields if f.name.startswith("ARFCDATA")]
    if not data_cols:
        raise IncompleteDescriptorError("ARFCRDATA has no ARFCDATAnn columns")
    piece = sum(f.uc_length for f in data_cols)

    state_rows: list[dict[str, Any]] = []
    data_rows: list[dict[str, Any]] = []
    for luw, (func_name, payload) in enumerate(calls, 1):
        key = {**tid_cols, "ARFCDEST": _TRFC_DEST, "ARFCLUWCNT": f"{luw:08d}"}
        state_rows.append(
            {
                **key,
                "ARFCFNAM": func_name,
                "ARFCUZEIT": "000000",
                "ARFCDATUM": "00000000",
                "ARFCRETRYS": " " * _column(state, "ARFCRETRYS").nuc_length,
                "ARFCRHOST": origin.client_host[:host_len],
                "ARFCRESERV": reserve,
            }
        )
        for block, at in enumerate(range(0, len(payload), piece), 1):
            chunk = payload[at : at + piece].ljust(piece, b"\x00")
            row: dict[str, Any] = {**key, "ARFCBLCNT": block.to_bytes(4, "big")}
            off = 0
            for col in data_cols:
                row[col.name] = chunk[off : off + col.uc_length]
                off += col.uc_length
            data_rows.append(row)

    version_bytes = (
        version.encode("utf-16-le")
        if isinstance(version, str)
        else version.decode("ascii").encode("utf-16-le")
    )
    parts = [
        tlv_record(_TAG_TRFC_SUBMIT),
        tlv_record(_TAG_CALL_START),
        tlv_record(_TAG_RFC_VERSION, version_bytes),
        tlv_record(_TAG_FUNC_NAME, _ARFC_DEST_SHIP.encode("utf-16-le")),
        tlv_record(_TAG_PARAM_SECTION),
        tlv_record(_TAG_EXPORT_DECL, "STATE".encode("utf-16-le")),
        tlv_record(_TAG_EXPORT_DECL, "DATA".encode("utf-16-le")),
    ]
    for dm_id, (field, rows) in enumerate(((state, state_rows), (data, data_rows)), 1):
        assert field.type_desc is not None
        width = field.type_desc.uc_size
        raw = encode(_RFCTYPE_TABLE, rows, field)
        parts.append(tlv_record(_TAG_TABLE_NAME, field.name.encode("utf-16-le")))
        parts.append(tlv_record(_TAG_DM_TABLE_ID, struct.pack(">I", dm_id)))
        parts.append(tlv_record(_TAG_TABLE_INFO, struct.pack(">II", width, len(rows))))
        for i in range(len(rows)):
            parts.append(tlv_record(_TAG_TABLE_CONTENT, raw[i * width : (i + 1) * width]))
    parts.append(tlv_record(_TAG_TERMINATOR))
    return b"".join(parts)


def build_trfc_confirm_request(tid: str, *, version: bytes = _RFC_VERSION) -> bytes:
    """Build the API_CLEAR_TID request that confirms a tRFC TID (captures above).

    After it the server drops the TID and with it the protection against a second
    execution, so it is sent only after the submit succeeded.
    """
    _validate_tid(tid)
    version_bytes = (
        version.encode("utf-16-le")
        if isinstance(version, str)
        else version.decode("ascii").encode("utf-16-le")
    )
    return b"".join(
        [
            tlv_record(_TAG_TRFC_CONFIRM),
            tlv_record(_TAG_CALL_START),
            tlv_record(_TAG_RFC_VERSION, version_bytes),
            tlv_record(_TAG_FUNC_NAME, _API_CLEAR_TID.encode("utf-16-le")),
            tlv_record(_TAG_PARAM_SECTION),
            tlv_record(_TAG_PARAM_NAME, "TID".encode("utf-16-le")),
            tlv_record(_TAG_PARAM_VALUE, tid.encode("utf-16-le")),
            tlv_record(_TAG_TERMINATOR),
        ]
    )


# --------------------------------------------------------------------------- #
# bgRFC request builders (TRFC-05, TRFC-06)
# --------------------------------------------------------------------------- #
#
# bgRFC uses the BGRFC_DEST_SHIP / BGRFC_DEST_CONFIRM / BGRFC_CHECK_UNIT_STATE_SERVER
# function modules (remote-enabled on A4H; a live submit reached BGRFC_DEST_SHIP).
# The UnitID is shown as 32 uppercase hex characters, the rendering of the 16 raw bytes
# that travel on the wire (live submit, docs/protocol/trfc.md).  Unit type is 'T' (no
# queues) or 'Q' (queues given).
#
# The unit itself travels in BGRFC_DEST_SHIP's SSTATE and SDATA, in the same layout
# in both directions: as the reference client submits it (#34) and as ABAP sends it to
# a registered server (#119, tests/golden/trfc/bgrfc_inbound.json).
#
# Security (T-06-U02): UnitID length is enforced to exactly 32 hex chars
# before encoding. queue_names are bounded.

_UNITID_LN = 32  # 16 bytes as hex: BGRFC_GET_UNIT_ID returns 16 (live, docs/protocol/trfc.md)
_UNITID_CHARSET: frozenset[str] = frozenset("0123456789ABCDEF")

# bgRFC system function modules: remote-enabled on A4H (TFDIR, 2026-11-12); a live
# submit reached BGRFC_DEST_SHIP (docs/protocol/trfc.md, 2026-09-04).
_BGRFC_DEST_SHIP = "BGRFC_DEST_SHIP"
_BGRFC_DEST_CONFIRM = "BGRFC_DEST_CONFIRM"
_BGRFC_CHECK_UNIT_STATE_SERVER = "BGRFC_CHECK_UNIT_STATE_SERVER"

# Unit type bytes: 'T' (0x54) = no queues; 'Q' (0x51) = queues given.
_UNIT_TYPE_T = "T"
_UNIT_TYPE_Q = "Q"


def _validate_unit_id(uid: str) -> None:
    """Raise ValueError if uid is not a valid 32-char uppercase hex UnitID (T-06-U02 / V5).

    UnitID must be exactly RFC_UNITID_LN (32) characters of uppercase hex (0-9A-F).
    32 characters: the hex rendering of the 16-byte unit ID (docs/protocol/trfc.md).
    """
    if not isinstance(uid, str):
        raise ValueError(f"UnitID must be a str, got {type(uid).__name__!r}")
    if len(uid) != _UNITID_LN:
        raise ValueError(
            f"UnitID must be exactly {_UNITID_LN} characters (RFC_UNITID_LN); got {len(uid)}"
        )
    bad = [c for c in uid if c not in _UNITID_CHARSET]
    if bad:
        raise ValueError(
            f"UnitID contains characters not in uppercase hex alphabet: {bad!r} (allowed: 0-9A-F)"
        )


# --------------------------------------------------------------------------- #
# bgRFC submit: BGRFC_DEST_SHIP's SDATA (#34)
# --------------------------------------------------------------------------- #
#
# SDATA carries the unit's calls. From live captures of the reference client
# submitting six units that differ in one way each (one call, two calls, a function
# with no parameters, a longer value, a deep parameter, a queued unit; ABAP Platform
# 2025, 2026-11-26, tests/golden/trfc/bgrfc_reference.json):
#
#   container  FF 06 02 01 02 02 80 00 | codepage, 4 ASCII digits | 00 00 00 00 |
#              a SAPCOMPRESS LZH block of the plaintext below
#   plaintext  06 0F 00 00 00 00 50 | total length - 120, BE uint32 |
#              113 constant bytes naming SER_UNIT_TAB | number of calls, BE uint32 |
#              per call: BC, 60, the function name blank-padded to 30 characters in
#              UTF-16LE, 55 constant bytes (they carry the option string basxml=0,),
#              the record length BE uint32, the record, CB BF |
#              BF 04
#   record     exactly what a tRFC submit's DATA rows carry for the call
#              (build_trfc_call): the logon header, then the call without 0x0512,
#              0x0205 declarations or table ids.
#
# Built this way, every one of the six plaintexts is reproduced byte for byte. The
# constant parts are constant across all of them; what they mean field by field is
# not needed to write them and is not claimed here.
_BGRFC_SDATA_HEAD = bytes.fromhex("ff06020102028000")
_BGRFC_SER_HEAD_A = bytes.fromhex("060f0000000050")
_BGRFC_SER_HEAD_B = bytes.fromhex(
    "0c00000000000000000000000000000000000000005300450052005f0055004e00490054005f005400"
    "41004200ad0f0000000050aa00000000003caa130000000008af040000000004ad0f000000000caa08"
    "0000000004aa140000000008ae0f000000000cae0f0000000050be00000050"
)
_BGRFC_ROW_NAME = b"\xbc" + struct.pack(">I", 60)
_BGRFC_ROW_MID = bytes.fromhex(
    "bdca0000001262006100730078006d006c003d0030002c00cbbc0000000400000000bdbe0000000c"
    "00000001bc0000000400000001bdca"
)
_BGRFC_ROW_END = b"\xcb\xbf"
_BGRFC_UNIT_END = b"\xbf\x04"
_BGRFC_LENGTH_BIAS = 120  # the plaintext length field counts from here


def build_bgrfc_sdata(calls: list[tuple[str, bytes]], codepage: str = "4103") -> bytes:
    """SDATA of a bgRFC unit: ``calls`` are (function name, build_trfc_call record)."""
    if not calls:
        # The server deserializes SDATA and runs the unit inside the submit; an empty
        # one fails an ABAP assertion and takes the session with it (trfc.md).
        raise ValueError("a bgRFC unit needs at least one call")
    if len(codepage) != 4 or not codepage.isdigit():
        raise ValueError(f"codepage {codepage!r} is not four digits")
    rows = []
    for name, record in calls:
        if not name or len(name) > 30:
            raise ValueError(f"function name {name!r} does not fit 30 characters")
        rows.append(
            _BGRFC_ROW_NAME
            + name.upper().ljust(30).encode("utf-16-le")
            + _BGRFC_ROW_MID
            + struct.pack(">I", len(record))
            + record
            + _BGRFC_ROW_END
        )
    body = b"".join(rows)
    total = len(_BGRFC_SER_HEAD_A) + 4 + len(_BGRFC_SER_HEAD_B) + 4 + len(body) + 2
    plain = (
        _BGRFC_SER_HEAD_A
        + struct.pack(">I", total - _BGRFC_LENGTH_BIAS)
        + _BGRFC_SER_HEAD_B
        + struct.pack(">I", len(calls))
        + body
        + _BGRFC_UNIT_END
    )
    return _BGRFC_SDATA_HEAD + codepage.encode("ascii") + bytes(4) + sapcompress_compress_lzh(plain)


_BGRFC_MAX_CALLS = 100_000  # a bound on peer input, not a wire value


def parse_bgrfc_sdata(sdata: bytes) -> list[tuple[str, bytes]]:
    """The (function, record) pairs in a unit's SDATA, as build_bgrfc_sdata writes them.

    ABAP writes the same layout when it sends a unit to a registered server (live
    capture through a registered destination, ABAP Platform 2025, 2026-11-26,
    tests/golden/trfc/bgrfc_inbound.json): the container, the constant parts and the
    rows all match what the reference client sends. The bytes come from the peer, so
    every length is checked against what is there before it is used.
    """
    if len(sdata) < 21 or sdata[:8] != _BGRFC_SDATA_HEAD:
        raise ValueError("SDATA does not start with the bgRFC container header")
    (length,) = struct.unpack_from("<I", sdata, 16)
    try:
        plain = sapcompress_decompress(sdata[16:], length)
    except DecompressError as exc:
        raise ValueError(f"SDATA: {exc}") from None
    head = len(_BGRFC_SER_HEAD_A) + 4 + len(_BGRFC_SER_HEAD_B)
    if len(plain) < head + 4 + 2 or plain[: len(_BGRFC_SER_HEAD_A)] != _BGRFC_SER_HEAD_A:
        raise ValueError("SDATA plaintext does not start as a bgRFC unit")
    (count,) = struct.unpack_from(">I", plain, head)
    if count > _BGRFC_MAX_CALLS:
        raise ValueError(f"SDATA declares {count} calls")
    pos = head + 4
    calls: list[tuple[str, bytes]] = []
    for _ in range(count):
        end = pos + len(_BGRFC_ROW_NAME) + 60 + len(_BGRFC_ROW_MID) + 4
        if end > len(plain) or plain[pos : pos + len(_BGRFC_ROW_NAME)] != _BGRFC_ROW_NAME:
            raise ValueError(f"SDATA call {len(calls) + 1} is cut short or malformed")
        name_at = pos + len(_BGRFC_ROW_NAME)
        name = plain[name_at : name_at + 60].decode("utf-16-le", "replace").rstrip()
        (n,) = struct.unpack_from(">I", plain, end - 4)
        if end + n + 2 > len(plain) or plain[end + n : end + n + 2] != _BGRFC_ROW_END:
            raise ValueError(f"SDATA call {len(calls) + 1} ({name}) overruns the unit")
        calls.append((name, plain[end : end + n]))
        pos = end + n + 2
    if plain[pos:] != _BGRFC_UNIT_END:
        raise ValueError("SDATA does not end where its calls do")
    return calls


def bgrfc_ship_params(
    unit_id: str,
    unit_type: str,
    queue_names: list[str],
    sdata: bytes,
    *,
    caller_user: str,
    caller_program: str,
    caller_host: str,
    sending_time: str,
) -> dict[str, Any]:
    """The parameters of a BGRFC_DEST_SHIP submit, for build_invoke_request.

    What the reference client fills (live capture, 2026-11-26): SSTATE's UNIT_ID (16
    raw bytes) and UNIT_KIND, CALLER_CLIENT "000", the caller's user, program and
    host, the sending time, and SUPPORTABILITY_INFO's UNIT_ID and UNIT_KIND; the rest
    blank. The queue names go in OUT_IN_QUEUE_NAME_TAB (empty for a 'T' unit), not in
    SSTATE-QUEUE_NAME. Where saprfclib's values differ from the reference client's,
    they are informational fields the server stores for monitoring: CALLER_TCODE names
    this library instead of "NW RFC Library 754", CALLER_USER is the logon user rather
    than the operating-system user, DESTINATION is the client host (as the reference
    client sent on kernel 793), and SENDING_TIME is the current UTC time (the reference
    client's was a month behind in every capture). A unit submitted with these ran
    (live, 2026-11-26).
    """
    _validate_unit_id(unit_id)
    if unit_type not in (_UNIT_TYPE_T, _UNIT_TYPE_Q):
        raise ValueError(f"unit_type must be 'T' or 'Q', got {unit_type!r}")
    if unit_type == _UNIT_TYPE_Q and not queue_names:
        raise ValueError("a 'Q' unit needs at least one queue name")
    raw_id = bgrfc_unit_id_bytes(unit_id)
    kind = bgrfc_unit_kind(unit_type)
    return {
        "SDATA": sdata,
        "SSTATE": {
            "UNIT_ID": raw_id,
            "UNIT_KIND": kind,
            "DESTINATION": caller_host,
            "CALLER_CLIENT": "000",
            "CALLER_USER": caller_user,
            "CALLER_TCODE": "saprfclib",
            "CALLER_PROGRAM": caller_program,
            "SENDING_TIME": Decimal(sending_time),
            "SENDING_INSTANCE": caller_host,
        },
        "SUPPORTABILITY_INFO": {"UNIT_ID": raw_id, "UNIT_KIND": kind},
        "SHUTDOWN_ACTIVE": " ",
        "OUT_IN_QUEUE_NAME_TAB": list(queue_names),
    }


# --------------------------------------------------------------------------- #
# bgRFC wire constants
# --------------------------------------------------------------------------- #
#
# BGRFC_DEST_CONFIRM and BGRFC_CHECK_UNIT_STATE_SERVER have ordinary signatures
# the dictionary describes -- UNIT_ID as BYTE(16), UNIT_KIND as INT4 -- so they
# are driven through the normal invoke path and no longer have builders here.
# What remains is the two things the normal path cannot know: which integers
# those two fields take.

# UNIT_KIND. Not a small enum: the values sit above 1.4 billion, which is why
# every small integer tried against BGRFC_CHECK_UNIT_STATE_SERVER failed an ABAP
# assertion instead of being rejected as a bad parameter.
#
# Live wire behaviour against A4H kernel 793. Each value below was sent
# to BGRFC_CHECK_UNIT_STATE_SERVER on a fresh connection and the server answered
# with a state rather than asserting (2026-09-04); the outbound tRFC value is
# additionally confirmed as what a reference client sends for a type 'T' unit,
# on both the submit and the confirm (SDK trace, 2026-09-07). Values outside
# this set (0..4 were tried) terminate the work process with ASSERTION_FAILED,
# which also kills the session.
BGRFC_UNIT_KIND_QRFC_OUTBOUND = 1409196101
BGRFC_UNIT_KIND_QRFC_INBOUND = 1409196102
BGRFC_UNIT_KIND_TRFC_OUTBOUND = 1409196105
BGRFC_UNIT_KIND_TRFC_INBOUND = 1409196106

# An external client sends the OUTBOUND values, not the inbound ones. That is
# counter-intuitive -- the unit is going into the SAP system -- but it is what a
# reference client puts on the wire: a captured type 'T' submit carries
# UNIT_KIND 1409196105 (tRFC outbound), and its confirm for the same unit
# carries the same value. From SDK trace, A4H kernel 793, 2026-09-07.
#
# Guessing inbound here is not caught by a state query, because
# BGRFC_CHECK_UNIT_STATE_SERVER accepts all four values and answers NOT_FOUND for
# a unit it cannot find. It selects on (unit_id, unit_kind), so the wrong kind
# reports a real unit as missing -- which reads exactly like a unit that was
# never submitted.
#
# A queued ('Q') unit travels as 1409196103, in its submit, state query and confirm
# (reference client, live capture on ABAP Platform 2025, 2026-11-26). That is none
# of the four values above: 1409196101, used here by symmetry until then, was an
# [ASSUMED] guess, and a state query with it reported a real queued unit as missing.
BGRFC_UNIT_KIND_QUEUED = 1409196103
_UNIT_KIND_BY_TYPE = {
    _UNIT_TYPE_T: BGRFC_UNIT_KIND_TRFC_OUTBOUND,
    _UNIT_TYPE_Q: BGRFC_UNIT_KIND_QUEUED,
}

# A unit ABAP sends to a registered server carries the OUTBOUND kinds: 1409196105 for
# a 'T' unit, 1409196101 for a 'Q' unit (live, same capture) -- unlike a unit an
# external client submits into the system, whose 'Q' kind is 1409196103.
_UNIT_TYPE_BY_KIND = {
    BGRFC_UNIT_KIND_TRFC_OUTBOUND: _UNIT_TYPE_T,
    BGRFC_UNIT_KIND_TRFC_INBOUND: _UNIT_TYPE_T,
    BGRFC_UNIT_KIND_QRFC_OUTBOUND: _UNIT_TYPE_Q,
    BGRFC_UNIT_KIND_QRFC_INBOUND: _UNIT_TYPE_Q,
    BGRFC_UNIT_KIND_QUEUED: _UNIT_TYPE_Q,
}


def bgrfc_unit_type_from_kind(kind: int) -> str | None:
    """'T' or 'Q' for a UNIT_KIND seen on the wire; None for any other value."""
    return _UNIT_TYPE_BY_KIND.get(kind)


def bgrfc_unit_kind(unit_type: str) -> int:
    """Return the UNIT_KIND integer for a 'T' or 'Q' unit type."""
    try:
        return _UNIT_KIND_BY_TYPE[unit_type]
    except KeyError:
        raise ValueError(f"unit_type must be 'T' or 'Q', got {unit_type!r}") from None


def bgrfc_unit_id_bytes(unit_id: str) -> bytes:
    """Convert a 32-character hex UnitID to the 16 raw bytes the wire carries.

    The hex form is how the SDK and this library's API spell a UnitID. The
    dictionary declares UNIT_ID as BYTE(16), so the wire takes the bytes it
    renders, not the rendering. Sending the 32 characters as text is what made a
    submit answer "BGRFC_DEST_SHIP called without unit ID".
    """
    _validate_unit_id(unit_id)
    return bytes.fromhex(unit_id)


# The STATE an inbound unit query answers with. Server-side states are 222xx;
# the 212xx block belongs to the scheduler's own execution states and is not
# what BGRFC_CHECK_UNIT_STATE_SERVER returns to a client.
#
# Each value seen live, querying units saprfclib submitted at each point of their
# life (ABAP Platform 2025, 2026-11-27; tests/golden/trfc/bgrfc_states.json): a unit
# never submitted, one running (a busy loop), one committed, one confirmed, and one
# whose call failed. Any other value is reported as unrecognised, not given a name.
_WIRE_STATE_NOT_IN_DB = 22206
_WIRE_STATE_IN_EXECUTION = 22201
_WIRE_STATE_FINISHED = 22202
_WIRE_STATE_CONFIRMED = 22203
# A unit whose call failed. 22209 was [ASSUMED] for this before; it has not been seen.
_WIRE_STATE_FAILED = 22208


def unit_state_from_wire(value: int) -> tuple[str, bool]:
    """Map a wire STATE integer to a UnitState name, and say whether it is known.

    Returns (name, recognised). An unrecognised value returns its own number
    rather than a plausible default: the previous parser answered NOT_FOUND for
    anything it could not read, so a state it did not understand was reported as
    a legitimate one, and a caller could not tell the two apart.
    """
    known = {
        _WIRE_STATE_NOT_IN_DB: "NOT_FOUND",
        _WIRE_STATE_IN_EXECUTION: "IN_PROCESS",
        _WIRE_STATE_FINISHED: "COMMITTED",
        _WIRE_STATE_CONFIRMED: "CONFIRMED",
        _WIRE_STATE_FAILED: "ROLLED_BACK",
    }
    name = known.get(value)
    return (name, True) if name is not None else (str(value), False)


def unit_state_to_wire(name: str) -> int:
    """The wire STATE integer for a UnitState name (the reverse of unit_state_from_wire).

    Every value is one a system answered with (see _WIRE_STATE_*).
    """
    for value, known in (
        (_WIRE_STATE_NOT_IN_DB, "NOT_FOUND"),
        (_WIRE_STATE_IN_EXECUTION, "IN_PROCESS"),
        (_WIRE_STATE_FINISHED, "COMMITTED"),
        (_WIRE_STATE_CONFIRMED, "CONFIRMED"),
        (_WIRE_STATE_FAILED, "ROLLED_BACK"),
    ):
        if known == name:
            return value
    raise ValueError(f"no wire STATE for unit state {name!r}")


# --------------------------------------------------------------------------- #
# Response parser
# --------------------------------------------------------------------------- #


_GATEWAY_ERROR_MARKER = b"*ERR*"
_GATEWAY_ERROR_MESSAGE_FIELD = 2  # NUL-separated: marker, code, message, ...


def parse_gateway_error(payload: bytes) -> str | None:
    """Return the human-readable text of a SAP gateway error frame, if this is one.

    The gateway answers a frame it will not process with a NUL-separated record
    rather than TLV, bracketed by ``*ERR*``::

        *ERR*\x001\x00Conversation 50633926 not found\x00728\x00SAP-Gateway
        \x00793\x002\x00/bas/793_REL/src/krn/si/gw/gwxxconn.c\x00960\x00...

    Field 2 carries the message; the rest are an error number, the reporting
    component, the kernel release and the source location that raised it.

    Recognising this matters because the bytes are not TLV at all. Walking them as
    TLV reads ``*E`` as a tag and ``RR`` as a length, which surfaced to a reporter as
    "malformed TLV: tag 0x2a45 length 21074" — an error that says nothing about the
    conversation having been torn down.
    """
    if not payload.startswith(_GATEWAY_ERROR_MARKER):
        return None
    fields = payload.split(b"\x00")
    parts: list[str] = []
    for idx in (_GATEWAY_ERROR_MESSAGE_FIELD, 4, 5):
        if idx < len(fields):
            text = fields[idx].decode("utf-8", "replace").strip()
            if text:
                parts.append(text)
    return " | ".join(parts) if parts else payload.decode("utf-8", "replace")[:200]


_CPIC_PRINTABLE_RATIO = 0.7  # below this, the EBCDIC reading is not text


def parse_cpic_error(payload: bytes) -> str | None:
    """Return the text of a CPIC-layer error frame, if this payload is one.

    When the conversation fails below the RFC layer the peer answers in EBCDIC
    rather than TLV. Observed live (kernel 793) for every call attempted without a
    completed logon — no logon frame at all, credentials omitted, and credentials
    empty all produced the identical 97-byte body::

        c6 d9 c5 c5 40 40 40 40  f1 40 00 00  f0 f0 f0 f2 f4  85 99 99 96 99 ...
        F  R  E  E  (spaces)     1     ...    0  0  0  2  4   e  r  r  o  r  ...

    decoding to ``FREE 1 00024error during logon``.

    Deliberately not parsed into fields. One capture is not enough to claim the
    layout — what "FREE" and the numbers mean is unconfirmed — but the message text
    is plainly useful, and surfacing it beats reporting an unreadable response.
    Distinct from ``_COM_HEAD``, the EBCDIC "RFC000000000" that prefixes a logon
    frame in the other direction.

    Returns None for anything that does not read as EBCDIC text, so a genuine TLV
    frame is never mistaken for one; verified against every golden response fixture.
    """
    if not payload:
        return None
    raw = payload.rstrip(b"\x00\x20\x40")  # NUL, ASCII space, EBCDIC space
    if not raw:
        return None
    try:
        text = raw.decode("cp500")
    except (UnicodeDecodeError, LookupError):
        return None
    printable = sum(1 for ch in text if ch.isprintable())
    if printable / len(text) < _CPIC_PRINTABLE_RATIO:
        return None
    words = " ".join("".join(ch if ch.isprintable() else " " for ch in text).split())
    if not words or not re.search(r"[A-Za-z]{4,}", words):
        return None
    return words


def _decode_error_text(value: bytes | None) -> str:
    """Decode an error/exception TLV value, detecting its width.

    These fields are NOT reliably UTF-16LE. Kernel 793 sends them UTF-16LE
    (``0x0417`` = ``b"0\x004\x006\x00"``), while kernel 752 sends the same fields
    single-byte (``0x0417`` = ``b"341"``, ``0x0411`` = 28 bytes for a 28-character
    name). Decoding one as the other yields mojibake rather than an error, so the
    failure is silent and the message reaches the caller as noise.

    UTF-16LE ASCII text has a NUL as every second byte; single-byte text does not.
    Testing "every byte below 0x80" does not discriminate — UTF-16LE ASCII passes it
    too — so the interleaved NULs are the reliable signal.
    """
    if not value:
        return ""
    if len(value) >= 2 and len(value) % 2 == 0 and all(b == 0 for b in value[1::2]):
        return value.decode("utf-16-le", errors="replace").rstrip("\x00 ")
    return value.decode("latin-1", errors="replace").rstrip("\x00 ")


def raise_for_rfc_error(resp: bytes, *, _tags: dict[int, bytes] | None = None) -> None:
    """Raise the typed error an RFC response carries, if it carries one.

    Shared by every reader of a response, so a failure is classified the same way
    wherever it arrives. Metadata bootstraps used to skip this entirely: a function
    module that is not remote-enabled answers RFC_GET_FUNCTION_INTERFACE with a
    normal ABAP exception (message class FL, number 046, name FU_NOT_FOUND), and
    because an exception reply carries no 0x0420 the return-code check never fired.
    The result was an empty descriptor and no diagnostic, so the next call rejected
    every argument the caller passed as "unknown".

    Deliberately not special-cased to FU_NOT_FOUND — any exception the server reports
    during metadata retrieval is surfaced with its full message detail.

    Raises:
        AbapApplicationError: the response carries ABAP exception tags.
        AbapSystemFailure: the return code is non-zero.
    """
    gateway_error = parse_gateway_error(resp)
    if gateway_error is not None:
        raise CommunicationError(
            f"the SAP gateway rejected the frame: {gateway_error}. The conversation "
            f"is gone; this connection should be discarded rather than retried."
        )

    if _tags is None:
        try:
            tags = _parse_tlv_stream(resp)
        except ValueError as exc:
            # Not an RFC response at all. Before reporting the tag and length read
            # out of whatever the bytes actually were, see whether the peer answered
            # below the RFC layer — a CPIC error frame is EBCDIC, not TLV.
            cpic = parse_cpic_error(resp)
            if cpic is not None:
                raise CommunicationError(
                    f"the connection failed below the RFC layer: {cpic}"
                ) from exc
            preview = resp[:40].decode("utf-8", "replace")
            raise CommunicationError(
                f"the response is not a readable RFC message ({len(resp)} bytes, "
                f"starting {preview!r}): {exc}"
            ) from exc
    else:
        tags = _tags

    # AbapApplicationError: signaled by 0x0417 exception number tag (from live fixture).
    if _TAG_EXCEPTION_NUMBER in tags:
        key = _decode_error_text(tags.get(_TAG_EXCEPTION_KEY)) or _decode_error_text(
            tags.get(_TAG_EXCEPTION_KEY_ALT)
        )
        msg_class = _decode_error_text(tags.get(_TAG_EXCEPTION_MSG_CLASS))
        msg_type = _decode_error_text(tags.get(_TAG_EXCEPTION_MSG_TYPE))
        msg_number = _decode_error_text(tags.get(_TAG_EXCEPTION_MSG_NUMBER))
        msg_v1 = _decode_error_text(tags.get(_TAG_EXCEPTION_MSG_V1))
        msg_v2 = _decode_error_text(tags.get(_TAG_EXCEPTION_MSG_V2))
        msg_v3 = _decode_error_text(tags.get(_TAG_EXCEPTION_MSG_V3))
        msg_v4 = _decode_error_text(tags.get(_TAG_EXCEPTION_MSG_V4))
        message = _decode_error_text(tags.get(_TAG_EXCEPTION_TEXT))
        raise AbapApplicationError(
            key=key or None,
            msg_class=msg_class or None,
            msg_type=msg_type or None,
            msg_number=msg_number or None,
            msg_v1=msg_v1 or None,
            msg_v2=msg_v2 or None,
            msg_v3=msg_v3 or None,
            msg_v4=msg_v4 or None,
            message=message or None,
        )

    rc_bytes = tags.get(_TAG_RETURN_CODE)
    if rc_bytes is not None:
        if len(rc_bytes) != 4:
            raise ValueError(f"return-code TLV 0x0420 has length {len(rc_bytes)}, expected 4")
        rc = struct.unpack(">I", rc_bytes)[0]
        if rc != 0:
            raise AbapSystemFailure(
                msg_class=_decode_error_text(tags.get(_TAG_EXCEPTION_MSG_CLASS)) or None,
                msg_type=_decode_error_text(tags.get(_TAG_EXCEPTION_MSG_TYPE)) or None,
                msg_number=_decode_error_text(tags.get(_TAG_EXCEPTION_MSG_NUMBER)) or None,
                msg_v1=_decode_error_text(tags.get(_TAG_EXCEPTION_MSG_V1)) or None,
                msg_v2=_decode_error_text(tags.get(_TAG_EXCEPTION_MSG_V2)) or None,
                msg_v3=_decode_error_text(tags.get(_TAG_EXCEPTION_MSG_V3)) or None,
                msg_v4=_decode_error_text(tags.get(_TAG_EXCEPTION_MSG_V4)) or None,
                message=_decode_error_text(tags.get(_TAG_EXCEPTION_TEXT))
                or f"RFC return code {rc}",
            )


def parse_invoke_response(
    resp: bytes,
    desc: FunctionDesc,
    dm_table_names: dict[int, str] | None = None,
    sent_params: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Parse a RFC invoke response TLV stream and return a native-typed dict.

    Walks the TLV stream with bounds-checking (T-04-RESP, mirrors session._parse_tlv).
    Classification logic (stfc_exception_response.bin golden fixture):
      - Tag 0x0417 present → AbapApplicationError (ABAP exception)
      - Tag 0x0420 non-zero and no exception tags → AbapSystemFailure
      - Tag 0x0420 == 0 → success; walk 0x0201/0x0203 pairs and decode values

    Pitfall 4: 0x0420 return code is 4B BE uint32 (use struct.unpack('>I')).
    Pitfall 2: value bytes from 0x0203 are passed directly to codec.decode — let
    the codec handle type-specific length/encoding (UTF-16 code-unit math, BCD, etc.).

    ``dm_table_names`` maps DM table IDs to parameter names for tables the caller
    sent as input; the server returns those under tag 0x0335 keyed by ID rather than
    by name. Pass ``dm_table_ids(desc, params)`` for the same call, or such
    parameters are absent from the result.

    ``sent_params`` are the parameters the call sent. A table the caller sent that the
    server edited row by row (0x0331 … 0x0336) is rebuilt from the rows sent plus
    the edits, and one it did not touch is returned as it was sent — as the reference
    client does.
    """
    try:
        tags = _parse_tlv_stream(resp)
    except ValueError:
        # Not a TLV stream. raise_for_rfc_error already knows the shapes that are
        # not -- a gateway *ERR* record, a CPIC refusal in EBCDIC -- and reports
        # each as what it is. Asking it first turns "malformed TLV: tag 0x2a45
        # length 21074" (the ASCII of "*ERR" read as a tag and a length) into the
        # message the gateway actually sent. Only if it recognises nothing does
        # the parse failure stand.
        raise_for_rfc_error(resp)
        raise
    raise_for_rfc_error(resp, _tags=tags)

    # Every genuine invoke response carries the return code; only an exception
    # response omits it, and that is raised above. Its absence means the call did not
    # complete — most commonly the gateway aborted the conversation and replied with a
    # bare header (observed live: an 80-byte frame with no TLV body at all, after
    # which every further call on the connection fails with "Conversation NNN not
    # found"). Reporting that as an empty successful result hides a dead connection
    # and surfaces later as a confusing KeyError in caller code.
    rc_bytes = tags.get(_TAG_RETURN_CODE)
    if rc_bytes is None:
        # An empty payload is not a malformed one — there is nothing there to be
        # malformed. Some releases refuse a call by answering with the frame header
        # and no body at all (observed on 7.52, where the same refusal that kernel
        # 793 spells out as an EBCDIC CPIC error arrives as 80 bytes of header), so
        # say which of the two happened rather than blaming the parser.
        if not resp:
            raise CommunicationError(
                "the server answered with an empty frame: no response body at all, so "
                "neither a result nor an error was reported. The call did not run and "
                "the conversation is gone; this connection should be discarded."
            )
        raise CommunicationError(
            f"malformed RFC response: no return-code TLV 0x{_TAG_RETURN_CODE:04x} and no "
            f"exception tags in {len(resp)} byte(s) of response payload — the server "
            f"aborted the call; this connection should be discarded"
        )

    # --- Success path: extract 0x0201/0x0203 value pairs ---
    # Build a name→FieldDesc map for EXPORTING params (server → caller).
    # CHANGING params also appear in the response (same direction as EXPORTING at
    # response boundary).
    param_map: dict[str, FieldDesc] = {}
    for field in desc.parameters:
        if field.direction != RFC_IMPORT:  # EXPORT, CHANGING, TABLES all come back
            param_map[field.name.upper()] = field

    result: dict[str, object] = {}
    basxml: dict[str, bytes] = {}
    # Row counts the server declared per table (0x0302). The width is derived
    # from these and the buffer, because neither the descriptor nor 0x0302's own
    # row_size is right on both serialization paths — see codec._decode_table.
    row_counts: dict[str, int] = {}
    # Walk the ordered tag list to pick up 0x0201+0x0203 pairs
    for name, value in _extract_name_value_pairs(resp, dm_table_names, basxml, row_counts):
        name_upper = name.upper()
        match_field: FieldDesc | None = param_map.get(name_upper)
        if match_field is None:
            continue  # unknown param name — ignore (defensive)
        result[match_field.name] = decode(
            match_field.rfctype, value, match_field, row_counts.get(name)
        )

    if dm_table_names and sent_params is not None:
        for name, rows in _apply_table_deltas(resp, desc, dm_table_names, sent_params).items():
            if name in result:
                continue  # replaced as a whole under 0x0335
            tfield = param_map.get(name.upper())
            if tfield is None:
                continue
            result[tfield.name] = [
                r for row in rows for r in decode(tfield.rfctype, row, tfield, 1)
            ]

    # XML-encoded parameters carry text rather than a flat buffer, so they bypass the
    # binary codec. With a resolved layout the value is decoded by type, as the
    # binary path would decode it (xmlparam); without one only the text is known.
    for name, payload in basxml.items():
        match_field = param_map.get(name.upper())
        if match_field is None:
            continue
        if match_field.type_desc is not None and payload[:4] != _BASXML_BINARY_MAGIC:
            result[match_field.name] = decode_xml_parameter(match_field, payload)
        else:
            result[match_field.name] = decode_basxml_table(payload, match_field.name)

    # A connection that agreed on the column-wise serialization is answered that way.
    container = column_payload(_iter_tlv_records(resp))
    if container is not None:
        for name, block in decode_columns(container).params.items():
            cw_field = param_map.get(name)
            if cw_field is not None:
                result[cw_field.name] = block_value(cw_field, block)

    # A call made in basXML is answered in basXML: every parameter in one document.
    document = bxml_body(_iter_tlv_records(resp))
    if document is not None:
        for name, node in decode_bxml(document).items():
            bx_field = param_map.get(name)
            if bx_field is not None:
                result[bx_field.name] = decode_bxml_parameter(bx_field, node)

    return result


# --------------------------------------------------------------------------- #
# TLV parsing helpers
# --------------------------------------------------------------------------- #


def _iter_tlv_records(data: bytes) -> Iterator[tuple[int, bytes]]:
    """Yield the (tag, value) records of a TLV stream in order, up to the terminator."""
    pos, n = 0, len(data)
    while pos + 4 <= n:
        tag, length = struct.unpack_from(">HH", data, pos)
        pos += 4
        if tag == _TAG_TERMINATOR:
            return
        if length == 0xFFFF:
            if pos + 4 > n:
                raise ValueError(f"malformed TLV: tag 0x{tag:04x} truncated extended length")
            length = struct.unpack_from(">I", data, pos)[0]
            pos += 4
        if pos + length > n:
            raise ValueError(f"malformed TLV: tag 0x{tag:04x} length {length} exceeds payload")
        yield tag, data[pos : pos + length]
        pos += length
        if pos + 2 <= n and struct.unpack_from(">H", data, pos)[0] == tag:
            pos += 2


def _apply_table_deltas(
    resp: bytes, desc: FunctionDesc, dm_table_names: dict[int, str], sent_params: dict[str, Any]
) -> dict[str, list[bytes]]:
    """Rows of each table the call sent, with the server's row edits applied.

    See the 0x0331 … 0x0336 note at the top of this module. Returns a table only if its
    delta section was seen. An edit this module does not know raises ValueError rather
    than producing a table that silently differs from the server's.
    """
    fields = {f.name.upper(): f for f in desc.parameters}
    params_upper = {k.upper(): v for k, v in sent_params.items()}
    rows_by_dm: dict[int, list[bytes]] = {}
    for dm, name in dm_table_names.items():
        field = fields.get(name.upper())
        if field is None or field.type_desc is None:
            continue
        width = field.type_desc.uc_size if field.unicode_mode else field.type_desc.nuc_size
        raw = encode(_RFCTYPE_TABLE, params_upper.get(name.upper()) or [], field)
        rows_by_dm[dm] = [raw[i : i + width] for i in range(0, len(raw), width)]
    seen: set[int] = set()
    pending: tuple[int, int, int] | None = None
    for tag, value in _iter_tlv_records(resp):
        if tag == _TAG_DELTA_OPEN and len(value) == 4:
            seen.add(struct.unpack(">I", value)[0])
        elif tag in (_TAG_DELTA_ROW_OP, _TAG_DELTA_DELETE) and len(value) == 12:
            op, dm, row = struct.unpack(">III", value)
            rows = rows_by_dm.get(dm)
            if rows is None:
                raise ValueError(f"table delta for DM table id {dm}, which this call did not send")
            if tag == _TAG_DELTA_DELETE:
                if op != _DELTA_DELETE or not 1 <= row <= len(rows):
                    raise ValueError(f"table delta: delete op {op} row {row} of {len(rows)}")
                del rows[row - 1]
            else:
                pending = (op, dm, row)
        elif tag == _TAG_DELTA_ROW and pending is not None:
            op, dm, row = pending
            pending = None
            rows = rows_by_dm[dm]
            if op == _DELTA_APPEND and row == len(rows) + 1:
                rows.append(value)
            elif op == _DELTA_INSERT and 1 <= row <= len(rows) + 1:
                rows.insert(row - 1, value)
            elif op == _DELTA_MODIFY and 1 <= row <= len(rows):
                rows[row - 1] = value
            else:
                raise ValueError(f"table delta: op {op} at row {row} of {len(rows)} not understood")
    if pending is not None:
        raise ValueError("table delta: a row edit without its row (0x0334)")
    return {dm_table_names[dm]: rows_by_dm[dm] for dm in seen if dm in rows_by_dm}


def _parse_tlv_stream(data: bytes) -> dict[int, bytes]:
    """Parse TLV stream into {tag: value} dict (last value wins for repeated tags).

    Bounds-checks every record against the remaining buffer (T-04-RESP, mirrors
    session._parse_tlv pattern from session.py). Extended form (len=0xFFFF + 4B
    ext_len) and repeated-tag suffix (session._parse_tlv pattern) are both handled.

    Raises ValueError if any record's claimed length exceeds the buffer.
    """
    out: dict[int, bytes] = {}
    pos = 0
    n = len(data)
    while pos + 4 <= n:
        tag = struct.unpack_from(">H", data, pos)[0]
        length = struct.unpack_from(">H", data, pos + 2)[0]
        pos += 4
        if tag == _TAG_TERMINATOR:
            break
        if length == 0xFFFF:
            # Extended form: 4B BE ext_len follows
            if pos + 4 > n:
                raise ValueError(
                    f"malformed TLV: tag 0x{tag:04x} extended form but buffer "
                    f"too short for ext_len field (pos={pos}, remaining={n - pos})"
                )
            ext_len = struct.unpack_from(">I", data, pos)[0]
            pos += 4
            end = pos + ext_len
            if end > n:
                raise ValueError(
                    f"malformed TLV: tag 0x{tag:04x} extended length {ext_len} "
                    f"exceeds remaining payload ({n - pos} bytes)"
                )
            out[tag] = data[pos:end]
            pos = end
        else:
            end = pos + length
            if end > n:
                raise ValueError(
                    f"malformed TLV: tag 0x{tag:04x} length {length} "
                    f"exceeds remaining payload ({n - pos} bytes)"
                )
            out[tag] = data[pos:end]
            pos = end
        # Skip the optional repeated-tag close suffix (extended TLV pattern).
        if pos + 2 <= n and struct.unpack_from(">H", data, pos)[0] == tag:
            pos += 2
    return out


_BASXML_MAX_BYTES = 64 * 1024 * 1024  # refuse absurd payloads (T-04-RESP)
_BASXML_MAX_ITEMS = 1_000_000
_BASXML_ENTITIES = {
    "amp": "&",
    "lt": "<",
    "gt": ">",
    "quot": '"',
    "apos": "'",
}


# Longest digit run accepted in a character reference. Not a wire value: XML allows any
# number of leading zeros, and this only bounds the scan on input the peer controls.
_XML_REF_MAX_DIGITS = 32
_DEC_DIGITS = frozenset("0123456789")
_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")


def _xml_unescape(text: str) -> str:
    """Resolve the five predefined XML entities and numeric character references.

    What the server sends: ``& < > " '`` as decimal character references (``&#38;``,
    ``&#60;``, ``&#62;``, ``&#34;``, ``&#39;``) and every other character as itself, in
    UTF-8. Live capture, tests/golden/serialization/
    basxml_character_references.json.

    Everything else follows the XML 1.0 grammar rather than that one observation:

    * a reference is decided by its value, not by how many digits spell it, so
      ``&#x00000041;`` is ``A`` like ``&#x41;`` (the digit run is bounded, see
      ``_XML_REF_MAX_DIGITS``);
    * a value that is not a Unicode scalar value (a surrogate, or above U+10FFFF) is
      refused, never turned into a lone surrogate;
    * a bare ``&``, an unknown entity, an unterminated or malformed reference is
      refused: it is not well-formed XML, and passing it through as text would hand
      the caller something the server did not send.

    Deliberately hand-rolled rather than using an XML library: this payload arrives
    from the peer (trust boundary T-04-RESP), and the stdlib parsers accept DTDs and
    entity definitions, which brings entity-expansion exposure for no benefit here.
    The BASXML grammar in play is elements with text content and nothing else — no
    attributes, no namespaces, no processing instructions — so a bounded scanner
    covers it exactly and offers no such surface.

    Raises:
        ValueError: on any of the refused forms above.
    """
    if "&" not in text:
        return text
    out: list[str] = []
    i = 0
    n = len(text)
    # "&#x" + digits + ";" is the longest form; entity names are shorter.
    window = 3 + _XML_REF_MAX_DIGITS + 1
    while i < n:
        amp = text.find("&", i)
        if amp == -1:
            out.append(text[i:])
            break
        out.append(text[i:amp])
        end = text.find(";", amp + 1, amp + window)
        if end == -1:
            raise ValueError(
                f"malformed XML at offset {amp}: '&' that starts no entity or character "
                f"reference within {window} characters"
            )
        ref = text[amp + 1 : end]
        if ref.startswith("#x"):
            digits, base, allowed = ref[2:], 16, _HEX_DIGITS
        elif ref.startswith("#"):
            digits, base, allowed = ref[1:], 10, _DEC_DIGITS
        else:
            entity = _BASXML_ENTITIES.get(ref)
            if entity is None:
                raise ValueError(f"unknown XML entity &{ref}; at offset {amp}")
            out.append(entity)
            i = end + 1
            continue
        if not digits or not set(digits) <= allowed:
            raise ValueError(f"malformed XML character reference &{ref}; at offset {amp}")
        code = int(digits, base)
        if code > 0x10FFFF or 0xD800 <= code <= 0xDFFF:
            raise ValueError(
                f"XML character reference &{ref}; at offset {amp} is not a Unicode scalar value"
            )
        out.append(chr(code))
        i = end + 1
    return "".join(out)


def _basxml_elements(text: str, start: int, end: int) -> Iterator[tuple[str, int, int]]:
    """Yield (tag, inner_start, inner_end) for direct child elements between start/end."""
    pos = start
    while pos < end:
        open_lt = text.find("<", pos, end)
        if open_lt == -1:
            return
        open_gt = text.find(">", open_lt + 1, end)
        if open_gt == -1:
            return
        tag = text[open_lt + 1 : open_gt]
        if tag.startswith("/") or tag.startswith("?") or tag.startswith("!"):
            pos = open_gt + 1
            continue
        if tag.endswith("/"):  # self-closing: empty value
            yield tag[:-1].strip(), open_gt + 1, open_gt + 1
            pos = open_gt + 1
            continue
        closing = f"</{tag}>"
        close_at = text.find(closing, open_gt + 1, end)
        if close_at == -1:
            return
        yield tag, open_gt + 1, close_at
        pos = close_at + len(closing)


def decode_basxml_table(payload: bytes, table_name: str = "") -> list[dict[str, str]]:
    """Decode a BASXML table body into row dicts.

    Wire form, confirmed live (kernel 793, RFC_READ_TABLE with
    USE_ET_DATA_4_RETURN='X', contributed via issue #29)::

        <ET_DATA><item><LINE>VAL1|VAL2|VAL3</LINE></item></ET_DATA>

    The payload is UTF-8, not the UTF-16LE every other string-bearing tag uses (a
    German umlaut arrives as ``c3 a4``; basxml_character_references.json), and
    arrives split across 0x3c05 records that must be joined before parsing.

    Each ``<item>`` becomes one row and each element inside it a key. The observed
    form carries the whole delimited row in a single ``<LINE>`` element, but the
    documented form puts one element per field, so both are handled by the same walk:
    whatever elements an item contains become that row's keys.

    Multi-row is confirmed, not inferred: a ten-row T100 read arrived as ten
    ``<item>`` elements split across two 0x3c05 fragments of 9 and 773 bytes — the
    first holding only the opening tag. Fragment boundaries fall wherever the server
    chooses and not on item boundaries, which is why the fragments are joined before
    parsing rather than parsed one at a time.

    One difference from the binary encoding worth knowing: the XML form does NOT
    blank-pad fields to their DDIC width. The same query returns ``ARBGB`` as
    ``'FL'`` here and as ``'FL'`` plus eighteen spaces through ``DATA``. Row content
    is otherwise identical field for field.

    Values are returned as text. No type conversion is applied, because the element
    carries no type information and the row is delimited exactly as the caller's
    DELIMITER specified; splitting or converting it is the caller's decision, as it
    is for ``DATA``.
    """
    if payload[:4] == _BASXML_BINARY_MAGIC:
        raise NotImplementedError(
            f"table {table_name!r} arrived as a binary basXML document (BXML magic) "
            f"inside a 0x3c05 record, where no capture has shown one; binary basXML "
            f"is read from records 0x4000 .. 0x4004. Decoding it as text would "
            f"produce nonsense."
        )
    if len(payload) > _BASXML_MAX_BYTES:
        raise ValueError(
            f"BASXML payload for table {table_name!r} is {len(payload)} bytes, "
            f"over the {_BASXML_MAX_BYTES} byte cap"
        )
    try:
        text = payload.decode("utf-8")
    except UnicodeDecodeError as exc:
        # Strict: a replacement character would deliver text the server did not send.
        raise ValueError(
            f"BASXML payload for table {table_name!r} is not valid UTF-8 at byte {exc.start}"
        ) from None

    # Skip any XML declaration, DTD or comment before the root element. No server has
    # been observed sending one, but skipping them keeps the structure walk
    # predictable on unexpected input instead of treating the prologue as data.
    scan = 0
    while scan < len(text):
        nxt = text.find("<", scan)
        if nxt == -1 or text[nxt + 1 : nxt + 2] not in ("?", "!"):
            break
        depth, i = 0, nxt
        while i < len(text):
            if text[i] == "<":
                depth += 1
            elif text[i] == ">":
                depth -= 1
                if depth == 0:
                    break
            i += 1
        scan = i + 1
    text = text[scan:] if scan else text

    # Enter the outer <TABLE> wrapper if present; tolerate its absence.
    body_start, body_end = 0, len(text)
    first_gt = text.find(">")
    if text[:1] == "<" and first_gt != -1:
        wrapper = text[1:first_gt]
        closing = f"</{wrapper}>"
        close_at = text.rfind(closing)
        if close_at != -1:
            body_start, body_end = first_gt + 1, close_at

    rows: list[dict[str, str]] = []
    for tag, inner_start, inner_end in _basxml_elements(text, body_start, body_end):
        if len(rows) >= _BASXML_MAX_ITEMS:
            raise ValueError(f"BASXML table {table_name!r} exceeds the {_BASXML_MAX_ITEMS} row cap")
        row: dict[str, str] = {}
        for name, vs, ve in _basxml_elements(text, inner_start, inner_end):
            row[name] = _xml_unescape(text[vs:ve])
        if not row:
            # An item with no child elements: keep its text under the item tag so
            # the row is not silently lost.
            row = {tag: _xml_unescape(text[inner_start:inner_end])}
        rows.append(row)
    return rows


def decompress_table_stream(chunks: list[bytes], param_name: str = "") -> bytes:
    """Decompress the SAPCOMPRESS stream carried by a table's 0x0305 records.

    The records are FRAGMENTS OF ONE STREAM, not independently compressed blocks:
    they must be concatenated before anything can be decompressed. The joined
    payload then begins with an 8-byte wrapper — [4B unidentified][4B BE length of
    the compressed stream] — followed by the SAPCOMPRESS stream itself, whose own
    8-byte header is [4B LE uncompressed length][algo byte][2B magic 1f 9d][config].

    Confirmed live (kernel 793) from the RFC_GET_FUNCTION_INTERFACE response for
    BAPI_USER_GET_DETAIL: eight 0x0305 records of 250 bytes join into 2000 bytes;
    the wrapper reports a 1921-byte compressed stream starting at offset 8; the
    SAPCOMPRESS header there declares 17776 uncompressed bytes, matching the 0x0302
    record exactly (row_size 404 x row_count 44), and LZH decompression yields
    precisely that.

    The wrapper is located by the magic rather than assumed, so a stream that
    arrives without one still decodes.
    """
    blob = b"".join(chunks)
    if len(blob) < _SAPCOMPRESS_HDR:
        raise ValueError(
            f"SAPCOMPRESS payload for TABLE param {param_name!r} is too short: {len(blob)} byte(s)"
        )
    if blob[_LZ_WRAPPER + 5 : _LZ_WRAPPER + 7] == _SAPCOMPRESS_MAGIC:
        stream = blob[_LZ_WRAPPER:]
    elif blob[5:7] == _SAPCOMPRESS_MAGIC:
        stream = blob
    else:
        raise ValueError(
            f"SAPCOMPRESS header not found for TABLE param {param_name!r}: "
            f"no 1f9d magic at offset 5 or {_LZ_WRAPPER + 5}"
        )
    uncomp_len = struct.unpack_from("<I", stream, 0)[0]
    try:
        return sapcompress_decompress(stream, uncomp_len)
    except DecompressError as exc:
        raise ValueError(
            f"SAPCOMPRESS decompression failed for TABLE param {param_name!r}: {exc}"
        ) from exc


def _basxml_open_tag(chunk: bytes) -> str | None:
    """Return the table name if this chunk opens a BASXML document, else None."""
    if not chunk.startswith(_BASXML_OPEN):
        return None
    text = chunk.decode("ascii", "replace")
    close = text.find(">")
    if close == -1:
        return None
    name = text[1:close]
    return None if name.startswith("/") or not name else name


def _expand_compressed_row(value: bytes, row_size: int, table: str) -> bytes:
    """A 0x0304 row at its full width: the rest filled with its last byte, repeated.

    A sender cuts a row after the last byte that differs from what follows, so a row
    ending in a run of one byte value goes out short; the receiver restores the run
    from the row width 0x0302 declares. A row already at full width is unchanged.
    ABAP sends ARFC_DEST_SHIP's STATE rows this way: 955 of 972 bytes, the last 17
    zeros (tests/golden/trfc/trfc_inbound.json).
    """
    if len(value) >= row_size:
        return value
    if not value:
        raise ValueError(f"TABLE {table!r}: an empty compressed row (0x0304)")
    return value + value[-1:] * (row_size - len(value))


def _extract_name_value_pairs(
    data: bytes,
    dm_table_names: dict[int, str] | None = None,
    basxml_out: dict[str, bytes] | None = None,
    row_counts_out: dict[str, int] | None = None,
) -> list[tuple[str, bytes]]:
    """Walk TLV stream and return ordered (name_str, value_bytes) pairs.

    Handles both scalar params and TABLE params:

    Scalar: 0x0201(name) → 0x0203(value)

    TABLE (live captures, see the tag table near the top of this module):
      0x0301(name)  ← combined name+begin; value is param name UTF-16LE
      0x0302(info)  ← 8B [BE row_size][BE row_count]; the COUNT is reported via
                      row_counts_out, and the width is measured from the buffer
      {0x0303|0x0304|0x0305}* rows  ← uncompressed or SAPCOMPRESS compressed
      0x0306(end)   ← yields (name, concatenated_row_bytes) pair

    A table the CLIENT supplied as input comes back under a second tag pair,
    0x0335 … 0x0336, and is identified by the DM table ID the client assigned it in
    0x0330 rather than by name — the 0x0335 value is three BE uint32
    [opcode=10, dm_table_id, row_count].  ``dm_table_names`` maps those IDs back to
    parameter names; build it with ``dm_table_ids(desc, params)`` for the same call.
    Without it such tables cannot be identified and their rows are skipped.

    Observed live (kernel 793): RFC_READ_TABLE called with FIELDS populated returns
    DATA and OPTIONS under 0x0301 with their names, and FIELDS — the table we sent —
    under 0x0335 with dm_table_id 1.

    For TABLE params the yielded value is concatenated flat row bytes
    (uncompressed; 0x0304/0x0305 chunks decompressed on the fly).
    Bounds-checks every record (T-04-RESP).
    """
    pairs: list[tuple[str, bytes]] = []
    pos = 0
    n = len(data)
    current_name: str | None = None
    in_table: bool = False
    table_rows: bytearray = bytearray()
    table_lz: list[bytes] = []  # 0x0305 fragments of one compressed stream
    row_size = 0  # the current table's declared row width (0x0302)
    basxml_chunks: dict[str, list[bytes]] = {}  # table name -> 0x3c05 fragments
    basxml_current: str | None = None  # None outside a block, _BASXML_PENDING inside
    # one whose name is not yet known

    def _payload() -> bytes:
        """Row bytes for the table just finished, decompressing 0x0305 if used."""
        if table_lz:
            return decompress_table_stream(table_lz, current_name or "")
        return bytes(table_rows)

    while pos + 4 <= n:
        tag = struct.unpack_from(">H", data, pos)[0]
        length = struct.unpack_from(">H", data, pos + 2)[0]
        pos += 4
        if tag == _TAG_TERMINATOR:
            break
        if length == 0xFFFF:
            if pos + 4 > n:
                raise ValueError(f"malformed TLV: tag 0x{tag:04x} extended form truncated")
            ext_len = struct.unpack_from(">I", data, pos)[0]
            pos += 4
            end = pos + ext_len
            if end > n:
                raise ValueError(
                    f"malformed TLV: tag 0x{tag:04x} extended length {ext_len} "
                    f"exceeds remaining payload ({n - pos} bytes)"
                )
            value = data[pos:end]
            pos = end
        else:
            end = pos + length
            if end > n:
                raise ValueError(
                    f"malformed TLV: tag 0x{tag:04x} length {length} "
                    f"exceeds remaining payload ({n - pos} bytes)"
                )
            value = data[pos:end]
            pos = end
        # Skip close tag
        if pos + 2 <= n and struct.unpack_from(">H", data, pos)[0] == tag:
            pos += 2

        # --- Scalar param tags ---
        if tag == _TAG_PARAM_NAME:  # 0x0201
            # Finalize any in-progress table that was missing its 0x0306 end tag
            if in_table and current_name is not None:
                pairs.append((current_name, _payload()))
                in_table = False
                table_rows = bytearray()
                table_lz = []
            table_lz = []
            current_name = _decode_utf16le(value)
        elif tag == _TAG_PARAM_VALUE and current_name is not None and not in_table:  # 0x0203
            pairs.append((current_name, value))
            current_name = None

        # --- Table name+begin tag ---
        # 0x0301 carries the param name UTF-16LE as its value (live captures with TABLE
        # parameters, e.g. golden fixture framing/rfc_read_table_delta_response.json).
        # Also accept legacy format where a preceding 0x0201 set the
        # name and 0x0301 is empty (begin marker only) — tolerates older captures.
        elif tag == _TAG_TABLE_NAME:  # 0x0301
            if in_table and current_name is not None:
                pairs.append((current_name, _payload()))
            if value:  # new format: name in 0x0301 value
                current_name = _decode_utf16le(value)
            # else: legacy format — name already set by preceding 0x0201; keep it
            in_table = True
            table_rows = bytearray()
            table_lz = []
            row_size = 0

        # --- BASXML-encoded table ---
        # An empty 0x3c02 brackets the block on both sides; the fragments between are
        # one XML document split at arbitrary points, so only the FIRST fragment names
        # the table. A later fragment may well start with '<item>', which is why the
        # name is taken once on entry rather than re-derived per chunk.
        elif tag == _TAG_BASXML_MARKER:
            basxml_current = None if basxml_current is not None else _BASXML_PENDING
        elif tag == _TAG_BASXML_DATA and basxml_current is not None:
            if basxml_current is _BASXML_PENDING:
                basxml_current = _basxml_open_tag(value) or _BASXML_PENDING
                if basxml_current is _BASXML_PENDING:
                    # Not plain-text XML. Say so rather than dropping the parameter
                    # without a word.
                    _logger.warning(
                        "an XML-encoded table could not be identified (payload starts "
                        "%r); binary basXML travels in records 0x4000 .. 0x4004, not "
                        "here. The parameter is omitted from the result.",
                        bytes(value[:8]),
                    )
                    continue
                basxml_chunks.setdefault(basxml_current, [])
            basxml_chunks[basxml_current].append(value)

        # --- Table data tags ---
        elif tag == _TAG_TABLE_INFO and in_table:  # 0x0302
            # The row COUNT is what is worth carrying out of here; the size beside it
            # reports the padded DDIC width on both serialization paths, so it is
            # wrong whenever the server packed the rows instead. The width is then
            # measured from the buffer -- see codec._decode_table. The size is used
            # only to restore 0x0304 rows to full width (_expand_compressed_row).
            if len(value) >= 4:
                row_size = struct.unpack_from(">I", value, 0)[0]
            if row_counts_out is not None and current_name is not None and len(value) >= 8:
                _declared_size, declared_count = struct.unpack_from(">II", value, 0)
                if declared_count > 0:
                    row_counts_out[current_name] = declared_count
        elif tag == _TAG_TABLE_CONTENT and in_table:  # 0x0303: one row as it is
            table_rows.extend(value)
        elif tag == _TAG_TABLE_CONTENT_ALT and in_table:  # 0x0304: one compressed row
            table_rows.extend(_expand_compressed_row(value, row_size, current_name or ""))
        elif tag == _TAG_TABLE_CONTENT_LZ and in_table:  # 0x0305
            # One record is a fragment, never a self-contained block — collect and
            # decompress once the table ends (see decompress_table_stream).
            table_lz.append(value)
        elif tag == _TAG_TABLE_DELTA:  # 0x0335 — table identified by DM id
            if in_table and current_name is not None:
                pairs.append((current_name, _payload()))
            current_name = None
            table_rows = bytearray()
            table_lz = []
            in_table = False
            if len(value) >= 12:
                opcode, dm_id, _rows = struct.unpack_from(">III", value, 0)
                if opcode != _DELTA_OPCODE:
                    # 10 is the only value ever observed here, and the two uint32
                    # after it are read as [dm_table_id, row_count] on that basis.
                    # A different opcode may mean a different layout, and reading
                    # the id from the wrong place attaches rows to the wrong
                    # parameter -- wrong data under a valid-looking name. Warn
                    # rather than raise: the reading may still hold, and refusing
                    # a frame on one unobserved byte would be its own guess.
                    _logger.warning(
                        "table delta record 0x0335 has opcode %d, not the %d seen in "
                        "every capture; the DM table id and row count are read on the "
                        "assumption that the layout is unchanged",
                        opcode,
                        _DELTA_OPCODE,
                    )
                name = (dm_table_names or {}).get(dm_id)
                if name is not None:
                    current_name = name
                    in_table = True
            # An unknown DM id means we cannot say which parameter this belongs to;
            # its rows are skipped rather than attached to the wrong name.
        elif (  # 0x0306 / 0x0336
            tag in (_TAG_TABLE_END, _TAG_TABLE_DELTA_END) and in_table and current_name is not None
        ):
            pairs.append((current_name, _payload()))
            current_name = None
            in_table = False
            table_rows = bytearray()
            table_lz = []

    # Finalize any unterminated table at end of stream
    if in_table and current_name is not None:
        pairs.append((current_name, _payload()))

    # BASXML tables are reported separately: their payload is XML text, not the flat
    # row buffer the binary encoding produces, so the caller must decode it with
    # decode_basxml_table rather than the codec.
    if basxml_out is not None:
        for name, chunks in basxml_chunks.items():
            basxml_out[name] = b"".join(chunks)

    return pairs


def _decode_utf16le(value: bytes | None) -> str:
    """Decode UTF-16LE bytes to str, stripping trailing NUL/space padding."""
    if not value:
        return ""
    if len(value) % 2 == 0:
        try:
            return value.decode("utf-16-le").rstrip("\x00 ")
        except Exception:
            pass
    return value.decode("ascii", errors="replace").rstrip("\x00 ")


# Response timing record. 8 bytes, little-endian IEEE-754 double, carrying the
# server-side duration of the call being answered, in microseconds -- per call,
# not cumulative.
#
# Bytes: golden fixtures rfcping_response.bin / stfc_connection_response.bin.
# Meaning: behavioural probe against A4H kernel 793. RFC_PING_AND_WAIT sleeps a
# known interval and returns a constant-size reply, which separates duration from
# response size -- the pair the earlier rows-read probe could not tell apart.
# Across 0/1/3-second sleeps the reply held at 236 bytes while the value tracked
# the sleep to 0.1% read as microseconds, and every reading was bracketed by the
# sleep below it and the wall clock above. See docs/protocol/framing.md.
_TAG_SERVER_DURATION = 0x0667


def _duration_unit(kernel_rel: str | None) -> float:
    """Units of 0x0667 per second: 1e3 for a partner kernel release below 7, else 1e6."""
    first = (kernel_rel or "").strip()[:1]
    return 1_000.0 if first.isdigit() and first < "7" else 1_000_000.0


def extract_server_duration(tlv: bytes, kernel_rel: str | None = None) -> float | None:
    """Server-side duration of the answered call, in **seconds**, or None.

    The value is in microseconds, and in milliseconds when the partner's kernel
    release (``kernel_rel``, from the logon reply's 0x0013) begins with a digit below
    7. Without a release, microseconds.

    ``None`` means the tag was not in this response, and it means exactly that.
    No release rule has been established that requires the field, so absence is
    unknown rather than zero -- reporting a missing measurement as 0.0 would put a
    fabricated number into a metrics series, where it reads as an impossibly fast
    call rather than as no data.

    Walks the same wire dialect as every other reader here: extended lengths for
    payloads >= 0xFFFF, and a repeated close tag after each record. Never raises:
    a malformed tail yields whatever was found before it, because the caller is
    recording a metric and must not turn a timing detail into a call failure.
    """
    pos, n = 0, len(tlv)
    found: float | None = None
    while pos + 4 <= n:
        tag, length = struct.unpack_from(">HH", tlv, pos)
        pos += 4
        if tag == _TAG_TERMINATOR:
            break
        if length == 0xFFFF:
            if pos + 4 > n:
                break
            length = struct.unpack_from(">I", tlv, pos)[0]
            pos += 4
        if pos + length > n:
            break
        if tag == _TAG_SERVER_DURATION and length == 8:
            # Seconds in the public surface, to match CallStats.duration_s so the
            # two are directly comparable.
            found = struct.unpack_from("<d", tlv, pos)[0] / _duration_unit(kernel_rel)
        pos += length
        if pos + 2 <= n and struct.unpack_from(">H", tlv, pos)[0] == tag:
            pos += 2
    return found


# Multi-frame responses. A reply larger than the gateway's frame size arrives as
# several NI frames whose TLV bodies concatenate directly, with no per-frame
# trailer and no re-framing: the second frame simply carries the remaining bytes
# of the record the first one was cut inside.
#
# Confirmed live on A4H kernel 793, RFC_READ_TABLE on DD03L with ROWCOUNT=2000.
# The reply arrived as a 28080-byte frame (type 0x06cb) that stopped 197 bytes
# short of a 250-byte 0x0305 record, followed by a 25593-byte frame (type 0x0609)
# whose body is not a TLV stream at all -- it begins mid-record. Joining the two
# bodies gives 53513 bytes that walk cleanly to the 0xFFFF terminator with 2
# bytes trailing.
#
# The termination rule. Two header fields do track continuation, and neither can
# drive the loop.
#
# Bytes 17-20 (BE int32) read -1 on a frame that continues and 500 on the one
# that ends the response; bytes 60-63 (BE uint32) read 0 and 1. That is now
# confirmed rather than inferred: a 591337-byte reply on A4H kernel 793 arrived
# as 22 frames, and all twenty-one continuing frames read -1/0 while the last
# read 500/1. The gateway chunks at exactly 28000 payload bytes per frame, which
# is why a DD03L read tipped over into multiple frames at around 2000 rows.
#
# They still cannot be the loop condition, because the same values appear on
# signon_incomplete_752_response.bin and cpic_logon_error_response.bin -- both
# complete terminal replies with nothing following them. Whatever the field
# means, it is broader than "another frame follows"; a reader keyed on it would
# wait forever on a refused logon. So the stream's own 0xFFFF terminator drives
# reassembly, which is confirmed structure and answers exactly the question being
# asked.
#
# The confirmed direction is the useful one: a frame that reports itself final
# while the stream is still short is a real inconsistency, and reading on would
# consume the next call's reply. connection._frame_reports_itself_final uses it
# as that check and nothing else.
#
# Bytes 56-59 (BE uint32) are this frame's own payload length, exact on all 16
# frames checked -- 9 independently captured golden fixtures plus the 7 probe
# frames. Not needed for reassembly, since the NI prefix already gives it, but it
# is a free cross-check that the 80-byte header split is right.
_TLV_COMPLETE = "complete"
_TLV_TRUNCATED = "truncated"
_TLV_NOT_TLV = "not_tlv"


def tlv_stream_status(tlv: bytes) -> str:
    """Classify a TLV buffer: complete, truncated mid-record, or not TLV at all.

    The three-way split matters because only the middle case may read another
    frame. Treating "not TLV" as "truncated" would make the reader wait on a
    reply that has already arrived in full:

    - ``complete``  -- the walk reached the 0xFFFF terminator.
    - ``truncated`` -- at least one record parsed and then a record's length ran
      past the end of the buffer. This is the multi-frame case: the parser was
      still in sync when the data stopped.
    - ``not_tlv``   -- nothing parsed, or the buffer ended without a terminator
      and without overrunning. A CPIC-layer refusal lands here: its body is
      EBCDIC, so the very first record claims a 50629-byte length inside a
      97-byte frame, overrunning on record zero rather than after any.
    """
    pos, n = 0, len(tlv)
    records = 0
    while pos + 4 <= n:
        tag, length = struct.unpack_from(">HH", tlv, pos)
        pos += 4
        if tag == _TAG_TERMINATOR:
            # The terminator is six bytes, FF FF 00 00 FF FF, in every captured
            # stream (57 of them under tests/golden). A frame boundary can fall
            # before its closing FF FF; calling the stream complete then would
            # leave those two bytes in the socket for the next call to misread
            # (found by the split property in tests/test_multiframe_split_property.py,
            # #114). So it is complete only once the closing tag has arrived too.
            if pos + 2 > n:
                return _TLV_TRUNCATED if records else _TLV_NOT_TLV
            return _TLV_COMPLETE
        if length == 0xFFFF:
            if pos + 4 > n:
                return _TLV_TRUNCATED if records else _TLV_NOT_TLV
            length = struct.unpack_from(">I", tlv, pos)[0]
            pos += 4
        if pos + length > n:
            return _TLV_TRUNCATED if records else _TLV_NOT_TLV
        pos += length
        records += 1
        if pos + 2 <= n and struct.unpack_from(">H", tlv, pos)[0] == tag:
            pos += 2
    # Fell off the end without a terminator. If at least one record parsed
    # cleanly and the buffer ended exactly on a record boundary, the parser was
    # still in sync when the data stopped -- this is a continuation frame whose
    # GW chunk happened to end on a record boundary (a compressed TABLE's 0x0305
    # records are fixed-width, so a 28000-byte chunk can land exactly between
    # two of them). That is the multi-frame case and must read on, same as a
    # mid-record split. Only a buffer that parsed NOTHING is genuinely not TLV
    # (a CPIC refusal overruns on record zero). Issue #44.
    return _TLV_TRUNCATED if records else _TLV_NOT_TLV
