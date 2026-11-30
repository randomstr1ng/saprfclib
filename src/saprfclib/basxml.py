# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

"""Binary basXML: a call's parameters as one tokenised asXML document -- sans-I/O.

A function module whose interface is marked for basXML (``REMOTE_BASXML_SUPPORTED``
in its RFC_GET_FUNCTION_INTERFACE reply) can be called with all its parameters --
scalars, structures, tables and TABLES parameters alike -- in one document instead of
the 0x0201/0x0203 and 0x0301.. records. The reference client does this on its own
for such a module, and ABAP does it when it calls one through a destination with
basXML switched on (live captures, 2026-11-30, ABAP Platform 2025, kernel 916;
tests/golden/serialization/basxml.json). The answer comes back the same way.

The document travels in its own records, after the call's other records::

    0x4000  2 bytes: 01, then 01 if the body is deflated, 00 if not
    0x4001  the body, plain, in pieces of up to 16384 bytes       (or)
    0x4002  the body, raw DEFLATE (RFC 1951), in pieces of up to 16384 bytes
    0x4004  empty: the end

ABAP sends the body plain when it calls out and deflates what it answers a client; the
reference client and server deflate. Either is read in both directions: saprfclib sends it
plain, and ABAP took that as a client's request and as a server's reply.

The body is the asXML tree ``<asx:abap version="1.0"><asx:values>...`` written as
tokens. Every count and index is a variable-length integer coded like UTF-8 before
RFC 3629 (one to six bytes, 31 bits). Names are defined once and then referred to by
index; the index table starts with two empty entries::

    BXML                    magic
    ? <n> key <n> value     a declaration: VER 0.7, then ENC utf-8
    + <n> text              define the next name (UTF-8)
    : <prefix> <uri>        declare a namespace (indexes of two names)
    * <ns>                  bring a namespace into scope
    < <name> <ns>           open an element
    [ <name>                open an element, no namespace
    @ <name> <ns>           an attribute name, followed by
    A <n> text              its value
    T <n> text              text (UTF-8, unescaped); a T straight after a T continues it
    B <n> bytes             a binary value
    >                       close the innermost element

Every parameter is an element under ``values``, named as in the interface; a
parameter element carries namespace 1 (none). A table carries its row count in an
attribute ``lines`` in the hint namespace, and one element per row: ``item`` from
the reference client and server, the line type's name from ABAP for a TABLES
parameter (``<BAPIRET2>``). Value forms:

=========== ======================================================================
CHAR        T, the text without trailing blanks
STRING      T, the text
NUMC        T, all digits
DATS / TIMS T, ``YYYY-MM-DD`` / ``HH:MM:SS``
DEC         T, with the field's decimals (``-12.50``)
DECFLOAT    T, plain decimal (``12.50``, ``-0.001``)
FLTP        T (``1.5`` from the reference client, ``0`` from ABAP)
INT1..INT8  T, decimal
RAW         B, the field's bytes, zero-filled to its width
XSTRING     B, the bytes
UTCLONG     T, ``YYYY-MM-DDTHH:MM:SS.fffffffZ``
=========== ======================================================================

An element without a value token is the initial value: ABAP writes an initial CHAR,
RAW, XSTRING and UTCLONG that way. The reference client writes an initial UTCLONG
as ``0000-00-00T00:00:00.0000000Z``, which ABAP refuses (RUNT_INTERNAL_ERROR, live
2026-11-30), so saprfclib writes ABAP's form.

Object references (a ``heap`` section, ``href`` attributes) are not supported and
are refused.
"""

from __future__ import annotations

import zlib
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from dataclasses import field as dc_field
from decimal import Decimal
from typing import Any

from .codec import (
    RFCTYPE_BCD,
    RFCTYPE_BYTE,
    RFCTYPE_CHAR,
    RFCTYPE_STRING,
    RFCTYPE_STRUCTURE,
    RFCTYPE_TABLE,
    RFCTYPE_UTCLONG,
    RFCTYPE_XSTRING,
    _default_field_value,
    decode,
    encode,
)
from .types import FieldDesc, TypeDesc
from .xmlparam import (
    _DDIC_NAME_RE,
    _MAX_DEPTH,
    _MAX_ITEMS,
    _MAX_XML_BYTES,
    _ddic_name,
    _initial,
    _is_elementary,
    _require_layout,
    _scalar_text,
    _scalar_value,
    _xml_name,
)

__all__ = [
    "TAG_BXML_DEFLATED",
    "TAG_BXML_END",
    "TAG_BXML_HEADER",
    "TAG_BXML_PLAIN",
    "BxmlNode",
    "bxml_body",
    "bxml_records",
    "decode_bxml",
    "decode_bxml_parameter",
    "encode_bxml",
]

TAG_BXML_HEADER = 0x4000
TAG_BXML_PLAIN = 0x4001
TAG_BXML_DEFLATED = 0x4002
TAG_BXML_END = 0x4004
_BXML_TAGS = frozenset({TAG_BXML_HEADER, TAG_BXML_PLAIN, TAG_BXML_DEFLATED, TAG_BXML_END})

# 0x4000's first byte, in every capture.
_FORMAT_VERSION = 1
# The size of every 0x4001 / 0x4002 piece but the last.
_PIECE_BYTES = 16384

_MAGIC = b"BXML"

# The start every document shares, ABAP's included, up to and including the opening
# of <asx:values> (every document in basxml.json, byte for byte): the two
# declarations, the asx namespace, <asx:abap version="1.0">, the hint namespace
# brought into scope, <asx:values>.
_HEADER = (
    b"BXML?\x03VER\x030.7?\x03ENC\x05utf-8"
    b"+\x03asx+\x1ahttp://www.sap.com/abapxml:\x02\x03"
    b"+\x04abap<\x04\x02"
    b"+\x07version@\x05\x01A\x031.0"
    b"+\x07asxhint+\x1fhttp://www.sap.com/abapxml/hint:\x06\x07*\x03"
    b"+\x06values<\x08\x02"
)
# The names _HEADER defines, by index; the table starts with two empty entries.
_HEADER_NAMES = ("", "", "asx", "http://www.sap.com/abapxml", "abap", "version", "asxhint",
                 "http://www.sap.com/abapxml/hint", "values")  # fmt: skip
_NS_NONE = 1  # the namespace of every parameter, row and component element
_NS_HINT = 3  # the namespace of the lines attribute
_ROW = "item"
_LINES = "lines"


# --------------------------------------------------------------------------- #
# Integers
# --------------------------------------------------------------------------- #


def _write_int(value: int) -> bytes:
    """The variable-length form of ``value`` (0 <= value < 2**31)."""
    if not 0 <= value < 1 << 31:
        raise ValueError(f"{value} does not fit a basXML integer")
    if value < 0x80:
        return bytes((value,))
    for n, lead in ((2, 0xC0), (3, 0xE0), (4, 0xF0), (5, 0xF8), (6, 0xFC)):
        if value < 1 << (5 * n + 1):
            tail = [0x80 | (value >> (6 * k)) & 0x3F for k in range(n - 2, -1, -1)]
            return bytes((lead | value >> (6 * (n - 1)), *tail))
    raise AssertionError("unreachable")  # pragma: no cover


def _read_int(buf: bytes, pos: int) -> tuple[int, int]:
    if pos >= len(buf):
        raise ValueError(f"basXML document ends inside an integer at byte {pos}")
    first = buf[pos]
    if first < 0x80:
        return first, pos + 1
    for n, mask, lead in ((2, 0xE0, 0xC0), (3, 0xF0, 0xE0), (4, 0xF8, 0xF0), (5, 0xFC, 0xF8),
                          (6, 0xFE, 0xFC)):  # fmt: skip
        if first & mask == lead:
            if pos + n > len(buf):
                raise ValueError(f"basXML document ends inside an integer at byte {pos}")
            value = first & (0x7F >> n)
            for byte in buf[pos + 1 : pos + n]:
                if byte & 0xC0 != 0x80:
                    raise ValueError(f"malformed basXML integer at byte {pos}")
                value = value << 6 | byte & 0x3F
            return value, pos + n
    raise ValueError(f"malformed basXML integer at byte {pos}")


# --------------------------------------------------------------------------- #
# Records
# --------------------------------------------------------------------------- #


def bxml_records(body: bytes, *, deflate: bool = False) -> list[bytes]:
    """The 0x4000 .. 0x4004 records that carry ``body``."""
    from .invoke import tlv_record

    if deflate:
        packer = zlib.compressobj(zlib.Z_DEFAULT_COMPRESSION, zlib.DEFLATED, -15)
        data, tag = packer.compress(body) + packer.flush(), TAG_BXML_DEFLATED
    else:
        data, tag = body, TAG_BXML_PLAIN
    records = [tlv_record(TAG_BXML_HEADER, bytes((_FORMAT_VERSION, int(deflate))))]
    records += [
        tlv_record(tag, data[i : i + _PIECE_BYTES]) for i in range(0, len(data), _PIECE_BYTES)
    ]
    records.append(tlv_record(TAG_BXML_END))
    return records


def bxml_body(records: Iterable[tuple[int, bytes]]) -> bytes | None:
    """The document a call's records carry, or ``None`` when they carry none."""
    header: bytes | None = None
    pieces: list[tuple[int, bytes]] = []
    ended = False
    for tag, value in records:
        if tag not in _BXML_TAGS:
            continue
        if tag == TAG_BXML_HEADER:
            if header is not None:
                raise ValueError("basXML: two 0x4000 headers in one call")
            header = value
        elif header is None or ended:
            raise ValueError(f"basXML: record 0x{tag:04x} outside a 0x4000 .. 0x4004 block")
        elif tag == TAG_BXML_END:
            ended = True
        else:
            pieces.append((tag, value))
    if header is None:
        return None
    if not ended:
        raise ValueError("basXML: the document has no 0x4004 end record")
    if len(header) != 2 or header[0] != _FORMAT_VERSION or header[1] > 1:
        raise NotImplementedError(
            f"basXML: header {header.hex()} is not the 01 00 / 01 01 every capture carries"
        )
    deflated = header[1] == 1
    want = TAG_BXML_DEFLATED if deflated else TAG_BXML_PLAIN
    if any(tag != want for tag, _ in pieces):
        raise ValueError(f"basXML: header announces 0x{want:04x} pieces, others arrived")
    data = b"".join(value for _, value in pieces)
    if not deflated:
        body = data
    else:
        unpacker = zlib.decompressobj(-15)
        try:
            body = unpacker.decompress(data, _MAX_XML_BYTES + 1)
        except zlib.error as exc:
            raise ValueError(f"basXML: the deflated document is corrupt ({exc})") from None
        if not unpacker.eof:
            raise ValueError("basXML: the deflated document is cut short or over the size cap")
    if len(body) > _MAX_XML_BYTES:
        raise ValueError(f"basXML: document of {len(body)} bytes is over the cap")
    return body


# --------------------------------------------------------------------------- #
# Decoding
# --------------------------------------------------------------------------- #


@dataclass(slots=True)
class BxmlNode:
    """One element of a decoded document: its value token, if any, or its children."""

    name: str
    children: list[BxmlNode] = dc_field(default_factory=list)
    text: str | None = None
    data: bytes | None = None
    lines: int | None = None


def decode_bxml(body: bytes) -> dict[str, BxmlNode]:
    """The parameter elements of a document, by DDIC name (upper case)."""
    if body[:4] != _MAGIC:
        raise ValueError(f"basXML: document starts with {body[:4]!r}, not BXML")
    names: list[str] = ["", ""]
    pos = 4
    for key, expected in ((b"VER", b"0.7"), (b"ENC", b"utf-8")):
        if body[pos : pos + 1] != b"?":
            raise ValueError(f"basXML: no {key.decode()} declaration at byte {pos}")
        n, pos = _read_int(body, pos + 1)
        got_key = body[pos : pos + n]
        n, pos = _read_int(body, pos + n)
        got = body[pos : pos + n]
        pos += n
        if got_key != key or got != expected:
            raise NotImplementedError(
                f"basXML: declaration {got_key!r}={got!r}; every capture has {key!r}={expected!r}"
            )
    root = BxmlNode("")
    stack: list[BxmlNode] = [root]
    attribute: str | None = None
    # The bytes of a run of T tokens, decoded once the run ends: a continuation may
    # cut a character in two.
    pending: tuple[BxmlNode, bytearray] | None = None
    count = 0
    while pos < len(body):
        token = body[pos : pos + 1]
        pos += 1
        if pending is not None and token not in (b"T", b"+"):
            _flush(*pending)
            pending = None
        if token == b"+":
            n, pos = _read_int(body, pos)
            try:
                names.append(body[pos : pos + n].decode("utf-8"))
            except UnicodeDecodeError:
                raise ValueError(f"basXML: a name is not UTF-8 at byte {pos}") from None
            pos += n
        elif token == b":":
            _, pos = _read_int(body, pos)
            _, pos = _read_int(body, pos)
        elif token == b"*":
            _, pos = _read_int(body, pos)
        elif token in (b"<", b"["):
            index, pos = _read_int(body, pos)
            if token == b"<":
                _, pos = _read_int(body, pos)
            name = _name(names, index, pos)
            if stack[-1].text is not None or stack[-1].data is not None:
                raise ValueError(f"basXML: element <{name}> inside a value at byte {pos}")
            if name == "heap" and len(stack) == 2:
                raise NotImplementedError("basXML: object references (a heap section)")
            count += 1
            if count > _MAX_ITEMS or len(stack) > _MAX_DEPTH + 4:
                raise ValueError("basXML: document has too many or too deeply nested elements")
            node = BxmlNode(name)
            stack[-1].children.append(node)
            stack.append(node)
        elif token == b">":
            if len(stack) == 1:
                raise ValueError(f"basXML: a close without an open element at byte {pos}")
            stack.pop()
        elif token == b"@":
            index, pos = _read_int(body, pos)
            _, pos = _read_int(body, pos)
            attribute = _name(names, index, pos)
        elif token in (b"A", b"T", b"B"):
            n, pos = _read_int(body, pos)
            value = body[pos : pos + n]
            if len(value) != n:
                raise ValueError(f"basXML: document ends inside a value at byte {pos}")
            pos += n
            node = stack[-1]
            if token == b"A":
                _attribute(node, attribute, value)
                attribute = None
            elif node.children:
                raise ValueError(f"basXML: <{node.name}> mixes elements and a value")
            elif token == b"B":
                if node.data is not None or node.text is not None or pending is not None:
                    raise ValueError(f"basXML: <{node.name}> has two values")
                node.data = value
            elif pending is not None and pending[0] is node:
                pending[1].extend(value)
            elif node.data is not None or node.text is not None:
                raise ValueError(f"basXML: <{node.name}> has two values")
            else:
                pending = (node, bytearray(value))
        else:
            raise ValueError(f"basXML: unknown token {token!r} at byte {pos - 1}")
    if pending is not None:
        _flush(*pending)
    if len(stack) != 1:
        raise ValueError(f"basXML: element <{stack[-1].name}> is never closed")
    if attribute is not None:
        raise ValueError(f"basXML: attribute {attribute!r} has no value")
    if len(root.children) != 1 or root.children[0].name != "abap":
        raise ValueError("basXML: the document is not one <abap> element")
    abap = root.children[0]
    if len(abap.children) != 1 or abap.children[0].name != "values":
        raise NotImplementedError("basXML: <abap> holds more than <values>")
    params: dict[str, BxmlNode] = {}
    for node in abap.children[0].children:
        param = _ddic_name(node.name).upper()
        if param in params:
            raise ValueError(f"basXML: parameter {node.name!r} sent twice")
        params[param] = node
    return params


def _flush(node: BxmlNode, raw: bytearray) -> None:
    try:
        node.text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError(f"basXML: text in <{node.name}> is not UTF-8") from None


def _name(names: list[str], index: int, pos: int) -> str:
    if index >= len(names):
        raise ValueError(f"basXML: name {index} used before it is defined (byte {pos})")
    return names[index]


def _attribute(node: BxmlNode, name: str | None, value: bytes) -> None:
    if name is None:
        raise ValueError(f"basXML: an attribute value without a name in <{node.name}>")
    if node.name in ("", "abap") and name == "version":
        return
    if name != _LINES:
        raise NotImplementedError(f"basXML: attribute {name!r} in <{node.name}>")
    if not value.isdigit() or len(value) > 10:
        raise ValueError(f"basXML: lines={value!r} in <{node.name}> is not a count")
    node.lines = int(value)


def decode_bxml_parameter(field: FieldDesc, node: BxmlNode) -> Any:
    """The Python value of one parameter element."""
    return _value(field, node, field.name, 0)


def _value(field: FieldDesc, node: BxmlNode, path: str, depth: int) -> Any:
    if depth > _MAX_DEPTH:
        raise ValueError(f"{path}: nested deeper than {_MAX_DEPTH} levels")
    if field.rfctype == RFCTYPE_STRUCTURE:
        return _structure(_require_layout(field, path), node, path, depth)
    if field.rfctype == RFCTYPE_TABLE:
        layout = _require_layout(field, path)
        if node.text is not None or node.data is not None:
            raise ValueError(f"{path}: a table holds rows, not a value")
        if node.lines is not None and node.lines != len(node.children):
            raise ValueError(f"{path}: lines={node.lines} but {len(node.children)} rows arrived")
        if _is_elementary(layout):
            line = layout.fields[0]
            return [
                _value(line, row, f"{path}[{i}]", depth + 1) for i, row in enumerate(node.children)
            ]
        return [
            _structure(layout, row, f"{path}[{i}]", depth + 1)
            for i, row in enumerate(node.children)
        ]
    if node.children:
        raise ValueError(f"{path}: a {field.name!r} value cannot contain elements")
    return _scalar(field, node, path)


def _structure(layout: TypeDesc, node: BxmlNode, path: str, depth: int) -> dict[str, Any]:
    if node.text is not None or node.data is not None:
        raise ValueError(f"{path}: a structure holds components, not a value")
    if not node.children:
        return {c.name: _initial(c, f"{path}-{c.name}", depth + 1) for c in layout.fields}
    by_name = {c.name.upper(): c for c in layout.fields}
    result: dict[str, Any] = {}
    for child in node.children:
        component = by_name.get(_ddic_name(child.name).upper())
        if component is None:
            raise ValueError(
                f"{path}: the partner sent component {child.name!r}, which the cached "
                f"layout of {layout.name!r} does not have; if the type was changed, "
                "call invalidate_metadata() and retry"
            )
        if component.name in result:
            raise ValueError(f"{path}: component {child.name!r} sent twice")
        result[component.name] = _value(component, child, f"{path}-{component.name}", depth + 1)
    missing = [c.name for c in layout.fields if c.name not in result]
    if missing:
        raise ValueError(
            f"{path}: the partner sent no {', '.join(missing)}; the cached layout of "
            f"{layout.name!r} may be out of date (invalidate_metadata())"
        )
    return {c.name: result[c.name] for c in layout.fields}


def _scalar(field: FieldDesc, node: BxmlNode, path: str) -> Any:
    rfctype = field.rfctype
    if node.text is None and node.data is None:
        return _initial(field, path, 0)
    if rfctype in (RFCTYPE_BYTE, RFCTYPE_XSTRING):
        if node.data is None:
            raise ValueError(f"{path}: a binary field arrived as text")
        if rfctype == RFCTYPE_XSTRING:
            return node.data
        width = field.uc_length if field.unicode_mode else field.nuc_length
        if width and len(node.data) > width:
            raise ValueError(f"{path}: {len(node.data)} bytes do not fit RAW({width})")
        return node.data.ljust(width, b"\x00")
    if node.text is None:
        raise ValueError(f"{path}: a {rfctype} field arrived as binary")
    if rfctype == RFCTYPE_BCD:
        # ABAP writes a packed number without trailing zeros (-12.5 for a DEC with two
        # decimals, live 2026-11-30); the field's scale is restored, never rounded.
        amount = _scalar_value(field, node.text, path)
        scaled = amount.quantize(Decimal(1).scaleb(-field.decimals))
        if scaled != amount:
            raise ValueError(f"{path}: {node.text!r} has more than {field.decimals} decimals")
        return scaled
    if rfctype == RFCTYPE_UTCLONG:
        try:
            return decode(rfctype, encode(rfctype, node.text, field), field)
        except ValueError as exc:
            raise ValueError(f"{path}: {exc}") from None
    return _scalar_value(field, node.text, path)


# --------------------------------------------------------------------------- #
# Encoding
# --------------------------------------------------------------------------- #


class _Writer:
    def __init__(self) -> None:
        self.out = bytearray(_HEADER)
        self.index = {name: i for i, name in enumerate(_HEADER_NAMES) if name}

    def _name(self, name: str) -> int:
        index = self.index.get(name)
        if index is None:
            raw = name.encode("utf-8")
            self.out += b"+" + _write_int(len(raw)) + raw
            index = self.index[name] = len(self.index) + 2
        return index

    def open(self, name: str) -> None:
        index = self._name(name)
        self.out += b"<" + _write_int(index) + _write_int(_NS_NONE)

    def close(self) -> None:
        self.out += b">"

    def lines(self, count: int) -> None:
        index = self._name(_LINES)
        digits = str(count).encode("ascii")
        self.out += b"@" + _write_int(index) + _write_int(_NS_HINT)
        self.out += b"A" + _write_int(len(digits)) + digits

    def value(self, token: bytes, raw: bytes) -> None:
        if raw:
            self.out += token + _write_int(len(raw)) + raw


def encode_bxml(params: Sequence[tuple[FieldDesc, Any]]) -> bytes:
    """The document carrying ``params``, in the order given."""
    writer = _Writer()
    for param, value in params:
        _write(writer, param, value, param.name, 0)
    writer.close()  # values
    writer.close()  # abap
    return bytes(writer.out)


def _element(field: FieldDesc, path: str) -> str:
    if not _DDIC_NAME_RE.match(field.name):
        raise ValueError(f"{path}: {field.name!r} is not a DDIC component name")
    if field.name.startswith("XML"):
        # Such a name is escaped further, in a form no capture shows yet.
        raise NotImplementedError(f"{path}: a basXML name starting with XML")
    return _xml_name(field.name)


def _write(writer: _Writer, field: FieldDesc, value: Any, path: str, depth: int) -> None:
    if depth > _MAX_DEPTH:
        raise ValueError(f"{path}: nested deeper than {_MAX_DEPTH} levels")
    writer.open(_element(field, path))
    _content(writer, field, value, path, depth)
    writer.close()


def _content(writer: _Writer, field: FieldDesc, value: Any, path: str, depth: int) -> None:
    rfctype = field.rfctype
    if rfctype == RFCTYPE_STRUCTURE:
        _components(writer, _require_layout(field, path), value, path, depth)
    elif rfctype == RFCTYPE_TABLE:
        layout = _require_layout(field, path)
        if isinstance(value, (str, bytes, Mapping)) or not isinstance(value, Iterable):
            raise TypeError(f"{path}: a table takes a list of rows, not {type(value).__name__}")
        rows = list(value)
        writer.lines(len(rows))
        for i, row in enumerate(rows):
            writer.open(_ROW)
            if _is_elementary(layout):
                _content(writer, layout.fields[0], row, f"{path}[{i}]", depth + 1)
            else:
                _components(writer, layout, row, f"{path}[{i}]", depth + 1)
            writer.close()
    elif rfctype == RFCTYPE_UTCLONG:
        text = decode(rfctype, encode(rfctype, value, field), field)
        if text is not None:
            writer.value(b"T", f"{text}Z".encode("ascii"))
    elif rfctype in (RFCTYPE_BYTE, RFCTYPE_XSTRING):
        raw = bytes(value)
        if rfctype == RFCTYPE_BYTE:
            width = field.uc_length if field.unicode_mode else field.nuc_length
            if width and len(raw) > width:
                raise ValueError(f"{path}: {len(raw)} bytes do not fit RAW({width})")
            raw = raw.ljust(width, b"\x00")
        writer.value(b"B", raw)
    elif rfctype == RFCTYPE_STRING:
        writer.value(b"T", str(value).split("\x00", 1)[0].encode("utf-8"))
    elif rfctype == RFCTYPE_CHAR:
        # The text without trailing blanks, unescaped: basXML text is not escaped.
        try:
            text = str(decode(rfctype, encode(rfctype, value, field), field))
        except (TypeError, ValueError) as exc:
            raise type(exc)(f"{path}: {exc}") from exc
        writer.value(b"T", text.encode("utf-8"))
    else:
        # The plain-XML text of every other type has nothing to escape.
        writer.value(b"T", _scalar_text(field, value, path).encode("utf-8"))


def _components(writer: _Writer, layout: TypeDesc, value: Any, path: str, depth: int) -> None:
    if not isinstance(value, Mapping):
        raise TypeError(f"{path}: a structure takes a dict, not {type(value).__name__}")
    supplied = {str(k).upper(): v for k, v in value.items()}
    for child in layout.fields:
        child_value = supplied.get(child.name.upper(), _MISSING)
        if child_value is _MISSING:
            child_value = _default_field_value(child)
        _write(writer, child, child_value, f"{path}-{child.name}", depth + 1)


_MISSING = object()
