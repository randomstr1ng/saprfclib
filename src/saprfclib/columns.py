# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

"""Column-wise serialization: a call's values in records 0x5000 / 0x5001 -- sans-I/O.

A client can offer this serialization in its logon (record 0x0160, ``21 d1``; the
reference client offers it with ``SERIALIZATION_FORMAT=CB_SERIALIZATION``, ``61 d1``
when it also accepts LZ4). A server that agrees echoes the record, and from then on
answers every call on the connection this way, whatever form the call came in. Tables
travel column by column. Everything below is taken from live captures of the reference
client against ABAP Platform 2025 (kernel 916), 2026-11-30, with compression off, LZ4
and zlib (tests/golden/serialization/columns.json; docs/protocol/serialization.md).

Container. The stream is cut into records of at most 27994 bytes: 0x5000 for every
piece but the last, 0x5001 for the last. Each starts with ``^`` (more follow) or ``$``
(last); the first also carries a header::

    'H' version understood byte-order codepage(BCD, 2) 00 subst(int2) format(int2)
        plain(int2)

``format`` is 0x21d1 (plain), 0x61d1 (the body is LZ4: ``'4'`` then packages of
[int4 uncompressed][int4 compressed][block], each with the previous 64 KiB as
dictionary) or 0xa3d1 (zlib: ``'G'`` then raw DEFLATE; a ``W`` follows the end mark).
A server writes ``d0`` for ``d1``. Integers are little-endian.

Body. One byte per token::

    T name           an exporting, changing or tables parameter the caller wants back
    Q name block     a parameter and its value
    F/A ...          a change to a table the caller sent (not supported: refused)
    E                the end

A block is ``I`` (the initial value) or a marker byte and a description: a metadata
word (0x8000 table, 0x4000 columns named, 0x2000 the previous column list again,
0x1000 a type name follows, low 12 bits the column count), for a table a table id,
the optional name, one descriptor per column (a type code, a length for character,
numeric, packed and raw types, decimals for packed) and, for a table, the row count.
A structure is flattened: nested components are columns named ``OUTER-INNER``. Then
the values: per column one mode byte and the value, for a table one mode byte per
column and the column's values for every row.

[ASSUMED] Read but never seen on the wire, so a capture exercising them would settle
them: date (``J``) and time (``H``) bit packing in a table column, a string longer
than one block, the 0xFFFF escape for counts above 65534, and the date codes for a
blank, all-zero and all-nine date in a packed date column. The change records a
server sends for a table the client registered (``F`` / ``A``) are refused: saprfclib
registers none (table id 0), and ABAP then returns whole tables.
"""

from __future__ import annotations

import struct
import zlib
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from dataclasses import field as dc_field
from typing import Any

from .codec import (
    RFCTYPE_BCD,
    RFCTYPE_BYTE,
    RFCTYPE_CDAY,
    RFCTYPE_CHAR,
    RFCTYPE_DATE,
    RFCTYPE_DECF16,
    RFCTYPE_DECF34,
    RFCTYPE_DTDAY,
    RFCTYPE_DTMONTH,
    RFCTYPE_DTWEEK,
    RFCTYPE_FLOAT,
    RFCTYPE_INT,
    RFCTYPE_INT1,
    RFCTYPE_INT2,
    RFCTYPE_INT8,
    RFCTYPE_NUM,
    RFCTYPE_STRING,
    RFCTYPE_STRUCTURE,
    RFCTYPE_TABLE,
    RFCTYPE_TIME,
    RFCTYPE_TMINUTE,
    RFCTYPE_TSECOND,
    RFCTYPE_UTCLONG,
    RFCTYPE_UTCMINUTE,
    RFCTYPE_UTCSECOND,
    RFCTYPE_XSTRING,
    _default_field_value,
    decode,
    encode,
)
from .compress import lz4_block_decompress
from .types import FieldDesc, TypeDesc

__all__ = [
    "FORMAT_PLAIN",
    "FORMAT_ZLIB",
    "TAG_COLUMNS_LAST",
    "TAG_COLUMNS_MORE",
    "Block",
    "Column",
    "as_classic",
    "block_value",
    "column_records",
    "decode_columns",
    "encode_columns",
]

TAG_COLUMNS_MORE = 0x5000
TAG_COLUMNS_LAST = 0x5001
# The formats a client offers in 0x0160 and writes into its containers: plain, and
# zlib-compressed (the reference client's COMPRESSION_TYPE=WAN). The server answers in
# the format of the request: plain to a plain request even when zlib was agreed, zlib to
# a deflated one (live 2026-11-30; 5000 rows of STFC_STRUCTURE took 400 KB each way
# plain and 12 KB deflated).
FORMAT_PLAIN = 0x21D1
FORMAT_ZLIB = 0xA3D1
_LZ4 = 0x4000
_ZLIB = 0x8000

_RECORD_BYTES = 27994  # the largest record value, start byte and header included
_MAX_BODY = 64 * 1024 * 1024  # bound on what a peer can make us inflate (not a wire value)
_MAX_DEPTH = 66

# Type codes (one byte per column descriptor).
_INT1, _INT2, _INT4, _INT8 = 0x01, 0x02, 0x03, 0x04
_CHAR, _NUM, _BCD, _DATE, _TIME = 0x06, 0x08, 0x09, 0x0C, 0x0E
_FLOAT, _DECF16, _DECF34, _RAW = 0x13, 0x15, 0x16, 0x17
_STRING, _XSTRING, _STRUCT, _TABLE, _UTCLONG = 0x18, 0x19, 0x1A, 0x1B, 0x1D
# The single-byte-codepage variants of CHAR, NUM, DATE and TIME: not supported.
_NON_UNICODE = frozenset({0x05, 0x07, 0x0B, 0x0D})
_SIZED = frozenset({_CHAR, _NUM, _BCD, _RAW, 0x05, 0x07})
# fmt: off
_IMPLIED_LENGTH = {
    _INT1: 1, _INT2: 2, _INT4: 4, _INT8: 8, _FLOAT: 8, _DECF16: 8, _DECF34: 16,
    _STRING: 8, _XSTRING: 8, _STRUCT: 8, _TABLE: 8, _UTCLONG: 8, _DATE: 16, _TIME: 12,
}
# fmt: on
# The alignment of each type in a classic row, as in DDIC structures.
# fmt: off
_ALIGNMENT = {
    _INT1: 1, _INT2: 2, _INT4: 4, _INT8: 8, _FLOAT: 8, _DECF16: 8, _DECF34: 16,
    _UTCLONG: 8, _CHAR: 2, _NUM: 2, _DATE: 2, _TIME: 2, _BCD: 1, _RAW: 1,
}
# fmt: on
# fmt: off
_TYPE_OF_RFCTYPE = {
    RFCTYPE_CHAR: _CHAR, RFCTYPE_NUM: _NUM, RFCTYPE_BCD: _BCD, RFCTYPE_DATE: _DATE,
    RFCTYPE_TIME: _TIME, RFCTYPE_BYTE: _RAW, RFCTYPE_FLOAT: _FLOAT, RFCTYPE_INT: _INT4,
    RFCTYPE_INT2: _INT2, RFCTYPE_INT1: _INT1, RFCTYPE_INT8: _INT8, RFCTYPE_DECF16: _DECF16,
    RFCTYPE_DECF34: _DECF34, RFCTYPE_STRING: _STRING, RFCTYPE_XSTRING: _XSTRING,
    RFCTYPE_STRUCTURE: _STRUCT, RFCTYPE_TABLE: _TABLE, RFCTYPE_UTCLONG: _UTCLONG,
    RFCTYPE_UTCSECOND: _INT8, RFCTYPE_UTCMINUTE: _INT8, RFCTYPE_DTDAY: _INT4,
    RFCTYPE_DTWEEK: _INT4, RFCTYPE_DTMONTH: _INT4, RFCTYPE_TSECOND: _INT4,
    RFCTYPE_TMINUTE: _INT2, RFCTYPE_CDAY: _INT2,
}
# fmt: on
_NUMC_ALPHABET = "0123456789 _-:.+"


class _Initial:
    """The value of a column sent as ``I``."""

    def __repr__(self) -> str:
        return "INITIAL"


INITIAL = _Initial()


@dataclass(slots=True)
class Column:
    """One column descriptor: type code, length in bytes, decimals, optional name."""

    code: int
    length: int
    decimals: int = 0
    name: str | None = None


@dataclass(slots=True)
class Block:
    """A decoded parameter value as it travelled.

    ``kind`` is ``"initial"``, ``"field"``, ``"structure"`` or ``"table"``. A field or
    structure has one value per column; a table one list of values per column, each
    ``rows`` long. Values are str (character types), int, float, bytes (packed,
    DECFLOAT, raw, XSTRING), :data:`INITIAL`, or a nested table's Block.
    """

    kind: str
    columns: list[Column] = dc_field(default_factory=list)
    values: list[Any] = dc_field(default_factory=list)
    rows: int = 0
    type_name: str | None = None
    table_id: int = 0


# --------------------------------------------------------------------------- #
# Records
# --------------------------------------------------------------------------- #


def _codepage_bcd(codepage: str) -> bytes:
    if len(codepage) != 4 or not codepage.isdigit():
        raise ValueError(f"codepage {codepage!r} is not four digits")
    d = [int(c) for c in codepage]
    return bytes((d[0] << 4 | d[1], d[2] << 4 | d[3]))


def column_records(body: bytes, *, fmt: int = FORMAT_PLAIN, codepage: str = "4103") -> list[bytes]:
    """The 0x5000 / 0x5001 records that carry ``body`` as a client, in format ``fmt``."""
    from .invoke import tlv_record

    if fmt not in (FORMAT_PLAIN, FORMAT_ZLIB):
        raise ValueError(f"column-wise: no writer for format 0x{fmt:04x}")
    plain = fmt == FORMAT_PLAIN
    header = (
        b"H\x02\x03\x00"
        + _codepage_bcd(codepage)
        + b"\x00"
        + struct.pack("<HHH", ord("#"), fmt, int(plain))
    )
    if not plain:
        # 'G', then raw DEFLATE of the body with a 'W' after its end mark, as the
        # reference client and ABAP write it.
        packer = zlib.compressobj(9, zlib.DEFLATED, -15)
        body = b"G" + packer.compress(body + b"W") + packer.flush()
    data = header + body
    pieces = [data[i : i + _RECORD_BYTES - 1] for i in range(0, len(data), _RECORD_BYTES - 1)]
    return [
        tlv_record(
            TAG_COLUMNS_LAST if i == len(pieces) - 1 else TAG_COLUMNS_MORE,
            (b"$" if i == len(pieces) - 1 else b"^") + piece,
        )
        for i, piece in enumerate(pieces)
    ]


def column_payload(records: Iterable[tuple[int, bytes]]) -> bytes | None:
    """The body a reply's records carry, decompressed, or None when they carry none."""
    header: bytes | None = None
    data = bytearray()
    done = False
    for tag, value in records:
        if tag not in (TAG_COLUMNS_MORE, TAG_COLUMNS_LAST):
            continue
        if done:
            raise ValueError("column-wise: a record after the last (0x5001) one")
        if value[:1] not in (b"$", b"^"):
            raise ValueError(f"column-wise: a record starts with {value[:1]!r}")
        if header is None:
            if len(value) < 14 or value[1:2] != b"H":
                raise ValueError("column-wise: the first record has no header")
            header = value[2:14]
            data += value[14:]
        else:
            data += value[1:]
        done = tag == TAG_COLUMNS_LAST
        if len(data) > _MAX_BODY:
            raise ValueError("column-wise: container over the size cap")
    if header is None:
        return None
    if not done:
        raise ValueError("column-wise: no last record (0x5001)")
    (fmt,) = struct.unpack_from("<H", header, 8)
    if fmt & _LZ4:
        return _lz4(bytes(data))
    if fmt & _ZLIB:
        if data[:1] != b"G":
            raise ValueError("column-wise: zlib body without its G mark")
        unpacker = zlib.decompressobj(-15)
        try:
            out = unpacker.decompress(bytes(data[1:]), _MAX_BODY + 1)
        except zlib.error as exc:
            raise ValueError(f"column-wise: corrupt zlib body ({exc})") from None
        if len(out) > _MAX_BODY:
            raise ValueError("column-wise: container over the size cap")
        return out
    return bytes(data)


def _lz4(data: bytes) -> bytes:
    if data[:1] != b"4":
        raise ValueError("column-wise: LZ4 body without its 4 mark")
    out = bytearray()
    pos = 1
    while pos < len(data):
        if pos + 8 > len(data):
            raise ValueError("column-wise: LZ4 package header cut short")
        size, packed = struct.unpack_from("<II", data, pos)
        pos += 8
        block = data[pos : pos + packed]
        if len(block) != packed or len(out) + size > _MAX_BODY:
            raise ValueError("column-wise: LZ4 package cut short or over the size cap")
        pos += packed
        dictionary = bytes(out[-65536:])
        unpacked = (
            lz4_block_decompress(block, size, dictionary=dictionary)
            if out
            else (lz4_block_decompress(block, size))
        )
        if len(unpacked) != size:
            raise ValueError("column-wise: LZ4 package decompressed to the wrong size")
        out += unpacked
    return bytes(out)


# --------------------------------------------------------------------------- #
# Decoding
# --------------------------------------------------------------------------- #


class _Reader:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pos = 0

    def take(self, n: int) -> bytes:
        if n < 0 or self.pos + n > len(self.data):
            raise ValueError(f"column-wise: body ends inside a value at byte {self.pos}")
        value = self.data[self.pos : self.pos + n]
        self.pos += n
        return value

    def byte(self) -> int:
        return self.take(1)[0]

    def peek(self) -> int:
        if self.pos >= len(self.data):
            raise ValueError("column-wise: body ends early")
        return self.data[self.pos]

    def int2(self) -> int:
        return int(struct.unpack("<H", self.take(2))[0])

    def int4(self) -> int:
        return int(struct.unpack("<I", self.take(4))[0])

    def int8(self) -> int:
        return int(struct.unpack("<Q", self.take(8))[0])

    def count2(self) -> int:  # an int2, or 0xFFFF and an int8
        n = self.int2()
        return self.int8() if n == 0xFFFF else n

    def count4(self) -> int:  # an int2, or 0xFFFF and an int4
        n = self.int2()
        return self.int4() if n == 0xFFFF else n

    def name(self) -> str:
        n = self.byte()
        if n == 0xFF:
            n = self.int2()
        try:
            return self.take(n).decode("utf-8")
        except UnicodeDecodeError:
            raise ValueError(f"column-wise: a name is not UTF-8 at byte {self.pos}") from None


@dataclass(slots=True)
class Container:
    """A decoded body: the parameters asked for, and each parameter sent."""

    requested: list[str]
    params: dict[str, Block]


def decode_columns(body: bytes) -> Container:
    reader = _Reader(body)
    requested: list[str] = []
    params: dict[str, Block] = {}
    while True:
        token = reader.byte()
        if token == ord("T"):
            requested.append(reader.name())
        elif token == ord("Q"):
            name = reader.name()
            if name.upper() in params:
                raise ValueError(f"column-wise: parameter {name!r} sent twice")
            params[name.upper()] = _block(reader, 0)
        elif token == ord("E"):
            return Container(requested, params)
        elif token in (ord("F"), ord("A")):
            raise NotImplementedError(
                "column-wise: the partner sent a change to a table instead of the table"
            )
        else:
            raise ValueError(
                f"column-wise: unknown token {bytes((token,))!r} at byte {reader.pos - 1}"
            )


def _block(reader: _Reader, depth: int) -> Block:
    if reader.byte() == ord("I"):
        return Block("initial")
    return _described(reader, depth, None)


def _metadata(reader: _Reader, previous: list[Column] | None) -> tuple[Block, int]:
    word = reader.count2()
    table = bool(word & 0x8000)
    count = word & 0x0FFF
    block = Block("table" if table else "field")
    if table:
        block.table_id = reader.int2()
    if word & 0x1000:
        block.type_name = reader.name()
    if word & 0x2000:
        if previous is None:
            raise ValueError("column-wise: a column list reused before one was sent")
        block.columns = previous
        count = len(previous)
    else:
        for _ in range(count):
            code = reader.byte()
            length = reader.int2() if code in _SIZED else _IMPLIED_LENGTH.get(code, 0)
            decimals = reader.byte() if code == _BCD else 0
            name = reader.name() if word & 0x4000 else None
            if code in _NON_UNICODE:
                raise NotImplementedError(
                    f"column-wise: type code 0x{code:02x} (a single-byte codepage)"
                )
            if code not in _IMPLIED_LENGTH and code not in _SIZED:
                raise NotImplementedError(f"column-wise: type code 0x{code:02x}")
            block.columns.append(Column(code, length, decimals, name))
    if table:
        block.rows = reader.count2() if count else 0
    elif count > 1 or word & 0x4000:
        block.kind = "structure"
    return block, count


def _described(reader: _Reader, depth: int, previous: list[Column] | None) -> Block:
    if depth > _MAX_DEPTH:
        raise ValueError("column-wise: nested too deeply")
    block, _ = _metadata(reader, previous)
    if block.kind == "table":
        block.values = [_column(reader, c, block.rows, depth) for c in block.columns]
    else:
        block.values = [_value(reader, c, depth) for c in block.columns]
    return block


def _nested(reader: _Reader, first: bool, previous: list[Column] | None, depth: int) -> Block:
    if first:
        marker = reader.byte()
        if marker == ord("I"):
            return Block("initial")
        if marker not in (ord("K"), ord("D")):
            raise ValueError(f"column-wise: a nested table starts with {bytes((marker,))!r}")
    return _described(reader, depth + 1, previous)


def _value(reader: _Reader, column: Column, depth: int) -> Any:
    if column.code == _TABLE:
        return _nested(reader, True, None, depth)
    mode = reader.byte()
    if mode == ord("I"):
        return INITIAL
    return _scalar(reader, mode, column)


def _scalar(reader: _Reader, mode: int, column: Column) -> Any:
    code = column.code
    if code == _CHAR:
        return _text(reader, mode, column.length)
    if code in (_DATE, _TIME):
        if mode in (ord("C"), ord("N"), ord("O"), ord("S")):
            return _text(reader, mode, column.length)
        if code == _DATE:
            return _numc(reader, mode, column.length)
        return _time(reader.int8() >> 47)
    if code == _NUM:
        if mode in (ord("C"), ord("O"), ord("S")):
            return _text(reader, mode, column.length)
        return _numc(reader, mode, column.length)
    if code == _INT1:
        return reader.byte()
    if code == _INT2:
        return int(struct.unpack("<h", reader.take(2))[0])
    if code == _INT4:
        return int(struct.unpack("<i", reader.take(4))[0])
    if code in (_INT8, _UTCLONG):
        return int(struct.unpack("<q", reader.take(8))[0])
    if code == _FLOAT:
        return float(struct.unpack("<d", reader.take(8))[0])
    if code == _BCD:
        if mode == ord("B"):
            lead = reader.byte()
            if lead & 0xF0 == 0 or lead == 0x10:
                raw = reader.take(lead)
            else:
                raw = bytes((lead & 0x0F,)) + reader.take((lead >> 4) - 1)
            if len(raw) > column.length:
                raise ValueError("column-wise: a packed value longer than its field")
            return raw.rjust(column.length, b"\x00")
        return reader.take(column.length)
    if code in (_DECF16, _DECF34):
        return reader.take(column.length)
    if code == _RAW:
        if mode == ord("L"):
            raw = reader.take(reader.count4())
            return raw[: column.length].ljust(column.length, b"\x00")
        return reader.take(column.length)
    if code == _STRING:
        return _string(reader)
    if code == _XSTRING:
        return reader.take(reader.count4())
    raise NotImplementedError(f"column-wise: type code 0x{code:02x}")


def _text(reader: _Reader, mode: int, length: int) -> str:
    try:
        if mode == ord("O"):
            return reader.take(length).decode("utf-16-le")
        if mode == ord("C"):
            head = reader.int2()
            if head & 0x8000:
                return reader.take(head & 0x7FFF).decode("utf-8")
            return reader.take(head).decode("utf-16-le")
    except UnicodeDecodeError:
        raise ValueError(f"column-wise: text that does not decode at byte {reader.pos}") from None
    if mode == ord("S"):
        return _string(reader)
    raise ValueError(f"column-wise: text in mode {bytes((mode,))!r}")


def _string(reader: _Reader) -> str:
    head = reader.int2()
    if head == 0:
        return ""
    utf8, last = bool(head & 0x8000), bool(head & 0x4000)
    if utf8 or not last:
        reader.count4()  # the length in characters, a hint
    raw = bytearray(reader.take(head & 0x3FFF))
    while not last:
        head = reader.int2()
        last = bool(head & 0x8000)
        raw += reader.take(head & 0x7FFF)
        if len(raw) > _MAX_BODY:
            raise ValueError("column-wise: string over the size cap")
    try:
        return raw.decode("utf-8") if utf8 else raw.decode("utf-16-le")
    except UnicodeDecodeError:
        raise ValueError("column-wise: a string that does not decode") from None


def _numc(reader: _Reader, mode: int, length: int) -> str:
    width = length // 2
    if mode == ord("M"):
        count = width
    elif mode == ord("G"):
        count = reader.byte()
    else:
        raise ValueError(f"column-wise: a numeric text in mode {bytes((mode,))!r}")
    if count > width:
        raise ValueError("column-wise: a numeric text longer than its field")
    raw = reader.take((count + 1) // 2)
    digits = "".join(_NUMC_ALPHABET[b >> 4] + _NUMC_ALPHABET[b & 0x0F] for b in raw)
    return digits[:count].rjust(width, "0")


def _time(bits: int) -> str:
    return f"{bits >> 12:02d}{bits >> 6 & 63:02d}{bits & 63:02d}"


def _date(bits: int, first_year: int) -> str:
    month, day = bits >> 5 & 0x0F, bits & 0x1F
    special = {13: " " * 8, 14: "0" * 8, 15: "9" * 8}
    if month in special:
        return special[month]
    return f"{(bits >> 9) + first_year:04d}{month:02d}{day:02d}"


class _Bits:
    """Values packed most significant bit first into 64-bit (or 8-bit) words."""

    def __init__(self, reader: _Reader, word: int) -> None:
        self.reader, self.word, self.buf, self.left = reader, word, 0, 0

    def get(self, bits: int) -> int:
        if bits > 64:
            raise ValueError("column-wise: a packed value wider than 64 bits")
        value = 0
        for _ in range(bits):
            if self.left == 0:
                self.buf = self.reader.int8() if self.word == 64 else self.reader.byte()
                self.left = self.word
            self.left -= 1
            value = value << 1 | (self.buf >> self.left) & 1
        return value


_INT_WIDTH = {_INT1: 1, _INT2: 2, _INT4: 4, _INT8: 8, _UTCLONG: 8}


def _column(reader: _Reader, column: Column, rows: int, depth: int) -> list[Any]:
    if column.code == _TABLE:
        out: list[Any] = []
        previous: list[Column] | None = None
        for i in range(rows):
            block = _nested(reader, i == 0, previous, depth)
            previous = block.columns or previous
            out.append(block)
        return out
    mode = reader.byte()
    if mode == ord("I"):
        return [INITIAL] * rows
    if mode == ord("V"):
        count, value_mode = reader.byte(), reader.byte()
        values = _packed_values(reader, column, value_mode, count)
        index = _Bits(reader, 8)
        width = (count - 1).bit_length()
        picks = [index.get(width) for _ in range(rows)]
        if any(p >= count for p in picks):
            raise ValueError("column-wise: a value index outside the value list")
        return [values[p] for p in picks]
    if mode in (ord("2"), ord("J"), ord("H")):
        return _packed_values(reader, column, mode, rows)
    return [_scalar(reader, mode, column) for _ in range(rows)]


def _packed_values(reader: _Reader, column: Column, mode: int, count: int) -> list[Any]:
    code = column.code
    if code == _DATE and mode == ord("J"):
        first_year, size = reader.int2(), reader.byte()
        bits = _Bits(reader, 64)
        return [_date(bits.get(size), first_year) for _ in range(count)]
    if code == _TIME and mode == ord("H"):
        bits = _Bits(reader, 64)
        return [_time(bits.get(17)) for _ in range(count)]
    if code in _INT_WIDTH:
        width = _INT_WIDTH[code]
        lowest = int.from_bytes(reader.take(width), "little", signed=code != _INT1)
        size = reader.byte()
        bits = _Bits(reader, 64)
        return [bits.get(size) + lowest for _ in range(count)]
    return [_scalar(reader, mode, column) for _ in range(count)]


# --------------------------------------------------------------------------- #
# Classic records from a reply (for the metadata readers)
# --------------------------------------------------------------------------- #


def _classic_field(column: Column, value: Any) -> bytes:
    code = column.code
    if code in (_CHAR, _NUM, _DATE, _TIME):
        width = column.length // 2
        if value is INITIAL:
            value = " " * width if code == _CHAR else "0" * width
        if code == _NUM:
            value = str(value).rjust(width, "0")
        # The width is in UTF-16 code units, not characters: one outside the BMP takes
        # two.
        raw = str(value).encode("utf-16-le")[: column.length]
        if len(raw) >= 2 and 0xD800 <= int.from_bytes(raw[-2:], "little") <= 0xDBFF:
            raw = raw[:-2]  # never half a surrogate pair
        return raw + " ".encode("utf-16-le") * ((column.length - len(raw)) // 2)
    if value is INITIAL:
        if code == _BCD:
            return bytes(column.length - 1) + b"\x0c"
        if code == _DECF16:
            return bytes(6) + b"\x38\x22"
        if code == _DECF34:
            return bytes(14) + b"\x08\x22"
        return bytes(column.length)
    if code == _INT1:
        return bytes((value,))
    if code == _INT2:
        return struct.pack("<h", value)
    if code == _INT4:
        return struct.pack("<i", value)
    if code in (_INT8, _UTCLONG):
        return struct.pack("<q", value)
    if code == _FLOAT:
        return struct.pack("<d", value)
    if code in (_BCD, _DECF16, _DECF34, _RAW):
        return bytes(value)
    raise NotImplementedError(f"column-wise: no classic form for type code 0x{code:02x}")


def _classic_row(columns: Sequence[Column], values: Sequence[Any]) -> bytes:
    # Each field at its alignment; no padding after the last field, as ABAP sends a
    # classic row (RFC_GET_FUNCTION_INTERFACE's PARAMS rows are 402 bytes).
    row = bytearray()
    for column, value in zip(columns, values, strict=True):
        row += bytes(-len(row) % _ALIGNMENT[column.code])
        row += _classic_field(column, value)
    return bytes(row)


def _is_flat(block: Block) -> bool:
    return all(c.code in _ALIGNMENT for c in block.columns)


def as_classic(records: Sequence[tuple[int, bytes]]) -> list[tuple[int, bytes]]:
    """The records of a reply with its column-wise values as classic records.

    Scalars and flat structures become 0x0201/0x0203 pairs, flat tables 0x0301 /
    0x0302 / 0x0303 rows laid out as DDIC lays them out. A reply without a container
    comes back unchanged. Deep values are refused: they are read with a descriptor
    (block_value).
    """
    body = column_payload(records)
    if body is None:
        return list(records)
    container = decode_columns(body)
    out = [(t, v) for t, v in records if t not in (TAG_COLUMNS_MORE, TAG_COLUMNS_LAST)]
    extra: list[tuple[int, bytes]] = []
    for name, block in container.params.items():
        wire = name.encode("utf-16-le")
        if block.kind == "initial":
            continue
        if not _is_flat(block):
            continue  # a deep value is read with its descriptor (block_value)
        if block.kind == "table":
            rows = [
                _classic_row(block.columns, [col[i] for col in block.values])
                for i in range(block.rows)
            ]
            width = len(rows[0]) if rows else 0
            extra += [(0x0301, wire), (0x0302, struct.pack(">II", width, block.rows))]
            extra += [(0x0303, row) for row in rows]
        elif block.kind == "structure":
            extra += [(0x0201, wire), (0x0203, _classic_row(block.columns, block.values))]
        else:
            column, value = block.columns[0], block.values[0]
            if column.code == _STRING:
                raw = b"" if value is INITIAL else str(value).encode("utf-8")
            elif column.code == _XSTRING:
                raw = b"" if value is INITIAL else bytes(value)
            else:
                raw = _classic_field(column, value)
            extra += [(0x0201, wire), (0x0203, raw)]
    terminator = next((i for i, (t, _) in enumerate(out) if t == 0xFFFF), len(out))
    return out[:terminator] + extra + out[terminator:]


# --------------------------------------------------------------------------- #
# Python values with a descriptor
# --------------------------------------------------------------------------- #


def _leaves(layout: TypeDesc, prefix: str = "") -> Iterator[tuple[str, FieldDesc]]:
    for f in layout.fields:
        path = f"{prefix}{f.name}"
        if f.rfctype == RFCTYPE_STRUCTURE and f.type_desc is not None:
            yield from _leaves(f.type_desc, f"{path}-")
        else:
            yield path, f


def _put(target: dict[str, Any], path: str, value: Any) -> None:
    *outer, last = path.split("-")
    for part in outer:
        target = target.setdefault(part, {})
    target[last] = value


def _layout(field: FieldDesc, path: str) -> TypeDesc:
    if field.type_desc is None:
        from .exceptions import IncompleteDescriptorError

        raise IncompleteDescriptorError(f"{path}: the layout of {field.name!r} was never resolved")
    return field.type_desc


def _check(field: FieldDesc, column: Column, path: str) -> None:
    expected = _TYPE_OF_RFCTYPE.get(field.rfctype)
    if expected != column.code:
        raise ValueError(
            f"{path}: the partner sent type code 0x{column.code:02x} where the cached "
            f"descriptor has RFC type {field.rfctype}; if the interface changed, call "
            "invalidate_metadata() and retry"
        )


def block_value(field: FieldDesc, block: Block, path: str | None = None) -> Any:
    """The Python value of one parameter, read against its descriptor."""
    path = path or field.name
    if block.kind == "initial":
        return _initial(field, path)
    if field.rfctype == RFCTYPE_TABLE:
        layout = _layout(field, path)
        leaves = list(_leaves(layout))
        if block.kind != "table":
            raise ValueError(f"{path}: a table arrived as a {block.kind}")
        if block.rows == 0:
            return []  # an empty table is sent without its columns
        _match(leaves, block, path)
        rows: list[Any] = []
        for i in range(block.rows):
            row: dict[str, Any] = {}
            for (leaf_path, leaf), column, values in zip(
                leaves, block.columns, block.values, strict=True
            ):
                _put(row, leaf_path, _leaf(leaf, column, values[i], f"{path}[{i}]-{leaf_path}"))
            rows.append(row[layout.fields[0].name] if _elementary(layout) else row)
        return rows
    if field.rfctype == RFCTYPE_STRUCTURE:
        leaves = list(_leaves(_layout(field, path)))
        _match(leaves, block, path)
        result: dict[str, Any] = {}
        for (leaf_path, leaf), column, value in zip(
            leaves, block.columns, block.values, strict=True
        ):
            _put(result, leaf_path, _leaf(leaf, column, value, f"{path}-{leaf_path}"))
        return result
    if len(block.columns) != 1:
        raise ValueError(f"{path}: a single value arrived with {len(block.columns)} columns")
    return _leaf(field, block.columns[0], block.values[0], path)


def _elementary(layout: TypeDesc) -> bool:
    return len(layout.fields) == 1 and layout.fields[0].name == ""


def _match(leaves: list[tuple[str, FieldDesc]], block: Block, path: str) -> None:
    if len(leaves) != len(block.columns):
        raise ValueError(
            f"{path}: the partner sent {len(block.columns)} columns where the cached "
            f"layout has {len(leaves)}; if the type changed, call invalidate_metadata()"
        )


def _leaf(field: FieldDesc, column: Column, value: Any, path: str) -> Any:
    _check(field, column, path)
    if field.rfctype == RFCTYPE_TABLE:
        if not isinstance(value, Block):
            raise ValueError(f"{path}: a nested table arrived without its rows")
        return block_value(field, value, path)
    if value is INITIAL:
        return _initial(field, path)
    if field.rfctype == RFCTYPE_STRING:
        return str(value)
    if field.rfctype == RFCTYPE_XSTRING:
        return bytes(value)
    raw = _classic_field(column, value)
    width = field.uc_length if field.unicode_mode else field.nuc_length
    if width and len(raw) != width:
        raise ValueError(f"{path}: {len(raw)} bytes for a field of {width}")
    return decode(field.rfctype, raw, field)


def _initial(field: FieldDesc, path: str) -> Any:
    from .xmlparam import _initial as xml_initial

    return xml_initial(field, path, 0)


# --------------------------------------------------------------------------- #
# Encoding (a client's request)
# --------------------------------------------------------------------------- #


def _name(text: str) -> bytes:
    raw = text.encode("utf-8")
    if len(raw) < 0xFF:
        return bytes((len(raw),)) + raw
    return b"\xff" + struct.pack("<H", len(raw)) + raw


def _count4(n: int) -> bytes:
    return struct.pack("<H", n) if n < 0xFFFF else b"\xff\xff" + struct.pack("<I", n)


def _descriptor(field: FieldDesc, name: str | None) -> bytes:
    code = _TYPE_OF_RFCTYPE.get(field.rfctype)
    if code is None:
        raise NotImplementedError(f"{field.name}: RFC type {field.rfctype} column-wise")
    out = bytes((code,))
    if code in _SIZED:
        out += struct.pack("<H", field.uc_length if field.unicode_mode else field.nuc_length)
    if code == _BCD:
        out += bytes((field.decimals,))
    return out + (_name(name) if name is not None else b"")


def _text_value(text: str) -> bytes:
    raw = text.rstrip(" ").encode("utf-8")
    if len(raw) >= 0x8000:
        return b"S" + _string_value(text)[1:]
    return b"C" + struct.pack("<H", 0x8000 | len(raw)) + raw


def _string_value(text: str) -> bytes:
    raw = text.encode("utf-8")
    if not raw:
        return b"S\x00\x00"
    units = len(text.encode("utf-16-le")) // 2
    first, rest = raw[:0x3FFF], raw[0x3FFF:]
    out = bytearray(b"S")
    out += struct.pack("<H", len(first) | 0x8000 | (0 if rest else 0x4000)) + _count4(units) + first
    while rest:
        piece, rest = rest[:0x7FFF], rest[0x7FFF:]
        out += struct.pack("<H", len(piece) | (0 if rest else 0x8000)) + piece
    return bytes(out)


def _numc_value(digits: str, *, counted: bool) -> bytes:
    if counted:
        digits = digits.lstrip("0")
    nibbles = [_NUMC_ALPHABET.index(c) for c in digits if c in _NUMC_ALPHABET]
    if len(nibbles) % 2:
        nibbles.append(0)
    packed = bytes(nibbles[i] << 4 | nibbles[i + 1] for i in range(0, len(nibbles), 2))
    return (bytes((len(digits),)) if counted else b"") + packed


def _canonical(field: FieldDesc, value: Any) -> Any:
    return decode(field.rfctype, encode(field.rfctype, value, field), field)


def _scalar_bytes(field: FieldDesc, value: Any, *, in_column: bool) -> bytes:
    """One value with its mode byte (a field) or without (a table column)."""
    rfctype = field.rfctype
    if rfctype in (RFCTYPE_CHAR, RFCTYPE_DATE, RFCTYPE_TIME):
        text = str(_canonical(field, value))
        if rfctype in (RFCTYPE_DATE, RFCTYPE_TIME) and not text.strip("0 "):
            text = ""
        out = b"I" if not text.strip() and not in_column else _text_value(text)
        return out[1:] if in_column else out
    if rfctype == RFCTYPE_NUM:
        digits = str(_canonical(field, value))
        if in_column:
            return _numc_value(digits, counted=True)
        if not digits.strip("0"):
            return b"I"
        return b"M" + _numc_value(digits.rjust(field.uc_length // 2, "0"), counted=False)
    if rfctype == RFCTYPE_STRING:
        out = _string_value(str(value).split("\x00", 1)[0])
        return out[1:] if in_column else out
    if rfctype == RFCTYPE_XSTRING:
        raw = bytes(value)
        return (b"" if in_column else b"X") + _count4(len(raw)) + raw
    if rfctype == RFCTYPE_BYTE:
        raw = bytes(value)
        width = field.uc_length if field.unicode_mode else field.nuc_length
        if len(raw) > width:
            raise ValueError(f"{field.name}: {len(raw)} bytes do not fit RAW({width})")
        return (b"" if in_column else b"N") + raw.ljust(width, b"\x00")
    if rfctype == RFCTYPE_FLOAT:
        return (b"" if in_column else b"N") + struct.pack("<d", float(value))
    return (b"" if in_column else b"N") + encode(rfctype, value, field)


def _structure_bytes(layout: TypeDesc, value: Any, path: str, depth: int) -> bytes:
    if not isinstance(value, Mapping):
        raise TypeError(f"{path}: a structure takes a dict, not {type(value).__name__}")
    out = bytearray()
    for leaf_path, leaf in _leaves(layout):
        current = _lookup(value, leaf_path, leaf)
        if leaf.rfctype == RFCTYPE_TABLE:
            out += _table_bytes(leaf, current, f"{path}-{leaf_path}", depth + 1, marker=b"K")
        else:
            out += _scalar_bytes(leaf, current, in_column=False)
    return bytes(out)


def _lookup(value: Any, path: str, leaf: FieldDesc) -> Any:
    """The value at ``OUTER-INNER`` in nested dicts, keys in any case; else initial."""
    current = value
    for part in path.split("-"):
        if not isinstance(current, Mapping):
            return _default_field_value(leaf)
        by_name = {str(k).upper(): v for k, v in current.items()}
        if part.upper() not in by_name:
            return _default_field_value(leaf)
        current = by_name[part.upper()]
    return current


def _table_metadata(layout: TypeDesc, rows: int) -> bytes:
    leaves = list(_leaves(layout))
    names = ["TABLE_LINE" if not p else p for p, _ in leaves]
    word = 0xD000 | len(leaves)
    out = struct.pack("<HH", word, 0) + _name(layout.name or "")
    out += b"".join(_descriptor(f, n) for (_, f), n in zip(leaves, names, strict=True))
    if rows < 0xFFFF:
        return out + struct.pack("<H", rows)
    return out + b"\xff\xff" + struct.pack("<Q", rows)


def _table_bytes(field: FieldDesc, value: Any, path: str, depth: int, *, marker: bytes) -> bytes:
    if depth > _MAX_DEPTH:
        raise ValueError(f"{path}: nested deeper than {_MAX_DEPTH} levels")
    layout = _layout(field, path)
    if isinstance(value, (str, bytes, Mapping)) or not isinstance(value, Iterable):
        raise TypeError(f"{path}: a table takes a list of rows, not {type(value).__name__}")
    rows = list(value)
    if not rows:
        return marker + b"\x00\x80\x00\x00"
    out = bytearray(marker + _table_metadata(layout, len(rows)))
    elementary = _elementary(layout)
    for leaf_path, leaf in _leaves(layout):

        def cell(row: Any, leaf_path: str = leaf_path, leaf: FieldDesc = leaf) -> Any:
            return row if elementary else _lookup(row, leaf_path, leaf)

        if leaf.rfctype == RFCTYPE_TABLE:
            for i, row in enumerate(rows):
                sub = _table_bytes(leaf, cell(row), f"{path}[{i}]", depth + 1, marker=b"K")
                out += sub if i == 0 else sub[1:]
            continue
        out += _column_mode(leaf)
        for row in rows:
            out += _scalar_bytes(leaf, cell(row), in_column=True)
    return bytes(out)


def _column_mode(field: FieldDesc) -> bytes:
    rfctype = field.rfctype
    if rfctype in (RFCTYPE_CHAR, RFCTYPE_DATE, RFCTYPE_TIME):
        return b"C"
    if rfctype == RFCTYPE_NUM:
        return b"G"
    if rfctype == RFCTYPE_STRING:
        return b"S"
    if rfctype == RFCTYPE_XSTRING:
        return b"X"
    return b"N"


def encode_columns(requested: Sequence[str], params: Sequence[tuple[FieldDesc, Any]]) -> bytes:
    """The body of a client's request: the parameters it wants back, then its values."""
    out = bytearray()
    for name in requested:
        out += b"T" + _name(name)
    for field, value in params:
        out += b"Q" + _name(field.name)
        if field.rfctype == RFCTYPE_TABLE:
            out += _table_bytes(field, value, field.name, 0, marker=b"D")
        elif field.rfctype == RFCTYPE_STRUCTURE:
            layout = _layout(field, field.name)
            leaves = list(_leaves(layout))
            out += b"D" + struct.pack("<H", 0x5000 | len(leaves)) + _name(layout.name or "")
            out += b"".join(_descriptor(f, p) for p, f in leaves)
            out += _structure_bytes(layout, value, field.name, 0)
        else:
            out += b"D\x01\x10" + _name(field.name) + _descriptor(field, None)
            out += _scalar_bytes(field, value, in_column=False)
    out += b"E"
    return bytes(out)
