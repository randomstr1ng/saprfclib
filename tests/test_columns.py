# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

"""Column-wise serialization (records 0x5000 / 0x5001).

Replays tests/golden/serialization/columns.json: a saprfclib session that agreed on the
column-wise serialization in its logon, against ABAP Platform 2025, and containers of the
reference client with LZ4, zlib and a table change.
"""

from __future__ import annotations

import json
import struct
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from saprfclib.columns import (
    TAG_COLUMNS_LAST,
    TAG_COLUMNS_MORE,
    as_classic,
    block_value,
    column_payload,
    column_records,
    decode_columns,
    encode_columns,
)
from saprfclib.connection import Connection, _strip_gw_header, _table_row_buffers
from saprfclib.invoke import _iter_tlv_records, tlv_record
from saprfclib.types import FieldDesc

from ._mocks import MockTransport
from .test_connection import _handshake_responses

GOLDEN = Path(__file__).parent / "golden" / "serialization"
FX = json.loads((GOLDEN / "columns.json").read_text())
FRAMES = [(f["side"], bytes.fromhex(f["hex"])) for f in FX["client"]["frames"]]


def _records(data: bytes) -> list[tuple[int, bytes]]:
    return list(_iter_tlv_records(_strip_gw_header(data) if data[:1] == b"\x06" else data))


def _call_records(frame: bytes) -> list[tuple[int, bytes]]:
    records = _records(frame)
    start = next(i for i, (t, _) in enumerate(records) if t == 0x0502)
    return records[start:]


def _connection() -> tuple[Connection, MockTransport]:
    replies = [f for side, f in FRAMES if side == "S"]
    transport = MockTransport(_handshake_responses() + replies)
    conn = Connection(transport, serialization="columns")
    conn._handshake(client="001", user="DEVELOPER", passwd="secret")
    # The live logon reply echoed the offer; the canned handshake predates it.
    conn._session.logon_reply_tags[0x0160] = b"\x21\xd1"
    return conn, transport


FLAT = {
    "C": "Ab <&>'\"é", "N": "42", "D": "20240229", "T": "130509", "P": Decimal("-12.5"),
    "F": 1.5, "I1": 7, "I2": -300, "I4": -70000, "I8": -9000000000, "X": b"\x00\xff\x10",
    "DF16": Decimal("12.50"), "DF34": Decimal("-0.001"), "TS": "2024-02-29T13:05:09.1234567",
}  # fmt: skip
ECHOED = {**FLAT, "N": "000042", "P": Decimal("-12.50"), "X": b"\x00\xff\x10\x00"}


def _session() -> tuple[list[dict[str, Any]], MockTransport, Connection]:
    conn, transport = _connection()
    rows = [
        {"RFCINT4": i, "RFCCHAR4": ["AAAA", "BBBB"][i % 2], "RFCDATA1": "x" * (i % 50)}
        for i in range(400)
    ]
    results = [
        conn.call("STFC_CONNECTION", REQUTEXT="cb-ours é"),
        conn.call(
            "STFC_STRUCTURE",
            IMPORTSTRUCT={"RFCINT4": 7, "RFCCHAR4": "ABCD", "RFCFLOAT": 1.5},
            RFCTABLE=[{"RFCINT4": 1, "RFCCHAR4": "row1"}],
        ),
        conn.call(
            "Z_SAPRFCLIB_BXML2",
            IV_TEXT="cb",
            IV_INT=41,
            IS_FLAT=FLAT,
            IT_STRS=["one", "<&>"],
            T_RET=[{"MESSAGE": "in"}],
        ),  # fmt: skip
        conn.call(
            "Z_SAPRFCLIB_DEEP",
            IS_DEEP={
                "ID": 1,
                "STR": "d1",
                "XSTR": b"\x01\x02",
                "FLAT": FLAT,
                "RETS": [{"TYPE": "S", "MESSAGE": "m"}],
            },
            IV_STR="hello",
            IS_FLAT=FLAT,
            IT_RET=[{"TYPE": "E"}],
            CS_DEEP={"ID": 5},
        ),  # fmt: skip
        conn.call("STFC_STRUCTURE", IMPORTSTRUCT={"RFCINT4": 7}, RFCTABLE=rows),
    ]
    return results, transport, conn


_RESULTS: tuple[list[dict[str, Any]], MockTransport, Connection] | None = None


def _replayed() -> tuple[list[dict[str, Any]], MockTransport]:
    global _RESULTS
    if _RESULTS is None:
        _RESULTS = _session()
    return _RESULTS[0], _RESULTS[1]


def _param(function: str, name: str) -> FieldDesc:
    """A parameter as the replayed session resolved it."""
    from saprfclib.metadata import get_function_desc

    _replayed()
    assert _RESULTS is not None
    conn = _RESULTS[2]
    desc = get_function_desc(conn, function, cache=conn._cache)
    return next(p for p in desc.parameters if p.name == name)


# --------------------------------------------------------------------------- #
# The logon
# --------------------------------------------------------------------------- #


def test_the_logon_offers_the_format_after_the_codepage() -> None:
    tlv = Connection._build_logon_request(
        client="001", user="U", passwd="p", seed=1, serialization_format=0x21D1
    )
    tags = [t for t, _ in _iter_tlv_records(tlv)]
    assert tags[2:4] == [0x0106, 0x0160]
    assert dict(_iter_tlv_records(tlv))[0x0160] == b"\x21\xd1"
    plain = Connection._build_logon_request(client="001", user="U", passwd="p", seed=1)
    assert 0x0160 not in [t for t, _ in _iter_tlv_records(plain)]


def test_an_unknown_serialization_is_refused() -> None:
    with pytest.raises(ValueError, match="serialization"):
        Connection(MockTransport([]), serialization="rows")


# --------------------------------------------------------------------------- #
# saprfclib's live session, replayed
# --------------------------------------------------------------------------- #


def test_every_request_is_the_one_sent_live() -> None:
    _, transport = _replayed()
    live = [f for side, f in FRAMES if side == "C"]
    sent = transport.sent[-len(live) :]
    assert [_call_records(f) for f in sent] == [_call_records(f) for f in live]


def test_a_call_carries_its_values_column_wise() -> None:
    live = [f for side, f in FRAMES if side == "C"]
    stfc = next(f for f in live if (0x0102, "STFC_CONNECTION".encode("utf-16-le")) in _records(f))
    tags = [t for t, _ in _call_records(stfc)]
    assert 0x0205 not in tags and 0x0201 not in tags and TAG_COLUMNS_LAST in tags
    container = decode_columns(column_payload(_records(stfc)) or b"")
    assert container.requested == ["ECHOTEXT", "RESPTEXT"]
    assert list(container.params) == ["REQUTEXT"]


def test_the_replies_decode_to_what_abap_echoed() -> None:
    (stfc, small, flat, deep, big), _ = _replayed()
    assert stfc["ECHOTEXT"] == "cb-ours é"
    assert (small["ECHOSTRUCT"]["RFCINT4"], small["ECHOSTRUCT"]["RFCCHAR4"]) == (7, "ABCD")
    assert len(small["RFCTABLE"]) == 2
    assert flat["ES_FLAT"] == ECHOED
    assert flat["ET_STRS"] == ["one", "<&>", "two"] and flat["EV_INT"] == 42
    assert [r["MESSAGE"] for r in flat["T_RET"]] == ["in", "cb"]
    assert (deep["ES_DEEP"]["STR"], deep["ES_DEEP"]["XSTR"]) == ("d1", b"\x01\x02")
    assert deep["ES_DEEP"]["FLAT"] == ECHOED and deep["ES_FLAT"]["TS"] == FLAT["TS"]
    assert [r["MESSAGE"] for r in deep["ES_DEEP"]["RETS"]] == ["m"]
    assert deep["ET_CPLX"] == [] and deep["CS_DEEP"]["ID"] == 6 and deep["EV_STR"] == "hello"
    assert len(big["RFCTABLE"]) == 401
    assert [big["RFCTABLE"][i]["RFCINT4"] for i in (0, 1, 399)] == [0, 1, 399]
    assert big["RFCTABLE"][399]["RFCCHAR4"] == "BBBB"
    assert big["RFCTABLE"][49]["RFCDATA1"] == "x" * 49


def _replies() -> list[bytes]:
    """Each reply of the session, its frames joined as the connection joins them."""
    from saprfclib.connection import _join_response_frames

    out: list[bytes] = []
    i = 0
    while i < len(FRAMES):
        if FRAMES[i][0] == "C":
            i += 1
            continue
        frames = iter([f for _, f in FRAMES[i:]])
        out.append(_join_response_frames(lambda it=frames: next(it), "reply"))
        while i < len(FRAMES) and FRAMES[i][0] == "S":
            i += 1
    return out


def test_abap_packs_columns_in_its_replies() -> None:
    import saprfclib.columns as columns

    modes: set[bytes] = set()
    original = columns._column

    def spy(reader: Any, column: Any, rows: int, depth: int) -> Any:
        if column.code != columns._TABLE:
            modes.add(bytes((reader.peek(),)))
        return original(reader, column, rows, depth)

    columns._column = spy  # type: ignore[assignment]  # observe, then restore
    try:
        for reply in _replies():
            body = column_payload(_records(reply))
            if body is not None:
                decode_columns(body)
    finally:
        columns._column = original  # type: ignore[assignment]
    # value lists, bit-packed integers, initial columns, text
    assert {b"V", b"2", b"I", b"C", b"O"} <= modes


def test_metadata_replies_read_through_the_classic_readers() -> None:
    # The PARAMS rows of Z_SAPRFCLIB_DEEP's interface, column-wise, rebuilt as the
    # classic rows of the same reply in deep_metadata.json: byte for byte but for
    # the INTLENGTH of the deep parameters, which ABAP reports differently.
    classic = json.loads((GOLDEN / "deep" / "deep_metadata.json").read_text())["replies_hex"][0]
    rows_classic = _table_row_buffers(_strip_gw_header(bytes.fromhex(classic)), "PARAMS")
    records = list(_iter_tlv_records(bytes.fromhex(FX["reference"]["deep_gfi_reply_hex"])))
    rebuilt = b"".join(tlv_record(t, v) for t, v in as_classic(records)) + tlv_record(0xFFFF)
    rows_columns = _table_row_buffers(rebuilt, "PARAMS")
    assert len(rows_classic) == len(rows_columns) == 11
    intlength = slice(192, 196)
    for a, b in zip(rows_classic, rows_columns, strict=True):
        assert (
            a[: intlength.start] + a[intlength.stop :] == b[: intlength.start] + b[intlength.stop :]
        )


# --------------------------------------------------------------------------- #
# The reference client's containers
# --------------------------------------------------------------------------- #


def _reference(key: str) -> list[tuple[int, bytes]]:
    return list(_iter_tlv_records(bytes.fromhex(FX["reference"][key])))


def _stfc_table() -> FieldDesc:
    return _param("STFC_STRUCTURE", "RFCTABLE")


def test_an_lz4_container_decodes() -> None:
    records = _reference("lz4_request_hex")
    assert records[0][1][10:12] == b"\xd1\x61"  # LZ4
    rows = block_value(
        _stfc_table(), decode_columns(column_payload(records) or b"").params["RFCTABLE"]
    )
    assert len(rows) == 400
    assert [(r["RFCINT4"], r["RFCCHAR4"], r["RFCINT2"]) for r in rows[:3]] == [
        (0, "AAAA", 0), (1, "BBBB", 1), (2, "CCCC", 2),
    ]  # fmt: skip
    assert rows[30]["RFCDATE"] == "20240103" and rows[13]["RFCTIME"] == "130000"


def test_a_zlib_container_decodes_and_ends_with_w() -> None:
    records = _reference("zlib_reply_hex")
    assert records[0][1][10:12] == b"\xd0\xa3"
    body = column_payload(records) or b""
    assert body.endswith(b"EW")
    assert "PARAMS" in decode_columns(body).params


def test_a_change_to_a_table_is_refused() -> None:
    with pytest.raises(NotImplementedError, match="change to a table"):
        decode_columns(column_payload(_reference("change_reply_hex")) or b"")


# --------------------------------------------------------------------------- #
# The codec
# --------------------------------------------------------------------------- #


def test_a_long_body_is_cut_into_records_of_27994_bytes() -> None:
    body = b"T" + bytes((5,)) + b"PARAM" + b"E" + bytes(70000)
    records = [rec for r in column_records(body) for rec in _iter_tlv_records(r)]
    assert [t for t, _ in records] == [TAG_COLUMNS_MORE, TAG_COLUMNS_MORE, TAG_COLUMNS_LAST]
    assert [len(v) for _, v in records][:2] == [27994, 27994]
    assert [v[:1] for _, v in records] == [b"^", b"^", b"$"]
    assert column_payload(records) == body


@settings(max_examples=60, deadline=None)
@given(
    c=st.text(
        st.characters(exclude_characters="\x00", exclude_categories=("Cs",)), max_size=10
    ).map(str.rstrip),
    i8=st.integers(min_value=-(2**63), max_value=2**63 - 1),
    f=st.floats(allow_nan=False, allow_infinity=False),
    x=st.binary(max_size=4),
    n=st.integers(min_value=0, max_value=999999),
)
def test_what_is_encoded_decodes_to_the_same_value(
    c: str, i8: int, f: float, x: bytes, n: int
) -> None:
    flat = _param("Z_SAPRFCLIB_BXML2", "IS_FLAT")
    value = {"C": c, "I8": i8, "F": f, "X": x, "N": str(n)}
    body = encode_columns([], [(flat, value)])
    back = block_value(flat, decode_columns(body).params["IS_FLAT"])
    assert (back["I8"], back["F"], back["X"], back["N"]) == (i8, f, x.ljust(4, b"\x00"), f"{n:06d}")
    assert back["C"] == c[:10].rstrip() or len(c.encode("utf-16-le")) > 20


@pytest.mark.parametrize(
    ("records", "match"),
    [
        ([(TAG_COLUMNS_LAST, b"$Hxx")], "no header"),
        ([(TAG_COLUMNS_LAST, b"#H" + bytes(12))], "starts with"),
        ([(TAG_COLUMNS_MORE, b"^H" + bytes(8) + struct.pack("<HH", 0x21D1, 1) + b"E")], "no last"),
        ([(TAG_COLUMNS_LAST, b"$H" + bytes(8) + struct.pack("<HH", 0x61D1, 0) + b"xx")], "LZ4"),
        ([(TAG_COLUMNS_LAST, b"$H" + bytes(8) + struct.pack("<HH", 0xA3D1, 0) + b"xx")], "zlib"),
    ],
)
def test_a_malformed_container_is_refused(records: list[tuple[int, bytes]], match: str) -> None:
    with pytest.raises(ValueError, match=match):
        column_payload(records)


@pytest.mark.parametrize(
    ("body", "match"),
    [
        (b"Z", "unknown token"),
        (b"Q\x01AD\x01\x10\x01A\x06\x02\x00C\x05\x80ab", "ends inside"),
        (b"Q\x01AD\x01\x10\x01A\x0f", "type code"),
    ],
)
def test_a_malformed_body_is_refused(body: bytes, match: str) -> None:
    with pytest.raises((ValueError, NotImplementedError), match=match):
        decode_columns(body)


def test_websocket_rfc_refuses_the_column_wise_serialization() -> None:
    import saprfclib

    with pytest.raises(ValueError, match="WebSocket"):
        saprfclib.connect(
            ashost="", sysnr="00", client="001", wshost="ws.example", serialization="columns"
        )


# --------------------------------------------------------------------------- #
# zlib both ways (serialization="columns-zlib")
# --------------------------------------------------------------------------- #

ZFRAMES = [(f["side"], bytes.fromhex(f["hex"])) for f in FX["client_zlib"]["frames"]]


def test_a_zlib_session_deflates_every_call_and_is_answered_deflated() -> None:
    transport = MockTransport(_handshake_responses() + [f for side, f in ZFRAMES if side == "S"])
    conn = Connection(transport, serialization="columns-zlib")
    conn._handshake(client="001", user="DEVELOPER", passwd="secret")
    conn._session.logon_reply_tags[0x0160] = b"\xa3\xd1"
    rows = [
        {"RFCINT4": i, "RFCCHAR4": ["AAAA", "BBBB"][i % 2], "RFCDATA1": "x" * (i % 50)}
        for i in range(400)
    ]
    assert conn.call("STFC_CONNECTION", REQUTEXT="cb-zlib")["ECHOTEXT"] == "cb-zlib"
    table = conn.call("STFC_STRUCTURE", IMPORTSTRUCT={"RFCINT4": 7}, RFCTABLE=rows)["RFCTABLE"]
    assert len(table) == 401 and table[399]["RFCINT4"] == 399
    live = [f for side, f in ZFRAMES if side == "C"]
    sent = transport.sent[-len(live) :]

    def calls(frames: list[bytes]) -> list[tuple[Any, ...]]:
        out = []
        for frame in frames:
            records = _call_records(frame)
            body = column_payload(records)
            header = next((v[10:12] for t, v in records if t in (0x5000, 0x5001)), b"")
            out.append(([r for r in records if r[0] not in (0x5000, 0x5001)], header, body))
        return out

    # Compared decompressed: deflate output may differ between zlib builds.
    assert calls(sent) == calls(live)
    call_headers = [h for _, h, body in calls(live) if body is not None]
    assert call_headers == [b"\xd1\xa3", b"\xd1\xa3"]  # the two calls, deflated
    replies = [f for side, f in ZFRAMES if side == "S"]
    assert next(v for t, v in _records(replies[-1]) if t == TAG_COLUMNS_LAST)[10:12] == b"\xd0\xa3"


def test_a_zlib_container_round_trips() -> None:
    from saprfclib.columns import FORMAT_ZLIB

    body = b"T" + bytes((5,)) + b"PARAM" + b"E" + bytes(90000)
    records = [rec for r in column_records(body, fmt=FORMAT_ZLIB) for rec in _iter_tlv_records(r)]
    assert records[0][1][10:14] == b"\xd1\xa3\x00\x00" and records[0][1][14:15] == b"G"
    assert column_payload(records) == body + b"W"
