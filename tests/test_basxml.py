# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

"""Binary basXML: a call's values as one tokenised document (#18).

Replays tests/golden/serialization/basxml.json: saprfclib, the reference client and
the reference server calling and answering a module marked for basXML on ABAP Platform
2025, and ABAP calling it through a destination with basXML switched on.
"""

from __future__ import annotations

import json
import zlib
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from saprfclib.basxml import (
    TAG_BXML_HEADER,
    BxmlNode,
    _read_int,
    _write_int,
    bxml_body,
    bxml_records,
    decode_bxml,
    decode_bxml_parameter,
    encode_bxml,
)
from saprfclib.codec import RFCTYPE_CHAR, RFCTYPE_STRUCTURE
from saprfclib.connection import Connection, _strip_gw_header
from saprfclib.invoke import _iter_tlv_records, build_invoke_request, tlv_record
from saprfclib.server import RfcServer
from saprfclib.types import FieldDesc, FunctionDesc, TypeDesc

from ._mocks import MockTransport
from .test_connection import _handshake_responses

FX = json.loads((Path(__file__).parent / "golden" / "serialization" / "basxml.json").read_text())


def _hex(text: str) -> bytes:
    return bytes.fromhex(text)


def _records(data: bytes) -> list[tuple[int, bytes]]:
    return list(_iter_tlv_records(_strip_gw_header(data) if data[:1] == b"\x06" else data))


def _connection(*after: bytes, basxml: bool = True) -> tuple[Connection, MockTransport]:
    replies = [_hex(h) for h in FX["client"]["metadata_replies_hex"]]
    transport = MockTransport(_handshake_responses() + replies + list(after))
    conn = Connection(transport, basxml=basxml)
    conn._handshake(client="001", user="DEVELOPER", passwd="secret")
    return conn, transport


_DESC: FunctionDesc | None = None


def _desc() -> FunctionDesc:
    """Z_SAPRFCLIB_BXML2's interface, resolved from the captured metadata replies."""
    global _DESC
    if _DESC is None:
        conn, _ = _connection()
        _DESC = conn._call_bootstrap("Z_SAPRFCLIB_BXML2")
    return _DESC


def _param(name: str) -> FieldDesc:
    return next(p for p in _desc().parameters if p.name == name)


def _values() -> dict[str, Any]:
    v = json.loads(json.dumps(FX["client"]["values"]))
    flat = v["IS_FLAT"]
    flat["P"], flat["DF16"], flat["DF34"] = (Decimal(flat[k]) for k in ("P", "DF16", "DF34"))
    flat["X"] = _hex(flat["X"])
    return dict(v)


# The values saprfclib's live call got back (basxml.json, "client").
_ECHOED_FLAT = {
    "C": "Ab <&>'\"é", "N": "000042", "D": "20240229", "T": "130509",
    "P": Decimal("-12.50"), "F": 1.5, "I1": 7, "I2": -300, "I4": -70000, "I8": -9000000000,
    "X": b"\x00\xff\x10\x00", "DF16": Decimal("12.50"), "DF34": Decimal("-0.001"),
    "TS": "2024-02-29T13:05:09.1234567",
}  # fmt: skip


# --------------------------------------------------------------------------- #
# Metadata: the module says it takes basXML
# --------------------------------------------------------------------------- #


def test_the_interface_reply_marks_the_module_for_basxml() -> None:
    assert _desc().basxml is True
    gfi = _records(_hex(FX["client"]["metadata_replies_hex"][0]))
    pairs = [
        (n.decode("utf-16-le"), v)
        for (t, n), (_, v) in zip(gfi, gfi[1:], strict=False)
        if t == 0x0201
    ]
    assert ("REMOTE_BASXML_SUPPORTED", "X".encode("utf-16-le")) in pairs


def test_the_interface_request_declares_the_flag_first() -> None:
    conn, transport = _connection()
    conn._call_bootstrap("Z_SAPRFCLIB_BXML2")
    gfi = "RFC_GET_FUNCTION_INTERFACE".encode("utf-16-le")
    sent = next(r for r in map(_records, transport.sent[-5:]) if (0x0102, gfi) in r)
    declared = [v.decode("utf-16-le") for t, v in sent if t == 0x0205]
    assert declared == ["REMOTE_BASXML_SUPPORTED", "PARAMS"]


# --------------------------------------------------------------------------- #
# saprfclib as a client
# --------------------------------------------------------------------------- #


def _call_records(frame: bytes) -> list[tuple[int, bytes]]:
    """A request's records from its call start (0x0502) on."""
    records = _records(frame)
    start = next(i for i, (t, _) in enumerate(records) if t == 0x0502)
    return records[start:]


def test_a_call_is_sent_as_the_live_basxml_request() -> None:
    conn, transport = _connection(_hex(FX["client"]["reply_hex"]))
    result = conn.call("Z_SAPRFCLIB_BXML2", **_values())
    assert _call_records(transport.sent[-1]) == _call_records(_hex(FX["client"]["request_hex"]))
    tags = [t for t, _ in _call_records(transport.sent[-1])]
    assert 0x0201 not in tags and 0x0301 not in tags  # every value is in the document
    assert [t for t in tags if 0x4000 <= t <= 0x4004] == [0x4000, 0x4001, 0x4004]
    assert result["ES_FLAT"] == _ECHOED_FLAT
    assert result["EV_INT"] == 42 and result["EV_TEXT"] == "ours-bx"
    assert result["ET_STRS"] == ["one", "<&>", "two"]
    assert [r["MESSAGE"] for r in result["T_RET"]] == ["in", "ours-bx"]


def test_basxml_false_keeps_the_classic_records() -> None:
    conn, transport = _connection(basxml=False)
    request = build_invoke_request("Z_SAPRFCLIB_BXML2", _desc(), {"IV_TEXT": "x"}, basxml=False)
    assert TAG_BXML_HEADER not in [t for t, _ in _iter_tlv_records(request)]
    assert conn._basxml is False


def test_the_reply_is_deflated_and_carries_every_parameter() -> None:
    reply = _records(_hex(FX["client"]["reply_hex"]))
    header = next(v for t, v in reply if t == TAG_BXML_HEADER)
    assert header == b"\x01\x01"  # ABAP deflates what it answers a client
    params = decode_bxml(bxml_body(reply) or b"")
    assert list(params) == ["ES_FLAT", "ET_STRS", "EV_INT", "EV_TEXT", "T_RET"]
    # ABAP names a TABLES row after its line type, the reference after "item".
    assert {row.name for row in params["T_RET"].children} == {"BAPIRET2"}


# --------------------------------------------------------------------------- #
# The reference client
# --------------------------------------------------------------------------- #


def test_the_reference_clients_request_decodes() -> None:
    records = list(_iter_tlv_records(_hex(FX["reference_client"]["request_records_hex"])))
    assert records[0] == (TAG_BXML_HEADER, b"\x01\x01")
    params = decode_bxml(bxml_body(records) or b"")
    values = {name: decode_bxml_parameter(_param(name), node) for name, node in params.items()}
    assert values["IT_STRS"] == ["one"] and values["IV_INT"] == 41
    assert values["IV_TEXT"] == "ref-bx" and values["T_RET"] == []
    # An untouched structure goes as an empty element: the initial structure.
    assert params["IS_FLAT"].children == []
    assert values["IS_FLAT"]["TS"] is None and values["IS_FLAT"]["N"] == "000000"


def test_abaps_reply_to_the_reference_client_decodes() -> None:
    records = list(_iter_tlv_records(_hex(FX["reference_client"]["abap_reply_records_hex"])))
    params = decode_bxml(bxml_body(records) or b"")
    es_flat = decode_bxml_parameter(_param("ES_FLAT"), params["ES_FLAT"])
    # ABAP writes an initial RAW and UTCLONG as an element without a value.
    assert params["ES_FLAT"].children[10].data is None
    assert es_flat["X"] == bytes(4) and es_flat["TS"] is None and es_flat["P"] == Decimal("0.00")
    t_ret = decode_bxml_parameter(_param("T_RET"), params["T_RET"])
    assert [r["MESSAGE"] for r in t_ret] == ["ref-bx"]


def test_an_initial_utclong_is_written_as_abap_writes_it() -> None:
    # The reference client wrote it as a timestamp of zeros and ABAP refused the call.
    refused = decode_bxml(_hex(FX["reference_client"]["refused_document_hex"]))
    assert refused["IS_FLAT"].children[-1].text == "0000-00-00T00:00:00.0000000Z"
    ours = encode_bxml([(_param("IS_FLAT"), {"C": "x"})])
    ts = decode_bxml(ours)["IS_FLAT"].children[-1]
    assert (ts.name, ts.text, ts.data) == ("TS", None, None)


# --------------------------------------------------------------------------- #
# saprfclib as a server
# --------------------------------------------------------------------------- #


def _server() -> tuple[RfcServer, list[dict[str, Any]]]:
    server = RfcServer({"program_id": "ZTEST", "gwhost": "gw.example", "gwserv": "sapgw00"})
    seen: list[dict[str, Any]] = []

    @server.function("Z_SAPRFCLIB_BXML2", _desc())
    def _echo(req: dict[str, Any]) -> dict[str, Any]:
        seen.append(req)
        return {
            "EV_TEXT": req["IV_TEXT"], "EV_INT": req["IV_INT"] + 1, "ES_FLAT": req["IS_FLAT"],
            "ET_STRS": [*req["IT_STRS"], "two"], "T_RET": [*req["T_RET"], {"MESSAGE": "srv"}],
        }  # fmt: skip

    return server, seen


def test_the_server_reads_abaps_basxml_call() -> None:
    server, seen = _server()
    request = _hex(FX["server"]["saprfclib"]["request_hex"])
    assert next(v for t, v in _records(request) if t == TAG_BXML_HEADER) == b"\x01\x00"
    server.dispatch_inbound(request)
    assert seen[0]["IS_FLAT"] == {**_ECHOED_FLAT, "C": "Ab <&>'\""}
    assert seen[0]["IT_STRS"] == ["one", "<&>"] and seen[0]["IV_INT"] == 41
    assert [r["MESSAGE"] for r in seen[0]["T_RET"]] == ["row-in"]


def test_the_server_answers_as_it_answered_live() -> None:
    server, _ = _server()
    reply = server.dispatch_inbound(_hex(FX["server"]["saprfclib"]["request_hex"]))
    assert reply == _hex(FX["server"]["saprfclib"]["reply_hex"])


def test_the_servers_document_is_the_reference_servers_but_for_the_float_form() -> None:
    server, _ = _server()
    ours = bxml_body(
        _records(server.dispatch_inbound(_hex(FX["server"]["reference"]["request_hex"])))
    )
    reference = bxml_body(_records(_hex(FX["server"]["reference"]["reply_hex"])))
    assert ours is not None and reference is not None
    # The reference writes 1.5, saprfclib the form plain XML uses; ABAP read both
    # (the reply above, and live echoes of 1.5, -1e-300, 2.5e300, 0.1, 1/3, 5e-324).
    assert ours == reference.replace(b"T\x031.5", b"T\x161.5000000000000000E+00")


def test_a_classic_call_is_still_answered_classically() -> None:
    server, _ = _server()
    request = b"".join(
        [
            tlv_record(0x0502),
            tlv_record(0x0102, "Z_SAPRFCLIB_BXML2".encode("utf-16-le")),
            tlv_record(0x0201, b"I\x00V\x00_\x00I\x00N\x00T\x00"),
            tlv_record(0x0203, (7).to_bytes(4, "little")),
            tlv_record(0xFFFF),
        ]
    )
    server._registry["Z_SAPRFCLIB_BXML2"] = (_desc(), lambda req: {"EV_INT": req["IV_INT"]})
    reply = server.dispatch_inbound(request)
    assert TAG_BXML_HEADER not in [t for t, _ in _iter_tlv_records(reply)]


# --------------------------------------------------------------------------- #
# The codec
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    ("value", "raw"),
    [(0, "00"), (127, "7f"), (128, "c280"), (2047, "dfbf"), (2048, "e0a080"),
     (65535, "efbfbf"), (65536, "f0908080"), (2**31 - 1, "fdbfbfbfbfbf")],
)  # fmt: skip
def test_integers_are_coded_like_utf8(value: int, raw: str) -> None:
    assert _write_int(value) == _hex(raw)
    assert _read_int(_hex(raw), 0) == (value, len(raw) // 2)


@given(st.integers(min_value=0, max_value=2**31 - 1))
def test_every_integer_round_trips(value: int) -> None:
    raw = _write_int(value)
    assert _read_int(raw, 0) == (value, len(raw))


def test_a_long_document_is_cut_into_16384_byte_pieces() -> None:
    body = encode_bxml([(_param("IT_STRS"), ["x" * 40000])])
    for deflate in (False, True):
        records = list(bxml_records(body, deflate=deflate))
        parsed = [rec for r in records for rec in _iter_tlv_records(r)]
        assert {len(v) for _, v in parsed[1:-2]} <= {16384}
        assert bxml_body(parsed) == body


def _flat() -> TypeDesc:
    layout = _param("IS_FLAT").type_desc
    assert layout is not None
    return layout


@settings(max_examples=60, deadline=None)
@given(
    c=st.text(st.characters(codec="utf-8", exclude_characters="\x00"), max_size=10).map(str.rstrip),
    i8=st.integers(min_value=-(2**63), max_value=2**63 - 1),
    f=st.floats(allow_nan=False, allow_infinity=False),
    x=st.binary(max_size=4),
    strs=st.lists(
        st.text(st.characters(exclude_characters="\x00", exclude_categories=("Cs",)), max_size=30),
        max_size=4,
    ),
)
def test_what_is_encoded_decodes_to_the_same_value(
    c: str, i8: int, f: float, x: bytes, strs: list[str]
) -> None:
    flat = {"C": c, "I8": i8, "F": f, "X": x}
    body = encode_bxml([(_param("IS_FLAT"), flat), (_param("IT_STRS"), strs)])
    params = decode_bxml(body)
    back = decode_bxml_parameter(_param("IS_FLAT"), params["IS_FLAT"])
    assert (back["I8"], back["F"], back["X"]) == (i8, f, x.ljust(4, b"\x00"))
    assert back["C"] == c[: len(c)]
    assert decode_bxml_parameter(_param("IT_STRS"), params["IT_STRS"]) == strs


_HEAD = encode_bxml([])[:-2]  # the shared header, <values> open


@pytest.mark.parametrize(
    ("body", "error", "match"),
    [
        (b"BXMX", ValueError, "not BXML"),
        (_HEAD + b"Q>>", ValueError, "unknown token"),
        (_HEAD + b">+\x04heap<\x09\x02>>", NotImplementedError, "heap"),
        (_HEAD + b"+\x01A<\x09\x01+\x04href@\x0a\x01A\x02#1>>>", NotImplementedError, "href"),
        (_HEAD + b"+\x01T<\x09\x01+\x05lines@\x0a\x03A\x012>>>", ValueError, None),
        (_HEAD + b"<\x30\x01>>>", ValueError, "before it is defined"),
        (_HEAD + b"+\x01A<\x09\x01T\x05ab", ValueError, "ends inside a value"),
        (_HEAD + b"+\x01A<\x09\x01>>", ValueError, "never closed"),
        (_HEAD + b"+\x01A<\x09\x01T\x01aB\x01b>>>", ValueError, "two values"),
    ],
)
def test_a_malformed_document_is_refused(
    body: bytes, error: type[Exception], match: str | None
) -> None:
    with pytest.raises(error, match=match):
        params = decode_bxml(body)
        for name, node in params.items():
            decode_bxml_parameter(_param("IT_STRS") if name == "T" else _param("IV_TEXT"), node)


def test_the_records_are_checked() -> None:
    body = encode_bxml([])
    head, *pieces, end = [rec for r in bxml_records(body) for rec in _iter_tlv_records(r)]
    with pytest.raises(ValueError, match="no 0x4004"):
        bxml_body([head, *pieces])
    with pytest.raises(NotImplementedError, match="header"):
        bxml_body([(TAG_BXML_HEADER, b"\x02\x00"), *pieces, end])
    with pytest.raises(ValueError, match="announces"):
        bxml_body([(TAG_BXML_HEADER, b"\x01\x01"), *pieces, end])
    deflated = zlib.compressobj(6, zlib.DEFLATED, -15)
    cut = (deflated.compress(body) + deflated.flush())[:-4]
    with pytest.raises(ValueError, match="cut short"):
        bxml_body([(TAG_BXML_HEADER, b"\x01\x01"), (0x4002, cut), end])
    assert bxml_body([(0x0102, b"x")]) is None


def test_a_name_starting_with_xml_is_refused() -> None:
    field = FieldDesc("XMLDATA", RFCTYPE_CHAR, 4, 0, 8, 0, 0)
    with pytest.raises(NotImplementedError, match="XML"):
        encode_bxml([(field, "x")])


def test_a_structure_component_the_layout_lacks_is_refused() -> None:
    layout = TypeDesc("S", [FieldDesc("A", RFCTYPE_CHAR, 1, 0, 2, 0, 0)], 1, 2)
    field = FieldDesc("S", RFCTYPE_STRUCTURE, 1, 0, 2, 0, 0, type_desc=layout)
    node = BxmlNode("S", [BxmlNode("B", text="x")])
    with pytest.raises(ValueError, match="invalidate_metadata"):
        decode_bxml_parameter(field, node)


def test_every_captured_document_starts_with_the_same_header() -> None:
    header = encode_bxml([])[:-2]
    sources = [
        _hex(FX["client"]["request_hex"]),
        _hex(FX["client"]["reply_hex"]),
        _hex(FX["reference_client"]["request_records_hex"]),
        _hex(FX["reference_client"]["abap_reply_records_hex"]),
        *(
            _hex(FX["server"][who][key])
            for who in ("reference", "saprfclib")
            for key in ("request_hex", "reply_hex")
        ),
    ]
    documents = [bxml_body(_records(s)) for s in sources]
    documents.append(_hex(FX["reference_client"]["refused_document_hex"]))
    assert len(header) == 144
    assert all(d is not None and d.startswith(header) for d in documents)


def test_a_continued_text_may_cut_a_character_in_two() -> None:
    word = "Grüße".encode()
    cut = word.index(b"\xc3") + 1  # inside the two bytes of the u-umlaut
    body = _HEAD + b"+\x01A<\x09\x01T" + bytes((cut,)) + word[:cut]
    body += b"T" + bytes((len(word) - cut,)) + word[cut:] + b">>>"
    node = decode_bxml(body)["A"]
    assert node.text == "Grüße"
    assert decode_bxml_parameter(_param("IV_TEXT"), node) == "Grüße"
