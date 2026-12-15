# SPDX-License-Identifier: MPL-2.0
"""A wRFC LOGON reply can authenticate and fail at the same time.

Captured on A4H kernel 793. The reply to a LOGON carrying an embedded RFCPING is
1118 bytes and contains both halves at once::

    0x0450 'A4H'  0x0452 '00'  0x0453 'vhcala4hci'      <- auth, filled in
    0x0418 ';W=SAPLSYSU,E=163,H=3,N=3;S=RFCPING,...'    <- ABAP call stack
    0x0415 '00'   0x0416 'X'   0x0417 '341'
    0x0403 'CALL_FUNCTION_RECEIVE_ERROR'
    0x0402 'Error when receiving data for an RFC.'

The auth tags are populated whether or not the embedded call ran, so a reader
that checks only for a sys_id sees a clean logon. That is what the library did:
declared the session ready, sent an invoke into it, and the work process took a
short dump -- which came back as a WebSocket close reading
``RABAX_STATE:Error when receiving data for an RFC.``

The ``163`` in issue #14 lives in the 0x0418 breadcrumb. It had been hardcoded at
two sites and used as a fallback at a third, never read. A constant that happens
to be correct is still a defect: it reports 163 for failures that are not 163.
"""

from __future__ import annotations

from pathlib import Path

from saprfclib.connection import _ws_logon_failure, _ws_parse_logon_response

FIXTURE = Path(__file__).parent / "golden" / "framing" / "wrfc_logon_receive_error.bin"


def test_the_reply_authenticates_which_is_why_the_failure_was_missed() -> None:
    """Both halves are true at once; that is the whole trap."""
    attrs = _ws_parse_logon_response(FIXTURE.read_bytes())
    assert attrs is not None
    assert attrs.sys_id == "A4H"
    assert attrs.sys_number == "00"
    assert attrs.kernel_rel == "793"


def test_the_embedded_call_failure_is_detected() -> None:
    failure = _ws_logon_failure(FIXTURE.read_bytes())
    assert failure is not None
    assert failure.msg_class == "00"
    assert failure.msg_type == "X"  # short dump / abort
    assert failure.msg_number == "341"


def test_the_e_code_is_read_from_the_breadcrumb_not_assumed() -> None:
    """163 comes out of 0x0418, where the server put it.

    The point is not the value -- it is that the value now has a source. A
    hardcoded 163 reports 163 for every failure, including the ones that are not.
    """
    text = str(_ws_logon_failure(FIXTURE.read_bytes()))
    assert "163" in text
    assert "CALL_FUNCTION_RECEIVE_ERROR" in text
    assert "Error when receiving data for an RFC." in text


def test_a_reply_without_an_exception_yields_none() -> None:
    """Otherwise every successful logon would raise.

    None and a failure have to stay distinguishable, or the fix for reading an
    error as success becomes reading a success as error.
    """
    import struct

    from saprfclib.invoke import tlv_record as tr

    clean = (
        tr(0x0450, "A4H".encode("utf-16-le"))
        + tr(0x0452, "00".encode("utf-16-le"))
        + struct.pack(">HH", 0xFFFF, 0)
    )
    assert _ws_logon_failure(clean) is None


def test_both_logon_paths_check_for_the_embedded_failure() -> None:
    """The fix was applied to one call site first and needed to be at both.

    _call_bootstrap raises the failure; _ws_direct_logon_call falls back to
    classic TCP. Different responses, same precondition -- and the direct path is
    where missing it costs the most, because it would go on to send an invoke
    into a dead session and provoke an ABAP short dump on the server for every
    connection attempt.

    Asserted structurally rather than behaviourally: exercising either path needs
    a live WebSocket endpoint, and a check that silently stops being called is
    exactly what this is guarding against.
    """
    import inspect

    from saprfclib import connection

    for name in ("_call_bootstrap", "_ws_direct_logon_call"):
        src = inspect.getsource(getattr(connection.Connection, name))
        if "_ws_parse_logon_response" not in src:
            continue
        assert "_ws_logon_failure" in src, (
            f"{name} parses a wRFC LOGON reply without checking whether it carries "
            f"an embedded failure"
        )


# --------------------------------------------------------------------------- #
# The rebuilt frame, accepted
# --------------------------------------------------------------------------- #

ACCEPTED = Path(__file__).parent / "golden" / "framing" / "wrfc_logon_accepted.bin"


def test_the_rebuilt_logon_is_accepted() -> None:
    """The counterpart to the failure fixture: same system, frame rebuilt.

    Captured from a LOGON this library built, after the shape was corrected. The
    old frame drew a 1118-byte reply carrying CALL_FUNCTION_RECEIVE_ERROR; this
    one draws 632 bytes with no embedded exception and a zero return code.
    """
    raw = ACCEPTED.read_bytes()
    assert _ws_logon_failure(raw) is None

    attrs = _ws_parse_logon_response(raw)
    assert attrs is not None
    assert attrs.sys_id == "TST"
    assert attrs.kernel_rel == "793"


def test_the_accepted_reply_carries_a_result_not_just_an_acknowledgement() -> None:
    """The LOGON runs the function named in its own 0x0102.

    0x0503 present, 0x0417 absent and 0x0420 zero is the success shape documented
    in framing.md -- so for a parameterless function the LOGON is the whole call,
    not a step before it.
    """
    import struct

    raw = ACCEPTED.read_bytes()
    tags, pos, n = set(), 0, len(raw)
    while pos + 4 <= n:
        tag, ln = struct.unpack_from(">HH", raw, pos)
        pos += 4
        if tag == 0xFFFF:
            break
        if ln == 0xFFFF:
            ln = struct.unpack_from(">I", raw, pos)[0]
            pos += 4
        tags.add(tag)
        pos += ln
        if pos + 2 <= n and struct.unpack_from(">H", raw, pos)[0] == tag:
            pos += 2

    assert 0x0503 in tags, "success marker"
    assert 0x0417 not in tags, "exception marker must be absent"
    assert 0x0420 in tags, "return code"


# --------------------------------------------------------------------------- #
# The kernel-916 refusal and allow_restricted_logon (#130)
# --------------------------------------------------------------------------- #

REPEAT_LOGON = Path(__file__).parent / "golden" / "framing" / "wrfc_logon_repeat_logon.json"


def _repeat_logon_reply() -> bytes:
    import json

    return bytes.fromhex(json.loads(REPEAT_LOGON.read_text())["reply_hex"])


def test_the_kernel_916_refusal_is_detected() -> None:
    reply = _repeat_logon_reply()
    attrs = _ws_parse_logon_response(reply)
    assert attrs is not None and attrs.sys_id == "A4H" and attrs.kernel_rel == "916"
    failure = _ws_logon_failure(reply)
    assert failure is not None
    assert "Name or password is incorrect (repeat logon)" in str(failure)


def _refused(reply: bytes, *, allow: bool) -> str:
    from saprfclib.connection import Connection

    from ._mocks import MockTransport

    conn = Connection(MockTransport([]), allow_restricted_logon=allow)
    failure = _ws_logon_failure(reply)
    assert failure is not None
    try:
        conn._ws_logon_refused(failure, _ws_parse_logon_response(reply), reply)
    except type(failure):
        # The attributes are kept, so they can still be read after the failure.
        assert conn._session.attributes is not None
        return "raised"
    return "kept"


def test_allow_restricted_logon_does_not_keep_a_dead_wrfc_session() -> None:
    # Both refusals on record leave a session that cannot carry a call: on 793 an
    # invoke made the work process dump, on 916 the server closed the WebSocket at
    # the next call (live, 2026-12-15). So the flag changes nothing here.
    for reply in (FIXTURE.read_bytes(), _repeat_logon_reply()):
        assert _refused(reply, allow=False) == "raised"
        assert _refused(reply, allow=True) == "raised"


def test_the_fallback_to_classic_rfc_is_announced() -> None:
    import inspect

    from saprfclib.connection import Connection

    src = inspect.getsource(Connection._ws_classic_fallback)
    assert "warnings.warn(" in src and "_logger.warning(" in src


PLAIN = Path(__file__).parent / "golden" / "framing" / "wrfc_plain_http_session.json"


def test_the_refusal_names_the_server_setting_that_causes_it() -> None:
    text = str(_ws_logon_failure(_repeat_logon_reply()))
    assert "rfc/websocket/external_active" in text
    # The kernel-793 failure is an exception in the embedded call, not this refusal.
    assert "external_active" not in str(_ws_logon_failure(FIXTURE.read_bytes()))


def test_a_logon_the_server_accepted_carries_no_failure_and_reads_as_utf16() -> None:
    import json

    reply = bytes.fromhex(json.loads(PLAIN.read_text())["logon_reply_hex"])
    assert _ws_logon_failure(reply) is None
    attrs = _ws_parse_logon_response(reply)
    # This reply is UTF-16LE, the refused one single-byte: each says so in 0x0016.
    assert (attrs.sys_id, attrs.kernel_rel, attrs.partner_host) == ("A4H", "916", "vhcala4hci")


# --------------------------------------------------------------------------- #
# Table changes in a wRFC reply
# --------------------------------------------------------------------------- #

CHANGES = Path(__file__).parent / "golden" / "framing" / "wrfc_table_changes.json"


def _field(d: dict) -> object:
    from saprfclib.types import FieldDesc, TypeDesc

    td = d.get("type_desc")
    type_desc = (
        TypeDesc(td["name"], [_field(f) for f in td["fields"]], td["nuc_size"], td["uc_size"])
        if td
        else None
    )
    kw = {k: v for k, v in d.items() if k != "type_desc"}
    return FieldDesc(type_desc=type_desc, **kw)


def test_a_wrfc_reply_with_table_changes_returns_the_whole_table() -> None:
    import json

    from saprfclib.invoke import dm_table_ids, parse_invoke_response
    from saprfclib.types import FunctionDesc

    fx = json.loads(CHANGES.read_text())
    desc = FunctionDesc("STFC_STRUCTURE", [_field(p) for p in fx["descriptor"]])
    reply, sent = bytes.fromhex(fx["reply_hex"]), fx["sent"]
    # Without the DM ids and the rows sent, the change is dropped with the table.
    assert "RFCTABLE" not in parse_invoke_response(reply, desc)
    result = parse_invoke_response(reply, desc, dm_table_ids(desc, sent), sent)
    rows = [[r["RFCINT4"], r["RFCCHAR4"]] for r in result["RFCTABLE"]]
    assert rows == fx["result_rows"]


def test_both_wrfc_call_paths_hand_the_parser_the_table_ids() -> None:
    import inspect

    from saprfclib.connection import Connection

    for name in ("call", "_ws_direct_logon_call"):
        src = inspect.getsource(getattr(Connection, name))
        ws = src[src.index("_build_ws_invoke_frame") :]
        call = ws[ws.index("parse_invoke_response(") :][:200]
        assert "dm_table_ids(" in call, name
