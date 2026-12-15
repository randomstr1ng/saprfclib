# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

"""An empty DATE or TIME is sent as ABAP's initial value, all zeros.

Replays tests/golden/serialization/initial_date_time.json: the reference client sends an
unset DATS as ``00000000`` and TIMS as ``000000``; saprfclib sent blanks, which ABAP stored
as blanks and which BAPI_USER_CREATE1 refused as "Invalid date".
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from saprfclib.codec import RFCTYPE_DATE, RFCTYPE_TIME, _default_field_value, decode, encode
from saprfclib.types import FieldDesc

FX = json.loads(
    (Path(__file__).parent / "golden" / "serialization" / "initial_date_time.json").read_text()
)
DATE = FieldDesc("D", RFCTYPE_DATE, 8, 32, 16, 32, 0)
TIME = FieldDesc("T", RFCTYPE_TIME, 6, 48, 12, 48, 0)


@pytest.mark.parametrize(("field", "key"), [(DATE, "D_hex"), (TIME, "T_hex")])
@pytest.mark.parametrize("empty", ["", None])
def test_an_empty_value_is_sent_as_the_reference_client_sends_it(
    field: FieldDesc, key: str, empty: str | None
) -> None:
    assert encode(field.rfctype, empty, field).hex() == FX["reference"][key]
    assert encode(field.rfctype, empty, field).hex() != FX["saprfclib_before"][key]


@pytest.mark.parametrize("field", [DATE, TIME])
def test_a_structure_field_left_out_goes_as_zeros_and_reads_back_as_empty(
    field: FieldDesc,
) -> None:
    raw = encode(field.rfctype, _default_field_value(field), field)
    assert raw.decode("utf-16-le") == "0" * (field.uc_length // 2)
    assert decode(field.rfctype, raw, field) == ""


def test_a_real_value_is_unchanged() -> None:
    assert encode(RFCTYPE_DATE, "20240229", DATE).decode("utf-16-le") == "20240229"
    assert encode(RFCTYPE_TIME, "130509", TIME).decode("utf-16-le") == "130509"
