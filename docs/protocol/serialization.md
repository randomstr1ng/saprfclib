# ABAP Type Serialization Wire Encoding

## Overview

RFC serializes function parameters using a type system identified by numeric type codes — the
`RFCTYPE` values used throughout this page. Each scalar field is serialized according to its
type into a contiguous byte sequence inside the RFC message payload, driven by the field's
type, length, and decimal precision from its descriptor.

Fixed-size types occupy a static byte count. Variable-length types (`RFCTYPE_STRING`,
`RFCTYPE_XSTRING`) carry **no internal length prefix** — the enclosing TLV header (tag `0x0203`)
carries the byte count. `RFCTYPE_STRING` content is UTF-8 (SAP codepage 4110); `RFCTYPE_XSTRING`
is raw bytes.

Fixed-width CHAR/DATE/TIME/NUM use SAP's wide-character encoding (UTF-16); the byte order is
settled by the codepage negotiated during the logon handshake — see [handshake.md](handshake.md).
Every system tested negotiates `4103`, which is UTF-16LE. IEEE 754-2008 decimal floats
(DecFloat16/34) are densely packed decimal, little-endian on the wire — see the
DECFLOAT section below (`decfloat_response.bin`).

!!! note "Evidence"
    The byte encodings below come from live captures — `STFC_STRUCTURE` against SAP
    NetWeaver 7.58 on 2026-06-26 for the scalar types, purpose-built function modules for
    DECFLOAT, INT8, UTCLONG and the packed-decimal sign. Not every file under
    `tests/golden/serialization/` is a capture. The captured ones are `type_float`,
    `type_int4`, `type_date`, `type_time`, `type_bcd_p15_2`, `bcd_sign.json`,
    `bcd_sign_nibbles.json`, `bcd_rounding.json`, `basxml_character_references.json`, `int8_utclong.json`, `string_xstring.json` and `decfloat_response.bin`. The rest (`type_char`,
    `type_int1`, `type_int2`, `type_num`, `type_byte`, `type_bcd`,
    `type_int8`, `type_utclong`, `type_utcsecond` … `type_cday`, `type_structure`,
    `type_table`) are constructed values, marked synthetic in their own JSON, and are not
    evidence for a wire layout. Anything not established by a capture is marked `[ASSUMED]`;
    open items are under [Known Gaps](#known-gaps).

---

## RFCTYPE Enum Values

Every RFC type there is: the numbers run from 0 to 42, and the ones not listed (11–13, 15,
18–22, 25–27) are not defined. On the wire a parameter's or field's type is not this number
but the one-character type code of its metadata (`EXID` in `RFC_GET_FUNCTION_INTERFACE`'s
`PARAMS`, `INTTYPE` in `DDIF_FIELDINFO_GET`'s `DFIES` rows), which saprfclib maps to the
number (`metadata._EXID_TO_RFCTYPE`). A code it does not know is refused, not guessed.

| Value | Name | Type code | Wire Size | Description |
|-------|------|-----------|-----------|-------------|
| 0 | `RFCTYPE_CHAR` | `C` | N × 2 bytes (UTF-16) | Fixed-length char, blank-padded in UC mode |
| 1 | `RFCTYPE_DATE` | `D` | 16 bytes (8 UC chars) | Date: YYYYMMDD in UTF-16 |
| 2 | `RFCTYPE_BCD` | `P` | 1–16 bytes | Packed BCD decimal; length from descriptor |
| 3 | `RFCTYPE_TIME` | `T` | 12 bytes (6 UC chars) | Time: HHMMSS in UTF-16 |
| 4 | `RFCTYPE_BYTE` | `X` | N bytes | Raw binary, fixed length from descriptor |
| 5 | `RFCTYPE_TABLE` | `h` | — | Internal table (container, not scalar) |
| 6 | `RFCTYPE_NUM` | `N` | N × 2 bytes (UTF-16) | Numeric string, leading-zero-padded, UTF-16 |
| 7 | `RFCTYPE_FLOAT` | `F` | 8 bytes | IEEE 754 double-precision float |
| 8 | `RFCTYPE_INT` | `I` | 4 bytes | Signed 32-bit integer, little-endian |
| 9 | `RFCTYPE_INT2` | `s` | 2 bytes | Signed 16-bit integer |
| 10 | `RFCTYPE_INT1` | `b` | 1 byte | Unsigned 8-bit integer |
| 14 | `RFCTYPE_NULL` | — | — | Not supported |
| 16 | `RFCTYPE_ABAPOBJECT` | `*`, `+` | — | ABAP object; not supported by saprfclib |
| 17 | `RFCTYPE_STRUCTURE` | `u` flat, `v` deep | — | Structure, descriptor-driven; a deep one travels as XML |
| 23 | `RFCTYPE_DECF16` | `a` | 8 bytes | IEEE 754-2008 DPD decimal float, **little-endian** wire |
| 24 | `RFCTYPE_DECF34` | `e` | 16 bytes | IEEE 754-2008 DPD decimal float, **little-endian** wire |
| 28 | `RFCTYPE_XMLDATA` | — | — | No longer used |
| 29 | `RFCTYPE_STRING` | `g` | variable | UTF-8 plus a terminating NUL; the TLV header carries the byte count |
| 30 | `RFCTYPE_XSTRING` | `y` | variable | Raw bytes; the TLV header carries the byte count |
| 31 | `RFCTYPE_INT8` | `8` | 8 bytes | Signed 64-bit integer, little-endian |
| 32 | `RFCTYPE_UTCLONG` | `p` | 8 bytes | UTC timestamp, 100 ns ticks (see below) |
| 33 | `RFCTYPE_UTCSECOND` | `n` | 8 bytes | UTC timestamp/second (8-byte integer) |
| 34 | `RFCTYPE_UTCMINUTE` | `w` | 8 bytes | UTC timestamp/minute (8-byte integer) |
| 35 | `RFCTYPE_DTDAY` | `d` | 4 bytes | Date/day (4-byte integer) |
| 36 | `RFCTYPE_DTWEEK` | `7` | 4 bytes | Date/week (4-byte integer) |
| 37 | `RFCTYPE_DTMONTH` | `x` | 4 bytes | Date/month (4-byte integer) |
| 38 | `RFCTYPE_TSECOND` | `t` | 4 bytes | Time/second (4-byte integer) |
| 39 | `RFCTYPE_TMINUTE` | `i` | 2 bytes | Time/minute (2-byte integer) |
| 40 | `RFCTYPE_CDAY` | `c` | 2 bytes | Calendar day (2-byte integer) |
| 41 | `RFCTYPE_BOX` | — | — | Boxed structure; not supported over RFC |
| 42 | `RFCTYPE_GENERIC_BOX` | — | — | Boxed client-dependent structure; not supported over RFC |

The type codes from `C` to `p` are each seen in live metadata (`metadata._EXID_TO_RFCTYPE`
cites the capture of each). In the DDIC, INT1, INT2 and INT4 fields report `X` in `DD03L` but
`b`, `s` and `I` in `DDIF_FIELDINFO_GET`; saprfclib reads the latter, and the DDIC data type
beside it (below).

**Type codes with no RFC type.** The system's `INTTYPE` domain also has `V` (the old VARC),
`r` and `l` (object and data references), `j` and `k` (static and generic boxed components)
and `z` (node line). None of them can travel over RFC; saprfclib refuses them.

**[A1]** Types 33–40 are binary integers of the widths shown, in the sender's integer format
(`0x0101` byte 1): a receiver converts them when that format differs from its own, as it does
INT, INT2 and INT8, so a little-endian sender writes them little-endian. Their type codes are
`n w d 7 x t i c`, and saprfclib maps them. Whether they are signed is **[ASSUMED]** (signed).
They do not occur on ABAP Platform 2025 (kernel 916): its `INTTYPE` domain has none of the
codes, no dictionary field uses them, and there is no dictionary data type for them; kernel
793's dictionary has none either. So no RFC interface on these releases carries one, and none
has been captured.

### DDIC data types

A structure's layout comes from `DDIF_FIELDINFO_GET`, which gives each field its DDIC data
type (`DATATYPE`) and type code. saprfclib types a field by its data type
(`metadata._DATATYPE_TO_RFCTYPE`), because the type code alone does not separate every case.

| DDIC data type | Type code | RFC type |
|----------------|-----------|----------|
| CHAR, CLNT, LANG, CUKY, UNIT, LCHR | `C` | CHAR |
| NUMC, ACCP | `N` | NUM |
| DATS, DATN | `D` | DATE |
| TIMS, TIMN | `T` | TIME |
| DEC, CURR, QUAN | `P` | BCD |
| INT1 | `b` | INT1 |
| INT2, **PREC** | `s` | INT2 |
| INT4 | `I` | INT |
| INT8 | `8` | INT8 |
| FLTP | `F` | FLOAT |
| RAW, LRAW | `X` | BYTE |
| STRG, SSTR | `g` | STRING |
| RSTR, **GGM1** | `y` | XSTRING |
| D16D, D16R, D16N, **D16S** | `a` | DECF16 |
| D34D, D34R, D34N, **D34S** | `e` | DECF34 |
| UTCL | `p` | UTCLONG |
| STRU | `u` / `v` | STRUCTURE |
| TTYP | `h` | TABLE |

PREC, GGM1 (geometry, EWKB), D16S and D34S (decfloat with a scale field) were added from a
live echo: a function module taking `VERI_TYPES_CV`, which has a field of almost every data
type, and `SADL_V_GEOM_EWKB` returned every value, and the XML saprfclib sent equals the
reference client's apart from an untouched FLTP field written as its initial value
(`tests/golden/serialization/ddic_types.json`, ABAP Platform 2025, 2026-11-27). PREC reports
`s` and is a 2-byte integer; before, saprfclib sent it as RAW, which ABAP refused. Their
alignments are the gcd of their field offsets across the system's structures: D16S 8, D34S
16, GGM1 4. VARC has no field on that system and is not mapped.

---

## Byte Layout

### RFCTYPE_CHAR (type=0) — Fixed-length UTF-16 Character String

| Offset | Length | Type | Name | Value (example) | Notes |
|--------|--------|------|------|-----------------|-------|
| 0x00 | N×2 | UTF-16-LE | `char_data` | `41 00 42 00` ("AB") | N = CHAR length from descriptor; blank-padded with U+0020 (0x20 0x00) |

**Wire size:** `field_length × 2` bytes (each character is 2 bytes in UTF-16).

**PITFALL:** `field_length` is in *characters*, not bytes. Wire size is 2× the descriptor length. This is a classic off-by-2x error.

**A value longer than the field is truncated, not refused**, as the reference client does it:
300 characters sent to `STFC_CONNECTION`'s `REQUTEXT` (CHAR255) come back as the first 255
(behavioural probe, 2026-11-25). saprfclib keeps the first `field_length` characters.

**Python encode/decode:**
```python
# Decode: 4 bytes → 2 chars
value = wire_bytes.decode('utf-16-le')
# Encode: 2 chars → 4 bytes (right-pad with spaces if needed)
wire_bytes = value.ljust(field_length).encode('utf-16-le')
```

**Hex Example (constructed, not captured):**
```hex
41 00 42 00  -- "AB" as UTF-16-LE (CHAR(2))
```

---

### RFCTYPE_DATE (type=1) — Date Field (16 bytes)

| Offset | Length | Type | Name | Value (example) | Notes |
|--------|--------|------|------|-----------------|-------|
| 0x00 | 16 | UTF-16-LE | `date_string` | `32 00 30 00 32 00 36 00 30 00 36 00 32 00 36 00` | Fixed 8 UC chars = "YYYYMMDD" |

**Wire size:** Always 16 bytes (8 CHAR, each 2 bytes).

**Python decode:**
```python
value = wire_bytes.decode('utf-16-le')  # → "20260626"
```

**Hex Example (constructed, not captured):**
```hex
32 00 30 00 32 00 36 00 30 00 36 00 32 00 36 00  -- "20260626"
```

---

### RFCTYPE_BCD (type=2) — Packed BCD Decimal

| Offset | Length | Type | Name | Value (example) | Notes |
|--------|--------|------|------|-----------------|-------|
| 0x00 | `ceil((precision+1)/2)` | packed-BCD | `bcd_digits` | `01 23` | Digit pairs in each byte, high nibble = MSD |
| last | 1 (last nibble) | nibble | `sign_nibble` | `0x4C` (low nibble of last byte) | 0x0C = zero or positive; 0x0D = negative |

**Wire size:** `ceil((precision + 1) / 2)` bytes, where `precision` is the total digit count.

**Packing rules** (BCD is an array of raw bytes; the digits are packed two per byte):
- Each byte holds two decimal digits: high nibble = more significant digit, low nibble = less significant digit.
- The final *nibble* of the last byte is the sign: `0x0C` = zero or positive, `0x0D` = negative.
- The field always holds an odd number of digit nibbles (`width * 2 - 1`): the last byte is
  one digit in the high nibble plus the sign in the low nibble (`type_bcd_p15_2`,
  P15.2, 8 bytes; `bcd_sign.json`, 23 digits, 12 bytes).
- A value with fewer digits is zero-filled from the left; `codec._encode_bcd` encodes 1234
  in a 3-byte field as `01 23 4C`. **[ASSUMED]** for a declared even precision — every
  capture so far has an odd digit count; a P-field with even precision would settle it.
- **Zero / initial form:** all bytes `0x00` with sign nibble `0x0C` in the trailing nibble. A
  field of **all zero bytes**, no sign nibble at all, is also read as zero (see below).

**Sign nibble summary:**
| Nibble | Meaning | Produced by ABAP |
|--------|---------|------------------|
| `0x0C` | Zero or positive | yes: `PACK`, arithmetic, `CLEAR`, a DB read |
| `0x0D` | Negative | yes: arithmetic |
| `0x0A`, `0x0E`, `0x0F` | Positive | no |
| `0x0B` | **Negative** | no |
| all bytes `0x00` | Zero | no |
| `0x0`–`0x9` in a field that is not all zero | Refused | no |

**Evidence:** live captures. `bcd_sign.json` (2026-11-12): a purpose-built function module
returned −123.45, 123.45 and 0 as `…12 34 5d`, `…12 34 5c` and `…00 0c`, and the reference client
sent −0.01 and −98765.43 with `0x0D`. `bcd_sign_nibbles.json` (2026-11-25): a function module
that writes each nibble directly into a DMBTR field. The server passes every nibble to the wire
unchanged, so a peer can send any of them, and the reference client reads `0x0A`, `0x0C`, `0x0E` and
`0x0F` as positive, `0x0B` and `0x0D` as negative, and twelve zero bytes as 0.00. ABAP's own paths
(`PACK`, arithmetic, `CLEAR`, `SELECT` from SFLIGHT) produced only `0x0C` and `0x0D`.

saprfclib decodes exactly that. It read `0x0B` as positive **until 2026-11-25** (an
`[ASSUMED]` value), which delivered a negative amount with its sign flipped, and refused `0x0A`,
`0x0E` and an all-zero field. Encoding emits only `0x0C` and `0x0D`. A digit in the sign position of a
field that is not all zero stays refused: no capture shows how the reference client reads one
(see [Known Gaps](#known-gaps)).

**What the codec does** (`_encode_bcd` in `src/saprfclib/codec.py`): it scales the
`Decimal` by `10**decimals` to an integer, refuses it if it has more digits than the field holds
(`width * 2 - 1`), left-pads the digit string with zeros to that count, appends the sign nibble
(`0x0D` for a negative value, else `0x0C`) and packs two nibbles per byte, most significant
first. 123.45 at 3 bytes with 2 decimals encodes as `12 34 5C`.

**More fraction digits than the field holds** are rounded **half away from zero**, as the
reference client does: 1.005 → 1.01, −1.005 → −1.01, 0.125 → 0.13, 1.004 → 1.00 at two
decimals. A value that rounds to zero keeps its sign: −0.004 is sent as `…00 0D` (live
capture 2026-11-25, fixture `bcd_rounding.json` (the reference client's bytes for nine inputs,
with the server's echo).

**Every digit is kept.** A packed field holds up to 31 digits, more than the 28 of Python's
default decimal context, so both directions work on the digit tuple in integer arithmetic
rather than through `Decimal.scaleb`, which would round to the context precision.

> The fixture `type_bcd` is synthetic and inconsistent: its bytes `01 23 4C` decode (digits
> `01234`, decimals 2) to **12.34**, while its JSON claims 123.45. Its replay passes only
> because decode→encode reproduces whatever bytes it is handed; it is not evidence.

**Hex Example (live capture — BAPISFLIGHT.PRICE = 800000.50 as P15.2, SAP A4H 2026-06-26) [live]:**
```hex
00 00 00 08 00 00 05 0C  -- BCD(15,2): digits=000000080000050, sign=0x0C (positive) → 800000.50
                          -- 8 bytes = ceil((15+1)/2); digit pairs MSD→LSD, last nibble = sign
                          -- BAPI_FLIGHT_GETLIST FLIGHT_LIST.PRICE; port 3300 offset 0x44D
```
This live capture shows the packed-BCD scheme (2 digits/byte, sign in
the low nibble of the last byte, 0x0C=positive) on real SAP wire bytes. Fixture:
`tests/golden/serialization/type_bcd_p15_2.{bin,json}`; the negative nibble `0x0D` is in
`bcd_sign.json`.

**Codec:** `_decode_bcd` / `_encode_bcd` in `src/saprfclib/codec.py`
implement the scheme above using `decimal.Decimal` exclusively — never `float`, which cannot
represent base-10 decimals exactly and would corrupt financial values. The total digit count is
derived from the descriptor's wire byte width (`width * 2 - 1`); decode accepts `0x0A`/`0x0C`/`0x0E`/`0x0F`
as positive, `0x0B`/`0x0D` as negative and an all-zero field as zero, while encode emits only
canonical `0x0C`/`0x0D`. A malformed
buffer (too short) or a non-digit nibble in a digit position raises a typed `ValueError`
(threats T-02-09 / T-02-11). The live `type_bcd_p15_2` fixture replays byte-for-byte
(`tests/golden/serialization/test_codec_roundtrip.py`); Hypothesis round-trips cover sign nibbles, odd/even lengths, the zero/initial form, and max decimals.

---

### RFCTYPE_TIME (type=3) — Time Field (12 bytes)

| Offset | Length | Type | Name | Value (example) | Notes |
|--------|--------|------|------|-----------------|-------|
| 0x00 | 12 | UTF-16-LE | `time_string` | `31 00 34 00 33 00 30 00 30 00 30 00` | Fixed 6 UC chars = "HHMMSS" |

**Wire size:** Always 12 bytes (6 CHAR, each 2 bytes).

**Hex Example (live capture — "120000", SAP A4H 2026-06-26):**
```hex
31 00 32 00 30 00 30 00 30 00 30 00  -- "120000" (12:00:00)
                                     -- STFC_STRUCTURE IMPORTSTRUCT offset 36
```

---

### RFCTYPE_BYTE (type=4) — Raw Binary

| Offset | Length | Type | Name | Value (example) | Notes |
|--------|--------|------|------|-----------------|-------|
| 0x00 | N | bytes | `byte_data` | `DE AD BE EF` | Fixed length N from descriptor |

**Wire size:** `field_length` bytes (no UTF-16 factor — this is raw binary).

The scalar encoder sends the value as given and does not pad it (`codec.encode`, BYTE
branch); inside a structure a short value lands in a NUL-filled buffer. Whether the server
accepts a short top-level BYTE value is untested **[ASSUMED]**; a probe would settle it. The
`type_byte` fixture is synthetic.

---

### RFCTYPE_NUM (type=6) — Numeric String (UTF-16, zero-padded)

| Offset | Length | Type | Name | Value (example) | Notes |
|--------|--------|------|------|-----------------|-------|
| 0x00 | N×2 | UTF-16-LE | `num_string` | `30 00 30 00 34 00 32 00` | Leading-zero-padded to width N, UTF-16-LE |

**Wire size:** `field_length × 2` bytes (same UTF-16 encoding as CHAR, different padding).

**Hex Example (synthetic — 42 as NUM(4)):**
```hex
30 00 30 00 34 00 32 00  -- "0042" (leading-zero-padded)
```

---

### RFCTYPE_FLOAT (type=7) — IEEE 754 Double (8 bytes)

| Offset | Length | Type | Name | Value (example) | Notes |
|--------|--------|------|------|-----------------|-------|
| 0x00 | 8 | IEEE 754 double | `float_value` | `6e 86 1b f0 f9 21 09 40` | Little-endian (live capture 2026-06-26) |

**Wire size:** Always 8 bytes.

**Live capture 2026-06-26:** RFCFLOAT=3.14159 was serialized as `6e 86 1b f0 f9 21 09 40` — IEEE 754 double little-endian. Same byte order as machine-native x86-64.

**Python encode/decode:**
```python
import struct
value = struct.unpack('<d', wire_bytes)[0]  # little-endian double
wire_bytes = struct.pack('<d', value)
```

**Hex Example (live capture — 3.14159 as FLOAT):**
```hex
6e 86 1b f0 f9 21 09 40  -- 3.14159 as IEEE 754 double, little-endian
                          -- STFC_STRUCTURE IMPORTSTRUCT offset 0, SAP A4H 2026-06-26
```

---

### RFCTYPE_INT (type=8) — Signed 32-bit Integer (4 bytes)

| Offset | Length | Type | Name | Value (example) | Notes |
|--------|--------|------|------|-----------------|-------|
| 0x00 | 4 | int32-LE | `int_value` | `00 00 01 00` | Signed, little-endian (live capture 2026-06-26) |

**Wire size:** Always 4 bytes.

**Live capture 2026-06-26:** RFCINT4=65536 was serialized as `00 00 01 00` — 4-byte little-endian signed integer. IMPORTSTRUCT offset 24 in STFC_STRUCTURE frame.

**The STFC_CHANGING golden pair shows it by arithmetic.** The request
carries `START_VALUE`=`0a000000` and `COUNTER`=`01000000`; the response carries
`RESULT`=`0b000000` and `COUNTER`=`02000000`. STFC_CHANGING returns
`RESULT = START_VALUE + COUNTER` and increments `COUNTER`, so read little-endian the
exchange is 10 + 1 = 11 and 1 → 2 — exactly the documented behaviour. Read big-endian
the inputs would be 167772160 and 16777216 and no reading of the response fits, so the
server demonstrably decoded the bytes as little-endian. This covers *parameter* INT4
values on the wire, not just an integer embedded in a structure.
Fixtures: `tests/golden/framing/stfc_changing_request.bin`, `stfc_changing_response.bin`.

**Python encode/decode:**
```python
import struct
value = struct.unpack('<i', wire_bytes)[0]   # little-endian signed int
wire_bytes = struct.pack('<i', value)
```

**Hex Example (live capture — 65536 as INT4):**
```hex
00 00 01 00  -- 65536 as signed 32-bit little-endian integer
             -- STFC_STRUCTURE IMPORTSTRUCT offset 24, SAP A4H 2026-06-26
```

---

### RFCTYPE_INT2 (type=9) — Signed 16-bit Integer (2 bytes)

| Offset | Length | Type | Name | Value (example) | Notes |
|--------|--------|------|------|-----------------|-------|
| 0x00 | 2 | int16-LE | `int2_value` | `2A 00` | Signed, little-endian; obsolete in ABAP/4 |

**Wire size:** Always 2 bytes. **Little-endian, live capture 2026-06-26:** RFCINT2=256 was serialized as `00 01` at IMPORTSTRUCT offset 10.

---

### RFCTYPE_INT1 (type=10) — Unsigned 8-bit Integer (1 byte)

| Offset | Length | Type | Name | Value (example) | Notes |
|--------|--------|------|------|-----------------|-------|
| 0x00 | 1 | uint8 | `int1_value` | `2A` | Unsigned; obsolete in ABAP/4 |

**Wire size:** Always 1 byte. No byte-order issue.

---

### RFCTYPE_NULL (type=14) — Unsupported

Not serialized: never seen on the wire, and no function module seen has a parameter of this type. Skip in any type-switch implementation.

---

### RFCTYPE_ABAPOBJECT (type=16) — ABAP Object Handle

Not serialized over RFC wire. Internal ABAP object references cannot be passed between RFC clients and servers. Skip.

---

### RFCTYPE_STRUCTURE (type=17) — Nested Structure

Structure serialization is descriptor-driven. Each field within the structure is serialized according to its own RFCTYPE entry in the RFC_FIELD_DESC array. The byte layout depends on whether Unicode mode is active (determines `ucOffset` vs `nucOffset` field positioning).

**[ASSUMED]** Whether the Unicode or non-Unicode offset set applies is decided by the codepage
negotiated in the handshake. Every system tested negotiates Unicode mode, so only that path is
exercised; the non-Unicode layout is undocumented here.

---

### Deep parameters — XML in `0x3c02` / `0x3c05`

A **deep** structure is one with a STRING, XSTRING or table component at any depth. A deep
structure parameter, and **every table-typed IMPORTING, EXPORTING or CHANGING parameter**
(flat rows or not), is not laid into a fixed buffer. It travels as one XML element per
parameter, UTF-8, between two empty `0x3c02` records:

```
0x3c02 ""
0x3c05 "<IS_DEEP><ID>1</ID><STR>d1</STR><XSTR></XSTR><FLAT><C></C>...</FLAT>...</IS_DEEP>"
0x3c02 ""
```

**Evidence tier 1 — live capture**, 2026-11-26, ABAP Platform 2025 (SAP_BASIS 816, kernel 916):
the reference client (pyrfc 3.3.1 on the NW RFC SDK 7.50) calling `STFC_DEEP_STRUCTURE`,
`STFC_DEEP_TABLE` and a purpose-built echo module whose deep structure holds every scalar type,
a nested flat structure, a nested deep structure, a nested table of flat rows and a nested table
of deep rows; then saprfclib against the same module. Fixtures and provenance:
`tests/golden/serialization/deep/` (`deep.json`), replayed by `tests/test_deep_parameters.py`.

**Which parameters.** Observed in one call: the deep `IS_DEEP` went as XML, the flat structure
`IS_FLAT` and the STRING `IV_STR` as ordinary binary `0x0201`/`0x0203` values. Table-typed
`IT_RET`, whose rows (`BAPIRET2`) are flat, went as XML as well, and sent as a binary table
instead the server refuses the call with `CALL_FUNCTION_ILLEGAL_P_TYPE` (behavioural probe).
TABLES parameters keep the binary table protocol. Each XML parameter has its own `0x3c02`
bracket; in a reply XML and binary parameters are interleaved in interface order.

**Large values.** The client cuts the document into `0x3c05` records of **16384 bytes**, the
last one shorter (a 2000-row table of 230 KB), and the request into `0x0608` chunks as for
any large request. The server cuts its own at other points (1024 bytes, or after the opening
tag), so a reader joins the records of a bracket before parsing.

**Value forms** inside the element (client and server agree unless noted):

| Type | Text | Example |
|------|------|---------|
| CHAR | the text, trailing blanks dropped | `Ab &#60;&#38;&#62;` |
| NUMC | all digits, zero-padded to the width | `000042` |
| DATS | `YYYY-MM-DD`; initial `0000-00-00` | `2026-11-26` |
| TIMS | `HH:MM:SS` | `23:59:59` |
| DEC | plain decimal, the field's decimals | `-1234.56`, `0.00` |
| FLTP | the server writes `1.5000000000000000E+00`; the client wrote `1.5` | |
| INT1, INT2, INT4, INT8 | decimal integer | `-32768` |
| RAW | base64 of the field's bytes (fixed width) | `AP8QIA==`; initial RAW(4) `AAAAAA==` |
| STRING | the text | |
| XSTRING | base64; empty is an empty element | `AAH/3q0=` |
| DECFLOAT16/34 | decimal, exponent form where needed | `12.5`, `-0.001` |
| UTCLONG | the signed 64-bit value of the binary form | `639314660961234568`; initial `0` |
| structure | one element per component, in layout order | |
| table | one `<item>` element per row; an empty table is an empty element | `<IT></IT>` |
| table of elementary rows | the row's value as the item's text | `<item>eins</item>`, `<item>-2</item>`, `<item>AAE=</item>` |

**Component names in a namespace.** Each `/` is written as `_-`: the component
`/AIF/NSMSGCAT` travels as `<_-AIF_-NSMSGCAT>`, from the client and from the server
(`deep2_reference_*`). A DDIC name cannot contain `-`, so the mapping reverses exactly.

**Tables of elementary rows.** A table type whose line is not a structure (`STRING_TABLE`,
`XSTRING_TABLE`, `SDMI_TABNAMES` with CHAR30 rows, `SRT_INT_TAB` with INT4 rows) carries the
value of each row directly in its `<item>`, in the same form as a component of that type.
saprfclib passes and returns such a table as a list of plain values.

**Inside tRFC and qRFC units.** The serialized call in `ARFC_DEST_SHIP`'s DATA rows carries
deep parameters in the same brackets ([tRFC](trfc.md#a-serialized-call)). Captured from the
reference client submitting a tRFC and a qRFC unit; both units ran and stored the values sent,
read back afterwards, and so did the same units from saprfclib (`deep_unit_calls.json`).

**Escaping.** The client writes `&`, `<`, `>` as `&#38;`, `&#60;`, `&#62;` and every other
character as itself: newline, tab, `]]>` (as `]]&#62;`), non-ASCII and characters outside the
BMP raw in UTF-8. The server also escapes `"` and `'` (`&#34;`, `&#39;`).

**What saprfclib writes** where the reference client differs or was not captured. These went to
the server and came back unchanged through the echo module (behavioural probe, 2026-11-26):

- every component of a structure, with the initial value for one the caller left out. The
  reference client writes an untouched nested structure as an empty element (`<FLAT></FLAT>`),
  which the server reads as initial too, so saprfclib also reads an empty structure element as
  initial;
- a float in the server's own form (`%.16E`): `1.5` and `-1e-300` came back exactly;
- an initial date as `0000-00-00`. The reference client refuses an empty date before sending;
- a DECFLOAT with an exponent as Python writes it: `1E+5` and `1.20E-7` came back with their
  scale, as on the binary path, where the plain form turned `1E+5` into `100000`.

**The RFC server side.** ABAP calling a registered server sends deep parameters the same way,
and expects them back the same way. Captured 2026-11-26 through a TCP/IP destination for a
registered program, calling `STFC_DEEP_TABLE` and `STFC_DEEP_STRUCTURE`: the call arrived with
`IMPORT_TAB` / `IMPORTSTRUCT` as XML brackets and flat values binary, and the reference SDK's
server answered with `EXPORT_TAB` / `ECHOSTRUCT` as XML brackets and `RESPTEXT` binary.
saprfclib's `RfcServer` writes the same XML byte for byte, and ABAP read the rows back
(`server_deep_*` fixtures).

**Metadata.** `RFC_GET_FUNCTION_INTERFACE` reports a deep structure parameter with EXID `v`, a
flat one with `u` and a table-typed one with `h` (`gfi_response.bin`). The component layout
comes from `DDIF_FIELDINFO_GET`; how named components and table types appear there is in
[Framing](framing.md#ddif_fieldinfo_get).

### Binary basXML — every value in one document (`0x4000`–`0x4004`)

A function module can be marked for basXML. `RFC_GET_FUNCTION_INTERFACE` then answers
`REMOTE_BASXML_SUPPORTED` = `X`; the reference client declares that export first in its
metadata request, and saprfclib does the same. A call to such a module can carry **all** its
values (scalars, structures, tables and TABLES parameters alike) as one document. The
`0x0205` declarations stay as they are; the `0x0201`/`0x0203`, table and `0x3c05` records are
left out.

Who sends it (live, 2026-11-30, ABAP Platform 2025, kernel 916, `basxml.json`):

- **The reference client**, on its own, for a module marked for basXML. ABAP answers in
  basXML.
- **ABAP**, when it calls a module marked for basXML through a TCP/IP destination with basXML
  switched on. The reference server answers in basXML. The mark matters: the same destination
  carried `STFC_*` calls as plain records and XML brackets (#18).
- A module that is not marked travels classically even when the caller would accept basXML.
  A marked module can still be called classically; ABAP answers classically.

The document follows the call's other records:

| Record | Value |
|---|---|
| `0x4000` | 2 bytes: `01`, then `01` if the body is deflated, `00` if not |
| `0x4001` | the body, plain, in pieces of up to 16384 bytes |
| `0x4002` | the body, raw DEFLATE (RFC 1951), in pieces of up to 16384 bytes |
| `0x4004` | empty: the end |

ABAP sends the body plain when it calls out and deflates what it answers a client; the
reference client and server deflate. Both directions accept either: saprfclib sends plain, and
ABAP took it as a client's request and as a server's reply.

**The body** is the asXML tree `<asx:abap version="1.0"><asx:values>…</asx:values></asx:abap>`
written as tokens. Counts and indexes are variable-length integers coded like UTF-8 before RFC
3629: one byte below `0x80`, then `110xxxxx 10xxxxxx` and so on up to six bytes for 31 bits.
Names are defined once and referred to by index; the index table starts with two empty
entries.

| Token | Followed by | Meaning |
|---|---|---|
| `BXML` | | magic |
| `?` | length, key, length, value | a declaration: `VER` = `0.7`, then `ENC` = `utf-8` |
| `+` | length, UTF-8 text | define the next name |
| `:` | prefix index, URI index | declare a namespace |
| `*` | namespace | bring a namespace into scope |
| `<` | name index, namespace | open an element |
| `[` | name index | open an element without a namespace |
| `@` | name index, namespace | an attribute name; `A` follows |
| `A` | length, text | the attribute's value |
| `T` | length, UTF-8 text | text, not escaped; a `T` straight after a `T` continues it |
| `B` | length, bytes | a binary value |
| `>` | | close the innermost element |

Every document, ABAP's included, starts with the same 144 bytes: the two declarations, the
`asx` namespace, `<asx:abap version="1.0">`, the hint namespace brought into scope, and
`<asx:values>`. A parameter element carries namespace 1 (none) and is named as in the
interface, a namespaced name with each `/` as `_-` as in plain XML. A table carries its row
count in an attribute `lines` in the hint namespace and one element per row: `item` from the
reference client and server, sometimes the line type's name from ABAP for a TABLES parameter
(`<BAPIRET2>`). A row of a table whose line is not a structure is the row element's value.

Value forms, from the documents above and ABAP's echo of every flat type:

| Type | Token and form |
|---|---|
| CHAR | `T`, without trailing blanks |
| STRING | `T` |
| NUMC | `T`, all digits (`000042`) |
| DATS / TIMS | `T`, `YYYY-MM-DD` / `HH:MM:SS` |
| DEC | `T`; ABAP writes `-12.5` for a DEC 15.2, the reference `-12.50` |
| DECFLOAT | `T`, plain decimal (`12.50`, `-0.001`) |
| FLTP | `T`: ABAP `1.5E0` and `0`, the reference `1.5`, saprfclib `1.5000000000000000E+00`; ABAP reads all three |
| INT1–INT8 | `T`, decimal |
| RAW | `B`; the reference sends the full width, ABAP drops trailing zero bytes |
| XSTRING | `B` |
| UTCLONG | `T`, `YYYY-MM-DDTHH:MM:SS.fffffffZ` |

An element without a value token is the initial value; ABAP writes an initial CHAR, RAW and
UTCLONG that way. An untouched structure goes from the reference client as an empty element.
The reference client writes an initial UTCLONG as `0000-00-00T00:00:00.0000000Z`, and ABAP
refuses that call with `RUNT_INTERNAL_ERROR`. So the reference client cannot pass any structure
with a UTCLONG component this way unless that component is set. saprfclib writes ABAP's form,
and DEC values are read back at the field's scale.

saprfclib calls a marked module in basXML unless `connect(..., basxml=False)`, and its
`RfcServer` answers a basXML call in basXML. The live check of both is in `basxml.json`:

- saprfclib's request for every flat type, a string table and a TABLES row, with ABAP's reply;
- ABAP's call to saprfclib's server and to the reference server.

saprfclib's server reply matches the reference server's document except for the FLTP form.
Floats from `5e-324` to `1.7976931348623157e308` came back exactly; ABAP returned `-0.0` as
`0.0`.

Not supported: object references (a `heap` section, `href`/`id` attributes) are refused, and
so is a name starting with `XML`, which is escaped further. wRFC calls stay classic.

### Column-wise serialization (`0x5000` / `0x5001`)

A client can offer a third serialization in its logon: record `0x0160` after `0x0106`, `21 d1`
(plain), `a3 d1` (zlib) or `61 d1` (LZ4); the reference client sends it with
`SERIALIZATION_FORMAT=CB_SERIALIZATION` and `COMPRESSION_TYPE` `OFF`, `WAN` or `LAN`. A server
that agrees echoes the record in its logon reply, and from then on answers **every** call on the
connection column-wise, metadata lookups included, whatever form the call came in. It answers in
the format of the request: a plain request gets a plain answer even when zlib or LZ4 was agreed,
a deflated one a deflated answer. ABAP never sent this serialization to a registered server, in
any destination setting tried (serializer version 1, 2 or 3, server registered with or without
it). Live captures, 2026-11-30, ABAP Platform 2025, kernel 916 (`columns.json`).

**Container.** The values are cut into records of at most 27994 bytes, `0x5000` for each but the
last and `0x5001` for the last. Each record starts with `^` (more follow) or `$` (last); the
first also carries a 13-byte header:

| Bytes | Value |
|---|---|
| `H` | header mark |
| 1 | serializer version of this container (`02` from the reference client, `03` from ABAP) |
| 1 | highest version the sender understands (`03`) |
| 1 | `00` |
| 2 | the sender's codepage as BCD (`41 03` for 4103) |
| 1 | not set by the reference client (any value); saprfclib writes `00` |
| int2 | substitution character `#` |
| int2 | format: `21d1` plain, `a3d1` zlib, `61d1` LZ4; ABAP writes `d0` for `d1` |
| int2 | `1` when the body is plain, `0` when compressed |

Integers are little-endian. A zlib body is `G` and raw DEFLATE, with a `W` after the end mark; an
LZ4 body is `4` and packages of `[int4 uncompressed][int4 compressed][block]`, each with the last
64 KiB of the previous one as dictionary. The reference client compresses with LZ4 only a request
it estimates above 8 KiB, and ABAP answered plain whenever the request was plain.

**Body.** One token byte each:

| Token | Then | Meaning |
|---|---|---|
| `T` | name | an exporting, changing or tables parameter the caller wants back |
| `Q` | name, value | a parameter |
| `F`, `A` | | a change to a table the caller sent, instead of the table (below) |
| `E` | | the end; ABAP writes a second `E` |

A name is a length byte and UTF-8. A value is `I` (initial) or a marker (`D`; `K` for a nested
table) and a description: an int2 word (`0x8000` table, `0x4000` columns named, `0x2000` the
previous row's column list again, `0x1000` a type name follows, low 12 bits the column count), a
table id (int2) for a table, the type name, one descriptor per column and, for a table, the row
count (int2). A descriptor is a type code, an int2 length for character, numeric, packed and raw
types and a decimals byte for packed:

| Code | Type | Code | Type |
|---|---|---|---|
| `01` | INT1 | `13` | FLTP |
| `02` | INT2 (and TMINUTE, CDAY) | `15` / `16` | DECFLOAT 16 / 34 |
| `03` | INT4 (and DTDAY … TSECOND) | `17` | RAW |
| `04` | INT8 (and UTCSECOND, UTCMINUTE) | `18` / `19` | STRING / XSTRING |
| `06` | CHAR | `1b` | table |
| `08` | NUMC | `1d` | UTCLONG |
| `09` | DEC | `0c` / `0e` | DATS / TIMS |

A structure is flattened: a nested component is a column named `OUTER-INNER`, a nested table a
column of type `1b` whose value is its own description and rows (`I` when empty). A client names
the columns; ABAP does not. Then the values: for a scalar or a structure one mode byte and the
value per column, for a table one mode byte per column and that column's value for every row.

| Mode | Value |
|---|---|
| `I` | initial (no value; for a table column, every row) |
| `N` | the field's bytes as in a classic record (integers, FLTP, packed, DECFLOAT, RAW) |
| `C` | int2 length (`0x8000` = UTF-8) and the text without trailing blanks |
| `O` | the field's UTF-16 text, full width |
| `M` / `G` | numeric text, two characters a byte; `G` has a count byte first and drops leading zeros |
| `S` | a string in blocks: int2 length (`0x8000` UTF-8, `0x4000` last), a character count, the bytes |
| `X` | int2 length and the bytes (XSTRING) |
| `L` | RAW without trailing zero bytes, int2 length first |
| `B` | packed digits without leading zero bytes, the length in the first byte |
| `H` | TIMS as a 17-bit value `hh<<12 \| mm<<6 \| ss`, in a 64-bit word |
| `V` | a table column as a list of distinct values and, per row, its index in as few bits as the list needs |
| `2` | an integer column as the lowest value, a bit width and each row's difference, packed into 64-bit words |

**Tables.** saprfclib, like ABAP, gets whole tables back when it sends a table with id 0. The
reference client registers its tables with an id, and ABAP then answers with the change it made
(`F`: an operation, the row, its description and values) instead of the table; saprfclib refuses
such a change. 400 rows of `STFC_STRUCTURE` came back from ABAP in 3.2 KB plain, using `V`
and `2` columns.

**saprfclib.** `connect(..., serialization="columns")` offers `21 d1` and sends plain;
`"columns-zlib"` offers `a3 d1` and deflates every request, so ABAP deflates its answers. 5000
rows of `STFC_STRUCTURE` took 400 KB each way plain and 12 KB each way deflated (0.72 s against
0.34 s on a LAN). saprfclib writes `C` for character fields, `M`/`G` for numeric text, `N` for the
rest and table id 0; it reads every mode above. Metadata replies are rebuilt as classic records
(fields at their DDIC alignment, no padding after the last) for the readers that take those;
the rebuilt `RFC_GET_FUNCTION_INTERFACE` rows equal the classic reply's byte for byte, except
that ABAP reports a deep structure parameter's length differently in the two (192 against 240).
`RfcServer` reads a column-wise call against the handler's descriptor. Not over WebSocket RFC.

**[ASSUMED]** Read, never seen on the wire: date (`J`) and time (`H`) packing in a table column, a
string longer than one block, the `0xFFFF` escape for counts above 65534, and the codes for a
blank, all-zero and all-nine date in a packed date column.

---

### RFCTYPE_DECF16 (type=23) / RFCTYPE_DECF34 (type=24)
**Encoding:** IEEE 754-2008 **densely packed decimal (DPD)**, **little-endian** on the
wire. DECFLOAT16 is decimal64 (8 bytes), DECFLOAT34 is decimal128 (16 bytes).

**Evidence tier 1 — live capture.** `tests/golden/serialization/decfloat_response.bin`,
from A4H (kernel 793, release 758, Unicode): a purpose-built remote-enabled function
module returning nine values whose decimal magnitude was fixed in ABAP before the call.
All nine decode correctly and re-encode byte-for-byte. `tests/test_decfloat.py` drives
every expectation from that fixture rather than from the standard.

| parameter | wire bytes | value |
|-----------|------------|-------|
| `EV_TWELVE_16` | `12 00 00 00 00 00 38 22` | `12` |
| `EV_FORTY_TWO_DOT_ZERO` | `20 02 00 00 00 00 34 22` | `42.0` |
| `EV_MINUS_ONE` | `01 00 00 00 00 00 38 a2` | `-1` |
| `EV_ZERO` | `00 00 00 00 00 00 38 22` | `0` |
| `EV_WIDE_16` | `56 8e e2 c1 b9 34 39 26` | `1234567890123456` |
| `EV_TWELVE_34` | `12` then 13 zero bytes then `08 22` (16 bytes) | `12` |
| `EV_WIDE_34` | `34 35 82 77 71 12 3c 6f e5 28 1e 9c 4b 13 08 26` | `1234567890123456789012345678901234` |

#### The byte order is little-endian, and this document previously said otherwise

Earlier revisions recorded big-endian as "the neutral network byte order", from a
source other than the wire. The capture disproves it. 42.0 as IEEE
lays the fields out is `22 34 00 00 00 00 02 20`; it arrives reversed.

This matters more than a normal byte-order mistake. Read big-endian, that value decodes
to `4.00000000801022E-128` — a well-formed number, not an error. A wrong assumption here
does not fail loudly anywhere; it silently returns a different number, in the one type
that exists specifically to carry money exactly.

#### DPD, not BID — and how one value settles it

DPD packs three decimal digits into ten bits, so the coefficient is not a plain binary
integer. The consequence is a single decisive test: **twelve is `0x12` under DPD and
`0x0c` under BID**. Any captured value of known magnitude separates the two schemes
outright. All nine captured values matched DPD; none matched BID.

Field layout, on the big-endian orientation (reverse the wire bytes first):

```
 1 bit   sign
 5 bits  combination field  -- leading digit + top 2 exponent bits, or Inf/NaN
 N bits  exponent continuation  (8 for decimal64, 12 for decimal128)
 rest    coefficient continuation, 10 bits per declet
         (5 declets = 15 digits for decimal64, 11 = 33 for decimal128)
```

Combination field `G0..G4` (IEEE 754-2008 §3.5.2): `11110` is Infinity and `11111` is
NaN; otherwise if `G0G1 = 11` the leading digit is `8 + G4` and the exponent's top bits
are `G2G3`, and in every other case the leading digit is `G2G3G4` with exponent top bits
`G0G1`. Exponent bias is 398 (decimal64) and 6176 (decimal128).

#### Implementation notes

`decode_decfloat` / `encode_decfloat` in `src/saprfclib/codec.py`. The declet tables are
generated from the IEEE encoding and decoding rules at import rather than transcribed as 1024
literal entries — a handful of rules per direction is checkable by eye in a way a table of
magic numbers is not.

The decoder accepts all 1024 ten-bit declets, including the 24 non-canonical (redundant)
encodings that IEEE 754-2008 section 3.5.2 requires a decoder to accept; each decodes to the
same digits as its canonical form. The encoder emits canonical declets only. This follows from
the standard and changes no byte the library sends.

Values are `decimal.Decimal` throughout, never `float`. Encoding refuses rather than
rounds: more significant digits than the width holds, or an out-of-range exponent, raises
`ValueError`. Truncating to fit is precisely the corruption this type exists to prevent.

#### Metadata

`RFC_GET_FUNCTION_INTERFACE` reports DECFLOAT16 as `EXID = 'a'` and DECFLOAT34 as
`EXID = 'e'`. `a` was missing from the EXID table, so DECFLOAT16 parameters failed to
parse and were dropped from the descriptor entirely (the 2026-08-31 capture behind
`decfloat_response.bin`); the mapping lives in `_EXID_TO_RFCTYPE` in `src/saprfclib/metadata.py`.

#### Finding a DECFLOAT-typed function module

The DDIC `DATATYPE` codes are four characters: `D16D`/`D16N`/`D16R`/`D16S` and
`D34D`/`D34N`/`D34R`/`D34S`. `DF16_DEC` and friends are ABAP *type* names, not `DATATYPE`
codes, and querying on them matches nothing — an earlier probe searched that way and
concluded, wrongly, that the system had no DECFLOAT at all.

Asking the dictionary properly (`DD04L`/`DD03L` → `FUPARAREF` → `TFDIR` where
`FMODE = 'R'`) found 128 DECFLOAT data elements on A4H and 38 remote-enabled function
modules touching them — but none exposing a scalar DECFLOAT parameter, which is why the
capture still required a purpose-built module. Note also that the built-in ABAP types
`DECFLOAT16`/`DECFLOAT34` are accepted into a function-module interface by the dictionary
but then fail to generate; type such parameters with a DDIC data element instead.

---

### RFCTYPE_XMLDATA (type=28) — Obsolete

No longer used. Skip; do not implement.

---

### RFCTYPE_STRING (type=29) — Variable-Length String

**Wire:** UTF-8 content followed by **one NUL byte**, and **no length prefix**: the enclosing TLV
header (tag `0x0203`) carries the byte count, terminator included. An empty string is the NUL
alone. Live capture 2026-11-12, a purpose-built function module and the reference client, both
directions (`tests/golden/serialization/string_xstring.json`):

```hex
48 65 6c 6c 6f 00                    -- "Hello"
47 72 c3 bc c3 9f 65 20 e2 82 ac 00  -- "Grüße €"
00                                   -- ""
```

saprfclib writes the terminator and removes it when reading. An earlier assumption of a leading
little-endian uint32 length plus UTF-16LE content was wrong.

**An embedded NUL ends the string.** The reference client sends `"ab\0cd"` as `61 62 00`, and the
server reads a STRING up to its first NUL: an echo function module returned `"ab"` to both the
reference client and saprfclib (behavioural probe, 2026-11-25). saprfclib cuts the value at the
NUL before sending, like the reference client, and does not raise: the rest of the value is
lost in both clients.

---

### RFCTYPE_XSTRING (type=30) — Variable-Length Raw Bytes

**Wire:** the raw bytes, with **no length prefix and no terminator**; the TLV header carries the
byte count, and an empty XSTRING is an empty record. Same capture
(`string_xstring.json`): `de ad be ef` travels as exactly those four bytes.

---

### RFCTYPE_INT8 (type=31) — Signed 64-bit Integer (8 bytes)
| Offset | Length | Type | Name | Value (example) | Notes |
|--------|--------|------|------|-----------------|-------|
| 0x00 | 8 | int64-LE | `int8_value` | `08 07 06 05 04 03 02 01` = 0x0102030405060708 | Signed, little-endian |

Live 2026-11-12 (fixture `int8_utclong.json`): the function module returned
0x0102030405060708 as `08 07 06 05 04 03 02 01` and −81985529216486896 as
`10 32 54 76 98 ba dc fe`; the reference client sent −2 as `fe ff ff ff ff ff ff ff`.

---

### RFCTYPE_UTCLONG (type=32) — UTC Timestamp (8 bytes)
An 8-byte little-endian integer. **0 is the initial value**; any other value is
1 + the number of 100-nanosecond units since `0001-01-01T00:00:00`, counted on the calendar
in force at the time — **Julian before 1582-10-15, Gregorian from then on**. The days
1582-10-05 to 1582-10-14 do not exist.

| Value | Wire (LE hex) |
|-------|---------------|
| initial | `00 00 00 00 00 00 00 00` |
| `0001-01-01T00:00:00.0000000` | `01 00 00 00 00 00 00 00` |
| `1582-10-04T23:59:59.0000000` (last Julian day) | `81 29 6f 38 b6 63 ed 06` |
| `1582-10-15T00:00:00.0000000` (first Gregorian day) | `01 c0 07 39 b6 63 ed 06` |
| `1970-01-01T00:00:00.0000000` | `01 00 89 4c 88 81 9f 08` |
| `9999-12-31T23:59:59.9999999` | `00 c0 0a 49 08 2a ca 2b` |

Live 2026-11-12, eleven values (the initial value included) from 0001-01-01 to 9999-12-31, sent by the reference client
and echoed by the function module (fixture `int8_utclong.json`). The reference client
writes and reads values as `YYYY-MM-DDTHH:MM:SS.fffffff`, accepts a trailing `Z`, and
refuses a date in the 1582 gap and a space instead of `T`. saprfclib returns that string
(`None` for the initial value) and accepts it, or a `datetime` (naive is taken as UTC).

---

### RFCTYPE_UTCSECOND (type=33) — UTC Timestamp Second (8 bytes)

| Offset | Length | Type | Name | Value (example) | Notes |
|--------|--------|------|------|-----------------|-------|
| 0x00 | 8 | int64-LE | `utcsecond_value` | — | 8-byte integer, little-endian from a little-endian sender; signed **[ASSUMED]**, see [A1] |

---

### RFCTYPE_UTCMINUTE (type=34) — UTC Timestamp Minute (8 bytes)

| Offset | Length | Type | Name | Value (example) | Notes |
|--------|--------|------|------|-----------------|-------|
| 0x00 | 8 | int64-LE | `utcminute_value` | — | 8-byte integer, little-endian from a little-endian sender; signed **[ASSUMED]**, see [A1] |

---

### RFCTYPE_DTDAY (type=35) — Date Day (4 bytes)

| Offset | Length | Type | Name | Value (example) | Notes |
|--------|--------|------|------|-----------------|-------|
| 0x00 | 4 | int32-LE | `dtday_value` | — | 4-byte integer, little-endian from a little-endian sender; signed **[ASSUMED]**, see [A1] |

---

### RFCTYPE_DTWEEK (type=36) — Date Week (4 bytes)

| Offset | Length | Type | Name | Value (example) | Notes |
|--------|--------|------|------|-----------------|-------|
| 0x00 | 4 | int32-LE | `dtweek_value` | — | 4-byte integer, little-endian from a little-endian sender; signed **[ASSUMED]**, see [A1] |

---

### RFCTYPE_DTMONTH (type=37) — Date Month (4 bytes)

| Offset | Length | Type | Name | Value (example) | Notes |
|--------|--------|------|------|-----------------|-------|
| 0x00 | 4 | int32-LE | `dtmonth_value` | — | 4-byte integer, little-endian from a little-endian sender; signed **[ASSUMED]**, see [A1] |

---

### RFCTYPE_TSECOND (type=38) — Time Second (4 bytes)

| Offset | Length | Type | Name | Value (example) | Notes |
|--------|--------|------|------|-----------------|-------|
| 0x00 | 4 | int32-LE | `tsecond_value` | — | 4-byte integer, little-endian from a little-endian sender; signed **[ASSUMED]**, see [A1] |

---

### RFCTYPE_TMINUTE (type=39) — Time Minute (2 bytes)

| Offset | Length | Type | Name | Value (example) | Notes |
|--------|--------|------|------|-----------------|-------|
| 0x00 | 2 | int16-LE | `tminute_value` | — | 2-byte integer, little-endian from a little-endian sender; signed **[ASSUMED]**, see [A1] |

---

### RFCTYPE_CDAY (type=40) — Calendar Day (2 bytes)

| Offset | Length | Type | Name | Value (example) | Notes |
|--------|--------|------|------|-----------------|-------|
| 0x00 | 2 | int16-LE | `cday_value` | — | 2-byte integer, little-endian from a little-endian sender; signed **[ASSUMED]**, see [A1] |

---

## Hex Examples

Examples marked **[live]** are from live STFC_STRUCTURE capture, SAP A4H, 2026-06-26.
Examples marked **[synthetic]** are constructed; the byte order is the captured one, the value and context are illustrative.

### INT4 (65536 as RFCTYPE_INT) **[live]**
```hex
00 00 01 00  -- 65536 as signed 32-bit little-endian integer
             -- IMPORTSTRUCT offset 24, RFCINT4 field
```

### INT2 (256 as RFCTYPE_INT2) **[live]**
```hex
00 01  -- 256 as signed 16-bit little-endian integer
       -- IMPORTSTRUCT offset 10, RFCINT2 field
```

### FLOAT (3.14159 as RFCTYPE_FLOAT) **[live]**
```hex
6e 86 1b f0 f9 21 09 40  -- 3.14159 as IEEE 754 double, little-endian
                          -- IMPORTSTRUCT offset 0, RFCFLOAT field
```

### CHAR (RFCTYPE_CHAR, CHAR(1) = "A") **[live]**
```hex
41 00  -- "A" as UTF-16-LE (1 char × 2 bytes)
       -- IMPORTSTRUCT offset 8, RFCCHAR1 field
```

### CHAR (RFCTYPE_CHAR, CHAR(4) = "ABCD") **[live]**
```hex
41 00 42 00 43 00 44 00  -- "ABCD" as UTF-16-LE (4 chars × 2 bytes = 8 bytes)
                         -- IMPORTSTRUCT offset 14, RFCCHAR4 field
```

### DATE (RFCTYPE_DATE = "20260626") **[live]**
```hex
32 00 30 00 32 00 36 00 30 00 36 00 32 00 36 00
-- "20260626" as UTF-16-LE (8 chars × 2 bytes = 16 bytes)
-- IMPORTSTRUCT offset 48, RFCDATE field
```

### TIME (RFCTYPE_TIME = "120000") **[live]**
```hex
31 00 32 00 30 00 30 00 30 00 30 00  -- "120000" as UTF-16-LE (6 chars × 2 bytes = 12 bytes)
                                     -- IMPORTSTRUCT offset 36, RFCTIME field
```

### BCD (RFCTYPE_BCD, BCD(5,2) = 123.45) **[synthetic]**
```hex
12 34 5C  -- Packed BCD: 12=0x1,0x2; 34=0x3,0x4; 5C=0x5, sign=0xC(+)
           -- Digits 12345 with sign=positive, decimals=2 → 123.45 (codec._encode_bcd output)
```

### STRING (RFCTYPE_STRING = "Hello")
```hex
48 65 6C 6C 6F  -- "Hello" in UTF-8 (SAP codepage 4110); TLV header carries byte count
```

---

## Evidence Summary

| Type group | Evidence |
|------------|----------|
| INT, INT2, INT1, FLOAT | Live capture 2026-06-26; little-endian for all four |
| CHAR, DATE, TIME | Live capture 2026-06-26; UTF-16LE, fixed width |
| NUM, BYTE | Live capture 2026-11-12 (`string_xstring.json`): NUM(10) is UTF-16LE digits, `0000000042`; RAW(16) is the 16 raw bytes |
| STRING, XSTRING | Live capture 2026-11-12 (`string_xstring.json`): UTF-8 + NUL / raw bytes, no length prefix |
| BCD | Live captures; every sign nibble and the all-zero field (`type_bcd_p15_2`, `bcd_sign.json`, `bcd_sign_nibbles.json`), rounding (`bcd_rounding.json`) |
| DECF16, DECF34 | Live capture, purpose-built function module; little-endian DPD (`decfloat_response.bin`) |
| INT8, UTCLONG | Live capture, purpose-built function module, 2026-11-12 (`int8_utclong.json`) |
| STRUCTURE | Unicode layout from live `DDIF_FIELDINFO_GET` (see framing.md) |
| UTCSECOND…CDAY (33–40) | Width and byte order established, not captured (no release here has them); signedness **[ASSUMED]**, see [A1] |
| DDIC PREC, GGM1, D16S, D34S | Live echo, 2026-11-27 (`ddic_types.json`) |

---

## Known Gaps

### Types 33–40

No dictionary type on kernel 793 or 916 carries them, so none has been captured; whether they
are signed is **[ASSUMED]** (see [A1]). A release that has them, and a function module using
them, would settle it.

### A digit in a packed field's sign position

Every sign nibble `0x0A`–`0x0F` and the all-zero field are captured (`bcd_sign_nibbles.json`). A
field that is not all zero but carries `0x0`–`0x9` in the sign position is not: no capture shows
whether the reference client refuses it or reads it with some sign. saprfclib refuses it. The
probe module would settle it with one more case writing such a byte pattern.

### Deep parameters: what is not captured

- **bgRFC units.** A bgRFC submit carries no payload yet (#34), so neither flat nor deep
  values go into one.
- **Binary basXML with object references** (a `heap` section, `href` attributes) and over
  wRFC: not captured. A module with a reference parameter marked for basXML would settle the
  first.

### STRUCTURE non-Unicode offsets

Structure field positioning uses one of two offset sets depending on whether the session
negotiated Unicode mode. Every system tested negotiates `4103` (UTF-16LE), and a non-Unicode
codepage is refused at logon, so only the Unicode layout is used or documented.

---

*See also: [Framing](framing.md), [Handshake](handshake.md), [Methodology](methodology.md).*
