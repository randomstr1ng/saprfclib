# NI/CPIC Framing Layer

**Evidence:** live captures from 2026-06-26 on, committed as golden fixtures under
`tests/golden/framing/` and replayed in CI; the first was a byte-exact `STFC_CONNECTION`
capture against SAP NetWeaver 7.58. Each section names its own capture or fixture; anything
not established that way is marked `[ASSUMED]`.

---

## Overview

The SAP Network Interface (NI) layer is the lowest-level framing abstraction in the SAP RFC protocol
stack. It sits directly above TCP and provides message-boundary framing on the byte-stream TCP
transport. Every RFC message — function call, handshake packet, or PING — is wrapped in an NI frame.

The layering from the application down to the wire:

```
RFC call                     — function name + ABAP parameters
  → TLV serialization        — parameters encoded as tagged records
  → session/call records     — COM_HEAD (logon frame only) + session and call TLVs
  → NI framing               — prepend 4-byte big-endian length
    → TCP                    — a single writev() of header + payload
```

Framing is symmetric: the read path strips the 4-byte header before handing the payload up.

**Live capture finding (2026-06-26):** RFC connects to port **3300** (SAP Gateway =
`3300 + sysnr`), not port 3200 (dispatcher). The gateway adds a 76-byte APPC/CPI-C transport
header to each RFC data frame, between the NI header and the RFC TLV stream. See the
"APPC/Gateway Header" section below.

---

## NI Frame Format

### Wire Layout

```
Offset  Length  Type        Name            Notes
 0x00     4     uint32-BE   payload_length  Length of payload ONLY. Does NOT include these 4 bytes.
 0x04     N     bytes       payload         RFC message body (N = payload_length)
```

**Total frame size on wire:** `4 + payload_length` bytes.

### Evidence

**Tier: live capture.** Every fixture in `tests/golden/framing/` that was captured at the
NI layer begins with a 4-byte big-endian length whose value equals `len(frame) - 4` —
request and response, from 68 bytes (`client_ni_init_request.bin`) to 6091 bytes
(`rfc_read_table_response.bin`) — so the header is fixed-width and the length excludes
itself. Many fixtures were recorded above the NI layer and start at the GW header instead,
with no length prefix: `rfcping_*`, `gfi_*`, `ddif_*`, `multiframe_*`, `basxml_*`, `wrfc_*`,
among others.

Both directions use the same framing: the read path consumes 4 bytes, byte-swaps them from
network order, and then reads exactly that many payload bytes.

```python
# The whole of NI framing, verified against every NI-prefixed golden fixture
assert struct.unpack_from(">I", frame, 0)[0] == len(frame) - 4
```

The header and payload are written together in a single scatter-gather write, so a frame is
not observable in two pieces on a healthy connection — do not rely on that for parsing,
though: TCP may still split it, and `transport.py` reassembles.

---

## NI Control Messages

The NI layer handles control messages itself, before passing data up to the RFC layer.
Each is identified by an ASCII prefix:

| Message      | Prefix bytes              | Seen as                                          |
|--------------|---------------------------|--------------------------------------------------|
| `NI_PONG\0`  | `4e 49 5f 50 4f 4e 47 00` | SAProuter accepting a route; 8-byte payload (`tests/golden/router/ni_pong_route_accepted.bin`) |
| `NI_RTERR\0` | `4e 49 5f 52 54 45 52 52 00` | SAProuter refusing a route; the marker is followed by a NUL-separated `*ERR*` record, so the payload is variable-length (213 bytes in `tests/golden/router/ni_rterr_route_denied.bin`) |

`transport.py` matches both on the prefix only. Regular RFC
data is passed through without inspection.

---

## Full Wire Stack

```
TCP stream
└── NI frame
    ├── [4B BE]   ni_payload_length        (excludes these 4 bytes)
    ├── [76B]     APPC/GW header           (SAP Gateway transport header, see below)
    ├── [4B]      rfc_stream_marker        (ffff0001=client request, 00000001=server response)
    ├── [12B]     COM_HEAD                 (ONLY on logon frame; absent from call frames)
    └── [N×6+]    TLV records              ([tag 2B][len 2B][data][tag 2B], see TLV section)
                  └── [6B]   terminator   (tag=0xFFFF, len=0)
```

**Port:** SAP Gateway at `3300 + sysnr` (e.g., sysnr=00 → port 3300).

---

## APPC/Gateway Header (76 bytes)

The SAP Gateway inserts a 76-byte header in every RFC data frame (type `06 CB`). This is the
APPC (Advanced Program-to-Program Communications) transport layer that CPI-C uses.

```
Offset  Length  Notes
  0      1      header version: 0x06 on every frame
  1      1      request type (below): 0xCB on RFC data frames
  2      1      connection protocol: 0x02 on every RFC frame
  3      1      mode: 0x00
  4      4      Max NI message size BE uint32 (FF FF 00 00 in client frames)
  8      2      zero in all 85 frames observed
 10      1      info flags 2: 0x01 a long LU name follows (0x0601 frames), 0x02 a
                  long host address, 0x04 immediate, 0x08 SNC active, 0x20 SNC
                  initialisation phase, 0x40 stateless, 0x80 no state check
 11      2      zero in all 85 frames observed
 13      1      FRAME SEQUENCE NUMBER within one response, 1-based. 0 on client
                  requests and on empty 06CE frames. A 22-frame reply
                  numbered its frames 1..22 consecutively with no exceptions.
 14      2      zero in all 85 frames observed
 16      1      info flags 3: 0x01 the frame carries a codepage (set on server
                  responses, which carry "4103" at [69:73]; 0 on client requests,
                  all 85 frames), 0x02 asynchronous RFC, 0x04 hard cancel, 0x08 soft
                  cancel, 0x10 GUI timeout, 0x20 terminal I/O error, 0x40 extended
                  init options, 0x80 distributed trace (0xC0 on 0x0601)
 17      4      BE int32. 500 on a frame that completes the response, -1 on one
                  that does not. See "multi-frame responses" below: this tracks
                  continuation but must NOT drive reassembly, because it also
                  reads -1 on complete terminal replies.
 21      1      info flags 4: 0x01 debug control, 0x02 streaming, 0x04 an RFC
                  destination follows (0x04 in a client's 0x0601, 0x06 in the
                  gateway's reply)
 22      2      zero in all 85 frames observed
 24      4      CPIC handle/sequence (0x00000175 = 373 in registration response)
 28      2      zero in all 85 frames observed
 30      1      info flags: 0x01 synchronous CPI-C function, 0x02 with host
                  address, 0x04 an SAP parameter header follows, 0x08 synchronous
                  request, 0x10 with error information, 0x20/0x40 data with
                  terminal output/input
 31      1      vector: what the sender did — 0x01 initialise conversation, 0x02
                  allocate, 0x04 send data, 0x08 receive, 0x10 flush.
                Bytes 30–31 together, consistent across 76 frames:
                  0x0108  this frame does not complete the response — the first
                          frame of a multi-frame reply, and also a single-frame
                          reply that does not complete the exchange (a refused
                          logon, an incomplete signon): the sender goes on to
                          receive
                  0x0100  a middle frame of a multi-frame reply
                  0x050C  this frame completes the response (including every
                          single-frame reply, and client requests): data sent,
                          then receive
 32      4      BE int32: the CPI-C return code. 0 on all frames but those ending
                  a conversation by failure or cancel, which carry 18, "deallocated
                  normal": the two refusals in the golden fixtures
                  (cpic_logon_error_response, signon_incomplete_752_response) and,
                  over 3122 frames of live captures on 2026-11-26/27, a refused
                  logon, ABAP reporting a short dump (0x0402), ABAP's answer to a
                  client that reported a failing callback handler, and the gateway's
                  cancel acknowledgement 0x06D6 (8 frames). An ABAP exception
                  (0x0401), a normal reply, has 0.
 36      4      BE int32: the SAP return code beside it. 0 in every frame
                  captured, the failures and cancels above included.
 40      8      GW connection handle (the conversation ID), 8 ASCII characters (session.py
                  _GW_HANDLE_OFFSET = 40; e.g. stfc_connection_response.bin). 8
                  blanks on the outbound 0x0601 connect.
 48      4      BE uint32 on 0x06xx data frames: 0 on client requests; 28000,
                  0x8500 or a small value on server responses (stfc_connection_
                  response.bin: 28000; rfcping_response.bin: 0x8500). Meaning not
                  established. On 0x0601 frames bytes 48+ hold the partner LU
                  name instead (see "Server registration").
 52      4      BE uint32, always 2 on responses and 0 on requests
 56      4      BE uint32: THIS FRAME'S OWN PAYLOAD LENGTH. Exact on all 16 frames
                  cross-checked, and 0 on client requests.
 60      4      BE uint32: 1 when this frame completes the response, 0 otherwise
 64      8      0x0601 frames: GW service name ("sapdp00 " in gw_connect_response.bin).
                  0x06CB server responses: zero, with ASCII "4103" (the codepage)
                  at [69:73] (stfc_connection_response.bin).
 72      4      0x49 0x01 0x00 0x00 in gw_connect_response.bin
```

*From `gw_connect_response.bin` for the registration-response values, plus a
differential analysis over 85 GW-framed captures — every golden fixture, a
2-frame `RFC_READ_TABLE` reply and a 22-frame one.*

**Request types (byte 1).** `0x01` initialise conversation, `0x03` accept conversation, `0x05`
allocate, `0x07`/`0x08` send / asynchronous send, `0x09`/`0x0A` receive / asynchronous
receive, `0x0B` deallocate, `0x0D` set TP name, `0x0F` set partner LU name, `0x1B` flush; and
the SAP extensions `0xC9` SAP allocate, `0xCA` SAP init, `0xCB` SAP send, `0xCC` asynchronous SAP
send, `0xCD` sync, `0xCE` ping, `0xCF` register a program, `0xD0` unregister it, `0xD1` accept on
a registered program, `0xD2` end that accept, `0xD3` cancel a registered program, `0xD4` set
user ID, `0xD5` cancel, `0xD6` cancelled, `0xD7`/`0xD8` stop / continue streaming. The frames
saprfclib sends and reads are `0x01`, `0x03`, `0x05`, `0x08`, `0x09`, `0x0B`, `0x0F`, `0xCB`,
`0xCF`, `0xD0`, `0xD1`, `0xD2`, `0xD5` and `0xD6`.

**Corrections to an earlier version of this table.** Three entries were wrong, and
each was wrong in a way that looked plausible:

- **52–63 was recorded as "RFC library name + version, null-padded".** It is three
  BE uint32. The 12 bytes are readable as a padded string, which is why the
  reading survived; nothing in a single capture contradicts it.
- **16 was a 4-byte word and 20 was a separate unknown byte.** The boundary is one
  later: 16 is a single flag byte, and 17–20 is the BE int32 above. Splitting it
  at 16 makes the int32 read as 0x01000001 / 0x01FFFFFF, which looks like a flags
  word and is not one.
- **30 and 31 were two unrelated unknown bytes.** They are the info and vector flag
  bytes, and the three combinations they take are the position marker documented above.

**Key observation from capture:**
- All client→server RFC data frames share an **identical** 76-byte APPC header within a session
  (only the connection handle changes between sessions).
- Server→client frames have variable content in bytes 10-75 (session state, CPIC return codes, etc.)
- The header immediately follows the 4-byte NI header and precedes the RFC TLV stream.

The GW handshake (frames 4-13 in the session) uses different message types (`02 03`, `06 01`,
`06 0F`, `06 05`) for session establishment. `06 CB` = RFC data appears only after handshake.

**Implementation note:** all offsets in the table are NI-payload offsets. From the
GW_CONNECT reply `session.py` reads the GW handle at [40:48] (`_GW_HANDLE_OFFSET = 40`,
`_GW_HANDLE_LEN = 8`) and the gateway-assigned connection index at [78:80]
(`_GW_CONN_IDX_OFFSET = 78`); from the server GW_DONE it checks the codepage echo at [69].
The other header bytes are not parsed. (The `.json` annotation of `gw_connect_response.bin`
counts from the start of the frame, NI prefix included, so its offsets are 4 higher.)

---

## RFC Marker (4 bytes)

```
Client GW_CONNECT request:  <BE16 local index> FF FF
Gateway CONNECT reply:      <same local index> <BE16 connection index>
Every later client frame:   FF FF <connection index>
Later server frames:        00 00 <connection index>
```

Immediately follows the APPC header (at frame offset 80, i.e. NI[4] + GW[76]).
The `FF FF` vs `00 00` high bytes discriminate client→server from server→client frames. The
low 2 bytes are a **connection index the gateway assigns** in its CONNECT reply; the client
echoes it in every later frame. Three parallel connections from one process were assigned
3, 0 and 1 (plain) and 1, 0 and 3 (SNC) — golden fixture
`tests/golden/snc/snc_frame_headers.json` ("connection_index"). That is why committed
captures show different values here (`00 04`, `00 01`): each recorded whatever the gateway
had assigned to that connection.

`saprfclib` echoes the assigned index (`Session.conn_idx`). Frames built without a live
session fall back to `00 04` (`00 09` on SNC), the values earlier releases sent; gateways
accepted those as well, and what a gateway does with the index is not known.

---

## RFC Message Format (NG-RFC)

The RFC TLV stream (after APPC header + RFC marker) carries the RFC message. For NG-RFC
(next-generation) connections, the structure is:

```
Offset  Length   Name          Notes
 0x00    12      COM_HEAD      RFC message eyecatcher (EBCDIC "RFC" + padding)
                               ONLY present on the first (logon) frame of a session.
 0x0C    var     TLV records   Session + call data in tagged format
```

**IMPORTANT:** COM_HEAD appears **only on the logon frame** (session establishment). RFC function
call frames (STFC_CONNECTION, etc.) start the TLV stream directly after the RFC marker — no
COM_HEAD. In the live capture COM_HEAD is only in frame 14 (logon); all
subsequent frames (16, 19, 21, ...) start TLV immediately.

### COM_HEAD (12 bytes)

```
Hex:  D9 C6 C3 F0 F0 F0 F0 F0 F0 F0 F0 F0
```

Decoded as EBCDIC:
- Bytes 0-2: `D9 C6 C3` = `R F C` (EBCDIC code points for "RFC")
- Bytes 3-11: `F0` × 9 = `0 0 0 0 0 0 0 0 0` (EBCDIC digit '0')
- Full string: `"RFC000000000"` in EBCDIC

Trace variant (`TRACE_COM_HEAD`): byte 11 = `E3` = EBCDIC 'T' → `"RFC00000000T"`.

Evidence: live capture — the 12-byte sequence appears at payload offset 80 of the logon frame
and nowhere else in the session. The trace variant is emitted only when the client has tracing
enabled, which is why it does not appear in the fixtures.

COM_HEAD is written on NG-RFC connections only; classic CPI-C connections do not carry it.

### TLV Record Format

Each piece of RFC session/call data is encoded as a tagged record, with a matched opening and
closing marker.

**Standard record (length < 65535):**
```
+--------+--------+----------------+--------+
| tag BE | len BE |    data        | tag BE |
|  2 B   |  2 B   |   len bytes    |  2 B   |
+--------+--------+----------------+--------+
```

**Extended record (length ≥ 65535, i.e., len field = 0xFFFF):**
```
+--------+------+----------+----------------+--------+
| tag BE | FFFF | ext-len  |    data        | tag BE |
|  2 B   | 2 B  |   4 B BE |   ext-len B    |  2 B   |
+--------+------+----------+----------------+--------+
```

Tags are stored **big-endian** on the wire, unlike the ABAP scalar values they wrap.

Every record has BOTH an opening marker (carrying the length) and a closing marker (the same
tag, no length). An empty record is therefore 6 bytes: `[tag BE 2B] [00 00] [tag BE 2B]`.
The closing tag is a cheap structural check — `saprfclib` asserts it matches on every record,
which catches a desynchronised parse immediately rather than 200 bytes later.

### Known TLV Tags

Evidence column: **capture** = the tag was observed on the wire in a committed fixture;
**established** = its role is known but no committed fixture shows it; **[ASSUMED]** = neither
its existence on the wire nor its role is established.

Captures drawn on: STFC_CONNECTION, STFC_EXCEPTION, STFC_DEEP_TABLE, RFC_READ_TABLE,
STFC_CHANGING, STFC_STRUCTURE, RFC_GET_FUNCTION_INTERFACE, DDIF_FIELDINFO_GET, and the
tRFC exchange in `tests/golden/trfc/trfc_reference.json`.

| Tag (hex) | Evidence    | Role                                                                  |
|-----------|-------------|-----------------------------------------------------------------------|
| 0x000b    | capture     | RFC version string: "754" as UTF-16LE on call frames, as 3-byte ASCII in the logon frame (logon_request.bin) |
| 0x0101    | capture     | Session info, 8 bytes (logon_request.bin; tRFC call header)          |
| 0x0102    | capture     | Function name (UTF-16LE, e.g. "STFC_CONNECTION")                     |
| 0x0103    | capture     | 4 bytes: `00000e0b` in a logon, `00000e09` in a tRFC call header     |
| 0x0106    | capture     | 11 bytes, codepage descriptor (logon_request.bin)                    |
| 0x0130    | capture     | Program name: in replies UTF-16LE padded to 80 bytes (e.g. "SAPLSTFC"); in the logon frame 7-byte ASCII "python3" (logon_request.bin) |
| 0x0128    | established | The SAP Passport, as `0x0131`                                         |
| 0x0131    | capture     | The SAP Passport (extended passport: root context ID, transaction ID, connection ID and counter), 230 bytes starting `*TH*`, in every call ABAP sends to a registered server (trfc_inbound.json, bgrfc_inbound.json). Read only by a receiver that tracks passports; saprfclib skips it |
| 0x0160    | established | Skipped by receivers; carries nothing a call needs                    |
| 0x0201    | capture     | Parameter name (UTF-16LE, scalar IMPORTING/EXPORTING pair)           |
| 0x0203    | capture     | Parameter value CHAR (UTF-16LE, fixed-width space-padded)            |
| 0x0205    | capture     | Output table/param declaration (name UTF-16LE, one per return param) |
| 0x0301    | capture     | TABLE param name (UTF-16LE) — binary row format                      |
| 0x0302    | capture     | TABLE row descriptor (8 bytes; contains row count + row size)        |
| 0x0303    | capture     | TABLE row data, one record per row, uncompressed (17 × 402 bytes in gfi_uncompressed_params_response.bin) |
| 0x0304    | capture     | One TABLE row, compressed: cut after its last byte, and restored to the row width `0x0302` declares by repeating that byte. A row with nothing to cut arrives at full width. ABAP's `ARFC_DEST_SHIP` to a registered server sends `STATE` rows as 955-byte records against a 972-byte layout, the last 17 bytes zeros ([trfc.md](trfc.md#inbound-trfc)) |
| 0x0330    | capture     | TABLE DM table id, 4-byte BE uint32 (see "Binary TABLE descriptor layout") |
| 0x0305    | capture     | SAPCOMPRESS-compressed TABLE rows, fragments of one stream (gfi_compressed_params_response.bin) |
| 0x0306    | capture     | Empty; table end (gfi_compressed_params_response.bin, ddif_fieldinfo_rfcsi_response.bin) |
| 0x0310    | capture     | 4-byte BE uint32 used row width, 402 in gfi_compressed_params_response.bin |
| 0x0331    | capture     | 4-byte BE DM table id: opens the reply's section for a table the client sent (see "Tables the client sent") |
| 0x0332    | capture     | 12 bytes `[5, dm_table_id, row]`: delete that row (table_delta.json) |
| 0x0333    | capture     | 12 bytes `[op, dm_table_id, row]`, followed by the row in `0x0334`: op 4 append, 6 insert at row, 7 change row (table_delta.json) |
| 0x0334    | capture     | The row of a preceding `0x0333` edit (table_delta.json) |
| 0x0335    | capture     | Returned form of a table the client sent: 12 bytes, three BE uint32 `[10, dm_table_id, row_count]`, followed by `0x0302` and `0x0304` rows (basxml_et_data_response.bin: `[10, 1, 4]`) |
| 0x0336    | capture     | 4-byte BE DM table id: closes the section `0x0331` opened (basxml_et_data_response.bin, table_delta.json) |
| 0x0337    | capture     | Empty record, after `0x0130` in every call ABAP sends to a registered server (trfc_inbound.json, bgrfc_inbound.json). Skipped by receivers |
| 0x0401    | capture     | ABAP exception key/name (kernel 793; e.g. "FU_NOT_FOUND")            |
| 0x0402    | capture     | ABAP exception message text (kernel 752; e.g. "Logon data incomplete.") |
| 0x0403    | capture     | ABAP exception key/name (kernel 752; alternative to 0x0401)          |
| 0x0411    | capture     | Message variable V1                                                  |
| 0x0415    | capture     | Message class (2 chars, e.g. "00", "FL")                             |
| 0x0416    | capture     | Message type (1 char, e.g. "X", "E")                                 |
| 0x0417    | capture     | ABAP exception/message number (3 chars, e.g. "000", "341")           |
| 0x0418    | capture     | ABAP call-stack breadcrumb (`;W=…,E=…;S=…;D=…`); only `E=<n>` is read, on the wRFC logon path |
| 0x0420    | capture     | RFC return code (4B BE uint32; 0=success)                            |
| 0x0421    | established | Empty: the sender accepts class-based exceptions for this call       |
| 0x0500    | capture     | Call-end / response-start marker (empty record)                      |
| 0x0504    | capture     | Empty; first record of an ARFC_DEST_SHIP (tRFC submit) request       |
| 0x0513    | capture     | Empty; first record of an API_CLEAR_TID (tRFC confirm) request       |
| 0x0502    | capture     | Call-start marker (empty on call frames)                             |
| 0x0503    | capture     | Success marker (empty record) — present iff 0x0417 is absent         |
| 0x0512    | capture     | Parameter section start / end of RFC exchange                        |
| 0x0514    | capture     | Session token / connection ID (16B binary, random per session)       |
| 0x0523    | capture     | Empty; last record of the reply to a server context reset (`reset_server_context.json`) |
| 0x0667    | capture+probe | 8-byte float64 LE: server-side call duration, microseconds; milliseconds when the partner's kernel release (`0x0013`) begins with a digit below 7 |
| 0x0670, 0x0671 | established | SAP logon ticket (`MYSAPSSO2`), UTF-16, at most 4096 characters (issue #78) |
| 0x3c02    | capture     | BASXML section marker (empty; `<` = 0x3C, `,` = 0x02)               |
| 0x3c05    | capture     | BASXML content — XML text in UTF-8 (NOT UTF-16LE)                    |
| 0x4000    | established | Binary basXML (`BXML`, issue #18): opens the parameters              |
| 0x4001    | established | Binary basXML segment                                                 |
| 0x4002    | established | Binary basXML segment, compressed                                    |
| 0x4004    | established | Binary basXML: closes the parameters                                 |
| 0x5000, 0x5001 | established | Parameters in the newer column-wise serialization ([trfc.md](trfc.md#the-0x5001-block-of-2026-07-05)) |
| 0xFFFF    | capture     | TLV stream terminator (empty record, mandatory last)                 |

#### Tags that carry the partner's attributes

A logon reply, and the header of every call ABAP sends, describe the sending side. Several
attributes have two tags; a receiver takes whichever arrives.

| Attribute | Tags | Value seen |
|-----------|------|------------|
| destination | `0x0006` | `ZSAPRFCLIB_BXML` on calls from ABAP to a registered server |
| host | `0x0002`, `0x0453` | the application server's host |
| system ID | `0x0003`, `0x0450` | `A4H` |
| system number | `0x0010`, `0x0452` | `00` |
| system description | `0x0135`, `0x0451` | `DEMOSYSTEM` |
| client | `0x0114`, `0x0134`, `0x0151` | `001` |
| user | `0x0009`, `0x0111`, `0x0150` | `DEVELOPER` |
| language | `0x0115`, `0x0152` | `E` |
| RFC type | `0x0011` | `E` external program, `3` ABAP system (handshake.md) |
| release | `0x0012` | `816` |
| kernel release | `0x0013` | `916 `, followed in a call header by the address |
| IP address | `0x0007` | dotted IPv4 |
| address, IPv6 form | `0x0018` | the address as text |
| program | `0x0130` | the calling program, e.g. `SAPLBGRFC_EXTERN` |
| codepage | `0x0101` bytes 4–7 | `4103` |
| system codepage | `0x0106` bytes 0–3 | `4103` |

`0x0126` (4 bytes, a number), `0x0129` (up to 41 characters), `0x0117` and `0x0163` (empty) are
read by receivers but feed none of these attributes; what they carry is not established.

---

## RFC Function Call Sequence

From a live STFC_CONNECTION capture. Golden fixtures:
`tests/golden/framing/stfc_connection_request.bin`, `stfc_connection_response.bin`.

### Request (client → server)

```
NI header (4B) + APPC header (76B) + RFC marker ffff<conn idx> (4B)
└── TLV stream:
    0x0502  len=0          call-start marker
    0x000b  len=6          RFC version "754" (UTF-16LE)
    0x0102  len=30         function name "STFC_CONNECTION" (UTF-16LE)
    0x0512  len=0          parameter section start
    0x0205  len=16         export param decl "ECHOTEXT" (UTF-16LE)   } one per
    0x0205  len=16         export param decl "RESPTEXT" (UTF-16LE)   } export param
    0x0201  len=16         import param name "REQUTEXT" (UTF-16LE)   }
    0x0203  len=510        import param value (CHAR(255) UTF-16LE, space-padded)
    0xFFFF  len=0          TLV stream terminator
+ invoke footer (8B): 0x0000 | BE16 len(tlv)=0x0288 | 0x0000 | 0x8500
```

### Response (server → client)

```
NI header (4B) + APPC header (76B) + RFC marker 00000001 (4B)
└── TLV stream:
    0x0500  len=0          call-end / response-start marker
    0x0503  len=0          success marker — a result follows
    0x0514  len=16         session token (16B binary)
    0x0420  len=4          return code uint32 BE (0=success)
    0x0512  len=0          parameter section start
    0x0205  len=16         export param decl (schema — echos request)
    ...
    0x0201  len=16         result param name (UTF-16LE)
    0x0203  len=510        result param value (CHAR(255) UTF-16LE, space-padded)
    ...                    (one name/value pair per output param)
    0x0130  len=80         calling program name "SAPLSTFC" (UTF-16LE padded)
    0x0667  len=8          float64 LE = server call duration in microseconds
    0xFFFF  len=0          TLV stream terminator
```

### RFCPING
`RFCPING` is an ordinary zero-parameter function call, not a special frame. It needs
the same GW header, RFC marker, TLV body and invoke footer as any other call; a bare
TLV body is rejected by the gateway, which reads the function name where it expects
the 76-byte header and answers with a plain-text error beginning `*ERR`.

Golden fixtures: `tests/golden/framing/rfcping_request.bin` (138 B),
`rfcping_response.bin` (236 B). Both were captured above the NI layer, so — unlike
the other framing fixtures — they carry **no 4-byte NI length prefix** and start at
the GW header. Captured from A4H kernel 793 / release 758, unicode, codepage 4103.

```
Request (client → server), 138 B total
APPC header (76B) + RFC marker ffff0004 (4B)
└── TLV stream (50 B):
    0x0502  len=0          call-begin marker
    0x000b  len=6          RFC version "754" (UTF-16LE)
    0x0102  len=14         function name "RFCPING" (UTF-16LE)
    0x0512  len=0          end of the call-begin block
    0xFFFF  len=0          TLV stream terminator
+ invoke footer (8B): 0x0000 | BE16 len(tlv)=0x32 | 0x0000 | 0x8500

Response (server → client), 236 B total
APPC header (76B) + RFC marker 00000002 (4B)
└── TLV stream:
    0x0500  len=0          response-start marker
    0x0503  len=0          success marker — a result follows
    0x0514  len=16         session token (16B binary)
    0x0420  len=4          return code uint32 BE (0 = success)
    0x0512  len=0          parameter section start (no parameters follow)
    0x0130  len=80         handling program "SAPLSYSU" (UTF-16LE, padded to 40 chars)
    0x0667  len=8          float64 LE = 138.0 here = 138 us of server time
    0xFFFF  len=0          TLV stream terminator
```

Every record above is followed by its repeated close tag. Two consequences for any
reader, both of which produced real bugs (issue #7):

* **Strip the 80-byte GW header first.** Parsing from offset 0 reads `gw_version`
  (0x0200) as a TLV length, which surfaces as `length 512 exceeds remaining payload`.
* **Skip the repeated close tag.** The return code `0x0420` is the *fourth* record,
  not the first. A walk that does not skip close tags desynchronises by two bytes
  before it gets there and misreads every subsequent tag.

Note the response RFC marker is `00000002` here, where the STFC_CONNECTION response
above shows `00000001`. The low half is the connection index the gateway assigned (see
"RFC Marker"), so it differs per connection; the 80-byte strip keys off the
leading `0x06` GW-frame byte and is unaffected either way.

### XML-encoded table rows (0x3c02 / 0x3c05)
Some tables come back as plain-text XML instead of binary rows. An empty `0x3c02`
brackets the block on both sides and the XML is carried in `0x3c05` chunks:

```
0x0205 len=14   'ET_DATA'                     export declaration (UTF-16LE)
0x3c02 len=0                                  block begin
0x3c05 len=9    '<ET_DATA>'                   UTF-8 — NOT UTF-16LE
0x3c05 len=211  '<item><LINE>a|b|c</LINE></item></ET_DATA>'
0x3c02 len=0                                  block end
```

`RFC_READ_TABLE` uses this for `ET_DATA` when called with `USE_ET_DATA_4_RETURN='X'`,
the flag that avoids truncating STRING columns into `DATA`'s fixed work area. With
the flag set, `DATA` still arrives declared (`0x0301`/`0x0330`/`0x0302`) but carries
no rows.

Golden fixtures: `tests/golden/framing/basxml_et_data_response.bin` (flag set, one
populated row; `DATA` declared with row count 0) and
`rfc_read_table_response.bin` (flag not set: `ET_DATA` arrives as an empty
`<ET_DATA></ET_DATA>` block while `DATA` carries its 2 rows as `0x0304` records).

Two properties that are easy to get wrong:

* **The payload is UTF-8.** Every other string-bearing tag in the protocol is
  UTF-16LE; decoding these chunks that way yields mojibake. ASCII text looks the same
  in both, which is how this was first recorded as ASCII; a German umlaut arrives as
  the two bytes `c3 a4` (`basxml_character_references.json`).
* **The fragments are one document split at arbitrary points, so only the first
  names the table.** In the capture above, chunk 2 begins `<item>` — re-deriving the
  name per chunk files the rows under a table called `item` and loses them.

Row shape observed is the shortcut form: one `<LINE>` element holding the whole
delimited row. The documented alternative puts one element per field. Both work under
the same rule — whatever elements an `<item>` contains become that row's keys.

Multi-row is captured, not inferred. A ten-row `T100` read arrives as ten
`<item>` elements split across two `0x3c05` fragments of 9 and 773 bytes, the first
holding only the opening tag — so **fragment boundaries fall wherever the server
chooses, not on item boundaries**. Golden fixture:
`tests/golden/framing/basxml_et_data_multirow_response.bin`.

**Escaping.** The server escapes the five XML special characters as **decimal character
references** and sends everything else as itself:

| Character | Sent as |
|-----------|---------|
| `&` | `&#38;` |
| `<` | `&#60;` |
| `>` | `&#62;` |
| `"` | `&#34;` |
| `'` | `&#39;` |

No named entity (`&amp;`), hexadecimal or zero-padded reference was seen. Live capture
2026-11-25, `RFC_READ_TABLE` on `T100` texts containing each of these and an umlaut, with the
reference client returning the same text; fixture
`tests/golden/serialization/basxml_character_references.json`.

saprfclib's reader (`_xml_unescape` in `invoke.py`) decodes that, and beyond it follows the
XML 1.0 grammar rather than the one observation. A reference is decided by its value at any
zero-padded width (the digit run is bounded at 32 to keep the scan bounded); the five
predefined entities resolve; a value that is not a Unicode scalar value (a surrogate, or
above U+10FFFF), a bare `&`, an unknown entity and a malformed or unterminated reference are
refused with `ValueError`, as is a payload that is not valid UTF-8. Until #74 a bare `&`, an
unknown entity and an invalid UTF-8 byte were passed through or replaced silently, a surrogate
reference produced a lone surrogate, and a reference padded past eight digits was left as
text.

!!! warning "The XML form is not blank-padded"
    Unlike the binary encoding, the XML form does **not** pad fields to their DDIC
    width. The same query returns `ARBGB` as `FL` here and as `FL` followed by
    eighteen spaces through `DATA`. Row content is otherwise identical field for
    field, but a caller splitting the delimited row gets trimmed values on one path
    and padded values on the other. Verified by running the identical query with and
    without `USE_ET_DATA_4_RETURN`.

!!! danger "This is NOT SAP's BASXML"
    They share a TLV tag and nothing else. SAP's BASXML is a **binary tokenised**
    format: `BasXmlRenderer` writes a header beginning with the literal magic
    `BXML`, then token bytes and a string table, under the
    `http://www.sap.com/abapxml` namespace — an element open is the byte `0x3c`
    followed by a string-table index, not the character `<`. `BasXMLParser` reads it
    back with length-prefixed strings.

    That format is **not implemented**. A payload carrying the `BXML` magic is
    refused with `NotImplementedError` rather than fed to the text reader, which
    would silently produce nonsense.

### Compressed tables

A large table is sent SAPCOMPRESS-compressed under tag `0x0305` instead of one
`0x0303`/`0x0304` record per row. In the committed captures a `PARAMS` table of
404 × 17 = 6868 bytes arrives uncompressed (`gfi_uncompressed_params_response.bin`) and
one of 404 × 44 = 17776 bytes compressed (`gfi_compressed_params_response.bin`).

The server compresses a table by its size in bytes, rows × row width: a probe on ABAP Platform
2025 (2026-11-27) read tables of three row widths either side of the switch.

| Rows × width | Bytes | Sent as |
|--------------|-------|---------|
| 3 × 2000 (`STFC_PERFORMANCE` `ETAB1000`) | 6000 | rows |
| 7 × 1024 (`RFC_READ_TABLE` `DATA`) | 7168 | rows |
| 12 × 664 (`STFC_PERFORMANCE` `ETAB0332`) | 7968 | rows |
| 4 × 2000 | 8000 | compressed |
| 8 × 1024 | 8192 | compressed |
| 13 × 664 | 8632 | compressed |

So the switch is above 7968 bytes and at most 8000; the exact byte in between is not pinned and
does not matter to a reader, which takes either form. This is not a rare path:
`RFC_GET_FUNCTION_INTERFACE` metadata for any function module with enough parameters arrives
compressed.

Golden fixture: `tests/golden/framing/gfi_compressed_params_response.bin` — the GFI
response for `BAPI_USER_GET_DETAIL` (44 parameters, 404 × 44 = 17776 bytes).

```
0x0301  len=12         table name "PARAMS" (UTF-16LE)
0x0330  len=4          DM table id
0x0302  len=8          [BE row_size=404][BE row_count=44]
0x0310  len=4          used row width (402) — the layout width without padding
0x0305  len=250        compressed fragment  } eight fragments of
0x0305  len=250        compressed fragment  } ONE stream, 2000 bytes joined
...
0x0306  len=0          table end
```

The `0x0305` records are **fragments of a single stream**, not independently
compressed blocks — decompressing one on its own fails. Concatenate them all first.
The joined payload then carries an 8-byte wrapper before the SAPCOMPRESS stream:

```
[0:4]   unidentified
[4:8]   BE uint32 — length of the compressed stream (1921 here)
[8:]    SAPCOMPRESS stream:
        [0:4] LE uint32 uncompressed length (17776)
        [4]   algorithm byte (0x12 → LZH)
        [5:7] magic 1f 9d
        [7]   config
```

Trailing bytes after the compressed stream pad the last record to its fixed size.

!!! warning "Two row shapes, two widths"
    The same row type reaches the client at two widths.

    * **Per-row `0x0303`/`0x0304`** — each record is one row at its *used* width. The
      `0x0302` row size may be larger: `gfi_uncompressed_params_response.bin` declares
      `row_size=404` while each of its 17 `0x0303` records is 402 bytes.
    * **Compressed `0x0305`** — the decompressed blob carries no row boundaries; here
      it is 17776 bytes for 44 rows, i.e. 404 per row.

    So neither the `0x0302` row size nor a layout width can be used to slice both
    forms. `codec.py` takes the row width as the byte count of the table's rows divided
    by the row count `0x0302` declares, and refuses a byte count that does not divide
    evenly. That gives 402 for the per-row form and 404 for the compressed one.


### Column-wise serialization (`0x5000` / `0x5001`)

Besides the classic records and basXML there is a third way to carry a call's parameters: one
or more `0x5000`/`0x5001` records, each a container of at most 28000 bytes. A container starts with `^` or `$`, then
an `H` header: the protocol version, the serializer version the sender understands, and a
16-bit flag word in the sender's integer format, whose `0x4000` bit selects LZ4 compression and
`0x8000` zlib. Compressed data is a sequence of LZ4 packages — two 4-byte lengths in the
sender's integer format, uncompressed then compressed, and one LZ4 block, which may refer back
into the previous package — decoded by `compress.lz4_packages_decompress`. The values
themselves are written column by column. saprfclib does not implement this serialization:
nothing it sends selects it, and only the July capture under Known Gaps in trfc.md showed a
`0x5001` record arriving.

### Exception Response (server → client when ABAP exception raised)

From a live STFC_EXCEPTION call capture (2026-06-28). Golden fixture:
`tests/golden/framing/stfc_exception_response.bin` (128 bytes).

```
NI header (4B) + APPC header (76B) + RFC marker 00000004 (4B)
└── TLV stream:
    0x0500  len=0          call-end marker (empty, with suffix)
    0x0417  len=6          exception number: 3 UTF-16LE chars, e.g. "000"
    0x0401  len=14         exception key/name: N UTF-16LE chars, e.g. "EXAMPLE"
    0xFFFF  len=0          TLV stream terminator
```

**Note:** No 0x0503 or 0x0514 tags on exception response — the frame is minimal.
The exception KEY matches the ABAP RAISE statement (`RAISE EXAMPLE`).
The exception NUMBER is the ABAP MESSAGE number (3-digit "000" when no explicit message).

### Server registration (registered server → gateway)

From a live capture — golden fixture
`tests/golden/framing/server_registration_request.bin` (457 bytes including the NI header).

Parameter checks `saprfclib` applies when an `RfcServer` is created and before it registers
(`server_session.check_program_id`): PROGRAM_ID must be non-empty, at most **63** characters
and must not contain `*`; the gateway host string is capped at 2048 characters; the gateway
service must be non-empty.

Both PROGRAM_ID limits are the gateway's. A probe on ABAP Platform 2025 (2026-11-27)
registered a server under each ID, with the full ID in the TPNAME frame, pointed a TCP/IP
destination at it and called through it:

| PROGRAM_ID | Called through the destination |
|------------|--------------------------------|
| 63 characters | yes |
| 64, 65, 100, 200, 248 characters | no (`CPIC-CALL: 'ThSAPOCMINIT'`) |
| 15 characters containing `*` | no |

In none of the refused cases did the registration itself fail: the gateway accepted it and
never routed a call there. A destination naming a registered 33-character ID with only its
last character changed was not routed to it either. Before this,
saprfclib allowed 64 characters and cut the ID to 63 in the TPNAME frame without a word, and
the check did not run on the live registration path at all.

**Registration request (server → gateway)** — the same `0x0601` GW_CONNECT frame a client
emits, and independent of the PROGRAM_ID on the wire:

```
NI header (4B) + GW header (0x0601 GW_CONNECT)
  [0]      0x06            GW frame
  [1]      0x01            GW_CONNECT type
  [10]     0x01 / [16] 0xC0 / [21] 0x04 / [22] 0x00   as captured (server_registration_request.bin; the gateway's replies carry 0x06 at [21])
  [40:48]  8 spaces        no GW handle yet on outbound connect
  [48:56]  "NWRFC   "      remote RFC partner LU name (NOT the PROGRAM_ID)
  [76:80]  0000 ffff       request marker (ACK carries 0000 0004)
  variable: local IP / NI hostname / service / OS user / time() blob @ [122:138]
```

> **PROGRAM_ID is NOT carried in this 0x0601 frame** (verified: it appears in no
> encoding in the capture). The "NWRFC" string is the fixed partner LU name. The
> PROGRAM_ID/tpname is conveyed to the gateway by the follow-up `SAP_CMACCPTP3`
> accept exchange (Wave 2). RFC marker direction: `ffffXXXX` = request,
> `0000XXXX` = the gateway-accepted reply.

**Registration ACK (gateway → server)** — echoes the request with: [21] 0x04→0x06
(acceptance flag), [40:48] = gateway-assigned ASCII connection handle (e.g.
`36964135`), [78:80] ffff→0004 (accepted tail).

**Registration socket as `RfcServer.serve_forever()` drives it** — from a live
NW RFC SDK capture (2026-10-27, program ID `ZFTNT_SIGTEST`, A4H gateway). Golden fixtures:
`server_ni_init_client_long_progid.bin`, `server_reg_waiting.bin`,
`server_dispatch_done.bin`, `server_listen_end.bin`. Offsets are payload offsets (NI header
excluded).

```
1. server → gw  64B   first frame
   [0:2]   020b
   [2:6]   local IPv4
   [10:20] program_id[:9], NUL-padded to 10
   [20:24] "1100"
   [28:30] 0006
   [30:38] local hostname[:8], blank-padded
   [38:46] program_id[:8], blank-padded   (the full ID goes in frame 3)
   [46:54] 8 blanks                       MUST be blank — see below
   [54:58] 06cb ffff
2. gw → server  64B   echo with [20:24]="4103", [28:30]=000f, [54:56]=06fb
3. server → gw  512B  hostname NUL-terminated at [0:128], program_id NUL-terminated
                      at [128:192], rest blanks
4. server → gw  80B   06d1: [2:4]=0700 [4:6]=ffff [30]=01 [40:48]="H0000001"
                      [48:52]=00000050 [76:80]=ffffffff
5. gw → server        06cf when a call arrives; gateway conversation ID at [40:48]
   gw → server  80B   06ce, unprompted, about every 314 s while idle — no reply
```

`06ce` on an idle registration (golden fixture `server_idle_06ce.bin`): the SDK answers it
with a TCP ACK only and keeps listening; saprfclib, sending nothing, stayed registered for
12 minutes. Its [40:48] is `"0000007\0"`, not a conversation ID — every call is preceded by
a `06cf` carrying the real one. The frame is the gateway's ping (request type `0xCE`, see
the request-type list above); whether its interval is a gateway setting is not established. Not the same context as the `06ce` run in the client
capture described under "One unexplained observation".

After the 0608 reply the SDK sends 060b, 06d2 (same as 06d1 but type 06d2, the gateway
conversation ID at [40:48], [76:80]=ffff0001) and then 06d1 again to wait for the next call.
06d0 (same as 06d1, type 06d0) appears once, at shutdown, immediately before FIN. Up to
0.1.8 saprfclib sent 06d0 after every call; in a live test on 2026-10-27 the gateway then
delivered no further calls. saprfclib sends 06d0 from `stop()`'s cleanup path: `stop()`
only shuts down the socket's read side, and the serve thread sends 06d0 and closes. It is
not sent when the gateway closed the connection first.

Payload [46:54] of frame 1 must be blank. Behavioural probe on 2026-10-27 against the same
gateway: with blanks the gateway replies with frame 2; with `"GTEST   "` it closes the
handle without replying and the gateway log records `REGISTER_TP conv id not initialized`
(issue #58). Up to 0.1.8, saprfclib wrote `program_id[:16]` across [38:54], so every
program ID longer than 8 characters failed to register.

The field is the conversation ID. A program the gateway starts itself (SM59 type T,
"Start on application server") connects back with kind `0203` and puts the conversation ID
it was given at [46:54]; the gateway echoes it and uses it at [40:48] of every following
`06xx` frame on that connection. Captured 2026-10-27 (S/4HANA 2025, program `sapxpg`) for
five connections, each with a different ID: golden fixture
`client_ni_init_started_program.bin`. Such a program reaches a local gateway over the Unix
domain socket `/tmp/.sapstream33NN`, so the capture is an strace of the gateway process; a
TCP capture shows nothing. A registration has no conversation yet, so [46:54] is blank.

`[0:2]` selects the connection kind: `0203` opens a client connection, `020b` a
registration. Every client capture opens with `0203` (`client_ni_init_request.bin`, NW RFC
SDK and saprfclib clients); the registered-server capture opens with `020b`. Behavioural
probe 2026-10-27: a registration sequence opened with `0203` is answered
`*ERR* wrong appc header version (111) from client` — the gateway reads the following
512B TPNAME frame as a client APPC header (111 = `0x6f`, the first hostname byte). The body
layout of the two is the same. `client_ni_init_request.bin` / `client_ni_init_reply.bin`
were committed as `server_ni_init_client` / `server_ni_init_gateway`, a misreading of a
client-socket capture as a registration.

**Inbound call (gateway → registered server)** reuses the 06-family data frame
(`0x060F` data + `0x0605` GW_DONE) carrying the assigned handle and the peer IP. It is
deserialized by the same TLV path as a client-side response — the server direction is the
client direction run backwards, which is why `server_session.py` mirrors `session.py` rather
than reimplementing the parse.

All inbound bytes are peer-influenced and therefore untrusted: parse them with the
bounds-checked TLV walker, never with offset arithmetic that trusts a length field.

### CHANGING Parameter Encoding

From a live STFC_CHANGING capture (2026-06-28). Golden fixtures:
`tests/golden/framing/stfc_changing_request.bin` (260B),
`tests/golden/framing/stfc_changing_response.bin` (336B).

**CHANGING params use the SAME `0x0201 + 0x0203` tag pair as IMPORTING/EXPORTING.**
The direction (IMPORT / EXPORT / CHANGING) is determined entirely by PARAMCLASS metadata
from `RFC_GET_FUNCTION_INTERFACE` ('I'/'E'/'C') — no distinct TLV tag exists for CHANGING.

CHANGING params appear in BOTH the request (call-time value) AND the response (post-call value):

```
Client → server (STFC_CHANGING: START_VALUE=10, COUNTER=1):
    0x0502  len=0          call-start marker
    0x000b  len=6          '754' (version)
    0x0102  len=26         'STFC_CHANGING' (function name)
    0x0512  len=0          param section start
    0x0205  len=14         'COUNTER' (declare as export: will be returned)
    0x0205  len=12         'RESULT'  (declare as export: will be returned)
    0x0201  len=14         'COUNTER'     ← CHANGING param (PARAMCLASS='C')
    0x0203  len=4          01 00 00 00   ← value = 1 (INT4 LE)
    0x0201  len=22         'START_VALUE' ← IMPORTING param (PARAMCLASS='I')
    0x0203  len=4          0a 00 00 00   ← value = 10 (INT4 LE)
    0xFFFF  len=0          terminator

Server → client (response: COUNTER=2, RESULT=11):
    0x0500  len=0          call-end marker
    [session tags 0x0503, 0x0514, 0x0420, 0x0512]
    0x0205  len=12         'RESULT'
    0x0205  len=14         'COUNTER'
    0x0201  len=12         'RESULT'     ← EXPORTING param
    0x0203  len=4          0b 00 00 00  ← value = 11 (INT4 LE)
    0x0201  len=14         'COUNTER'    ← CHANGING param (new value)
    0x0203  len=4          02 00 00 00  ← value = 2 (INT4 LE)
    0x0130  len=80         'SAPLMRFC' (program name)
    0x0667  len=8          float64 LE = server call duration in microseconds
    0xFFFF  len=0          terminator
```

**Scalar type encoding in 0x0203 values:**
- `INT1` (byte): 1 byte LE
- `INT2` (short): 2 bytes LE
- `INT4` (int): 4 bytes LE — e.g. `0a 00 00 00` = 10
- `CHAR(n)` (ABAP CHAR): `2n` bytes UTF-16LE, space-padded — e.g. CHAR(255) = 510 bytes
- `FLOAT` (double): 8 bytes IEEE-754 double LE
- `RAW(n)` (ABAP RAW): `n` bytes verbatim
- `DATE` (YYYYMMDD): 16 bytes UTF-16LE
- `TIME` (HHMMSS): 12 bytes UTF-16LE

### STRUCTURE Parameter Encoding

From an STFC_STRUCTURE capture (2026-06-28). Golden fixtures:
`tests/golden/framing/stfc_structure_request.bin` (526B),
`tests/golden/framing/stfc_structure_response.bin` (1438B).

STRUCTURE params (ABAP structures) use the same `0x0201 + 0x0203` pair as scalars.
The value is the raw binary struct: each field encoded per its ABAP type, in declaration order,
at its aligned offset. Fields are **not** packed tightly. In `stfc_structure_request.bin` a
pad byte follows the INT1 at offset 12, and 2 pad bytes precede the INT4 at offset 24. The
alignment per DDIC type is in "Row width: the structure's padded width" below.

```
Client → server (IMPORTSTRUCT with RFCTEST struct):
    0x0201  len=24     'IMPORTSTRUCT' (param name)
    0x0203  len=264    [raw binary: RFCFLOAT(8B) + RFCCHAR1(2B) + RFCINT2(2B) + ...]
```

The server echos the struct back in ECHOSTRUCT via the same `0x0201 + 0x0203` encoding.

### TABLE Parameter Encoding

Two formats observed for TABLE parameters, depending on param direction and type.

#### XML format (0x3c02 / 0x3c05) — deep and table-typed parameters

Used for a deep structure parameter and for every table-typed IMPORTING, EXPORTING or
CHANGING parameter, whether its rows are deep or flat; which parameters, and the value forms,
are in [Serialization](serialization.md#deep-parameters-xml-in-0x3c02-0x3c05). It is chosen
per parameter by its type, not negotiated. First seen in an STFC_DEEP_TABLE capture
(2026-06-28). Golden fixtures:
`tests/golden/framing/stfc_deep_table_request.bin` (441B),
`tests/golden/framing/stfc_deep_table_response.bin` (1144B).

```
Client → server (IMPORTING table with rows):
    ...
    0x0205  len=20         expected export table name "EXPORT_TAB" (UTF-16LE)
    0x3c02  len=0          BASXML section start (marker, empty)
    0x3c05  len=217        raw ASCII: <IMPORT_TAB><item><I>1</I><C>ROW01</C>...</item>...</IMPORT_TAB>
    0x3c02  len=0          BASXML section end (marker, empty)
    0xFFFF  len=0          TLV terminator

Server → client (EXPORTING table with rows in response):
    0x0205  len=20         exported table name "EXPORT_TAB"
    0x0205  len=16         exported scalar name "RESPTEXT"
    0x3c02  len=0          BASXML section start
    0x3c05  len=12         raw ASCII: <EXPORT_TAB>
    0x3c05  len=282        raw ASCII: <item>...</item><item>...</item>...
    0x3c02  len=0          BASXML section end
    0x0201  len=16         scalar name "RESPTEXT" (UTF-16LE)
    0x0203  len=510        scalar value (UTF-16LE, space-padded)
    ...
```

**BASXML values** (0x3c05) are raw ASCII/UTF-8 XML, NOT UTF-16LE.
The tag prefix `0x3c` = `<` is the ASCII '<' character — a mnemonic, not a coincidence.

XML structure per table: `<TABLE_NAME><item><field>val</field>...</item>...</TABLE_NAME>`
XSTRING fields are base64-encoded within the XML.

#### Binary format (0x0301 / 0x0302 / 0x0304) — flat CHAR-based TABLES params

Used for TABLES parameters with flat structure (no STRING/XSTRING). From an
RFC_READ_TABLE capture (2026-06-28). Golden fixtures:
`tests/golden/framing/rfc_read_table_request.bin` (354B),
`tests/golden/framing/rfc_read_table_response.bin` (6091B).

```
Server → client (TABLES param with rows):
    0x0301  len=8          table name "DATA" (UTF-16LE)
    0x0330  len=4          DM table id (see "Binary TABLE descriptor layout")
    0x0302  len=8          row width + row count (see "Binary TABLE descriptor layout")
    0x0304  len=1024       row 1 data (UTF-16LE, padded to ABAP table row width)
    0x0304  len=1024       row 2 data (UTF-16LE, padded to ABAP table row width)
    ...                    one 0x0304 per row
    0x0301  len=12         next table name "FIELDS"
    0x0330  len=4          ...
    0x0302  len=8          ...
    0x0304  len=206        FIELDS row (UTF-16LE, padded)
    ...
```

Row data is fixed-width UTF-16LE, padded to the ABAP table row length with spaces.
The ABAP row width determines the `0x0304` value length (e.g. 512 chars = 1024 bytes for RFC_READ_TABLE.DATA).

---

## CPIC / Gateway Layer Clarification

**Updated by live capture:** an early working assumption was "no CPIC header on the wire". That
was wrong. CPIC itself is a state machine and contributes no framing, but the **SAP Gateway
transport** (APPC layer) does add a 76-byte header to every RFC data frame on port 3300.

The correct picture:

```
Wire = NI(4B) + APPC_GW_HEADER(76B) + RFC_MARKER(4B) + TLV_STREAM
```

The CPIC-side conversions are internal data-format handling (8-bit byte representation ↔ CPIC
native format), not wire framing — they leave no trace in the bytes.

**Open question:** connecting directly to port 3200 (dispatcher rather than gateway) — does the
APPC header still appear? Not captured. Port 3300 is the path every client tested
uses by default, so this has not been exercised.

---

## Python Reference Implementation

```python
import struct

NI_HEADER_SIZE = 4  # every golden fixture

# RFC eyecatcher (EBCDIC "RFC000000000")
RFC_COM_HEAD = bytes([0xD9, 0xC6, 0xC3] + [0xF0] * 9)  # 12 bytes


def parse_ni_frame(data: bytes) -> tuple[int, bytes]:
    """Return (payload_length, payload). Raises ValueError if truncated."""
    if len(data) < NI_HEADER_SIZE:
        raise ValueError(f"Frame too short: {len(data)} < {NI_HEADER_SIZE}")
    (payload_length,) = struct.unpack_from(">I", data, 0)
    if len(data) < NI_HEADER_SIZE + payload_length:
        raise ValueError(f"Incomplete frame: have {len(data)}, need {NI_HEADER_SIZE + payload_length}")
    return payload_length, data[NI_HEADER_SIZE : NI_HEADER_SIZE + payload_length]


def build_ni_frame(payload: bytes) -> bytes:
    """Wrap payload in a 4-byte NI header."""
    return struct.pack(">I", len(payload)) + payload


def parse_tlv(data: bytes, offset: int = 0) -> tuple[int, bytes, int]:
    """Parse one TLV record. Returns (tag, data, next_offset)."""
    tag = struct.unpack_from(">H", data, offset)[0]
    offset += 2
    raw_len = struct.unpack_from(">H", data, offset)[0]
    offset += 2
    if raw_len == 0xFFFF:
        length = struct.unpack_from(">I", data, offset)[0]
        offset += 4
    else:
        length = raw_len
    payload = data[offset : offset + length]
    offset += length
    close_tag = struct.unpack_from(">H", data, offset)[0]
    assert close_tag == tag, f"TLV close tag mismatch: {close_tag:#06x} != {tag:#06x}"
    offset += 2
    return tag, payload, offset
```

---

## Hex Example

From `tests/golden/framing/stfc_connection_request.bin` (740 bytes).
Live capture SAP A4H sysnr=00 port=3300, STFC_CONNECTION call.

**Note on offsets:** the left column is the offset from byte 0 of the frame (NI prefix
included). The GW header occupies [0x04:0x50], the RFC marker [0x50:0x54], and the TLV
stream starts at 0x54. GW header offsets in the right column are NI-payload offsets, as in
the "APPC/Gateway Header" table. Generated from the fixture bytes.

```
Offset   Bytes                                            Field
0x0000:  00 00 02 e0                                      NI payload_length = 736 (BE uint32)
0x0004:  06 cb 02 00 ff ff 00 00                          GW header [0:8]
0x000c:  00 00 00 00 00 00 00 00                          GW header [8:16]
0x0014:  00 00 00 00 00 00 00 00                          GW header [16:24]
0x001c:  00 00 00 08 00 00 05 0c                          GW header [24:32]
0x0024:  00 00 00 00 00 00 00 00                          GW header [32:40]
0x002c:  37 35 35 36 38 34 34 32                          GW handle "75568442" (ASCII), GW header [40:48]
0x0034:  00 00 00 00 00 00 00 00                          GW header [48:56]
0x003c:  00 00 00 00 00 00 00 00                          GW header [56:64]
0x0044:  00 00 00 00 00 00 00 00                          GW header [64:72]
0x004c:  00 00 00 00                                      GW header [72:76]
0x0050:  ff ff 00 01                                      RFC marker: FF FF + connection index 1
0x0054:  05 02 00 00 05 02                                TLV 0x0502 len=0 (call-start)
0x005a:  00 0b 00 06 37 00 35 00 34 00 00 0b              TLV 0x000b len=6 "754" (UTF-16LE) + close tag
0x0066:  01 02 00 1e                                      TLV 0x0102 len=30 (function name)
0x006a:  53 00 54 00 46 00 43 00 5f 00 43 00 4f 00 4e 00  "STFC_CON" (UTF-16LE)
0x007a:  4e 00 45 00 43 00 54 00 49 00 4f 00 4e 00        "NECTION" (UTF-16LE)
0x0088:  01 02                                            TLV 0x0102 close tag
0x008a:  05 12 00 00 05 12                                TLV 0x0512 len=0 (parameter section)
...                                                       [0x0205 ECHOTEXT, 0x0205 RESPTEXT, 0x0201 REQUTEXT, 0x0203 len=510]
0x02d6:  ff ff 00 00 ff ff                                TLV 0xFFFF len=0 (terminator)
0x02dc:  00 00 02 88 00 00 85 00                          invoke footer: 0000 | BE16 0x0288 = TLV length 648 | 0000 | 8500
```

See `tests/golden/framing/stfc_connection_request.json` for full field-by-field annotation.

### Tables the client sent

A TABLES parameter the client sent rows for is identified in the reply by the DM table id
the client gave it in `0x0330`, not by name. Each such table gets a section from `0x0331
[dm]` to `0x0336 [dm]`, and inside it the server sends what happened to the table:

| Inside the section | Meaning |
|--------------------|---------|
| nothing | unchanged: the table comes back as it was sent |
| `0x0333 [4, dm, row]` + `0x0334` row | append; `row` is the new last row |
| `0x0333 [6, dm, row]` + `0x0334` row | insert at `row` |
| `0x0333 [7, dm, row]` + `0x0334` row | change `row` |
| `0x0332 [5, dm, row]` | delete `row` |
| `0x0335 [10, dm, count]` + `0x0302` + rows | the whole table again (after a sort or a clear) |

Rows are numbered from 1, and the edits apply in the order sent: a change of row 1, a
delete of row 3 and an append at row 3 turn A, B, C into MOD1, B, NEW1. Live capture
2026-11-12: a purpose-built function module editing its TABLES parameter in each of these
ways, called by the reference client (`tests/golden/serialization/table_delta.json`).
saprfclib rebuilds the table from the rows it sent and these edits, and returns an untouched
table as it was sent, as the reference client does (`invoke._apply_table_deltas`). A table
the client did not send comes back under `0x0301` with its name, numbered on from the
client's ids.

---

### Resetting the server context

`reset_server_context()` drops the ABAP session state behind a connection (function-group
globals, buffers, an open LUW) and keeps the connection and its logon. On the wire it is an
**ordinary zero-parameter call of `SYSTEM_RESET_RFC_SERVER`**, which the reference client sends
without a metadata lookup first:

```
0502 len=0 | 000b "754" | 0102 "SYSTEM_RESET_RFC_SERVER" | 0512 len=0 | ffff
```

The reply is an ordinary reply that ends with an extra empty `0x0523` record. Live capture
2026-11-25 (reference client, kernel 793), fixture
`tests/golden/framing/reset_server_context.json`; saprfclib's request body is byte-identical to
it (the GW header carries the connection's own conversation id and connection index).

What it does was checked with a probe function module that keeps a value in its function group
(`STATICS`): set a value, reset, read it back empty; set another value and it persists from call
to call again; a second reset clears it again. The reference client and saprfclib behave
identically (behavioural probe, 2026-11-25).

`ConnectionPool(..., reset_on_release=True)` and `AsyncConnectionPool` call it on every release,
so the next borrower starts with a clean session; a connection whose reset fails is closed
instead of lent again. Over WebSocket RFC no reset was captured, and `reset_server_context()`
refuses rather than sends one.

### Metadata and the server's loaded version

saprfclib learns a function's interface with `RFC_GET_FUNCTION_INTERFACE` and the layout of
each DDIC type it uses with `DDIF_FIELDINFO_GET`, then caches both for the life of the process.
A behavioural probe on ABAP Platform 2025 (kernel 916, 2026-11-26) changed a probe function
module's interface and activated it while connections that had already called it stayed open.
It established:

- **Nothing on the wire says a cached descriptor is stale.** `RFC_GET_FUNCTION_INTERFACE`'s
  interface has no change date. A call made with the old descriptor after the change raised no
  error: a structure parameter that had grown (`BAPIRET1` to `BAPIRET2`) came back decoded with
  the old, shorter layout, and the new fields were simply missing.
- **A server session keeps running the version it loaded.** After `IV_A` was widened from
  `CHAR20` to `CHAR30`, a connection that had called the module before the change and was then
  sent a 30-character value with a refreshed descriptor had it read as 20 characters
  (`strlen` 20), with no error. The same connection after `reset_server_context()`, and a new
  connection, ran the new version (`strlen` 30). With a grown structure, the old session's reply
  still carried the old width, so the refreshed descriptor could not decode it; saprfclib
  refused the reply and retired the connection.
- **`RFC_METADATA_GET` reports a change date.** Called with `GET_TIMESTAMPS='X'`, its
  `FUNCTIONNAMES` table returns `UDAT` and `UTIME` per function; without the flag both come back
  blank. Both moved when the probe module's interface was changed and activated.
- **A structure change moves the type's timestamp, not the function's date.** Probe,
  2026-11-26: a component was added to a flat structure that a deep structure contains and a
  module uses, and nothing else was touched. The module's `UDAT`/`UTIME` stayed where they
  were (11:55:30). `DATATYPESCONT-TIMESTAMP`, returned for the types named in `DATATYPES`
  (nested types included, as the server resolves them), moved for the changed structure and for
  the structure containing it (both to 14:52:33). Without `DATATYPES` no type timestamps come
  back. A function that no longer exists comes back in `FUNC_ERRORS` (`FU_NOT_FOUND`).
- **`RFC_GET_FUNCTION_INTERFACE` kept the old length.** After that change it still reported the
  structure parameter at 144 bytes, while `DDIF_FIELDINFO_GET` already listed the new component;
  a call through a fresh connection, which takes the layout from `DDIF_FIELDINFO_GET`, sent and
  read the new component.

What the library does with this: `invalidate_metadata()` on a connection, a pool or a
`MetadataCache` forgets the cached descriptors and the DDIC layouts cached alongside, so the
next call fetches them again. A pool also resets every connection loaded before the invalidate
(`reset_server_context()`, in place of its health check) before it lends it again. A single
connection does not reset itself, because that would drop session state the caller may still
need: call `reset_server_context()` after `invalidate_metadata()`, or open a new connection.

Change detection is opt-in. `check_metadata()` asks `RFC_METADATA_GET`, for every function
cached for the system, for its date and the timestamps of the types its descriptor uses (one
round trip per function), compares them with what the previous check recorded, and invalidates
the functions whose stamp moved or that are gone. The first check of a function only records:
a change before it is not seen. A pool with `metadata_check_interval` runs it at most once per
interval on the connection it is about to lend, and that connection is then reset by the
staleness rule above. Probe, 2026-11-26: a baseline check reported nothing, the structure
change above was then reported for the module that uses it, and after the reset the call used
the new layout.

### Callbacks

A function module that calls `CALL FUNCTION ... DESTINATION 'BACK'` sends, where the client is
waiting for its reply, a request for the client to run a function. Live capture, ABAP Platform
2025 (kernel 916), 2026-11-26, with a purpose-built module calling back to the client
(`tests/golden/framing/callback.json`):

```
0x0502  call start          (a reply opens with 0x0500 instead)
0x000b  "816"               the server's release
0x0102  function name
0x000b  "816"
0x0130  the calling program, e.g. SAPLZSAPRFCLIB_SIG2
0x0514  session token
0x0420  0
0x0512
0x0205  ...                 every parameter, importing ones included
0x0201 / 0x0203 ...         the importing values
```

That is the shape of a call to a registered server, so the client answers it as a server does:
saprfclib decodes the request and writes the reply with `RfcServer`'s code, in an ordinary
`0x06CB` frame of the same connection, then reads on for the reply to its own call. Live: a module
calling `STFC_CONNECTION` back three times received each answer, and the outer call then
returned. What the client may answer when it cannot serve the callback:

- **No handler.** The reference client sends nothing: it closes the connection and raises
  `RFC_NOT_FOUND`. saprfclib answers as a server answers a call to a function it does not have,
  with the ABAP exception `FU_NOT_FOUND` (`0x0500`, `0x0415` `FL`, `0x0416` `E`, `0x0417`
  `046`, `0x0411` the function, `0x0401` `FU_NOT_FOUND`). Live: the calling ABAP caught it
  (`EXCEPTIONS OTHERS`, `sy-subrc` 3), finished, and the connection stayed usable.
- **A handler that failed.** The reference SDK's server answers a failing handler with its
  header records and `0x0402` carrying a message (and `0x0403` `RFC_NOT_FOUND` before it for a
  function it does not have); ABAP receives `SYSTEM_FAILURE`. Sent back on the caller's own
  conversation that ends it: the gateway answers with an empty frame, so the outer call is lost
  too. saprfclib sends that answer for a raising handler and raises `CommunicationError` naming
  the callback; the connection is retired.

`RfcServer` answers a call it cannot run in the reference server's form too: `0x0403`
`RFC_NOT_FOUND` and `0x0402` "Function <name> not found" for a function it has no handler for,
`0x0402` with the message for a handler that raised (and for its other refusals), and no
`0x0500` or `0x0420`. It leaves out the reference server's header records. Live, 2026-11-26,
through a registered destination: ABAP received `SYSTEM_FAILURE` with exactly those messages,
as from the reference server, and the server went on serving
(`tests/golden/framing/callback.json`). It used to send `0x0500`, an `[ASSUMED]` return code 3
in `0x0420` and `0x0402`; ABAP read that as `SYSTEM_FAILURE` as well, but no SAP component was
seen sending it.

### Cancelling a call

The reference client cancels a call by sending one 80-byte GW frame on the call's socket; the
gateway acknowledges it and closes the connection, and the reference client then logs on again.
Live capture, two cancels three seconds into a twelve-second call (`tests/golden/framing/cancel.json`):

```
client  06 D5 02 00 | FF FF 00 00 | 0 x 8 | 08 00 00 00 [16:20] | 0 x 8 |
        00 00 01 00 [28:32] | 0 x 8 | GW handle [40:48] | 0 x 28 | client tail [76:80]
server  06 D6 00 00 | FF FF 00 00 | ... | handle [40:48] | ...          (then FIN)
```

The two cancels differed only in the handle. **The server stops the function module:** the probe
module, a busy loop in one case and an ABAP `WAIT` in the other, ends with a database write that
never happened (its tag was not written 14 seconds after the cancel), for the reference client's
cancels and for saprfclib's. saprfclib's `cancel()` sends the same frame; the call raises
`CallCancelledError` when the acknowledgement arrives and the connection is retired. Only on
classic TCP connections: the frame has not been captured over SNC or WebSocket RFC.

---

## Open Questions

!!! note "LOW: client attributes after a context reset"
    In its first call after a reset, the reference client sends its client attributes again
    (`0x0007`, `0x0011`, `0x0012`, `0x0013`, `0x0008`, `0x0006`, `0x0130`, UTF-16LE, some built
    from the server's details: `0x0013` held the server's kernel release and the gateway
    address, `0x0006` a truncated server host name). saprfclib does not. Session state behaves
    the same either way (above); what differs is that the server then answers every later call
    with the full logon attribute block, and records no client program name. How each value is
    derived would have to be settled by more captures before saprfclib sends them.

!!! note "LOW: GW header byte 25"
    The reference client sets byte 25 of the GW header to `01` from its second call on;
    saprfclib always sends `00`. The server accepts both (every live capture), and session
    state is unaffected. What the byte signals is not known.

!!! note "MEDIUM: Port 3200 (dispatcher) wire format"
    All captures used port 3300 (gateway). If a client connects directly to port 3200
    (dispatcher), does the APPC header still appear? Resolve by capturing both ports against
    the same system.

!!! note "LOW: COM_HEAD scope"
    COM_HEAD is present in the logon frame and absent from subsequent call frames, tRFC
    submits and confirms included (tests/golden/trfc/). Not verified: a tRFC/qRFC/bgRFC
    exchange that is the first message on its connection.

!!! note "LOW: Classic RFC (non-NG) wire format"
    NG-RFC uses COM_HEAD + TLV. Classic CPI-C connections use a different format. Every system
    tested (NetWeaver 7.58) negotiates NG-RFC, so the classic format is undocumented here and
    unimplemented.

---

## Known Gaps

Items where the wire behaviour is documented but only partly established, or established but
not yet implemented. Each states what is known, what is not, and the consequence of the gap.

### SAProuter NI_ROUTE prefix
Layout, the multi-router correction and where the client connects: see
[message_server.md → NI_ROUTE layout](message_server.md#ni_route-layout).
Golden fixtures under `tests/golden/router/`, replayed in CI.

### Message-server SAPMS group logon
The `**MESSAGE**` server-list frame is parsed by `parse_sapms_server_list` in
`src/saprfclib/router.py` and validated against `tests/golden/router/sapms_server_list.bin`
(598 bytes, 3 entries).

**SAPMS MESSAGE frame layout** (server-list response, `sapms_server_list.bin`, wire-captured
2026-06-27; frame offsets, so the 110-byte message-server header of
[message_server.md](message_server.md#header-110-bytes) starts at 4):

```
Offset  Size  Field              Notes
------  ----  -----              -----
 0       4    NI length prefix   BE uint32 = frame_total - 4
 4      12    eyecatcher         "**MESSAGE**" and its NUL (the 0x00 at 15)
16       1    version            0x04
17       1    errorno            signed; 0
18      40    toname             "-", space-padded
58       1    msgtype            0
62       8    key                zeros
70       1    flag               0x03: a reply
71       1    operation          0x01
72      40    fromname           "MSG_SERVER", space-padded
112      2    zeros
114      4    opcode block       05 00 04 03: opcode 0x05 (binary server list), error 0,
                                 list version 4, 0x03 on a reply
118   N×160   server entries     N = (frame_total - 118) / 160
```

The list has no entry count. Entries follow the opcode block at a size the list version
fixes — 67, 115 and 150 bytes for versions 1 to 3, 160 for version 4 — and their number is the
payload length divided by it. `parse_sapms_server_list` reads version 4 and refuses any
other, and refuses a payload the entries do not fill exactly.

**Per-server entry, list version 4** (160 bytes; the three entries of the capture fit it):

```
Entry  Size  Field              Notes
-----  ----  -----              -----
  0     40   name               instance name, space-padded ("vhcala4hci_A4H_00"; "-" for
                                 the two non-server entries)
 40     64   host               host name or dotted address, space-padded
104     20   service            service name, space-padded ("tick-port")
124      1   msgtypes           the services the instance offers, a bit field; 187 for the
                                 application server, 0 for the others
125     16   host address       IPv6, IPv4-mapped (::ffff:a.b.c.d)
141      4   IPv4 address       the same address as IPv4
145      2   port               BE uint16, the dispatcher port: 3200, or 0
147      1   state              1 for the active application server, 5 for the others
148      4   —                  zeros
152      8   —                  zeros
```

**Server selection:** `parse_sapms_server_list` returns every entry and leaves the choice to
the caller. The active application server is the entry with state 1, here also the one with a
non-zero port; its port is a dispatcher port (3200 + sysnr). Where the library derives a system
number from a message-server port, on the HTTP server-list path, it computes `sysnr = port -
3200` and rejects results outside 0–99 (`router.py`).

### Function-interface metadata column layout
`RFC_GET_FUNCTION_INTERFACE` returns 12 columns: `PARAMCLASS, PARAMETER, TABNAME, FIELDNAME,
EXID, POSITION, OFFSET, INTLENGTH, DECIMALS, DEFAULT, PARAMTEXT, OPTIONAL`. `EXID` is a
single-character type code (`'C'` = CHAR, `'I'` = INT4, …); `INTLENGTH` and `OFFSET` are
Unicode byte counts, not character counts — the usual 2× trap. Parsed by `_parse_params_row`
in `metadata.py`, live-verified.

#### TABLES params: the direction types the parameter, not EXID
A TABLES parameter is declared with the `EXID` of its **row structure**, not of the table.
`RFC_READ_TABLE`'s `DATA`, `FIELDS` and `OPTIONS` all come back as `PARAMCLASS='T'` with
`EXID='u'` (structure) and `TABNAME` naming the row type (`TAB512`, `RFC_DB_FLD`,
`RFC_DB_OPT`). Typing the parameter from `EXID` alone therefore mistypes every TABLES param
as a bare structure.

`PARAMCLASS` is what decides. `'T'` means the wire carries a table, and
`tests/golden/framing/rfc_read_table_response.bin` shows it directly: all three params are
transported with the table tag sequence `0x0301 / 0x0330 / 0x0302 / 0x0304`, never as a
`0x0203` scalar value. `_parse_params_row` promotes `PARAMCLASS='T'` rows to `RFCTYPE_TABLE`
on that basis.

The promotion applies only to top-level rows (blank `FIELDNAME`). Nested rows describe fields
*inside* the row structure and repeat the parent's `PARAMCLASS`, so they keep their `EXID`
type.

Consequence of getting this wrong, both directions: the request emits the scalar
`0x0201`/`0x0203` pair and the server rejects the call with `CALL_FUNCTION_ILLEGAL_P_TYPE`;
the response decodes concatenated row bytes as a single work area, silently dropping every
row past the first.

A TABLES param also needs its row layout attached — the secondary DDIC-layout lookup keyed on
`TABNAME` runs for `RFCTYPE_TABLE` as well as `RFCTYPE_STRUCTURE`, otherwise the descriptor
reaches the encoder with `type_desc=None` and no rows can be laid out.

### DDIC layout resolution: `DDIF_FIELDINFO_GET`, not `RFC_GET_STRUCTURE_DEFINITION`
The reference library (NW RFC SDK 750 PL18 / pyrfc) resolves a DDIC structure or table's
field layout with **`DDIF_FIELDINFO_GET`**, keyed on `TABNAME`. `RFC_GET_STRUCTURE_DEFINITION`
is a *different* RFC, and the reference client calls DDIF (captures of its metadata lookups).
This matters for interoperability: at least one server
(the HoneySAP emulator this was found against) answers `RFC_GET_STRUCTURE_DEFINITION` with
return code 0 and an **empty** `FIELDS` table, while answering `DDIF_FIELDINFO_GET` with the
real fields. A client relying on `RFC_GET_STRUCTURE_DEFINITION` there gets no layout and
fails downstream with `type_desc=None` ("no DFIES rows" / `IncompleteDescriptorError`).

`saprfclib` therefore tries `DDIF_FIELDINFO_GET` first (classic path) and falls back to
`RFC_GET_STRUCTURE_DEFINITION` when DDIF is unavailable or answers with an ABAP exception.

**Request** (classic invoke TLV, byte-identical to the reference client):

```
0502                                request marker
000b  UTF-16LE  "754"               release
0102  UTF-16LE  "DDIF_FIELDINFO_GET" function name
0512                                marker
0205  UTF-16LE  "DDOBJTYPE"         EXPORT declarations, in this order
0205  UTF-16LE  "DFIES_TAB"
0205  UTF-16LE  "FIXED_VALUES"
0201/0203  "ALL_TYPES"   = "X"      IMPORT values, in this order
0201/0203  "FIELDNAME"   = ""       (blank C30 → the whole structure)
0201/0203  "GROUP_NAMES" = ""
0201/0203  "LANGU"       = ""
0201/0203  "TABNAME"     = <type>   (C30, e.g. "RFCSI")
ffff
```

**Response** — the field rows come back in the `DFIES_TAB` table, **compressed** the same way
the GFI `PARAMS` table is: `0x0302` declares `row_size` × `row_count`, the `0x0305` fragments
concatenate into one SAPCOMPRESS/LZH stream, and the decompressed blob is sliced by the row
count. For `RFCSI`: `row_size` 1350, `row_count` 20, decompressing to 27000 bytes. The reply
also carries a second table (`FIXED_VALUES`), so the `DFIES_TAB` byte range must be sliced out
(by its `0x0301` name record) before the shared row walker runs — otherwise the empty
`FIXED_VALUES` `0x0302` overwrites the `DFIES_TAB` row count.

**DFIES row layout** (1350 B, UTF-16LE; byte offsets into the row):

| offset | column | width | meaning |
|--------|--------|-------|---------|
| 60 | `FIELDNAME` | C(30) | field name |
| 122 | `POSITION` | N(4) | 1-based field index |
| 130 | `OFFSET` | N(6) | field offset in the structure — **unit varies per reply** (see below) |
| 202 | `ROLLNAME` | C(30) | for a `STRU` or `TTYP` component, the DDIC name of its type (see below) |
| 322 | `LENG` | N(6) | external length: character count for char types, byte count for binary |
| 334 | `INTLEN` | N(6) | internal byte length — **unit varies per reply** |
| 358 | `DECIMALS` | N(6) | decimals |
| 370 | `DATATYPE` | C(4) | DDIC data type name (`CHAR`/`INT4`/`DATS`/`DEC`/`FLTP`/…) — **types the field** |
| 378 | `INTTYPE` | C(1) | ABAP internal type code — width-unit hint only, **not** enough to type a field |

!!! warning "Type from DATATYPE, not INTTYPE"
    `INTTYPE` is ambiguous: on a live system (checked against `DD03L` and a
    29,454-structure export) `INT4`, `INT2`, `INT1` and `RAW` all report `INTTYPE`
    `'X'`. Typing a field by `INTTYPE` alone decodes every integer as raw bytes.
    The 4-character `DATATYPE` disambiguates them, so the RFCTYPE comes from
    `_DATATYPE_TO_RFCTYPE` (`INT4`→INT, `INT2`→INT2, `RAW`→BYTE, `FLTP`→FLOAT,
    `DEC`/`CURR`/`QUAN`→BCD, `STRG`/`SSTR`→STRING, `RSTR`→XSTRING, `D16*`/`D34*`→
    DECFLOAT16/34, …).

##### Layout: trust the server's OFFSET on a Unicode reply
A live `DDIF_FIELDINFO_GET` reply carries the field placement the kernel actually uses,
including **alignment padding** and the **flattened nested layout** that `ALL_TYPES='X'`
produces. Verified against a live SAP kernel for `SYST` (`DDIF_FIELDINFO_GET(TABNAME='SYST',
ALL_TYPES='X')` → 171 leaf rows, no `STRU`/`TTYP` markers — nesting is flattened, so no
client-side recursion is needed):

- `LANGU` (CHAR1) ends at 202, but `MODNO` (INT4) is at **204** — 2 bytes padding to a 4-byte
  boundary.
- a `DEC` field ends at 193, but `DEBUG` (CHAR1) is at **194** — 2-byte alignment.

A tight packer misplaces `MODNO` (and everything after it). So on a **Unicode reply** — one
where a char field's `INTLEN` is `2 × LENG` — `_build_type_desc_from_ddif` takes the server
`OFFSET`/`INTLEN` verbatim; it reproduced all 171 `SYST` offsets exactly, and
`BAPI_USER_GET_DETAIL` decoded identically to the reference client (pyrfc) across 220 fields.

!!! note "The one caveat: reply length unit"
    Most systems reply in Unicode units. One non-conformant peer (the HoneySAP emulator) sent
    **NUC** (single-byte) lengths for 35 of 36 structures. Since saprfclib only supports
    Unicode connections and that emulator never returns populated structure *values*, the NUC
    branch just derives widths from `LENG` (char → `2 × LENG`, else `INTLEN`) and packs them —
    enough for a descriptor that is never used to slice real bytes, while the Unicode branch is
    exact for every real system. Type always comes from `DATATYPE`.

##### Named components and table types
`SYST` has no `STRU` rows because its substructures are includes. A component typed by
another structure does produce one: with `ALL_TYPES='X'` it arrives as a `STRU` row followed
by that structure's own components, each at its offset in the outer structure. A table-typed
component arrives as a single `TTYP` row, and the DDIC name of the type of both sits in
`ROLLNAME`. Live reply for a deep structure, 2026-11-26
(`tests/golden/serialization/deep/ddif_deep_response.bin`): `FLAT` (`STRU`, `ROLLNAME`
`ZSAPRFCLIB_FLAT`) at offset 32 with `INTLEN` 144, then its 14 components at offsets 32 to
160, then the next outer component at 176; `RETS` (`TTYP`, `ROLLNAME` `BAPIRET2_T`).

So the components inside a `STRU` row's `[OFFSET, OFFSET + INTLEN)` belong to it, and
saprfclib rebuilds them as a nested structure with offsets relative to it; a caller passes
and gets back a nested dict, as with the reference client. A `TTYP` component's row layout
is looked up by its `ROLLNAME`.

A table type has no `DFIES_TAB` rows (`ddif_ttyp_response.bin`). Its line is in `DFIES_WA`,
the work-area export, which the server fills when the request declares it (`0x0205`):
`DATATYPE` `STRU` with the row structure in `ROLLNAME`, or the elementary type of the rows
with its `LENG`, `INTLEN` and `DECIMALS`. Live replies, 2026-11-26: `BAPIRET2_T` → `STRU`
`BAPIRET2`; `DDFIELDS` → `STRU` `DFIES`; `STRING_TABLE` → `STRG`; `XSTRING_TABLE` → `RSTR`;
`SDMI_TABNAMES` → `CHAR`, `LENG` 30; `SRT_INT_TAB` → `INT4`. So saprfclib asks a second time
for a type that came back without rows, now declaring `DFIES_WA`, and resolves the line from
it; the first request stays as captured. The reference client asks with `UCLEN` and
`LFIELDNAME` set as well, and reads `LINES_DESCR` too. `RFC_GET_STRUCTURE_DEFINITION` remains
the last fallback; it answers some table types with their line's fields
(`rgsd_bapiret2_t_response.bin`) and refuses others (`DDFIELDS`: `TABLE_NOT_ACTIVE`). How deep
values travel is in [Serialization](serialization.md#deep-parameters-xml-in-0x3c02-0x3c05).

##### Row width: the structure's padded width
A structure's width is the end of its last field **rounded up to the largest alignment among
its fields** — not the end of the last field. The reference client sends `ARFCRDATA` rows 1918
bytes wide, though the last field ends at 1917 (tRFC capture,
`tests/golden/trfc/trfc_reference.json`). The rule was checked against `X030L-TABLEN`, the
width the server itself reports, on a live S/4HANA system: for all 357 flat structures of a
random sample of 382 (18 of them padded by one or two bytes), and for up to 40 structures per
type for each type the sample lacked — all of them except two holding object references
(`REF`), which are not flat.

| Alignment | DDIC data types (each type's gcd of field offsets across those structures) |
|-----------|-----------------------------------------------------------------------------|
| 1 | `DEC`, `CURR`, `QUAN`, `RAW`, `INT1` |
| 2 | `CHAR`, `CLNT`, `LANG`, `CUKY`, `UNIT`, `NUMC`, `DATS`, `TIMS`, `DATN`, `TIMN`, `LCHR`, `ACCP`, `INT2`, `PREC`, `LRAW` |
| 4 | `INT4`, and the string references `STRG`, `SSTR`, `RSTR`, `GGM1` |
| 8 | `FLTP`, `INT8`, `UTCL`, `D16D`, `D16R`, `D16N`, `D16S` |
| 16 | `D34D`, `D34R`, `D34N`, `D34S` |

`D16S`, `D34S`, `GGM1` and `LRAW` were measured the same way on ABAP Platform 2025 (7, 9, 21 and
78 structures, 2026-11-27). Every `LRAW` field directly follows its `INT2` length field, so an
alignment of 1 would give the same layouts.

The width matters when a row is
**sent**: a TABLE's `0x0302` declares it and each `0x0303` row is that long. A reply's rows
are read at the width they actually have (bytes ÷ declared row count), which the server's
uncompressed path packs to the end of the last field.

Golden fixtures: `tests/golden/framing/ddif_fieldinfo_rfcsi_response.bin` (Unicode-unit reply),
`ddif_fieldinfo_bapilogond_response.bin` (NUC-unit reply), and
`struct_definition_empty_response.bin` (the empty `RFC_GET_STRUCTURE_DEFINITION` reply that
triggers the fallback).

#### Unset fields in a structure or table row

ABAP initialises a work area before an RFC fills it, so callers routinely supply only the
fields they care about — `RFC_READ_TABLE`'s `FIELDS` rows are the canonical case, where only
`FIELDNAME` is set. Fields absent from a row dict are encoded at their type's initial value
rather than skipped: fixed-width character fields must land blank-padded and numeric fields
zero-padded, so leaving the buffer's NUL fill in place would put the wrong bytes on the wire.

### Logon password scrambling (tag 0x0117)
Tag `0x0117` (17 bytes) is not a hash. It is a reversible byte cipher over the password:
`seed (4B LE) + scramble(password_bytes, seed)`. The seed is stored **little-endian**, not
big-endian. Implemented as `_scramble_password` in `src/saprfclib/connection.py` and verified
against a live logon. See [handshake.md](handshake.md) for the derivation.

!!! warning "This is obfuscation, not encryption"
    The scheme is reversible by anyone holding the frame. Passwords on a plain RFC connection
    are effectively in the clear on the network. Use SNC or WebSocket RFC over TLS for any
    connection that leaves a trusted segment.

### System-failure error detail

`AbapSystemFailure` carries `msg_class`, `msg_type`, `msg_number`, `msg_v1`–`msg_v4` and
`message` (`exceptions.py`). Two paths fill it:

* **wRFC logon** — a LOGON reply carrying `0x0403`/`0x0411` and `0x0402` becomes an
  `AbapSystemFailure` with class, type and number from `0x0415`–`0x0417`. The message
  carries the `E=<n>` code from `0x0418` plus the key and text (`connection.py`; golden
  fixture `wrfc_logon_receive_error.bin`).
* **Invoke reply with a non-zero `0x0420`** — `invoke.py` reads `0x0415`–`0x0417`,
  `0x0411`–`0x0414` and `0x0402` into those fields. [ASSUMED] that a system failure
  uses the same tags as an exception: no committed fixture carries a non-zero `0x0420`,
  so a capture of a short dump answered through RFC would settle it.

Group and key are not exposed on this exception.

### Multi-frame requests
The client side has the same limit: a gateway resets the connection when one client
frame carries a TLV stream of more than **28000 bytes**. Probed live by growing one
request byte by byte: a 27998-byte stream (plus the 8-byte footer) is accepted in a single
`0x06CB` frame, a 28002-byte one is reset. Before this was handled, any call whose
request exceeded it — a long `OPTIONS` table, a large table parameter — failed with
`Connection reset by peer`, while the NW RFC SDK sent the same call fine.

A larger request is sent as the reference client sends it (fixture
`multiframe_request_plain_frames.bin`, reproduced byte for byte by `_gw_request_frames`):

| frame | type | payload | header differences to `0x06CB` |
|---|---|---|---|
| 1 … n−1 | `0x0608` | 28000 bytes of the TLV stream | `[24:32]` zero, `[48:52]` payload length |
| n | `0x0608` | the rest (≤ 28000) | same |
| end | `0x0609` | none (80-byte header only) | `[24:28]` zero, `[28:32]` `00 00 01 00`, `[48:52]` 28000 |

The 8-byte footer of a single-frame request is not sent. The server answers as usual
(its reply may itself be multi-frame).

Over SNC each 28000-byte piece is protected as its own SNC data frame and sent in a
`0x0608` envelope without the 8-byte SNC trailer, `[48:52]` holding the SNC frame's
length; the closing `0x0609` frame has byte 10 = 0 and `[48:52]` = `00 00 85 00`
(fixture `multiframe_request_snc.json`, headers only). The terminator's `[48:52]` thus
differs between the two paths — 28000 plain, `00 00 85 00` with SNC — which suggests a
value left over from an earlier header rather than a defined field; both are sent
exactly as observed.

### Multi-frame responses

A reply larger than one gateway frame arrives as several NI frames whose TLV
bodies **concatenate directly** — no per-frame trailer, no length preamble on the
continuation, no re-framing. The second frame carries the remaining bytes of the
record the first was cut inside.

Captured on A4H, kernel 793, `RFC_READ_TABLE` on `DD03L` with `ROWCOUNT=2000`:

| frame | GW type | total | body | walk |
|-------|---------|-------|------|------|
| part 1 | `0x06cb` | 28080 | 28000 | consumes 27799, needs 250 more bytes of a `0x0305` record with 197 left |
| part 2 | `0x0609` | 25593 | 25513 | not a TLV stream — begins mid-record |

Joined: 53513 bytes, walking cleanly to the `0xFFFF` terminator with 2 trailing.
Fixtures `multiframe_read_table_part1.bin` / `_part2.bin`.

Before this was understood, `Connection.call` issued one `recv_message()` per
invoke, so any such reply failed with `malformed TLV: tag 0x0305 length 250
exceeds remaining payload (197 bytes)` — and left the remainder queued for the
next call to misread.

#### What drives reassembly, and what must not

Two header fields **do** track continuation, and neither can drive the loop.

| field | continuing frame | last frame |
|-------|------------------|------------|
| bytes 17–20, BE int32 | `-1` | `500` |
| bytes 60–63, BE uint32 | `0` | `1` |

Shown by a 591337-byte reply on A4H kernel 793 that arrived as **22 frames**:
all twenty-one continuing frames read `-1`/`0`, the last read `500`/`1`. A
two-frame capture could not have established this — with two frames, "continues
the response" and "does not end the stream" are the same statement, so a real
marker and a coincidence look identical. Twenty-one agreeing observations are not
a coincidence.

**They are still not the reassembly condition.** Both read the *continuing* value
on `signon_incomplete_752_response.bin` and `cpic_logon_error_response.bin` —
complete terminal replies with nothing following them. Whatever the field means,
it is broader than "another frame follows", and a loop keyed on it would wait
forever on a refused logon.

So reassembly is driven by the stream's own `0xFFFF` terminator, which is
established structure and answers exactly the question being asked.
`invoke.tlv_stream_status` classifies a buffer three ways, and only the middle one
reads another frame:

- **complete** — the walk reached the terminator, all six bytes of it (`FF FF 00 00 FF FF`,
  the form in every one of the 57 captured streams). A frame boundary between its first four
  bytes and its closing `FF FF` reads on: calling the stream complete there left the last two
  bytes in the socket for the next call to misread. Found by a property test that re-splits
  captured replies at every kind of offset (`tests/test_multiframe_split_property.py`, #114).
- **truncated** — at least one record parsed, and then either a record ran past the end
  or the buffer ended exactly on a record boundary with no terminator. The second case is
  a gateway chunk that happened to end between two fixed-width `0x0305` records (issue #44;
  fixtures `multiframe_boundary_split_part1.bin` / `_part2.bin`).
- **not_tlv** — nothing parsed. A CPIC-layer refusal lands here: its body is
  EBCDIC, so record zero claims 50629 bytes inside a 97-byte frame.

The marker is used in the one direction it is safe in. A frame that reports itself
final while the stream is still short is a genuine inconsistency, and reading on
would consume the next call's reply — so `_frame_reports_itself_final` refuses
there and nowhere else.

#### The gateway chunks at 28000 payload bytes

Every continuing frame in the 22-frame reply carried exactly 28000 bytes of
payload (28080 with the header). That is why a `DD03L` read crosses into several
frames at around 2000 rows, and why 20000 rows needed 22 of them.

#### Bytes 56–59 are the frame's own payload length

BE uint32, exact on all 16 frames checked — the 2 above plus 9 independently
captured golden fixtures, where it equals the body length on every server
response and reads `0` on client requests. This **disproves** the earlier mapping
of 52–63 as an RFC library name string; the region is three BE uint32
(`2` / payload length / the flag above). Not needed for reassembly, since the NI
prefix already gives the length, but a free cross-check that the 80-byte header
split is right.

#### One unexplained observation

The capture continued past part 2 with **40 identical 80-byte frames of GW type
`0x06ce`** — a bare GW header plus RFC marker, zero TLV payload. What produces
them is not established. They contribute nothing, and the loop stops at the
terminator before reaching them, but a reader that kept going on an empty frame
would spin to its cap rather than progress — so an empty continuation is refused
explicitly rather than skipped.

### Tag 0x0667 — server-side call duration, microseconds

**Settled.** 8 bytes, little-endian IEEE-754 double, carrying the **server-side
duration of the call that is being answered, in microseconds**. Per call, not
cumulative. Bytes at capture tier; meaning at behavioural-probe tier (3).

Two golden fixtures used to disagree about this — `rfcping_response.json` called
it a duration in microseconds, `stfc_connection_response.json` an `[ASSUMED]`
timeout in seconds — and neither could be right on the strength of a capture,
because a capture shows `138.0` without saying what 138.0 counts.

#### How it was settled

The first probe varied rows read and watched the value move by a factor of 400.
That ruled out a fixed setting, but its verdict — "it tracks the work, so it is a
duration" — did not follow: rows read moves the server's processing time and the
size of the response *together*, so a byte counter fit the numbers just as well.

`RFC_PING_AND_WAIT` separates them. It sleeps for `SECONDS` and returns a reply of
constant size, so the clock moves while the response does not. On A4H, kernel 793:

| `SECONDS` | wall | response | `0x0667` |
|-----------|------|----------|----------|
| 0 | 182.09 ms | 236 B | 593.0 |
| 1 | 1036.75 ms | 236 B | 1001468.0 |
| 3 | 3038.57 ms | 236 B | 3001166.0 |

Four independent things fall out of those three rows:

1. **Not a byte counter.** The response stayed at 236 bytes while the value went
   from 593 to 3001166. This is the hypothesis the earlier probe could not
   exclude, and it is now excluded outright.
2. **Microseconds.** The rise over the 0-second call is 1000875 for a 1-second
   sleep and 3000573 for a 3-second one — 1.001 s and 3.001 s read as
   microseconds, matching the independent variable to 0.1%. Read as
   milliseconds those are 1000 s and 3000 s, which is absurd.
3. **Per call, not cumulative.** A running total would put the third call at
   593 + 1001468 + 3000573 ≈ 4002634. It reads 3001166 — its own duration alone.
4. **It is the server's own measurement, not ours.** Every value is bracketed by
   the sleep below it and the wall clock above: 1000000 < 1001468 < 1036750, and
   3000000 < 3001166 < 3038570. A field that included network time would exceed
   the wall clock; one that measured something other than this call would not
   track `SECONDS` at all. The ~600 µs floor at `SECONDS=0` is the server-side
   cost of the call itself.

The `[ASSUMED]` labels on this tag are removed. The timeout reading is disproven,
not merely unconfirmed.

**The unit depends on the partner.** A partner whose kernel release (`0x0013` in the logon
reply) begins with a digit below 7 writes milliseconds; every later one microseconds, as above.
`extract_server_duration` converts by the release the session recorded, and takes
microseconds when it has none.

#### Why this is worth having

It is the one number that separates server time from network time. A call that
takes 3 s of wall clock is a very different problem depending on whether
`0x0667` says 2.99 s (the ABAP is slow) or 40 ms (the network or the gateway is).
`ConnectionMetrics` measures latency with a local clock, which cannot make that
distinction; the field is what closes the gap.

The tag is not guaranteed present in every response. It appears in every successful
invoke reply among the golden fixtures (the 16 listed under "Tag 0x0503" below) and in
the RFC_PING_AND_WAIT probe replies. Exception replies do not carry it
(`stfc_exception_response.bin`), and no rule has been established that requires it. Any reader must treat absence as "unknown"
rather than zero.

### Message variables, and a free-text tag that does not exist

`0x0411`–`0x0414` carry message variables V1–V4, consecutively, on
a purpose-built RFM on A4H kernel 793:

```abap
MESSAGE e398(00) WITH 'ALPHA1' 'BRAVO2' 'CHARLIE3' 'DELTA4'
        RAISING four_variables.
```

| tag | value |
|-----|-------|
| `0x0415` | `00` (message class) |
| `0x0416` | `E` (type) |
| `0x0417` | `398` (number) |
| `0x0411`–`0x0414` | `ALPHA1`, `BRAVO2`, `CHARLIE3`, `DELTA4` |
| `0x0401` | `FOUR_VARIABLES` (key) |

The four values are distinct on purpose — four copies of one string would parse
identically with the tags in any order. Message `00/398` is `& & & &`, read from
`T100` rather than assumed; `00/001` is `&1&2&3&4&5&6&7&8` and would have run the
values together. Fixture `exception_msg_variables_response.bin`.

**`0x040B` is removed.** It had been carried as a free-text message tag, never
observed in any capture, and tried *first* when resolving the message — ahead of
`0x0402`, which is captured on kernel 752. It was kept on the
reasoning that dropping an untested fallback is no better evidenced than keeping
it, which was sound while nothing had been aimed at it. This capture aims at it
directly: a reply carrying a genuine four-variable message is exactly what would
populate a free-text tag, and `0x040B` is absent. One untested guess outranking
one captured fact is the wrong way round.

**Kernel 793 sends no assembled message text for a classic exception at all** —
`0x0402` is absent too. The client is expected to build the sentence from the
class, number and variables via a `T100` lookup, which this library does not make.
`AbapApplicationError.message` is therefore `None` on this path, and the
exception's diagnostic string carries the class, number and variables instead of
dropping them. On this kernel that is the common case, not an edge case.

### Tag 0x0503 — the success marker

An empty record, and its presence is the signal. Across the GW-framed invoke replies in
`tests/golden/`, `0x0503` is present **exactly when `0x0417` is absent**:

| | `0x0503` | `0x0417` | `0x0420` |
|---|---|---|---|
| successful replies (16) | present | absent | present |
| exception replies (4) | absent | present | absent |

Successful: `basxml_et_data_response`, `basxml_et_data_multirow_response`,
`ddif_fieldinfo_rfcsi_response`, `ddif_fieldinfo_bapilogond_response`,
`gfi_compressed_params_response`, `gfi_uncompressed_params_response`, `ping_gfi_reply`,
`rfc_read_table_response`, `rfc_read_table_delta_response`, `rfcping_response`,
`stfc_changing_response`, `stfc_connection_response`, `stfc_deep_table_response`,
`stfc_structure_response`, `struct_definition_empty_response` (all `framing/`) and
`serialization/decfloat_response`. Exceptions: `stfc_exception_response`,
`exception_msg_variables_response`, `gfi_fu_not_found_response`,
`signon_incomplete_752_response`. One reply carries neither marker:
`server_response.bin`, a refused logon carrying only `0x0402` text after `0x0500`.

So the two are complementary markers for the same question — whether a result or
an exception follows — and `0x0420` (the return code) tracks the success side.
This was recorded as "response flag 2, meaning unknown"; the meaning falls out of
comparing the corpus rather than any one frame, which is why a single capture
never settled it.

Reading either marker alone is enough to classify a reply. `parse_invoke_response`
keys on `0x0417`, which is the more conservative choice: a reply carrying neither
marker is then treated as a result and fails on the missing data, rather than
being reported as an exception with nothing to say.

### Exception TLV semantics — the tag set varies by release

`0x0417` is the marker: its presence is what makes a response an exception rather than a
result (an exception response carries no `0x0420` at all). It holds the message number —
3 characters, e.g. `"000"`, `"341"`. The mapping to *exception key* and *message number*
was established by matching a `RAISE EXAMPLE` in ABAP against the captured frame, and again
against `FU_NOT_FOUND` from `RFC_GET_FUNCTION_INTERFACE` for a non-remote-enabled module.

**The tag carrying the key is not the same on every release.** Kernel 793 puts it in
`0x0401`; a 7.52 system puts it in `0x0403` and adds the free message text in `0x0402`,
neither of which appears in any 793 capture. A reader that knows only the 793 tags gets
`key=None` and `message=None` from a 7.52 exception while the text sits unread in the
frame — this is exactly what happened before
`tests/golden/framing/signon_incomplete_752_response.bin` was captured. Both spellings are
now read, 793's first.

**The text encoding is not fixed either.** 793 sends these fields as UTF-16LE; the 7.52
capture sends them single-byte. The two are not distinguishable by "are all bytes < 0x80"
— ASCII text in UTF-16LE passes that test too and then decodes as `"L o g o n"` — so the
width is detected per value from the interleaved-NUL pattern rather than assumed from the
connection's Unicode flag.

Both of the `[ASSUMED]` labels this section used to list are now settled, by a
purpose-built function module raising one message with four distinct variables.

| Tag | Was assumed to be | Outcome |
|-----|-------------------|---------|
| `0x0412`–`0x0414` | Message variables V2–V4 | Live: `ALPHA1`, `BRAVO2`, `CHARLIE3`, `DELTA4` each landed in its own tag, in order. The values were distinct on purpose — four copies of one string would have parsed identically with the tags in any order. Fixture `exception_msg_variables_response.bin`. |
| `0x040B` | Free-text exception message | **Disproven and removed.** A reply carrying a genuine four-variable message is exactly what would populate a free-text tag, and `0x040B` is absent from it. So is `0x0402`: kernel 793 sends no assembled text for a classic exception at all, leaving the client to build the sentence from class, number and variables. |

The `0x0418` call-stack breadcrumb is now parsed, though only for the `E=<n>` code
inside it — that is where the number in issue #14 came from, and it had been
hardcoded in two places rather than read (`connection.py`). The rest of its grammar is still
unparsed.

### Binary TABLE descriptor layout (0x0302 / 0x0330)

`0x0302` is 8 bytes: `[BE uint32 row width][BE uint32 row count]`. The order is settled
by a single reply carrying two tables with different counts, golden fixture
`tests/golden/framing/gfi_uncompressed_params_response.bin`:

| table | `0x0330` | `0x0302` | `0x0303` records that followed |
|-------|----------|----------|-------------------------------|
| `PARAMS` | `00000004` | `00000194 00000011` → 404, 17 | 17 |
| `RESUMABLE_EXCEPTIONS` | `00000005` | `0000003e 00000000` → 62, 0 | 0 |

Counts of 17 and 0 against 17 and 0 records settle which uint32 is which. A single
table could not, since either reading fits one number. `0x0330` counts up per table
within a reply: 4 and 5 here, and `0x1f`, `0x20`, `0x21` for `DATA`, `FIELDS` and
`OPTIONS` in `rfc_read_table_response.bin`.

**The declared width is not always the transmitted record length.** In that same
reply each `0x0303` record is **402** bytes where the width says 404:

* uncompressed `0x0303`: each record is one row. Splitting the concatenated bytes by
  the declared width would drift two bytes per row.
* compressed `0x0305`: there are no per-row boundaries. A 44-row
  `BAPI_USER_GET_DETAIL` interface (`gfi_compressed_params_response.bin`) decompresses
  to exactly 17776 bytes, which is 44 × 404.

`saprfclib` never slices by the `0x0302` width. `codec.py` takes the row width as the
table's byte count divided by the `0x0302` row count, which gives 402 for the first form
and 404 for the second. The note is here because the obvious simplification is wrong.

### Unsupplied optional CHANGING parameters

Supplied CHANGING parameters use `0x0201` + `0x0203`, same as IMPORTING (live,
`stfc_changing_request.bin`). An unsupplied optional one is still declared in `0x0205`, and the
reference client then sends a flat one with its initial value (`0x0203` of blanks for a CHAR,
zeros for an INT) and a deep one not at all (live, ABAP Platform 2025, 2026-11-27,
`tests/golden/framing/changing_unsupplied.json`). saprfclib does the same, and its requests are
byte-identical to the reference client's in all three captured cases. ABAP reported both flat
parameters as supplied (`IS SUPPLIED`) whether a value came or not, started them initial, and
returned them changed: the declaration is what makes a CHANGING parameter supplied. A tRFC
call, which declares nothing, sends only what the caller gives.

---

## Cross-References

- [Serialization](serialization.md) — ABAP type encoding inside TLV data payloads
- [Handshake](handshake.md) — logon handshake TLV sequence
- [Methodology](methodology.md) — how this documentation was derived and how to extend it

---

*Captures: SAP NetWeaver 7.58, sysnr=00, port=3300.*
