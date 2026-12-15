# SAP RFC Logon Handshake Protocol

**Evidence:** live capture 2026-06-26 (SAP NetWeaver 7.58, sysnr=00, port=3300).

The full logon sequence is documented below, frame by frame, and replayed from golden
fixtures in CI.

---

## Overview

SAP RFC logon over TCP (direct `ashost` mode) consists of three phases before any function calls:

1. **NI Version Exchange** — codepage negotiation (2 round trips)
2. **GW Connect** — Gateway-layer connection establishment (3+ frames)
3. **RFC Logon TLV** — RFC-layer credential exchange (1 round trip)

```
TCP SYN/SYN-ACK/ACK  [frames 1-3]
│
├── Phase 1: NI Version Exchange
│   ├── frame 4:  C→S  NI_VERSION (68B)  — propose codepage '1100'
│   └── frame 6:  S→C  NI_VERSION (68B)  — select codepage '4103' (UTF-16LE)
│
├── Phase 2: GW Connect
│   ├── frame 8:  C→S  GW_CONNECT_REQUEST (457B, type 0x0601)  — program/host info
│   ├── frame 9:  S→C  GW_CONNECT_RESPONSE (84B, type 0x0601)  — assign handle '75568442'
│   ├── frame 10: C→S  GW_INFO (228B, type 0x060F)             — network info
│   ├── frame 11: C→S  GW_DONE (84B, type 0x0605)              — GW handshake complete
│   └── frame 13: S→C  GW_DONE (84B, type 0x0605)              — confirm, codepage '4103'
│
└── Phase 3: RFC Logon TLV
    ├── frame 14: C→S  RFC_LOGON (341B, type 0x06CB)  — COM_HEAD + credentials TLV
    └── frame 15: S→C  RFC_LOGON_RESP (736B, type 0x06CB)  — system info TLV
```

---

## Phase 1: NI Version Exchange

### Wire Format (68 bytes)

Frame coordinates (byte 0 = first byte of the 4-byte NI length prefix); subtract 4 for the
payload offsets `session.py` uses (`ni_version_request.bin` / `ni_version_response.bin`).

```
[0-3]   ni_length       4B  BE uint32 = 64
[4-5]   msg_type        2B  0x0203 (NI version frame)
[6-9]   client_ip       4B  IPv4 of client (192.0.2.65 = 0xc0000241)
[10-13] zeros           4B
[14-21] program_name    8B  NUL-terminated ASCII (e.g. "python3\x00")
[22-23] zeros           2B
[24-27] codepage        4B  ASCII codepage string (e.g. "1100" or "4103")
[28-31] zeros           4B
[32-33] version_flags   2B  0x0006 (client) / 0x000f (server)
[34-41] hostname        8B  space-padded ASCII (e.g. "host1   ")
[42-57] program_padded  16B space-padded ASCII (e.g. "python3" + 9 spaces)
[58-59] rfc_hint        2B  0x06cb (client) / 0x06fb (server)
[60-61] unicode_capable 2B  0xffff
[62-67] zeros           6B
```

### Codepage Negotiation

The critical field is **offset 24 (4B ASCII):**
- Client proposes `"1100"` — Latin-1 / non-Unicode
- Server responds with `"4103"` — **UTF-16LE Unicode mode**

After codepage `4103` is selected, all string data in every subsequent RFC frame is **UTF-16LE**.
This is SAP's wide-character wire encoding: one character is two bytes, and every length in a
character-typed field is a count of characters, not bytes.

**Implementation note:** parse the server's NI_VERSION response and store the negotiated
codepage. If it is `4103`, use `utf-16-le` — explicitly little-endian, never bare `utf-16`,
which would prepend a BOM the wire format does not have. Codepage `1100` (Latin-1) would imply
single-byte encoding, but in practice every system tested enforces Unicode mode.

### Fixture

- `tests/golden/handshake/ni_version_request.bin` — frame 4 (68 bytes)
- `tests/golden/handshake/ni_version_response.bin` — frame 6 (68 bytes)

---

## Phase 2: GW Connect

### GW Message Types

| Type | Hex | Description |
|------|-----|-------------|
| GW_CONNECT | `06 01` | Connect request/response |
| GW_INFO    | `06 0F` | Network/routing information |
| GW_DONE    | `06 05` | Handshake complete |

All GW frames share the same 4-byte NI header followed by an 80-byte GW body (for the standard frames; GW_CONNECT_REQUEST from client is 457 bytes with routing info).

### GW Frame Structure (84-byte frames: 4-byte NI prefix + 80-byte body)

Frame coordinates; the payload offset (NI prefix stripped, as `session.py` and
`connection.py` index it) is given in brackets (`gw_connect_response.bin`,
`gw_done_client.bin`, `gw_done_server.bin`).

```
[0-3]   ni_length         4B  BE uint32 = 80 (body length, excludes the prefix)
[4-5]   gw_msg_class      2B  e.g. 0x0601, 0x0605                          (payload 0-1)
[6-7]   gw_protocol_ver   2B  0x0200                                       (payload 2-3)
[8-11]  gw_flags          4B  0xffff0000                                   (payload 4-7)
[12-43] gw_session_info   32B not decoded; saprfclib does not read it      (payload 8-39)
[44-51] connection_handle 8B  ASCII decimal, e.g. "75568442"               (payload 40-47)
[52-79] program area      28B GW_CONNECT reply: "NWRFC", host prefix, "sapdp00";
                              server GW_DONE: "4103" at [73-76] (payload 69-72);
                              client GW_DONE: zeros                        (payload 48-75)
[80-83] tail              4B  0xffff or 0x0000, then the connection index  (payload 76-79)
```

The tail's low half is the connection index the gateway assigns in its GW_CONNECT reply
(`00 01` at frame [82-83] of `gw_connect_response.bin`); the client echoes `FF FF` + that
index on every later frame (`ffff0001` in `gw_done_client.bin`; `session.py`
(`_GW_CONN_IDX_OFFSET`, payload 78) and golden fixture `snc/snc_frame_headers.json`
("connection_index").

### Connection Handle

The connection handle (`"75568442"` in this capture) is:
- Assigned by the server in the GW_CONNECT_RESPONSE (frame 9)
- Carried at **frame offset 44 (payload 40)** of every subsequent GW/RFC header
- An 8-byte ASCII decimal string (varies per session)

### Sequence

1. Client sends GW_CONNECT_REQUEST (type 0x0601, 457 bytes) containing (payload
   offsets, as `_build_gw_connect_request` writes them):
   - partner LU name "NWRFC" at [48:56], the first 8 characters of the gateway host at
     [56:64], "sapdp" + sysnr at [64:72]
   - "CPIC" at [114:118] and a 32-character session identifier at [122:154]
   - the gateway host (`gwhost`), NUL-terminated, at [185]; the client hostname,
     NUL-terminated, at [329]; the "sapdp" + sysnr service, NUL-terminated, at [389]

2. Server sends GW_CONNECT_RESPONSE (type 0x0601, 84 bytes) containing:
   - **Assigned connection handle at frame offset 44** ("75568442")
   - Program area echo, and the connection index at frame [82-83]

3. Client sends GW_INFO (type 0x060F, 228 bytes); the gateway does not answer it.
   Payload offsets, source `gw_info_proxy.bin` (and `_build_gw_info`):
   - [24:28] `00000090`, [28:32] `00000400`
   - [40:48] connection handle
   - [48:56] first 8 characters of the gateway host; [56:60] BE uint32 length of the host
   - [76:80] `FF FF` + connection index
   - [80:192] the gateway host, space-padded to 112 bytes — the field the gateway resolves
     (see [socks5.md](socks5.md) "Gateway host vs. tunnel host")
   - [192:224] zeros

4. Client sends GW_DONE (type 0x0605, 84 bytes):
   - Connection handle at frame offset 44
   - Program area (frame 52-79) all zeros

5. Server sends GW_DONE (type 0x0605, 84 bytes):
   - Connection handle echoed
   - **Codepage "4103" at frame offset 73 (payload 69)** — second confirmation of UTF-16LE mode

### Fixtures

- `tests/golden/handshake/gw_connect_response.bin` — frame 9 (84 bytes)
- `tests/golden/handshake/gw_done_client.bin` — frame 11 (84 bytes)
- `tests/golden/handshake/gw_done_server.bin` — frame 13 (84 bytes)

GW_CONNECT_REQUEST (frame 8) is NOT included as a fixture — it contains routing info including client hostname (PII).

---

## Phase 3: RFC Logon TLV

After the GW handshake completes, the client sends the RFC-layer logon frame (type 0x06CB — the same GW type used for all subsequent RFC data frames).

### Wire Structure

Frame coordinates, source `stfc_connection_handshake.bin` (341 bytes):

```
[0-3]     ni_length     4B   BE uint32 = 337 (0x00000151)
[4-79]    gw_header     76B  Same GW header structure as all RFC data frames;
                             connection handle at [44-51]
[80-83]   rfc_marker    4B   FF FF + the gateway-assigned connection index
                             (ffff0001 in this capture)
[84-95]   com_head      12B  D9C6C3F0F0F0F0F0F0F0F0F0 = EBCDIC "RFC000000000"
                             *** ONLY present in logon frame, NOT in subsequent calls ***
[96-330]  logon_tlv     235B TLV records with credentials, ending with the FFFF terminator
[331-340] trailer       10B  ff ff 00 00 00 f9 00 00 85 00
```

`_build_logon_frame` writes the marker as `FF FF` + the connection index from the GW_CONNECT
reply (fallback `ffff0004`, or `ffff0009` over SNC, when no index is known).
`_build_logon_request` appends a fixed 10-byte trailer of the same shape; that it is accepted
is behavioural evidence only.

### Logon TLV Tags (frame 14)

| Tag | Length | Value | Description |
|-----|--------|-------|-------------|
| 0x0101 | 8 | binary | Encoding header (see "The `0x0101` encoding header" below); the client sends `0301010101010000` |
| 0x0103 | 4 | binary | Protocol version bits |
| 0x0106 | 11 | binary | Codepage negotiation data |
| 0x0514 | 16 | binary | Session token (16 bytes) |
| 0x0114 | 3 | ASCII "001" | SAP client number |
| 0x0111 | 9 | ASCII "Developer" | SAP username |
| 0x0117 | 17 | binary | Scrambled password: `seed(4B) + scramble(pw, seed)` — see "Password scrambling" below |
| 0x0115 | 1 | ASCII "E" | Logon language |
| 0x0501 | 1 | 0x01 | `0x01` in every LOGON captured, and present in no other frame type. Meaning unknown; constant so far. |
| 0x0007 | 9 | ASCII "127.0.1.1" | A loopback address, not the client's real one; saprfclib sends the fixed value `127.0.0.1` (`_LOGON_CLIENT_IP`) |
| 0x0011 | 1 | ASCII "E" | RFC type: external program (not a language, see below) |
| 0x0012 | 3 | ASCII "754" | RFC protocol version |
| 0x0013 | 3 | ASCII "754" | Server RFC version |
| 0x0008 | 5 | ASCII "host1" | Client hostname |
| 0x0006 | 9 | ASCII "\<unknown\>" | Client program/transaction |
| 0x0130 | 7 | ASCII "python3" | Client program name |
| 0x0502 | 0 | — | Call-start marker |
| 0x000b | 3 | ASCII "754" | RFC version (in call context) |
| 0x0102 | 7 | ASCII "RFCPING" | Initial "function" — logon probe |
| 0xFFFF | 0 | — | TLV stream terminator |

**Note on RFCPING:** the logon TLV ends with a call to `RFCPING`. This is not an application
function call — it is the protocol-level logon probe. The server processes the credentials and
returns the logon response (frame 15). `RFCPING` means "validate this connection".

**Note on the logon language (tag 0x0115):** the wire carries the **one-character SAP language
code** as a single ASCII byte — `"E"` in this capture. That single
character is the whole of what the protocol transports; there is no two-character form on the
wire.

`saprfclib.connect(lang=…)` accepts either the one-character SAP code or the two-character ISO
code, matching the SDK's `LANG` connection option. A one-character code is passed through
untouched; a two-character code is converted to its SAP code first. Both end up as one byte in
the frame.

**The one-character code is case-sensitive.** `a` (Afrikaans) and `A` (Arabic) are different
languages, and so are `e` and `E`. The reference client sends a one-character code exactly as
given: live capture 2026-11-25, `lang="a"` and `lang="e"` arrive as `a` and `e` in `0x0115`, and the
server refuses both with "Select one of the installed languages" while `E` logs on. The ISO code is
case-insensitive: `AF` and `af` both become `a`. saprfclib did uppercase a one-character code until
0.2.1, which turned a lowercase key into a different language; it now sends it unchanged.

**`0x0011` is not a language.** It is the sender's RFC type: `E` for an external program, `3`
for an ABAP system (ABAP's own calls to a registered server carry `3`), `2` for R/2, `R` for a
registered external server. The reference client sent `E` there for every logon language tried
(`a`, `e`, `AF`, `E`), while `0x0115` carried the requested language. saprfclib sent the logon
language in both until it was found to be the type; it now sends `E`, as the reference client
does. The logon in English, which put `E` in both, is why the two looked alike. Live, a logon
with `lang="DE"` by the reference client and by saprfclib sent `E` in `0x0011` and `D` in
`0x0115` from both, and the server answered in German (`0x0152` = `D`) to both
(`tests/golden/framing/logon_rfc_type.json`, ABAP Platform 2025, 2026-11-30).

The SDK behaves the same way. Its `LANG` handling converts any input longer than one character
through the SAP kernel's language routine before the logon frame is built, and refuses the
connection with `RFC_INVALID_PARAMETER` when the code will not map. `pyrfc` adds nothing here —
it hands `LANG` straight to `RfcOpenConnection` and lets the SDK convert, while re-exporting the
SDK's two public conversion calls as `language_iso_to_sap` / `language_sap_to_iso`.

The mapping is not derivable by rule. `EN`→`E` and `DE`→`D` look like a first-letter rule, but
`ES`→`S`, `DA`→`K`, `FI`→`U`, `EL`→`G` and `ZH`→`1` are not. saprfclib carries the table in
`saprfclib.language` and exposes the same two helper names pyrfc uses. See that module's header
for how the mapping was established and why an unknown code raises there but not in the SDK.

**Note on parsing the RFCPING response:** it is an ordinary RFC response and uses the full wire
dialect — a GW frame, records that may use the extended-length form, and a repeated close tag
after each record. A reader that skips the close-tag suffix desynchronises by two bytes after
the first record and misreads every tag and length thereafter, which surfaces as a spurious
"length exceeds remaining payload". A response that happens to place the return code `0x0420`
first will hide the bug, because the walk returns before it can drift.

**Note on COM_HEAD:** Only present in this logon frame. All subsequent RFC call frames (STFC_CONNECTION, STFC_STRUCTURE, etc.) have NO COM_HEAD — the TLV stream starts directly at NI payload offset 80.

### Server Logon Response TLV Tags (frame 15)

| Tag | Length | Value | Description |
|-----|--------|-------|-------------|
| 0x0450 | 6 | "A4H" | SAP System ID (SID) |
| 0x0451 | 20 | "DEMOSYSTEM" | System description |
| 0x0452 | 4 | "00" | System number |
| 0x0453 | 20 | "sapdemo1xx" | Application server hostname |
| 0x0012 | 8 | "758" | SAP release number |
| 0x0013 | 8 | "793" | Kernel version |
| 0x0008 | 34 | "sapdemo1xx_A4H_00" | Server instance name |
| 0x0150 | 24 | "DEVELOPER" | Logged-in user (normalized to upper) |
| 0x0151 | 6 | "001" | Client number |
| 0x0152 | 2 | "E" | Language |
| 0x0016 | 8 | "1100" | Client codepage as reported |
| 0x0160 | 2 | `21 d1` / `a3 d1` | Only when the client offered the column-wise serialization: the format it agrees to, echoed ([Serialization](serialization.md#column-wise-serialization-0x5000-0x5001)) |
| 0x0161 | 1 | 0x00 | Meaning not known; sent by kernels 793 and 916, right after `0x0106` |
| 0x0420 | 4 | 0x00000000 | RFC return code (0 = success) |
| 0x0514 | 16 | binary | Session token |

**`0x0450` is not guaranteed.** The table above is a kernel 793 capture. A 7.52 system
answers with none of `0x0450`/`0x0451`/`0x0452`/`0x0453` — it identifies itself through
`0x0008` (`host_SID_instance`), `0x0006`, `0x0007` and `0x0018` instead. See
`tests/golden/framing/signon_incomplete_752_response.bin`.

**Kernel 916 (ABAP Platform 2025, SAP_BASIS 816) sends the same tags as kernel 793, in the
same order, except `0x0006`**, which 793 sends after `0x0012` (18 bytes) and 916 omits. Neither
`0x0454` nor `0x0527` appears, in the logon reply or in an ordinary call reply. The existing parser
reads both unchanged. Live captures 2026-11-25 of saprfclib and the reference client against both
kernels; fixtures `tests/golden/framing/logon_reply_kernel916.bin` and
`stfc_connection_response_kernel916.bin`, replayed by `tests/test_kernel916.py`.

Consequence for callers: `ConnectionAttributes.sys_id` can legitimately be empty. Nothing
may key on it unconditionally — the in-process descriptor cache in particular, since two
connections to two different unidentified systems would otherwise share one bucket and a
`FunctionDesc` carries no record of the system it came from. `Connection` substitutes a
token unique to the connection in that case (`Connection._metadata_cache_key`): repeat
calls on one connection still skip the round-trip, and nothing is shared between systems
that never identified themselves.

This matches the reference client, which populates its `sysId` attribute from the same
sys-id tag and therefore also reports it empty on a 7.52 logon that omits it (live). The reference does split the instance name in `0x0008` into an internal SID/sysnr
(last two `_`-separated tokens, fixed-width, unvalidated) for routing and trace identity,
but it keeps that internal and never surfaces it as the connection's `sys_id`; so this
library does not derive one either. A caller that genuinely needs the SID on such a system
should read it from the authoritative source — `RFC_SYSTEM_INFO`'s `RFCSYSID` (`"NPL"`
live, with `RFCDEST` equal to the `0x0008` instance name) — and treat it as a
derived value from an explicit call, not a logon attribute.

### The `0x0101` encoding header (live 7.52)

The logon response carries an 8-byte **`0x0101`** element whose value negotiates the
on-wire encoding. Live 7.52 capture (NPL):

```
0x0101 = 01 01 01 05 04 01 00 03
          │  │  │  │  └──────── bytes 4–7: codepage digits (0x04 0x01 0x00 0x03 → "4103")
          │  │  │  └─────────── byte 3:    character size (5 = 2-byte Unicode, 1 = 1-byte)
          │  │  └────────────── byte 2:    float format
          │  └───────────────── byte 1:    integer format
          └──────────────────── byte 0:    RFC protocol version (a receiver refuses > 5)
```

- **Shown by this capture:** byte 0 = protocol version; byte 3 = `5` = Unicode (agrees
  with the negotiated codepage 4103); bytes 4–7 = the codepage, one digit per byte with
  `byte + 0x30` giving the ASCII digit. `0x0016` separately echoes the client codepage
  ("1100") as UTF-16LE.
- **Bytes 1 and 2** are the sender's integer and float formats. A receiver compares each with
  its own: a different integer format makes it convert every binary number it reads, a
  different float format every float. `01` is the little-endian format on both bytes, the
  value every little-endian sender writes (each capture here, the reference client and ABAP
  alike). The value a big-endian sender writes was never captured and is not established.

**Endianness, unicode, and codepage are four independent bytes here**, not one signal. In
practice they co-vary — a Unicode little-endian server sends byte 3 = 5 with codepage 4103,
a big-endian one would send codepage 4102 (UTF-16BE) — but the wire permits them to differ
because they are distinct fields. The framing integers (TLV id/length) are a separate matter:
they are **always** big-endian on the wire regardless of this header (`_TLV_HEADER` is `>HH`).

**What the library does today, and the gap.** `saprfclib` derives `unicode_mode` from the
negotiated codepage string (`== "4103"`) and hardcodes little-endian scalars (as every
x86-64 golden fixture shows), and it **refuses any non-4103 codepage** at handshake. For
every real 4103 / little-endian Unicode server — the only universe we can capture and
validate — this is identical to reading `0x0101` bytes 1/2/3, so there is no miscode: a
big-endian server negotiates codepage 4102 and is refused before any field is decoded, never
decoded wrongly. Full big-endian / non-4103 support (reading bytes 1/2/3 and swapping
per field-class) is deliberately **not** implemented, because it cannot be validated without
a big-endian capture. Tracked as a gap, not shipped as an unvalidated path.

### Authentication vs. RFCPING authorization — D-38 (live, 752 + 793)

The logon TLV embeds `RFCPING`, so the logon response can report an error that belongs to
that call rather than to authentication. Three outcomes must be told apart: logon succeeded,
logon authenticated but the embedded `RFCPING` was refused, and authentication failed.

**The discriminator is `0x0420` (RETURN_CODE), not `0x0450`.** The dispatcher writes `0x0420`
only after it has *run* the embedded call — which it reaches only once the logon has
authenticated. So its presence marks a completed logon regardless of kernel. `0x0450` cannot
be used: a live NetWeaver 7.52 system omits it even on a fully successful logon (see the
`0x0450`-not-guaranteed note above). An earlier rule keyed on `0x0450` and therefore
mis-reported every 7.52 authorization denial as a generic `logon failed`; that was issue #38.

Observed tag presence (live captures — `0420`=RETURN_CODE, `0417`=exception marker,
`0450`=sys-id):

| logon outcome | 0x0402 | 0x0417 | **0x0420** | 0x0450 | source |
|---|---|---|---|---|---|
| success | · | · | **present** | · (752) / present (793) | live 752 (NPL); `wrfc_logon_accepted` (793) |
| authenticated, RFCPING S_RFC-denied | present | present | **present** | · (752) / present (793) | live 793 (tag values below; no committed fixture) |
| authenticated, embedded call failed (`CALL_FUNCTION_RECEIVE_ERROR`, wRFC) | present | present | absent | present | `wrfc_logon_receive_error` (793, live) |
| authentication failed (bad password) | present | · | **absent** | · | live 752 (NPL) |
| authentication failed (signon incomplete) | present | present | **absent** | · | `signon_incomplete_752_response` (752, live) |

A user who authenticates but lacks `S_RFC` for `RFCPING` (common for restricted destination
users such as `TMSADM`) gets a reply carrying the auth/identity tags, `0x0420`, **and** an ABAP
exception delivered as an X-message:

| tag | value |
|-----|-------|
| `0x0420` | `0x00000000` — return code present → logon completed |
| `0x0417` | `341` — message number / exception marker |
| `0x0403` | `RFC_NO_AUTHORITY` — exception key |
| `0x0415` / `0x0416` | `00` / `X` — message class / type |
| `0x0402` | `No RFC authorization for function module RFCPING.` — message text (UTF-16LE) |
| `0x0450` | `A4H` on 793; **absent on 752** |

So `_handle_logon_response` classifies like this:

- **Any error tag (`0x0402`/`0x0417`) present** → by default raise it, classified exactly as an
  ordinary invoke response (`raise_for_rfc_error`): the RFC_NO_AUTHORITY case surfaces as
  `AbapApplicationError` with its real key and text. This matches the reference client, which
  has no "logon OK vs failed" branch — it raises on any `0x401`/`0x402`/`0x403`.
- **`allow_restricted_logon=True` *and* `0x0420` present** → the logon authenticated and only the
  embedded `RFCPING` was refused; the byte stream is in sync and the attributes are present, so
  the session is handed back usable (issue #38).
- **No `0x0420` + a bare `0x0402` text** → real *authentication* failure; surfaced as
  `logon failed`. (A `0x0417`-bearing pre-logon abort such as `CALL_FUNCTION_SIGNON_INCOMPL`
  likewise has no `0x0420`, so `allow_restricted_logon` cannot salvage it, and it surfaces as
  its classified ABAP exception.)

The message text (`0x0402`) is UTF-16LE on a live kernel; decoding it as UTF-8 yields a
NUL-interleaved string, so it is decoded width-aware like every other exception field.

Deriving a SID from `0x0008` by splitting on `_` is **not** done: the three-part shape of
`sapdemo1_A4H_00` is a naming convention, not a protocol guarantee, and inventing a
system identity from it would be an unsourced inference of exactly the kind this project
does not ship.

### Fixture

The logon request (frame 14) is committed twice, byte-identical:
`tests/golden/framing/logon_request.bin` and `tests/golden/handshake/stfc_connection_handshake.bin`,
each with a `.json`. The classic-TCP success response (frame 15) is not committed; logon
replies that are committed: `framing/signon_incomplete_752_response.bin`, and on wRFC `framing/wrfc_logon_accepted.bin` and
`framing/wrfc_logon_receive_error.bin`.

---

## WebSocket RFC — the LOGON frame

A reference SDK client (NW RFC 7.50 PL18) opening a wRFC session against A4H
kernel 793 sends a **238-byte** LOGON frame containing nineteen records:

```
0101  8   0301010101010000        capability bits
0103  4   00000e0b
0106  11  04010003000a0200000023
0514  16  session token
0114  3   "001"                   client
0111  9   "Developer"             user
0117  17  password material
0115  1   "E"                     language
0501  1   01
0007  9   "127.0.1.1"             client IP
0011  1   "E"
0012  3   "754"                   own release
0013  3   "754"
0008  5   "host1"                 client hostname
0006  9   "<unknown>"
0130  8   "startrfc"              CLIENT PROGRAM NAME
0502  0                           request marker
000b  3   "754"
0102  7   "RFCPING"               FUNCTION NAME
ffff  0                           terminator
```

### Three things the earlier LOGON builder had wrong

All three are fixed (issue #14). `_build_ws_logon_message` sends the reference frame above
with two differences: it omits `0x0514` (see "What is still not established" below), and
`0x0130` carries its `prog_name` argument, default `"PYTHON"`, rather than `"startrfc"`.

**There is no `0x5001` ngrfc record.** The function to run is named in `0x0102`
and the record set ends. The earlier builder wrapped a `0x5001` record around an
ngrfc body; the server then tried to receive RFC data from it and answered
`CALL_FUNCTION_RECEIVE_ERROR` — which describes exactly that. Two values were
tried in that record, an empty body and `b"\x45"`, and both failed because the
record should not have been there at all.

**The request is single-byte; the response is UTF-16LE.** The wire is asymmetric.
`"001"` occupies 3 bytes going out and `"A4H"` occupies 6 coming back. The reply
carries `0x0016 = "1100"`, a single-byte codepage, while the session's negotiated
partner codepage is `4103` — so the LOGON is exchanged in 1100 and the session
moves to 4103 after it. The earlier builder encoded the LOGON as UTF-16LE
throughout, which made its frame roughly twice the size for the same strings.

**`0x0130` is the client program name**, `"startrfc"` — 8 bytes, unpadded. The
earlier builder put an 80-byte padded function name there.

### The LOGON runs the function it names

Its reply is a full RFC result, not a bare acknowledgement, and has to be read as
one. The authentication tags are filled in whether or not the embedded call
succeeded, so a reply carrying an exception still looks like a clean logon to
anything that only checks for a `sys_id` — which is how the earlier failure went
unnoticed. `_ws_logon_failure` reads the result before the session is declared
usable.

### What is still not established

Whether this is the only valid shape. It is what a reference client sends and
what A4H accepts; a server wanting something different would not appear in either
observation. This is the `[ASSUMED]` label on `_build_ws_logon_message`.

Whether `0x0514` is required on frames after the LOGON. Omitting it from the
LOGON is accepted, and its value in a reference trace has a stable 9-byte prefix,
so it is host-derived rather than random — a random one drew silence. The second
`[ASSUMED]` label covers this.

*From a reference-client trace against the authors' own system, and a capture of this library sending the same
shape and the server accepting it — `tests/golden/framing/wrfc_logon_accepted.bin`.
The password field is documented under "Password scrambling" below; on wRFC the
scrambled body is single-byte, matching the rest of the request.*


## Password scrambling (0x0117)

!!! danger "This is obfuscation, not encryption"
    The 17-byte `0x0117` record is **not a cryptographic hash and not encryption**. It is a
    reversible byte cipher with a client-chosen seed transmitted in the clear alongside the
    ciphertext. Anyone who can read the frame can recover the password. Passwords on a plain
    RFC connection are effectively in the clear on the network — use SNC or WebSocket RFC over
    TLS for any connection leaving a trusted segment.

The record is a 4-byte client-generated random seed followed by the scrambled password bytes:

```
0x0117 value (17 bytes for the captured 13-character password):

  [ seed: 4 bytes LE ]  [ scramble(password_bytes, seed) : N bytes ]
                          N = len(password) in the password codepage
  total = 4 + N

scramble(buf, len, seed):                 # symmetric XOR stream; its own inverse
    k  = (((seed >> 5) ^ (seed * 2)) ^ seed) & 0x3f
    ck = 0xffffffff
    for i in range(len):
        ks   = (ck * i) & 0xffffffff
        kb   = (ks ^ kt[k]) & 0xff
        buf[i] ^= kb
        k  = (k + 1) & 0x3f
        ck = (ck + seed) & 0xffffffff

kt (64-byte key table):
    f0ed53b83244f1f876c67959fd4f13a2
    c15195ec5483c234774943a27de26596
    5e5398789a17a33cd383a8b829fbdca5
    55d7027784 13acddf9b8311 6610e6dfa   (whitespace cosmetic)
```

**The password codepage is ISO-8859-1, one byte per character**, and so are the user
(`0x0111`) and client (`0x0114`) records. A character outside it cannot be sent, and the
reference client refuses such a credential before sending the logon. Behavioural probe
(2026-11-25): a password containing `ä` goes out as a 3-byte body for 3 characters, and a
user `MÜLLERX` as `4d dc 4c 4c 45 52 58`; a password or user containing `€` is refused
client-side with `RFC_CONVERSION_FAILURE` ("Could not convert from 4103 codepage to 1100
codepage") and no logon request is sent. saprfclib does the same, raising `ValueError` before
opening a socket: substituting a character would log on with a different credential, and the
failure would count against the user's failed-logon limit.

Implemented as `_scramble_password` in `src/saprfclib/connection.py`, verified two ways: a live
logon reaching READY (`0x0420 == 0`), and the `0x0117` record of seven reference-client logons
(2026-11-12, each with its own seed) descrambling to the known password. Two of them, made
with dummy passwords, are committed: `tests/golden/handshake/password_scramble.json`. Logons
from one process carry the same seed.

**Seed:** the seed is stored **little-endian** (x86 native), unlike the big-endian NI and TLV
headers. It is freshly generated per scramble on the client — there is **no server-supplied
nonce**, and neither the `0x0514` session token nor the codepage tags feed into it. A replayed
frame therefore replays successfully; the seed provides no anti-replay property.

**Password codepage:** a 13-character ASCII password produces exactly 13 scrambled bytes,
which means the password is scrambled as **single-byte** characters even though the session
negotiated `4103` (UTF-16LE) for every other string. `saprfclib` uses single-byte, and a
live logon succeeds with it. Behaviour for non-ASCII passwords is untested — treat it as an open question.

### Server settings that refuse a WebSocket RFC session

Two server settings end a wRFC session before any call runs, whatever the client sends. Live,
ABAP Platform 2025 (kernel 916), 2026-12-15, with the reference client (NW RFC SDK 7.50 PL18)
and saprfclib alike (`wrfc_logon_repeat_logon.json`, `wrfc_plain_http_session.json`):

| Symptom | Setting | Seen |
|---|---|---|
| The LOGON reply carries the system id (`0x0450`) and `0x0402` "Name or password is incorrect (repeat logon)", no exception key, no `0x0420`; classic RFC logs the same user on | `rfc/websocket/external_active`: at its default `2` the server takes the client's WebSocket RFC activation from UCON; with none for the client, every wRFC sign-on is refused this way | every user, any password state; with `rfc/websocket/external_active = 1` in the instance profile the same LOGON succeeded |
| Over plain HTTP (`ws://`), the server closes the session after the upgrade: `TH: WebSocket server session aborted` | `rfc/allow_not_secured_wsrfc`: unset, a session without TLS is only kept from the server's own address | with `rfc/allow_not_secured_wsrfc = 1` the same session logged on |

Past both, `ucon/websocketrfc/active = 1` refuses any function module that is not on the UCON
WebSocket RFC list: the call is answered with `0x0402` "UCON RFC Rejected; CPROG:… DEST:…
PARTNER:…", for both clients. With `ucon/websocketrfc/active = 0` as well, `STFC_CONNECTION`
and `STFC_STRUCTURE` ran over `wss://` and plain `ws://` for both clients and for two users,
without falling back to classic RFC. `STFC_STRUCTURE`'s table came back as a change to the table
the call registered, as on the classic path (`wrfc_table_changes.json`).

saprfclib names the matching setting in the error for the first two. A refused LOGON is raised,
also with `allow_restricted_logon=True`: kept after such a reply, the session was closed by the
server at the next call. `call()` on a WebSocket connection falls back to classic RFC when the
LOGON fails, and now says so with a warning and a log record, since it leaves TLS behind.

The refused reply is single-byte (`0x0016` = `1101`), the accepted one UTF-16LE (`1100`), on
the same kernel; the reply is read in the width its `0x0016` gives.

### A session the server closes during a call

The server can close a WebSocket RFC session after the LOGON, partway through a call or its
metadata lookups (#135). A close is a WebSocket close frame with a code and a reason. saprfclib
raises it as `WebSocketError("WebSocket closed by peer (code …) reason=…")` and does not go on:

- **The metadata bootstrap stops at a lost connection.** A structure layout lookup that the
  server refuses with an ABAP error is logged and skipped, and the parameter is left without a
  layout. A lookup that loses the connection (a WebSocket close, or a closed socket on classic
  RFC) ends the call with that error. It used to be logged and skipped too, so the next lookup
  or the call itself was sent into the closed session.
- **A send after a close names the close.** wsproto refuses to send once the session has left
  `OPEN`. The error now gives the close's code and reason, or failing that the connection state
  and wsproto's message, instead of the name of the wsproto exception.

- **The session is retired.** A lookup that lost the connection marks the session broken, so
  the next call is refused with that cause instead of being sent again.

Which call made the server close the session is in the trace: `trace=` records every
WebSocket message's RFC payload.

### Closing a WebSocket RFC session

Live, ABAP Platform 2025 (kernel 916), 2026-12-15, over plain `ws://` so the frames are
readable: the reference client (NW RFC SDK 7.50 PL18) ends a session with a WebSocket close
frame, code 1000. The server answers with a close frame, code 1000, and then closes the TCP
connection; the client closes its side after that.

saprfclib does the same. It used to close the socket without a close frame. With the frame but
no wait, the server's answer (over TLS also its `close_notify`) reached a closed socket, and the
client's TCP stack answered it with a reset. `close()` now reads until the server ends the
stream, within the connect timeout (`connect_timeout`, 10 s by default; the server answered in
milliseconds over both `ws://` and `wss://`). A session the server closed first is answered with
the server's code, and there is nothing to wait for.

---

## Logon with an SAP logon ticket (0x0670)

Live capture, ABAP Platform 2025 (kernel 916), 2026-12-15: the reference client (NW RFC SDK
7.50 PL18) logging on over classic RFC with an SAP logon ticket, the `MYSAPSSO2` cookie of an
HTTP logon to the same system (`tests/golden/framing/logon_ticket_request.json`).

- **Record `0x0670` carries the ticket**, after the client (`0x0114`) and before the language
  (`0x0115`): where the user (`0x0111`) and password (`0x0117`) records go in a password logon.
  Neither of those is sent. Every other record is the password logon's.
- **The value is the ticket text, single-byte, as the caller gave it.** The reference client
  does not normalise it: given the cookie value (582 characters, with `%2f`, `%21`, `%3d`
  escapes) it sent exactly those 582 bytes.
- **The server reads more than one form.** It accepted the cookie value and the URL-decoded
  value with `!` kept. It refused the URL-decoded value with `!` turned into `/`, the
  standard base64 form, as it refused an altered ticket.
- **The ticket names the user.** Given a user, or a user and password, as well, the reference
  client sent the same records, and the logon was the ticket's user, also when the user given
  was a different one. saprfclib refuses the combination instead (`ValueError`).
- **A refused ticket** gets the password logon's refusal: `RFC_LOGON_FAILURE`, "Name or
  password is incorrect (repeat logon)", with no return code (`0x0420`).
- A ticket of 65535 bytes or more takes the extended length form, as captured under
  "Extended TLV length in the logon".

An `RfcTrace` zeroes `0x0670` as it zeroes `0x0117`.

### Known Gaps

- A ticket logon over WebSocket RFC, and inside SNC, has not been captured; saprfclib refuses
  both.
- Record `0x0671` has not been seen on the wire; no capture shows when, if ever, it is sent.

---

## Key Protocol Facts

| Finding | Evidence | Confidence |
|---------|----------|------------|
| Codepage negotiated in NI_VERSION at offset 24 | Frame 4 proposes "1100", frame 6 selects "4103" | HIGH — live capture |
| Codepage 4103 = UTF-16LE (Unicode mode) | Frames 6 and 13 | HIGH — live capture |
| COM_HEAD only in the logon frame | Frame 14 has it; frames 19/21/24/35 do not | HIGH — live capture |
| Connection handle = 8-byte ASCII decimal | Frame 9 assigns "75568442", reused in all later frames | HIGH — live capture |
| Logon TLV uses 0x0114 / 0x0111 / 0x0117 for client / user / password | Frame 14 TLV parse | HIGH — live capture |
| Password field is tag 0x0117, 17 bytes for a 13-character password | Frame 14 TLV parse | HIGH — live capture |
| 0x0117 = `seed(4B) + scramble(pw, seed)` — a reversible cipher, not a hash | A live logon reaching READY | HIGH |
| Server response carries SID (0x0450), release (0x0012), user (0x0150) — on kernel 793 | Frame 15 TLV parse | HIGH — live capture |
| A 7.52 server sends no 0x0450/0x0452/0x0453 at all; sys_id is legitimately empty | `signon_incomplete_752_response.bin` | HIGH — live capture |
| Logon always calls RFCPING as its probe (tag 0x0102 in the logon TLV) | Frame 14 | HIGH — live capture |

### Extended TLV length in the logon

A logon value of 65535 bytes or more is written in the extended length form, as on the call
path: `0xFFFF` in the length field, then the length as a 4-byte BE integer, then the value and
the closing tag. Live capture, ABAP Platform 2025, 2026-11-26: the reference client, given a
70000-character logon ticket, sent it as `06 70 FF FF 00 01 11 70`, the value and `06 70`,
across three request frames, and the server read it and answered with an ordinary logon refusal
(`RFC_LOGON_FAILURE`). `Session._parse_tlv` reads the form (`tests/test_handshake_extended_length.py`).
**[ASSUMED]** that a server writes it in a logon reply too: no logon reply that long has been
seen, and none is likely, since every value in one is short.

---

## Open Questions

| # | Question | Urgency | Notes |
|---|----------|---------|-------|
| OQ-C02 | Tag 0x0106 (11 bytes): codepage negotiation detail | MEDIUM | Present in both request and response; binary content not decoded |
| OQ-C03 | Tag 0x0101 (8 bytes): bytes 1–2 of the response, and the meaning of the client's value `0301010101010000` | MEDIUM | Response bytes 0, 3, 4–7 are decoded under "The `0x0101` encoding header"; bytes 1–2 need a big-endian capture |
| OQ-C06 | Tag 0x0161 (1 byte) in the logon reply | LOW | Always `00` so far (kernels 793 and 916); a system where it differs would show what it means |

---

## Implementation Notes

To implement the logon handshake in `saprfclib`:

1. **Phase 1 — NI Version:**
   - Send NI_VERSION frame with `msg_type=0x0203`, client IP, program name, proposed codepage "1100"
   - Read server NI_VERSION response; extract codepage at offset 24
   - If codepage == "4103": set `unicode_mode=True`, all subsequent strings use `utf-16-le`

2. **Phase 2 — GW Connect:**
   - Send GW_CONNECT_REQUEST (type 0x0601) with program area, CPIC ID, client info
   - Read server response; extract connection handle from frame offset 44 (payload 40) and
     the connection index from frame offset 82 (payload 78)
   - Send GW_INFO (type 0x060F) with the gateway host
   - Send GW_DONE (type 0x0605)
   - Read server GW_DONE; verify codepage echo

3. **Phase 3 — RFC Logon TLV:**
   - Construct GW header with connection handle at frame offset 44 (payload 40)
   - Write RFC_MARKER = `FF FF` + connection index
   - Write COM_HEAD = D9C6C3F0F0F0F0F0F0F0F0F0
   - Write logon TLV records (tags 0x0114, 0x0111, 0x0117, 0x0115, etc.)
   - End with RFCPING call (tags 0x0502, 0x000b, 0x0102)
   - Read server response; no `0x0402`/`0x0417` error tag means success, and `0x0420`
     decides whether a refused embedded RFCPING is salvageable (see D-38 above)

---

*From a live capture of an `STFC_CONNECTION` session, SAP NetWeaver 7.58, sysnr=00, port 3300.*
*See also: [Framing](framing.md), [Serialization](serialization.md).*
