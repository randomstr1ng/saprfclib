# Changelog

All notable changes to this project are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.5] - 2026-12-15

### Upgrading

Changes existing code may notice, all on paths that already failed or hung:

- **A lost connection during the metadata lookup now raises at once** with the real cause (for
  WebSocket RFC, the server's close code and reason), and retires the connection. It used to
  be logged as a warning, after which the call failed anyway with a less useful error.
- **WebSocket RFC now honours `connect_timeout`** (10 s by default) for the connect and the
  upgrade, which had no time limit. The deprecated `timeout=` now also sets the read timeout
  over WebSocket RFC, as it does on classic RFC.
- **Closing a WebSocket RFC connection waits for the server's answer**, at most the connect
  timeout; live it took about 30 ms.

### Fixed

- **A WebSocket RFC session the server closed failed with "WebSocket send failed:
  LocalProtocolError"** (#135). The metadata bootstrap caught every exception from a
  structure layout lookup, a lost connection included, logged it and went on, so the next
  lookup or the call was sent into the closed session. A lookup that loses the connection now
  ends the call with the server's close (code and reason), on classic RFC as on WebSocket RFC;
  an ABAP refusal of a lookup is still logged and skipped. A send after a close names it, or
  the connection state, instead of the wsproto exception. A lookup that loses the connection
  also retires the session, so the next call is refused with that cause.
- **`connect_timeout` had no effect on WebSocket RFC.** Only the deprecated `timeout` reached
  the WebSocket transport, so by default a wRFC connect and upgrade had no time limit, and
  `timeout=` did not also set the read timeout as it does on classic RFC. Both now behave as on
  classic RFC.
- **The WebSocket keepalive thread died with a traceback** ("Exception in thread
  saprfclib-ws-ping") once the server had closed the session: wsproto refuses the ping then,
  and the thread caught only socket errors. It now ends quietly.
- **A WebSocket RFC session ended without a close frame.** `close()` now sends one, code 1000,
  and waits for the server's answer and the end of the stream before closing the socket, as the
  reference client does (live, kernel 916); closing at once drew a TCP reset. A session the
  server closed first is answered with the server's code.

### Added

- **`trace=` records WebSocket RFC sessions** (#135). An `RfcTrace` on a `wshost` connection
  stayed empty: the WebSocket transport never wrote to it. It now records the RFC payload of
  every message in both directions, with the password zeroed as on classic RFC; the HTTP
  upgrade is not traced.
- **`connect_async(trace=...)`.** `connect_async` took no trace, so an asyncio application
  could not trace at all. It now hands the trace to the classic transport, and to the SNC and
  WebSocket routes it serves through `connect`.

### Removed

- An unused bgRFC reply parser (`Connection._parse_unit_state_response`) that answered
  `NOT_FOUND` for any reply it could not read. `get_unit_state` has not used it since it moved
  to the ordinary call path; it stayed behind as a trap for anyone wiring it back in.

## [0.2.4] - 2026-12-15

### Upgrading

- **Treat full-level traces from earlier releases as holding the password.** An `RfcTrace`
  at `TRACE_FULL` wrote a classic logon's scrambled password, which is reversible, into the
  file (see Security below). Delete such files or handle them as credentials.

### Added

- **Logon with an SAP logon ticket** (#78): `connect(..., mysapsso2=ticket)` and
  `connect_async(...)` log on with the `MYSAPSSO2` cookie of an HTTP logon instead of a
  password. The ticket goes in logon record `0x0670`, verbatim, in place of the user and
  password, as a live reference-client logon on kernel 916 shows
  (`logon_ticket_request.json`). A user or password given with it raises `ValueError`, since
  the ticket names the user; so do WebSocket RFC and SNC, which have no capture with a ticket.

### Security

- **`RfcTrace` left the password of a classic logon in the trace file.** A real logon frame
  has EBCDIC `RFC000000000` between the 80-byte header and the records; redaction read it as
  a record, stopped, and zeroed nothing. The scrambled password (`0x0117`), which is
  reversible, reached the file at `TRACE_FULL`. Redaction now skips it, and zeroes a logon
  ticket (`0x0670`) too. Tested against the captured `logon_request.bin`, which the earlier
  hand-built test frames did not resemble. A trace written at full level by an earlier
  release should be treated as holding the password.

## [0.2.3] - 2026-12-15

### Upgrading

Two changes alter what existing code sees:

- **An empty DATE or TIME now goes out as zeros** (`00000000` / `000000`), as the reference
  client sends it, instead of blanks. ABAP stored the blanks as such; code that read them back
  as blanks now reads the initial value.
- **A WebSocket RFC call that falls back to classic RFC now warns** (`UserWarning`) and logs.
  The fallback itself is unchanged.

### Added

- **WebSocket RFC over plain HTTP** (#129): `connect(..., ws_tls=False)` and
  `connect_ws(..., tls=False)` speak `ws://` to an ICM port that serves HTTP, as the NW RFC
  SDK's `USE_TLS=0` does. TLS stays the default; turning it off warns and logs, and needs
  `wsport`. The server must allow it: kernel 916 ends such a session from another address
  unless its profile sets `rfc/allow_not_secured_wsrfc`, and the error now says so.

### Fixed

- **A table the server changed was missing from a WebSocket RFC result.** A wRFC call
  registers its tables as the classic one does, and the server may answer with the change it
  made (`0x0333`/`0x0334`/`0x0336`) instead of the table; the wRFC path dropped it. Live,
  kernel 916: `STFC_STRUCTURE` over WebSocket now returns its `RFCTABLE` with the appended
  row (`wrfc_table_changes.json`).
- **An empty DATE or TIME is sent as zeros.** An unset date or time went out as blanks, which
  ABAP stored as blanks and which `BAPI_USER_CREATE1` refused ("Invalid date"); the reference
  client sends `00000000` / `000000`. Live, `tests/golden/serialization/initial_date_time.json`.
- **The kernel release of a wRFC LOGON reply** was read as UTF-16 when the reply is
  single-byte (kernel 916's refusal), and came out garbled. The reply's `0x0016` now says
  which.

### Changed

- **A WebSocket RFC call that falls back to classic RFC now warns and logs.** It used to do so
  silently, which hid a refused LOGON and left TLS behind without telling the caller.
- **A refused wRFC LOGON names the server setting behind it** (#130): on kernel 916 every
  sign-on was refused with "Name or password is incorrect (repeat logon)" while
  `rfc/websocket/external_active` left WebSocket RFC unactivated for the client, for the
  reference client too. `allow_restricted_logon` does not keep such a session: the server
  closed it at the next call.

## [0.2.2] - 2026-11-30

### Upgrading

Three changes alter what goes on the wire for code that does not change:

- **basXML is on by default** for function modules whose interface is marked for it
  (`REMOTE_BASXML_SUPPORTED`), as the reference client calls them. `connect(..., basxml=False)`
  keeps such calls on the classic records. The metadata request now also asks for that mark.
- **Record `0x0011` of the logon carries the RFC type** (`E`, an external program), as the
  reference client sends it, instead of the logon language. The language still goes in
  `0x0115`; a German logon was checked live.
- **RFC types 33–40 are read and written** where they were refused before.

New options are off by default: `serialization="columns"` / `"columns-zlib"` must be asked for.

### Added

- **Column-wise serialization** (`connect(..., serialization="columns")` or
  `"columns-zlib"`). saprfclib offers it in the logon as the NW RFC SDK does with
  `SERIALIZATION_FORMAT=CB_SERIALIZATION`; a server that agrees answers every call with the
  values column by column in records `0x5000`/`0x5001`, tables included. With
  `"columns-zlib"` requests and answers are deflated: 5000 rows of `STFC_STRUCTURE` took 12 KB
  each way instead of 400 KB, in half the time. Replies are read in every mode ABAP and the
  reference client write, plain, zlib or LZ4; metadata lookups on such a connection are read
  through the same decoder. Live on ABAP Platform 2025: every flat type, deep structures and
  nested tables, string tables and 5000-row tables, sync and async. `RfcServer` reads a
  column-wise call with the same decoder; its `[ASSUMED]` reader of the 0x5001 block of July
  2026 is gone (that block was an LZ4 column-wise container).

- **Binary basXML, client and server** (#18). A function module marked for basXML
  (`REMOTE_BASXML_SUPPORTED` in its interface, now on `FunctionDesc.basxml`) is called with all
  its values as one tokenised document in records `0x4000`–`0x4004`, as the reference client
  calls it; `connect(..., basxml=False)` keeps the classic records. The answer is read the same
  way, plain or deflated. `RfcServer` reads a basXML call from ABAP (a destination with basXML
  switched on, calling a marked module) and answers in basXML. Live on ABAP Platform 2025: every
  flat type, strings, string tables and TABLES rows went both ways as client and as server, and
  saprfclib's server answered with the reference server's document except for the float form.
  The reference client writes an initial UTCLONG in a form ABAP refuses; saprfclib writes the
  form ABAP itself writes. Object references in basXML are refused.

- **RFC types 33–40 are read and written.** Their metadata type codes (`n w d 7 x t i c`) are
  mapped, and their values travel as integers of 8, 4 or 2 bytes in the sender's integer
  format, like INT8. No release saprfclib has been run against has such a type.

- **`RfcServer` receives tRFC and qRFC LUWs from ABAP** (#122). ABAP sends a LUW to a
  registered server as `ARFC_DEST_SHIP` with the `STATE` and `DATA` rows a client submits; the
  server reads the TID and the calls from them, with the system's own row layouts given once
  with the new `set_trfc_descriptors()`. The calls run in order, each decoded against its
  handler's descriptor, deep parameters included; the LUW is answered as the NW RFC SDK's
  server answers it, and `ARFC_DEST_CONFIRM` now confirms the TID (it was a placeholder). A
  failing call stops the LUW and is reported as a failure. Live, with basXML on and off: one-
  call, three-call and qRFC LUWs ran and ABAP removed their TIDs; a failing LUW stayed in ABAP
  as `SYSFAIL` with its message; a TID the check callback reported as executed was confirmed
  without running. The TID is no longer looked for in an `ARFCTID` parameter or a `0x5001`
  block, neither of which these captures showed.

- **`RfcServer` receives bgRFC units from ABAP** (#119). A unit that ABAP sends to a registered
  server through a bgRFC destination is read as it arrives: the unit from `SSTATE`, its calls
  from `SDATA` (the same layout the client writes, new `parse_bgrfc_sdata()`), each call decoded
  against its handler's descriptor, deep parameters included. The calls run in order; the unit
  is committed, answered as the reference SDK's server answers, and confirmed when ABAP sends
  `BGRFC_DEST_CONFIRM`. A failing handler stops the unit and is reported as a failure, so ABAP
  keeps the unit and retries it. The reference server reports success there, and ABAP then
  confirms a unit that did not run. Live: `T`, `Q` and deep-parameter units ran and were
  confirmed; a failing unit stayed in ABAP with its error; a unit the check callback reported
  as executed was confirmed without running.

- **Server callbacks** (#79). `conn.add_callback(name, handler)` serves a function the server
  calls back during a call (`CALL FUNCTION ... DESTINATION 'BACK'`); the call then goes on to its
  own reply. A callback with no handler is answered with the ABAP exception `FU_NOT_FOUND`, which
  the calling program can catch, instead of breaking the connection (the reference client drops
  it). A handler that raises is reported to ABAP as `SYSTEM_FAILURE`, which ends the call: it
  raises `CommunicationError` and the connection is retired. Verified live.
- **`cancel()`** on `Connection` and `AsyncConnection` (#82), from another thread or task. It
  sends the gateway's cancel frame, as the reference client does; the call raises the new
  `CallCancelledError`, the connection is closed and retired (a pool replaces it), and the server
  stops the function module: a live probe's module never reached the database write at its end,
  cancelled in a busy loop and in a `WAIT`.

- **bgRFC units can be submitted** (#34). `create_unit()` now sends what the reference client
  sends: each call serialized as in a tRFC submit, inside `BGRFC_DEST_SHIP`'s `SDATA`, LZH
  compressed (new `sapcompress_compress_lzh()`, on the standard library's `zlib`), with the
  unit in `SSTATE` and `SUPPORTABILITY_INFO` and the queue names in `OUT_IN_QUEUE_NAME_TAB`.
  The layout is taken from six reference captures, every one of which it reproduces byte for
  byte. Live: one-call, two-call, deep-parameter and queued units committed and were
  confirmed, and the deep one ran with exactly the values sent. An empty unit is refused
  before sending (the server would fail an assertion and drop the session).

- **`check_metadata()`** on `Connection` and `AsyncConnection`, and
  **`metadata_check_interval`** on both pools (#112). The check asks `RFC_METADATA_GET`, per
  cached function, for its change date and the timestamps of the DDIC types it uses, and
  invalidates the functions whose stamp moved or that no longer exist. Both parts are needed: a
  live probe changed only a structure a function uses, and the function's own date did not move
  while the structure's timestamp did. The first check of a function only records. A pool runs
  the check at most once per interval and resets the connection it then lends; off by default.

- **Deep structures and table-typed parameters** (#85). A structure with a STRING, XSTRING,
  nested structure or nested table component, and every table-typed IMPORTING, EXPORTING or
  CHANGING parameter, is now sent and read as XML (`0x3c02`/`0x3c05`), as the reference client
  does, with values typed as on the binary path. Nested components come back as nested dicts.
  Captured against ABAP Platform 2025 for every scalar type, nested flat and deep structures and
  nested tables (`tests/golden/serialization/deep/`). `RfcServer` handlers receive and return
  them the same way; its replies match the reference SDK's server byte for byte. They also work
  inside tRFC and qRFC units, in tables whose rows are not structures (`STRING_TABLE`, a table
  of a data element: a list of plain values) and with component names in a namespace
  (`/AIF/NSMSGCAT`, written `_-AIF_-NSMSGCAT`).
- **`invalidate_metadata(name=None)`** on `Connection`, `AsyncConnection`, both pools and
  `MetadataCache` (#80) forgets cached function interfaces and the DDIC layouts cached with
  them, so the next call fetches them again. A live probe showed why it is needed and why it is
  not enough alone: a call made with an outdated interface raises no error (a grown structure
  comes back in its old shape), and a server session that loaded the old version keeps running
  it until its context is reset (a widened `CHAR` parameter was read at its old length). A pool
  therefore also resets each connection loaded before the invalidate before lending it again;
  on a single connection, call `reset_server_context()` next. A fetch that overlaps an
  invalidate is not cached. Change detection is not automatic: `RFC_METADATA_GET` reports a
  function's change date, but whether it covers a changed structure is still open
  (`docs/protocol/framing.md`).
- **Pool fairness and overload limit** (#84). Callers waiting for a connection are now served
  in arrival order; a caller arriving as a connection is released can no longer take it ahead
  of one that has been waiting. `ConnectionPool(max_waiters=N)` and the async pool raise the new
  `PoolOverloadedError` at once when `N` callers already wait. New gauges `pool.waiting` and
  `stats()["waiting"]`, new counter `stats()["overloads"]`.
- **Call arguments are copied and checked before anything is sent** (#86). A value that
  contains itself or is nested deeper than any interface allows raises the new
  `CallParameterError` (a `ValueError` too), naming the path, e.g. `IT_ROWS[3]-FIELD`. The new
  `connect(..., call_limits=CallLimits(max_table_rows=..., max_value_bytes=...))` bounds what a
  call may send; both limits are off by default.
- **Fuzz and property tests for the decoders that read the peer's bytes** (#88): NI framing
  (sync and async, arbitrary chunking), the tag stream across the extended-length boundary,
  invoke replies, the gateway and logon frames, packed BCD, and the router and message-server
  replies. Hostile inputs are mutations of the golden corpus; each decoder must decode, wait
  for more data, or raise its typed error. They found no crash in the current decoders.
- **`reset_server_context()`** on `Connection` and `AsyncConnection` (#68) drops the ABAP
  session state behind a connection (function-group globals, buffers, an open LUW) and keeps
  the logon. It sends what the reference client sends (`SYSTEM_RESET_RFC_SERVER`, captured,
  `reset_server_context.json`), and a live probe shows the state is cleared and kept again
  afterwards. `ConnectionPool(reset_on_release=True)` and the async pool use it on every
  release; a connection whose reset fails is closed instead of lent again.
- **`conn.transaction()`** (#83): `with conn.transaction(): ...` commits the block's calls with
  `BAPI_TRANSACTION_COMMIT` (`WAIT='X'` unless `wait=False`) and raises if its `RETURN` reports
  an error; if the block raises, `BAPI_TRANSACTION_ROLLBACK` is called and the original error
  propagates. `async with conn.transaction():` on async connections.
- **Golden fixtures from a kernel 916 system** (ABAP Platform 2025) for the logon reply and an
  `STFC_CONNECTION` reply (#81). Both parse with the existing code; the logon reply carries
  the same tags as kernel 793 except `0x0006`. `docs/protocol/handshake.md` records the
  comparison and the so far unexplained `0x0161`.
- **Python 3.15** is supported and tested in CI on Linux, Windows and macOS, plus the
  free-threaded 3.15t build on Linux (#95).

### Changed

- The LZ4 decoder now reads the packages of the column-wise serialization: two 4-byte lengths
  in the sender's integer format and a block that may refer back into the previous package
  (`compress.lz4_packages_decompress`). It replaces `sap_lz4_frame_decompress`, which expected a
  marker byte this format does not have; nothing in the library used it.
- `parse_sapms_server_list` checks the server list's version and refuses one whose entries are
  not the 160-byte version 4 it reads, instead of slicing them as if they were.

- An unsupplied optional flat CHANGING parameter is now sent with its initial value, and a
  deep one left out, as the reference client does; requests are byte-identical to its. ABAP
  treats a declared CHANGING parameter as supplied either way, so results do not change.

- **A release is only published after it is verified** (#94). The publish workflow now checks
  that it runs for a `vX.Y.Z` tag pointing at the checked-out commit on `main`, runs the full CI
  workflow (every OS and Python version, docs build) on it, and checks that the wheel and sdist
  carry exactly the tag's version and that the wheel installs and imports. Before, it tested
  on one Python version and published whatever tag was pushed. See "Releasing" in
  `CONTRIBUTING.md`.

### Fixed

- **Tag `0x0011` carries the RFC type, not the language.** saprfclib sent the logon language in
  it, so a German logon declared itself as type `D`. It now sends `E`, an external program, as
  the reference client does whatever the language, in the logon, in tRFC/bgRFC call headers and
  in callback answers. The language travels in `0x0115` as before. `TrfcOrigin.language` is
  renamed `rfc_type`. Verified live: a German logon sends the same records as the reference
  client's and the server logs on in German.

- **Compressed table rows (`0x0304`) are restored to full width.** A sender cuts such a row
  after its last byte and the receiver repeats that byte to the declared width; saprfclib took
  the short row as it came, so a table sent this way (ABAP's `ARFC_DEST_SHIP` `STATE` rows)
  decoded misaligned, and inbound tRFC had to skip the last field (`HASH`). It now has it.
- **Server call duration from an older partner.** Tag `0x0667` is in milliseconds when the
  partner's kernel release begins with a digit below 7, and microseconds otherwise; saprfclib
  always read microseconds. `extract_server_duration` now takes the partner's release.

- **A failed bgRFC unit is reported as `ROLLED_BACK`.** `get_unit_state()` knew the failure
  state as 22209, a value no system was seen to send; a live unit whose call failed answers
  22208, which was reported as unrecognised. Every state is now one read live: 22201 running,
  22202 committed, 22203 confirmed, 22206 unknown unit, 22208 failed.
- **`RfcServer` refused no PROGRAM_ID on its real registration path, and allowed 64
  characters.** The gateway routes calls to IDs of at most 63 characters and none with `*`,
  but accepts the registration either way, so such a server waited for calls that never
  came; a 64-character ID was also cut to 63 on the wire. Both limits are now checked when
  the server is created.

- **Structures with a PREC, GGM1, D16S or D34S field could not be called.** GGM1 (geometry),
  D16S and D34S were unknown DDIC types, so their fields were dropped from the layout and ABAP
  refused the call (`CALL_FUNCTION_WRONG_VALUE_LENG`); PREC was sent as RAW, which ABAP refused
  (`CONVT_NO_NUMBER`). They now travel as XSTRING, DECFLOAT16, DECFLOAT34 and INT2, with
  their alignments, as the system reports them. Verified live with a module echoing
  `VERI_TYPES_CV` and `SADL_V_GEOM_EWKB`.

- **`RfcServer` decoded inbound TABLE parameters at the wrong row width.** It measured a table's
  rows without the row count `0x0302` declares, so rows sent at their used width (ABAP's
  `ARFC_DEST_SHIP` rows, 1917 bytes for a 1918-byte layout) were cut wrong or dropped. It now
  passes the declared count, as the client does.

- **`RfcServer` answered a call it could not run in an uncaptured form** (`0x0500`, an
  `[ASSUMED]` return code 3, `0x0402`). It now answers as the reference SDK's server does:
  `0x0403` `RFC_NOT_FOUND` and "Function <name> not found" for a function with no handler,
  `0x0402` with the message for a handler that raised or another refusal, and no return code.
  Live through a registered destination, ABAP received the same `SYSTEM_FAILURE` messages as
  from the reference server.

- **A queued (`'Q'`) bgRFC unit used the wrong `UNIT_KIND`.** It was `[ASSUMED]` as
  `1409196101`; the reference client sends `1409196103` (live capture), and a state query or
  confirm with the old value reported a real unit as missing.

- **`retry_parked()` could never succeed on a new connection** (#115). The parked frame carried
  the GW handle and index of the connection that built it, and the gateway refused it on any
  other ("Conversation not found"), whether or not the first send had reached the server. The
  stored request is now framed for the connection it is re-sent on. Probe: a call that had
  never arrived ran once, one that had already run was not run again. `retry_parked_unit()`
  frames the same way.
- **A reply split inside its terminator was read as complete** (#114). If a frame boundary fell
  between the first four bytes of `FF FF 00 00 FF FF` and the last two, the reply was accepted
  and those two bytes were left for the next call to misread. Found by a new property test that
  re-splits captured multi-frame replies at random offsets.
- **The logon TLV parser read the extended length form as a literal `0xFFFF`** (#113). The
  reference client writes a logon value over 65534 bytes in that form (live capture), as on
  the call path; the parser now reads it.

- **A deep structure parameter was typed as DECFLOAT16** (#85). Its metadata code `v` was mapped
  from an `[ASSUMED]` guess, so such a parameter had no layout and any value for it failed or was
  encoded as an 8-byte decimal. It is a structure.
- **A variable-length value inside a structure overwrote the components after it** (#85). Deep
  structures no longer go through the fixed-buffer encoder.
- **A table-typed IMPORTING parameter was refused by the server** with
  `CALL_FUNCTION_ILLEGAL_P_TYPE`, because it was sent as a binary table (#85).
- **A structure holding a DECFLOAT could not be sent partially**: a DECFLOAT left out defaulted
  to `""`, which failed with `InvalidOperation`. It now defaults to zero.
- **A component typed by another structure had no layout**: its fields were listed at the outer
  level and the component itself was left unresolved, so reading such a structure raised
  `IncompleteDescriptorError`. It is now a nested dict, as with the reference client.
- **The async DDIC lookup read only the first frame** of a multi-frame reply.
- **A table type whose line is not resolvable by `RFC_GET_STRUCTURE_DEFINITION`** (`DDFIELDS`,
  refused with `TABLE_NOT_ACTIVE`) had no layout, so `DDIF_FIELDINFO_GET`'s own `LINES_DESCR`
  could not be read. Table types are now resolved from `DDIF_FIELDINFO_GET`'s `DFIES_WA`.

- **A unit's buffered call could be changed after `unit.call(...)`** (#86): only the top-level
  dict was copied, so editing a row before the unit was submitted changed what was sent. The
  arguments are now copied in full. A **generator of table rows** passed to `call()` failed with
  `TypeError` before anything was sent; it is now read once and sent in full. On async
  connections the arguments are copied before the call waits for anything.
- **The async pool leaked a slot when an acquire timed out while opening a connection** (#84):
  the reservation was never undone, so a pool whose opens were slow could end up permanently
  full. A timeout during the health check likewise left the connection counted as lent.
- **A transactional retry opens a new connection instead of resending on the failed one**
  (#75). tRFC, qRFC and bgRFC retries resent on the same transport after a
  `CommunicationError`, where a partial write or an unread reply leaves the stream out of
  step. Now the session is retired, a new connection is opened over the same route and
  logged on, and the request is rebuilt for it and sent with the same TID; a live probe
  shows the server keeps a TID across connections. On connections without automatic retry
  (SNC), a failed submit or confirm now retires the session instead of returning it as
  ready, and no longer masks the `CommunicationError` with a state error.
- **XML table text (`ET_DATA`) is decoded strictly** (#74). A character reference is decoded
  by its value at any zero-padded width; a reference that is not a Unicode character (a
  surrogate, or above U+10FFFF), a bare `&`, an unknown entity, a malformed reference and
  invalid UTF-8 now raise `ValueError` instead of being passed through, replaced, or turned
  into a lone surrogate. What a server actually sends (`&#38;`, `&#60;`, `&#62;`, `&#34;`,
  `&#39;` and raw UTF-8) is recorded in `basxml_character_references.json` and decodes as
  before. The protocol reference now says the payload is UTF-8, not ASCII.
- **Packed decimals with sign nibble `0xB` are negative** (#70). They were read as positive,
  so a negative amount arrived with its sign flipped. A live capture shows the server passes
  every sign nibble through, and the reference client reads `0xA`, `0xC`, `0xE`, `0xF` as
  positive and `0xB`, `0xD` as negative; saprfclib now does the same, and no longer refuses
  `0xA` and `0xE`. Replayed from `tests/golden/serialization/bcd_sign_nibbles.json`.
- **A packed field of all zero bytes decodes as zero** (#69) instead of raising, as the
  reference client reads it.
- **A one-character logon language keeps its case** (#66). It was uppercased, but SAP
  language codes are case-sensitive: `lang="a"` (Afrikaans) logged on as `A` (Arabic). It is
  now sent exactly as given, as the reference client sends it, and `language_sap_to_iso` is
  case-sensitive too. The language table gains the five lowercase codes the reference
  conversion knows (`a` Afrikaans, `b` Icelandic, `c` Catalan, `d` Serbian Latin,
  `i` Indonesian), so `lang="AF"` now works.
- **A password or user name the logon cannot carry is refused instead of altered** (#67).
  The classic logon replaced a character outside ISO-8859-1 with `?`, so it logged on with
  a different credential, and the failed attempt counted against the user's lockout limit.
  `connect()` now raises `ValueError` before opening a socket, as the reference client
  refuses such a credential before sending the logon. User names with ISO-8859-1 characters
  such as `Ü` are now sent as the reference client sends them, instead of as `?`. The error
  never contains the password and does not chain the `UnicodeEncodeError`, which holds it.
- **The LZ4 block decoder enforces its output cap while decoding** (#76). The cap was only
  compared at the end, so a block whose match lengths claimed far more output than its
  frame declared was fully built in memory first. Each literal run and match is now checked
  before it is copied, and a frame declaring more than an LZ4 block can produce (255 bytes
  per compressed byte) is refused before decoding starts.
- **Packed decimals keep every digit** (#71). A packed field holds up to 31 digits, but
  encoding and decoding went through Python's 28-digit default decimal context, so a
  wider value was silently rounded in both directions. Both now work in exact integer
  arithmetic.
- **Packed-decimal rounding matches the reference client** (#71). A value with more
  fraction digits than the field was rounded half to even (1.005 → 1.00); it is now
  rounded half away from zero (1.005 → 1.01), byte for byte what the reference client
  sends. Replayed from `tests/golden/serialization/bcd_rounding.json`. NaN and infinity
  are refused with a clear error, and an extreme exponent is refused or rounded to zero
  without building a huge number first.
- **DECFLOAT accepts the 24 non-canonical DPD declets** (#73) that IEEE 754-2008 requires
  a decoder to accept, instead of failing with `KeyError`. Encoding is unchanged.
- **Unknown keys inside structures and table rows are no longer dropped silently** (#72).
  They follow `strict_params` like unknown top-level parameters: by default they are
  dropped with a warning naming the path (`IMPORTSTRUCT-NOPE`, `IT_ROWS[]-FIELD`); with
  `strict_params=True` the call raises `ValueError`, as the reference client does.
- **A STRING with an embedded NUL is sent up to the NUL** (#77), as the reference client
  sends it. The server already read only that far, so results do not change; the request now
  matches the reference client byte for byte. A CHAR value longer than its field keeps being
  truncated to the field (#72), which is also what the reference client does; both are now
  documented and pinned by tests.

### Tests

- **A scripted peer on a real socket** (#87). `tests/support/scripted_peer.py` serves
  captured frames from a loopback NI server and delivers them damaged on purpose: split,
  merged, delayed, duplicated, truncated, with a rewritten length, or with the connection
  reset, half-closed or closed. Bounded in steps, delays and bytes so a broken test fails
  instead of hanging. `tests/test_scripted_peer.py` uses it for the handshake, every
  damaged-reply case and the reconnecting tRFC retry.

### Documentation

- framing.md lists which tags carry the partner's attributes (host, system ID and number,
  description, client, user, language, RFC type, releases, addresses, program, codepages).
- Docs and code comments no longer label facts "confirmed" or "Source:"; the capture, fixture
  or probe behind a fact is still named where it is stated.

- framing.md: the meaning of the gateway-header bytes (request types, flag bytes, CPI-C and SAP
  return codes), of tags `0x0128`/`0x0131` (SAP Passport), `0x0160`, `0x0337`, `0x0421`,
  `0x0670`/`0x0671` (SSO ticket), `0x4000`–`0x4004` (binary basXML) and `0x5000`/`0x5001`
  (column-wise serialization), and the full message-server header and server-list entry.
  handshake.md: what each byte of `0x0101` means.

- `docs/protocol/serialization.md` lists every RFC type (0–42) with its metadata type code,
  the type codes that cannot travel over RFC, and how each DDIC data type is sent.
- Settled by live probes, no longer `[ASSUMED]`: the TID character set (a server runs tRFCs
  under far more characters than saprfclib accepts), the size at which a table reply is
  compressed (above 7968 bytes, at most 8000), the alignment of LRAW (2), what gateway-header
  byte 35 marks (`0x12` on a frame that ends a conversation by failure or cancel), and that
  `0x0131` / `0x0337` occur in every call ABAP sends to a registered server.

- **Support boundary** (#91). The README has a "What works, and what doesn't" table that puts
  every capability in one group, Supported (verified live), Preview, Not implemented or
  Refused, with the reason or issue for each. `SUPPORT.md` gives the tested Python and OS
  versions, the SAP releases the captures come from, and where to get help.
- **Public API snapshot** (#90). `tests/api/public_api.json` lists every export with its kind,
  signature, public methods and a stability label (stable / preview) with its reason, and
  `tests/test_public_api.py` fails on any unrecorded change. Regenerate with
  `python -m tests.test_public_api --update`.
- **The recurring decoder bug** (#89). `docs/protocol/recurring-bug-class.md` describes the
  mistake this codebase keeps making, a decoder that memorises one system's answer, lists
  the instances so far, and gives the test recipe that catches it. CONTRIBUTING and the PR
  template link to it.
- **Bug reports without system data** (#92). The bug template requires a redaction checkbox,
  shows what to send instead of host names, user names, custom names, values and message
  variables, and asks for the route, SNC, failure point and reduction steps.
- CONTRIBUTING lists the five runtime dependencies (it named two).

## [0.2.1] - 2026-11-12

tRFC and qRFC submits work, EC keys for the built-in SNC, stricter yes/no parameters, and
every source cited in the code and docs now points at an observation — or says plainly
that it is an assumption.

### Added

- **EC keys in the built-in X.509 SNC mechanism** (issue #64). PSEs with ECDSA keys on
  P-256, P-384 or P-521 — what `sapgenpse -a ECDSA` and current SAP systems create — now
  load and sign (`snc_pse=`, `snc_credential=`, `SECUDIR`), and servers with EC
  certificates or EC-signed chains are verified. The signature algorithm ids were mapped
  against SAP CommonCryptoLib as the acceptor; every combination of EC and RSA keys on
  both sides completed a handshake and exchanged records with it. Against an S/4HANA
  system, a logon with an EC (P-256) client key succeeded and the existing RSA logon was
  rechecked. Replayed byte for byte from
  `tests/golden/snc/secgss_ec_loopback.json` and `secgss_ec_client_rsa_server.json`.
  DSA and EdDSA keys are refused with a clear error.
- `tests/test_repo_hygiene.py` keeps internal names of SAP binaries and "protocol
  analysis" out of the cited sources.

### Fixed

- **tRFC and qRFC submits reach the server and run** (issue #36). `call_transactional()`
  sent the TID, function and queue as parameters `ARFC_DEST_SHIP` does not have, and every
  submit was refused with "Field TID did not have a value". It now sends what the
  reference client sends, byte for byte: the call serialized into the `DATA` table and
  the TID, function and queue in a `STATE` row, with both row layouts taken from the
  server's metadata. The function module's parameters (`**params`) are now sent; before,
  they were dropped. `confirm_tid()` sends `API_CLEAR_TID`, as the reference client does.
  Checked against an S/4HANA system: the server records each call as executed, writes a
  qRFC call into its inbound queue, ignores a resubmit of the same TID and forgets the
  TID on confirm; over plain TCP and over SNC. Replayed from
  `tests/golden/trfc/trfc_reference.json`.
- **Table rows are sent at the structure's padded width.** A row was as wide as the end
  of its last field; a structure whose width the ABAP runtime pads to its alignment (an
  odd-length tail before a 2-byte aligned type, for instance) was sent one or more bytes
  short per row. The width now matches what the server reports (`X030L-TABLEN`) for all
  357 flat structures of a 382-structure live sample, 18 of them padded, and for up to 40
  structures for each of the types the sample lacked (INT8, UTCLONG, the decimal floats
  at 8 and 16, string references at 4, ...). Rows a server sends packed still decode.
- **UTCLONG parameters and fields work.** Their metadata type code (`p`) was unknown,
  so every UTCLONG parameter was dropped from the function interface with a warning, and
  the codec read the value as a plain integer. UTCLONG is now decoded to and encoded from
  `YYYY-MM-DDTHH:MM:SS.fffffff` (or a `datetime`), `None` for the initial value: 100 ns
  ticks + 1 from 0001-01-01 on the Julian calendar before 1582-10-15 and the Gregorian
  after it, as eleven values captured from the reference client show
  (`tests/golden/serialization/int8_utclong.json`).
- **DATN and TIMN fields in structures are no longer dropped.** The dictionary types
  were unknown, so a structure holding one lost the field from its layout; they travel
  exactly like DATS and TIMS (live).
- **Tables the caller sends come back with the server's changes.** A TABLES parameter
  the caller filled and the function module then edited was missing from the result:
  the server answers with the edits (append, insert, change, delete), keyed by the
  table's DM id, and those were not decoded. An untouched table was missing too. Both
  now come back as the reference client returns them, e.g. `STFC_STRUCTURE`'s
  `RFCTABLE`. Every kind of edit was captured from a purpose-built function module
  (`tests/golden/serialization/table_delta.json`); an edit not in that set raises
  instead of returning a table that differs from the server's.
- **STRING values carry their terminating NUL.** A STRING travels as UTF-8 followed by
  one NUL byte (live capture, `tests/golden/serialization/string_xstring.json`); the
  library returned that NUL as part of the value (`"Hello\x00"`) and sent strings without
  it. Both directions now match the reference client. The synthetic `type_string` and
  `type_xstring` fixtures, which encoded a layout the capture disproves, are removed.
- **The logon frame's length field is computed.** The invoke footer of the logon frame
  carried a constant body length, right for one user/password length only; it is now the
  real length, as in every reference-client logon captured.
- **`connect_async()` resolves message-server groups like `connect()`**: it takes
  `msserv`, `ms_http_port` and `ms_use_http` and uses the HTTP interface by default; it
  used to ignore them and always use the binary protocol.
- **`SN=` in a built-in SNC partner name means serialNumber**, as in the SNC name the
  frame header carries; the certificate check read it as surname, so such a partner name
  never matched.
- **qRFC queue names are limited to 24 characters**, the width of the server's queue
  column. A longer name was accepted by the server and silently cut.
- **Yes/no connection parameters are no longer read by truthiness** (issue #64).
  `snc_sso="0"` counted as *on*, dropped the password and logged on with the SNC
  identity. `snc_sso`, `snc_kerberos`, `ws_tls_verify`, `ms_use_http`, `strict_params`
  and `allow_restricted_logon` accept `True`/`False`, `1`/`0` and the NW RFC SDK strings
  `"1"`/`"0"`; anything else raises `TypeError` before a connection is opened.

### Changed

- **Sources cited in code and docs are observations, or labelled `[ASSUMED]`.** Comments
  that named internal functions of SAP libraries, or cited "protocol analysis", now cite
  the capture, golden fixture or live probe behind the fact. Where none exists, the fact is
  labelled `[ASSUMED]` together with what would settle it:
  - **RFC types 33–40** (`UTCSECOND` … `CDAY`): widths and byte order. Kernel 793's
    dictionary has no data type for any of them, so no function module there can use
    one. INT8 (little-endian, 8 bytes) and UTCLONG are now confirmed by capture.
  - **SAP LZ4 wRFC frames**: no compressed wRFC response has been captured.
  - **The inbound `0x5001` parameter block** a registered server decodes: not captured.
  - **The TID character set** beyond uppercase hex: every live TID is hex; a server
    accepts the uppercase hex TIDs `create_tid()` makes, the other characters were not
    probed.
  - **The PROGRAM_ID limits** (64 characters, no `*`): a live probe could not read the
    registration result back.
  - **The RFC server's return codes** 3 (failure) and 16 (TID already executed): no
    capture of a SAP system receiving either from a registered server.

  Behaviour is unchanged; these values were already in use. The docs no longer call them
  confirmed (`docs/protocol/serialization.md`, `trfc.md`, `framing.md`).
- **No SDK header is cited any more.** About 60 comments cited "SDK type definitions",
  some with header line numbers. API parity notes now name the public SDK function they
  mirror; wire facts cite a capture. Three were settled by new captures instead of
  relabelling: the **negative packed-decimal sign nibble `0x0D`**
  (`tests/golden/serialization/bcd_sign.json`), the **password scramble**, checked against
  the `0x0117` record of reference-client logons
  (`tests/golden/handshake/password_scramble.json`), and the UnitID and TID lengths (live).
  Fixture notes that cited internal names now describe what the capture shows, and the
  synthetic `trfc_call_request` fixture, which the tRFC captures contradict, is removed.
  `tests/test_repo_hygiene.py` now also scans the fixtures and catches header line
  references.
- **Fixtures and docs no longer carry private addresses or host names** of the development
  lab. They are replaced with documentation addresses (198.51.100.x, 192.0.2.x) and
  `host1`, byte length preserved in every binary capture, including the raw IPv4 forms
  and 8-character prefixes some frames hold. A hygiene check keeps them out.

### Documentation

- **Every doc page checked against the code and fixtures.** About 140 corrections: GW,
  NI and logon offsets re-read from the captures (frame and payload coordinates named),
  wrong hex examples regenerated, stale "open" and "not implemented" statements removed,
  cookbook examples fixed (`RetryExhausted` after the built-in tRFC retries, `pool.close()`
  not waiting, authentication callbacks receiving `None`), the connection-option and
  exception references completed, and claims without a source labelled `[ASSUMED]` or
  removed.
- **No status labels in the docs.** "CONFIRMED", "RESOLVED", "PARTIAL" and the like are
  gone: an unlabelled fact cites its source where it is stated, `[ASSUMED]` marks an
  inference, and open items sit under Known Gaps. Several labels had drifted out of date
  (the DecFloat byte order among them). The rule is in `CLAUDE.md` and
  `docs/protocol/methodology.md`, and `tests/test_repo_hygiene.py` enforces it.

- `docs/protocol/trfc.md`: the tRFC/qRFC submit and confirm as captured — the `STATE` and
  `DATA` rows, the serialized call and its header, the queue name — and what live TIDs
  look like (24 uppercase hex characters in four fields).
- `docs/protocol/framing.md`: the row-width rule and the alignment of each DDIC type.
- `docs/protocol/serialization.md`: INT8, UTCLONG and the packed-decimal sign as captured;
  why types 33–40 cannot be captured on kernel 793.
- `docs/protocol/handshake.md`: the password scramble's evidence.
- `docs/protocol/framing.md`: GW frame fields read off the committed captures, including
  bytes 78:80, which carry the gateway-assigned connection index.

## [0.2.0] - 2026-11-11

SNC without any SAP library: the X.509 and Kerberos mechanisms are built in, Kerberos
single sign-on works with Active Directory on Windows (logon session) and elsewhere
(ticket cache, password or keytab), and SNC connections are available from
`connect_async()`. Closes the v0.2.0 milestone (#16, #17, #20, #35, #61).

### Added

- **Built-in SNC — no SAP library needed** (issue #35). `connect(snc_partnername=...,
  snc_pse=..., snc_pse_pin=...)` opens an SNC connection with saprfclib's own
  implementation of SAP's X.509 SNC mechanism; `snc_credential=` accepts a key and
  certificates loaded by the caller instead of a PSE file. `snc_lib` keeps working for a
  native GSS-API library. Implemented: protocol 1.1, cipher suite `0x0009` (ECDHE P-256,
  AES-256-CBC, HMAC-SHA256), RSA certificates. Confirmed live against an S/4HANA system
  (handshake, logon, multi-chunk requests and responses) and byte for byte against SAP
  CommonCryptoLib; see `docs/protocol/snc-mechanism.md`.
- **`snc_sso=True`: SNC logon without a password** (issues #16, #61). The server maps the
  client certificate to a user. Only the logon records change (no password, no user unless
  given); the SNC frames are the same as for a password logon, so the "extension header"
  premise of #61 does not apply. Works with the built-in mechanism and with `snc_lib`.
  Confirmed live; record layout in `tests/golden/snc/snc_logon_tlvs.json`.
- **`connect_async()` supports SNC and WebSocket RFC** (issue #17). These paths run the
  synchronous implementation on a dedicated worker thread that owns the connection, so
  every method is awaited without blocking the event loop and there is one implementation
  of each security handshake rather than two. Confirmed live for SNC (built-in mechanism
  and `snc_lib`); WebSocket RFC is covered offline.
- `saprfclib.pse.load_pse()` reads `sapgenpse` PSE files (versions 2 and 4, default and
  PBES2 encryption, LPS-wrapped, RSA keys), and PINs stored by `sapgenpse seclogin` in
  `cred_v2` are read in every form written outside Windows. An existing CommonCryptoLib
  `SECUDIR` works unchanged: with only `snc_partnername` given, the PSE is chosen as
  CommonCryptoLib chooses it.
- **Kerberos SNC — single sign-on with Active Directory, no SAP library** (issue #35).
  `connect(snc_partnername="p:CN=<name>@<REALM>", snc_kerberos=True, snc_sso=True)`
  logs on with the user's Kerberos ticket; `snc_kerberos=
  KerberosLogin(...)` takes a password, a keytab or a specific cache instead. A pure-Python
  Kerberos 5 client (`saprfclib.krb5`: AES encryption types per RFC 3961/3962, AS and TGS
  exchanges per RFC 4120, MIT ccache and keytab files) gets the service ticket; the SNC
  mechanism's Kerberos key exchange (suite `0x0007`) carries it. No new dependency.
  Confirmed live against an S/4HANA system with Active Directory tickets (password,
  keytab, MIT and sssd ticket caches, user principal and SPN partner names, sync and
  async, multi-chunk requests and responses) and byte for byte against SAP
  CommonCryptoLib as the acceptor; see `docs/protocol/snc-mechanism.md` and
  `docs/protocol/kerberos.md`.
- **Windows single sign-on for Kerberos SNC.** On Windows, `snc_kerberos=True` takes the
  service ticket from the user's logon session through the Win32 LSA API
  (`KerbRetrieveEncodedTicketMessage`), so a domain user logs on without a password,
  KDC address or ticket cache. Confirmed live on Windows 11.
- **Kerberos partner names as in SAP Logon.** For `p:CN=<name>@<REALM>` the ticket is
  requested for `SAP/<name>@<REALM>` first, as SAP's own client does, then for
  `<name>@<REALM>` when the domain does not know the SPN. Partner names that work in SAP
  Logon now work unchanged.

### Changed

- **`snc_partnername` alone now switches SNC on**, as in the NW RFC SDK. It used to be
  ignored unless `snc_lib` was also given, which connected without SNC to a system the
  caller had named an SNC partner for.
- New core dependencies `asn1crypto`, `ecdsa` and `tlslite-ng`, all pure Python. They
  provide the DER/X.509 parsing, ECDH and AES/3DES/RSA the SNC mechanism needs; the
  library implements no cryptographic primitive itself.
- CI runs the offline test suite on Windows and macOS as well as Linux.

### Fixed

- **SNC handshakes that end on a client token** now wait for the server's ACCEPT_ACK
  frame (type 5) before data is sent. Data sent earlier was refused by the gateway
  ("SEND_DATA in state RECEIVE_WAIT_FOR_DATA"). The X.509 exchange ends on a server
  token and is unaffected; GSS libraries passed with `snc_lib` that finish with an
  output token were affected.
- **A rejected logon raises `LogonError`**, a new `SapRfcError` subclass, instead of a
  bare `ValueError` that no `except SapRfcError` caught. It is still a `ValueError`, so
  existing handlers keep working, and deliberately not a `CommunicationError`, so
  transactional retries never repeat rejected credentials. `saprfclib.compat.LogonError`
  now points at it; it pointed at `CommunicationError`, which a rejected logon never
  raised.
- **Text files are read as UTF-8 on every platform.** The SOCKS5 service-binding files
  were read with the locale's codec, which is cp1252 on Windows. The offline test suite
  now passes on Windows as well.
- **Requests larger than 28000 bytes** reset the connection (`Connection reset by peer`),
  on plain RFC and over SNC — a long `OPTIONS` table was enough. They are now split into
  gateway frames the way the NW RFC SDK splits them (`0x0608` chunks and a `0x0609`
  terminator; over SNC each chunk protected separately). The single-frame limit was probed
  live; the chunk layout is byte-identical to the reference
  (`tests/golden/framing/multiframe_request_*`).
- **SAProuter routes** (issue #20). `connect(saprouter=...)` opened the TCP connection to
  `ashost` instead of the first router and sent the route there; on SNC connections it also
  sent the NI version exchange before the route. Routes with more than one router were
  malformed (a real router answered -93 `invalid route`). The connection now goes to the
  first router, the route is the first frame on it, and `NI_ROUTE` is byte-identical to the
  NW RFC SDK's for one and two routers, with and without hop passwords. Confirmed live
  through two SAProuters, including SNC between the routers and end-to-end SNC through them.
  `saprouter` together with `wshost` is now rejected.
- **SNC protection-level negotiation.** The QOP field of the SNC handshake frames is three
  2-bit levels (minimum, maximum, in use), not a fixed `0x7E`. The client now sends the
  levels `snc_qop` asks for, raises its level when the server's minimum is higher, uses the
  frame type of the resulting level for data, and refuses inbound data frames protected
  below its own minimum. Data frames carry 0 in the field. Matches a reference client at
  `snc_qop` 1, 2, 3, 8 and 9 (`tests/golden/snc/snc_frame_headers.json`).
- The SNC GW envelope now distinguishes handshake from data frames (bytes 10 and 48:52) and
  echoes the gateway-assigned connection index at bytes 78:80 instead of a fixed `0x0009`.
- The SNC extension header encodes the partner DN like the reference client (T61String for
  characters outside PrintableString, upper-case `C`, `DC` and `SN`); non-ASCII partner
  names are refused instead of being mis-encoded.
- **GW frames echo the gateway-assigned connection index** (plain RFC and SNC). Bytes
  78:80 of every client frame after GW_CONNECT carried a fixed `00 04` (`00 09` on SNC);
  the gateway assigns a per-connection index in its CONNECT reply and the reference client
  echoes it. Gateways tolerated the fixed value; saprfclib now sends the assigned one.
- Connection attributes of an SNC connection (`get_connection_attributes()`) were decoded
  as ASCII, giving `'A\x004\x00H'` instead of `'A4H'`: the SNC transport strips the GW
  header the decoder used to recognise a live reply. They are now decoded as UTF-16.
- A password logon inside SNC now carries the empty record 0x0675 the reference client
  sends.
- `docs/protocol/snc.md` listed the SNC handshake frame types as 1/2; they are 2/4.

### Documentation

- New protocol pages `docs/protocol/snc-mechanism.md` (built-in X.509 and Kerberos
  mechanism, including the reference client's behaviour) and `docs/protocol/kerberos.md`
  (Kerberos client, Windows logon session), each with a "Limitations and why" section
  that gives the reason for every unsupported variant.
- SNC cookbook: built-in X.509, Kerberos single sign-on, partner-name forms.
- New example `examples/10_snc_kerberos_sso.py`; `examples/06_snc_connection.py` can log
  on with the certificate alone (`SAPRFC_SNC_SSO=1`).
- API reference page for SNC credentials (`KerberosLogin`, `SncCredential`, `load_pse`,
  `load_secudir_credential`); `LogonError` in the exceptions page.
- The pyrfc migration guide lists the built-in SNC equivalents and maps `LogonError`
  exactly; the SOCKS5 protocol page is reachable from the navigation.

## [0.1.9] - 2026-10-27

One fix, issue #58: the RFC server (`RfcServer`) now registers at the gateway with any
program ID, serves call after call on one registration, survives idle periods, and
deregisters cleanly on `stop()`. Up to 0.1.8 it could not register a program ID longer than
8 characters, and once that was fixed it stopped receiving calls after the first one.

Every wire change is taken from an NW RFC SDK capture of a registered server, committed as
golden fixtures. It was confirmed live against an S/4HANA gateway: the SM59 connection test
and repeated `STFC_CONNECTION` calls on one registration, an idle registration across the
gateway's idle frames, and the entry leaving SMGW → Logged-on Clients on `stop()`.

### Fixed

- **RFC server registration with program IDs over 8 characters** (issue #58). The first
  frame on the registration socket wrote `program_id[:16]` where the gateway expects the
  first 8 characters followed by 8 blanks. Any longer ID put non-blank bytes in the second
  half, and the gateway closed the connection (`REGISTER_TP conv id not initialized`),
  which surfaced as `EOFError` in `serve_forever()`.
- **A registered server stopped receiving calls after the first one.** After each reply it
  sent `06d0`, which the SDK sends only at shutdown. It now sends `06d1` (wait for the next
  call), as the SDK does.
- **An idle registered server could answer its next call with the wrong conversation
  ID.** The gateway sends an unprompted `06ce` frame about every 314 s; the serve loop took
  its `[40:48]` as the conversation ID. It is now ignored, as the NW RFC SDK does, and only
  `06cf` sets the ID.
- **`RfcServer.stop()` now deregisters cleanly.** The serve thread sends `06d0` before
  closing, as the SDK does at shutdown, instead of the gateway seeing a bare FIN. `stop()`
  itself only shuts down the socket's read side, so it never writes concurrently with a
  reply in flight. A `stop()` before the first call no longer raises `EOFError`.
- The first registration frame's process-name field is now NUL-padded, as every capture
  shows, instead of blank-padded after the NUL.
- The `06d1` / `06d2` frames sent after registration and after each call now match the
  SDK capture: `0x01` at byte 30 (was 39), and local conversation ID `H0000001` (was
  `\x00H000001`).

### Added

- `Transport.shutdown_read()`: shuts down only the read side of the socket, waking a thread
  blocked in `recv_message()` while the owning thread can still send.

### Documentation

- `docs/protocol/framing.md` documents the registration socket frame by frame (first
  frame, TPNAME frame, `06d1`, `06cf`, `06ce`, `06d2`, `06d0`).
- Payload `[0:2]` of the first frame selects the connection kind: `0203` opens a client
  connection, `020b` a registration. Confirmed by a gateway probe: a registration opened
  with `0203` is refused with `wrong appc header version`.
- Payload `[46:54]` is the conversation ID. A program the gateway starts itself sends its
  ID there, and the gateway uses the same ID for that connection. A registration leaves it
  blank. Captured from a gateway-started `sapxpg`. Such a program reaches a local gateway
  over the Unix domain socket `/tmp/.sapstream33NN`, so a TCP capture shows nothing.
- The fixtures `server_ni_init_client` / `server_ni_init_gateway` were a client-connection
  capture misread as a registration. They are renamed `client_ni_init_request` /
  `client_ni_init_reply`, with their bytes unchanged.
- New golden fixtures: `server_ni_init_client_long_progid`, `server_reg_waiting`,
  `server_dispatch_done`, `server_listen_end`, `server_idle_06ce`,
  `client_ni_init_started_program`.

## [0.1.8] - 2026-10-02

One feature: native SOCKS5 proxy support, so `saprfclib` can reach an SAP system through
the SAP BTP Connectivity Proxy and SAP Cloud Connector — the path a Kyma / Kubernetes
workload uses — with no NW RFC SDK, Transparent Proxy, or local `socat` bridge. Confirmed
end to end against a live Connectivity Proxy + Cloud Connector: `STFC_CONNECTION` round-
tripped. SAP's SOCKS5 authentication model (no-auth or the custom JWT method `0x80`, never
RFC 1929 user/password) is taken from SAP's own published documentation.

The one non-obvious requirement a proxied connection surfaces is `gwhost`: the GW handshake
frames carry a host the server-side gateway resolves, which through a Cloud Connector is not
the virtual host used for the tunnel. The new parameter separates the two; it defaults to
`ashost`, so direct connections are untouched.

### Added

- **`gwhost` connection parameter** (issue #51). The gateway host written into the GW
  handshake frames, which the server-side gateway resolves, is now separable from
  `ashost`. It defaults to `ashost` (direct connections are unchanged) and is set for a
  proxy / Cloud Connector path, where `ashost` is the virtual host used only for the TCP
  tunnel and `gwhost` must be the SAP system's internal address (an IP literal is simplest,
  as it needs no server-side DNS). Without this a proxied connection completed the
  NI/GW_CONNECT legs and then failed with the gateway reporting `hostname '<virtual>'
  unknown` and tearing the conversation down. A SOCKS5 connection without `gwhost` now
  emits a warning. Confirmed end to end against a live SAP BTP Connectivity Proxy + Cloud
  Connector (`STFC_CONNECTION` round-tripped); the accepted `0x060f` frame is committed as a
  golden fixture. See `docs/protocol/socks5.md`.
- **SOCKS5 proxy support for raw RFC/TCP connections** (issue #51). `connect()` and
  `connect_async()` accept `proxy_type="socks5"` with `proxy_host`/`proxy_port` to reach an
  SAP system through the SAP BTP Connectivity Proxy — the SOCKS5 interface Kyma/Kubernetes
  workloads use to consume on-premise systems via SAP Cloud Connector, with no NW RFC SDK,
  Transparent Proxy, or local `socat` bridge. SAP's two SOCKS5 authentication methods are
  both supported — no-authentication (trusted mode) and the SAP custom JWT method `0x80`
  (untrusted mode); SAP does **not** use the RFC 1929 username/password method. A JWT may be
  supplied directly (`proxy_jwt`) or fetched via OAuth2 `client_credentials`
  (`proxy_client_id`/`proxy_client_secret`/`proxy_token_url`), with an optional
  `proxy_scc_location_id`. A generic `socket_factory` hook exposes the same transport seam
  for other proxy scenarios. `connectivity_proxy_kwargs()` reads the Connectivity service
  binding (a credentials/instance/`VCAP_SERVICES` mapping or JSON string, or the
  `VCAP_SERVICES` / `SERVICE_BINDING_ROOT` environment) and returns the `proxy_*` arguments
  ready to splat into `connect()`. The JWT and OAuth secret are never logged or placed into an
  exception (D-39/40/41). See `docs/protocol/socks5.md`. Confirmed end to end against a live
  SAP BTP Connectivity Proxy + Cloud Connector (no-auth path); the 0x80 JWT frame follows
  SAP's own published documentation and awaits a live untrusted-mode capture.

## [0.1.7] - 2026-10-01

Two field-reported interop bugs, both the shape the last two releases kept turning up:
a failure that returned wrong data or the wrong error instead of raising. One came
back with a downstream capture, so it ships with the exact failing bytes as a golden
fixture.

The multi-frame fix is the one that was corrupting results. A compressed table large
enough to span several gateway frames was truncated whenever a frame happened to end on
a record boundary — it looked like the end of the stream when it was the middle — which
surfaced as a decompression error and a poisoned connection rather than a short read.
The logon fix removes a system-identification assumption that does not hold on NetWeaver
7.52, where an RFC authorization denial was being reported as a failed logon.

### Fixed

- **A multi-frame compressed TABLE is no longer truncated when a frame ends on a
  record boundary.** `RFC_READ_TABLE` on a table whose compressed `DATA` spanned
  several gateway frames could fail with "SAPCOMPRESS decompression failed … unexpected
  end of compressed data" and then poison the connection. The gateway chunks a reply at
  ~28000 payload bytes, and a compressed table serialises as fixed-width `0x0305`
  records, so a chunk can end *exactly* between records — no mid-record overrun and no
  `0xFFFF` terminator. `tlv_stream_status` read that as `not_tlv` (stop) instead of a
  continuation, so the reader returned after one frame, handed the decompressor a
  truncated stream, and left the remaining frames unread on the socket. It now reports a
  buffer that parsed at least one whole record and ended on a clean boundary as
  `truncated` (read on), and `not_tlv` only when nothing parsed. (#44)

- **The classic-logon reply is classified by the return code (`0x0420`), not the sys-id
  (`0x0450`) — fixes authorization denials on NetWeaver 7.52.** The 0.1.6 rule keyed
  "authentication succeeded" on the presence of `0x0450`, but a live 7.52 system omits
  `0x0450` even on a fully successful logon, so every 7.52 `RFC_NO_AUTHORITY` denial was
  mis-reported as a generic "logon failed". The sys-id gate is gone: a logon error is now
  surfaced classified by default (the reference client has no "logon OK vs failed" branch
  — it raises on any error tag), and `allow_restricted_logon`'s salvage keys on `0x0420`,
  which the dispatcher writes only after running the embedded call, i.e. only once the
  logon authenticated. Confirmed on live 7.52 and against the 793 golden fixtures. (#38)

### Documentation

- **The `0x0101` encoding header is documented** (`docs/protocol/handshake.md`): its eight
  bytes negotiate protocol version, integer byte-order, float format, Unicode flag and
  codepage as independent fields, confirmed against a live 7.52 capture (byte-order
  markers labelled `[ASSUMED]` pending a big-endian capture). Records why the library's
  codepage-string-based Unicode/endianness model is correct for every validated 4103
  little-endian system and why full big-endian support is deliberately deferred. (#48)

## [0.1.6] - 2026-09-30

The release that made DDIC structure and table metadata come back correct. 0.1.5
could fetch a function's interface; 0.1.6 is about what happens when that interface
contains a structure or a table — which is most real BAPIs — and almost every part of
that path was returning a plausible layout that sliced the bytes wrong.

The through-line is 0.1.4's and 0.1.5's again: a descriptor that is the right size and
the wrong shape decodes every field after the first mistake into the wrong column, and
nothing raises. These returned integers as raw bytes and halved the width of a date, on
live systems, under a green test suite.

### Added

- **DDIC layout is resolved with `DDIF_FIELDINFO_GET`, matching the reference library.**
  saprfclib fetched structure and table layouts with `RFC_GET_STRUCTURE_DEFINITION`; the
  NW RFC SDK uses `DDIF_FIELDINFO_GET`, and some servers answer the former with return
  code 0 and an empty `FIELDS` table while answering the latter with the real fields.
  Against such a server every STRUCTURE parameter reached the codec with no descriptor —
  `RFC_SYSTEM_INFO` raised `IncompleteDescriptorError`, `BAPI_USER_CREATE1` logged "no
  DFIES rows". `DDIF_FIELDINFO_GET` is now the classic-path resolver, with
  `RFC_GET_STRUCTURE_DEFINITION` kept as the fallback for connections where DDIF is
  unavailable or raises (the wRFC path stays on the fallback, which has no DDIF capture
  behind it).

- **`connect(allow_restricted_logon=True)` / `connect_async(...)`.** Opt-in: return a
  usable connection when the logon authenticated but the embedded RFCPING was
  `S_RFC`-denied, for tools that enumerate low-privilege RFC destinations and then issue
  their own authorized calls. Default stays `False` (raise), matching the reference
  client.

### Fixed

- **Structure and table fields are typed from the DDIC `DATATYPE`, not `INTTYPE`.** On a
  live system INT4, INT2, INT1 and RAW all report `INTTYPE 'X'`, so typing by it decoded
  every integer as raw bytes — right width, wrong type, an INT4 back as four opaque
  bytes. Types now come from the four-character `DATATYPE`. Integer and float fields are
  ubiquitous in BAPI structures, so this hit most real interfaces.

- **Field placement comes from the server's `OFFSET`, with real alignment.** A
  `DDIF_FIELDINFO_GET` reply carries the placement the kernel actually uses, which is not
  what tight packing produces: for `SYST`, `MODNO` sits at 204 (a two-byte pad to a
  four-byte boundary) and `DEBUG` at 194. Tight packing mislaid 121 of 171 SYST fields.
  The builder now takes the server `OFFSET`/`INTLEN` verbatim, and because the server
  flattens nested substructures into leaf fields with absolute offsets, no client-side
  recursion is needed. `BAPI_USER_GET_DETAIL` now decodes identically to the reference
  client across 220 leaf fields. (#40, #41)

- **Field widths come from the unit-invariant `LENG`/`INTLEN`, not the reply's per-type
  length unit.** The first DDIF cut read `OFFSET`/`INTLEN` as Unicode bytes — true for
  `RFCSI`, but wrong for the 35 of 36 captured DDIC types that report single-byte lengths
  on the same connection. That produced a half-width descriptor (`BAPILOGOND` at 379
  bytes instead of 730, its leading `DATS` 8 bytes instead of 16, violating the SAP_UC
  rule that `RFC_DATE[8]` is 16 bytes) and mis-sliced every following field.

- **`STRING`/`XSTRING` width from `INTLEN`, not `2×LENG`.** A STRING field is a reference
  slot whose DFIES `LENG` is 0, so doubling gave it width 0 and mis-sliced any structure
  that contains one.

- **An initial `DATE`/`TIME` decodes as `""` to match the reference client.** The wire
  never carries an empty DATS/TIMS; an unset one is all zeros, or less often all blanks.
  The reference surfaces that as `""` so a caller can tell "no date" from a real value;
  saprfclib returned the literal `"00000000"`. This was the last decode difference from
  the reference on `BAPI_USER_GET_DETAIL`. (#42)

- **An `S_RFC`-denied RFCPING at classic logon raises the real exception, not a garbled
  "logon failed".** When the logon reply carried an error, `connect()` raised a generic
  "logon failed" with a mojibake UTF-16 message, without telling a real authentication
  failure from an authorization denial of the RFCPING the logon embeds. It now classifies
  the two and raises `AbapApplicationError` (key `RFC_NO_AUTHORITY`) for the denial, and
  decodes the message width-aware so a genuine auth failure is readable. (#38 — 0.1.6
  keys this on the sys-id tag `0x0450`; see Unreleased for the NetWeaver 7.52 correction.)

- **Parameterless function modules no longer crash the metadata bootstrap.** The live
  `RFC_GET_FUNCTION_INTERFACE` reply still carries its 80-byte GW header when it reaches
  the session, and `RFC_PING` (and any other parameterless interface) hit an unstripped
  TLV walk and raised "malformed TLV: tag 0x06cb length 512 exceeds remaining payload".
  The GW header is now stripped in both affected paths.

## [0.1.5] - 2026-09-18

The release that came out of putting the library in front of a real integration.
Every fix below was found by someone trying to use it, not by reading it — six API
gaps a downstream connector had to work around, and three wire bugs that were
returning wrong data or claiming success while doing nothing.

The through-line is the same as 0.1.4's: failures that do not announce themselves.
A TABLE decoded at the wrong stride returns the right *number* of rows with the
wrong contents. A `snc_qop` the dispatch does not recognise falls through to
unprotected. A submit whose reply is discarded reports success whatever the server
said. None of these raise, and none of them were caught by a green test suite.

Two of them are recorded rather than fixed: the tRFC and bgRFC submits do not work,
they never did, and they now say so loudly instead of quietly.

### Added

Six gaps a downstream integration hit and had to work around. Source: porting the
FortiSOAR "SAP NetWeaver" connector off `pyrfc`.

- **`FieldDesc` keeps the interface metadata it was already decoding.** `optional`,
  `default_value` and `param_text` now reach the descriptor. The wire parser read all
  twelve `RFC_GET_FUNCTION_INTERFACE` `PARAMS` columns and threw three away because the
  codec has no use for them — but an integration rendering a form over a function's
  interface needs exactly those three, so it had to call
  `RFC_GET_FUNCTION_INTERFACE` itself and parse the rows again. A second round-trip for
  data this library had already had in hand. Blank and absent both decode to `None`, so
  "no default" stays distinguishable from "the default is empty".

- **`connect(port=...)` and `connect_async(port=...)`.** `3300 + sysnr` is right for a
  gateway reachable at its own address and does not survive NAT, a port-forward or a
  jump host. There the caller knows the port and the library cannot derive it. Unset,
  nothing changes — the SNC branch still defaults to 4800.

- **`Connection` is a context manager.** `AsyncConnection` has had
  `__aenter__`/`__aexit__` since it was written; the sync one had nothing, so every
  caller wrote the same `try/finally` and whoever forgot leaked a connection and the
  gateway conversation with it.

- **`saprfclib.compat`** — `pyrfc` exception spellings for porting, never re-exported
  from the package root. A missed rename is silent rather than an `ImportError`: with
  `pyrfc` still installed alongside, which it is mid-migration, the old name resolves
  against it and the `except` clause quietly stops matching. `ExternalRuntimeError` and
  `LogonError` are documented as widened rather than exact — the first names a category
  that cannot exist without an SDK, the second has no dedicated exception here. A
  `LogonFailure` is deliberately *not* defined: an exception nothing raises is worse
  than none, because every `except` written against it is dead code that reads as live.

- **`saprfclib.jsonable()`** — one pass turning a decoded result into
  JSON-serialisable values: dates and times to ISO-8601, `Decimal` to `str`, `bytes` to
  hex, recursing through tables and structures. `Decimal` becomes a string, never a
  float, for the same reason the codec refuses float in the first place. Offered as a
  separate call rather than a `call(..., json_safe=True)` flag, which would put a
  presentation concern in the protocol path.

- **A `pyrfc` migration guide** in the docs, including the two traps that survive a
  port: `conn.ping` is a method in both libraries, so `if conn.ping:` is a health check
  that always passes; and `strict_params=False` drops an undeclared keyword with a
  warning rather than raising.

- **`get_function_desc()` is exported from the package root.** `FunctionDesc` and
  `FieldDesc` were public while the function producing them was not, so the documented
  way to fetch an interface reached into a submodule for its entry point.

### Fixed

- **TABLE rows are split by a width measured from the buffer, not declared anywhere.**
  This supersedes the fix released moments earlier in this same section, which trusted
  `0x0302`'s `row_size` and moved the bug rather than removing it.
  Neither candidate width works on both serialization paths. `TypeDesc.uc_size` is the
  sum of the field widths — right for the packed `0x0303` path, wrong for the padded
  `0x0305` one. `0x0302`'s `row_size` reports the padded DDIC width on **both** paths —
  right for the compressed one, wrong for the uncompressed one. Trusting it fixed
  `BAPI_USER_GET_DETAIL` and broke `RFC_READ_TABLE`, whose interface ships 402-byte rows
  under a declared 404.
  The width is now `len(buffer) // row_count`. `row_count` is a tally of what the server
  actually sent, so it cannot disagree with the serializer, and the width falls out of
  the bytes that arrived. A remainder is refused rather than rounded away, a row
  narrower than the layout is refused (T-02-06: the value is peer-derived and becomes a
  slice length), and an absent count falls back to the descriptor so hand-built
  descriptors and the encode path are unaffected.
  The regression shipped because every table fixture in the tree is one where the two
  widths coincide, and the test for the packed path reached it through the no-count
  fallback rather than the production shape. Both directions are now pinned.

- **tRFC/qRFC submit is known not to work (#36), and now says so.** Reading the reply
  surfaced it: `ARFC_DEST_SHIP` answers *"Field TID did not have a value"*, because
  `build_trfc_request` sends `ARFCTID`, `ARFCFNAM` and `ARFCQUEUE` as named parameters
  and the module declares none of them — the TID travels in its `state` TABLE, split
  across four `ARFCRSTATE` columns. The builder's claim that a live qRFC gate had
  confirmed the encoding was the same false confirmation the discarded reply produced
  for bgRFC. The docstring now records what the dictionary says; the frame still goes
  out, because the server's refusal names the missing field better than a local error
  would.

- **No per-function-module constants in the table reader.** `_GFI_ROW_BYTES = 402` and
  `_DFIES_ROW_BYTES = 138` were the row widths of two specific modules' result tables,
  used as a slicing floor for any table. The stride now comes from the row count the
  server declared, and uncompressed records keep their own boundaries — no width
  arithmetic at all. A constant that is right for the module it was measured against is
  wrong for the next one, and wrong silently.

- ~~**TABLE rows are split by the width the server declares, not by the descriptor's.**~~
  The same DDIC row type arrives at two widths: the uncompressed `0x0303` path packs
  rows to the sum of their field widths, the compressed `0x0305` path pads each row to a
  4-byte boundary. `RFC_FUNINT` is 402 packed and 404 padded, so no constant derived
  from the field list is right for both — and `_decode_table` took it from
  `TypeDesc.uc_size`, which is that sum.
  Splitting a padded 17776-byte buffer by 402 does not raise. It returns the right
  *number* of rows, each drifting one character further left than the last, so
  `RFC_GET_FUNCTION_INTERFACE` for `BAPI_USER_GET_DETAIL` returned 44 rows of which 40
  were corrupt: `PARAMCLASS` merged into `PARAMETER`, then NULs, then names eaten down
  to `TADDS`, `TADD`, `TAD`, `TA`. `PARAMCLASS` and `EXID` read empty; `DEFAULT` filled
  with binary.
  The server states the real width in the `0x0302` record, which the parser discarded as
  "already available from row data length" — true only when the buffer happens to divide
  exactly. It is now read and preferred, with the descriptor as the fallback so
  hand-built descriptors and the encode path are unaffected. A declared width narrower
  than the layout is refused rather than decoded, since it arrives from the peer and
  becomes a slice length (same trust boundary as T-02-06).
  Rounding `uc_size` up to the alignment would not have fixed this: it corrects the
  padded case and breaks the packed one.

- **`snc_qop` is validated, and the dispatch can no longer fall through to
  unprotected.** `connect()` took the value, defaulted it with `or 3` and never looked
  at it again; the transport then decided by comparison — `>= 3` privacy, `== 2`
  integrity, *else* plain. Values SAP does not define (4–7) landed on privacy, which is
  the safe side and is why this went unnoticed. A negative number did not: it fell past
  both comparisons to the `else` and sent payloads **PLAIN, unprotected, with no error**,
  on a connection the caller had explicitly asked to protect.
  `SncQop` now carries SAP's two indirect levels — `MAXIMUM` (9) and `DEFAULT` (8) —
  the dispatch is a table rather than a comparison chain, so an unrecognised value has
  no branch to land on, and `validate_snc_qop()` refuses anything outside {1,2,3,8,9} at
  both `connect()` and the transport constructor.
  `DEFAULT` is labelled `[ASSUMED]`: the system's default protection lives in the
  server's `snc/data_protection/use` profile parameter, which this library does not
  read, so 8 is treated as privacy. That errs toward more protection, the only direction
  it is safe to guess in — but it is a guess, and reading that parameter over RFC would
  settle it.

- `RfcTrace` appeared twice in `saprfclib.__all__`.

## [0.1.4] - 2026-09-07

A release about silence. Every defect below failed without raising: a reply thrown
away, a test that could not fail, a method that quietly did nothing, parameters that
did not exist, and a decoder that was written and never called. The bgRFC work drove
most of them out, and the last one reaches well past bgRFC.

### Added

- `sapcompress_compress_lzc()` — a SAPCOMPRESS **encoder**. This package had only
  decoders, and the bgRFC submit payload is a compressed block, so building one needed
  an encoder. Written against `_LZCDecompress` rather than a description of LZW, because
  the two must agree on more than code values: LZC packs codes eight to a group, each
  group `code_len` bytes wide, and a width increase abandons the rest of the group. Two
  places where getting that wrong is silent — the reader creates a dictionary entry only
  from the *second* code, and it widens on `next_free > max_code` with no ceiling of its
  own. An encoder out of step with either still emits decodable codes that land at
  offsets the reader never reads, so data returns corrupt rather than raising. Caught by
  round-tripping a real captured payload; every short synthetic case had passed.
  What the tests establish is that the library reads back what it wrote. That is
  necessary and not sufficient: no capture shows a client sending LZC.

### Fixed

- **Thirteen call sites sent a frame and threw the reply away.** `_submit_unit`,
  `confirm_unit`, `rollback_unit`, `get_unit_state`, `call_transactional`, `confirm_tid`,
  `retry_parked` and `retry_parked_unit`, across both connections, each called
  `recv_message()` once and discarded the result. Two failures followed, neither visible:
  a refusal read as success — an ABAP exception was indistinguishable from RFC_OK — and
  the connection desynced, because every other path reassembles multi-frame replies and
  these read one frame, leaving the remainder for the next call to misparse.
  `call_transactional`'s own docstring promised `AbapApplicationError` "propagates on the
  first occurrence"; while the reply was discarded, it could not. All thirteen now
  reassemble and classify through `raise_for_rfc_error`.

- **A gateway `*ERR*` frame is reported as one.** `parse_gateway_error()` and the branch
  of `raise_for_rfc_error` that calls it already existed, and the docstring already named
  the exact symptom: walking those bytes as TLV reads `*E` as a tag and `RR` as a length,
  surfacing as `malformed TLV: tag 0x2a45 length 21074`. The handler was never reached —
  `parse_invoke_response` parsed the TLV stream first, so it raised before the decoding
  written for this case could run. Not a bgRFC problem: **any** ABAP short dump ends the
  conversation, and every later call on that connection quoted a tag that never existed.

- **`Connection._call_bootstrap` did not delegate to the async core.** Every sibling
  method checks for `_async_conn` and hands over; this one ran its sync body against a
  transport whose send and recv are coroutines, so no frame was sent and the "response"
  was a coroutine object. The blast radius is the public `metadata.get_function_desc()`,
  which reaches the backend through it — asking a classic connection for any function's
  interface failed. Hidden because `call()` delegates before reaching the sync bootstrap.

- **bgRFC confirm and state query use the real interface (#15).** The dictionary
  describes `BGRFC_DEST_CONFIRM` and `BGRFC_CHECK_UNIT_STATE_SERVER` as ordinary modules
  taking `UNIT_ID` as `BYTE(16)` and `UNIT_KIND` as `INT4`. The builders they replace
  sent `BGRFC_UNIT_ID` as 32 hex characters in UTF-16LE and `BGRFC_UNIT_TYPE` as `'T'` or
  `'Q'` — parameter names that do not exist, in types and widths that do not match. Both
  now go through the ordinary call path.
  - `UNIT_KIND` is not a small enum: the values sit above 1.4 billion, and small integers
    do not fail cleanly — they terminate the work process with `ASSERTION_FAILED`, which
    then poisons the session so every later call fails too.
  - An external client sends the **outbound** value (`1409196105` for type `T`), not the
    inbound one, even though the unit is going into the system. A first fix chose inbound
    by reasoning; a capture of a reference client corrected it. Nothing catches this at
    runtime: the state module accepts all four kinds and selects on
    `(unit_id, unit_kind)`, so the wrong kind reports a real unit as `NOT_FOUND` — and a
    caller answers `NOT_FOUND` by sending the unit again.
  - `STATE` comes back as `22206` for a unit the backend has no record of. The parser
    this replaces looked for the UTF-16LE strings `"0"`–`"4"` and fell back to
    `NOT_FOUND` for anything else, so it would have answered `NOT_FOUND` to every real
    reply. That fallback is gone: an unreadable answer now raises.
  Verified live against A4H — both unit types, both calls, and malformed unit ids
  rejected rather than resolved to a state.

- **The live bgRFC gate can now fail.** It accepted `NOT_FOUND` as a successful state,
  which is also what an unconfigured backend returns for a unit it was never given — so
  the whole sequence passed on a system with bgRFC switched off, which is what it had
  been doing. It now skips unless bgRFC is configured, rejects `NOT_FOUND` after a
  submit, and requires the state to move across the confirm. The configuration check
  reads `BGRFC_CUST_SUPER` and `BGRFC_MAIN_I_DST`; the obvious-looking
  `BGRFC_CUST_I_SRV`/`BGRFC_CUST_I_DST` are per-server and per-destination scheduler
  tuning that stay empty on a correctly configured system.

- Evidence citations for the GW header constants. Around forty comments justified a wire
  value by pointing at register names and struct offsets of a decompiled binary — the
  weakest possible justification, and one this repository does not permit. Most of those
  values had real evidence already in the tree and now cite it; `0x060F` has no committed
  capture and says so. Dead code removed with them, including a function whose docstring
  claimed the handshake blocks without it while nothing had ever sent it.

### Documented

- `BGRFC_DEST_SHIP`'s real interface, read from the dictionary: `SSTATE` (a 616-byte
  `BGRFC_SRV_STATE` carrying the unit id as 16 raw bytes at offset 0), `SDATA`, and the
  queue-name table. There is no `BGRFC_UNIT_ID` parameter.
- The `SDATA` container, from a capture: a fixed 8-byte prefix, the codepage `"4103"`,
  four zero bytes, then a SAPCOMPRESS block. The in-tree decompressor decodes it exactly.
  Inside is an ordinary invoke TLV stream — the same tags `build_invoke_request` emits —
  behind a logon-style preamble.
- Three fields of the index section, decoded by differencing three captures that vary in
  one way each: total length at `0x09`, call count at `0x7f`, first-record length at
  `0xfa`. Records chain.
- The submit remains **unimplemented**. It needs the descriptor grammar between `0x20`
  and `0x100`, which one sample cannot settle, and it cannot be found by trying shapes
  against the server: `BGRFC_DEST_SHIP` executes the unit inline, so a malformed payload
  and a merely wrong one fail identically.

### Fixed

- The message-server entry layout is corrected, and with it a latent bug. Three fields
  were wrong in a way that reinforced itself: bytes 135–137 were recorded as an "0xFFFF
  marker", 137–141 as a primary IPv4 and 141–145 as a duplicate. They are none of those —
  125–141 is a single IPv6 field, and every captured address is IPv4-mapped
  (`::ffff:198.51.100.7`), so the `ffff` is the mapping prefix and the "primary IPv4" was
  the embedded address. The "duplicate" is a separate `hostaddrv4` field holding the same
  value, which is exactly why the wrong one went unnoticed. The service name sat at
  104–124 rather than the recorded 80–124, which happened to contain it only because the
  host field ahead of it was 40 bytes instead of 64.
  The bug: reading the IPv4 out of the mapped v6 works only while the address *is*
  mapped. A server answering with a real IPv6 would have yielded four bytes from the
  middle of it — a plausible-looking address rather than an error. The parser now reads
  the dedicated `hostaddrv4` field. Three `[ASSUMED]` labels in `router.py` are resolved.

- Three stale or unresolved entries in the protocol docs corrected.
  - The table of remaining `[ASSUMED]` exception tags still listed `0x0412`–`0x0414` as
    unconfirmed and `0x040B` as a tag worth trying, after the first were confirmed by
    capture and the second was disproven and deleted. It also said `0x0418` was unparsed;
    its `E=<n>` code is read now.
  - `0x0302` is upgraded from "inferred by pattern-matching" to confirmed: one reply
    carrying two tables with counts of 3 and 0, against 3 and 0 records, settles which
    uint32 is width and which is count — a single table cannot, since either reading fits
    one pair of numbers. `0x0330` is a per-table sequential id, not opaque bytes.
  - Recorded that the declared row width is **not** the transmitted record length: the
    same reply has 402-byte records under a declared 404. It is the right stride for the
    compressed form (a 44-row interface decompresses to exactly 44 × 404) and the wrong
    one for the uncompressed, where record boundaries are the rows. Splitting by width
    everywhere would drift two bytes per row — misaligned strings rather than an error.
- The last `[UNKNOWN]` marker is gone. `0x0501` is `0x01` in every LOGON captured and
  absent from every other frame type — still unexplained, but "constant in all N
  observations" is a different and more useful claim than "unknown".

- DECFLOAT works over wRFC (#19). That issue asked for `DECF16`/`DECF34` support in the
  wRFC ngrfc Q-markers; those Q-markers no longer exist, because the wRFC invoke turned
  out to be a classic invoke TLV stream and the same codec now carries these types on
  both transports. Verified by calling one function module over classic TCP and over
  WebSocket and comparing all nine returned values — identical, in both directions. The
  gap closed by the encoder becoming unnecessary rather than by being written.

- The empty-descriptor warning no longer fires on parameterless functions. It keyed on
  the row count alone, so `RFC_PING` — which has no parameters — produced "the descriptor
  will be empty and calls will reject all arguments" after a fetch that had worked
  perfectly. A warning that fires on correct behaviour trains its reader to ignore it,
  which costs the one time it matters. It now also checks whether the reply reported
  success (`0x0503`/`0x0420`, and `0x0417` for an exception), which separates "this
  function takes no arguments" from "we could not read the answer".

- A parameterless function could not be called over wRFC. The bootstrap raised
  `AbapSystemFailure` whenever the metadata reply held no parameter rows — but `RFC_PING`
  has no parameters, so its interface legitimately has none, and the error reported
  something that had not happened ("returned no parameter rows, no return code and no
  message" on a reply that had succeeded). Whether the fetch failed is answered by the
  reply itself: `0x0417` marks an exception, `0x0420` carries the return code. Those are
  consulted now; a row count of zero is not evidence.
- Every response read reassembles multi-frame replies, not just the classic invoke where
  reassembly landed first. The wRFC path reproduced the original truncation bug exactly —
  `RFC_READ_TABLE` on `DD03L` past ~2000 rows failing with `tag 0x0305 length 250 exceeds
  remaining payload` — while the classic path beside it had been fixed. Metadata fetches,
  structure lookups, LOGON replies, pings and bgRFC state reads all read replies that can
  exceed one frame; a 44-parameter interface already fills 2342 bytes. Only the NI/GW
  handshake loop still reads single frames, and it exchanges control frames rather than
  TLV result streams.

- Removed the ngrfc/Q-marker subsystem — 17 functions and about 700 lines — now that the
  wRFC invoke is a classic invoke TLV stream. It was unreachable from production and kept
  alive only by its own tests, which is the worst state for code encoding a *disproven*
  protocol shape: anyone looking for "the wRFC invoke builder" would have found
  `_build_ws_invoke_message` and reached for the wrong thing. Gone with it: the `0x5001`
  header constants, the ngrfc type map, and the `0x0136` session key and its counter,
  which belonged to a frame the server rejects.
  The tests went with their subject rather than being retargeted — 13 in
  `test_wrfc_encoding.py`, all of `test_wrfc_invoke.py`, and a 28-test section of
  `test_connection.py`. Tests for the still-live LOGON builder are kept, and the one
  guarding the session-token/invoke-key conflation now asserts that machinery stays
  deleted. Coverage floor raised to 78.5.

- `ping()` and `get_connection_attributes()` no longer refuse a fresh wRFC connection.
  `connect()` does the HTTP upgrade and defers the LOGON to the first call, so the
  session sat in `WS_PENDING` and both raised `operation not allowed in state
  'WS_PENDING'` — a description of the library's own bookkeeping that gave the caller
  nothing to act on. Both now complete the deferred LOGON, which on wRFC costs no extra
  round trip: the LOGON names `RFCPING` in its `0x0102` and the server runs it, so
  establishing the session *is* the liveness check.

- `ConnectionMetrics` recorded nothing on the wRFC and SNC paths. Call stats were
  collected only in `AsyncConnection.call`, which classic TCP delegates to; the other two
  transports run `Connection.call` directly, so metrics on either reported zero calls
  however many were made. A counter that is quietly absent is worse than one obviously
  missing — a dashboard showing nothing reads as an idle connection rather than a broken
  metric. Found when a live wRFC call succeeded and the run still printed `0 call(s)`.
  Failures are recorded on that path too, and `server_duration_s` now comes through.

- The wRFC invoke is verified against a call that actually completed. Fixtures
  `wrfc_invoke_request.bin` / `wrfc_invoke_response.bin` are a reference client's
  `STFC_CONNECTION` exchange, and `build_invoke_request` produces the request **byte for
  byte** — 648 bytes — while `parse_invoke_response` reads the reply unmodified and
  returns `ECHOTEXT='probe'`. Neither direction needed a wRFC-specific codec.

- **The wRFC invoke frame is a classic invoke TLV stream (#14).** There is no
  wRFC-specific invoke format — a reference client's invoke over WebSocket is
  byte-for-byte what `build_invoke_request` already produced for classic RFC, so the fix
  is a deletion rather than a new encoder. What it replaced sent **none of the
  parameters**: they went into a `0x5001` "ngrfc" body with Q-markers that the server
  never reads, alongside a `0x0136` session key it never issued and `0x0503`/`0x0420`,
  which are response markers appearing in a request. A call could not have worked even
  had the frame been accepted. Responses parse with the classic parser too, confirmed
  against reference captures of a metadata reply, a logon reply and a UCON rejection.
  Note the invoke is UTF-16LE while the LOGON is single-byte; that asymmetry is real, as
  the LOGON is exchanged in codepage 1100 and the session moves to 4103 after it.

- **The wRFC LOGON is confirmed working end to end (#14).** Instrumenting the wire shows
  the sequence: our 220-byte LOGON out, a 632-byte reply back with no embedded failure and
  return code zero, matching the size a reference client's accepted frame draws. Fixture
  `wrfc_logon_accepted.bin`, the counterpart to `wrfc_logon_receive_error.bin` — same
  system, same client, frame rebuilt.
  The LOGON also *runs* the function named in its own `0x0102`: the reply carries a
  complete RFC result rather than an authentication acknowledgement, so for a
  parameterless function the LOGON is the whole call.

- The wRFC LOGON no longer sends a random `0x0514` session token. A reference client's
  value is not random — across two runs minutes apart the first 9 of its 16 bytes were
  identical, a host-derived prefix followed by a counter — so filling the field with
  `os.urandom(16)` put a value there that no server has been observed to accept, and the
  symptom matched: the server stopped answering rather than objecting. The record is
  omitted instead, which is confirmed accepted, and the reply then omits it too. Sending
  nothing is better evidenced than sending a guess, and reverse-engineering how the
  reference derives the value would only produce another thing to validate.

- The wRFC LOGON sent a two-byte language code where the wire carries one. `connect()`
  accepts a two-character ISO code and the builder used `lang.upper()`, so `"EN"` went
  out as two bytes, the frame came to 240 against a working 238, and the server rejected
  the logon without indicating which field was wrong. The classic logon path already
  normalised this through `_encode_logon_language`; only the wRFC builder did not — a
  helper in the same module is no protection if the new code does not call it. The frame
  now matches a reference capture field for field, with only the session token and
  password seed differing, as those are random per connection.
- `_build_ws_logon_message` no longer accepts `server_host`, `server_port`, `sysnr` or
  `local_port`, none of which appear in an accepted frame. They survived the rewrite
  because both call sites splatted the stored auth dict wholesale, which is exactly how a
  parameter comes to be accepted and ignored; the call sites now pass their arguments
  explicitly.

- `connect(read_timeout=...)` now reaches the WebSocket transport. It was accepted and
  silently dropped on that path: the value went to `socket.create_connection` as the
  *connect* budget and nothing applied it afterwards, so a caller who asked for a bounded
  read got an unbounded one. A server that stopped answering then blocked them forever
  with no way to tell a slow reply from a dead connection. The default stays `None`,
  matching the classic transport — an RFC call may legitimately run for hours, so the fix
  is that a caller *can* bound it, not that one is imposed.

- **The wRFC LOGON frame is rebuilt to a shape the server accepts (#14).** Replaying a
  reference client's LOGON from this library's own transport was accepted, which
  localised the entire fault to the frame — the HTTP upgrade, the WebSocket layer and the
  TLS were never at issue. Substituting one field at a time into that accepted frame then
  showed which records the server inspects: the program name `0x0130` and function name
  `0x0102` are free, `0x0514` is optional (omitting it is accepted and the reply omits it
  too, so the client proposes the token rather than the server issuing it), and `0x0117`
  is not — a wrongly encoded password is answered "Name or password is incorrect".
  Three things were wrong:
  - **A `0x5001` ngrfc record was sent and should not exist.** It tells the server to
    receive RFC data for the call; there is none, so it answered
    `CALL_FUNCTION_RECEIVE_ERROR` — which is that sentence read literally. Both values
    previously tried in that record failed for the same reason. Removing it alone is
    necessary and not sufficient: on its own it produces silence rather than an error.
  - **Every string was UTF-16LE.** A wRFC request is single-byte; only the response is
    UTF-16LE. This is most of why the frame was ~1040 bytes against a working 238.
  - **Twenty-three records were sent that a working client does not**, including
    `0x0420`, `0x0503` and `0x0512` — response markers appearing in a request.
- The wRFC password field `0x0117` is single-byte, not UTF-16LE. An accepted frame's is
  17 bytes for a 13-character password: a 4-byte seed and a 13-byte body. Thirteen is
  odd, so the body cannot be UTF-16 at all. `latin-1` is used so a password that cannot
  be represented raises rather than substituting a character and authenticating as
  something else.

- Documented what a working wRFC LOGON frame contains (#14). A reference SDK client
  opens a session against A4H that this library cannot, and its frame is 238 bytes to our
  ~1040. Three differences, none of them the credentials:
  - **There is no `0x5001` ngrfc record.** The function is named in `0x0102` and the
    record set ends. We wrap a `0x5001` record around a body the server then tries to
    read RFC data from, which is exactly what `CALL_FUNCTION_RECEIVE_ERROR` describes.
    Both values tried in that record failed because the record should not be there.
  - **The request is single-byte and the response is UTF-16LE.** `"001"` is 3 bytes going
    out and `"A4H"` is 6 coming back. The reply carries `0x0016 = "1100"`, a single-byte
    codepage, while the session's partner codepage is `4103` — the LOGON is exchanged in
    1100 and the session moves to 4103 after it.
  - `0x0130` is the client program name, unpadded; we send an 80-byte padded function
    name.
  Not yet changed in code: the existing builder cites a capture that is not in this tree
  and may be from BTP rather than on-premise, so the two shapes may both be valid for
  their own targets. `wrfc_logon_shape_probe.py` changes one thing at a time to find out
  which difference actually matters before anything is rewritten.

- The GW header table is corrected and most of its unknown fields resolved, by comparing
  85 captured frames rather than reading any one of them more closely. Unknown entries go
  from 14 to 4.
  - **Byte 13 is a frame sequence number**, 1-based within a response, 0 on requests. It
    sat inside five bytes recorded as "zeros / CPIC internal"; four of them are zero and
    the middle one counts — a 22-frame reply numbered its frames 1..22 with no exceptions.
  - **Bytes 30–31 are one BE uint16 position marker**, not two unknown bytes: `0x0108`
    does not complete the response, `0x0100` is a middle frame, `0x050C` completes it. It
    agrees with the independent flag at byte 60 on every frame.
  - **Bytes 52–63 are three BE uint32**, not the "RFC library name + version" the table
    claimed. Twelve bytes read as a padded string, which is why the wrong reading survived.
  - **The field boundary at 16 was one byte early.** Byte 16 is a single flag; 17–20 is the
    BE int32. Split at 16 the int32 reads `0x01000001`/`0x01FFFFFF`, which looks like a
    flags word and is not one.
  - Bytes 8, 11–12, 14–15, 22, 28 and 32–33 are zero in all 85 frames — "always zero in
    everything captured" is a different and more useful claim than "unknown".
- **Tag `0x0503` is the success marker.** Across all ten RFC-layer replies it is present
  exactly when the exception marker `0x0417` is absent. Recorded as "response flag 2,
  meaning unknown"; the meaning comes out of comparing the corpus, which is why no single
  capture ever settled it.


## [0.1.3] - 2026-09-01

A stability and evidence release. No new transport, no new API surface to learn —
the work went into the paths that were already there and into replacing assumptions
with captures.

Three themes run through it:

**Failures that were silent are now loud.** A reply that could not be read to its end
left the connection READY with the remainder still queued, so the *next* call returned
data belonging to different arguments. A response larger than one gateway frame was
truncated rather than reassembled. A pool could hand back a connection whose session was
already dead. Each of those reported nothing at the point it went wrong.

**Facts that were assumed are now sourced.** Uncertainty labels went from 14 to 5, and
the ones removed were not removed by relabelling: DECFLOAT16/34 settled by capture, tag
`0x0667` settled by a probe that separated time from bytes, message variables V2–V4
settled by an exception carrying four distinct values, and the multi-frame continuation
markers settled by a 22-frame reply. Two labels turned out to be *stale rather than
uncertain* — they described behaviour that had since been fixed, which is worse than no
label, because a stale one reads as current fact.

**Several things this library said were wrong.** A free-text tag that no capture had ever
shown. An error code reported as the server's that was hardcoded here. A GW header field
documented as a library-name string that is three integers. Those are corrected in place,
with the evidence recorded next to them.

### Behaviour changes worth knowing

Pre-1.0, so these land without a major bump, but they can surprise:

- **A non-Unicode connection is now refused at handshake** rather than decoding every
  character field as UTF-16BE and returning mojibake. If you connect to a system that
  negotiates anything but codepage `4103`, you now get a clear error instead of plausible
  nonsense. SAP ended support for non-Unicode systems with NetWeaver 7.5.
- **A connection whose reply could not be read is retired permanently.** It used to return
  to READY. Any further call on it raises and names the original fault; open a new one.
- **`AbapApplicationError`'s string carries more.** When the server sends no assembled
  message text — the common case on kernel 793 — it now includes the message class,
  number and variables instead of just the exception key. Code matching on the exact
  string may need updating; the structured fields are unchanged.
- **`ConnectionMetrics.as_dict()` has four new keys** and `PoolMetrics` is new. Additive,
  but code asserting an exact key set will see it.

### Added

- Tracing is a connection parameter rather than an environment variable, unlike the SDK,
  which reads `RFC_TRACE`. A process that starts writing traffic to disk because of a
  variable it inherited is a surprise, and the file — credential-redacted though it is —
  still holds everything else that crossed the wire. Enabling it should be visible at the
  call site.

- `RfcTrace` writes RFC trace files in the SAP SDK's format (#21), enabled with
  `connect(trace=RfcTrace(path))` and attachable directly to a `Transport` or
  `AsyncTransport`. The point is diffability: comparing an SDK trace
  against this library's traffic is what identified every defect behind #14, and doing it
  then meant parsing the SDK's output by hand because there was nothing on this side to
  compare with. The hook sits at the transport, so what lands in the file is what crossed
  the socket rather than what some layer intended to send.
  **Credentials are redacted, which the SDK's own traces are not.** A level-4 SDK trace
  dumps the LOGON frame verbatim, and that frame carries tag `0x0117` — the password
  scrambled with a seed travelling beside it, which is obfuscation rather than
  encryption. An SDK trace is therefore a file the password can be recovered from; the
  capture scripts written during #14 scrub them for that reason. `0x0117` values are
  zeroed before anything is written, at unchanged length so every offset still lines up
  with the real frame, and the file's own header says it has been redacted.

- Tests for the metadata bootstrap — `_call_bootstrap` and `_call_struct_bootstrap`,
  which run before any first call to a function module and were the largest untested
  block in the tree. The reason was structural rather than accidental: nearly every
  other test pre-populates the descriptor cache so `call()` skips the bootstrap, which
  left the path that runs in production against every unseen function module with no
  cover at all. Driven from the captured GFI replies rather than a stub, so the column
  layout, the EXID mapping and the compressed-table path are exercised as they arrive.
  Pins the two halves of the degradation contract: a DDIC layout that cannot be fetched
  warns and names both the type and the parameter, and the parameter it belongs to then
  refuses to encode rather than putting a well-formed meaningless record on the wire.
  `connection.py` 63% → 66%.

- `PoolMetrics`, on both `ConnectionPool` and `AsyncConnectionPool` as `.metrics`,
  plus `pool.stats()` folding in the live gauges (`in_use`, `idle`, `size`,
  `max_size`). Closes the half of #22 that connection-level metrics could not: was
  the caller even holding a connection yet? A high `mean_wait_s` with no `timeouts`
  says the pool is undersized, `timeouts` say badly undersized, and a high
  `discards` count says connections are dying between uses and that cost is being
  paid on every acquire.
  The accounting keeps the awkward cases honest. A connection that fails its health
  check is a `discard`, never a `hit` — crediting it would report a reuse nobody
  could use. A failed `open()` is not a `create`, since the reservation is undone
  and counting it would show a pool steadily opening connections that do not exist.
  `mean_wait_s` divides by acquires *plus* timeouts, because a caller that waited
  the full deadline and got nothing waited longest of all, and dropping it would
  make an exhausted pool look faster than a healthy one.

- `ConnectionMetrics.total_server_duration_s`, `mean_server_duration_s`,
  `server_timed_calls` and `server_time_fraction`. The fraction is the number the
  0x0667 work was for: near 1.0 means latency is the ABAP, near 0.0 means it is the
  network, the gateway or a queue. The mean divides by the calls that actually
  reported a server time, not by every call — folding an absent measurement in as
  zero would understate server time by whatever share of the traffic omits the tag,
  and would do so with a perfectly plausible-looking number. `server_timed_calls` is
  exposed so a 0.0 fraction can be told apart from "nothing was measured".

- `CallStats.server_duration_s` — the server's own duration for the call, taken from
  tag 0x0667 of the response. It is the one number that separates server time from
  network time: a call taking 3 s of wall clock is a different problem depending on
  whether the server spent 2.99 s of it or 40 ms. `None` when the response carries no
  such field, which is deliberately distinct from `0.0` — no release rule requiring
  the tag is established, so absence means unknown, and a fabricated zero would enter
  a latency series as an impossibly fast call.


- Tests for the codec's refusal branches — the module where a defect corrupts *data*
  rather than failing. A zero or truncated BCD field, an invalid sign or digit nibble, an
  out-of-range `INT1`, and a zero-row-size table are each refused rather than
  interpreted, because every one of them would otherwise hand the caller a plausible
  wrong number. `codec.py` 92% → 96%.
- Tests for the transport accessors and the async transport, including that the 128 MiB
  frame cap is enforced on the *declared* length before any payload is read — checking
  after reading is exactly what the cap exists to prevent. `transport.py` 80% → 94%.

- Tests for the wRFC message builders, including two security invariants asserted
  together: the password must **not** appear in the frame as plaintext (it is scrambled,
  as on the classic path) and must **still affect** the frame. Checking only the first
  would pass equally well if the password were dropped entirely, which would be the
  worse bug; checking only the second would pass if it travelled in clear.

- Tests for the client session's truncated-response guards — a short NI version, GW
  connect or GW done frame must be rejected rather than read past — and for the
  fixed-width client address field. `session.py` 85% → 89%.

- Tests for the server-session state machine, which was the lowest-covered module at
  60%: the post-registration frame builders, the NI framing guards on inbound gateway
  data (a frame whose declared length disagrees with what arrived must be rejected, not
  handed to the TLV walkers as if complete), and the registration-ACK handle extraction.
  `server_session.py` 60% → 90%.

- Tests for the pool's error and shutdown paths, which were entirely uncovered and are
  where a fault stays silent: a failed `open()` must return its reserved slot (otherwise
  the pool shrinks permanently and eventually deadlocks at `max_size`, reporting only a
  timeout long after the cause) and must wake any waiter; a connection released into a
  closed pool must be closed rather than returned to a dead idle set. `pool.py` 73% → 86%.
- Tests for the async server's accept loop: short and unknown frames must not stop it (a
  loop that exits on the first unexpected frame is trivially denial-of-serviced by one
  stray packet), and finished dispatch tasks must not accumulate.

- Tests for the server paths that had none: gateway service/port resolution, the
  dispatcher-name derivation, bounds safety in the inbound `0x5001` scanner, and the
  TID validation guards on inbound transactional frames. `server.py` coverage rose from
  55% to 62%; the coverage floor is raised to match.

- **Coverage is measured and gated.** CI now runs with `--cov` and a floor in
  `pyproject.toml`, so coverage cannot quietly fall — deleting tests or adding a large
  untested branch fails the build instead of passing silently. There was previously no
  measurement at all: 781 tests and no idea what they reached.
- Branch coverage is enabled, which is stricter than counting statements — the same
  suite reads 74% by statements and **72% by branches**. Almost all of that difference
  is error handling, reached only when something goes wrong, which is exactly where this
  project keeps finding bugs.

- **Per-connection call metrics (#22).** `Connection.metrics` and
  `AsyncConnection.metrics` expose a `ConnectionMetrics`: call count, failure count,
  total/mean/max latency, and wire bytes in and out. `as_dict()` returns a flat
  JSON-ready mapping for an exporter, and `metrics.last` holds a `CallStats` for the
  most recent call. Failures are counted **and timed** — a view that measures only
  successes hides the case where a system starts failing slowly, which is the trend
  worth alerting on.
- Latency is stored as a total plus a count rather than a list of samples. Keeping
  every sample would be a slow memory leak on a pooled connection that lives for weeks,
  and mean plus max is what a dashboard plots.
- `Transport` and `AsyncTransport` count cumulative wire bytes, including the 4-byte NI
  length prefix, so the figures match a packet capture rather than the payload the RFC
  layer sees.

- Python 3.14 is supported and tested. Added to the CI matrix and the package
  classifiers; the suite passes under `-W error` on 3.14, including with random test
  ordering.
- Connections may be opened without credentials. Passing neither `user` nor `passwd`
  (and no `snc_lib`) omits the user and password records from the logon frame rather
  than sending empty ones — an empty password is still a password attempt as far as
  the server is concerned, and repeated attempts against a real account name count
  towards lockout. Supplying exactly one of the two raises `ValueError`, since that is
  a missing setting rather than a request to connect anonymously. WebSocket RFC
  requires credentials and says so, because they travel on the HTTP upgrade.
- CPIC-layer failures are decoded. When a conversation is refused below the RFC layer
  the peer answers in EBCDIC rather than TLV; that used to surface as "the response is
  not a readable RFC message". It now reports the message, e.g.
  `the connection failed below the RFC layer: FREE 1 00024error during logon`.


- Tests for the wRFC (ngrfc V1) value encoders, which were almost entirely uncovered
  because the only tests reaching them were integration tests needing a live WebSocket
  endpoint — despite being pure byte-building. Covers the fixed-width contract for CHAR,
  INT and BCD (marker byte plus exactly the declared width, blank-padded and truncated),
  the BCD sign nibble, and refusal rather than wrapping when a value will not fit.

- **A crafted inbound frame could burn CPU quadratically on the RFC server.**
  `_extract_5001_params` advanced its scan position only when a parameter value was
  *found*, so a block of declarations with no matching values made every later name
  rescan the frame to the end. 800 declarations in a 269 KB frame cost **six seconds**
  of CPU, and this runs on every inbound frame a registered server receives — one small
  frame could saturate it. Now stops on the first failed search, which is also the
  correct answer rather than merely the fast one: a search that failed over a region
  fails identically for every later name, since it covers the same bytes. Same input:
  6.07s → 0.008s.

- **A program ID longer than 8 characters registered under a truncated name.** The NI
  init frame's program-ID field is 16 bytes, but the value was cut to 8 before padding —
  `SAPRFC_TEST` went out as `SAPRFC_T`. A gateway that cannot match the registered name
  to its SM59 destination simply never sends the server a call, and nothing anywhere
  reports a problem. Invisible in the capture it was written from, which used the
  seven-character ID `python3`: slicing at 8 changed nothing there, so a byte-exact
  golden test passed throughout.
- **A system number above 99 built a malformed connect frame.** `sapdp<NN>` is an
  eight-byte field, so `sysnr=100` produced `sapdp100` with no trailing space and grew
  the frame by a byte; it also computed gateway port 3400, which is not a gateway. The
  value is now validated where it is used and at `connect()`, before a socket is opened.


- `tests/test_fixed_width_fields.py`, covering the whole defect class rather than the
  individual instances. Four bugs of this exact shape were found in one session, from
  two mechanisms: assigning to a fixed `bytearray` slice, where a wrong length silently
  **resizes** the buffer instead of raising; and `.ljust(n)`, which sets a **minimum**
  width, not a fixed one. Both are invisible whenever the captured value happened to be
  the right length — which is why each survived a byte-exact golden test. The tests pin
  the language behaviour itself alongside the specific fields, and an AST scan of every
  fixed-width slice assignment in `src/` now backs the review.

- **A malformed `local_ip` changed the length of the first frame of every connection.**
  The NI version request carries the client address in a fixed 4-byte field. The
  existing guard could not fire for a value with the wrong number of octets —
  `bytes(...)` succeeds on `"1.2.3"` — and assigning three bytes to a four-byte slice
  *shrinks* the `bytearray`, producing a 63-byte request instead of 64 (65 for a
  five-octet value). Now built through a helper that always returns exactly four bytes,
  falling back to loopback for anything unusable, since the field is informational and
  should not stop a connection.

- **An over-long gateway host corrupted the post-registration frame, silently.**
  `ServerSession.build_post_reg_a` writes a caller-supplied host into a fixed 224-byte
  frame with no bound. Between 129 and 144 characters the padding slice went empty and
  the host overran the trailing zero region, leaving a 224-byte frame with wrong
  content; past that, assigning to a `bytearray` slice **grows** it rather than raising,
  so a 200-character host produced a 280-byte frame — a length the gateway cannot parse.
  The field is now bounded at its actual width (128 bytes) and a non-ASCII host is
  refused with a message that says why, rather than a bare `UnicodeEncodeError`.

- **The async RFC server leaked one `asyncio.Task` per call served.** `_handle_client`
  appended every dispatch task to a list and never removed it, so a connection handling
  a million calls retained a million finished tasks. Nothing failed visibly — it is a
  leak proportional to work done, the kind that only appears after long uptime. Now a
  set with a done-callback, which also keeps the strong reference asyncio requires:
  the loop holds only a weak reference to a running task, so without one a dispatch can
  be garbage-collected mid-flight.

- **The gateway service name could resolve to the wrong port, silently.** `_gwserv_port`
  answered `sapgwfoo`, a bare `sapgw`, and anything else it could not parse with **3300**,
  computed `sapgw999` as **4299** and `sapgw-5` as **3295** — ports that are not gateways
  at all. A server that registers against the wrong gateway reports no error; it simply
  never receives the calls it is waiting for, which looks like the caller's problem. Each
  unreadable form now raises, and the instance is range-checked against the documented
  `sapgw<NN>` = `33<NN>`, 3300–3399.
- `_dispatcher_svc_8` mishandled the SNC gateway. It computed the instance as
  `port - 3300` unconditionally, so the documented SNC gateway port 4800 became instance
  1500 and produced `sapdp150` — a truncated name for a dispatcher that does not exist.
  Both documented ranges (`33<NN>` and `48<NN>`) now map correctly, and a port in neither
  raises instead of guessing.

- Corrected the recorded meaning of TLV tag `0x0667`. `docs/protocol/framing.md` gave it
  as "server call duration, float64 LE, microseconds" at **capture** tier, but a capture
  shows bytes (`138.0`), not what they count. The two golden fixtures disagree with each
  other — one reads it as microseconds, the other as `[ASSUMED]` "timeout in seconds" —
  and three readings fit both observed values: microseconds, milliseconds, or not a
  duration at all. The tag is now labelled `[ASSUMED]` with what would settle it. The
  new metrics deliberately time calls with a local clock instead: a latency number
  quietly wrong by three orders of magnitude is worse than no latency number.

- **SAProuter hop passwords (`/P/`) are implemented.** A route entry is three
  NUL-terminated fields — host, service, password — and an entry without a password
  still ends with the empty password's NUL. Confirmed by capturing `niping` sending a
  password-protected route; `build_ni_route` now reproduces that frame and the
  unprotected one byte for byte. `/P/` was previously parsed and then discarded.
- **The route-entry layout was wrong, and correct only by coincidence.** The service
  was padded into a fixed 6-byte NUL-filled field, which for a four-character port is
  byte-identical to the real form (`"3299" + NUL + NUL` equals `"3299\0"` followed by
  the empty password's `"\0"`). Every numeric port therefore produced a valid frame and
  the mistake stayed invisible — including to a byte-exact golden test. It would have
  surfaced the moment anyone used a service *name*: `sapgw00` is seven characters,
  truncated to `sapgw0`, malforming the frame.

- **`connect(saprouter=...)` could not work, and now does.** A SAProuter answers an
  accepted `NI_ROUTE` with `NI_PONG\0` before it starts forwarding. That frame was
  never read, so it sat at the head of the stream and the handshake's first read
  returned it instead of the NI version response — putting every subsequent frame one
  position out of step. Confirmed against a live SAProuter 40.4, where the full
  handshake now completes through the route.
- A refused route reports the router's own message. `NI_RTERR` carries a NUL-separated
  `*ERR*` record — the same shape the gateway uses — naming the source address, target
  and port, as in `saprouter: route permission denied (203.0.113.42 to 10.99.99.99,
  3300)`. That is reported verbatim instead of a generic explanation, because it is
  what someone debugging a denied route needs.
- An unexpected answer to `NI_ROUTE` now stops the connection rather than being fed to
  the handshake as if it were data.

- **A SAProuter refusal is now reported instead of being misparsed.** After sending
  `NI_ROUTE` the router's answer was never inspected, so an `NI_RTERR` — the router
  declining to carry the route, whether from its permission table, a bad hop password
  or an unreachable target — reached the session as though it were the frame the
  handshake was waiting for. The rejection then surfaced several steps later as a
  confusing protocol error. NI control messages are the NI layer's business, so the
  check lives in the transport and covers every inbound frame on both the sync and
  async paths.
- **A route password is refused rather than silently dropped.** `/P/` was parsed into
  `RouteHop.password` and then never transmitted, so a password-protected route was
  sent without its password and the router simply refused it — leaving the caller a
  rejection they had no way to connect to the password they supplied. Where the
  password sits in the `NI_ROUTE` frame has never been captured, so `build_ni_route`
  now raises `NotImplementedError` naming the gap.
- Removed a stale `[ASSUMED]` label on the `NI_ROUTE` payload layout. It predated the
  2026-06-27 capture and contradicted `build_ni_route`'s own docstring and its
  byte-exact golden fixture.

- **The SAPMS binary protocol works.** Captured from SAP GUI performing a group logon,
  then reproduced against the live message server by this library, which answered
  `errorno 0` and returned the real server list. `MessageServerClient.resolve_full`
  now runs the actual exchange — attach (operation `0x08`), request (operation `0x01`,
  selector `0x1d`), detach (`0x04`) — and parses the reply. Golden fixtures for all
  five frames are in `tests/golden/router/`.
- There are **two server-list opcodes with different payload formats**, both genuine:
  `0x1e` (version 1) carries newline-separated `KEY=VALUE` text such as
  `ASNAME=…|HOSTNAME=…|PORT=3200|SAPSRV=…|SNC=…`, while `0x05` (version 4) carries a
  binary fixed-width entry table. The header is identical in both. `parse_ms_list_reply`
  handles the text form and `parse_sapms_server_list` the binary one, dispatched on the
  opcode rather than assumed — and meeting the other form names the parser that handles
  it. The binary parser was very nearly deleted as dead code on the strength of one
  capture that happened to use the other opcode.
- `PORT` in that reply is the **dispatcher** port (`32<NN>`), not the gateway — the
  captured record reads `PORT=3200` for a server whose gateway is 3300 — so the system
  number derives from the dispatcher formula and the caller adds 3300 (or 4800 for SNC).


- `CLAUDE.md` gains **"Nothing ships unvalidated — including defaults"**. The evidence
  tiers governed wire values; this governs commits, and names the things that do not
  look like protocol facts but are: default values, fallback paths, and anything
  learned from reverse engineering. RE establishes what to *test*; the wire establishes
  what is true.

- **Load-balanced logon could not work, and failed silently.** `connect(mshost=...)`
  derived the message-server port as a hardcoded 3600 — the function took a `sysid`
  argument and ignored it, while its docstring claimed "3600 + sysnr". Both are wrong:
  the port is `36<nn>` where `nn` is the **message server's own instance number**, which
  is not the application server's system number and cannot be inferred from it. On A4H
  the app server is sysnr 00 while the message server is instance 01, so it listens on
  3601 and **3600 refuses connections outright**. Added `msserv`, accepting a port or a
  service name resolved through `/etc/services` as the SAP tools do; an unknown service
  name raises rather than defaulting, since defaulting means silently connecting
  somewhere else.
- Group logon now resolves over the message server's **HTTP interface**, which is
  line-oriented, documented, and confirmed against a live server (golden fixtures in
  `tests/golden/router/`). The binary `**MESSAGE**` protocol in `router.py` carries most
  of this project's `[ASSUMED]` labels and, tested live on 2026-08-31, does not work at
  all: the server accepts the connection on 3601 and then answers nothing — no
  acknowledgement, no list, no error. Letting an unverified path choose which
  application server a caller talks to is not a failure the caller can see, so it is no
  longer the default. `ms_use_http=False` still selects it for anyone working on it, and
  `docs/protocol/message_server.md` records what a capture would need to close the gap.

- **Connections no longer wait forever.** `connect_tcp` was called with `timeout=None`
  by default, so a wedged SAP work process blocked the caller indefinitely with no
  recovery. `connect_timeout` now defaults to 10 seconds.
- **Connect and read timeouts are separate settings.** `socket.create_connection` leaves
  its connect timeout on the socket, where it silently becomes the per-read timeout — so
  being strict about connecting (`timeout=5`) also aborted any RFC call running longer
  than five seconds. `connect()` and `connect_async()` now take `connect_timeout`, and
  `connect()` also takes `read_timeout` (default `None`: RFC puts no bound on how long a
  call may legitimately take). The single `timeout` argument still works and still
  applies to both.
- **TCP keepalive is enabled on every connection.** A stateful firewall or NAT between
  client and SAP silently drops an idle mapping and tells neither end; without keepalive
  the next read blocked until the OS default gave up, two hours on Linux. Probing now
  starts after 60s idle and gives up after 5 probes at 10s, detecting a dead path in
  about 110 seconds. The pool's health check could never cover this: it runs at acquire
  time, and this is a connection that was healthy when it was lent out.
- **A pool now shares one metadata cache.** Each connection built its own, so a pool of N
  connections calling M function modules paid N×M `RFC_GET_FUNCTION_INTERFACE`
  round-trips to learn the same M answers — 1000 avoidable calls for a 20-connection pool
  and 50 function modules. A descriptor describes the system, not the socket it arrived
  on. `MetadataCache` is now thread-safe, and `connect()`/`connect_async()` accept
  `metadata_cache` so callers can share one explicitly. The lock is deliberately not held
  across the fetch: that would serialise every first call in the pool behind one
  connection, a worse trade than a rare duplicate fetch.

- `_LoopThread.close()` stopped the background event loop but never closed it, so every
  synchronous classic connection leaked a loop and the file descriptors behind its
  selector until garbage collection. Python 3.14 surfaces this as a `ResourceWarning`;
  the cost was real on every version and accumulated in long-running processes.
- `asyncio.iscoroutinefunction` is deprecated in 3.14 and removed in 3.16; the server
  dispatch path now uses `inspect.iscoroutinefunction`.
- Two test helpers leaked sockets, which made the suite unrunnable with `-W error` and
  attributed the collection to whichever unrelated test was running at the time.
- Multi-row XML-encoded tables are confirmed working and no longer rest on an
  assumption. A ten-row read arrives as ten `<item>` elements split across fragments
  that do not align to item boundaries, which is why they are joined before parsing.
  Cross-checked against the binary path: the identical query without
  `USE_ET_DATA_4_RETURN` returns the same rows field for field.
- Documented that the XML form does not blank-pad fields to their DDIC width, unlike
  the binary encoding — a caller splitting the delimited row gets trimmed values on
  one path and padded values on the other.
- ABAP exceptions from a 7.52 system are now reported with their key and message text.
  That release carries the exception key in `0x0403` and the message in `0x0402`, tags
  that appear in no kernel 793 capture, so both were ignored: an error that says
  `Logon data incomplete.` on the wire reached the caller as
  `AbapApplicationError(key=None, message=None)`. Both spellings are now read, and the
  kernel 793 tags keep priority. Message class, type and number were already correct.
- Exception text is decoded at the width the value actually has. Kernel 793 sends these
  fields as UTF-16LE, the 7.52 system sends them single-byte, and the two are not
  separable by inspecting for high bytes — ASCII in UTF-16LE has none either, and
  decoding it single-byte turns `Logon data incomplete.` into `L o g o n`. The
  interleaved-NUL pattern is what distinguishes them.
- Descriptor caching no longer keys on an empty system ID. A 7.52 logon response carries
  no `0x0450`/`0x0452`/`0x0453` at all, leaving `sys_id` empty; a process holding
  connections to two such systems filed both under `""` and could be served the other
  system's parameter list for a same-named function module — silently, since a
  `FunctionDesc` records no system of origin. An unidentified system now falls back to a
  key unique to the connection, so repeat calls still skip the round-trip and nothing is
  shared across systems. A SID is deliberately *not* reconstructed from the `0x0008`
  instance name; that shape is a naming convention, not a protocol guarantee.
- An empty response frame is no longer reported as a malformed one. A header-only refusal
  (observed on 7.52, where kernel 793 sends an EBCDIC CPIC error instead) has no body to
  be malformed, and saying so pointed at the parser rather than at the server.
- Removed a duplicate, unreachable copy of the system-failure classifier in
  `parse_invoke_response`. `raise_for_rfc_error` runs first and already handles a
  non-zero return code; the second copy could only drift out of step with the one that
  actually runs, and had already begun to.
- Pinned `asyncio_default_fixture_loop_scope` so a `pytest-asyncio` upgrade cannot change
  fixture loop scoping under the suite. Unset, it also aborted any run under `-W error`.
- **bgRFC: a unit that did not run is no longer committed as though it had.** Several
  separate faults produced the same outcome — the server confirmed the LUW and the
  caller believed its work was done:
    - `call_error` was reassigned on every iteration, so a unit whose first call raised
      and whose second succeeded ended the loop with no error and was committed. Whether
      a failure survived depended on nothing but call ordering. Execution now stops at
      the first error, which a unit's all-or-nothing semantics require anyway: the
      caller re-ships the whole unit, so anything run after the failure would run twice.
    - An empty buffered call, one whose name could not be decoded, and one whose name
      was blank each returned "no error" and counted as executed.
    - A frame declaring more calls than it carried skipped the gap and committed a
      partial LUW as a complete one.
    - An unreadable `BGRFC_CALL_COUNT` was treated as zero calls, so the unit committed
      having executed nothing at all.
- bgRFC buffered-call names are found correctly. The scan for the UTF-16LE NUL
  terminator used `bytes.find(b"\x00\x00")`, which matches the low NUL of the final
  character plus the first NUL of the terminator — an odd offset for every ASCII name.
  That was then rejected as unaligned and the entire payload taken as the name, so any
  call carrying parameters resolved to a garbage function name. The terminator is a
  code unit and is now sought on even offsets.
- A bgRFC unit-state lookup that raises no longer answers `NOT_FOUND`. `NOT_FOUND` means
  "never seen", and the caller responds to it by shipping the unit again — so a failing
  lookup against an already-committed unit re-ran the LUW. A failed lookup is now
  reported as a failure.
- bgRFC user callbacks (`on_commit_unit`, `on_rollback_unit`, `on_confirm_unit`) are
  still isolated so a faulty callback cannot take down the server, but they are now
  logged with a traceback instead of discarded. A rollback handler that throws leaves
  the caller's own state half-undone, which is precisely what nobody found out about.
- The unimplemented bgRFC parameter encoding (OG-06-02) says so. A handler was invoked
  with an empty request dict while the call's payload was dropped; that now logs a
  warning naming the function and the number of bytes discarded.
- `AsyncConnectionPool` reports the connections it discarded. `PoolTimeoutError` was
  constructed with `discarded=0` unconditionally, turning the one field that separates
  "the pool is busy" from "the pool is churning dead connections" into a constant.
- The pool logs failed health checks and close errors at DEBUG rather than discarding
  them silently, so a pool binning every connection it checks no longer looks merely slow.
- The SQLite stores close their connection when the open is refused. `__init__` opens
  the database before validating its schema, so a rejected open left the half-built
  object unreachable with a live handle, finalised at an arbitrary later point — the
  resulting `ResourceWarning` lands on whichever unrelated test or code path is running
  then.
- The SQLite stores refuse a database written by a newer `saprfclib` instead of reading
  and writing it through the older schema they know — on a store whose purpose is
  surviving a crash intact. They also stamp `PRAGMA user_version` from `_SCHEMA_VERSION`
  rather than a repeated literal `1`; the two were independent, so bumping the constant
  would have created a new schema and recorded it as the old version.
- The server logs, at DEBUG, an output parameter its handler did not supply. Skipping it
  is correct — outputs are optional — but the client simply saw the key missing.
- `examples/09_bapi_user_create.py` no longer reports a failed commit as success. The
  check inspected `RETURN` only as a structure, so on a system whose
  `BAPI_TRANSACTION_COMMIT` answers with a table, an error row fell through it and the
  script printed that a user had been created when it had not. Both shapes are handled,
  and a shape it does not recognise raises rather than being read as success.

- DECFLOAT16 parameters no longer disappear from a function interface.
  `RFC_GET_FUNCTION_INTERFACE` reports them with `EXID = 'a'`, which was absent from
  the EXID table, so every such row failed to parse and was dropped — a function
  module with seven DECFLOAT16 parameters came back describing only its three
  DECFLOAT34 ones, and the call then went out missing seven arguments instead of
  failing. Confirmed by live capture on A4H (kernel 793). The previously mapped `v`
  has never been observed and is now labelled `[ASSUMED]`. The wire encoding itself
  is still unconfirmed, so `encode`/`decode` continue to raise: the failure moves
  from "parameters silently missing" to "this type is not implemented".

- **DECFLOAT16 and DECFLOAT34 are implemented (#13).** The wire form is IEEE 754-2008
  densely packed decimal, **little-endian** — settled by live capture from A4H
  (kernel 793) of a purpose-built remote-enabled function module returning nine values
  of known decimal magnitude at both widths. All nine decode correctly and re-encode
  byte-for-byte; `tests/golden/serialization/decfloat_response.bin` is the fixture and
  every expectation in `tests/test_decfloat.py` is driven from it. `encode`/`decode` no
  longer raise for these types, and values are `decimal.Decimal` throughout.
- The documented byte order for DECFLOAT was wrong. `docs/protocol/serialization.md`
  recorded big-endian as "the neutral network byte order", taken from SDK header
  commentary rather than the wire; the capture disproves it. This mattered more than a
  normal byte-order error: read big-endian, `42.0` decodes to `4.00000000801022E-128` —
  a well-formed number rather than an error, so a wrong assumption here would have
  returned a different value silently, in the one type that exists to carry money
  exactly.
- DECFLOAT encoding refuses rather than rounds. More significant digits than the width
  holds, or an out-of-range exponent, raises `ValueError`; truncating to fit is the
  corruption this type exists to prevent.

### Fixed

- The wRFC direct-logon path no longer provokes an ABAP short dump on every connection
  attempt. It parsed the LOGON reply, missed the embedded failure the same way the
  bootstrap path did, and went on to send an invoke into a dead session — which is what
  made the work process dump. It then caught the resulting WebSocket close and fell back
  to classic TCP, so the caller saw the right outcome while the server collected an ST22
  entry each time. Reading the failure first skips the doomed frame.

- `partner_rel` and `kernel_rel` were mojibake on the wRFC path. Every other string tag
  in a wRFC logon reply is decoded UTF-16LE; those two used ASCII, which does not fail
  on UTF-16 input — it returns the NULs interleaved, so `kernel_rel` read
  `'7\x009\x003'` instead of `'793'`. A wrong charset that raises is a bug you find;
  one that returns a plausible-looking string is one you ship. Found by an assertion in
  a test written for something else.

- The wRFC LOGON reply was being read as a success when it carries the failure. Its auth
  tags (`0x0450`–`0x0453`) are filled in whether or not the function call embedded in the
  LOGON ran, so a reply that authenticates and then reports
  `CALL_FUNCTION_RECEIVE_ERROR` looked, to a reader checking only for a sys_id, exactly
  like a clean logon. The library declared the session ready, sent an invoke into it, and
  the work process took a short dump — surfacing as a WebSocket close with
  `RABAX_STATE:Error when receiving data for an RFC.` `_ws_logon_failure` now inspects the
  reply and raises the real exception, with the message class, type and number the server
  sent (`00`/`X`/`341`).
- The `163` in issue #14 is now read from the wire instead of hardcoded. It comes from the
  `0x0418` ABAP call-stack breadcrumb — `;W=SAPLSYSU,E=163,H=3,N=3;S=RFCPING,...` — which
  nothing was parsing. Two sites raised the constant `"163: Error when receiving data for
  an RFC."` instead, and a third used `163` as the fallback for when the server reported
  no return code at all. A hardcoded value that happens to be correct is still a defect:
  it reports 163 for every failure, including the ones that are not 163. Fixture
  `wrfc_logon_receive_error.bin`.
- Disabling wRFC TLS verification now writes a log record as well as raising a warning.
  The two channels fail differently: a warning is shown once per call site and vanishes
  under `python -W ignore` or a broad `filterwarnings()`, both of which a long-running
  service is likely to have set for unrelated reasons. The log record survives that, so
  the process where it matters most still leaves a trace that its RFC traffic was
  unauthenticated. The defaults themselves were already correct — `connect`,
  `connect_ws` and `_make_ssl_context` all verify unless told otherwise — and are now
  asserted rather than assumed, along with the resulting context actually being
  `CERT_REQUIRED` with hostname checking and a TLS 1.2 floor.

- Message variables V2–V4 are confirmed at `0x0412`–`0x0414`, following V1 at `0x0411`.
  Previously inferred from `0x0411` alone, because no capture carried more than one
  variable. A purpose-built RFM raising `MESSAGE e398(00)` with four **distinct** values
  put each in its own tag — four copies of one string would have parsed identically with
  the tags in any order.
- The free-text tag `0x040B` is removed. It had never appeared in any capture and was
  nonetheless tried *first* when resolving an exception's message, ahead of `0x0402`
  which is captured and confirmed on kernel 752. The same probe aimed at it directly: a
  reply carrying a genuine four-variable message is exactly what would populate a
  free-text tag, and it is absent. One untested guess outranking one confirmed fact is
  the wrong way round.
- `AbapApplicationError`'s diagnostic string now carries the message class, number and
  variables when the server sends no assembled text. Kernel 793 sends none for a classic
  exception — `0x0402` is absent too, and the sentence is the client's to build from
  `T100`, which this library does not do. The error reported a bare `FOUR_VARIABLES`
  while holding `ALPHA1`, `BRAVO2`, `CHARLIE3` and `DELTA4` unread on the object. On this
  kernel that was the common case, not an edge case. A server-supplied message still
  wins, so the 752 shape is unchanged.

- The multi-frame continuation markers are settled by a 22-frame capture. Bytes 17–20
  (BE int32) read `-1` on a continuing frame and `500` on the last; bytes 60–63 (BE
  uint32) read `0` and `1`. All twenty-one continuing frames of a 591337-byte reply
  agreed. A two-frame capture could not have shown this — with two frames "continues
  the response" and "does not end the stream" are the same statement.
  They remain **not** the reassembly condition, which has not changed: both read the
  continuing value on two complete terminal replies (a refused logon, an incomplete
  signon), so a loop keyed on them would wait forever on a failed logon. The `0xFFFF`
  terminator still drives reassembly. The marker is now used in the one direction it is
  safe in — a frame that reports itself final while the stream is still short is
  refused, because reading on would consume the next call's reply.
- Recorded that the gateway chunks at exactly 28000 payload bytes per frame, which is
  why a `DD03L` read crosses into several frames at around 2000 rows.

- A connection whose negotiated codepage is not the `4103` Unicode wire mode is now
  refused at handshake, naming the codepage it got and the one it needs. Non-Unicode
  systems are out of scope — SAP ended support for them with NetWeaver 7.5 — but that
  alone would not justify a hard refusal. The reason it does is that `unicode_mode` is
  *derived* as "the wire is UTF-16LE" and *spent* by the codec as a byte-order
  selector: `_uc_encoding` returns `utf-16-be` whenever it is false. On a genuinely
  non-Unicode connection that does not fail — it decodes single-byte text as UTF-16BE
  and returns mojibake in every character field, on a connection that looks healthy
  throughout. The refusal is scoped to live connections, so offline descriptors built
  without a negotiated codepage keep working.

- Two stale claims removed. `router.py` said the binary message-server protocol was
  unconfirmed and that the server "accepts the connection and then answers nothing" —
  written before the operation byte at 0x43 was corrected to `0x08`, and contradicted
  by four live-reply fixtures in the same tree. `connection.py`'s `connect()` docstring
  said the SAProuter and message-server wire bytes were unverified, after both had been
  verified byte-exact. A stale uncertainty label is worse than none: it reads as current
  fact and steers a reader away from a path that works.
- Uncertainty labels audited: 14 sites down to 9, all nine now real open questions with
  a stated way to settle them. Three of the removed were never assumptions at all —
  comments that mentioned the label to say it had been resolved, or that there was none
  here. The token has to stay searchable, and meta-mentions bury the real ones.
- The server-list entry layout is described from what the capture shows rather than
  from a guess. Bytes 80–124 hold a space-padded **service name** (`tick-port` on the
  one entry with a real port, `-` on the two placeholders), not the "secondary name /
  padding" recorded before. Byte 147 reads `0x01` on the real application server and
  `0x05` on the placeholders — recorded as a correlation from three entries in one
  capture, which is not an enumeration.

- Responses larger than one gateway frame are now reassembled instead of failing.
  `RFC_READ_TABLE` on `DD03L` past ~2000 rows returned a 28080-byte frame cut inside a
  250-byte `0x0305` record plus a 25593-byte continuation, and `Connection.call` read
  only the first. The bodies concatenate directly — no trailer, no preamble, no
  re-framing. Reassembly is driven by the stream's own `0xFFFF` terminator and
  deliberately **not** by either header field that looks like a "more follows" marker:
  bytes 17–20 and 60–63 are the same signal, and both also fire on complete terminal
  replies (a refused logon, an incomplete signon), so a loop trusting either would hang
  on a failed logon waiting for a frame that never comes. Fixtures
  `multiframe_read_table_part1.bin` / `_part2.bin`.
- Bytes 56–59 of the GW header are the frame's own payload length (BE uint32), exact on
  all 16 frames checked — the 2 above plus 9 independently captured golden fixtures.
  The previous mapping of 52–63 as an RFC library name string is disproven; the region
  is three BE uint32.

- Tag 0x0667 is settled: it is the server-side duration of the answered call, in
  microseconds, per call and not cumulative. The two golden fixtures had contradicted
  each other (one read it as microseconds, the other as an `[ASSUMED]` timeout in
  seconds) and neither could be right from a capture alone, which shows `138.0`
  without saying what 138.0 counts. A first probe varied rows read, saw the value move
  400x, and concluded "it tracks the work, so it is a duration" — which does not
  follow, because rows read moves server time and response size together and a byte
  counter fit the numbers equally well. `RFC_PING_AND_WAIT` separates them: it sleeps a
  known interval and returns a constant-size reply. Across 0/1/3-second sleeps the
  response held at 236 bytes while the value tracked the sleep to 0.1% read as
  microseconds, each reading bracketed by the sleep below it and the wall clock above,
  and the third call read its own duration rather than a running total. The `[ASSUMED]`
  labels are removed and the timeout reading is recorded as disproven.

- A connection whose reply could not be read to its end is now retired instead of
  returned to the pool. Previously the session went back to `READY` with the unread
  remainder still queued on the socket, so the *next* call read the previous reply's
  leftovers and returned a result belonging to different arguments — a silent
  mismatch set up by a failure that had already been reported. `BROKEN` is terminal
  (there is no record boundary to resynchronise to), every later operation refuses
  and names the original fault, and the pool discards such a connection without
  probing a stream it already knows is unreadable. ABAP application errors and
  system failures are excluded: those frames parsed correctly, so the connection
  stays usable rather than forcing a reconnect on every short dump.


- **An over-long function name built a malformed wRFC frame.** The call-name fields pad
  to a fixed width with `=` and append `FT`. An over-long name does not truncate — the
  pad count goes negative and `"=" * -1` is the empty string — so the field came out
  *too long*: a 31-character name produced a 33-character call-begin field where the
  format requires 32, with nothing raising. ABAP caps function module names at 30, so
  such a name is invalid regardless, but building a malformed frame is the wrong way to
  report that.

### Corrected

Three claims committed earlier today were wrong, each in a way that read as a finding:

- **"The byte at `0x43` must be 3."** It is the *operation* byte and 3 is not one of
  its values. That came from a sweep of 0, 1, 2 and 4 that never tried 8 — the value a
  real client sends — and every candidate in it was paired with a `msgtype` the server
  would not accept regardless, so the sweep measured nothing at all.
- **"Return code −20 means the server's ACL refused the attach."** No ACL is configured
  on the test system. −20 was the server rejecting an invalid operation byte.
  Attributing it to `ms/acl_info` was a guess phrased as a diagnosis.
- **The original `msg_type=0x02` / `direction=0x08` at `0x42`/`0x43` were correct** and
  were replaced with a wrong constant taken from a legacy code path. The real defects
  were the frame length (114 against the correct 110 — enough on its own for the server
  to close the connection without replying) and the name-field layout.

- Message-server and gateway ports are now sourced from SAP's *TCP/IP Ports of All SAP
  Products*, not from observation alone. The documentation corrected an incomplete
  conclusion: the `36<NN>` message-server formula applies **only** to systems installed
  before SAP NetWeaver 7.0 with a central instance. On an SCS/ASCS layout — every modern
  install — the port is `rdisp/msserv`, anywhere in 0–65535, with a documented default
  of **9310**. There is no formula to apply, which is a stronger reason for having no
  default than the one previously recorded. Each plausible constant is wrong for a
  different layout: 3600 for a legacy central instance, 9310 for a default SCS, 3601 on
  the system used for testing.
- The gateway derivation `(4800 if snc else 3300) + sysnr` is confirmed twice over:
  documented as `sapgw<NN>` = `33<NN>` and `sapgw<NN>s` = `48<NN>`, and independently
  reported as `RFC 3300` / `RFCS 4800` by the message server's own service list. Note
  `<NN>` there is the application server's instance number, unlike the message server's.
- Reading `sapms<SID>` from `/etc/services` is confirmed as the intended client-side
  mechanism rather than a convenience: the same table states "You can reassign service
  names to an arbitrary value after installation in /etc/services".
- The message-server HTTP interface is documented as `81<NN>` and **"Not active by
  default"**, which is why its absence is reported as a configuration fact rather than
  an error.

- **The binary message-server frame layout is now confirmed, and it was wrong.**
  Validated against a live A4H message server by sending candidate frames and
  recording which drew a reply, which drew a specific error, and which were dropped.
  The attach frame is **110 bytes**, not the 114 the builder produced — the server
  closes the connection on the old frame without replying at all. `0x0e` is the start
  of a 40-byte `toname`, not a one-byte "sender type", and `0x44` holds the 40-byte
  `fromname`, not a 10-byte "opcode name". Both fields are space-padded, which is why
  the mistake survived beside a partial capture: the bytes looked plausible.
- Two constants are now evidenced rather than assumed: version `4` at `0x0c` (sending
  5 is answered with −12 *"invalid client version"*, which is what proves the field's
  meaning) and the byte at `0x43`, which must be `3` — 0, 1, 2 and 4 each get the
  connection dropped.
- Message-server return codes are decoded, from a **signed** byte at `0x0d`. Read
  unsigned, `0xec` is 236 rather than −20, turning *"access denied"* into a number.
- `MessageServerClient.resolve` no longer runs an invented protocol. It sent a 2-byte
  length-prefixed group name — a shape created to satisfy `MockTransport` and
  uninterpretable by any message server. Its test passed because the stub and the test
  agreed on a protocol that does not exist. It now delegates to the real SAPMS
  exchange, and reports the server's own return code instead of waiting.
- Both message-server builders carried their own NI length prefix while handing the
  result to a transport seam that adds one, and read the reply magic at offset 4 of a
  payload whose prefix had already been stripped. The two errors cancelled out under
  `MockTransport` and could not have worked on a socket.
- **No numeric default for the message-server port.** The previous commit replaced a
  hardcoded 3600 with 3601, which is the same mistake with a different number: 3600 is
  right for a single-instance system and 3601 for an ASCS split, and nothing observable
  from the client distinguishes them. The instance number now comes from the
  `sapms<SID>` entry in `/etc/services`, and when that is absent the caller is asked for
  `msserv` rather than sent somewhere plausible.

### Documentation

- Corrected the worked DECFLOAT16 example in `docs/protocol/serialization.md`. It read
  `22 38 00 00 00 00 04 20` for 42.0; under a standard DPD reading those bytes are
  `1020` — the exponent field said 0 rather than −1, and the declet `0x420` spells the
  digits 2‑2‑0 rather than 4‑2‑0. The example was labelled `[ASSUMED]` and no code
  depends on it, but a wrong worked example is what someone implementing the codec
  would check their work against. Also records that twelve is `…00 12` under DPD and
  `…00 0c` under BID, which makes a single captured value decisive between the two.
- Recorded what the 2026-06-26 DECFLOAT probe actually established: that three *guessed*
  function-module names do not exist, which is not the same as no such function module
  existing. Notes the dictionary tables (`DD04L`, `DD03L`, `FUPARAREF`, `TFDIR`) that
  answer the question directly.

- `CONTRIBUTING.md` gains a **Branch Model** section: never squash-merge `development`
  into `main`. A squash writes a commit with no ancestry link to what it flattened, so
  the next release PR re-proposes those changes and conflicts against work `main`
  already contains — a loop that recurs every release and compounds. Documents both
  remedies (merge commits for release PRs, or resetting `development` after a squash)
  and the preconditions for each.
- `docs/protocol/framing.md` now tabulates the two remaining `[ASSUMED]` exception tags
  (`0x0412`–`0x0414` for message variables V2–V4, and `0x040B`) with what would confirm
  each. `0x040B` has never been observed and is now known to be redundant with the
  confirmed `0x0402`; it is kept only because removing an untested fallback is no
  better evidenced than keeping it.


## [0.1.2] - 2026-08-28

### Added

- `IncompleteDescriptorError` in the public exception hierarchy (see Fixed, #28).
- `connect(strict_params=...)` and `connect_async(strict_params=...)` control what
  `call()` does with a keyword argument the function interface does not declare.
  The default, `False`, drops it and logs a warning so code ported from `pyrfc` that
  passes a superset of kwargs keeps working; `True` raises `ValueError`. Note that
  both `pyrfc` and the SAP NW RFC SDK raise in this situation — the lenient default is
  a deliberate convenience, and a dropped argument changes what the call does (#24).

### Fixed

- Metadata retrieval no longer treats an ABAP exception as an empty descriptor. A
  function module that is not remote-enabled answers `RFC_GET_FUNCTION_INTERFACE`
  with a normal exception (`FL`/`046`/`FU_NOT_FOUND`), and because an exception reply
  carries no `0x0420` the return-code check never fired — so the descriptor came back
  empty and every subsequent call rejected the caller's arguments as unknown. All four
  metadata bootstraps now classify errors through one shared path (#25).
- The exception tag mapping was wrong. `0x0402`–`0x0408` came from documentation and
  matches no capture; three live exception replies agree on `0x0415` message class,
  `0x0416` type, `0x0417` number and `0x0411` first variable. `AbapApplicationError`
  now carries the full message coordinates instead of only the key.
- A SAP gateway error record is recognised and reported as one. The gateway answers a
  frame it will not process with NUL-separated text rather than TLV; reading that as
  TLV produced `malformed TLV: tag 0x2a45 length 21074`, which says nothing about the
  conversation having been torn down. Any response that is not a readable RFC message
  now raises `CommunicationError` naming what actually arrived (#28).
- New `IncompleteDescriptorError`, raised when a STRUCTURE or TABLE parameter has no
  resolved layout. Distinct from the ABAP errors so a caller can fall back to another
  backend on a metadata gap; subclasses `ValueError` as well, so existing handlers are
  unaffected (#28).
- Tables returned as plain-text XML under `0x3c02`/`0x3c05` are decoded instead of
  being dropped from the result. `RFC_READ_TABLE` uses this for `ET_DATA` when called
  with `USE_ET_DATA_4_RETURN='X'` (#29). SAP's binary BASXML remains unimplemented
  (#18) and is now refused explicitly rather than mis-parsed as text.
- The invoke-frame footer packed the TLV body length as a 16-bit integer, so any
  request body over 64 KB raised `struct.error` — a real ABAP program submitted
  through `/SAPDS/RFC_ABAP_INSTALL_RUN` is enough to hit it. The field is 32-bit;
  verified against all nine request fixtures, whose footers are unchanged (#27).

## [0.1.1] - 2026-08-26

Bug-fix release. Every fix below is verified against a live SAP S/4HANA system
(kernel 793, release 758) unless noted otherwise.

### Added

- `connect()` and `connect_async()` accept `lang`, the logon language. Takes either the
  one-character SAP code (`"E"`) or the two-character ISO code (`"EN"`), matching the `LANG`
  option of the SAP NetWeaver RFC SDK. The logon frame carries one character on TLV tags
  0x0011 and 0x0115 either way; an ISO code is converted first (#8).
- `saprfclib.language_iso_to_sap()` and `saprfclib.language_sap_to_iso()` convert between the
  two forms, matching the helper names `pyrfc` exposes. Unlike the C SDK's forward conversion,
  an unrecognised code raises `ValueError` instead of returning an undefined character.

### Fixed

- **TABLES parameters are no longer mistyped as structures.** `RFC_GET_FUNCTION_INTERFACE`
  declares a TABLES param with the `EXID` of its row structure, so typing from `EXID` alone
  gave every TABLES param `RFCTYPE_STRUCTURE`. Requests then emitted the scalar
  0x0201/0x0203 pair and the server rejected the call with `CALL_FUNCTION_ILLEGAL_P_TYPE`;
  responses decoded concatenated row bytes as a single work area and dropped every row past
  the first. `PARAMCLASS='T'` now decides the type. Affects every function module with
  TABLES parameters — `RFC_READ_TABLE`, `BAPI_USER_GET_DETAIL`, and so on (#9, #10).
- The metadata bootstrap now fetches the row layout for TABLE parameters as well as
  STRUCTURE parameters, so a correctly typed TABLES param reaches the encoder with its
  `type_desc` attached instead of failing to encode its rows (#12).
- Structure and table rows may be supplied as partial dicts. Fields the caller omits are
  encoded at their type's initial value — blank-padded for character fields, zero-padded
  for numeric — instead of raising `KeyError`. This is how most SAP function modules expect
  to be called; `RFC_READ_TABLE`'s `FIELDS` rows are the common case (#11).
- `ping()` works against live systems. Two independent defects (#7):
  the RFCPING **request** was sent as a bare TLV body with no gateway framing, so the
  server read the function name where it expected a 76-byte GW header and answered with a
  plain-text error; and the **response** parser did not strip the gateway frame header,
  did not handle extended-length records, and did not skip the repeated close tag that
  follows each record — the last of which desynchronised the walk by two bytes and misread
  every subsequent tag. The probe is now built through the same capture-confirmed invoke
  path as any other call, and both frames are now golden fixtures
  (`tests/golden/framing/rfcping_request.bin`, `rfcping_response.bin`) captured from a
  live kernel 793 system.

- **Function metadata for large function modules is now readable at all.** The server
  sends a table SAPCOMPRESS-compressed under tag `0x0305` once it exceeds roughly 8 KB,
  and the reader accepted only uncompressed `0x0303` rows — so every function module
  with enough parameters produced an empty `FunctionDesc` with no diagnostic. This
  affects most BAPIs, `BAPI_USER_GET_DETAIL` among them. Compressed tables are now
  decompressed (the `0x0305` records are fragments of one stream, not independent
  blocks) and sliced by the row size the server declares rather than a hardcoded 402,
  which is required because the compressed form uses a padded stride.
- **The RFC server serialized TABLE outputs as scalar values.** Every output parameter
  was emitted as a `0x0201`/`0x0203` pair, tables included — the server-direction twin
  of the client-side mistyping that produced `CALL_FUNCTION_ILLEGAL_P_TYPE`. Tables now
  use the table protocol (`0x0301`/`0x0330`/`0x0302`/`0x0304`), matching the shape a
  real SAP server uses in the golden captures.
- Structure and table layouts that failed to resolve now raise a `ValueError` naming the
  parameter and explaining that the `RFC_GET_STRUCTURE_DEFINITION` lookup did not
  complete, instead of a bare `AssertionError` naming nothing. Assertions also vanish
  under `python -O`, which turned the same condition into a corrupt encode.
- Failures to fetch a DDIC type layout are logged at WARNING instead of being discarded.
- A metadata response that yields no parameter rows is now logged at WARNING instead
  of silently producing an empty descriptor.
- **Table parameters no longer abort the connection.** A request carrying table rows
  emitted a `0x0306` end tag that the SAP RFC SDK never writes and no capture contains.
  The server responded by tearing down the gateway conversation: the call returned an
  80-byte header-only frame and every later call on that connection failed with
  "Conversation NNN not found". Verified live on kernel 793 — removing the tag is the
  single change that turns the failure into a success.
- Tables the caller passes as input are returned by the server under `0x0335`/`0x0336`,
  identified by the DM table ID the client assigned in `0x0330` rather than by name.
  These were previously unrecognised, so such parameters were missing from the result.
- Parameter widths from `RFC_GET_FUNCTION_INTERFACE` are no longer double-scaled on a
  Unicode connection. `OFFSET`/`INTLENGTH` already arrive as Unicode byte counts;
  doubling them emitted values at twice their declared width, which the server
  discarded — `RFC_READ_TABLE` raised `TABLE_NOT_AVAILABLE` because `QUERY_TABLE` never
  arrived intact.
- An RFC response carrying no return code now raises `CommunicationError` instead of
  being reported as an empty successful result. An aborted call used to surface much
  later as a missing key in caller code, leaving a dead connection in use.
- Passing a parameter the function interface does not declare now raises `ValueError`.
  The value was previously dropped from the request without any diagnostic, and the
  server ran the function without it.
- Function metadata rows that cannot be parsed are logged at WARNING instead of being
  discarded in silence. `PARAMCLASS='X'` exception rows are now recognised deliberately
  rather than being dropped as a side effect of their blank `EXID`.

## [0.1.0] - 2026-08-20

First public release. Beta: the offline test suite passes against byte-exact golden
fixtures captured from live SAP systems, but the public API may still change before 1.0.

### Added

- Pure-Python implementation of the SAP RFC wire protocol — client and server, with no
  SAP NetWeaver RFC SDK, no C compiler, and no native dependencies.
- ABAP type codec covering the RFCTYPE surface: CHAR, NUM, DATE, TIME, BCD, FLOAT,
  INT/INT1/INT2/INT8, BYTE, XSTRING, STRING, STRUCTURE, TABLE, UTCLONG, UTCSECOND,
  UTCMINUTE, DTDAY, DTWEEK, DTMONTH, TSECOND, TMINUTE, CDAY.
- NI/TCP transport, sans-I/O session state machine, and logon handshake.
- Synchronous RFC client with DDIC metadata introspection and in-process caching.
- RFC server: gateway registration and inbound call dispatch.
- Thread-safe bounded connection pool.
- tRFC / qRFC / bgRFC with pluggable durable stores.
- SNC (X.509 / Kerberos) via a user-supplied GSS-API library, loaded at runtime — no
  install-time dependency.
- WebSocket RFC (SAP BTP / cloud) over `wsproto` + `h11`.
- SAProuter route strings and message-server group logon.
- Async-native client, pool, and server APIs alongside the synchronous facade.
- Wire-protocol documentation and a byte-exact golden-fixture test suite.
- `py.typed` marker — the package ships its type information.

### Known limitations

- **DECFLOAT16 / DECFLOAT34 are not implemented.** The wire encoding is unconfirmed, so
  `encode` and `decode` raise `NotImplementedError` rather than risk silently corrupting
  decimal values. Calling a function module with a DECFLOAT parameter will fail.
- **SNC SSO2 token mode is not supported** — `snc_sso=True` raises
  `NotImplementedError`. Certificate and Kerberos SNC are unaffected, and inbound frames
  carrying extension headers parse correctly.
- **SNC acceptor (server) role is not implemented** — client/initiator only.
- The negative BCD sign nibble and the non-Unicode STRUCTURE offset layout are documented
  but unconfirmed on the wire. See the [protocol
  documentation](https://randomstr1ng.github.io/saprfclib/protocol/serialization/) for the
  full gap list.

### Notes

- Licensed under **MPL-2.0**. Modifications to this project's own files stay open; using
  it inside a closed-source product carries no obligation on your code.
- The distribution and import name is `saprfclib` — `pip install saprfclib`,
  `import saprfclib`. The name `saprfc` on PyPI belongs to an unrelated, long-abandoned
  project and is not this library.
- Not affiliated with or endorsed by SAP SE. See [NOTICE](NOTICE).

[Unreleased]: https://github.com/randomstr1ng/saprfclib/compare/v0.2.5...HEAD
[0.2.5]: https://github.com/randomstr1ng/saprfclib/compare/v0.2.4...v0.2.5
[0.2.4]: https://github.com/randomstr1ng/saprfclib/compare/v0.2.3...v0.2.4
[0.2.3]: https://github.com/randomstr1ng/saprfclib/compare/v0.2.2...v0.2.3
[0.2.2]: https://github.com/randomstr1ng/saprfclib/compare/v0.2.1...v0.2.2
[0.2.1]: https://github.com/randomstr1ng/saprfclib/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/randomstr1ng/saprfclib/compare/v0.1.9...v0.2.0
[0.1.9]: https://github.com/randomstr1ng/saprfclib/compare/v0.1.8...v0.1.9
[0.1.8]: https://github.com/randomstr1ng/saprfclib/compare/v0.1.7...v0.1.8
[0.1.7]: https://github.com/randomstr1ng/saprfclib/compare/v0.1.6...v0.1.7
[0.1.6]: https://github.com/randomstr1ng/saprfclib/compare/v0.1.5...v0.1.6
[0.1.5]: https://github.com/randomstr1ng/saprfclib/compare/v0.1.4...v0.1.5
[0.1.4]: https://github.com/randomstr1ng/saprfclib/compare/v0.1.3...v0.1.4
[0.1.3]: https://github.com/randomstr1ng/saprfclib/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/randomstr1ng/saprfclib/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/randomstr1ng/saprfclib/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/randomstr1ng/saprfclib/releases/tag/v0.1.0
