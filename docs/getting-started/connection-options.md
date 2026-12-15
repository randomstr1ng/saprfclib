# Connection Options

`saprfclib.connect()` reaches a system directly, through SAProuter, through a message
server, through a SOCKS5 proxy, or over WebSocket RFC, optionally with SNC. All of them share
the same `conn.call()` / `conn.close()` interface once connected. The complete parameter list
is in the [API reference](../api/connect.md).

## Direct TCP (application server)

Connect directly to an SAP application server by hostname and system number.
The gateway port is `3300 + sysnr`, or `4800 + sysnr` with SNC; `port=` overrides it.

```python
conn = saprfclib.connect(
    ashost="10.0.1.5",
    sysnr=0,          # Gateway port = 3300 + sysnr
    client="100",
    user="USER",
    passwd="pass",
    connect_timeout=10.0,   # default 10 s for the TCP connect
    read_timeout=None,      # default: wait as long as the server takes
)
```

`timeout=` still works and sets both, but is deprecated.

## SAProuter hop

Route the connection through one or more SAProuters when the SAP system is not directly
reachable. `saprouter` lists the routers only (`/H/host/S/port[/P/password]` per router);
the destination is `ashost` and the gateway port. The connection is opened to the first
router.

```python
conn = saprfclib.connect(
    ashost="internal-sap-host",
    sysnr=0,
    client="100",
    user="USER",
    passwd="pass",
    saprouter="/H/saprouter.example.com/S/3299",
)
```

## Message server (load-balanced)

Connect to a logon group via the SAP message server. The message server returns
the least-loaded application server, and saprfclib connects to it directly.

By default (`ms_use_http=True`) the group is resolved over the message server's HTTP
interface. Its port is 8100 + the message server's instance number, which is **not** the
application server's system number: give it as `ms_http_port` (or `msserv`), or have a
`sapms<SID>` entry in `/etc/services`. Otherwise `connect()` raises `ValueError` rather than
guessing. `ms_use_http=False` uses the binary message-server protocol on `msserv` (3600 +
instance) instead.

```python
conn = saprfclib.connect(
    ashost="dummy",           # Required positionally; ignored when mshost is set
    sysnr=0,
    client="100",
    user="USER",
    passwd="pass",
    mshost="sapms.example.com",
    sysid="A4H",
    group="PUBLIC",
    ms_http_port=8101,        # 8100 + message-server instance number
)
```

## SNC (X.509)

SAP Secure Network Communications encrypts the connection and authenticates both ends
with certificates. The X.509 mechanism is built in — point `snc_pse` at a PSE file
created with `sapgenpse`:

```python
conn = saprfclib.connect(
    ashost="sap-host",
    sysnr="00",
    client="100",
    user="USER",
    passwd="...",
    snc_partnername="p:CN=A4H, OU=IDEMOSYSTEM, OU=SAP Web AS, O=SAP Trust Community, C=DE",
    snc_pse="/secure/client.pse",
    snc_pse_pin="...",
)
```

For Kerberos SNC (single sign-on with Active Directory), pass `snc_kerberos=True` to use
the Windows logon session (on Windows) or the ticket cache, or
`snc_kerberos=KerberosLogin(...)` (`from saprfclib.krb5 import KerberosLogin`) for a
password, keytab or specific cache, with
`snc_partnername="p:CN=<name>@<REALM>"` (the same partner name as in SAP Logon) and
usually `snc_sso=True`.

To use a native GSS-API library instead (e.g. CommonCryptoLib), pass `snc_lib` with its
absolute path and leave out `snc_pse`. See the [SNC cookbook](../cookbook/snc-connection.md)
for setup, partner-name rules and the protection levels (`snc_qop`).

## SOCKS5 proxy (SAP BTP Connectivity Proxy)

`proxy_type="socks5"` opens the connection through a SOCKS5 proxy such as the SAP BTP
Connectivity Proxy, in front of the Cloud Connector. `ashost` is the virtual host the proxy
resolves; `gwhost` is the SAP system's own host, which the gateway checks:

```python
conn = saprfclib.connect(
    ashost="s4-virtual-host", sysnr="00", client="100", user="USER", passwd="pass",
    proxy_type="socks5",
    proxy_host="connectivity-proxy.kyma-system.svc.cluster.local",
    proxy_port=20004,
    gwhost="sap-internal-host",
)
```

Untrusted mode authenticates with a JWT: pass `proxy_jwt`, or `proxy_client_id`,
`proxy_client_secret` and `proxy_token_url` to fetch one. `saprfclib.connectivity_proxy_kwargs()`
reads these from a bound Connectivity service. Details: [SOCKS5](../protocol/socks5.md).

## WebSocket RFC (BTP / Cloud)

Connect to SAP BTP ABAP Environment or other cloud systems via WebSocket RFC
(RFC over WebSocket over TLS). Use `wshost` instead of `ashost`.

```python
conn = saprfclib.connect(
    ashost="dummy",           # Not used for wRFC; required positionally
    sysnr=0,
    client="100",
    user="USER",
    passwd="pass",
    wshost="my-system.abap.eu10.hana.ondemand.com",
    wsport=443,               # default 443
    ws_path="/sap/bc/rfc?sap-apc-stateful=true",  # default
    ws_tls_verify=True,       # set False for self-signed certs (dev only)
)
```

To route the WebSocket connection through an HTTP CONNECT proxy:

```python
conn = saprfclib.connect(
    ashost="dummy",
    sysnr=0,
    client="100",
    user="USER",
    passwd="pass",
    wshost="my-system.abap.eu10.hana.ondemand.com",
    ws_proxy_host="proxy.internal.example.com",
    ws_proxy_port=3128,
)
```

## Logon language

The `lang` parameter sets the SAP logon language. It accepts either form, matching
the `LANG` option of the SAP NetWeaver RFC SDK:

```python
conn = saprfclib.connect(
    ashost="10.0.1.5",
    sysnr=0,
    client="100",
    user="USER",
    passwd="pass",
    lang="EN",        # two-character ISO code
)

conn = saprfclib.connect(..., lang="E")    # or the one-character SAP code
```

`lang` defaults to `"E"` (English). A two-character ISO code is case-insensitive
(`"en"` and `"EN"` are the same). A one-character SAP code is **case-sensitive** and
sent exactly as given, as the C SDK does: `"a"` is Afrikaans and `"A"` Arabic, and
`"e"` is not English. A system refuses a language it has not installed with
"Select one of the installed languages".

The RFC logon frame itself only ever carries **one character** — the SAP language
code from the ABAP `SPRAS` domain. A two-character ISO code is converted before the
frame is built, exactly as the C SDK does it, so both spellings above produce
identical bytes on the wire.

!!! warning "The ISO code is not the first letter of the SAP code"
    `EN`→`E` and `DE`→`D` suggest a rule that does not hold. Spanish is `ES`→`S`,
    Danish is `DA`→`K`, Finnish is `FI`→`U`, Greek is `EL`→`G`, and Chinese is
    `ZH`→`1`. Do not truncate an ISO code by hand — pass it whole and let
    `saprfclib` convert it.

### Converting between the two forms

Two helpers are exported for callers migrating from `pyrfc`, which exposes the same
names:

```python
import saprfclib

saprfclib.language_iso_to_sap("EN")   # "E"
saprfclib.language_iso_to_sap("ES")   # "S"
saprfclib.language_sap_to_iso("1")    # "ZH"
```

An unknown code raises `ValueError`. This differs deliberately from the C SDK, whose
forward conversion returns an undefined character for an unrecognised ISO code rather
than reporting an error.

A **one-character** code is never looked up — it is taken at face value and sent as
given. Systems can have custom languages that appear in no standard table, and the
SDK does not validate one-character input either. The trade-off is that a typo in a
one-character code reaches the server rather than being caught locally.

## Yes/no parameters

`strict_params`, `basxml`, `allow_restricted_logon`, `ws_tls_verify`, `snc_sso`, `snc_kerberos` (as a
switch) and `ms_use_http` accept `True`/`False`, `1`/`0`, or the NW RFC SDK strings
`"1"`/`"0"`. Anything else — `"false"`, `"yes"`, `2` — raises `TypeError` before a
connection is opened, because reading such a value by truthiness would turn `"0"` into *on*.

## Logon ticket

`mysapsso2=` logs on with an SAP logon ticket instead of a password. Pass the `MYSAPSSO2`
cookie an SAP system set at an HTTP logon, as received:

```python
conn = saprfclib.connect(ashost="10.0.1.5", sysnr=0, client="100", mysapsso2=ticket)
```

- **The ticket names the user.** Passing `user` or `passwd` as well raises `ValueError`:
  the reference client ignores them and logs on as the ticket's user, which would be someone
  other than the user you named.
- **Pass the cookie value unchanged.** The server takes it with its `%xx` escapes, or
  URL-decoded with `!` kept. A ticket turned into standard base64 (`!` as `/`) is refused.
- **The system must accept tickets:** profile parameter `login/accept_sso2_ticket`, and the
  issuing system in its ticket trust list. A refused or expired ticket raises `LogonError`
  ("Name or password is incorrect").
- **Classic RFC only.** With `wshost` or SNC, a ticket raises `ValueError`.
- The ticket is never logged, and `trace=` zeroes it in every dump.

## Other options

- `port` — gateway port, overriding `3300 + sysnr` (or `4800 + sysnr` with SNC).
- `allow_restricted_logon=True` — keep a connection whose logon succeeded but whose embedded
  `RFCPING` was refused (typically a user without `S_RFC` for it), instead of raising.
- `trace=` — an `RfcTrace` (for `connect` and `connect_async`), which writes every frame in the
  NW RFC SDK's trace format with
  credentials (password and logon ticket) redacted. Over WebSocket RFC it records the RFC
  payload of every WebSocket message; the HTTP upgrade, which carries the Basic-auth header, is
  not traced.
- `metadata_cache=` — share function descriptions between connections.
- `call_limits=` — bound what one call may send; see [Limiting call arguments](#limiting-call-arguments).
- `ws_tls=False` — WebSocket RFC over plain HTTP (`ws://`) to an ICM port that serves HTTP;
  `wsport` must be given. The user, the password and every call cross the network in clear,
  so it warns and logs. The server must allow it: `rfc/allow_not_secured_wsrfc` in its profile,
  or the client on the server's own address.
- `serialization="columns"` or `"columns-zlib"` — offer the column-wise serialization in the
  logon, as the NW RFC SDK does with `SERIALIZATION_FORMAT=CB_SERIALIZATION`. A server that
  agrees answers every call on the connection that way. With `"columns-zlib"` every request is
  deflated and the server deflates its answers: 5000 rows of `STFC_STRUCTURE` took 12 KB each
  way instead of 400 KB, and half the time, on a LAN. Not over WebSocket RFC.
- `basxml=False` — call every function module with the classic records. By default a module
  whose interface is marked for basXML is called with its values as one binary basXML
  document, as the reference client calls it (the SDK's `NO_BASXML` switches that off).

## Limiting call arguments

Every call copies its arguments first, so changing your objects while an async call waits,
or after adding a call to a unit, does not change what is sent. A generator of table rows is
read once, at that point. Arguments that cannot be sent are refused with
`CallParameterError` before anything is encoded: a value that contains itself, or nesting
deeper than any function interface allows.

A service that passes on input it did not write itself can also bound the size:

```python
limits = saprfclib.CallLimits(max_table_rows=100_000, max_value_bytes=50_000_000)
conn = saprfclib.connect(..., call_limits=limits)
```

- `max_table_rows` — rows in any one table, nested tables included.
- `max_value_bytes` — total size of all text (counted as UTF-16, as it is sent) and binary
  values in one call.

Both are off by default. What a system accepts depends on its configuration and memory, and
no single number would be right for every caller, so the library does not pick one.

## When a function module changes

Function interfaces are cached in-process. After a function module, or a structure or table
type it uses, is changed and activated in SAP:

```python
conn.invalidate_metadata("Z_MY_FUNCTION")   # or invalidate_metadata() for all of this system
conn.reset_server_context()                 # the session still runs the old version until reset
```

Without the reset, the server session keeps the version it loaded before the change; a live
probe showed a widened `CHAR` parameter still read at its old length, with no error. A pool
does both for its connections (`pool.invalidate_metadata()`). See
`docs/protocol/framing.md`, "Metadata and the server's loaded version".

To find out instead of knowing, `conn.check_metadata()` asks the server whether any cached
interface, or a type it uses, changed since the previous check, invalidates those and returns
their names (call `reset_server_context()` next). The first check only records; a pool can
run it on an interval (`metadata_check_interval`).

## Server callbacks

A function module that calls `DESTINATION 'BACK'` asks the caller to run a function in the
middle of the call. Register a handler for it; it receives the importing values and returns the
exporting ones, like an `RfcServer` handler:

```python
def echo(request):
    return {"ECHOTEXT": request["REQUTEXT"], "RESPTEXT": "from Python"}

conn.add_callback("STFC_CONNECTION", echo)
conn.call("Z_CALLS_BACK")
```

The interface is fetched from the server before the next call, or pass `desc=`. A callback for a
function with no handler is answered with the ABAP exception `FU_NOT_FOUND`, which the calling
program can catch, and the call goes on. A handler that raises makes the server end the whole
call (it becomes a `SYSTEM_FAILURE`): `call()` raises `CommunicationError` and the connection is
retired. Classic TCP connections only.

## Cancelling a call

From another thread (or task, with `connect_async()`):

```python
threading.Timer(30, conn.cancel).start()
conn.call("Z_LONG_REPORT")   # raises CallCancelledError if still running after 30 s
```

The server stops the function module, and the connection is closed and retired; open a new one,
or let a pool replace it. `cancel()` returns False when no call is in flight. Classic TCP
connections only.

## Unknown keyword arguments

`Connection.call()` matches keyword arguments against the function module's
interface. `strict_params` decides what happens to a name the interface does not
declare:

```python
conn = saprfclib.connect(...)                       # default: drop + warn
conn = saprfclib.connect(..., strict_params=True)   # raise ValueError
```

The default is **lenient**, so code ported from `pyrfc` that passes a superset of
kwargs across differing SAP releases keeps working:

```python
conn.call("SXPG_STEP_XPG_START", COMMANDNAME="LIST_DB2DUMP", MXROW=100)
# MXROW is not in the interface -> dropped, warning logged, call proceeds
```

Keys inside a structure or a table row follow the same policy. They are reported as
paths, `PARAM-FIELD` for a structure and `PARAM[]-FIELD` for table rows (once per
table, not once per row), and are matched exactly, as the encoder matches them:

```python
conn.call("STFC_STRUCTURE", IMPORTSTRUCT={"RFCCHAR4": "AB", "NOPE": 1})
# lenient: IMPORTSTRUCT-NOPE dropped, warning logged
# strict:  ValueError naming IMPORTSTRUCT-NOPE
```

Each dropped argument is logged. The first occurrence of a given
(function, argument-names) combination logs at `WARNING`; repeats fall to `DEBUG`,
so a long-running loop leaves a record without flooding its log.

!!! warning "A dropped argument changes what the call does"
    The function then runs *without* it and returns a result you did not ask for,
    and nothing in the response indicates an argument went missing. In the example
    above, `SXPG_STEP_XPG_START` runs with no row limit. Watch the warnings, and
    prefer `strict_params=True` wherever a dropped argument would change the result.

For reference, both `pyrfc` and the SAP NetWeaver RFC SDK **raise** here — the SDK's
`RfcGetParameterDescByName` returns `RFC_INVALID_PARAMETER` for a name it cannot
resolve, and `pyrfc` propagates that. `strict_params=True` matches them; the lenient
default is a deliberate convenience for migration.
