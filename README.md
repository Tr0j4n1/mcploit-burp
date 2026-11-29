# MCPloit Client for Burp Suite

A Burp extension that speaks MCP. Connect to a server, enumerate what it exposes,
and hand-craft calls against it from inside Burp.

This is the interaction half only. No detectors, no scanning, no payload library.
It is Repeater for a protocol Burp does not natively understand.

## Credits

Built from [MCPloit](https://github.com/Heisenbergg4/mcploit) by
[Heisenbergg4](https://github.com/Heisenbergg4), the command-line MCP security
testing toolkit this extension was made from. MCPloit covers enumeration,
scanning, source auditing and exploitation from the terminal; this extension
brings its interactive client into Burp. The credit also appears in the
extension's About tab and in its output when it loads.

## Why it lives in Burp

Every client-to-server message is built as a Burp `HttpRequest`, so it can be
sent to Repeater, Intruder or Organizer from the tab, and every completed
exchange is mirrored into the site map (Target > Site map) for inspection and
pivoting. There is no
proxy to configure and no CA to trust.

The actual send runs on the JDK HTTP client rather than `api.http().sendRequest`.
That is not a preference, it is forced: Burp's HTTP stack refuses to buffer a
streaming response, and a POST that comes back as `text/event-stream` throws
"Streaming response received" instead of returning a body. MCP servers answer
essentially every POST that way, so routing the send through Burp makes the
extension unable to talk to them at all. The consequence is that this traffic
appears in the site map but not in Proxy history, because it was never proxied.

## Build

Needs Gradle 8.x and a JDK 17 or later.

Do not use the `gradle` from apt on Debian or Kali. It is 4.4.1, which predates
Kotlin DSL support and will silently ignore both `.kts` files, leaving you with
an empty project and a confusing "task not found" error.

```bash
# One time: put a current Gradle in /opt
cd /tmp
wget https://services.gradle.org/distributions/gradle-8.10.2-bin.zip
sudo unzip -q -d /opt/gradle gradle-8.10.2-bin.zip
export PATH=/opt/gradle/gradle-8.10.2/bin:$PATH   # add to ~/.zshrc to persist

# Then, in the project directory
gradle wrapper --gradle-version 8.10.2
./gradlew shadowJar
```

Output lands at `build/libs/mcploit-burp.jar`.

Once the wrapper exists, `./gradlew` pins the version and the `/opt` entry no
longer needs to be on PATH.

If the build cannot resolve `montoya-api:2023.12.1`, bump the version in
`build.gradle.kts` to whatever matches your Burp release. Help > About shows the
build; the Montoya artifact tracks the same version scheme.

## Install

Burp > Extensions > Installed > Add > Extension type: Java > select the jar.

A new top-level **MCPloit** tab appears.

Prebuilt jars, each with its SHA-256, are on the
[Releases](https://github.com/Tr0j4n1/mcploit-burp/releases) page.

## Releasing

Releases are automatic. To ship a new version:

1. Set the same version in `build.gradle.kts` (`version = "0.3.0"`) and in
   `CLIENT_VERSION` in `mcp/McpSession.kt`.
2. Merge to `main`.

The Release workflow sees a version with no tag yet, builds and checks the jar,
tags the merge commit `v0.3.0` and publishes the release with the jar and its
SHA-256. A merge that leaves the version alone releases nothing. A version with
a hyphen, such as `0.3.0-rc1`, is published as a pre-release.

Pushing a tag by hand (`git tag v0.3.0 && git push origin v0.3.0`), or running
the workflow from the Actions tab, still works for re-releasing a version or
releasing an older commit.

## Use

**Connect.** Enter the server URL and pick a transport.

- `Auto` tries Streamable HTTP first, unless the path ends in `/sse`, in which
  case it tries the legacy SSE transport first. Either way both get attempted.
- `Streamable HTTP` is the current transport (protocol 2025-03-26 onward). One
  endpoint, POST per message, responses inline as JSON or as SSE frames.
- `HTTP + SSE` is the 2024-11-05 transport. A long-lived GET carries responses,
  POSTs go to the endpoint the server advertises in its first event.

The `Headers` table takes one header per row, with a checkbox to keep a row
without sending it. Names and values are used exactly as typed: nothing is
split on commas and nothing is escaped, so a value containing a comma is one
value. Bearer tokens and basic credentials have their own section above it; a
header typed here under the same name wins, which is what you want when the
point of the test is a malformed or downgraded credential.

Duplicate names collapse, last row winning, because the sent set is a map. To
send the same header twice, push the request to Repeater and duplicate it there.

Credentials are withheld if a redirect carries a request off the origin you
typed, and the Log tab says so when it happens. The same applies to an SSE
server whose `endpoint` event advertises another origin.

**Multiple connections.** Each connection gets its own tab, in a strip drawn
and handled like Repeater's: boxed tabs, an orange underline on the selected
one, and a `+` after the last. A fresh tab is just its number; once connected, the
server's name follows, for example `1 · shop` and `2 · 127.0.0.1:9000`.

- Double-click a tab, or right-click it and choose `Rename tab`, to name it
  yourself. Enter keeps the name, Esc discards it, and an empty name goes back
  to the automatic one.
- `+` opens another tab, starting from the settings of the tab you were on, so
  a second session to the same server is one click away.
- The close button shows on the selected tab and the one under the mouse.
  It, `Close tab` and `Close other tabs` disconnect only the connections they
  close. There is always at least one tab.

Every tab is a complete client: its own session, catalog, request and response
panes, `Headers` rules and Log, and its own worker thread, so a slow call on
one server never holds up another. Custom tools, resources and prompts are
shared by all tabs. Lines in Burp's extension output start with the tab's
name, and so do the Repeater tabs MCPloit opens.

`Send to MCPloit` on Burp's right-click menu names the tab the call will go
to. It picks the connection whose session id the request carries, then the
one whose message endpoint matches the request URL (on the SSE transport that
includes the session in the query), then the same server and path, then the
same server, and otherwise the tab in front.

**Enumerate.** On connect the extension runs `tools/list`, `resources/list`,
`resources/templates/list` and `prompts/list`, following `nextCursor` pagination
on each.

The templates call matters. Parameterised resources such as `db://{table}` do
not appear in `resources/list` at all, so a server can look like it exposes
nothing while still serving them. Templates are marked in the Resources tab and
you substitute the placeholders yourself before sending.

**Server info.** The connect handshake's response (server name and version,
negotiated protocol, capabilities, and any `instructions` the server gives the
model) is shown in the response pane on connect. Press `Server info` in the
connection bar, or right-click the Selected item pane, to bring it back at any
time: instructions decoded first, the full envelope below, and the HTTP
exchange in the `HTTP exchange` tab.

**Headers.** Each connection's `Headers` tab changes headers mid-session,
for every request from the next one on, without reconnecting. That includes
the requests sent to Repeater, Intruder and Organizer and the `HTTP` preview.
Each rule sets or removes one header, and a rule beats both the connection's
header table and the headers the session manages itself, the server-assigned
`Mcp-Session-Id` included. Names match case-insensitively. Later rules win.

In a value, `{session}` is the `Mcp-Session-Id` the server assigned and
`{response:Name}` is the latest value of response header `Name` seen from the
server's own origin. `Mcp-Session-Id: {session}-x` therefore keeps following
the server's id even when it rotates, and `X-Token: {response:X-Token}` echoes
a token the server hands out. A rule whose placeholder has no value yet is
skipped, leaving the header as it was.

Below the rules, `Sent on the next request` and `Seen in responses` show the
live values. Right-click a row to turn it into a rule.

What rules do not touch, on purpose:

- The handshake (`initialize` and `notifications/initialized`), so a rule that
  breaks the session id cannot also stop the session from being created.
- The teardown sent by Disconnect, which still ends the real session.
- Automatic re-initialising: while a rule changes `Mcp-Session-Id`, a refusal
  from the server is shown as the result rather than silently replaced by a
  new session.
- Other origins: like the operator's credentials, rule headers are withheld
  from a host a redirect leads to.

Rules last across reconnects until cleared, but not across Burp restarts. On
the `HTTP + SSE` transport the session lives in the endpoint URL, so
`{session}` has no value there. The JDK client that sends the tab's own
requests refuses a few headers outright (`Host`, `Connection`,
`Content-Length`); the Log tab says when one is dropped, and Repeater can still
send them.

**Custom tools, resources and prompts.** A server does not have to list
everything it will serve: a tool left out of `tools/list` may still run when
called by name, and a resource may be readable at a URI no listing mentions.
Each catalog tab has `New custom...`, `Edit` and `Delete` under the list, and
the same items on its right-click menu:

- A custom tool has a name, an optional description and the arguments the
  editor starts with. It is sent as `tools/call` under that name.
- A custom resource has a URI, which may contain `{placeholders}`, and an
  optional name, description and MIME type. It is read with `resources/read`.
- A custom prompt has a name and starting arguments. It is fetched with
  `prompts/get`.

Custom entries are listed after the server's own, marked `(custom)`, and the
tab titles count them. Send, Send to and the `HTTP` tab treat them like any
other entry. `Save as custom...` on the argument editor's right-click menu
opens the form filled in from the call you are editing.

They are saved in Burp's preferences rather than the project, so they survive
reconnects and restarts and are offered for every server, including before you
connect.

**Send.** Selecting a tool fills the argument box with a skeleton built from its
`inputSchema`: required properties first, enums pre-set to their first permitted
value, types given plausible placeholders. Edit it and press Send. The response
pane shows the full JSON-RPC envelope, error envelopes included, because an
error is frequently the interesting result.

For resources the argument box holds the URI as a plain string rather than JSON,
so there is no escaping to fight with.

**Raw method.** The `Raw method` field sends any JSON-RPC method with the
argument box as its `params`, verbatim. Use it for methods this UI does not wrap:
`logging/setLevel`, `completion/complete`, `resources/subscribe`, or anything
non-standard a given server has bolted on.

**Send to Burp tools.** Right-click a catalog entry, the argument editor or the
raw method field for the same Send to items as Burp's Proxy history. They build
the call the editor holds right now as an HTTP request on the live session,
without sending it from here:

- `Send to Intruder` opens it with every argument value already marked as a
  payload position: string contents between their quotes, numbers, booleans
  and nulls whole. For a resource it marks the URI, and for a raw method every
  value in the params. Keys and the envelope are left alone.
- `Send to Repeater` opens it in a Repeater tab named after the tool, for
  byte-level edits the JSON editor will not let you express: malformed
  envelopes, duplicated headers, wrong content types.
- `Send to Comparer (request)` and `Send to Organizer` do what they do in
  Proxy history.
- `Send last sent request to Repeater` sends the exact request of the most
  recent exchange instead.

On the argument editor these act on the selected tool, resource or prompt, and
the `Send as raw method` submenu acts on the raw method row.

**JSON string escape.** A payload containing a quote, a backslash or a newline,
dropped raw into a JSON string, breaks the envelope, and the server answers
with a parse error instead of running the tool. In Intruder, add Payload
processing > Invoke Burp extension > `MCPloit: JSON string escape` to keep each
payload valid inside the string.

**Comparing responses.** Right-click the response pane and choose
`Send to Comparer (response)`. Comparer keeps everything it is sent, so send
two responses and diff them: the same tool with two different arguments, or
the same call with and without a header.

**HTTP tabs and other extensions.** The Request pane has an `HTTP` tab next to
`Arguments`, and the Response pane has an `HTTP exchange` tab next to
`Decoded`. Both are Burp's own message editors, so right-clicking inside them
gives Burp's full menu: Send to Repeater, Intruder, Comparer and Organizer,
Scanner on Professional, and the `Extensions` submenu, where every other
installed extension adds its actions. That is how an MCP call reaches another
extension: build it in the editor, open the `HTTP` tab, and right-click.

- `HTTP` shows the request the editor would send right now, built from the
  catalog selection or the raw method row (choose with `Build from`). It
  rebuilds when you open it, change the selection, or press Refresh.
- `HTTP exchange` shows the request and response of the last call actually
  sent, side by side.

**Right-click menus.** Every pane in the tab has one.

- Tools, Resources and Prompts lists: the Send to items, Show as HTTP request,
  copy the name or URI, copy the raw declaration as JSON, reset the arguments,
  and New, Edit and Delete custom entries. Right-clicking a row selects it
  first.
- Argument editor: the Send to items for the selected entry, a
  `Send as raw method` submenu for the raw method row, Send last sent request
  to Repeater, Show as HTTP request, Save as custom, Format JSON, and cut, copy
  and paste.
- Raw method field: the Send to items for the raw call, Send last sent request
  to Repeater, Show as HTTP request, and cut, copy and paste.
- Response: Send to Comparer (response), Send last sent request to Repeater,
  Show HTTP exchange, and copy.
- Selected item: copy and Show server info. Log: copy and Clear log.

**Burp's Extensions menu.** Right-click any request whose body is a JSON-RPC
call, in Repeater, Proxy history, the site map or the HTTP tabs above, and open
Extensions > MCPloit Client.

- `Send to MCPloit` loads the call into the connection it belongs to (see
  Multiple connections). A `tools/call` or
  `prompts/get` naming something in the current catalog selects it and loads
  its arguments, a `resources/read` loads its URI, and anything else goes to
  the raw method row. Edit in Repeater, then bring the call back here to send
  it with full response decoding.
- `Send to Intruder with argument values marked` sends that exact request,
  headers untouched, with its argument values marked as positions. Useful
  after editing a call by hand in Repeater.

Requests sent from Burp's own tools:

- carry the current `Mcp-Session-Id`. Stay connected while you use them.
  Disconnect, Reconnect and Edit all end the session, after which the server
  rejects the copies. Use Send to again after reconnecting to pick up the new id.
- are sent by Burp's HTTP stack, so the streaming limitation described under
  "Why it lives in Burp" applies. If Repeater shows no body for a
  `text/event-stream` reply, add the endpoint to Burp's streaming responses
  setting (under Settings > Network > HTTP in current versions).
- get only an acknowledgement on the legacy `HTTP + SSE` transport, and the
  `HTTP exchange` tab shows that acknowledgement too. The real answer arrives
  on the stream this extension holds open, so read it in the `Decoded` tab or
  the Log tab.

**Log tab.** Raw JSON-RPC in both directions, plus transport events such as the
negotiated session id and the SSE endpoint. Mirrored to the extension output
stream.

## Layout

```
McploitExtension.kt          entry point, registers the suite tab
mcp/JsonRpc.kt               envelope construction, Gson helpers, error types
mcp/McpTransport.kt          transport interface, SSE frame parsing
mcp/StreamableHttpTransport.kt
mcp/SseTransport.kt          background stream reader, id correlation
mcp/McpSession.kt            handshake, catalog enumeration, typed calls
mcp/ConnectionRouter.kt      which connection a request from Burp belongs to
mcp/MarkedJson.kt            body serialisation that records Intruder positions
mcp/CustomCatalog.kt         custom tools, resources and prompts, saved in preferences
mcp/HeaderOverrides.kt       session header rules and their placeholders
ui/CustomEntryDialog.kt      the form that creates and edits them
ui/HeadersPanel.kt           a connection's Headers tab
intruder/JsonStringEscapeProcessor.kt
                             Intruder payload processor for JSON strings
ui/SchemaSkeleton.kt         JSON Schema to argument skeleton
ui/McploitTab.kt             the suite tab: one tab per connection, + and close
ui/ConnectionTabStrip.kt     the connection tabs, drawn to match Repeater's
ui/ConnectionPanel.kt        one connection: catalog, request, response, log
ui/SendToMcploitMenu.kt      MCPloit's items in Burp's right-click Extensions menu
```

## Known gaps

- stdio servers are not supported. Everything here assumes HTTP.
- Server-initiated requests (sampling, roots, elicitation) are logged but not
  answered. A server that blocks waiting on one will hang until timeout.
- `resources/subscribe` works through the raw method field, but update
  notifications only show in the Log tab.
- OAuth flows are not implemented. Obtain a token elsewhere and paste it into
  the headers box.
