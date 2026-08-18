# Diag-SmartCardTLS

Diagnostic tool for the case: **"the option to pick a smart card certificate no longer
appears on one site"** — simultaneously in Edge, Chrome and Firefox.

It automates the checks on the card, the certificate store, the browsers, the network path
and the server, guides the user through what cannot be automated, and produces a folder
ready to attach to a ticket.

---

## What you need

Nothing to install. Windows 11, PowerShell 5.1 (ships with Windows), **no administrator
rights**. The script is **read-only**: it modifies no registry key, service, certificate or
browser setting.

## Usage

Copy both files into the same folder on the user's machine, then double-click
`Run-Diagnostic.bat`. It asks for the URL and does the rest.

From the command line:

```bash
powershell -NoProfile -ExecutionPolicy Bypass -File .\Diag-SmartCardTLS.ps1 -Url https://site.example.com/app
```

| Parameter | Effect |
|---|---|
| `-Url` | Full URL of the affected site. Prompted for if omitted. |
| `-OutputDir` | Output folder. Defaults to `Desktop\Diag-SmartCardTLS_<host>_<timestamp>`. |
| `-Proxy` | Force a proxy (`host:port`) instead of the system one. |
| `-NoProxy` | Ignore proxy configuration and force a direct connection. |
| `-NonInteractive` | No guided questions — automatic collection only. Useful for mass deployment. |
| `-SkipProbe` | No network connection to the target site. |
| `-NoCertExport` | Skip the PEM export. Use it where policy forbids certificates leaving the machine. |
| `-AnswersFile` | Path to the preset file. Defaults to `guided-answers.json` next to the script. Its `options` node can preset `-Url`, `-CheckUrls` and `-LiveAuthTest`. |
| `-LiveAuthTest` | Opt in to the live client-authentication test. Uses the private key, so Windows will ask for the card PIN. |
| `-SmartCardOnly` | Restrict the live test to certificates whose key is held on a card. Off by default — see below. |
| `-CheckUrls` | Extra URLs or host names to resolve against the browsers' automatic-selection rules. |

`-Proxy` and `-NoProxy` exist for the decisive comparison: run it twice from the same
machine, once through the corporate proxy and once direct, then compare the server
certificate issuer between the two reports. A different issuer confirms TLS inspection. The
report always states which path was used.

## The live client-authentication test

Everything else in this tool is passive: it reads certificate metadata, builds chains from
public certificates, and reads what the server *says* it accepts. It never touches the
private key, which is why an ordinary run never asks for a PIN.

`-LiveAuthTest` adds the one thing that passive inspection cannot give you: it **actually
presents the certificate** and reports whether authentication succeeds end to end.

```bash
powershell -NoProfile -ExecutionPolicy Bypass -File .\Diag-SmartCardTLS.ps1 -Url https://site.example.com -LiveAuthTest
```

**Every offerable certificate is tested**, one attempt each. Which certificate the server
actually accepts is the whole question, so testing only one would leave it unanswered — and
could report a green result for the wrong certificate.

Order of attempts, most significant criterion first: certificates matching the server's
advertised CA list, then keys held on a smart card, then the CNS policy marker. Certificates
of equal rank keep their store order.

### Why the irrelevant certificate is tested too

`-SmartCardOnly` narrows the run to card-held keys. It is **off by default**, and the reason
is worth stating: a certificate that obviously is not the answer acts as a control group.
When two unrelated certificates — say a machine's Azure AD device certificate and a citizen's
TS-CNS — draw byte-for-byte the same reply from the server, that is not a coincidence to be
filtered away. It is the signature of *no certificate having been sent at all*, and it is
visible only by comparison. Narrowing the run first would show one certificate, one reply,
and no signal.

Use `-SmartCardOnly` when you already know what you are looking at and want a short run. If
it leaves nothing to test, the tool tests nothing and says so — it never quietly falls back
to the full set after being asked not to.

For each one the tool completes the handshake and issues a single HTTP request, because a
handshake can succeed and the application still refuse the identity. Outcomes are reported
per certificate and never collapsed into a bare "it worked":

| Outcome | Meaning |
|---|---|
| `authenticated` | Handshake completed and the server answered 2xx. |
| `refused by the application` | Handshake completed, server answered 401/403. TLS is fine; the problem is the certificate-to-account mapping or an authorisation rule. |
| `handshake ok, redirected` | Ambiguous by nature — a 3xx can be an authenticated session or a bounce to a login page. The `Location` value is reported so a reader can settle it. |
| `handshake ok, see status` | Any other status, reported verbatim. |
| `handshake failed` | The TLS error is reported in full. |

If the passive probe found that the URL requests **no** client certificate, the live test is
**skipped** rather than run: without a `CertificateRequest` the server never inspects a
certificate, so a 200 would reflect the page being served and not an authenticated identity.
Reporting that as success would be precisely the kind of false green this tool exists to
avoid.

### The PIN

The tool does not handle the PIN at all. When a card key is used, **Windows prompts in its
own dialog** and tracks the remaining attempts, exactly as it does for any other
application.

An earlier version collected the PIN up front and pushed it into the key handle with
`NCryptSetProperty`. That was removed: it bought nothing, because a PIN set on a handle
inside this process cannot suppress a prompt raised by a *child* process such as
`certutil.exe` — which was the actual source of the prompt people were seeing, and which is
fixed properly by passing `-silent` to `certutil`. Meanwhile it added secret handling and
gave the tool a way to burn a PIN attempt by itself.

> **A wrong PIN still consumes one of the card's attempts**, and three typically block the
> card until it is unlocked with the PUK. That is why the test is opt-in. The tool presents
> each certificate exactly once and never retries — there is no retry loop in that code
> path — so it can consume at most one attempt per certificate.

## The `guided-answers.json` file

One file, two independent sections: `options` presets command-line switches, `answers`
presets the guided questions. They are kept apart on purpose — run configuration is not
testimony, and the report distinguishes an answer that was *asked* from one that was
*preset*. Merging them would corrupt that distinction.

### `options` — presetting `-Url`, `-CheckUrls` and `-LiveAuthTest`

```json
{
  "options": {
    "url": "https://site.example.com/app",
    "checkUrls": ["https://www.site1.com", "intranet.example.org"],
    "liveAuthTest": false
  },
  "answers": { }
}
```

| Key | Type | Notes |
|---|---|---|
| `url` | string | Same as `-Url`. Removes the prompt, and makes `-NonInteractive` usable with no arguments at all. |
| `checkUrls` | array of strings | Same as `-CheckUrls`. A single string, or one comma-separated string, is accepted too. |
| `liveAuthTest` | boolean | Same as `-LiveAuthTest`. `true`/`yes`/`1`/`on` and their opposites are accepted. |

**A value on the command line always wins.** The distinction is made with the script's own
`$PSBoundParameters`, which separates "not passed" from "passed empty or false" — a plain
truth test cannot. Every decision is printed and lands in `session.log`:

```
options.url applied: https://site.example.com/app
options.checkUrls applied: https://www.site1.com
options.liveAuthTest ignored: -LiveAuthTest was given on the command line
```

Reading happens *before* anything derives from `-Url`, since the output folder name, the
probe and the whole report depend on it.

Three deliberate refusals:

- A `liveAuthTest` value that is neither recognisably true nor false is **rejected with a
  warning**, not coerced. Silently reading `"maybe"` as false would turn a requested live
  test into a skipped one with no trace.
- When the tool creates the file itself it writes `liveAuthTest: null`, never the value the
  current run used. That step opens the private key and makes Windows ask for the card PIN;
  it must never switch itself on because an earlier run happened to use it.
- The `options` node is **carried across verbatim** whenever the file is rewritten after an
  answer is typed. Losing it there would be a data-loss bug that only surfaces on the *next*
  run, when the target quietly changes.

### `answers` — the guided questions

Kept **next to the script** — not in the output folder, which is timestamped per run and
would never be found again.

- **File absent** — the questions are asked, and the file is written with the answers.
- **File present** — the answers in it are used and nothing is asked.
- **File partially filled** — only the missing questions are asked, and the file is updated
  with the complete set.

That makes the second run on the same case silent, and lets you pre-fill known context
before handing the tool to an end user. Point `-AnswersFile` elsewhere to keep one file per
case.

```json
{
  "answers": {
    "error-message": {
      "question": "What is the error message, word for word?",
      "answer": "ERR_BAD_SSL_CLIENT_AUTH_CERT in Edge"
    },
    "pin-prompted": { "question": "Is the card PIN prompted for? (yes / no)", "answer": "no" }
  }
}
```

Answers are keyed by a **stable id**, never by the question text, so rewording a question
does not orphan an answer already on file. The `question` field is repeated purely for
readability and is ignored on read. A flat `{"id": "answer"}` form is accepted too.

To be asked a question again, delete its entry or set its `answer` to `null`. A file that
fully answered the run is left byte for byte as you wrote it — the tool rewrites it only
when something was actually typed.

The report and `data.json` record, per answer, whether it was **asked** or **preset**, so a
reviewer can tell live testimony from pre-filled context.

`-NonInteractive` now cooperates with this: with a file it uses the presets, without one it
skips the questions as before.

## What it produces

A folder on the Desktop, plus a `.zip` archive of the same name:

| File | Contents |
|---|---|
| `report.html` | Readable report: reasoned conclusions, tables, evidence. **Open this first.** |
| `data.json` | The same data, structured, for processing or comparison across machines. |
| `session.log` | Full timestamped transcript of the session. |
| `certutil-scinfo.txt` | Raw output of `certutil -silent -scinfo`. |
| `certutil-store-my.txt` | Raw output of `certutil -user -store My`. |
| `netsh-winhttp.txt` | WinHTTP proxy configuration. |
| `certificates\` | Every certificate exported as PEM, one folder per store. See below. |

Every file is plain text, JSON, HTML or PEM — no scripts and no executables, so the archive
passes mail gateways and ticket systems without being stripped.

### The `certificates\` folder

```
certificates\
  index.csv                     one row per certificate: file, store, subject, issuer,
                                serial, thumbprint, validity, private-key flag
  bundle-personal.pem           the CurrentUser\My and LocalMachine\My certificates
  bundle-all.pem                every certificate, concatenated
  CurrentUser-My\               one .pem per certificate
  CurrentUser-CA\
  CurrentUser-Root\
  ...
```

**Public certificates only — never private keys.** The export calls
`X509ContentType::Cert`, which serialises the DER public certificate and nothing else. The
private key is never opened, read or written, which is also why a smart card key —
non-exportable by construction — causes no problem here. Do not change this to
`Pfx`/`Pkcs12`: that would write key material into a folder whose whole purpose is to be
zipped and attached to a ticket.

Files are plain PEM with no byte order mark and 64-character base64 lines, so `openssl`,
`certutil` and .NET all read them back directly:

```bash
openssl x509 -in certificates/CurrentUser-My/mycert_A1B2C3D4.pem -noout -text
```

File names are `<subject CN, sanitised and truncated>_<first 8 of thumbprint>.pem`, with a
counter appended in the event of a collision.

---

## What it checks automatically

**Machine and card** — Windows version, session privileges; smart card services; readers
and cards as Windows sees them; installed middleware and minidrivers (Thales-Gemalto,
IDEMIA, ActivClient, SafeNet, Yubico and others).

Two services stand between the card and a browser, and only these two can raise a finding:

| Service | Role |
|---|---|
| `SCardSvr` | Smart card resource manager. |
| `CertPropSvc` | Publishes the card's certificates into the user's personal store. |

`ScDeviceEnum` is recorded but **never flagged**. It backs the WinRT
`Windows.Devices.SmartCards` API, which neither CryptoAPI, CNG, Schannel nor any browser
calls for TLS client authentication. It is `Stopped` on healthy machines whose card
authenticates perfectly well, so warning on it only put a red herring at the top of the
report.

`SCardSvr` is trigger-started (`Manual`): `Stopped` with no card in the reader is its normal
resting state, not a fault, and it is reported as such. A warning is raised only when one of
the two is unavailable for some *other* reason — set to start automatically and stopped,
absent from the machine, or with a start mode the tool could not read. What actually matters
downstream is whether the certificate reached the store, and the certificate inventory
reports that directly.

**Certificates** — every certificate the user has, across **twelve stores**, not only the
smart card ones:

| Hive | Stores |
|---|---|
| `CurrentUser` | `My`, `CA`, `Root`, `TrustedPeople`, `AddressBook`, `Trust`, `Disallowed` |
| `LocalMachine` | `My`, `CA`, `Root`, `TrustedPeople`, `Disallowed` |

Only a certificate in a personal (`My`) store can be presented to a server. The other
stores are collected precisely so that a certificate imported into the wrong place shows
up instead of being silently absent — a common support case that reproduces the exact
three-browser symptom.

Certificates in a personal store, plus any certificate holding a private key anywhere, get
the full treatment: subject, issuer, serial number, thumbprint, validity, *Client
Authentication* usage, and two separate chain builds — one **without** and one **with**
revocation checking, to separate a chain problem from "CRL/OCSP unreachable".

Local chain status is reported as **advisory, never disqualifying**. Validating the client
certificate is the server's job: a browser does not need a locally trusted chain in order
to present one, and an enterprise or device certificate whose root is absent from the
user's trust store is entirely normal. The tool therefore separates the cases:

| Chain status | Severity | Why |
|---|---|---|
| `PartialChain` — an intermediate is missing | warning | Two real consequences: when the server restricts which authorities it accepts, the client matches its certificate's chain against that list and a chain that stops short can fail to match; and the client may not send the missing intermediate, leaving the server to supply it or reject the handshake. |
| `UntrustedRoot` — chain builds, root not trusted here | info | Normal for private/enterprise CAs and device certificates. Whether the client certificate is trusted is decided by the server. |
| anything else | info | Recorded for completeness. |

Trust anchors and intermediates are listed but deliberately **not** chain-built: the
revocation pass makes a network call per certificate and would stall the run on a slow
link. They appear in a collapsible section of the report and in full in `data.json`.

For every certificate holding a private key, the tool also reports **where the key lives** —
smart card, TPM, or software — read from the certificate's key-provider property. That
property is metadata, so reading it never touches the key and can never trigger a PIN
prompt. The raw provider name is always shown, including when it matches no known pattern,
because third-party middleware ships KSP names that do not contain "Smart Card".

**Server probe** — the accepted-CA list, the negotiated TLS version, the server certificate,
and its **subject alternative names**. The SAN list is worth reading: it shows every host the
certificate covers, which frequently reveals that the URL under test shares a certificate —
and therefore an endpoint — with sibling environments. Reading it needs care, because
extension `2.5.29.17` has no typed reader in .NET Framework and `Format()` labels each entry
in the *Windows UI language* (`DNS Name=` here, `Nome DNS=` on an Italian machine). Only the
value after `=` comes from the certificate, so the label is discarded. Under TLS 1.3 the raw
probe cannot read the certificate at all, and the SAN is taken from the Schannel connection
instead.

**Browsers** — which certificate each browser selects automatically, for which sites. See
below; plus the Firefox `security.default_personal_cert` and `security.osclientcerts.autoload`
preferences for each profile, and the presence of a `policies.json`.

### Automatic certificate selection, per site

Chrome and Edge can be told to pick a client certificate with no dialog. The rule lives in
`AutoSelectCertificateForUrls`, a numbered list of JSON strings binding a URL pattern to a
certificate filter:

```json
{"pattern":"https://[*.]site1.com","filter":{"ISSUER":{"CN":"Some CA"}}}
```

The tool enumerates all six locations — `HKLM` and `HKCU` × Chrome, Edge, Chromium — and for
each rule reports the pattern, the decoded filter, and **which certificates in the store the
filter actually selects**. That last column is the point: a rule naming an issuer that has
since been renewed matches nothing, and a browser that matches nothing shows *no dialog and
sends no certificate*. From the user's seat that is identical to the site having stopped
asking — which is precisely the reported symptom, so it is raised as `critical`.

Filter semantics follow Chromium: every field named under `ISSUER` / `SUBJECT` must match,
`O` and `OU` may appear several times in a DN and match if any occurrence is equal, and an
empty filter selects any certificate. Rules that fail to parse are reported as unreadable
rather than skipped.

`-CheckUrls` answers the same question for sites other than the one being diagnosed:

```bash
powershell -NoProfile -ExecutionPolicy Bypass -File .\Diag-SmartCardTLS.ps1 -Url https://site.example.com -CheckUrls https://www.site1.com,intranet.example.org
```

Each URL is reported **per browser family**, because the two fail in the same visible way by
different routes: for Chrome/Edge, *no rule → the browser asks*, *auto-selected without a
dialog* (with the certificate named), or *rule matches but selects nothing*; for Firefox,
*nothing remembered → the dialog is shown*, *remembered → used without a dialog* (with the
certificate named), or *unknown* when a list could not be read. Where several Chromium rules
match one host, all are listed and none is declared the winner: Chromium resolves overlaps by
pattern specificity, not registry order, so naming one would be a guess.

### Policy delivered by cloud management

Chrome Browser Cloud Management and Google Admin user policy **never reach the registry**, so
a registry-only check cannot tell a clean machine from an unchecked one. Chrome caches that
policy on disk instead, under the User Data tree, and the tool reads those caches:

| Location | Scope |
|---|---|
| `<User Data>\Policy\...` | machine level |
| `<User Data>\<Profile>\Policy\User Policy` | that profile's signed-in user |

The cache is an undocumented protobuf. Protobuf stores field **numbers**, not names, so a
policy cannot be located here by its name — but string *values* are held verbatim as UTF-8,
and an `AutoSelectCertificateForUrls` entry is itself a JSON string of the shape
`{"pattern":...,"filter":...}`. That shape is distinctive enough to find directly, by
scanning for it and matching braces to pull out the complete object (a regex cannot balance
the nested `filter`). Anything found is fed through **the same** parsing, filter matching and
verdict path as a registry rule — a rule found in a cache must not be judged by a second,
less-tested code path — and appears in the rules table with its scope shown as the cache.

**This confirms a rule; it cannot prove there is none.** A rule stored differently would be
missed. `chrome://policy` and `edge://policy` remain authoritative, and the report says so
next to the result rather than as a blanket disclaimer.

> **Privacy.** These caches also hold the signed-in account address, device identifiers and
> every other cloud policy value — extension lists, internal URLs, power settings. Only the
> matched JSON objects are ever extracted; there is deliberately **no general strings dump**,
> because this output travels to a ticket. Verified: no account address or device identifier
> from the caches appears in `report.html` or `data.json`.

### Firefox: remembered per-site certificates

Firefox has no *administrative* per-site rule — no `AutoSelectCertificateForUrls`, in prefs or
in `policies.json` — and `security.default_personal_cert` is a single global switch. But the
**user** can bind a certificate to a site: ticking *"Remember this decision"* in the
certificate dialog writes a per-site, persistent entry, and Firefox then sends that
certificate to that host without ever asking again.

That entry is **not** in `prefs.js` and **not** in `about:config`. It lives in
`ClientAuthRememberList.bin` in the profile — a binary file — so any check that reads only
preferences will miss it entirely and wrongly report Firefox as clean.

The tool parses it per profile and resolves each entry against the store:

| Case | Level | Why |
|---|---|---|
| A certificate is remembered for the site | `warning` | No dialog is shown. If it is the wrong certificate, the site refuses an identity the user was never asked about. |
| The remembered certificate is **no longer in the store** | `critical` | A renewed or replaced card produces this. |
| The entry names **no certificate** | `critical` | Nothing is sent and nothing is asked. |
| The file cannot be parsed | `inconclusive` | Reported as *unknown*, never as "nothing remembered". |

Entries are keyed by host and valued by Firefox's `dbKey`: eight reserved zero bytes, two
big-endian 32-bit lengths, then the certificate's serial number and its issuer DER. Serial
plus issuer names exactly one certificate, and the issuer is compared as DER rather than as
text for the same reason the CA-list matching is.

The record layout (1286-byte records, 256-byte key at +6, 1024-byte value at +262) is derived
from observation rather than documentation. It is validated before use, and a file that does
not fit is reported as **unparsed** — never as "no certificate remembered". Confusing those
two would invent an all-clear on the exact setting under investigation.

#### Undoing it

When an entry is found, the report prints step-by-step instructions — through the Firefox
interface, and by hand with the full path to the file, which always works. The manual route
says plainly that renaming the file clears the remembered choice for **every** site in that
profile, not only the one under investigation.

**Instructions rather than a button, deliberately.** Three reasons, in order of weight:

- A `.cmd` inside the archive risks the **whole attachment** being stripped or quarantined by
  a mail gateway or ticket system — and travelling through those is the archive's entire job.
- A page cannot open `about:preferences` anyway: Firefox refuses `about:` URLs that come from
  web content, and the report may well be read in Chrome or Edge, from which Firefox cannot
  be reached at all.
- The report carries **no JavaScript at all**. It is a static document meant to pass
  scanners; inline script is one more reason for one to hold it back.

Typing the address into the address bar takes about as long as clicking, and costs none of
the above.

The report points at **`about:preferences#connectionSecurity`** — the sub-pane that actually
holds the certificate settings. Verified against the installed build rather than assumed: in
Firefox 153 `browser/omni.ja`, `preferences.js` declares

```js
connectionSecurity: { parent: "privacy",
  groupIds: ["httpsOnly","networkProxy","privacyPanel","browsingProtection","certificates"],
  replaces: "privacy" },
```

with no visibility gate, unlike other panes of the redesigned settings. Older builds have no
such anchor, so `about:preferences#privacy` is given as the fallback, and the
`Ctrl+Shift+Del` → **Site settings** route is offered alongside because it is identical in
every version.

**Limitation.** A rule delivered by cloud management (Chrome Enterprise, Intune) may not
appear in the registry. `chrome://policy` and `edge://policy` remain authoritative, and the
report says so where no rule is found.

**Network** — WinHTTP proxy, WinINET proxy, PAC file URL, and above all the **proxy actually
used for this URL** (with the PAC resolved); DNS resolution.

**Server** — the core of the tool. Two probes:

1. A **raw TLS 1.2 handshake**, written byte by byte, which reads the `CertificateRequest`
   message in cleartext and extracts the **list of certificate authorities the server
   accepts**. This is the equivalent of the *Acceptable client certificate CA names* block
   from `openssl s_client`, without needing openssl.
2. A **normal Schannel connection**, which gives the version actually negotiated and the
   server certificate as the browser sees it — which is how TLS inspection is detected.

Both go through `CONNECT` when a proxy is configured, and the report always states **which
path was used** (direct, or via a named proxy).

## The verdict

The tool compares the **DER-encoded DNs** of the authorities the server accepts against the
issuer of every certificate on the machine and the subject of every link in its chain. The
comparison is binary, not textual. Possible conclusions:

Findings marked as background detail are pulled out of **Conclusions** and folded into a
closed `<details>` block at the very end of the report, behind a `+`. Local certificate-chain
results go there: a chain that does not build locally never decides whether a browser offers
a certificate — the server decides that — so it is context, not a conclusion. Nothing is
lost; the folded block carries the same detail, evidence and action, and `data.json` is
unchanged. The block is native HTML with a CSS marker, so the report still contains no
script.

| Conclusion | Meaning |
|---|---|
| **No certificate matches the accepted CAs** | The most likely explanation of the symptom. Since no certificate can match, no browser shows a selection dialog. A PKI renewal on one side without updating the other. → PKI team + site owner. |
| **The server requests no client certificate** | Complete handshake, no `CertificateRequest`. Neither the card nor the machine is at fault. → site owner or network team. |
| **N certificates match** | The dialog *should* appear. The cause is downstream: automatic selection policy, Firefox setting, client authentication cache. |
| **CA list unreadable — the server requires TLS 1.3** | Under TLS 1.3 the `CertificateRequest` is encrypted. **No conclusion is issued**, because "no request" and "unreadable" are indistinguishable. Use `chrome://net-export` or `openssl s_client -tls1_2` instead. |
| **The proxy requires authentication (407)** | The probe cannot traverse the proxy. This is not a connectivity problem on the machine — the browser authenticates normally. No conclusion about the site. |
| **TLS inspection detected** | The server certificate is issued by an inspection appliance rather than the public CA of the site. Breaks client authentication silently across all browsers. → have the domain added to the bypass list. |
| **A usable client certificate is in the wrong store** | The certificate has a private key and Client Authentication usage but sits outside a `My` store. No browser looks there, so it is never offered — indistinguishable from the certificate being missing. → re-import it into Current User > Personal. |
| **A user certificate in the Untrusted store** | One of the user's own certificates sits in a `Disallowed` store, where Windows marks it explicitly distrusted. Raised only when the certificate has a private key or Client Authentication usage — a managed machine routinely carries Microsoft's distrusted-CA list there, which is reported as information instead. |
| **Client certificate in the machine store** | Reported as information only. Whether a browser running as this user can use a `LocalMachine\My` certificate depends on private-key ACLs, which this tool does not read. |

Every conclusion cites **the facts it rests on** — the CA list, the issuers compared, the
network path — so the technician can overrule it when the context warrants.

## What it does not do

It cannot read the CA list under TLS 1.3, and it says so rather than guessing. It does not
test from another machine, with another card, or over 4G: those three isolation tests remain
manual, and the script asks them as guided questions so the answers are captured with
timestamps — or reads them from `guided-answers.json`. It repairs nothing, and changes no
registry key, service, certificate or browser setting; the only file it writes outside its
output folder is that answers file. The card's private key is used in exactly one place,
the opt-in `-LiveAuthTest`, and never otherwise.

---

## Before sharing the report

It contains the machine name, the session identifier, the site URL and the distinguished
names of the certificates. Read it before attaching it to a ticket. The HTML report carries
this reminder at the top.

The `certificates\` folder deserves its own look. It holds no private keys, but a public
certificate still carries the full identity of its holder — on an Italian TS-CNS or a
national eID that includes the fiscal code and date of birth. If that is more than the
recipient needs, delete the folder before sending, keep only `bundle-personal.pem`, or run
with `-NoCertExport` in the first place.

## Technical notes

**Byte arithmetic.** In PowerShell 5.1, `[byte] -shl 8` returns a `[byte]` and **truncates
the result to zero**. Every 16- or 24-bit length read therefore goes through `Get-U16` /
`Get-U24`, which force `[int]`. A regression here raises no error: it desynchronises TLS
record parsing and leads to wrongly concluding "the server requests no certificate". Do not
introduce any other `-shl` into the file.

**Reserved variables.** `$Host` and `$Matches` are PowerShell automatic variables. The script
uses `$targetHost` and `$matched` instead; keep it that way when editing.

**`certutil` needs `-silent`.** Both `certutil` calls pass `-silent`. Without it, `certutil`
opens the card while merely listing the store and raises a PIN prompt mid-run. No PIN held
by this process can suppress that: `certutil.exe` is a separate process with its own key
handles.

**The transcript header leaks command lines.** `Start-Transcript` writes a `Host Application:`
header line containing the hosting process's *entire* command line. Anything an operator put
there — a PIN, a token, a password — would travel to the ticket inside `session.log`. The
header is written before the script can intervene, so the arguments are stripped after
`Stop-Transcript` and before the folder is zipped; the executable path is kept, the rest is
replaced with `[arguments redacted]`. Do not remove that cleanup.

**Zip entry names.** `ZipFile.CreateFromDirectory` on .NET Framework stores Windows
backslashes in entry names, which the ZIP specification does not permit. Windows tolerates
it; macOS, Linux and most ticketing systems do not, and the `certificates\` subfolder then
extracts as flat files with literal backslashes in their names. The archive is therefore
built entry by entry with forward slashes. Do not simplify it back.

**The `Offerable` invariant.** Since the tool now collects certificates from twelve stores,
the matching engine must consider only those a browser could actually present. Every
certificate record carries an `Offerable` flag, computed as
`store is personal AND client auth AND has private key AND not expired`, and the verdict
engine filters on that flag alone. This is structural, not incidental: the store table
marks the ten non-personal stores `Personal=$false`, and the lightweight records for trust
anchors hard-code `Offerable=$false`. If you ever widen the store list, keep both
properties correct — a private-key certificate in `AddressBook` counting as a match would
turn a correct "no certificate matches, escalate to PKI" into a wrong "one matches, go
hunt the browser cache".

The certificate-policy fields (`PolicyOids`, `IsCns`) are deliberately **outside** this
invariant. They label and order; no verdict reads them.

**Certificate policies: qualifier OIDs are not identifiers.** The policies extension
(`2.5.29.32`) carries policy OIDs, and each may carry *qualifiers*. Two OIDs from RFC 5280
§4.2.1.4 look like identifiers but are not:

| OID | What it actually means |
|---|---|
| `1.3.6.1.5.5.7.2.1` | `id-qt-cps` — "a CPS pointer follows" |
| `1.3.6.1.5.5.7.2.2` | `id-qt-unotice` — "a user notice follows" |

They are grammar tokens announcing the *shape* of what comes next, emitted by every CA that
attaches either. They identify nothing about the holder, so the parser excludes the whole
`1.3.6.1.5.5.7.2.*` arc. Selecting certificates on one of them would keep unrelated
certificates and drop cards whose CA publishes a CPS pointer only.

The identifying value on the Italian TS-CNS seen so far is the policy OID `1.3.76.16.2.1`,
whose own notice text names the CNS project. That is an observation from the cards to hand,
not a verified registry entry covering every Italian issuer, so the notice text
(`National Service Card` / `Carta Nazionale dei Servizi`) is matched as well and either is
sufficient. `1.3.76.36.1.1.4` is *not* used: its CPS pointer resolves to InfoCert, so it is
issuer-specific and would exclude TS-CNS cards from other CAs.

**Reading the policies extension.** .NET Framework has no typed wrapper for `2.5.29.32` —
there is no `X509CertificatePolicyExtension` to match `X509EnhancedKeyUsageExtension` — so
`Format($true)` is the only route short of an ASN.1 parser. Its **labels are localised by
Windows** and vary between machines: the same certificate reads `Explicit Text:` on one and
`Notice Text=` on another. Only the OIDs and the notice text come from the certificate
itself. The parser therefore anchors on neither label: it captures every OID-shaped string
of four components or more, drops the qualifier arc, and matches the notice text directly.
Do not reintroduce a label-anchored regex.

For diagnosis, note that the key provider answers a different and usually more useful
question. A policy OID says what a certificate *claims to be for*; `KeyKind` says **where the
key lives** — and when the complaint is "the card is not offered", that is the question.

## Licence

[MIT](LICENSE) — Copyright (c) 2026 Francesco Papini.

The software is provided "as is", without warranty. Note what that means for this
particular tool: it is read-only on the system and never handles a PIN, but the output it
produces contains personal data — certificate distinguished names, and PEM exports carrying
the full identity of their holder, fiscal code and date of birth included on a TS-CNS. Read
a report before attaching it to a ticket. See *Before sharing the report*.
