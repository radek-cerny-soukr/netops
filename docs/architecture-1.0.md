# NetOps 1.0 architecture

One product and one container contain Core, Helper, Auditor and Admin. Their existing engines and measured device contracts are retained. All roles share the hashed production closure in `requirements.lock`, FastMCP 4.2.4 and MCP 2.3.0. Every change to dependency versions must resolve and test the entire closure again.

FastMCP remains pinned to 4.2.4. The FastMCP 4.2.5 compatibility attempt against the NetOps 1.0.13 baseline recorded on both amd64 and arm64 that the discovery response advertised change notifications for tools, prompts and resources, plus resource subscriptions, while `subscriptions/listen` returned no response headers within five seconds through the HTTPS gateway. Before raising the pin, require a gateway test on both architectures that compares the advertised capabilities with actual subscription behavior. If subscriptions are advertised, the test must receive the subscription acknowledgement and the advertised notifications. When subscriptions are unsupported, discovery must report them as unsupported and the request must return the corresponding protocol error.

The image uses a pinned multiarch Python 3.15.3 / Alpine 3.24 base. A short privileged bootstrap prepares state and starts the workers. Gateway, Helper, Auditor and Admin run as UID/GID 51000 through 51003 respectively, with empty capability sets and no-new-privileges. Helper and Admin share a supplementary group for target locks. IPC authenticates peer UIDs in both directions. The runtime never mounts the Docker socket or uses host networking.

With the default container user, the health launcher switches to 51000 before loading the CLI. Connection details, CA export, token operations, capture, intent checks and audit reads also run as the gateway user. Operator workflows spanning private directories can require privileged setup before switching to the appropriate service account. See the [container controls](security/cis-docker-benchmark.md).

The instance lock prevents two servers from using the same state. A server starts only on state of its own release: state of another release is refused, and an existing instance moves to a new release by [export and import](transfer.md). The `instance_start` audit event names the version. Keep the original volume for [rollback](quickstart-1.0.md#rollback).

### State encryption

The host file `netops-key/state.key` holds 32 random bytes encoded in base64. Only its identifier is stored in `gateway/state-key.json`. The bootstrap supplies the same HKDF-SHA256 derived key to the gateway and each worker through private files on the runtime tmpfs. AES-256-GCM protects the role vaults, including delegated Auditor vaults, current and retired CA keys and stored token values in the volume and its backups. The gateway needs the CA key for certificate renewal. Role separation depends on directory ownership and mode 0700. A full volume backup still contains plaintext secrets, including the reusable `server.key`, the Helper pseudonym root and Admin's `secret-tag.key`. It can also contain a private notification topic and the FortiADC history key when stored in the volume. Keep the archive private and [back up the state key separately](quickstart-1.0.md#back-up-and-restore-state).

### Startup and transport

The native image entrypoint preserves a pending SIGTERM across exec before Python startup. The Python launcher installs its stop handler and unblocks the signal before importing the CLI or starting role workers. The native entrypoint execs Python directly and leaves no supervisor process; it blocks SIGTERM only for serve, while other commands keep their normal startup. Startup cancellation joins its owned role-list RPC before exit; once gateway startup owns the stop signal, normal audit shutdown applies.

The HTTPS gateway is the single MCP endpoint of NetOps and is served only over HTTPS: the MCP transport Streamable HTTP runs only over TLS, and unencrypted HTTP is not supported. It uses the existing FastMCP Streamable HTTP implementation with stateless JSON responses; the one exception is a supported call with a client `progressToken`, answered as one `text/event-stream` with the audited progress notifications and the result as the last event. The gateway audits supported MCP requests, notifications, responses and connection boundaries. It can return an admission refusal even if the audit write fails. The authenticated `GET /healthz` is not an MCP request: a successful health read is not audited (it reads local state only and reaches no device), while its query-string rejection and failure (HTTP 503) are. Requests are durable before dispatch; responses are durable before delivery. A failed response audit reports that the operation may have completed and forbids automatic retry. An incomplete final local audit record, for example after power loss during a write, blocks following operations: the gateway refuses to start and the healthcheck reports it. `netops audit recover`, run while the instance is stopped, moves only the incomplete trailing bytes of each segment to a private quarantine file in the audit directory, records the recovery in the audit and changes nothing when a complete record is invalid JSON. A syslog queue is bounded and durable before dispatch; TLS/TCP transmission does not prove receiver persistence. The forwarder sends queued records in batches of up to 512 records or 16 MiB over one TLS connection, outside the audit write lock, removes them only after the transport hand-over of the complete batch described under [Syslog delivery](#syslog-delivery), retries with backoff and reports a failing receiver once in the gateway log. Stateless HTTP does not offer long-lived server-originated SSE sessions (the event stream of a triage call ends with its result) or automatic replay of writes.

For local audit, the writer holds an exclusive segment lock through the complete write and fsync. The live health check uses a nonblocking shared lock: a locked segment is being written and is not classified as a crashed incomplete record. An unlocked incomplete record still fails health and startup; offline recovery remains explicit. A writer stuck while holding its lock is not detected by this check; health still separately verifies TLS readiness of the gateway and readiness of the role workers.

Cancellation does not abandon an audit commit: the handler waits for redaction and the durable write before propagating cancellation. A request cancelled after its audit begins records an interrupted outcome and connection end when audit storage remains available. A connection_end with delivery committed-before-send records the boundary before network delivery; if sending is then cancelled, the same correlation may also have an interrupted connection_end. Neither record proves client receipt. An interrupted dispatched operation may have completed and must never be retried automatically.

### Gateway limits

The gateway counts connections before TLS and closes excess connections immediately. The limits are 256 open connections in total and 64 per client address. Of the 256, 32 are reserved for trusted source addresses: all other addresses together hold at most 224. The reservation does not guarantee a completed TLS handshake or an operation slot. Trusted addresses may also use the shared part and keep the limit of 64 per address. The decision uses the client address right after `accept()`, before TLS. The gateway logs `netops: connection limit reached` at most once a minute.

The gateway trusts loopback inside the container (the healthcheck and commands run with `docker compose exec`), a specific `NETOPS_BIND_IP` (excluding `0.0.0.0` and `::`) and the addresses and CIDR networks listed in `NETOPS_TRUSTED_SOURCES` in `.env`, separated by commas (for example `NETOPS_TRUSTED_SOURCES=192.0.2.10,198.51.100.0/24`). An invalid entry stops `init` and the start with `NETOPS_TRUSTED_SOURCES must list IP addresses or networks …`; a change takes effect with `docker compose up -d`. Enter the address that the gateway sees, which depends on the path of the client with the default Docker setup (rootful Docker, published port, userland proxy enabled):

- A client on another machine appears with its own address. If it reaches the host through NAT, for example from a WSL or VM network, the gateway sees the address after that NAT. List these addresses in `NETOPS_TRUSTED_SOURCES`.
- A client on the Docker host that connects to a specific non-loopback `NETOPS_BIND_IP` is trusted automatically if the gateway sees that address as the source.
- A client on the Docker host that connects to `NETOPS_BIND_IP=127.0.0.1`, and a container on the host that connects to the published port, come through Docker's port proxy and appear as the gateway address of the Compose network (`Gateway` in `docker network inspect netops_default`; Docker can choose another subnet when the network is created again). They share that address and its limit of 64 connections. An instance bound to `127.0.0.1` is reachable only from the host.

When the shared capacity fills, new connections from untrusted addresses are refused. Where Docker forwards every client through one proxy address (for example rootless Docker with its default port driver), the gateway cannot tell clients apart; trusting that address would trust everyone.

Allow 10 seconds for the TLS handshake and another 10 seconds for the complete HTTP request head. For a subsequent request the head deadline starts at its first byte. Missing either deadline closes the connection. Once body reception starts, the first part and each subsequent part must arrive within 10 seconds, with 60 seconds total (HTTP 408 `request_body_timeout`). A declared body over 4 MiB gets HTTP 413 `message_size_limit` before admission.

The gateway admits up to 16 operations at once. The read token and Auditor delegations together can hold at most eight slots, leaving eight reserved for the owner. The owner can use all 16. If no eligible slot is free at admission, the gateway returns HTTP 503 `{"error":"server_busy","automatic_retry":true,"operation_may_have_completed":false}` with `Retry-After: 1`. It neither reads the body nor executes the operation. When audit is available it records a `rejection` with reason `server_busy`.

Large requests wait **before** the slot check, one at a time for the owner and one at a time for all delegated callers together. A request that cannot take its turn within 10 seconds gets the same HTTP 503 `server_busy` even if operation slots are free. Each admitted request holds its place through receipt, audit and dispatch. A single decimal `Content-Length` of at most ten digits qualifies as small up to and including 64 KiB (65,536 bytes). Larger bodies, transfer encoding and ambiguous lengths use the large-request path. A missing length also takes this path except for HTTP/1.0 or HTTP/1.1 GET, HEAD and OPTIONS.

Send one JSON-RPC object. For a batch or invalid JSON-RPC object rejected by the MCP transport, HTTP 400 carries code `-32602` and the fixed message `Invalid JSON-RPC message: send one JSON-RPC request object; batches are not supported`. Neither the reply nor its response audit record echoes input or validator details. The separate request record still follows normal redaction. Malformed JSON caught earlier gets HTTP 400 `invalid_json`.

An authenticated connection cancelled while waiting for admission records admission_cancelled and connection_end with delivery not_started. If it is cancelled while its body is still being read, request_body_cancelled records that the body is incomplete, the received byte count and that no operation executed, followed by connection_end. These cancellation records contain method and path but no headers, body fragments or inferred MCP parameters. They do not claim that a complete request was received. An admitted request has 60 seconds to deliver its complete body; when that deadline expires, the gateway records rejection with reason body_timeout, complete_body false, the received byte count and operation_executed false, with method and path but no headers or body fragments, answers HTTP 408 with Connection: close and releases the slot and, for a large request, the lane without dispatch.

After a complete authenticated large MCP request is durably audited, the gateway checks for an already observable client disconnect before tool validation or dispatch. The observation has a fifty-millisecond timeout; any cancelled receive call remains owned until it finishes, before dispatch or release of the admission slot. An observed disconnect retains the full redacted request, then records client_disconnect with phase before_dispatch, complete_body true, the received byte count and operation_executed false, followed by connection_end with delivery not_started. Cancellation during this check follows the existing request/interrupted/connection_end path and reports that no operation was dispatched. This check does not prove eventual client receipt.

Shutdown waits for admitted handlers, cancelled admission waiters and their audit records before recording instance_stop. After the server shutdown grace period, cleanup has an additional twenty-second budget. If cleanup fails or that budget expires, the process reports incomplete audit shutdown and exits with status 1; this is a crash, not proof of completed operations. Inspect the durable audit and actual device state before any retry, and use the stopped-instance audit recovery procedure if a local record is incomplete. A stop record does not itself prove client delivery or a later successful filesystem sync. In syslog mode a batch delivery in progress at stop counts toward that budget; its records stay queued until delivery completes and may be delivered again after restart. The final instance_stop record is appended after the forwarder stops and remains in the durable syslog queue until forwarding resumes on a subsequent start.

Audit JSON contains parsed protocol content, explicit redaction paths and a representation label. It is not a raw byte transcript. Known token values, secret-bearing fields, private-key blocks and documented password forms are redacted. Worker-side credential values are removed before crossing into the gateway. Device output remains sensitive. Audit output escapes terminal controls. Local retention defaults to seven days within a 256 MiB budget. The read token and all delegated Auditor profiles share half of this budget. That half stays reserved even when neither is configured. Owner, Admin and all other records share the other half. Existing segments stay in their original group. Each group rotates segments at the smaller of 16 MiB and half its allowance, reclaiming its own oldest rotated segments first. The read token and all delegated Auditor profiles together can use at most half of the syslog queue budget. A full queue blocks new operations. Disk budgets must be checked against measured workload before deployment.

The Helper bridge retains enrollment, device host-key checks, per-target authorization, rate limits and output sanitization. Credentials are loaded only by the Helper worker. The old host firewall/egress setup is absent. SNMP is active only as SNMPv3 authPriv (SHA256, AES128) through the target's `snmp_credential`, within its UDP egress scope; SNMPv1, SNMPv2c, noAuthNoPriv and authNoPriv are not supported. FTP/FTPS operations are explicitly refused. ICMP uses unprivileged datagram sockets. Admin and Auditor use their existing engines and protected role data. No network device is enrolled implicitly.

Each role uses its private state directory as its home. The Helper keeps its existing bounded operation-summary recorder in its own private operations.jsonl (2 MB segments, five retained segments); it cannot read or alter the gateway transport audit. These summaries supplement the mandatory gateway request/response records and do not replace them. Operator workflows use the same role-owned home and permissions. Offline Admin workflows run with the gateway stopped: an allowlisted workflow name is durably recorded by a short gateway-UID preflight process, then the Admin engine uses its private operation log and change journal. Role configuration and Auditor snapshot/policy imports also require this gateway-UID intent before reading their input. Only allowlisted workflow names are recorded, without file names, command arguments or input values. This intent record is not a gateway MCP response or a completion receipt. Audit preflight and private-log write failures refuse device writes. Local preflight detects an incomplete final record but does not revalidate complete historical JSONL records or prove freedom from privileged tampering.

The instance CA is private, constrained to the configured DNS subtree, with all IPv4/IPv6 names explicitly excluded and stored outside the image. The server leaf lasts seven days and renews with the existing server key, avoiding a partially replaced key/certificate pair. The instance CA is valid for 730 days from init or its last rotation. Renewal of the server certificate is attempted when it has two days or less left; once the CA expires within seven days, that renewal is refused and the instance stops, and with `restart: unless-stopped` every restart fails the same way. When the running instance stops for this reason, its container exits with status 0; each later start is refused and exits with status 2. `connection` and the gateway log warn from 30 days before expiry, and the healthcheck reports the instance unhealthy from 14 days. `netops ca rotate`, run while the instance is stopped, records its start in the mandatory audit before any change, issues a new CA under the same name constraints and a new server key and certificate, keeps the previous pair in a private retired directory of the state volume and records completion; the token and role data are unchanged. The gateway and the healthcheck verify that the CA and server key and certificate files match before serving, so an interrupted rotation stops the instance with guidance to rotate again. Clients must then trust the new CA; clients that trust only the previous CA refuse the connection. Token rotation is an operator action; authorization is rechecked before response delivery. Init never prints the token and preserves existing identities on repeat.

Functional qualification runs CI suites, including device operations, against the candidate image on amd64 and arm64. Both `minor` and `major` releases require a blind installation on Debian amd64 and a transfer from the preceding release by export and import on amd64 (`transfer-amd64`). The acceptance manifest’s `scope` can require additional installations. Only `major` releases require end-to-end checks with both MCP clients. Import or SDK smoke tests are only their stated evidence scope. Confirmed relevant vulnerabilities, missing tests and failed installation paths block release.

## Unauthenticated request rejection

The gateway checks the bearer token and HTTPS before reading any request body or acquiring an operation slot. Rejected clients cannot consume the durable operation-audit budget or rotate its history. Bodies, headers and paths are intentionally not retained. Denials of requests that reach the gateway application are aggregated into a separate fixed-size private rejection summary (rejections.json), exposed by netops audit stats: `authentication_required` counts a missing or wrong token and `https_required` an authenticated request that did not arrive over HTTPS. A connection that fails before the application is not counted: plain HTTP sent to the HTTPS port fails in the TLS layer and leaves no line in `docker compose logs netops`, and an invalid HTTP request sent inside TLS is logged there as `WARNING:  Invalid HTTP request received.`. In the summary, the first denial is persisted immediately, later counts at most once per 60 seconds and on graceful shutdown. A crash can lose the latest 60 seconds of denial counts. The summary is local and does not claim a complete per-request transcript or independent syslog protection. Supported authenticated MCP messages continue to receive complete redacted request/response audit with durable ordering.

## Syslog delivery

Every audit record, including a small one, is encoded as numbered parts. The persistent 32-lowercase-hex UUID in its queued filename is the record identity across retries. Original queued bytes, including the final LF, are split into consecutive 1024-byte chunks; the final chunk contains 1–1024 bytes. The existing maximum record remains 8 MiB, at most 8192 parts indexed from zero.

Each RFC5424 message has the fixed 55-byte UTC header and a compact ASCII JSON MSG with exactly `schema`, `record_id`, `part`, `parts`, `sha256` and `data_b64`. The schema is `netops-syslog-part/1`; SHA256 covers the complete original record and standard padded base64 carries each raw chunk. The largest encoded message is 1618 bytes including its header, below the enforced 2048-byte cap. RFC5425 framing adds the decimal message length and one space. The sender calculates its timeout from all actual framed bytes, including headers, envelopes, base64 and count prefixes.

For SIEM deduplication use (`record_id`, `part`) in MSG rather than the whole line, because the RFC5424 header contains the send time, which can change on retry.

A batch is handed over when TLS verifies the receiver, every frame is passed without error and NetOps attempts orderly TLS closure. The existing tolerated TCP EOF after our close_notify remains. This is transport hand-over; it provides no receiver application or durable-storage acknowledgement. A connection, certificate, send, reset or timeout failure retains every complete queued record in the batch, including records whose prefix may already have arrived. A retry resends the complete records with the same UUID, part mapping and SHA; its timestamp may change. Only successful transport hand-over removes the whole batch. The existing disk budget, backoff and admission rules remain.

A receiver must filter RFC5424 APP-NAME exactly equal to `netops` into a dedicated append-only part archive, preserving each original MSG byte string followed by one LF. Keep other applications and older NetOps 1.0 full-record archives separately. NetOps must have no authority to change retained receiver data. Preserve existing archives during cutover; configure and verify the new archive before the first 1.0.1 start, which also sends any queued 1.0.0 records in the part format. The receiver must discard an incomplete frame left by a restart or a connection reset instead of storing it: a partial line stored before a record is complete makes the reconstruction of every record that completes only after that line fail with exit 2, and records completed earlier report `late_invalid` (exit 3); a full NetOps 1.0 message stored in the part archive by mistake has the same effect.

Reconstruction selects one explicit ID and follows receiver archive line order. Before completion, conflicting parts or metadata and invalid/unattributable rows are errors. The first complete consistent set with a valid whole SHA freezes the original byte sequence immediately, at its completion line. Later selected conflicts or invalid/unattributable rows produce typed line warnings and cannot change those bytes. Valid identical retries are idempotent, including another compact key order. A unique string ID belonging to another record is isolated before validating its other fields; duplicate, missing or non-string IDs cannot be attributed. Selected envelopes require bounded compact ASCII, exact fields and types, including bool not being an integer.

The offline command `netops audit reassemble --record-id <32-lowercase-hex>` reads only MSG JSON-lines from stdin and requires no initialized instance, configuration, vault or service. It continues to EOF after freezing, emits the original bytes only after successful input consumption, and does not alter the source archive. Exit 0 means clean reconstruction; exit 3 emits the same frozen bytes plus warnings; exit 2 emits no record bytes on an argument, validation or input-read error, even after completion or warnings. A stdout write failure also ends with exit 2 and can leave a partial new output file; preserve that file and the original archive for inspection.

Warnings are compact ASCII JSON-lines on stderr with exactly `schema`, `code` and `line_number`. Schema is `netops-syslog-reassembly-warning/1`; codes are `late_conflict` for a valid selected part inconsistent with the frozen set and `late_invalid` for a later invalid/unattributable row. Original line numbers and archive order are retained. Errors include the stable `netops: reassembly_argument_error line_0`, `netops: reassembly_validation_error line_N` or `netops: reassembly_read_error after_line_N` prefix. Only missing/incomplete EOF uses `reassembly_validation_error after_line_N`; a wrong whole SHA fails at the completion line, even if it is the last line. Read locations count successfully consumed original input lines; no operating-system error text is copied.

The Python `decode_messages(messages, record_id, *, on_warning=None)` API still returns bytes. An optional callback receives `ReassemblyWarning(code, line_number)`; without it the bytes are preserved but the caller does not collect warnings. Callback and input-iterator exceptions propagate unchanged. CLI always installs its callback and stores only a warning boolean, not an unbounded warning list.

F20/F21 remain unchanged: records are not silently truncated, and later appended conflicting data cannot invalidate a record already accepted by an independent receiver whose archive NetOps cannot modify. SHA detects damage, not the authenticity of data controlled before completion. Events suppressed before sending cannot be detected from this archive.

Native E2E checks on arm64 and amd64 verified that the actual storage of default-limit rsyslog 8.2504 and 8.2512 with the gtls and the ossl driver and of syslog-ng 4.12 preserves the original MSG+LF, with each receiver running in a container; receivers installed as host services were not part of these checks. Unit framing/reassembly tests establish neither receiver storage fidelity nor durable acknowledgement. No 9 MiB maxMessageSize/MaxFrameSize workaround is required by the new bounded sender. The old 1.0 enlarged-limit receiver evidence remains historical.

For rsyslog with the gtls driver, this TLS/MSG-only configuration uses the existing certificate locations and default size limits:

~~~
global(DefaultNetstreamDriver="gtls"
       DefaultNetstreamDriverCAFile="/etc/rsyslog.d/netops-tls/ca.pem"
       DefaultNetstreamDriverCertFile="/etc/rsyslog.d/netops-tls/srv.pem"
       DefaultNetstreamDriverKeyFile="/etc/rsyslog.d/netops-tls/srv.key")
module(load="imtcp" StreamDriver.Name="gtls" StreamDriver.Mode="1" StreamDriver.AuthMode="anon")
template(name="netopsmsg" type="string" string="%msg%\n")
ruleset(name="netopsparts") {
  if $app-name == "netops" then {
    action(type="omfile" file="/var/log/netops-audit-parts.jsonl" template="netopsmsg" fileCreateMode="0640")
  }
}
input(type="imtcp" port="6514" ruleset="netopsparts")
~~~

For rsyslog with the ossl driver, only the driver name changes:

~~~
global(DefaultNetstreamDriver="ossl"
       DefaultNetstreamDriverCAFile="/etc/rsyslog.d/netops-tls/ca.pem"
       DefaultNetstreamDriverCertFile="/etc/rsyslog.d/netops-tls/srv.pem"
       DefaultNetstreamDriverKeyFile="/etc/rsyslog.d/netops-tls/srv.key")
module(load="imtcp" StreamDriver.Name="ossl" StreamDriver.Mode="1" StreamDriver.AuthMode="anon")
template(name="netopsmsg" type="string" string="%msg%\n")
ruleset(name="netopsparts") {
  if $app-name == "netops" then {
    action(type="omfile" file="/var/log/netops-audit-parts.jsonl" template="netopsmsg" fileCreateMode="0640")
  }
}
input(type="imtcp" port="6514" ruleset="netopsparts")
~~~

For syslog-ng, this complete configuration file keeps the default size limits:

~~~
@version: 4.12
source s_tls6514 {
  syslog(transport("tls") port(6514)
    tls(key-file("/etc/syslog-ng/netops-tls/srv.key") cert-file("/etc/syslog-ng/netops-tls/srv.pem") peer-verify(optional-untrusted)));
};
filter f_netops { "${PROGRAM}" eq "netops"; };
destination d_netops_parts { file("/var/log/netops-audit-parts.jsonl" template("${MSG}\n") perm(0640)); };
log { source(s_tls6514); filter(f_netops); destination(d_netops_parts); };
~~~

Set `@version` to the installed syslog-ng version and verify the stored bytes again.

Verify the actual stored bytes, including any parser-added leading whitespace, against the sender MSG before using this template. A template example or syntax check is not that evidence. Keep the original archive unchanged if verification fails; do not trim or normalize it to manufacture a valid part archive. The receiver certificate must match the configured DNS host; for a private CA supply its public certificate as `ca_pem` through `configure syslog`. The previously observed Ubuntu AppArmor certificate-directory restrictions still apply.

Check the receiver's effective service identity after privilege drop. Its certificate directory needs mode 0750 owned by root and the service group; the CA/certificate/key files need 0640 with the same ownership; the new archive needs 0640 owned by the service account/group. Parents must permit traversal, the daemon must read its TLS material and append its own archive, and NetOps must have no authority to alter retained receiver data. Preserve existing archives while adjusting ownership. Validate configuration and actual TLS/storage behavior as that service identity before relying on external audit protection.

## Fortinet SSH

FortiOS and FortiADC SSH workflows use one pinned session per operation and account. Core validates the enrolled public key against its fingerprint before opening the session. The caller runs its bounded sequence over that session and closes it at the end. Admin uses distinct write and check sessions on both platforms. FortiOS Auditor reads the console preflight and configuration in the same session.

## Operation outcomes

The common MCP boundary preserves structured results and marks refused/failed operations with `isError: true`. Helper `ok: false`, Admin rejected/unknown/reverted/revert-failed execution outcomes, failed readiness and unknown operation lookups are errors. Successful `admin_status` reads of previously failed operations and Auditor queries with findings remain successful queries. Unknown writes must be investigated using request/change identity and actual device state, never retried automatically.

Only root metadata declares the netops distribution/version and production dependency closure. Component directories are internal engines with regression tests and API references; their test support fixtures are not deployable components. Historical standalone metadata, installation procedures, images and SBOMs are removed from the current source tree; they remain only in the repository history.

## Helper operation summaries

These private engine records supplement the mandatory gateway audit; they cannot replace or modify it. A device operation records `status: "started"` before execution, then `status: "ok"` on normal completion; a diagnostic interrupted at its timeout adds `detail: "deadline_reached"`. A failed result with a transport class in `error_code` (for example `ssh_read`, `switch_read`, `config_read` or `fortios_diagnostics` after an SSH failure) records `status: "failed"` with that class in `detail`. After an exception, a `status: "failed"` record carries `detail` with the transport class when the SSH transport failed, otherwise the exception type, never its credential-bearing text. An operation_id correlates the two records. The bounded recorder rotates mode-0600 segments inside the Helper private directory. A logical diagnostic refusal returned as data can complete the internal call; its explicit failure is still marked as an error at the public MCP boundary.


## Full configuration rendering

The shared configuration renderer accepts an internal frozen `FullConfigPolicy` for FortiOS or FortiADC. The adapter supplies the configuration paths, field classifications and secret names for the selected firmware policy. The `full` profile masks secret values before storage. These include credential fields, SNMP community names, ENC ciphertext, password hashes and private key material. A credential classification takes priority over a public one.

The stored text can include addresses, ports, statuses, object names and references, public certificates and free-form text with embedded secrets masked. Other fields, including unlisted fields and FortiADC persistence selectors containing spaces or separators, can remain visible in `standard` mode. The default `strict` view applies a separate allowlist to fields and object names.

This is the common rendering contract. Device adapters must separately verify firmware, authorization, configuration scope and capture completeness before exposing a full snapshot. The rendered output is a diagnostic view, not a restorable backup.

The FortiOS full-profile data is version-specific for 7.6.8 build3744 and 8.0.2 build0251. It names the secret fields of each path and a list of exact secret names. Credential placeholders and PIN, OTP and seed fields are secret fields. Exact configuration paths include explicit global and VDOM wrappers. Full rendering accepts the documented mixed-case, underscore, digit and TACACS+ tokens.

The FortiOS adapter separates an identified single-VDOM scope from verified permission coverage. Identifying firmware and finishing a stream do not prove that the device account could see every configuration section. The config_read tool uses the full profile by default; redaction="minimal" is refused on FortiOS since 1.0.19. FortiADC requires redaction="full" explicitly. include_defaults selects show full-configuration instead of show, independently of the include_all opt-in for section="all".

An unlisted field with an exact secret name is masked. A name fragment such as `key` or `custom` alone does not classify the value as a credential. On FortiADC, a nonsecret `keyword` value can remain visible in `standard` mode even outside the load-balance persistence context.

Full captures report capture_complete separately from configuration_complete and visibility_limitations. A closed stream does not prove account coverage; unverified rights or VDOM coverage are reported as incomplete visibility. The FortiADC adapter removes only the verified bounded pager framing before the shared renderer and refuses residual carriage returns. Snapshot pages reuse the completed redacted capture without SSH and require the same target account, platform, section, firmware policy and defaults option. Comparisons refuse different defaults or visibility metadata. The full profile stores no credential-derived change records.

Since 1.0.18 the full profile uses [redaction version 2](security/redaction-versions.md). Its identifier includes the platform and a hash of the static policy. Snapshots from different policies cannot be compared. A change to a masked credential alone produces no visible configuration difference.

Full configuration failures use fixed categories without device values or exception text. A device refusal differs from unsupported firmware, an unverifiable identity, a stream ending inside a configuration record, malformed or unredactable output, and transport failure. Every failed capture withholds its content and creates no snapshot.

## Runtime and isolation overview

The image contains no AI agents. Clients use enrolled aliases and receive findings sourced to device output.

- **One product, one image.** A single multi-architecture image for `linux/amd64` and `linux/arm64`, pinned by digest in the release `env.example`. Core, Helper, Auditor and Admin share one dependency closure and one product version.
- **One MCP endpoint.** HTTPS only, bearer token, instance-local certificate authority with name constraints and an automatically renewed short-lived server certificate.
- **Audit before action.** MCP requests are durably recorded before dispatch and responses before delivery. The local diagnostic `/healthz` endpoint remains available during an audit failure; successful health checks are not audited. If the audit cannot be written, the operation is refused (`audit_unavailable`). The audit goes to a TLS syslog receiver (recommended) or to a local, size-limited log.
- **Role isolation.** Gateway and roles run as separate long-running processes under their own UID/GID (51000–51003), with no Linux capabilities, `no-new-privileges`, a read-only root filesystem and CPU, memory and process limits. A short start-up bootstrap uses the capabilities listed in `compose.yaml` and then drops all of them.
- **Explicit device scope.** No device is enrolled implicitly. Each role has its own inventory and credentials; MCP clients pass enrolled aliases, never device credentials.
- **Device output is untrusted data**, never instructions.
- **Safeguarded changes.** By default, MCP writes require [host approval](admin-configuration.md#approval-of-mcp-changes-by-a-person) of the stored preview. Admin uses prediction, readback by an independent check account and verified return; on Ruckus the readback uses a separate session that may use the write account. FortiOS, Extreme Switch Engine (EXOS), Cisco IOS, IOS XE, NX-OS, Arista EOS and Junos use device safeguards. FortiADC and Ruckus use compensating writes. An unknown result requires operator review before further changes.
- **Errors stay visible.** Refused, failed or uncertain operations are MCP errors (`isError`) with their full structured result.
- **Signed releases.** The checksum list is signed with Sigstore; SBOMs, vulnerability scans with written assessments and acceptance reports are covered by it.

## Security model

- **Endpoint:** a single MCP endpoint, HTTPS only, with a bearer token; unencrypted HTTP is not supported. The token is checked before any request body is read. Unauthenticated rejections are stored only as aggregate counts per reason with the first and last timestamp (`rejections.json`), without headers or bodies.
- **Instance CA:** private, constrained to the configured DNS subtree, all IPv4/IPv6 names excluded (so the server name must be a DNS name). The server leaf lasts seven days and renews automatically; the CA is valid for 730 days from init or its last rotation (`connection` shows the remaining whole days, so 729 right after init) and is rotated explicitly with `netops ca rotate`.
- **Audit boundary:** every supported MCP request, notification, response and connection boundary is audited, with requests durable before dispatch and responses before delivery. A successful authenticated `GET /healthz` is not audited (local state only, no device contact); its query-string rejection and failure (HTTP 503) are. A failed audit refuses the operation; a failed response audit reports that the operation may have completed and forbids automatic retry. Helper, Auditor and Admin configuration workflows, Admin operator workflows, Auditor imports and Auditor `run` and `collect` record an allowlisted intent through a gateway-UID preflight; `run` and `collect` also record their result (exit code and `run_id`) and may run inside the running instance via `docker compose exec` under an interprocess audit lock; Auditor `status` and token rotation do not emit that preflight event, and CA rotation and audit recovery use their own audit records.
- **Redaction:** explicit. Known token values, secret-bearing fields, private-key blocks and documented password forms are redacted; worker-side credentials are removed before reaching the gateway. Audit is parsed protocol content, not a raw byte transcript, and output is escaped for terminals. Device output remains sensitive after redaction.
- **Untrusted device output:** device text is data, never instructions; a diagnostic finding does not authorize a write, retry or another target.
- **UID separation:** gateway, Helper, Auditor and Admin have separate UID/GID, private state and credentials; local IPC authenticates the peer UID in both directions. This is process and filesystem isolation inside one container, not a boundary against the host administrator or the container runtime. The runtime never mounts the Docker socket or uses host networking.
- **TLS probe trust:** `tls_probe` verifies the peer chain and the hostname/SAN with TLS 1.2 or newer, against the system store or, per target, only against a CA file enrolled as `tls_ca_certificate` from a read-only directory; verification cannot be switched off. After failed verification, a second, unverified handshake only retrieves certificate details for diagnosis. No application data is sent, and the result stays `certificate_verified: false`.
- **Syslog over TLS:** the bounded, durable syslog queue sends to a verified TLS receiver. A successful delivery is a TLS transport hand-over, not a receiver acknowledgement; a full queue blocks new operations.
- **Fail-closed:** an unwritable audit, an incomplete final local audit record, a full syslog queue, a second instance on the same state or state of another product version or state schema stops operations instead of continuing silently. NetOps 1.0.24 refuses a 1.0.23 state volume. Export the stopped 1.0.23 instance, import into an empty 1.0.24 instance before its first start and re-enroll the listed Admin devices. There is no downgrade.
- **CIS:** the container architecture and the release tests are inspired by the recommendations of the CIS Docker Benchmark; NetOps does not claim compliance with CIS.

Details: [Architecture](architecture-1.0.md) · [Security policy](../SECURITY.md) · [CIS Docker Benchmark mapping](security/cis-docker-benchmark.md)

## Vendor plugins

NetOps is a modular monolith. Core registers seven built-in plugins. Each owns
the device-specific rules for its family, from identity and command syntax
through parsing, masking, audit checks and change plans. The same registry
serves all roles. Plugins run inside the calling process and use services
provided by that role.

| Plugin | Platforms and scope |
|---|---|
| Fortinet (`ft`) | FortiOS, including managed FortiSwitch and FortiAP observations through the controller, and FortiADC with its own diagnostics and object rules |
| Extreme (`xt`) | Switch Engine and Fabric Engine, with separate command sets and port conventions |
| Linux (`lx`) | Host inventory, operating system files, service checks and host changes |
| Ruckus (`ru`) | Unleashed and standalone ZoneFlex, including their distinct WLAN operations |
| Arista (`ar`) | EOS interfaces, switching, routing and configuration rules |
| Juniper (`ju`) | Junos, including ELS switching and the Junos configuration hierarchy |
| Cisco (`cs`) | IOS, IOS XE and NX-OS reads, audits and changes, with controller-specific reads on Catalyst 9800 |

The gateway authenticates requests and routes them to the enabled role. Core
provides shared contracts, inventory and pinned transport. Helper checks scope,
reserves reads and pages results. Auditor controls collection, snapshot storage
and reporting. Admin enforces enrollment and approval, journals changes and
coordinates readback and recovery. Moving vendor rules behind these boundaries
preserves command order, permissions, refusal codes and profile fingerprints.

In Admin, the internal `plugin_call` entry point accepts typed Cisco `Preview`, `Apply` and
`Undo` requests with their own runtime. It uses the same checks as `pin`. NetOps 1.0.29
refused these requests at this entry point. Malformed requests and requests without their
own runtime still fail before any service call or write. CLI and MCP keep their existing
execution path, permissions and enrollment checks.

## Core inventory and transport

The shared engine used by the other roles: inventory and credential-vault schemas and the SSH/SFTP transport with host-key pinning. See [Core inventory](../components/netops-core/docs/inventory.md) and [Core vault](../components/netops-core/docs/vault.md).
