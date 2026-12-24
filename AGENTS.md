# AGENTS.md - ori-gateway

This repository implements the LAN gateway and site coordinator for Ori.

## Purpose

`ori-gateway` has four responsibilities:

1. Provide Tier 3 LAN reasoning for [`ori-runtime`](https://github.com/ori-platform/ori-runtime) devices.
2. Publish a LAN health heartbeat for [`ori-runtime`](https://github.com/ori-platform/ori-runtime) capability posture.
3. Coordinate multi-device site context.
4. Act as the durable courier between runtimes and the independent evidence authority. It verifies no device or authority signature.

It is not [`ori-runtime`](https://github.com/ori-platform/ori-runtime) and not the cloud receiver or the fleet backend.

## Invariants

Each invariant below is a summary. Its full, binding text, with the tests
that verify it, is the section of the same name in
[`docs/INVARIANTS.md`](docs/INVARIANTS.md); where the two differ, that text
governs. Before changing code an invariant covers, read its full text there,
and change both files together.

1. `GW-1` Topic names must match [`ori-specs/gateway-api/v3.md`](https://github.com/ori-platform/ori-specs/blob/main/gateway-api/v3.md) exactly.

2. `GW-2` Every response must echo the request `request_id`, on provider
timeout, error, panic, invalid response and publish failure too, whenever the
request is valid enough to correlate. A missing or changed `request_id` causes
runtime timeout and fallback.

3. `GW-3` Providers must satisfy one shared interface. Provider-specific
settings belong in config. Tier 3 reasoning providers are selected through the
reasoning provider factory only; nothing in `reporting` ever is.

4. `GW-4` Gateway never changes action authority. [`ori-runtime`](https://github.com/ori-platform/ori-runtime) owns action-tier
authority; the gateway may echo tier hints but must not promote or downgrade
physical authority.

5. `GW-5` Gateway is not in the Tier D path. Tier D safety fires locally in the
runtime rule engine before gateway, cloud, or network systems are consulted;
keep Tier D evaluation and actuation APIs out of this repository. Publish
refuses a firmware node's inbound topic (`ori/fw/<device_id>/cmd`,
`provision`, `runtime`, `config`), and a test in `internal/contracts` checks
that no gateway topic reaches one.

6. `GW-6` Heartbeat must be reliable. If heartbeat publication cannot
continue, the gateway reports failure or exits rather than silently appearing
available (one heartbeat per runtime device, on
`ori/{device_id}/gateway/health`, any device's failure failing the interval),
and repeated reasoning-reply delivery failures
(`dispatcher.ErrPublishResponse` only) end it. A refused, malformed,
unauthenticated, stale or already-in-flight request neither counts nor resets
the count, and nothing the run's own stop interrupts or refuses is a failure.
No escalation waits on the log destination: the gateway's components share
one `internal/asynclog` queue, and exit lines get a bounded flush
(`asynclog.ExitFlushBound`, 1 s). Site health reports the gateway `degraded`
while its heartbeat is not going out.

7. `GW-7` Cloud forwarding is opt-in. With `cloud_hop` disabled, the gateway
performs zero HTTP, DNS, auth, credential, or background cloud work for it.
`site_binding` and `time_assertion` are sent only while `lan_app` is enabled
too, and a time assertion only when pairing needs qualified time. The record
relay subscribes to `relay/batch` only while `cloud_hop` is enabled, carries
each batch and each stored answer as exact bytes, verifies no record and holds
nothing past a batch's exchange. The whole hop starts at most 192 requests in
any 60 s, every attempt counted, and `tier_c_decisions` takes only what the
other kinds leave.

8. `GW-8` Site coordination is LAN-scoped. Cross-device correlation is a site
function; fleet analytics and billing belong in the fleet backend.

9. `GW-9` Gateway must not persist reasoning results. Stateful learning and
causal memory belong in runtime or cloud-defined stores, never in the gateway
request path.

10. `GW-10` The `reporting` keys are separate from Tier 3 reasoning providers:
`reporting.provider` and `reporting.gemini.*` are accepted and unused, and
never reach the Tier 3 reasoning provider factory. The gateway builds no
weekly report and serves no Tier C enrichment: `reporting.weekly_report` and
`cloud_hop.weekly_report` are refused `weekly_report_removed`, and
`reporting.tier_c_enrichment` `tier_c_enrichment_removed`.

11. `GW-11` Retired. Tier C enrichment is removed (gateway-api/v3), and a
reasoning reply carries no `action_tier`, `confidence` or `proposed_action`.

12. `GW-12` Reporting provider credentials stay out of runtime config. Only
environment variable names appear in gateway config; secret values are never
committed, and runtime config examples stay provider-neutral. A GODEBUG holding
`http2debug`, or `netdns` at a debug level, stops the start.

13. `GW-13` Retired. The gateway has no SIM module and touches no modem or
serial hardware; gateway-config/v3 refuses a `sim` or `fleet` section.

14. `GW-14` Gateway data access goes through runtime-owned interfaces. The
gateway never reads runtime SQLite files; runtime data, posture fields
included, comes from runtime export interfaces. A health export's severity is
read once, in `runtimeclient.MQTTClient.Health` after the export verifies, and
every consumer reads `HealthSnapshot.Status` (`ok`, `degraded`, `critical`,
`unknown`): critical is never read as less, and an absent, unknown, mistyped
or inconsistent member reads `unknown`, never `ok`.

15. `GW-15` Gateway process startup and shutdown must be ordered and explicit.
Startup order is config, the gateway state directory (required in every
configuration, with the LAN reply outbox and the app-notice store when `lan_app` is on), the evidence stores (with evidence), the alert-delivery store (with
alert delivery), provider, broker connect, optional
modules (the cloud hop's settings among them, with the hop), heartbeat,
dispatcher, then MQTT subscribe; a failed required stage starts nothing later. Long-running tasks run under the shared `errgroup` supervisor.
The decision to stop is one step: it refuses every later broker callback,
webhook request, LAN application request, posture fetch and operator-socket
request, stops the signing clock and the posture
receiver and cancels the run; admitted work is then joined. The state
directory is released only once no write of the mark, the posture store, the
retained-critical store, the LAN reply outbox, the LAN pairing store or the app-notice store is outstanding; at the 5-second quiescence bound the process
exits with status 1 holding it.

16. `GW-16` Public SMS provider ingress must be signed before it reaches
runtime. The webhook bridge validates source CIDRs, caps the body, preserves
the raw body, signs it with `X-Ori-Webhook-*` HMAC headers from
environment-sourced secrets under webhook-bridge/v1 (an ASCII secret, neither it nor
the token edged with whitespace or a control character), and forwards only to the runtime's webhook: over
plain `http` to a loopback host alone, over `https` to any host. It bounds volume per sender and bridge-wide (429, never forwarded) and
never decides authority. Nothing it exposes carries target URLs, env var
names, CIDRs, SMS bodies, phone numbers, bearer tokens, or HMAC secrets.

17. `GW-17` Runtime export clients must match runtime MQTT security posture.
Authentication is always on: `gateway.auth.enabled: false` is refused at
load. Each runtime device holds its own secret (`gateway.auth.devices`); an
unset or empty current secret, or two devices holding one value, stops the
start, and an envelope is signed and verified only under the secret of its
topic's device (a mapped firmware device's managing runtime's). Export requests
must be HMAC-signed and export responses must be verified with
current-or-previous gateway secrets.
When `gateway.encryption.enabled=true`, sensitive runtime export responses
(`sensor_history` and `tier_c_decision_log`, the sensitive exports the
gateway requests) are opened after HMAC verification in gateway-api/v2's `ori.gateway_export.v1`
format only, under the one secret whose HKDF-derived `key_id` they name, with
associated data built from the request; the earlier `scheme` envelope is
refused, and a trimmed secret under 32 bytes or holding U+001C–U+001F stops
the start. Health exports may remain plaintext but still authenticated. New
outbound signatures must use the current secret only; previous secrets verify
and open, never sign.

18. `GW-18` Site health projection is read-only, advisory, and secrets-free.
`internal/site` never reads runtime SQLite or config, never changes action
authority, never imports `internal/runtimeclient`, and exposes no secrets,
URLs, env var names, phone numbers, paths or trigger names. The remote
health projection the LAN surface carries unchanged is held only with
the top-level members its mark's version gives (runtime-health/v4 or v5) and
none of the never-projected ones;
within a block the gateway relies on the runtime's allowlist. Severity is never
folded: `critical` stays `critical`, and a node silent after a critical
heartbeat or export is retained, across a gateway restart too, through the
retained-critical store in `gateway.state_directory` (severity only; an
unavailable store reads `degraded`). Liveness, eviction and staleness are judged
on the gateway's monotonic receipt clock, never a wall clock, against one
fixed 90-second TTL, `site.NodeTTL`, never derived from `heartbeat_interval_s`.
The optional `site_health` server exposes `GET /health` on a loopback address
(default `127.0.0.1:8765`); when `site_health.enabled=false`, no socket is
opened and no goroutine is started.

19. `GW-19` The gateway is a durable evidence courier that holds no device or
authority signing key. It reads the artifact bytes it holds, kept in plaintext in the evidence
queue directories, and their routing members. It signs no artifact and
verifies no device or authority signature; its only secrets on this path are
shared HMAC secrets, for its own messages, the runtime's envelopes and the
authority's stop and retention. Evidence is
queued byte-for-byte before custody is acknowledged; custody is never an
authority receipt; device-signed artifacts are never verified, rewritten or
re-signed; and evidence is never discarded: the gateway releases a refused
artifact's copy only by archiving it on a verified retention. Delivery is
ordered per device and lane, refusals are decided only in `refusal.Policy`
(with `refusal.Archives`, derived from it), and an authority artifact
retires only on an authenticated acknowledgement from its own device. The
courier does not read artifact versions and never rejects, holds, retires or
classifies an artifact by its declared `v`; an artifact over 1,048,576 bytes
is refused `malformed` at admission, before custody. Only a verified stop
projection naming an evidence disposition the same response carries moves
entries into stopped custody, which is bounded apart from active capacity and
never sent, retired, archived or evicted. A firmware device mapped under
`evidence.firmware_devices` is a configured device on its four evidence topics
only: its managing runtime carries its `firmware_anchor_registration` in its
registration lane, and with reserved shares its share is the registration
reserve alone. The
evidence channel shares nothing with fleet, and transport errors are reduced
before logs or status. Site health reads the queue's status as its last write
left it, never waiting on a write.

20. `GW-20` Contract vectors are vendored, and an unmet case is pinned, never
skipped. Tests read `ori-specs` vectors only through `internal/specvectors`,
pinned by its `MANIFEST.json`. No issue or pull request number appears
anywhere but a pin's `Issue` field.

21. `GW-21` MQTT ingress is bounded before it is read. Every subscription
belongs to a gateway-api/v2 Payload Size family; the broker wrapper checks
length, then the device's message and byte rate, then what the device may
hold of the family, before the member rule and any handler, and a refused
payload is never parsed or answered. Only the runtime posture and node-state
families admit a retained message. Provider calls are bounded site-wide per provider, waiting
inside the request's own timeout. No setting changes a maximum, rate or bound. Every required reply
fits the 4096-byte floor.

22. `GW-22` A runtime-facing payload has one reading. Every runtime payload,
and every decrypted export plaintext, is admitted under gateway-api/v2's
Payload Member Rule (`contracts.AdmitPayload`) before it is read; a refused one
changes nothing and is never published.

23. `GW-23` An export exchange ends only on a verified response or its bound.
An export response is verified under its waiting request before
anything is delivered; one that is not is dropped and leaves the request
waiting. Every export wait, pacing included, is bounded inside the client, and
no logger holds it.

24. `GW-24` Envelope freshness and replay follow gateway-api/v3. Envelopes are
refused stale, future, below the replay floor, then replay, each under its own
error, against the device's own replay state. Every runtime-gateway envelope outside the evidence path is signed from
the one shared `mqttauth.SigningClock`, whose mark lives in
`gateway.state_directory`, owned by `internal/gatewaystate` alone.

25. `GW-25` Runtime posture and node-state records are carried, never
authored. Each runtime-posture/v1 record is judged in `internal/posture` alone, under the key
`posture.runtime_keys` pins (never learned from MQTT), and its exact bytes are
carried in site health `posture_record` and `GET /lan/v1/posture`; it is never re-serialised, re-signed,
answered, or read as status or authority. Held state lives in the posture
store in `gateway.state_directory`; while the store is unavailable every
pinned device reads `unknown(store_unavailable)` and the gateway reports
`degraded`, but still starts. Each node-state/v1 record is judged in
`internal/nodestate` alone, under the same pinned key, only while the cloud
hop sends the `node_state` kind; the accepted record is held in memory only
and sent as its exact bytes, never answered. A mapped firmware device is no
runtime node and has no posture or node-state record.

26. `GW-26` Every gateway TLS client takes the release's transport policy
from `internal/transportsec`: the groups X25519MLKEM768, x25519 and
secp256r1, in that order, over TLS 1.2 or later, in offer mode, on every link
class gateway-config/v3 *Transport security* names. No setting changes it;
outside that package no code builds or overwrites one, passes one into a slot
of another type in any context the Go specification calls assignable, or
instantiates generic code with one. Its one TLS server, the `gateway.lan_app`
class, is served only by `transportsec.LanAppListener`: the same groups, TLS
1.3 only, a required Ed25519 client certificate. A GODEBUG naming a `tls` or `fips140` setting (transport-security/v1
*Sources*) or an `x509`, `rsa` or `crypto` setting (gateway-config/v2 *Broker
connection*, applied to every verified link as the gateway's own choice), or
`dataindependenttiming`, stops the start. Trust and peer verification are
each link's own and unchanged.

27. `GW-27` Alert-delivery records are carried, never judged. With
`alert_delivery.enabled`, records at `v` 1 or 3 are judged under alert-delivery/v1 checks 3
to 7 (check 4 as alert-delivery/v3 amends it) in `internal/alertdelivery` alone, committed durably before `queued` is
acknowledged, and answered with an acknowledgement signed from the shared
signing clock; an unavailable custody store degrades the gateway and its
heartbeat, and site health reads custody without waiting on a write. Nothing retires a record but the forwarding hop's contract:
only a bound authenticated 200 retires one, and only a bound 400 or 422 or
the end of its 7-day hold rejects one, into the durable rejected store
before it leaves custody.

28. `GW-28` The LAN application surface holds no authority and bounds itself
first. With `lan_app.enabled`, `internal/lanapp` serves lan-app-api/v2 under
the supervisor and the stop decision; disabled, it reads no file and opens no
socket. Challenges, sessions and proposal projections live in memory only, a
session is a transport credential, a proposal is listed only on the runtime's
fresh disclosure decision for the presented key (never cached), a reply is
relayed, never judged, through a durable outbox in `gateway.state_directory`,
committed before `queued` and retired only at the broker's PUBACK, and every bound is a release constant applied before
the work it protects. Qualified time lives in memory in `internal/lanpair`:
unqualified at every start, qualified only by a verified time assertion
answering the gateway's own fresh nonce within 10 s, and lapsing after 5
minutes. The latest stored `site_binding` answer and each client key's
redemption live in the pairing store in `gateway.state_directory`, written
before they apply and surviving a restart: with no complete answer held every
grant reads revoked, and every pairing until an answer is stored in the run.
Pairing is admitted in the contract's order, its wrong-code counts and
redemption written to the pairing store before they apply, a product session
issued only after the redemption commit. A paired key reopens a product
session by local challenge under its redemption, with no grant, backend or
trusted time; a complete answer covering a redemption, once written, ends it
for good, and
each stored answer destroys every product session it revokes. App notices
(app-notice/v1) are subscribed only while `lan_app` is on, answered `accepted`
only once durable in the app-notice store in `gateway.state_directory` (500
per device, a refused commit changing nothing), and read by product sessions
over `GET /lan/v1/notices`; a notice is display text, never authority. Site
health reads the store's state without waiting on a write.

## Verification

Run the gate steps CI runs (`.github/workflows/ci.yml` is authoritative), each
on its own:

```bash
python3 scripts/check_workflows.py && python3 scripts/test_check_workflows.py   # needs PyYAML: a venv outside the tree, e.g. ~/Ori-Platform/.venvs/ori-gateway (the Base64 guard refuses a symlink in the tree)
go mod verify && (cd tools && go mod verify)
test -z "$(gofmt -l .)"
go vet ./...
SKIP=no-commit-to-branch pre-commit run --all-files
scripts/lint.sh
go test ./...
```

CI also runs `go test -race ./...`. While editing, run only the packages a
change touches.

---

## Supply Chain Security Invariants

These rules apply to every AI coding agent modifying this repository.
The gateway proxies reasoning requests between physical devices and cloud LLMs —
supply chain integrity here has direct impact on device actuation decisions.

1. Never add `pull_request_target` workflows that checkout or execute untrusted
   PR code. Use `pull_request` for fork PR workflows.

2. Every GitHub Actions workflow must declare explicit least-privilege
   permissions. Normal CI uses `contents: read` and `id-token: none`.

3. `id-token: write` is allowed only in a dedicated release job in `release.yml`.
   It must never appear in `ci.yml`.
   The workflow guard limits it to the `sign` job using `release-signing`.

4. Release jobs must never restore dependency caches. Cache poisoning was a key
   vector in the TanStack May 2026 supply-chain attack. `setup-go` must have
   `cache: false` in any job that has publish permissions.
   The guard requires `cache: false` on every release `setup-go` step and
   refuses `actions/cache` in release jobs.

5. GitHub Actions must be pinned to full commit SHAs. Mutable tags such as
   `@v4`, `@v5`, `@main` are forbidden. Add a human-readable version comment.

6. Never download and execute remote scripts in CI without hash verification.
   `curl URL | bash` and equivalent patterns are forbidden.

7. `GOFLAGS=-mod=readonly` must be set in all CI jobs. This prevents Go from
   implicitly updating `go.mod` or `go.sum` during CI runs.

8. `go mod verify` must run before any build or test step. This verifies the
   integrity of the module cache against `go.sum` checksums.
   `scripts/check_workflows.py` holds rules 2, 7 and 8 for every job:
   - each workflow declares `contents: read` and `id-token: none`, and so does
     any job that sets its own permissions, except for the guarded release signing, publication, promotion and incident jobs in `release.yml`, and the incident job in `release-audit.yml`;
   - each job sets `GOFLAGS=-mod=readonly` in its env and sets no
     `defaults`. `GOFLAGS` and `CGO_ENABLED` are set only as keys of a job's
     env; any other mention of either, in any case and anywhere but a job's or
     step's display name, is refused, even a harmless one such as
     `go env GOFLAGS`. The one exception is the run text of the root-only step
     in the `test` jobs of `ci.yml` and `release.yml`, pinned exactly, which passes both as constants
     through `sudo env`;
   - every env mapping (job, step, container, service), and every mapping that
     holds one, is literal: no key anywhere in a job is an expression, and no
     container, service, services block or step is computed (a container may
     be a literal image name);
   - each job's first command is exactly `go mod verify` or
     `go mod verify && (cd tools && go mod verify)`, in a step that sets only
     `name` and `run`.

   The guard is a fail-closed policy on how a workflow is written. It parses no
   shell and does not prove that a command cannot change the environment. It
   leaves these to review: an action run before the verify step, a setting
   changed at run time (`$GITHUB_ENV`, `go env -w`, a script, or a command
   computed from an expression such as `run: ${{ vars.CMD }}`), a command-line
   flag such as `go build -mod=mod`, and the runner's `PATH` that the pinned
   root step carries into root.

9. Every job in every workflow must set `CGO_ENABLED=0` in its job `env`, and
   nothing in the job may set it to anything else. The gateway has no CGO
   dependency. No workflow sets `env` or `defaults` at workflow level, since
   both reach every job. The one exception is the `race` jobs in `ci.yml` and `release.yml`: the
   race detector needs cgo, so that job sets `CGO_ENABLED=1`. It runs on
   `ubuntu-latest`, and its `env` is exactly that, `GOFLAGS: -mod=readonly`
   and an empty `GONOSUMCHECK`. It sets no keys but `name`, `runs-on`, `env`
   and `steps`, so it has no permissions of its own, and its steps set only
   `name`, `uses`, `with` and `run`. It uses only the SHA-pinned harden-runner,
   checkout and setup-go actions, with their listed inputs, and runs exactly
   `go mod verify`, then `go test -race ./...`. `ci.yml` must keep the job.
   `scripts/check_workflows.py` checks these declared settings per job. It
   reads each workflow as YAML with PyYAML, from the hash-locked CI
   requirements. It refuses what it cannot parse, and what GitHub could read
   differently: duplicate keys, `<<` merge keys and explicit tags. It also
   refuses a job that calls a reusable workflow and a step that uses a local
   action, since their steps are outside it. It cannot read what a shell command does at run
   time; a script that writes `CGO_ENABLED` to `$GITHUB_ENV`, for example, is
   left to review.

10. `go.sum` must be committed and kept up to date. Never bypass sum verification.

11. Run `scripts/check_workflows.py` before merging workflow or pre-commit
    configuration changes. The script fails on forbidden patterns.

## Review before handoff

Self-review before handing off work is **required, and is never sufficient
proof.** State plainly what remains unverified: what was simulated, deferred,
tested on the host only, or left dependent on another repository or on hardware.
A handoff that lists only successes misrepresents its own coverage.

It does not replace independent review for shared contracts, Tier D or
physical-authority changes, release and install work, or any claim of HIL proof.

The method is the `ori-rigorous-review` skill, kept in the `ori-specs`
repository under `agent-skills/` and installed with
`scripts/install-agent-skills`. Read it before reviewing; do not reimplement it
here.
