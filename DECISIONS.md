# DECISIONS.md — ori-gateway

This file records accepted architecture decisions for `ori-gateway`. Decisions
here are meant to preserve runtime/gateway boundaries and prevent future
implementation drift.

Entries are never rewritten. A line `> **Status (YYYY-MM-DD):** ...` under an
entry's status records what is no longer true of it, what is true now, and
where.

---

## 2026-06-02 — Gemini Integration Boundary

**Status:** Accepted

> **Status (2026-12-20):** The weekly report is retired (gateway-config/v3 `weekly_report_removed`); of the features below, only Tier C explanation enrichment remains, and this release wires no provider for it.

> **Status (2026-12-21):** Tier C enrichment is retired too (gateway-api/v3, gateway-config/v3 `tier_c_enrichment_removed`). The gateway has no reporting feature; `reporting.provider` and `reporting.gemini` are accepted and unused.

Gemini belongs in the gateway and product layer for reporting and enrichment,
not in the runtime safety core.

Rules:

- `ori-runtime` remains offline-first and provider-neutral. It must not gain a
  Google/Gemini SDK dependency for product reporting.
- `ori-gateway` may own connected reporting and enrichment providers because the
  gateway already assumes network availability for LAN/cloud coordination.
- Tier 3 reasoning provider selection is separate from product reporting
  provider selection. The `provider` config section is for gateway reasoning
  requests; reporting must use its own config section.
- Weekly reports and Tier C explanation enrichment are customer-facing advisory
  features. They must not promote, downgrade, bypass, or otherwise modify
  runtime action-tier authority.
- Gemini/API keys belong in gateway or product environment variables. Secret
  values must never be committed and must not appear in runtime config examples.
- Gateway reporting/enrichment failure must degrade gracefully. It must not block
  Tier C approval handling, Tier D safety, or runtime fallback behavior.

Rationale:

- Runtime controls physical actuation and must remain capable under degraded or
  offline connectivity.
- Gateway is the right boundary for connected product intelligence because it
  can aggregate site data while keeping runtime storage and actuation semantics
  intact.
- Separating reasoning providers from reporting providers prevents cloud
  reporting features from drifting into the Tier 3 request proxy or Tier D
  safety paths.
- Keeping API keys outside runtime config preserves the framework boundary and
  reduces the blast radius of product-layer credentials.

---

## 2026-06-03 — Tier C Enrichment Is Advisory Only

**Status:** Accepted

> **Status (2026-12-21):** Superseded. gateway-api/v3 removes the Tier C enrichment topics: no runtime sends an enrichment request, and Tier C approval never waited on one.

Tier C enrichment improves the operator-facing explanation for an existing
runtime proposal. It is not a decision path and it is not an action-authority
path.

Rules:

- Enrichment requests may include proposal context, reading context, recent
  history, proposed action, and safe default action so the provider can explain
  the situation clearly.
- Enrichment responses may return explanation text, estimated impact, and
  operator context only.
- Enrichment responses must not contain fields that change action tier, action
  name, safe default action, approval requirement, relay mode, actuator state, or
  any other runtime authority field.
- Runtime must preserve the original proposal if enrichment fails or times out.
- Gateway enrichment must not execute actions or mutate runtime state.

Rationale:

- Tier C approval is a safety boundary. Connected language enrichment can make an
  operator message clearer, but it cannot become an alternate approval or action
  selection channel.
- Keeping the response schema advisory-only lets product intelligence improve
  customer comprehension without weakening runtime safety invariants.

---

## 2026-06-11 — Gateway Heartbeat Signing and Broadcast Trust Model

**Status:** Accepted

> **Status (2026-10-28):** `signed_at_ms` still equals `timestamp_ms`, but both now come from the gateway's durable message signing clock, which never repeats a value (`internal/heartbeat/publisher.go`, AGENTS.md GW-24), and freshness and replay follow gateway-api/v2 Envelope Freshness and Replay.

The gateway publishes `ori/{device_id}/gateway/health` (gateway-api/v3, one per runtime device) as the sole runtime-side
`gateway_reachable` signal. Runtimes must not infer gateway reachability from
public internet checks, REST probes, runtime node heartbeats, or export traffic.
A runtime reads the gateway as unreachable once no heartbeat has arrived
within its `gateway_heartbeat_ttl_seconds`, at least 90 seconds, at its next
posture refresh; the gateway's interval is not an additional expiry timer
(gateway-api/v2, Gateway Availability Check). The gateway's
`heartbeat_interval_s` is an integer from 1 to 30, refused outside that range
at configuration, so two consecutive heartbeats can be lost before a runtime at
the 90-second floor reads the gateway as unreachable. Tier D and trigger-authoritative action tier rules remain
independent of this signal.

Heartbeat payloads are signed with the same
HMAC envelope shape as other runtime-gateway MQTT messages, but with the
broadcast trust model:

```text
message_type = "gateway.heartbeat"
device_id = ""
request_id = ""
signed_at_ms = heartbeat.timestamp_ms
canonical_json = sorted-key JSON heartbeat payload without auth
```

The topic is site-wide, not device-scoped, so adding `device_id` binding to the
heartbeat signature would break the LAN broadcast contract. Replay protection is
handled by the runtime using `message_type + signed_at_ms + signature`.

Production deployments should also set broker ACLs.

---

## 2026-06-11 — Runtime Node Heartbeat Consumption

**Status:** Accepted

> **Status (2026-10-28):** Silence, eviction and staleness are judged on the gateway's monotonic receipt of heartbeats, never on `last_seen_ms`, so a future-dated `last_seen_ms` no longer makes a node stale or evicted; a node silent after `critical` is retained (`internal/site/site.go`, AGENTS.md GW-18). A `last_seen_ms` beyond the future-skew bound was still rejected at ingest until 2026-12-01; gateway-api/v2 refuses one only outside 1 to 2^53−1, never for its distance from the gateway's clock, and it is now shown as reported.

The gateway subscribes to concrete `ori/{device_id}/runtime/heartbeat` topics
for devices listed in `gateway.device_ids` and updates its site registry from
runtime-published node liveness payloads. Runtime node
heartbeat is gateway infrastructure, not sensor data, so it is consumed by a
site registry handler directly and does not pass through any sensor/event bus or
the reasoning dispatcher.

Runtime node heartbeat payloads must verify
with the dedicated runtime-gateway HMAC secret using:

```text
message_type = "runtime.heartbeat"
device_id = topic device_id
request_id = ""
signed_at_ms = auth.signed_at_ms
canonical_json = sorted-key JSON heartbeat payload without auth
```

Invalid, retained, stale, replayed, mismatched, or malformed heartbeat payloads
are rejected and logged without stopping the gateway. Subscription failure is fatal
at startup because the gateway cannot maintain reliable site liveness without
the runtime-node heartbeat stream.

A node with a bad forward clock must not become immortal in the site registry.
Liveness, eviction and staleness follow the gateway's receipt clock, not
`last_seen_ms` (status note above), so a far-future `last_seen_ms` is accepted,
shown as reported, and buys the node no extra life.

---

## 2026-06-14 — Runtime Health Posture Fields Are Gateway-Visible

**Status:** Accepted

The gateway consumes runtime health through runtime-owned MQTT export contracts.
The runtime now exposes deployment posture fields for broker hardening,
state-store encryption-at-rest posture, and alert outbox backlog health. The
gateway maps these into typed runtimeclient fields rather than treating them as
opaque JSON.

This preserves the boundary that gateway must not read runtime SQLite or runtime
configuration files directly. Runtime remains the source of truth for local
posture; gateway and future cloud/product layers can surface site risk from the
health export.

Non-goals:

- This does not prove the runtime broker posture declarations are true.
  Deployment tooling still needs to validate Mosquitto or broker config where it
  has access to broker files/admin APIs.
- This does not implement the SMS webhook signing bridge. That remains a
  gateway/deployment ingress feature.

---

## 2026-06-14 — SMS Webhook Signing Bridge Owns Provider Ingress

**Status:** Accepted

> **Status (2026-10-28):** These rules hold. The bridge also bounds volume per sender and bridge-wide, answering 429 without forwarding, and answers 503 once the gateway decides to stop (`internal/webhookbridge`, AGENTS.md GW-16 and GW-15).

The runtime requires raw-body HMAC verification for public SMS webhook ingress,
but providers such as Africa's Talking do not emit Ori HMAC headers. The gateway
therefore owns an optional webhook signing bridge for production provider
ingress.

Rules:

- The bridge validates provider source CIDRs before reading or forwarding the
  request body.
- The bridge preserves the provider raw body exactly, signs that raw body using
  the runtime webhook HMAC contract, and forwards it to the runtime localhost
  webhook with `X-Ori-Webhook-*` headers.
- Bridge token and HMAC secret values come from environment variables only.
- The bridge caps request bodies and maps runtime rejection to provider-facing
  failure without exposing runtime internals.
- The bridge must not log SMS body content, phone numbers, bearer tokens, or
  HMAC secrets.
- Gateway heartbeat may publish bridge readiness and bounded posture fields.
  Readiness is a live bridge-loop signal, not a static config assertion. The
  heartbeat must not publish target URLs, env var names, provider CIDR values,
  token values, HMAC secrets, or webhook body content.

Rationale:

This keeps the runtime webhook security model strict without requiring every
third-party SMS provider to support Ori-specific signatures. It also preserves
the runtime boundary: the gateway adapts provider ingress, while the runtime
continues to verify the same replay-resistant raw-body signature contract.

## 2026-06-14 — Gateway Runtime Export Auth and Encryption Parity

Status: Accepted

> **Status (2026-12-05):** The AES-256-GCM `scheme` envelope is no longer
> opened. Sensitive exports are opened only in gateway-api/v2 Export
> Encryption's `ori.gateway_export.v1` format, under the current or previous
> secret whose derived `key_id` the page names; the previous secret now opens
> as well as verifies, and never signs. The rule is GW-17 in
> `docs/INVARIANTS.md`.

The gateway runtime export client signs `export_request` payloads
and verifies `export_response` payloads before
mapping them into reporting data. Sensitive runtime exports are decrypted when
`gateway.encryption.enabled` is true, using the same gateway shared secret,
HKDF-SHA256 domain label, AES-256-GCM scheme, and authenticated metadata used
by the runtime.

Rules:

- Each runtime device has its own secret (gateway-api/v3, `gateway.auth.devices`).
  New outbound gateway signatures use that device's `secret_env` only.
- A device's `previous_secret_env` is verify-only for zero-downtime rotation.
- Sensitive export responses must be HMAC-verified before AES-GCM decryption.
- Health exports may remain plaintext operational posture.

Rationale:

The runtime production posture can require authenticated gateway MQTT and
encrypted sensitive exports. Gateway reporting and future cloud sync must work
through that same contract instead of requiring operators to weaken runtime
security for product features.

---

## 2026-06-14 — Scheduled Weekly Reports Use Runtime Export Contracts

Status: Accepted

> **Status (2026-12-20):** Superseded. The weekly report is retired: gateway-config/v3 refuses `reporting.weekly_report` and `cloud_hop.weekly_report` (`weekly_report_removed`), gateway-cloud-hop/v1 has no `weekly_report` kind, and `internal/reporting` is deleted. The customer weekly report is the cloud service's.

> **Status (2026-10-28):** Report delivery is no longer unimplemented: log, file and cloud deliverers exist (`internal/reporting/delivery.go`; the 2026-06-15 delivery entries).

The gateway owns single-site weekly report generation. A scheduled weekly report
uses an explicit `reporting.weekly_report` scope (`device_id`, `sensor_ids`,
customer/site labels, local weekday/time/timezone), fetches bounded runtime
exports through `runtimeclient.Client`, and delegates language generation to the
configured reporting provider. Gemini is the first concrete reporting provider.

Rules:

- Gateway weekly reports must never read runtime SQLite directly.
- Gateway weekly reports must never mutate runtime state or action authority.
- Runtime export MQTT auth/encryption posture applies to report data access.
- Report generation failures are logged and retried on the next schedule; they
  must not stop Tier 3 reasoning, heartbeat, runtime-node liveness, or webhook
  bridge handling.
- Delivery and persistence of generated report text belong to product/cloud
  surfaces and are intentionally not implemented in this gateway slice.

Rationale:

The weekly report is a product feature, not a safety or action path. Keeping it
on the gateway lets a site generate useful customer-facing intelligence from
local runtime data while preserving runtime ownership of state and actuation.

---

## 2026-06-14 — Gateway Runner Supervision Is Centralized

Status: Accepted

> **Status (2026-12-20):** The weekly report runner is gone with the weekly report; the supervisor and its rules are unchanged.

> **Status (2026-10-28):** The supervisor stands, inside the ordered stop of AGENTS.md GW-15: one decision to stop refuses later callbacks, webhook requests and posture fetches, stops the signing clock and cancels the runners, and admitted work is joined before the state directory is released.

The gateway process now supervises heartbeat, webhook bridge, weekly report, and
future long-running app tasks through one `errgroup`-backed supervisor. Startup
code registers runners by name, and shutdown waits through a single path instead
of maintaining one channel and one drain call per runner at every early return.

Rules:

- Required long-running app loops must be registered with the shared
  `errgroup`-backed supervisor once constructed.
- A runner error before process cancellation remains fatal and is reported with
  the runner name.
- A runner returning nil before process cancellation remains an unexpected-stop
  error.
- A runner returning nil or `context.Canceled` after process cancellation is a
  clean shutdown.
- Future runners must not reintroduce ad hoc `fooErr` channels, sized result
  buffers, or repeated manual drain calls in `runGateway`.

Rationale:

The gateway now has multiple supervised loops. Keeping shutdown supervision on
`errgroup` prevents future optional modules from leaking goroutines or broker
resources when startup fails after some runners have already begun, without
fixed-size result buffers or call-site drain counters.

---

## 2026-06-15 — Weekly Reports Surface Non-Secret Runtime Posture

Status: Accepted

> **Status (2026-12-20):** Superseded. The weekly report is retired: gateway-config/v3 refuses `reporting.weekly_report` and `cloud_hop.weekly_report` (`weekly_report_removed`), gateway-cloud-hop/v1 has no `weekly_report` kind, and `internal/reporting` is deleted. The customer weekly report is the cloud service's.

Weekly report generation may include runtime health posture fields that are safe
for customer-facing operational summaries: gateway broker hardening posture,
state-store encryption posture, and alert outbox backlog health. These fields
come only from the runtime health export through `runtimeclient.Client`.

Rules:

- Reports must not read runtime SQLite files or runtime config directly.
- Reports must not expose remote-command sender identities, lockout risk details,
  secrets, provider credentials, MQTT URLs, or filesystem paths.
- Degraded posture is surfaced as report warnings so Gemini/reporting providers
  can explain reliability risk in plain language.

Rationale:

The weekly report is a product-facing proxy for site health. It should explain
operational risk that affects customer trust, but it must preserve the runtime
boundary and avoid leaking security-sensitive implementation details.

---

## 2026-06-15 — Site Health Projection Owned by the Gateway

Status: Accepted

> **Status (2026-10-28):** The projector and secrets rules hold. Status is now defined by AGENTS.md GW-18: severity is never folded, a node silent after `critical` is retained, export severity only raises a node, staleness uses the receipt clock, and the projection also carries `evidence_delivery` and `mqtt_ingress`.

The gateway owns site-level health projection. No equivalent type exists in
`ori-runtime`; the runtime exports per-device `HealthSnapshot` records, and the
gateway's `internal/site` package is responsible for aggregating these into a
multi-device site view.

Rules:

- `internal/site.Projector` is the single point of site health projection. It
  reads only from the node registry (`Registry.Snapshot`) and a caller-supplied
  `GatewayView`; it does not read runtime SQLite files or runtime config.
- `SiteHealth` and `SiteNode` are advisory and read-only. They must not change
  action authority or be used to gate actuation decisions.
- `ActiveTriggers` from node heartbeats are surfaced as a count only
  (`ActiveTriggerCount int`). Trigger-name strings must not appear in projected
  output.
- `GatewayView` must not contain target URLs, MQTT URLs, env var names, bearer
  tokens, HMAC secrets, phone numbers, or filesystem paths.
- Future consumers (fleet-backend sync, dashboard HTTP) must depend on the
  `site.Viewer` interface, not on MQTT internals or the registry directly.
- Webhook bridge enablement and other optional module flags are carried in
  `GatewayView` as booleans only and do not affect the aggregate site status
  computation; they are informational.

Rationale:

The runtime is device-scoped and offline-first. Site-level coordination —
knowing which nodes are present, stale, or missing relative to a configured
fleet — is a gateway responsibility. Keeping this projection in `internal/site`
prevents it from being scattered across reporting, fleet, or heartbeat packages
and makes the secrets boundary explicit and testable.

---

## 2026-06-15 — Weekly Report Delivery Architecture

**Status:** Accepted

> **Status (2026-12-20):** Superseded. The weekly report is retired: gateway-config/v3 refuses `reporting.weekly_report` and `cloud_hop.weekly_report` (`weekly_report_removed`), gateway-cloud-hop/v1 has no `weekly_report` kind, and `internal/reporting` is deleted. The customer weekly report is the cloud service's.

> **Status (2026-10-28):** There is no `output_dir`: the file channel is `reporting.weekly_report.delivery.file.{enabled,path}` (`internal/config/config.go`, gateway-config/v2), and the cloud deliverer is implemented. The `Deliverer` design and file name are unchanged.

Report delivery is separated from report generation via a narrow `Deliverer`
interface so that new output channels can be added without touching generation
or scheduling logic.

Rules:

- `Deliverer` has a single method: `Deliver(ctx, WeeklyReportArtifact) error`.
  Implementations must not mutate the artifact.
- `LogDeliverer` is always wired. It is the default when `RunnerOptions.Deliverers`
  is empty and is explicitly prepended in `app.go` when wiring from config.
- `FileDeliverer` is optional: it is added only when `output_dir` is a non-empty
  absolute path in `reporting.weekly_report`. It never creates directories; the
  operator must ensure the directory exists.
- Delivery errors are advisory. The runner logs them at Warn level and continues
  to the next schedule tick. A failed delivery must never stop the runner or
  skip remaining deliverers in the same tick.
- `WeeklyReportArtifact` is the only type exposed to `Deliverer` implementations.
  It must not contain MQTT URLs, broker credentials, filesystem paths, phone
  numbers, bearer tokens, HMAC secrets, or lockout risk details.
- `output_dir` must be an absolute path with no `..` segments. Config validation
  enforces this at load time. `FileDeliverer.Deliver` enforces the absolute-path
  invariant again at call time as a defence-in-depth check.
- The filename written by `FileDeliverer` is `weekly-{site_slug}-{YYYY-MM-DD}.json`
  where the date is derived from `WindowEndMS` in UTC. The slug function lowercases
  the site name and replaces non-alphanumeric characters with underscores,
  collapsing consecutive underscores.

Rationale:

Separating generation from delivery keeps the `WeeklyReportRunner` testable
without a filesystem and lets the file output channel be added or removed
independently. Defaulting to `LogDeliverer` preserves existing behaviour for
all callers that pre-date delivery config.

---

## 2026-06-15 — Weekly Report Delivery Config Shape

**Status:** Accepted

> **Status (2026-12-20):** Superseded. The weekly report is retired: gateway-config/v3 refuses `reporting.weekly_report` and `cloud_hop.weekly_report` (`weekly_report_removed`), gateway-cloud-hop/v1 has no `weekly_report` kind, and `internal/reporting` is deleted. The customer weekly report is the cloud service's.

> **Status (2026-12-14):** Superseded for the cloud channel. gateway-config/v3 removes `delivery.cloud` and refuses a file that sets it (`weekly_report_cloud_removed`); the report reaches the cloud receiver only as the `weekly_report` kind of gateway-cloud-hop/v1, over `cloud_hop`, with the same customer-safe payload. `CloudDeliverer` and its Bearer token are deleted. `log` and `file` are unchanged.

`reporting.weekly_report.delivery` is a nested block, not a flat field, because
Cloud report persistence is the next backend and adding it later as a peer
field (e.g. `output_dir` + `cloud_endpoint`) would produce an incoherent shape.

Rules:

- All delivery channels live under `weekly_report.delivery.*`.
- `delivery.file` is the local operator artifact channel (disk write).
- `delivery.cloud` is the cloud receiver's persistence channel (HTTPS push).
- `log` delivery is always active and requires no config.
- Future channels (`email`, `webhook`) are added as sibling keys under
  `delivery`, not as flat fields on `WeeklyReportConfig`.
- The same `weeklyReportFilePayload` DTO (excluding DeviceID and Metadata) is
  the canonical customer-safe payload shape for both file and cloud delivery.
- `delivery.cloud.auth_env` holds only an environment variable name, never a
  credential. The gateway resolves it at startup and rejects empty values.
- `CloudDeliverer` POSTs the same `weeklyReportFilePayload` DTO as the file
  channel to the configured https endpoint with `Authorization: Bearer <key>`.
  The API key must never appear in errors or logs. Non-2xx responses are surfaced
  as errors without reading or logging the response body.
- The `HTTPClient` field on `CloudDelivererOptions` is the test-injection seam;
  production always uses a 30-second-timeout default client.

Rationale:

Establishing the nested shape before the cloud receiver ships avoids a config migration
later and makes the delivery model explicit: `log` is observability, `file` is
a local debug artifact, `cloud` is the authoritative persistence path.

---

## 2026-06-15 — Site/Customer Identity is Provisional in Gateway Config

**Status:** Accepted (provisional)

> **Status (2026-12-20):** Superseded. `customer_name` and `site_name` lived in `reporting.weekly_report`, which gateway-config/v3 now refuses (`weekly_report_removed`); the gateway carries neither label.

`customer_name` and `site_name` in `reporting.weekly_report` are local display
labels copied into the gateway config at install time. They are **not** the
long-term identity authority and must not be used as persistence or routing keys.

Rules:

- `customer_name` and `site_name` are display labels only. They may appear in
  report text and customer-facing file output. They must not be used as primary
  keys for cloud storage, billing, or account lookup.
- The fleet backend is the authoritative fleet identity registry. It owns the canonical
  mapping of gateway → site → customer → product/subscription.
- When cloud delivery is wired, the gateway must authenticate to the cloud receiver with
  a gateway credential. The cloud receiver infers site and customer ownership from that
  credential, not from the names in the report payload.
- The `weeklyReportFilePayload` DTO may carry `customer_name` and `site_name`
  as display labels in cloud-delivered payloads. They are advisory strings for
  rendering, not authoritative identifiers.
- No gateway channel receives canonical site profile data from the fleet backend
  (site_id, customer_id, display names); the `fleet` stub once reserved for it
  is removed (gateway-config/v3). Until such a sync exists, static config is
  acceptable for local/file delivery.

Rationale:

A gateway config typo in `customer_name` must not cause reports to be stored
under the wrong customer in the fleet backend. Keying persistence on authenticated
gateway identity (rather than human-readable names) prevents drift between
what the operator typed and what the fleet backend has on record. This constraint must
be respected when the cloud ingest endpoint is designed.

Deferred to cloud integration:

- Gateway registration / credential issuance model
- Whether the cloud receiver returns canonical display names at registration
- Local cache of site profile for offline report generation
- Cloud ingest endpoint contract and payload schema (site_id vs. auth-inferred)

---

## 2026-06-15 — Site Node Runtime Posture Projection

**Status:** Accepted

> **Status (2026-12-20):** The runtime export client is now built when the site-health projection (`site_health.enabled` or `cloud_hop.site_health`), `cloud_hop.tier_c_decisions` or `lan_app.enabled` needs it; the weekly report no longer exists.

> **Status (2026-10-28):** Posture fetches are no longer fire-and-forget: they are still debounced per device, but none starts once the gateway decides to stop, and `runGateway` joins a running one (AGENTS.md GW-15).

`GET /health` exposes per-node runtime security posture (broker hardening,
encryption-at-rest, alert outbox) fetched asynchronously after each accepted
heartbeat.

Rules:

- `SiteNodePosture`, `SiteNodeBrokerPosture`, `SiteNodeEncryptionPosture`, and
  `SiteNodeAlertOutboxPosture` are defined in `internal/site`, not imported from
  `internal/runtimeclient`, to preserve the GW-18 zero-import invariant.
- `LockoutRiskLevels` from `runtimeclient.HealthSnapshot` is intentionally
  excluded. Its map keys are phone numbers (sender identities); they must never
  appear in the projected output.
- The mapping from `runtimeclient.HealthSnapshot` to `site.SiteNodePosture` is
  done exclusively in `cmd/ori-gateway/app.go` (`sitePostureFromHealth`).
- Posture is fetched in a fire-and-forget goroutine after the heartbeat handler
  accepts a payload, provided no fetch for that device is already in flight
  (per-device debounce via `postureDebouncer`). Posture is best-effort
  enrichment — a failed health fetch only logs a warning and leaves the existing
  posture unchanged.
- `Registry.UpsertPosture` is a no-op for unregistered devices, preventing a
  race where a health response arrives before the heartbeat that registers the node.
- The runtime export client is constructed when either `site_health.enabled` or
  `reporting.weekly_report.enabled` is true (hoisted from the weekly-report block).
- `SiteNode.Posture` is `omitempty` — the field is absent from the JSON response
  until the first successful health fetch for that node.

Rationale:

Posture data requires a separate runtime health call and must not block heartbeat
handling or the site health response. The async pattern keeps the heartbeat path
fast. Excluding `LockoutRiskLevels` structurally (not at serialization time)
ensures it can never appear even through future refactors.
