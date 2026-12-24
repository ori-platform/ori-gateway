<div align="center">

  <h1>🛰️ ori-gateway</h1>

  <h3><strong>The site coordinator for Ori devices.</strong></h3>

[![License](https://img.shields.io/badge/license-Apache%202.0-1E6B4A?style=flat-square)](LICENSE)
[![Go](https://img.shields.io/badge/go-1.27-1E6B4A?style=flat-square)](https://go.dev)
[![CI](https://github.com/ori-platform/ori-gateway/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/ori-platform/ori-gateway/actions/workflows/ci.yml)
[![Release](https://img.shields.io/badge/release-v1.0.0-1E6B4A?style=flat-square)](#release-status)
[![Runs on](https://img.shields.io/badge/runs%20on-Linux%20%C2%B7%20macOS-C8A951?style=flat-square)](#quick-start--a-laptop-and-a-broker)

</div>

---

# The LAN gateway for Ori

> **One device has a brain. A site needs a coordinator.**

[`ori-runtime`](https://github.com/ori-platform/ori-runtime) gives each physical device its own reasoning and its own safety core. `ori-gateway` sits on the same local network and does the jobs no single device can do well:

- it offers a larger model than a Pi can hold;
- it tells every device whether that model is reachable;
- it keeps the whole site's health in one place;
- it carries each device's evidence to the authority that keeps it, without losing a byte.

It runs on a laptop, a NUC or a small server, and it keeps working when the internet doesn't.

The gateway **never holds authority over the physical world**. The runtime decides what a device may do. The gateway can be slow, offline or gone, and every device keeps protecting its site.

The platform story is at [oriplatform.dev](https://oriplatform.dev), and every Ori term is defined in the [Ori glossary](https://oriplatform.dev/glossary).

---

## Where it sits

```mermaid
flowchart LR
    subgraph site["🏠 One site, one LAN"]
        direction LR
        R1["🧠 ori-runtime<br/>device 1"]
        R2["🧠 ori-runtime<br/>device 2"]
        B[("📡 MQTT broker")]
        G["🛰️ ori-gateway"]
        M["🦙 LAN model<br/>llama.cpp"]
        R1 <--> B
        R2 <--> B
        B <--> G
        G --> M
    end
    P["📱 Ori app<br/>(on the LAN)"] -- "TLS 1.3, paired" --> G
    S["✉️ SMS provider"] -- "webhook" --> G
    R1 -- "alerts, WhatsApp replies" --> W["📨 SMS and WhatsApp<br/>providers"]
    G -- "evidence, HTTPS" --> A["🔏 Evidence authority"]
    G -. "opt-in cloud hop" .-> C["☁️ Cloud service"]
    R1 -- "DevicePolicy fetch" --> C

    classDef runtime fill:#1E6B4A,stroke:#14482F,color:#fff
    classDef gateway fill:#C8A951,stroke:#8A7330,color:#1b1b1b
    classDef outside fill:#F4F1E8,stroke:#8A7330,color:#1b1b1b
    class R1,R2 runtime
    class G gateway
    class A,C,P,S,W,M,B outside
```

**The target architecture.** Every piece of data the evidence authority or the cloud service needs from a runtime travels through the gateway. A running runtime talks to the outside world directly in two ways only. It sends alerts to its SMS and WhatsApp providers and polls them for WhatsApp replies. It also fetches its DevicePolicy, the cloud-signed record of the customer's subscription, from the cloud service, including a policy fetched by reference for a remote command; that fetch carries no runtime data out, and the gateway has no part in it. The diagram draws these two paths for device 1 only, but every runtime has them. Apart from those, the one intended direct path is commissioning, where an operator downloads the runtime's configuration under a provisioning token that expires and cannot be used twice.

**Today, the code does not yet match.** A runtime still sends telemetry, sensor status and install status to the cloud service directly, bypassing the gateway. They are planned to move through the gateway; until they do, runtime data reaches the cloud by a second path.

Each layer has its own job, and none takes over another's:

| Layer | Scope | Job |
| --- | --- | --- |
| 🧠 [`ori-runtime`](https://github.com/ori-platform/ori-runtime) | One device | Reasons, decides and acts, under graduated authority tiers |
| 🛰️ `ori-gateway` | One site | Reasons on the LAN, signals reachability, coordinates, and carries evidence |
| ☁️ The cloud service | A fleet | Receives site state and reports, and runs the commercial layer |

---

## What the gateway does

### 1. 🦙 Tier 3 reasoning on the LAN

When a device's local model isn't enough and the internet is down or unwanted, the runtime can escalate to the gateway's larger model. Providers are chosen in config: `llama_cpp` for a local model server, `cloud_llm` for a hosted model, and `echo` for tests. Every reply echoes the request's `request_id`, including on timeout, error or a provider panic, so a device never waits on a lost answer.

### 2. 💓 A heartbeat that means it

The gateway publishes a signed heartbeat for each device, on `ori/{device_id}/gateway/health`, every 30 seconds by default (configurable from 1 to 30). Devices use it to decide whether Tier 3 is reachable. If the heartbeat can't keep going out, the gateway reports failure or exits. It never pretends to be available.

### 3. 🗺️ Site coordination

The gateway gathers every device's runtime heartbeat into one site view. That covers health, capability posture and runtime posture records, and the view is available on an optional loopback `GET /health`. Severity is never softened: a device that goes silent after a `critical` report stays `critical`, across a gateway restart too.

### 4. 📦 A durable evidence courier

Devices hand the gateway their evidence. The gateway commits the exact bytes to disk before acknowledging custody, then delivers them to the evidence authority over its own authenticated HTTPS channel, in order per device and lane. It holds **no device or authority signing key**. It never verifies, rewrites or re-signs a device's artifact, and it never treats custody as a receipt. Evidence is never discarded: a refused artifact is released only by archiving it on a verified retention.

### And around those four

| | Capability | What it does |
| --- | --- | --- |
| 📱 | **LAN app surface** | Serves the paired Ori app on the LAN over TLS 1.3 with a client certificate. It relays a Tier C reply to the runtime without judging it, and lists only the proposals the runtime discloses. |
| ✉️ | **SMS webhook bridge** | Takes a provider's SMS webhook, bounds it per sender, signs it under webhook-bridge/v1 and forwards it to the runtime. |
| 🔔 | **Alert-delivery courier** | Holds the runtime's signed alert-delivery records durably until the forwarding hop accepts or rejects them. |
| ☁️ | **Cloud hop** (opt-in) | Sends the cloud service site health, Tier C decision rows and node-state records. Disabled, it does no network work at all. |
| 🔐 | **Post-quantum-ready TLS** | Every TLS client offers X25519MLKEM768 first, then x25519 and secp256r1, and no setting changes that order. |

---

## What the gateway is not

- ❌ **Not the runtime.** It never decides, approves or performs a physical action, and never promotes or downgrades a device's action tier.
- ❌ **Not in the Tier D path.** Tier D safety fires locally in the runtime before any gateway, cloud or network system is consulted. The gateway even refuses to publish to a firmware node's command topics.
- ❌ **Not an evidence authority.** It carries evidence. It signs no artifact and verifies no device or authority signature.
- ❌ **Not a store of reasoning.** It never persists reasoning results, and it never reads runtime databases. Runtime data reaches it only through the runtime's signed export interfaces.
- ❌ **Not the cloud.** Fleet analytics and billing belong to the cloud service, and the hop to it is opt-in.

---

## Quick start — a laptop and a broker

You need Go 1.27 and an MQTT broker. Mosquitto is the simplest: `brew install mosquitto` or `apt install mosquitto`.

```bash
git clone https://github.com/ori-platform/ori-gateway.git
cd ori-gateway
go build -o ori-gateway ./cmd/ori-gateway
./ori-gateway --version
```

Write a minimal `gateway.yaml` for one device, a loopback broker and the `echo` provider:

```yaml
gateway:
  broker_url: "tcp://127.0.0.1:1883"
  device_ids: ["dev-01"]
  state_directory: "/tmp/ori-gateway-state"   # mode 0700, owned by the user running the gateway
  auth:
    devices:
      dev-01:
        secret_env: "DEV_01_GATEWAY_SECRET"  # the variable's name, never the secret; one secret per device
provider:
  name: echo
```

Then start a broker, the gateway, and a subscriber that watches its heartbeat:

```bash
mkdir -m 700 /tmp/ori-gateway-state
mosquitto -p 1883 &
export DEV_01_GATEWAY_SECRET="$(openssl rand -hex 32)"   # dev-01's runtime must hold the same value
./ori-gateway -config gateway.yaml &
mosquitto_sub -p 1883 -t ori/dev-01/gateway/health -C 1
```

```json
{"status":"starting","uptime_s":0,"provider":"echo","timestamp_ms":…,"auth":{"scheme":"hmac-sha256","signed_at_ms":…,"signature":"hmac-sha256:…"}}
```

Every option, with its limits, is documented in [`gateway.yaml.example`](gateway.yaml.example). A broker on another host needs `mqtts` and credentials: plaintext and anonymous access are allowed only on loopback.

---

## Security by design

| | Rule |
| --- | --- |
| 🔑 | **Authentication is always on.** Every runtime-gateway envelope is HMAC-signed and checked for freshness and replay. `gateway.auth.enabled: false` is refused at load. |
| 🔒 | **Sensitive exports are sealed.** With encryption on, sensor history, action logs, reasoning logs and Tier C decisions arrive encrypted under a key derived from the device's own secret. |
| 📏 | **Every input is bounded before it is read.** Each MQTT topic has a size, a rate and a byte budget per device. A refused payload is never parsed or answered. |
| 🧾 | **Secrets stay out of config.** Config names environment variables. It never holds a value. |
| 🧱 | **Ordered start, one-step stop.** Each stage starts only after the one before it succeeds, and stopping refuses new work before joining what is in flight. |
| 🛡️ | **Supply chain.** Actions are pinned to commit SHAs, `go mod verify` runs first in every job, and releases are signed with no dependency caches. |

The binding rules are the gateway invariants, `GW-1` to `GW-28`. Each is summarised in [`AGENTS.md`](AGENTS.md) and stated in full, with the tests that verify it, in [`docs/INVARIANTS.md`](docs/INVARIANTS.md). To report a vulnerability, see [`SECURITY.md`](SECURITY.md).

---

## Contracts

The gateway is built against the current versions of these [`ori-specs`](https://github.com/ori-platform/ori-specs) contracts. This list is not a conformance claim: what the gateway implements of each version is recorded in the `ori-specs` status records. Where a contract has vectors, the tests read a vendored copy pinned by commit, never a live checkout.

| Contract | The gateway's role |
| --- | --- |
| `gateway-api/v2` · `gateway-api/v3` | 🛰️ The runtime-gateway MQTT API: reasoning, heartbeats, exports, payload bounds, replay |
| `gateway-config/v3` | 🛰️ This repository's configuration |
| `gateway-mqtt-canonical-json/v1` | 🛰️ The canonical JSON the gateway and the runtime both sign |
| `gateway-evidence-carriage/v1` · `gateway-evidence-carriage/v2` · `evidence-exchange/v1` · `evidence-transport/v2` | 📦 Evidence custody and delivery to the authority |
| `alert-delivery/v1` · `alert-delivery/v3` · `alert-delivery-transport/v2` | 🔔 Alert-delivery custody |
| `runtime-health/v4` · `runtime-health/v5` · `runtime-posture/v1` · `node-state/v1` · `ed25519-verification/v1` | 🗺️ Reads the runtime's health and verifies its signed records |
| `gateway-cloud-hop/v1` · `gateway-cloud-hop/v2` | ☁️ The opt-in hop to the cloud service, with the record relay |
| `lan-app-api/v2` · `app-notice/v1` · `ed25519-key-admission/v1` | 📱 The LAN app surface, reply relay and app notices |
| `webhook-bridge/v1` | ✉️ The SMS webhook bridge |
| `transport-security/v1` | 🔐 The TLS policy on every link |
| `gateway-operator-socket/v2` | 🧰 Local operator commands |

---

## Operations

[`docs/OPERATIONS.md`](docs/OPERATIONS.md) is the operator's guide. It covers what each start refusal means and how to fix it, evidence delivery blocked behind a refused artifact, the bridge's rate limits, and the TLS link classes.

---

## Development

```bash
pre-commit install
go test ./...
go vet ./...
```

CI runs each gate step on its own, plus `go test -race ./...`. [`.github/workflows/ci.yml`](.github/workflows/ci.yml) is authoritative, and [`AGENTS.md`](AGENTS.md) lists every step. A contract case the gateway does not yet meet is pinned as an expected failure that names its missing requirement. It is never skipped.

An integration test drives the real courier against a running evidence authority ingest service. It sits behind a build tag, outside the default run:

```bash
ORI_EVIDENCE_INGEST_BIN=/path/to/the/built/ingest/service \
  go test -tags evidence_integration -run TestAgainstTheEvidenceAuthority -v ./internal/evidence/courier
```

Contributions are welcome. Read [`CONTRIBUTING.md`](CONTRIBUTING.md) first.

---

## Release status

| Release | Status |
| --- | --- |
| `v1.0.0` | ✅ Tagged. The first supported deployment, verified with the runtime. |
| `v2.0.0-rc.1` | 🧪 Notes prepared in [`docs/releases/v2.0.0-rc.1.md`](docs/releases/v2.0.0-rc.1.md). Not yet tagged. |
| `v2.0.0` | 🧪 Notes prepared in [`docs/releases/v2.0.0.md`](docs/releases/v2.0.0.md). Not yet tagged. |

Each release claim rests on the vendored contract vectors and the gateway's own tests. A claim names any hardware run or end-to-end run separately, and makes none it hasn't done.

The gateway carries its own [SemVer](https://semver.org) line, because it deploys independently of the other repositories. `ori-gateway --version` reports build provenance: an ordinary build embeds the source commit and dirty state, and release builds inject explicit values:

```bash
go build -ldflags "\
  -X main.version=v2.0.0 \
  -X main.commit=$(git rev-parse HEAD) \
  -X main.buildDate=$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  ./cmd/ori-gateway
```

How releases are signed and verified is in [`docs/RELEASE_SIGNING.md`](docs/RELEASE_SIGNING.md).

---

## License

[Apache-2.0](LICENSE) · Ori by [Ori Nexus Systems](https://oriplatform.dev/about)
