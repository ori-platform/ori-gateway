# Operating ori-gateway

## Running the gateway as a service

Sites are often unattended, so the gateway runs under systemd and comes back by
itself. It exits rather than run without its heartbeat (GW-6), and on any
failed start or stage (status 1), and
[`packaging/systemd/ori-gateway.service`](../packaging/systemd/ori-gateway.service)
restarts it 5 seconds later (`Restart=on-failure`, as the runtime's own unit
does). A clean stop exits 0, and an explicit `systemctl stop` is never
undone. The unit also starts the gateway at boot.

The unit runs the gateway as its own system user, with `/var/lib/ori-gateway`
(mode 0700) as the only writable tree: it holds `gateway.state_directory`, the
operator socket and every queue at their `gateway.yaml.example` paths. Install
it once per host:

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin ori-gateway
sudo install -m 0755 ori-gateway-<version>-linux-<arch> /usr/local/bin/ori-gateway   # a verified release binary
sudo install -d -m 0750 -g ori-gateway /etc/ori-gateway
sudo install -m 0640 -g ori-gateway gateway.yaml /etc/ori-gateway/gateway.yaml
sudo install -m 0600 /dev/null /etc/ori-gateway/ori-gateway.env   # then add the secrets
sudo install -m 0644 packaging/systemd/ori-gateway.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now ori-gateway
```

`gateway.yaml` holds no secret, only the names of the environment variables
that do (GW-12); it still names the broker and the site's paths, so it is
readable by root and the gateway's group alone. Put their values in `/etc/ori-gateway/ori-gateway.env`, one
`NAME=value` a line, readable by root alone; systemd reads it before dropping
to the gateway's user. The unit requires the file: without it systemd refuses to start
the service and names the missing file. Keep every directory the configuration names below
`/var/lib/ori-gateway`, or add it to the unit's `ReadWritePaths`: under
`ProtectSystem=strict` the gateway can write nowhere else, and a directory it
cannot create refuses the start. `journalctl -u ori-gateway` shows its log.

A configuration the gateway refuses is refused again on every restart, every 5
seconds, until it is corrected; `systemctl status ori-gateway` and the journal
name the refusal.

## The custody secret

The gateway authenticates each custody acknowledgement it produces with a
secret of its own. The variable that holds it is whatever
`gateway.custody.secret_env` names. The operator chooses the name; the gateway
has no fixed one. Put the name in
`gateway.yaml` and the value in the environment file (`gateway.yaml.example`
shows the key). Evidence carriage needs it: with `evidence.enabled`, a
configuration that sets no `gateway.custody.secret_env` stops the start
(`evidence courier requires dedicated custody configuration`).

The name has surrounding whitespace removed. After that, the load refuses
it unless:

- it holds no space, tab, line break or `=`; and
- it differs from every `secret_env` and `previous_secret_env` under
  `gateway.auth.devices`.

The gateway also compares the values when it reads them, and refuses a custody
secret equal to any device's current or previous secret. With
`evidence.enabled`, `evidence.secret_env`'s value must differ from it too.
With `cloud_hop` enabled, `cloud_hop.secret_env` must name a different
variable from the custody one, and hold a different value. `gateway.broker_password_env` must also name a different variable from
the custody one. So must `alert_delivery.secret_env`, once `alert_delivery` is
enabled with its forwarding keys set.

At start, whenever `gateway.custody.secret_env` is set, whether or not evidence
is enabled, the gateway reads the variable exactly as set, without trimming:

- A variable that is unset or empty stops the start
  (`gateway.custody.secret_env names "<name>" but that environment variable is
  empty`).
- A value with leading or trailing whitespace stops the start, so provision it
  without a trailing newline.

With the key unset or empty and evidence disabled, the gateway issues no
custody and starts normally.

## Evidence delivery blocked

The courier delivers each device's artifacts to the evidence authority in two
lanes per device, each oldest first: the device's anchor registrations, and
every other artifact it delivers. A hold, a wait or a back-off in one lane
never delays the device's other lane or another device, so a registration
waiting on commissioning never stalls evidence under an epoch already
confirmed.

When the evidence authority refuses the head of a device's evidence lane for
good, the courier holds it: the artifact is not discarded, the running gateway
does not send it again, and every later artifact **in that lane of that
device** waits behind it. Once the hold has been written to disk, no restart
sends it again either; until then, each restart sends it once, as described
under *The hold survives a restart*. The gateway reports `blocked` only when
every pending artifact is in a held lane; one held lane beside others still
delivering is reported `degraded`.

A registration refused for good is **held** in its lane, like evidence: the
evidence authority's refusal is terminal, and without a retention the authority
has verifiably kept, nothing leaves the gateway's custody
(`evidence-transport/v2`). A held registration blocks later registrations of the
same device until it is resolved, and never the device's evidence lane or
another device.

A terminal refusal the evidence authority has verifiably retained
(`refused_retained` at `400 malformed`, `409 conflict` or `422`
`bad_authenticator`, `binding_mismatch` or `commissioning_digest_mismatch`,
with a retention whose MAC and binding verify) is **archived**: the artifact
leaves its lane and the gateway's custody, the lane goes on to the next one,
and the artifact is never sent again. It is neither held nor pending. Its
digest joins the device's incident for its epoch, artifact type, status and
reason, a private file `.ori-evidence-incident-<SHA-256 of that key>` in the
outbound queue directory, committed before the queue record is removed. An
incident keeps the digest of every distinct member and its first and last
refusal time on the gateway clock, survives restarts, and is never trimmed:
it grows by about 74 bytes for each distinct retained refusal, which the
evidence authority's per-identity retention allowance bounds. Every incident
is reported in site health under `incidents` and degrades the gateway until
it is acknowledged (see [Acknowledging an evidence
incident](#acknowledging-an-evidence-incident)). If the incident cannot be written, the
artifact stays queued and its lane is held in memory only, the store is
reported `store_unavailable`, and each restart sends it once more until an
archive commits. If the incident is written but the queue record cannot be
removed, the artifact is listed as held in memory beside the incident that
counts it, with `store_unavailable`; the next restart resends it, and the
resend removes the record without changing the incident. The runtime re-offers
an artifact until it receives its custody acknowledgement, so the same bytes
can be queued again after their archive: the copy is pending like any other,
and its archive changes nothing in the incident. A `refused_retained` response whose retention is absent,
does not verify or does not bind the artifact is an unrecognised outcome and
backs off; it releases nothing.

### Capacity and admission

`evidence.max_items` and `evidence.max_bytes` are shared equally across
`gateway.device_ids`: each device may hold at most `max_items / N` records and
`max_bytes / N` bytes across its two lanes. Every share reserves one item and
the bytes of one maximum-size registration record for registrations only:
evidence is refused `queue_full` before it would take that reserve, so a
device whose evidence is waiting on an unconfirmed epoch can always admit the
registration that confirms it. A device past its own share is refused
`queue_full` at admission, so a held or flooded device cannot take another
device's capacity. A `gateway.device_ids` entry carrying a control character
(NUL among them), `/`, `+`, `#` or `|` is always refused at startup. With the courier enabled, each
entry must also be 1 to 128 Unicode characters with no whitespace, `/`, `+` or
`#`; the configuration is refused at startup otherwise, since every artifact of
such a device would be refused at admission.
The configuration is refused at startup if a share is under two items or the
encoded bytes of one maximum-size registration record plus one maximum-size
evidence record (2,796,613 bytes).
With the defaults (`max_items: 10000`, `max_bytes: 268435456`) and four devices,
each device has 2,500 records and 64 MiB. A queue written while capacity was
gateway-wide opens unchanged even if one device holds more than its new share;
that device's admissions are refused until it drains below it.

**Firmware devices.** A firmware node has no principal on the evidence topics.
To carry its anchor registration, map it to the runtime that manages it under
`evidence.firmware_devices` (gateway-config/v3):

```yaml
evidence:
  firmware_devices:
    ori-fw-7c9f2b3a: site-a-edge-01
```

Each key is a firmware device ID: 1 to 128 Unicode characters with no control
character, whitespace, `/`, `+`, `#` or `|`, and never an entry of
`gateway.device_ids`. Each value must be an entry of
`gateway.device_ids`. The gateway then serves that device's four evidence
topics (`ori/{device_id}/evidence/outbound`, `.../outbound/ack`,
`.../inbound` and `.../inbound/ack`), and no other topic, for the managing
runtime's broker principal. Give that principal access to those topics on the
broker before the change takes effect. The device is not a runtime node: it has
no posture, heartbeat or other topic family.

When a device declares `gateway-evidence-carriage/v1`, so that shares are
reserved, each firmware device takes one item and one maximum registration
record before the runtimes' shares are divided. Its share holds only its
registration: a second registration, or any envelope or checkpoint published
under its identity, is refused `queue_full`. The configuration is refused at
startup if what remains leaves a runtime share under the minimum above.
Removing a key makes the firmware device a removed device: its carriage is
refused as unconfigured, and its lanes are kept. The startup refuses a key
whose runtime is not in `gateway.device_ids`, so a change that removes a
runtime must remove or remap its firmware keys in the same change. Changing a key's value moves the device to another runtime. It keeps its
lanes, under the new runtime's carriage declaration.

An artifact larger than 1,048,576 bytes is refused `malformed` at admission,
before custody, because no evidence authority accepts it. A carriage whose
topic names a device neither in `gateway.device_ids` nor mapped under
`evidence.firmware_devices` is rejected before admission:
nothing is admitted, no custody is issued, and no acknowledgement is published,
so the runtime keeps the bytes and retries. `queue_full` means only that a
configured device's own share is full. The rejection raises
`device_unconfigured` (below); add the device to `gateway.device_ids` and
restart, and the fault clears on that device's next admitted handoff.

The courier never reads an artifact's declared version (`v`). It reads only
the routing fields — `device_id`, and `local_seq` for a delivery envelope — so
an artifact version it does not know is admitted and delivered, and the
evidence authority alone decides whether it supports it. An artifact is refused
`malformed` at admission only when those routing fields are missing or cannot
be parsed.

At every start each evidence store (`evidence.queue_directory` and
`evidence.return_queue_directory`) refuses a directory that is a symlink,
grants any access to group or other users, or is owned by another user
(`evidence: queue directory must be owned by the user the gateway runs as`),
as the gateway state directory does. A gateway run as root, or with
`CAP_DAC_OVERRIDE` or `CAP_DAC_READ_SEARCH`, now refuses a queue directory
another account owns (its service user, say), which earlier releases opened:
with the gateway stopped, hand each directory to the user the gateway runs as
(`chown -R <user>:<group> <directory>`). A gateway with no permission
override, on a file system that checks mode bits locally, could not use such
a directory before either; only its error changes. On a file system that forces an owner (vfat, or fuse or NFS mounted
with a fixed `uid`, or a mode giving group or other users access), a
directory the gateway creates there is refused before its marker is written,
and nothing is left at the queue path; put the queue on a file system that
keeps the gateway's ownership and mode. The gateway builds a new
queue directory under a staged name beside its path, writes its ownership
marker inside, and renames it into place, so a power cut while a queue is
first created leaves either no directory or a marked one, never an unmarked
directory the next start would refuse; the next start removes a staged
directory an interrupted creation left beside the path
(`.ori-staged-queue-<digest of the queue's name>-<n>`), only while it is a
real directory, not a symlink, owned by the gateway's user and holding nothing
but marker files. An existing directory without the marker, or with a
marker that is not exactly its body, is still never adopted. An earlier
release wrote the marker in place after creating the directory, so a power cut
during its first start could leave the queue directory empty with no marker or
a torn one; every later start refuses it. With the gateway stopped, check that
the directory holds nothing but `.ori-evidence-queue-v1` (or nothing at all),
remove it, and start the gateway, which creates it afresh. It then makes the path to its directory durable
with the same climb the gateway state directory takes (below, under the state
directory's provisioning): its parent, and each parent above while the one
below is a real directory owned by the gateway's user, a mount root ending the
climb before its parent. As there, a sync opens each directory read-only, so
the gateway's user must be able to read, not only search, each directory the
climb syncs. A sync that fails refuses the start (`evidence: sync evidence
queue directory ancestor directory`, or `inspect …` when a directory on the
path cannot be inspected), so custody is never answered from a directory whose own entry a
power loss could drop. A directory created by a start refused there keeps its
ownership marker, and the next start climbs again. Every store probe also
syncs the directory holding the store's directory, unless the store's
directory is a mount root.

### Which refusals block

A refusal is classified in one place in the code, from the refusal policy
table in `ori-specs` `evidence-transport/v2.md`. Each status admits only its own
closed list of reasons. A reason the status does not admit, including none, is
recorded as `unrecognised` and takes that status's fail-closed action, so an
invalid pair never shows as a valid-looking reason. The `retriable` flag the
evidence authority sends is never used to select a well-formed refusal's class.

| Status | Reasons the status admits | Action | Any other reason |
| --- | --- | --- | --- |
| `400` | `malformed` | Hold | Hold, recorded `unrecognised` |
| `401` | `malformed`, `unknown_key`, `bad_authenticator`, `stale`, `replay` | Retry on the device's next handoff only | Same, recorded `unrecognised` |
| `403` | `not_authorized` | Retry on the device's next handoff only | Same, recorded `unrecognised` |
| `409` | `conflict` | Hold | Hold, recorded `unrecognised` |
| `409` | `pending_registration_conflict` | Back off, in the registration lane only | — |
| `422` | `bad_authenticator`, `binding_mismatch`, `commissioning_digest_mismatch` | Hold | Hold, recorded `unrecognised` |
| `422` | `unrecognised_version`, `unknown_key` | Retry on the device's next handoff only | — |
| `429` | `rate_limited`, `pending_registration_limit` | Back off, never sooner than `Retry-After` | Back off, never sooner than a parseable `Retry-After`, recorded `unrecognised` |
| `503` | `unavailable`, `retention_capacity_unavailable` | Back off | Same, recorded `unrecognised` |
| `507` | `retention_capacity_exhausted` | Hold that device's lane | Hold, recorded `unrecognised` |

Site health records a `507` hold as `channel_capacity_exhausted`, and a
`503 retention_capacity_unavailable` as `authority_retention_capacity_unavailable`,
apart from a generic `503`. Neither clears with time, and the gateway never
evicts evidence to make room. A `503 retention_capacity_unavailable` clears
when the evidence authority's operator restores or extends its retention
capacity; the gateway keeps backing off and delivers once it does. A `507`
means the device's identity is already under an identity-scoped disposition:
more capacity does not release it, and the device needs identity replacement
(`evidence-exchange/v2`), which starts a new lane.

After a restart, a lane restored into a back-off is listed `backing_off` and
degrades the gateway, but names no failure until its next attempt: the
back-off record keeps when the head may next be sent, not why or when it
failed. Site health's `last_error` and `last_failure_at_ms` then show the
latest failure this process observed, or a restored hold's, or are absent;
their absence never means delivery is clean. A restored hold keeps its
recorded status, reason and time.

A `refused_retained` response is not handled yet: it is treated as an
unrecognised outcome, kept and backed off, never retired or discarded.

`400 unknown_key`, `409 unknown_key` and `422 malformed` are invalid output
from the evidence authority — malformed bytes are a `400` — so they hold and are
recorded as `unrecognised`. An artifact of an unsupported version is
`422 unrecognised_version`: it waits for the device's next handoff, or a
restart, and is delivered once the evidence authority supports it. `wrong_purpose`, `retired_key`, `unknown_sequence` and
`non_contiguous_range` are reasons on the runtime return path, not on this hop;
at `422` they hold as `unrecognised`.

`409 pending_registration_conflict` means the evidence authority holds a
different registration pending under the same commissioning reference. The
registration is kept and backed off in its own lane until that one is applied
or refused; the device's other artifacts keep flowing. Site health reports the
registration lane `backing_off`, and the stalled line carries the reason.
`429 pending_registration_limit` means the evidence authority already holds as
many pending registrations for the device as it keeps; the registration waits
at least `Retry-After`, and without a positive whole-second `Retry-After` the
response is an unrecognised outcome and backs off.

A registration accepted pending (`200` with no epoch confirmation) is
delivered: its entry retires, and the runtime re-offers the same bytes until a
confirmation reaches it. Each re-offer is a new admission. A `200` with an epoch
confirmation stages it for the runtime. The two are told apart only by the
declared type of the returned authority artifacts.

A handoff is a newly admitted artifact for the same device (for both of its
lanes), an authenticated admission for the same device refused `queue_full`
(for both of its lanes), a `200` retiring an anchor registration for the same
device, with or without a confirmation (for its evidence lane), or any start of
the courier. A runtime re-sending bytes already queued is not a handoff, and
neither is a signal for a handoff the lane's last attempt already answered. A
handoff for one device never retries another device's refusal, and a handoff
never brings a back-off forward.

Anything outside the table is an **unrecognised outcome**: a status the table
does not name (such as `404`, `405`, `413` or `500`), a response whose media
type, body, fields, digest binding or outcome is invalid or absent, a
`429 rate_limited` or `429 pending_registration_limit` without `Retry-After`,
and any `2xx` that is not a clean
`200` acceptance — including a `200` marked `retriable: true` or missing the
receipt an envelope requires. The artifact is kept, recorded `unrecognised`,
reported degraded, and retried after a back-off that doubles from its base up
to its bound. It is
never retired, never held, and never resent immediately.

Once a device declares `gateway-evidence-carriage/v1`, the base and bound are
`evidence.backoff_base_s` (default: the delivery interval, `retry_interval_s`)
and `evidence.backoff_max_s` (default: 300, or the base if that is longer), and
the configuration is refused at startup unless
`backoff_max_s >= backoff_base_s >= retry_interval_s`. A site that declares
nothing does not consume those keys: its base is the delivery interval and its
bound 300 seconds, or the delivery interval if longer. Every back-off waits at
least the delivery interval, and a `Retry-After` is an additional floor.

Back-offs are persisted beside the queue record
(`.ori-evidence-backoff-<queue_record>`), so a restart waits out the rest of a
back-off rather than resending early.

A back-off waits until its deadline has passed on both the wall clock and the
monotonic clock, so a wall clock that steps forward never shortens it. A wall
clock that steps backwards stretches the wait only up to the longest the
back-off could have been: `backoff_max_s`, or its `Retry-After` if longer.
That shortened deadline is written back to the back-off record, so a restart
restores it rather than bounding the original deadline afresh. If the write
fails, the shortened deadline holds in the running gateway and the store
reports `store_unavailable`; a restart before a successful write may then wait
the bound again.
After a restart the wall clock is the only record of the time that passed, so
the rest of the wait it shows is held on both clocks from then on.

A back-off record without a `Retry-After` is written as version 1. One with a
`Retry-After` is written as version 2, which also records it. A gateway that
predates version 2 refuses to open a queue holding a version 2 record. Before
rolling back to such a gateway, stop the gateway, wait until the
`not_before_ms` of every `.ori-evidence-backoff-*` file whose `"v"` is `2` has
passed, then remove those files. Removing one sooner lets the older gateway
retry before the `Retry-After`.

A refusal that does not hold leaves the artifact at the head of its lane. Site
health reports that lane `waiting_handoff` or `backing_off`, and the later
artifacts in that lane wait until it is delivered. A `400` refused before
authentication carries no artifact digest and is classified the same way as one
that does.

`evidence-transport/v2` defines `409 conflict` as a real conflict with state the
evidence authority holds, never its own storage failure, which is
`503 unavailable`. An authority that answers `409` for a failure on its own side
is not conformant. Before quarantining a `409`, confirm with the evidence
authority's operator that the conflict is real; if it was not, use *Retrying a
held artifact once* below.

### Authority artifacts returned to the runtime

Receipts, epoch confirmations, evidence dispositions and custody
acknowledgements the gateway carries back to a runtime retire only on the runtime's authenticated acknowledgement,
as `gateway-evidence-carriage/v1` defines it. `applied` with an empty `reason`
retires. A refusal for
`malformed`, `bad_authenticator`, `binding_mismatch`, `non_contiguous_range`,
`superseded` or `restatement_conflict` retires. A refusal for
`unrecognised_version`, `wrong_purpose`, `unknown_key`, `retired_key` or
`unknown_sequence` keeps the artifact, and so does a refusal naming any other
reason. So does an acknowledgement that breaks the grammar: an `outcome` that is
neither `applied` nor `refused`, `applied` with a `reason`, or `refused` with an
empty one. Each of these logs `evidence inbound acknowledgement unrecognised;
authority artifact held until a receiver state change` with `outcome` and
`reason` attributes, each quoted and cut at 64 bytes. A kept artifact is carried again when the
runtime it is for next hands off a new artifact the gateway admits, or on a
gateway restart, never on `evidence.retry_interval_s`. Another runtime's
handoff, a carriage the gateway refuses, and a runtime carrying again an
artifact the gateway already queued, do not carry it again. An acknowledgement that
does not verify, does not name the queued artifact, or is missing a member or
carries one with the wrong JSON type, such as a null `reason`, is not a
decision: the
artifact is carried again on the retry interval in a newly signed envelope.

The gateway publishes each returned artifact in its canonical JSON form, and
the runtime's acknowledgement names it by the SHA-256 of those canonical bytes.
The gateway stages no authority artifact whose canonical form is over 1,048,576
bytes, the most the inbound topic can carry. Today the evidence channel already
refuses any authority response over 1,048,576 bytes before reading it, so such
an artifact cannot arrive; the staging bound stands behind that. Either way the
attempt is an unrecognised outcome: the outbound entry stays queued and backs
off, artifacts staged before the refusal stay staged, and
`gateway.evidence_delivery` reads degraded. The device's other lane and every
other device keep delivering.

An authority artifact that could not be carried to the runtime without
breaking gateway-api/v2's Payload Member Rule, such as one naming a member
twice, is not staged either. The gateway logs `evidence authority artifact
refused under the payload member rule` with its `artifact_type` and `reason`,
and the attempt is handled exactly as for an oversized artifact: unrecognised,
the outbound entry kept and backed off, artifacts staged before it kept, and
`gateway.evidence_delivery` degraded. An artifact that is malformed or names
another device stays an unrecognised outcome as before.

Nor is an authority artifact with no canonical form under
evidence-exchange/v2: one whose JSON text holds an integer of magnitude above
9,007,199,254,740,991, a non-integer that is neither zero nor of magnitude from
0.0001 up to but not including 10^16, or a string escape of an unpaired
surrogate. A non-integer is judged both on its exact decimal value and on the
double it decodes to, so `1e-400`, which decodes to zero, and
`9999999999999999.9`, which decodes to 10^16, are both refused. No runtime
could name such an artifact in an acknowledgement. The gateway logs
`evidence authority artifact has no canonical form; not staged` with its
`artifact_type` and handles the attempt as for an oversized artifact.

An artifact an earlier release staged before one of these tests applied, and
which the test now refuses, is never published either. Once per gateway start
for that head, the gateway logs, with its `artifact_type`, the SHA-256 of its
stored bytes, its queue record and the reason:

```text
evidence return queue head can never be carried to the runtime; it blocks its device's returns until removed
```

The return queue has one head for each device, so that head blocks its own
device's returns and no other device's. The gateway never removes it on its
own, and this document gives no procedure for removing it.

Each device's returns have their own lane and head, in the order they arrived,
so while an artifact is kept or unacknowledged for one runtime, every other
runtime's returns, custody acknowledgements included, keep going. If the
runtime it is for has stopped handing off, for example while it is offline,
restart the gateway once the condition behind the refusal is repaired; the
restart carries the kept artifact again. A runtime that will never acknowledge
again, because it was decommissioned or now runs under another device ID, keeps
its own artifact carried on every retry interval, and that lane never drains;
this does not delay any other device. Removing a device from `gateway.device_ids`
pauses its lane: the gateway keeps its returns in the return store, never
deletes them, publishes nothing from the lane and processes no acknowledgement
for that device. They count toward the return store's capacity, and repeated
removals can fill it. The gateway raises no fault and names the device nowhere
in health. Configuring the same device ID again and restarting resumes its lane
from its head, in order; a device configured under another device ID never
inherits the lane. No procedure removes a paused lane yet.

### Kept artifacts

A runtime on `gateway-api/v1` carriage, any device that
`evidence.device_carriage` does not declare `gateway-evidence-carriage/v1`,
cannot receive an evidence disposition. The gateway keeps each one the
evidence authority returns for it in the return store, outside every lane:
byte for byte, once however often a response repeats it, in the order it
arrived. A kept artifact is never sent, never retired by an acknowledgement
and never deleted; the device's receipts, epoch confirmations and custody
acknowledgements keep flowing in its lane. While any is kept,
`return_path_incompatible` is in `faults` and the gateway is degraded; health
does not say which device. The log does not report each one; to find the
device, look for the device whose declaration is `gateway-api/v1` while the
evidence authority stops or disposes of its evidence.

Declaring `gateway-evidence-carriage/v1` for that device and restarting stages
its kept artifacts into its lane, after what is already there, in the order
they arrived, and the fault clears. Declaring `gateway-api/v1` again for a
device moves its evidence dispositions out of its lane and keeps them, each
once and in order, even one already sent and not yet acknowledged; an
acknowledgement for a kept artifact retires nothing, and it is sent again once
staged. A device removed from `gateway.device_ids` keeps its kept artifacts and
its paused lane; an artifact returned for it meanwhile joins the lane or is
kept as the declaration it was removed under says. The return queue directory
holds, for each configured device, the declaration it was last configured
under, and for a removed device with no record, `gateway-api/v1` once a
disposition is kept for it: `.ori-evidence-carriage-<SHA-256 of the device_id>`, owner-only, holding
exactly `gateway-api/v1` or `gateway-evidence-carriage/v1`. Never edit or move
it: it is the only record of a removed device's declaration, and a record that
holds anything else, or that is readable by anyone but its owner, stops the
gateway from starting. A gateway built before kept artifacts refuses to open a
return queue directory that holds a carriage record. Moving the records out
lets it open, but it then treats each kept disposition as a lane entry and
sends it to a runtime that cannot receive it, so that device's lane stops at
it; keep the records. Every return queue directory gains its records at the
first start of a release that keeps artifacts, so this applies to every
upgraded site; moving the records out is harmless only where nothing is kept
(`return_path_incompatible` clear). A device that declared
`gateway-evidence-carriage/v1` under a release that wrote no records, and was
removed in the same restart as the upgrade, has no record of that declaration:
its dispositions already in its lane read as kept, and raise
`return_path_incompatible`, until it is configured again; if a disposition was
kept for it while it was removed, they are all restaged after its lane's other
entries when it returns.

Kept artifacts and paused lanes count toward the return store's capacity,
`max_items` records and `max_bytes` encoded bytes, as lane entries do, and are
never evicted. When the store is full, a response whose artifacts it cannot
keep is not staged: its outbound artifact stays at the head of its lane, backs
off with `last_error` `runtime_sink_unavailable`, and is retried; other devices
are unaffected. Space returns as runtimes acknowledge their lanes, or as kept
artifacts are staged and acknowledged once their device is declared
`gateway-evidence-carriage/v1`. A return store above its capacity, after
`max_items` or `max_bytes` is lowered for example, does not open, and the
gateway does not start. Restaging a device's kept artifacts, when it is
declared `gateway-evidence-carriage/v1`, rewrites each under a new queue
sequence, which can be a digit longer; a restage that would take the store
above `max_bytes` writes nothing, and the gateway does not start. Raise
`max_bytes`, or declare the device `gateway-api/v1` again, and restart. With
several devices declared at once, those restaged before the refusal stay
restaged.

### Stopped custody

The evidence authority can stop a device: it returns an evidence disposition
with a stop projection, MACed under the gateway's ingest secret. The gateway
carries the disposition to the runtime with every value unchanged and reads
only its `device_id`. Only
when the stop verifies, binds the request it answers and names a disposition
the same response carries does the gateway move custody; anything else is an
unrecognised outcome, logged as a stalled head, and moves nothing. A
disposition for a device that does not declare
`gateway-evidence-carriage/v1` cannot be carried to it: the gateway keeps it
outside every lane (below), and a verified stop naming it moves custody all
the same.

A verified stop is kept as `.ori-evidence-stop-<SHA-256 of its scope>` in the
outbound queue directory, owner-only. An `identity` stop covers every queued
artifact of the device, in both lanes; an `epoch` stop covers those whose
`anchor_epoch_id` is the stopped epoch. Covered artifacts stay in the queue,
in order, with their bytes, but are never sent, retired, archived or held
again, and a restart reads the same state back. The device's other entries
keep delivering. The gateway never clears a stop: the device must be
reprovisioned, and no procedure in this document removes a stop record or
the artifacts it covers. A stop also ends any back-off, wait or hold on the
artifacts it covers, and their lane's `last_error`.

If a stop covers an artifact whose last attempt was answered but whose
response could not be staged, that response's own authority artifacts, such
as a `delivery_receipt`, are never staged or carried to the runtime: the
stopped artifact is never sent again, so nothing asks for them again. This is
a limit of the contract. The artifact's own bytes stay in stopped custody,
and the evidence authority holds what it returned.

Stopped custody has its own bounds, outside `max_items` and `max_bytes`:
`evidence.stopped_max_items` (default 10000), `evidence.stopped_max_bytes`
(default 268435456), and per device `evidence.stopped_device_max_items` and
`evidence.stopped_device_max_bytes`, each defaulting to its total divided
equally across `gateway.device_ids`. Once a device declares
`gateway-evidence-carriage/v1` the configuration is refused at startup unless
each is positive and each per-device bound is at most its total. Artifacts
already queued move into stopped custody whatever the bound. A later artifact
the stop covers is admitted into stopped custody while within every bound;
beyond one it receives no custody and no acknowledgement, so the runtime keeps
its bytes, and nothing is evicted. A queue that opens above a bound still
opens. `stopped_custody_full` reflects only the stopped custody retained, so
an artifact refused because it alone would pass a byte bound, while what is
retained is below every bound, raises no fault: it shows only in the runtime's
kept bytes and the gateway's log.

While `evidence.enabled` is true, every `gateway.device_ids` entry must be
1 to 128 Unicode characters with no control character, no whitespace, and no
`/`, `+` or `#`, whatever carriage it declares. A configuration that loaded
under an earlier release with such an ID and evidence enabled is refused at
startup after upgrade, under `gateway.device_ids`; rename the device, on the
runtime and in the gateway together, before upgrading. The old ID is then a
removed device: its kept artifacts stay, and its return lane stays paused, as
the removed-device text above says.

Declare `gateway-evidence-carriage/v1` for a device in
`evidence.device_carriage` only once that device's runtime implements it,
evidence dispositions included. The declaration states the runtime's inbound
contract; the gateway does not check it. A runtime that does not apply
dispositions refuses each one `unknown_key`, which does not retire it: if v1 is
declared too early, that device's return lane stays held at the disposition,
carried again on every runtime handoff, and its receipts, epoch confirmations
and custody acknowledgements wait behind it. Nothing is lost: they stay
queued in order and are delivered once the runtime is upgraded and applies
the disposition.

### How to see it

The gateway log carries the state whether or not `site_health` is enabled.

| Level | Message | When |
| --- | --- | --- |
| ERROR | `evidence delivery blocked: the evidence authority permanently refused the queue head` | once, when the head is refused |
| ERROR | `evidence delivery blocked: restored the hold on a permanently refused artifact without sending it` | once per start, when the head is held from an earlier refusal |
| ERROR | `evidence delivery still blocked behind a permanently refused artifact` | every 15 minutes while it stays held |
| ERROR | `evidence delivery hold was not persisted: a restart will send the refused artifact once more` | once, when the hold could not be written; the running gateway still holds the artifact |
| WARN | `evidence delivery unblocked: the refused artifact is no longer at the queue head` | once, if the held artifact leaves the head while the process runs |
| WARN | `evidence delivery stalled: the queue head was not delivered` | once, on the first failure after a success, on a new head, or when the head starts waiting for a handoff |
| WARN | `evidence delivery still stalled at the queue head` | at most every 15 minutes while it stays stalled |
| INFO | `evidence delivery resumed` | once, when a stalled head is delivered |

The blocked lines carry:

- `artifact_digest` — `sha256:` over the artifact bytes, the digest the evidence
  authority records;
- `queue_record` — the name of the record in the queue directory, without its
  `.json` suffix;
- `artifact_type`, `device_id` and `lane`;
- `refusal_status` and `reason` — the reason when the refusal's status admits
  it (the table above), otherwise `unrecognised`, so nothing the far end
  chooses reaches the log and an invalid pair never looks valid;
- `first_held_at` — when this artifact was first refused, carried across
  restarts;
- `acknowledged` — always `false`: no command acknowledges a hold;
- `hold_persisted` — whether the hold was written beside the record;
- `queued_behind` — how many artifacts are waiting behind it in its lane.

The stalled lines carry `artifact_digest`, `queue_record`, `device_id`, `lane`,
`failure` (the gateway's own closed vocabulary, such as `channel_unavailable`
or `malformed_channel_response`), `reason`, `retry` (`backoff`, or
`next_handoff` for a refusal that waits for the device's next handoff) and
`queued`, that lane's queue depth. Transport error text never reaches the
log. An attempt that fails before the authority is contacted is recorded
`delivery_pending`, backs off like any other, and logs `evidence delivery not
attempted: a local failure before the channel` with `cause` (`nonce`,
`clock_out_of_range`, `preimage` or `request`), `artifact_digest`,
`device_id` and `lane`; `clock_out_of_range` persists until the host clock is
corrected.

With `site_health` enabled, `gateway.evidence_delivery` reports the courier per
device and lane, as `gateway-evidence-carriage/v1` defines it:

- `devices` lists one entry for each device and lane whose delivery is not
  clean, with its `device_id`, `lane` (`registration` or `evidence`),
  `pending` (that lane's queued artifacts) and `state` (`held`,
  `waiting_handoff` or `backing_off`); a lane delivering cleanly has no entry;
- a `held` entry carries `held`: the `queue_record`, `artifact_digest`,
  `artifact_type`, `refusal_status`, `reason`, `first_held_at_ms` and
  `acknowledged` (always `false`) of the refused head;
- `faults` lists the courier-level faults active now, empty when none. No
  fault expires on its own:
  - `store_unavailable` while a durable store (outbound or return) cannot be
    read, written or atomically updated. Each store is probed right after it
    opens and then every `evidence.store_probe_interval_s` (300 to 900 seconds,
    default 900) once a device declares `gateway-evidence-carriage/v1`, or every
    900 seconds on a site that declares nothing, even when nothing is being
    delivered, so an idle store that has become unwritable is reported within
    that interval. The probe reads the
    directory, atomically replaces `.ori-evidence-probe` in it, and syncs the
    directory that holds the store, so the store's own directory is durable
    before the probe clears the fault; it never touches a queue record. A failed probe or a failed store operation raises
    it; only that store's next successful probe clears it, so after the store
    recovers it can stay raised for up to one probe interval, and a
    successful admission or other write never clears it. While it is
    raised, a carriage of bytes already held is answered nothing and raises
    `admission_failed`, so the runtime keeps them and retries. The gateway's
    user must be able to read the directory that holds each store, as the
    probe opens it to sync;
  - `admission_failed` while evidence for a configured device could not be
    durably queued, or a delivery envelope's custody acknowledgement could not
    be durably staged. It clears only when a later admission of the same kind
    completes; a probe never clears it. A failure to publish the
    acknowledgement after the artifact is durably queued is not this fault:
    the runtime republishes and receives the same entry. For every
    admission, the custody acknowledgement is staged durably before `queued`
    is published, so a runtime never sees `queued` for an admission whose
    custody return could not be staged: it sees no answer, keeps its bytes and
    re-offers;
  - `device_unconfigured` while the gateway has seen outbound carriage for a
    device it is not configured for. The device is not named in site health;
    it is recorded, owner-only, in `.ori-evidence-unconfigured` in the outbound
    queue directory and survives a restart. It clears only when that device is
    configured and a later handoff for it is admitted. Past 256 distinct
    devices the record only counts overflow, which no admission clears; remove
    the file with the gateway stopped once the topic ACLs are corrected;
  - `reprovisioning_required` exactly while any stopped custody is held. It does
    not say whether the device has since been given a new epoch or a replacement
    identity, so the gateway stays degraded after a correct recovery, and after
    the device is removed from `gateway.device_ids`, while that custody is held;
  - `return_path_incompatible` exactly while the return store keeps an
    artifact a device's declared carriage cannot carry (Kept artifacts,
    above); it does not name the device;
  - `stopped_custody_full` while stopped custody is at or beyond any of its
    bounds;
  - `delivery_impaired` is never raised by this gateway, because it always
    reports `devices` in full;
- `blocked` is true only when every pending artifact is in a listed lane and
  every listed lane is held; a fault never makes it true;
- `incidents` lists one entry for each incident of archived refusals, empty
  when none: its `device_id`, `anchor_epoch_id`, `artifact_type`,
  `refusal_status` and `reason`, `count` (distinct archived artifacts),
  `first_refused_at_ms` and `last_refused_at_ms` (gateway clock at archive),
  and `first_digest` and `latest_digest`. Each member can be retrieved from
  the evidence authority by digest. An archive removes the artifact from
  `devices` and `pending`; a later re-offer of the same bytes is queued and
  counted like any other, and leaves its incident unchanged. An
  incident stays listed, and keeps the gateway degraded, until an operator
  acknowledges it (*Acknowledging an evidence incident*, below);
- `stopped_custody` lists one entry for each device and lane holding stopped
  custody, empty when none: its `device_id`, `lane`, `scope` (`identity` when
  an identity stop covers the device, otherwise `epoch`) and `count`. Stopped
  artifacts are not counted in `pending` or `devices` and never make
  `blocked` true;
- `degraded` is true whenever `faults`, `devices`, `incidents` or
  `stopped_custody` is not empty.

It also keeps `last_error` and `last_failure_at_ms`, a one-event summary of the
most recent delivery failure on any device. `last_error` is not the fault state:
an empty `last_error` never means the courier is healthy. The gateway heartbeat on `ori/{device_id}/gateway/health` does not carry
evidence delivery state.

### Rolling back

A gateway built before persisted holds refuses to open a queue directory that
contains `.ori-evidence-hold-*`, `.ori-evidence-backoff-*`,
`.ori-evidence-probe` or `.ori-evidence-unconfigured`. With the gateway
stopped, `.ori-evidence-probe` and `.ori-evidence-unconfigured` may be deleted;
neither holds evidence. Moving hold and back-off records out returns their
heads to the older gateway's behaviour, which resends them; the queue records
themselves are unchanged and must stay. A gateway built before `507` holds
refuses to open a queue directory holding a hold record with status `507`; moving
that record out makes it resend the head, which the evidence authority answers
`507` again and the older gateway backs off as unrecognised. A gateway built
before archival refuses to open a queue directory that contains
`.ori-evidence-incident-*`. The archived artifacts are already out of the
queue, and the evidence authority holds their bytes, so moving the incident
files out lets it open; they are the gateway's only record of those incidents,
so keep them. A gateway built before stopped custody refuses to open a queue
directory that contains `.ori-evidence-stop-*`, and one that holds a staged
evidence disposition in its return queue directory. Moving a stop record out
makes the older gateway send the stopped artifacts again; the stop records are
the gateway's only record of the stop, so keep them.

The return queue directory also holds a staged-digest ledger for each device,
`.ori-evidence-staged-<SHA-256 of the device_id>`, owner-only, one 33-byte
record for every distinct receipt, epoch confirmation or evidence disposition
the evidence authority has returned to the device. A record's first byte is
its type: 1 for a receipt, 2 for an epoch confirmation, 3 for an evidence
disposition. A final record a power cut tore, short or with a zero type byte, is
dropped at the next start and written over by the next record; any other
record of an unknown type refuses the start. The drop relies on a file system
that shows a crashed write's unwritten data as zeros, as ext4's default
`data=ordered`, XFS and btrfs do; under ext4 `data=writeback` a torn final
record can hold any type byte and refuse the start. With the gateway stopped,
move that device's ledger out of the return queue directory: the gateway then
opens, at the cost of forwarding again the returned artifacts a later response
repeats, as below. It is what keeps an artifact the runtime has
already acknowledged from being forwarded to it again when a later response
repeats it in the device's return set. It is never trimmed, and grows by 33
bytes for each distinct artifact returned; at one artifact a minute that is
about 17 MB a year for each device. A receipt or confirmation is recorded in it before the
runtime's acknowledgement retires it: while its device's ledger cannot be
written, that acknowledgement retires nothing, the artifact stays at the head
of its device's return lane and is carried again on every retry interval, and
the runtime receives it again each time. Other devices are unaffected.
`store_unavailable` is raised on each failed write. The store probe writes its
own file, not a ledger, so a failure that reaches only a ledger can show
`store_unavailable` clearing at a probe and raised again at the next
acknowledgement; check the return queue directory's free space and the
ledgers' ownership and permissions. A gateway built before the ledger refuses
to open a return queue directory that holds one, and a gateway built before
evidence dispositions refuses to open a ledger holding a type-3 record. Moving the ledgers out lets
it open, and it forwards again every returned artifact a later response
repeats. Moved back, the ledgers do not record what the older gateway staged
and the runtime acknowledged meanwhile, so this gateway forwards each of those
once more when a response repeats it; the runtime receives it as a duplicate. Never edit a
ledger: a record whose type the gateway does not know, or a ledger that is
readable by anyone but its owner, stops the gateway from starting.

### The hold survives a restart

When the head is refused, the courier writes a refused-head record beside the
queue record: `.ori-evidence-hold-<queue_record>` in the queue directory,
owner-only and written atomically. It carries the queue record, the artifact
digest and type, the refusal status and the reason recorded for it, the time the
artifact was first refused, and `acknowledged: false`.

A restart reads it and restores the hold without sending the artifact again.
If the refused-head record cannot be read, does not parse, names a queue record
that is not there, or disagrees with that record's bytes, the queue refuses to
open and the gateway does not start; the error names the queue record. Nothing
is deleted. A queue written before refused-head records existed opens as it did
before, and its head is sent once.

The hold is written after the refusal arrives, so there is a short window in
which it is not yet on disk. The bound is per process: each gateway process
that starts without a durable hold — because the one before it stopped inside
that window, through a crash or a power loss, or because its hold write failed,
which the log reports as `evidence delivery hold was not persisted` — sends
the artifact once and is refused again. Once a hold is durably written, no
later start sends it. If the hold write keeps failing, for example on a full or
read-only filesystem, every start sends the artifact once until the write
succeeds. The artifact is never discarded either way. An operator who sees
several refusals of one digest in the evidence authority's audit, each around a
gateway restart, is looking at this window, not at a courier re-sending a held
artifact; repeated `not persisted` lines point at the queue's filesystem.

A crash while the hold is being written leaves at most a temporary file, which
the queue removes when it next opens; it is never read as a hold.

### Retrying a held artifact once

Only do this when the evidence authority's operator has confirmed that the
refusal was a failure on its side, not a verdict on the bytes, and that it is
repaired. With the gateway stopped, move the
refused-head record — not the queue record — into the quarantine directory
described below, then start the gateway. It sends the artifact once; a second
refusal holds it again with a new refused-head record.

```bash
sudo env \
  QUEUE=/var/lib/ori-gateway/evidence-outbound \
  QUARANTINE=/var/lib/ori-gateway/evidence-quarantine \
  RECORD='<queue_record from the log line>' \
  bash -eu -s <<'EOF'
fail() { echo "STOP: $*" >&2; exit 1; }
case "$RECORD" in ''|*[!0-9a-f]*) fail "RECORD must be the queue_record from the log line";; esac
[ "${#RECORD}" -eq 64 ] || fail "RECORD must be 64 hexadecimal characters"
[ -f "$QUEUE/.ori-evidence-queue-v1" ] || fail "QUEUE is not an evidence queue directory"
[ -d "$QUARANTINE" ] || fail "quarantine directory does not exist"
[ "$(stat -c %d "$QUARANTINE")" = "$(stat -c %d "$QUEUE")" ] || fail "quarantine is on another filesystem"
HOLD=".ori-evidence-hold-$RECORD"
[ -f "$QUEUE/$HOLD" ] || fail "no refused-head record for $RECORD"
[ ! -e "$QUARANTINE/$HOLD" ] || fail "quarantine already has $HOLD; move it aside first"
mv -n "$QUEUE/$HOLD" "$QUARANTINE/$HOLD"
[ ! -e "$QUEUE/$HOLD" ] || fail "refused-head record is still in the queue"
[ -f "$QUARANTINE/$HOLD" ] || fail "refused-head record did not reach quarantine"
echo "OK: the next start sends $RECORD once"
EOF
```

### Getting out of blocked

A hold belongs to one device. The steps below release that device only; other
devices are not stopped by the hold and are not touched by the procedure, though
the gateway process as a whole is stopped while the files are moved.

#### What stopping the gateway pauses

The operator runs this procedure by hand; the gateway never stops itself for
it. Nothing about a hold is urgent for safety: the held device's other evidence
waits behind it on disk, every other device's evidence keeps flowing, and the
gateway keeps serving the site. At an unattended site the procedure can wait
for the next visit or a remote session.

While the gateway is stopped:

- **Safety and each device's own decisions continue.** Tier D fires in each
  runtime before any gateway is consulted (GW-5), and Tiers 1 and 2, with
  Tier A, B and C decisions, run on the device.
- **Tier 3 reasoning is unavailable.** Each runtime treats the gateway as
  unreachable once its heartbeat window lapses (at least 90 seconds), and stops
  escalating to it. A request in flight at the stop times out and the runtime
  falls back to its own tiers.
- **The site view is gone until restart.** `GET /health` and the site
  projection stop. A device held `critical` is still `critical` after the
  restart, through the retained-critical store (GW-18).
- **Evidence, alert delivery and the cloud hop wait.** What the
  gateway holds is on disk and resumes after the restart; the runtime keeps
  re-offering what it has not yet handed over.
- **Tier C replies through the gateway cannot arrive.** The SMS webhook bridge
  and the LAN application surface run in the gateway process. An operator's
  SMS or app reply sent during the stop does not reach the runtime unless the
  SMS provider retries its webhook later, and a pending proposal that times out
  meanwhile is cancelled and its action not taken.

So stop the gateway when no Tier C proposal is waiting, keep the stop to the
file moves, and start it again at once. Devices see its heartbeat within one
`heartbeat_interval_s` (at most 30 seconds).

Under the shipped service unit (see [Running the gateway as a
service](#running-the-gateway-as-a-service)) a failure restarts the gateway
by itself, but an operator's own `systemctl stop` is not undone: starting it
again after this procedure (`systemctl start ori-gateway`) is the operator's
step, because the operator stopped it.

There is no command for this: `ori-gateway evidence` reads and acknowledges
incidents only, and touches no queue or hold.
The procedure moves the held record, and its refused-head record, into a
quarantine directory with the gateway stopped. The record is the only copy the
site holds of that artifact — for a checkpoint or anchor registration the
runtime retired its own copy once the gateway queued it — so it is moved, never
deleted, and every check is made by the shell rather than by eye.

The commands are for the Linux hosts the gateway is deployed on (GNU coreutils,
bash and `python3`). The paths are the defaults in `gateway.yaml.example`; use
the value of `evidence.queue_directory` from your configuration. `GATEWAY_USER`
and `GATEWAY_GROUP` are the account the gateway runs as.

1. Decide whether the artifact should be delivered at all. A `409` is a
   conflict with what the evidence authority already holds; resolving it is a
   matter for whoever operates the evidence authority, not for the site, and it
   may be a failure on the authority's side (see above). A deliberately forged
   or corrupted artifact will never be accepted.
2. Stop the gateway.
3. Once per host, create the quarantine directory: owner-only, owned by the
   gateway account, **outside** the queue directory and on the **same
   filesystem**, so every move is a rename and never a copy.

   ```bash
   sudo install -d -m 0700 -o "$GATEWAY_USER" -g "$GATEWAY_GROUP" /var/lib/ori-gateway/evidence-quarantine
   ```

4. Run the move with `RECORD` and `DIGEST` copied from the blocked log line.
   If any check fails it prints `STOP:` and exits non-zero, before moving
   anything wherever the check allows.

   ```bash
   sudo env \
     QUEUE=/var/lib/ori-gateway/evidence-outbound \
     QUARANTINE=/var/lib/ori-gateway/evidence-quarantine \
     RECORD='<queue_record from the log line>' \
     DIGEST='<artifact_digest from the log line>' \
     bash -eu -s <<'EOF'
   fail() { echo "STOP: $*" >&2; exit 1; }
   case "$RECORD" in ''|*[!0-9a-f]*) fail "RECORD must be the queue_record from the log line";; esac
   [ "${#RECORD}" -eq 64 ] || fail "RECORD must be 64 hexadecimal characters"
   case "$DIGEST" in sha256:*) ;; *) fail "DIGEST must be the artifact_digest from the log line";; esac
   [ "${#DIGEST}" -eq 71 ] || fail "DIGEST must be sha256: and 64 hexadecimal characters"
   [ -f "$QUEUE/.ori-evidence-queue-v1" ] || fail "QUEUE is not an evidence queue directory"
   [ -d "$QUARANTINE" ] || fail "quarantine directory does not exist"
   [ "$(stat -c %a "$QUARANTINE")" = 700 ] || fail "quarantine directory is not mode 700"
   [ "$(stat -c %U:%G "$QUARANTINE")" = "$(stat -c %U:%G "$QUEUE")" ] || fail "quarantine directory is not owned like the queue"
   [ "$(stat -c %d "$QUARANTINE")" = "$(stat -c %d "$QUEUE")" ] || fail "quarantine is on another filesystem"
   SRC="$QUEUE/$RECORD.json"
   DST="$QUARANTINE/$RECORD.json"
   SIDECARS=".ori-evidence-hold-$RECORD .ori-evidence-backoff-$RECORD"
   [ -f "$SRC" ] || fail "record $RECORD is not in the queue"
   [ ! -e "$DST" ] || fail "quarantine already has $RECORD.json; move the earlier copy aside first"
   for SIDE in $SIDECARS; do
     [ ! -e "$QUARANTINE/$SIDE" ] || fail "quarantine already has $SIDE; move the earlier copy aside first"
   done
   identity() { python3 -c 'import base64, hashlib, json, sys; r = json.load(open(sys.argv[1])); print("sha256:" + hashlib.sha256(base64.b64decode(r["payload"])).hexdigest(), r["id"])' "$1"; }
   [ "$(identity "$SRC")" = "$DIGEST $RECORD" ] || fail "record in the queue does not match the log line"
   for SIDE in $SIDECARS; do
     if [ -e "$QUEUE/$SIDE" ]; then
       mv -n "$QUEUE/$SIDE" "$QUARANTINE/$SIDE"
       [ ! -e "$QUEUE/$SIDE" ] || fail "$SIDE is still in the queue"
       [ -f "$QUARANTINE/$SIDE" ] || fail "$SIDE did not reach quarantine"
     fi
   done
   mv -n "$SRC" "$DST"
   [ ! -e "$SRC" ] || fail "record is still in the queue"
   [ -f "$DST" ] || fail "record did not reach quarantine"
   [ "$(identity "$DST")" = "$DIGEST $RECORD" ] || fail "quarantined record does not match the log line"
   [ "$(stat -c %a "$DST")" = 600 ] || fail "quarantined record is not mode 600"
   [ "$(stat -c %U:%G "$DST")" = "$(stat -c %U:%G "$QUEUE")" ] || fail "quarantined record is not owned like the queue"
   echo "OK: $RECORD is quarantined; start the gateway"
   EOF
   ```

   The refused-head record, and a back-off record if one exists, move first.
   If the script stops between the moves, the queue record is still queued
   without them and the next start sends it once; it is never left as a hold or
   back-off with no record, which would stop the queue from opening.
5. Start the gateway only after `OK:`. That device's delivery resumes with its
   next artifact, in the original order, and nothing behind the held artifact
   is lost. The new
   process was never blocked, so it writes no unblocked line; the absence of
   blocked lines and a falling queue are the signal.

Do not rename a record, leave a copy inside the queue directory, or leave a
refused-head or back-off record without its queue record. The queue refuses to
open when it finds an entry it does not recognise, a record whose name does not
match its contents, or a refused-head or back-off record that does not match a
queued record.

There is no supported way to send a quarantined artifact again. Moving it back
into the queue directory is not safe: the queue numbers records from the
highest sequence on disk, so a record moved back can collide with a newer one
and stop the queue from opening, and even without a collision it does not
return to its original place. Re-delivery of a quarantined artifact waits for
the quarantine contract.

**Do not delete the queue directory.** It discards every queued artifact, not
only the refused one. Checkpoints and anchor registrations in it are gone for
good, and delivery envelopes the gateway has acknowledged custody of are not
handed over again: the runtime keeps them, awaiting a receipt that can no longer
arrive through this gateway.

Continuing past a refused artifact automatically, acknowledging a hold, or
releasing it with an explicit operator command, is an open decision and not
current behaviour. No command acknowledges a hold, so a hold's `acknowledged`
is always `false`; acknowledging an incident, below, does not touch holds.

## Acknowledging an evidence incident

An acknowledgement records that an operator has taken an incident in hand. It
removes the incident from site health `incidents`, so it stops degrading the
gateway, and changes nothing else: no artifact is released, deleted or sent
again, and no lane, hold or custody changes. The incident and every member
digest stay in the outbound queue directory. When a refusal with a digest the
incident does not already hold is archived into it, the incident reopens and
is reported again; the same artifact archived again does not reopen it.

On Linux the gateway serves gateway-operator-socket/v1 at `operator.sock` in
`gateway.state_directory`, with mode `0600`, once the outbound store is open.
It admits only root: the caller's effective user ID, as the kernel reports it,
must be `0`; any other caller is answered `unauthenticated`. Each connection
carries one JSON request on one line and gets one JSON answer.

`ori-gateway evidence` has one command for each request. Each builds its
request from its flags, sends nothing the gateway's grammar would refuse, and
prints the answer as the gateway sent it, on one line. Run it as root, and
name the account the gateway runs as with `--gateway-user`, by number or by
local account name. The command checks the server's account before it sends
anything, and sends nothing if it differs. `--state-directory` names the
gateway's `gateway.state_directory`; `--socket` names the socket's path
instead.

```bash
# List incidents, four a page.
sudo ori-gateway evidence incidents \
  --state-directory /var/lib/ori-gateway --gateway-user ori-gateway

# The next page: the previous answer's `next`, field by field.
sudo ori-gateway evidence incidents \
  --state-directory /var/lib/ori-gateway --gateway-user ori-gateway \
  --after-device-id site-a-edge-01 --after-anchor-epoch-id '' --after-artifact-type checkpoint \
  --after-refusal-status 409 --after-reason conflict

# An incident's member digests, 128 a page from --start (default 0).
sudo ori-gateway evidence incident-members \
  --state-directory /var/lib/ori-gateway --gateway-user ori-gateway \
  --device-id site-a-edge-01 --anchor-epoch-id '' --artifact-type checkpoint \
  --refusal-status 409 --reason conflict --start 0

# Acknowledge it, named exactly as the listing reports it.
sudo ori-gateway evidence acknowledge \
  --state-directory /var/lib/ori-gateway --gateway-user ori-gateway \
  --device-id site-a-edge-01 --anchor-epoch-id '' --artifact-type checkpoint \
  --refusal-status 409 --reason conflict
```

The command exits 0 when the gateway answered `ok`, 1 when it answered a
refusal (the `error.code` says which), and 2 when it sent nothing or received
no answer it can read: a flag missing, empty, unknown or given twice, a
request the gateway's grammar refuses, an account it cannot resolve from
`/etc/passwd`, a server under another account, no socket, a connection
that ended, or an answer not of the contract's form for its request. The
command reads an answer as strictly as the gateway reads a request: no member
twice, names exact, every member set closed, a success naming the incident
it was asked about (an `acknowledge` success with its acknowledgement), and
a refusal with a code from the table below. It checks form and correspondence
with the request only (a listing's incidents after `after`, a members `next`
after `start`), never one member against another or against what the store
holds: how counts, pages and digest positions agree is the gateway's word, as
the contract binds the gateway to them. An `acknowledge` that exits 2, or is
refused `store_unavailable` or `internal_error`, may or may not have been
recorded. Do not send `acknowledge` for that incident again until you have
read it again with `incidents` or `incident-members`. If the entry has an
`acknowledgement`, that is the outcome. If not, the incident may have reopened
since: a new `acknowledge` covers every member it now holds, so check those
members before you send it. Any other refusal, `stopping` included, recorded
nothing.

| Answer | Meaning |
| --- | --- |
| `unauthenticated` | the caller is not root |
| `stopping` | the gateway is shutting down; retry once it runs |
| `store_unavailable` | the outbound store cannot be read or written; see `faults` in site health |
| `unknown_incident` | no incident has that key |
| `invalid_arguments`, `payload_too_large` | the request is malformed or over 16,384 bytes |
| `internal_error` | the gateway failed to answer; for `acknowledge`, read the incident again before you retry |

If the socket cannot be bound, the gateway runs without it, logs `the operator
socket is not served; evidence incidents cannot be acknowledged` at WARN, and
no new acknowledgement can be made; acknowledgements already recorded stay in
effect. It binds nothing when the path holds
anything but a socket, a symbolic link included, which it leaves in place, or
when the path is over 107 bytes; a socket left there by an earlier run is
replaced.

Limits:

- **Linux only.** On any other platform no socket is served and incidents
  cannot be acknowledged.
- **Root only, an account and not a person.** Every acknowledgement records
  user ID `0`; under `sudo` it does not say which operator made it. The
  command's check of the server tells the gateway's account from another, not
  the gateway from another process under the same account.
- **No snapshot.** A listing is read page by page from the live store: an
  incident created during it is listed only if its key sorts after the pages
  already read.
- **A socket that stops accepting stays down.** If accepting a connection
  fails for any reason but the stop, the gateway logs `the operator socket
  stopped accepting; evidence incidents cannot be acknowledged` at WARN and
  keeps running without the socket until it restarts.
- **Stopping can wait on a client.** The gateway answers every connection it
  has accepted before it releases the state directory, so a client that
  connects and sends slowly can delay the stop by up to 10 seconds, the
  socket's read and write deadlines. Only root and the gateway's own account
  can connect.
- **Root paths are not exercised in CI.** CI's only root step runs one
  evidence test, so an admitted request through the real socket and
  `stopping` through it are tested only by running the tests as root; the
  contract corpus covers the same answers without the socket.
- **The socket's mode is set after it is bound.** For the moment between
  them, the socket has the mode the process's umask gives it; the private
  state directory still keeps other users out.
- **No rollback past an acknowledgement.** A gateway built before the operator
  socket refuses to open an outbound queue directory holding an acknowledged
  incident. Rolling back is not supported once an incident has been
  acknowledged.

## No production claim for evidence registration

A party that submits a validly self-signed anchor registration for a device,
naming that device's commissioning reference, before the device's genuine
registration reaches the evidence authority, can delay the genuine one: the
authority keeps the first registration pending under that reference and
refuses the genuine one `409 pending_registration_conflict` until the
commissioning authorisation resolves it. The first registration is never
confirmed. On this hop, submitting it takes the device's own broker
credential.
`evidence-transport/v2` *Registration reservation* therefore lets a deployment
claim production evidence security for registration only once it has
established all five of:

1. every evidence device publishes through its own authenticated broker
   principal, with no anonymous, shared or wildcard publisher;
2. that principal can publish only to its own device's outbound evidence
   topic, shown by a cross-device publish attempt that the broker refuses;
3. a carriage whose topic, carriage and artifact `device_id` disagree creates
   no queue entry and no custody;
4. the evidence authority holds the commissioning authorisation, received
   through the commissioning path, before its reference is installed at the
   device;
5. a registration refused `409 pending_registration_conflict` is audited by
   the authority, reported by the courier, never confirmed, and delays no lane
   but its own.

The gateway's posture check must assert the first three. This gateway behaves
as the third and its part of the fifth require: a mismatched carriage is answered `refused`
`binding_mismatch` and nothing is queued, given custody or handed off, and a
conflicting registration backs off in its device's `registration` lane,
reported there in site health without its digest or commissioning reference,
while the device's evidence lane keeps delivering. The fourth is the
commissioning ceremony's, and the authority's audit is the authority's.

For the first two, the posture check is the operator's attestation in
`gateway.broker_posture` (gateway-config/v2): the gateway asserts them by
loading the attested values. It does not observe them. It connects with its
own broker principal only, holds no device credential, reads no ACL and
publishes nothing to test them, so an attestation can be false and the gateway
cannot tell.

### Commissioning and attesting the broker posture

At commissioning, with the broker as it will run in production:

1. **Per-device principals.** Give every evidence device its own broker user
   name and password, and confirm the broker refuses an anonymous client and
   a client with no credentials. No two devices share a principal, and no
   principal holds a wildcard publish grant on outbound evidence topics.
2. **Cross-device refusal.** For each device, connect with that device's own
   credential and publish to another configured device's outbound evidence
   topic, with a payload the gateway would refuse anyway. Watch the target
   topic with a separate subscriber permitted to read it. The refusal is
   shown only by that subscriber receiving nothing: on MQTT 3.1.1 a broker
   that discards a forbidden publish can still answer it with PUBACK, so a
   PUBACK, or a publish that returned no error, is not evidence of a refusal.
3. **Attest.** Only when both hold, write in the gateway's configuration:

   ```yaml
   gateway:
     broker_posture:
       anonymous_access: "disabled"
       require_credentials: true
       acl_policy: "per_device_required"
   ```

   Keep the demonstration's record with the site's commissioning record. The
   runtime's own `gateway.broker_posture` attests the same broker; keep the
   two in the same words. Nothing compares them.

Repeat the demonstration and review the attestation whenever the broker's
users or ACLs change.

The values load exactly as written: `anonymous_access` is `unknown` or
`disabled`, `require_credentials` is `true` or `false`, and `acl_policy` is
`unknown` or `per_device_required`. Each defaults to `unknown`, `false` and
`unknown`. Any other value, an empty string or `null` is refused at start under
`malformed_broker_posture`, and a key the block does not define, such as the
runtime's `deployment_check`, under `unknown_gateway_key`.

**Without all three attested values, a deployment of this gateway makes no
production claim for evidence registration**, whatever the broker's ACLs
actually are. A missing or partial block changes nothing the gateway does: it
starts, connects and carries evidence exactly as it does with the block in
full.

## A runtime node stays critical after it goes silent

A runtime node whose last accepted heartbeat was `critical` keeps that status
when it stops reporting. Silence after `critical` may be the failure itself,
such as lost power, and gateway-api/v2 forbids a projection that folds
`critical` into anything less severe. The site view and `GET /health` show
the node `critical`, with `stale: true` and its last `degradation_reasons`,
and the site status stays `critical`. The gateway log carries one `ERROR`,
`runtime node silent after a critical heartbeat; kept critical until it
reports again`, with the `device_id`, `gateway_seen_ms` and `last_seen_ms`, the
first time the eviction loop finds the node silent, whether or not
`site_health` is enabled. Silent means the gateway has accepted no heartbeat
from the node for longer than the node TTL, 90 seconds, measured from when it
received the last one on a monotonic clock. The node TTL is fixed at 90 seconds
(gateway-api/v2 Site Health): three times the longest node heartbeat interval
runtime-config/v2 admits, 30 seconds. It does not follow the gateway's own
`heartbeat_interval_s`, and there is no setting for it. A node whose gap
between accepted heartbeats exceeds 90 seconds goes stale and, unless
retained as `critical`, is evicted. runtime-config/v2 caps the runtime's
heartbeat interval at 30 seconds, so migrate a runtime configured above that
to 30 seconds or less. The node's `last_seen_ms` plays no part, so a
node whose clock is ahead or behind is not reported silent while it is still
reporting. A step in the gateway's own wall clock, such as an NTP sync after
boot on a device with no real-time clock, neither makes a reporting node look
silent nor hides a silence. `gateway_seen_ms` is the same receipt on the wall
clock, for display only.

A node whose health export last read `critical` is retained the same way,
whatever its heartbeats said, and the log line is `runtime node silent after a
critical health export; kept critical until its export reads otherwise`. Its
next heartbeat does not end that: only a later health export that reads
otherwise does.

A node that goes silent after a `healthy` or `degraded` heartbeat, with no
`critical` export, is dropped from the registry once silent for longer than
the node TTL and shows as unobserved and `degraded`, as before.

Every node's eviction and `gateway_observed` follow the same rule: receipt age
on the gateway's monotonic clock. Its `stale` flag in `GET /health` is set when
the node's report has not moved for longer than the node TTL on that clock:
no heartbeat arrived, or none whose `last_seen_ms` passed the previous
heartbeat's. A live runtime's `last_seen_ms` advances on every heartbeat, so a
node whose runtime is stuck behind a live publisher, or whose clock has
stalled, shows `stale` and `degraded` but stays observed. A node whose clock
is merely ahead of or behind the gateway's is not stale, and its
`last_seen_ms` is never refused for its distance from the gateway's clock; it
is shown as the node reported it. A heartbeat whose
signature's `signed_at_ms` is more than five minutes off the gateway's clock is
refused at its signature.

The retention has no time limit, because any time limit would be critical
decaying through silence. It is bounded instead by the configured devices:
the gateway subscribes only to the heartbeat topics of `gateway.device_ids`,
and the handler refuses a heartbeat whose `device_id` differs from its topic,
so at most one retained entry exists per configured device.

It ends in one of two ways:

- **The node reports again.** Its next accepted heartbeat replaces the
  retained one, whatever its status. A node that comes back and goes silent
  after another `critical` is reported again.
- **The node is decommissioned.** Remove its id from `gateway.device_ids` and
  restart the gateway. The node is no longer projected, and nothing more is
  retained for it.

A gateway restart, a power cut included, does not end it: the retained
`critical` is kept in the retained-critical store and restored at the next
start (see [A runtime's health export reads
unknown](#a-runtimes-health-export-reads-unknown)), so a gateway that restarts
on its own never clears a silent `critical` node.

## MQTT payloads refused for size or volume

The gateway refuses a runtime's MQTT payload that is longer than its topic's
maximum in gateway-api/v2 Payload Size before reading any of it, and drops
messages beyond its own rate for each subscription (Payload Volume). A refused
payload is not answered and changes nothing: no reasoning reply, no evidence
custody or acknowledgement, no heartbeat in the site view. The runtime that
sent an outbound evidence carriage keeps its bytes and carries it again.

| Topic family | Maximum (bytes) | Messages per device | Bytes per device |
| --- | --- | --- | --- |
| `ori/{device_id}/runtime/heartbeat` | 65,536 | 1 a second, bursts of 5 | 128 KiB a second, bursts of 256 KiB |
| `ori/{device_id}/reasoning/request` | 262,144 | 10 a second, bursts of 20 | 512 KiB a second, bursts of 1 MiB |
| `ori/{device_id}/export/response/{request_id}` | 4,194,304 | 20 a second, bursts of 64 | 4 MiB a second, bursts of 16 MiB |
| `ori/{device_id}/evidence/outbound` | 1,572,864 | 20 a second, bursts of 160 | 2 MiB a second, bursts of 4 MiB |
| `ori/{device_id}/evidence/inbound/ack` | 16,384 | 20 a second, bursts of 64 | 64 KiB a second, bursts of 256 KiB |

A message past either budget is dropped as volume. The byte budget bounds,
per device, the parsing the gateway does before it authenticates a message.
Messages naming a device ID outside `gateway.device_ids` share one more set of
budgets, so a broker client that can publish under any device ID can make the
gateway parse at most the sum of one set per configured device plus that one,
before any of it is authenticated; the broker's publish grant (below) keeps
each runtime to its own topics. The runtime never resends an export page, so
an export page dropped as volume leaves that request unanswered until its
wait bound ends it;
the export budgets are sized so the runtime's four concurrent pages at the
maximum fit.

A rate is kept for each device in `gateway.device_ids`. Messages on the
reasoning and evidence topics that name any other device ID share one rate, so
a sender inventing device IDs cannot grow the gateway's memory or starve a
configured device. A sender that publishes under a configured device's own ID
draws on that device's rate; only the broker's publish grant stops that.
Neither the maxima nor the rates have a setting. A broker's own message size
limit should be at most 4,194,304 bytes, so it drops a larger message first.

### The broker's publish grant

Every size and volume bound above is spent before the gateway verifies any
envelope, so a bound holds for its sender only if no one else can publish on
its topics. gateway-api/v2 (*Topics*) therefore requires each topic to be
published by its sender alone, by direction:

- on a Gateway -> Runtime topic, only the gateway's broker identity;
- on a Runtime -> Gateway topic, only the broker identity of the runtime whose
  `device_id` the topic names.

Another publisher spending a bound, whether the ACLs wrongly admit it or it
holds the sender's credentials, is a deployment failure. The gateway cannot
detect it.

| Topic | Published by |
| --- | --- |
| `ori/{device_id}/gateway/health` | the gateway |
| `ori/{device_id}/reasoning/response` | the gateway |
| `ori/{device_id}/export/request` | the gateway |
| `ori/{device_id}/evidence/outbound/ack` | the gateway |
| `ori/{device_id}/evidence/inbound` | the gateway |
| `ori/{device_id}/lan/reply` | the gateway |
| `ori/{device_id}/lan/disclosure/request` | the gateway |
| `ori/{device_id}/runtime/alert-delivery/ack` | the gateway |
| `ori/{device_id}/runtime/heartbeat` | runtime `{device_id}` |
| `ori/{device_id}/reasoning/request` | runtime `{device_id}` |
| `ori/{device_id}/export/response/{request_id}` | runtime `{device_id}` |
| `ori/{device_id}/evidence/outbound` | runtime `{device_id}` |
| `ori/{device_id}/evidence/inbound/ack` | runtime `{device_id}` |
| `ori/{device_id}/lan/proposal` | runtime `{device_id}` |
| `ori/{device_id}/lan/disclosure/response/{request_id}` | runtime `{device_id}` |
| `ori/{device_id}/runtime/posture` | runtime `{device_id}` |
| `ori/{device_id}/runtime/alert-delivery` | runtime `{device_id}` |

An example for Mosquitto, where the gateway connects as `ori-gateway` and
each runtime's broker username is its `device_id`. `%u` in a `pattern` is the
connecting username, so each runtime may publish only under its own ID. With
an ACL file, Mosquitto denies anything not granted, so the example also grants
each side what it subscribes to.

```text
# The gateway publishes on every Gateway -> Runtime topic, for every device,
# and reads every Runtime -> Gateway topic.
user ori-gateway
topic write ori/+/gateway/health
topic write ori/+/reasoning/response
topic write ori/+/export/request
topic write ori/+/evidence/outbound/ack
topic write ori/+/evidence/inbound
topic write ori/+/lan/reply
topic write ori/+/lan/disclosure/request
topic write ori/+/runtime/alert-delivery/ack
topic read ori/+/runtime/heartbeat
topic read ori/+/reasoning/request
topic read ori/+/export/response/+
topic read ori/+/evidence/outbound
topic read ori/+/evidence/inbound/ack
topic read ori/+/lan/proposal
topic read ori/+/lan/disclosure/response/+
topic read ori/+/runtime/posture
topic read ori/+/runtime/alert-delivery

# Each runtime publishes only on its own Runtime -> Gateway topics and reads
# only its own Gateway -> Runtime topics and the gateway's health.
pattern write ori/%u/runtime/heartbeat
pattern write ori/%u/reasoning/request
pattern write ori/%u/export/response/+
pattern write ori/%u/evidence/outbound
pattern write ori/%u/evidence/inbound/ack
pattern write ori/%u/lan/proposal
pattern write ori/%u/lan/disclosure/response/+
pattern write ori/%u/runtime/posture
pattern write ori/%u/runtime/alert-delivery
pattern read ori/%u/reasoning/response
pattern read ori/%u/export/request
pattern read ori/%u/evidence/outbound/ack
pattern read ori/%u/evidence/inbound
pattern read ori/%u/lan/reply
pattern read ori/%u/lan/disclosure/request
pattern read ori/%u/runtime/alert-delivery/ack
pattern read ori/%u/gateway/health
```

A `pattern` line applies to every user, the gateway included. The gateway's
username must not be a configured `device_id`, so the patterns grant it
nothing on any configured device's topics. Give runtimes usernames in the
form `gateway.device_ids` accepts, which has no `/`, `+` or `#`, so `%u`
always names exactly one device. Adapt the example to your broker; the grant
by direction is what matters. The example covers every gateway-api/v2
topic, whether or not this gateway version uses it yet. Topics outside
gateway-api/v2 that share the broker, such as the runtime's firmware
telemetry (`ori/fw/+/telemetry`), keep their own grants beside these.

Check the grant with each identity's own credentials: the runtime of one
device must be refused when it publishes on another device's topics and on
any Gateway -> Runtime topic.

Each refusal is logged as `WARN`: `mqtt ingress refused payloads over their
topic maximum`, with the `family`, the number `refused`, their `size_classes`
(the least power of two not below each length) and the `maximum`, or `mqtt
ingress dropped messages over the family rate`, with the `family` and the
number `dropped`. A flood writes at most one line a second for each family and
reason, counting every refusal since the last line. No line carries payload
content, a device ID or a topic.

A payload within its size and rate is then held to gateway-api/v2's Payload
Member Rule before anything reads it. A payload that is not valid UTF-8, not
one JSON object, nested deeper than 32, followed by anything but whitespace,
or that names a member twice or spells a member's name in another case (such
as `REQUEST_ID` beside or instead of `request_id`) is refused and not answered.
It is logged as `WARN` `mqtt ingress refused payloads under the payload member
rule`, with the `family`, the `reason` (`invalid_unicode`, `malformed_json`,
`nesting_too_deep`, `trailing_data`, `duplicate_member`, `case_variant_member`
or `not_an_object`) and the number `refused`, paced the same way. These
refusals are not counted in `mqtt_ingress`. A runtime whose messages are
refused this way is producing payloads the contract forbids; the reason names
what to fix.

With `site_health` enabled, `gateway.mqtt_ingress` counts size and volume refusals since the
gateway started, one member for each family above. Abbreviated to one family:

```json
"mqtt_ingress": {
  "ori/{device_id}/reasoning/request": {"payload_too_large": 1, "volume_dropped": 0}
}
```

`volume_dropped` also counts reasoning requests, outbound
evidence carriages and inbound evidence acknowledgements dropped because their
device already held its family's burst (20 reasoning requests, 160 carriages
and 64 acknowledgements waiting or being handled).
These are logged apart from rate drops, with the family, as `WARN mqtt ingress
dropped messages over what one device may hold`. A dropped request is not
answered; its runtime times out and falls back. A dropped carriage is not
acknowledged; its runtime keeps the bytes and carries them again. A dropped
acknowledgement leaves its artifact queued and carried again.

A non-zero count does not degrade the gateway. A rate drop that keeps rising
means one of two things: the runtime the topic names is misconfigured or
misbehaving, or another client is publishing on its topics, because the
broker's ACLs admit it or because it holds that runtime's credentials. Find
the publisher from the broker's own logs, since the gateway never records
which client sent a refused message. `mqtt_ingress` counts refusals only: it
reports no publishing identity and no ACL, so it is no evidence that the
publish grant above is deployed. Check the broker's configuration for that.
A drop over what one device may hold can also mean the gateway itself is
slow: a slow reasoning provider, or slow evidence storage.
Check the provider's latency and the storage before the runtime.

Provider calls are bounded site-wide: the gateway makes at most 4 reasoning
provider calls at once, however many devices send requests, and no setting
changes that number. A request that finds the calls all busy waits for one, on
its own, without holding any other message, a runtime heartbeat included.
Waiting spends the request's own timeout: the provider timeout, or the
request's `timeout_ms` where that is shorter. The provider call gets only what
the wait left of it. A request that is still waiting when its timeout ends is
answered with the usual error response, `provider timeout`. At most 16
requests wait at once; one that finds the waiting room full is answered at
once with `provider error`. Both answers carry the request's own identifiers.
These are shared limits, not shares per device: one device's requests can
occupy all of the calls and the waiting room.
Waiting until the timeout ends does not guarantee that the answer reaches the
runtime before the runtime's own timeout, so a runtime may fall back first.
The gateway logs `provider capacity reached; requests waited for a provider
slot` at most once a second, with the `family` and counts of requests that
waited and of those answered at their timeout or over the waiting room; the
log names no device or request. This is not a site health field. A line that
keeps appearing means the provider is slower than the load: check its latency
before the runtime.

## Runtime exports time out or are not verified

The gateway reads runtime data (site posture, LAN readings, Tier C decision
rows for the cloud hop) through export requests over MQTT. Each request waits at most 30 seconds, from publishing it,
for a response it can verify, and one export reads at most 100 pages. Requests
to each device are paced below the rate its runtime admits them (the runtime
admits 2 a second in bursts of 10; the gateway sends at most 1.6 a second in
bursts of 8, starting each device empty), so an export of many pages takes
longer, and delivery jitter or a gateway restart does not
push a request past the runtime's limit. Pacing a request is bounded by the
same 30 seconds.

- `WARN runtime export request not sent within the wait bound at the runtime's
  admission rate`, with the `device_id` and `export_type`: more exports to one
  device were asked for at once than its rate drains in 30 seconds. The export
  fails and the next refresh or report retries it.
- An export fails with `malformed export response` when a page lacks any of
  `request_id`, `export_type`, `device_id`, `items`, `next_page_token`,
  `complete` and `error`: the gateway never reads a missing member as complete,
  empty or successful. A runtime older than the export envelope, or one that
  is misbehaving, causes it; update the runtime.

- `WARN runtime export request timed out; no verified response arrived`, with
  the `device_id`, `export_type` and `request_id` (or `runtime export response
  subscription timed out`, when the broker did not confirm the subscription in
  time): no verified answer came in time. The runtime may be stopped or
  unreachable, or the gateway and runtime may disagree on the device's secret or
  their clocks may be further apart than the allowed skew: the runtime then
  either leaves the request unanswered or answers in a way the gateway cannot
  verify, so a timeout is the only local sign of either. Check the runtime is
  running, both sides' secret, and both clocks. The request is released; the next posture refresh or report sends a
  new one.
- `WARN runtime export response not verified; dropped`, with the `device_id`
  and `export_type`: a response arrived on the request's topic that did not
  verify. The request keeps waiting for a verified one. Repeated lines while
  exports still complete point to another client publishing on runtime topics;
  check the broker's ACLs.

### Encrypted exports refused

With `gateway.encryption.enabled`, a sensitive export page (`sensor_history`,
`action_log`, `reasoning_log`, `tier_c_decision_log`) is opened only in
gateway-api/v2's `ori.gateway_export.v1` format, under the secret whose
`key_id` it names.

- `WARN runtime export response refused; export failed`, with the
  `device_id`, `export_type`, `request_id` and a `reason`; the export fails
  and the next refresh or report asks again under new requests:
  - `export_format_unknown`: the page is not in this format. A runtime that
    still seals in the earlier `scheme` envelope causes it; update the
    runtime.
  - `export_key_unknown`: the page names a `key_id` neither the gateway's
    current nor its previous secret derives. The two sides hold different
    secrets, or the runtime rotated to a secret the gateway lacks.
  - `export_encoding_malformed`, `export_destination_mismatch`,
    `export_decryption_failed`: the page is malformed, was sealed for another
    request, export type or device, or does not open under the key it names.
    A misbehaving runtime, or another client publishing on runtime topics,
    causes it; check the runtime and the broker's ACLs.
- `WARN runtime export response refused under the payload member rule`, with
  a `reason`: the opened page is not one JSON reading. It is dropped and the
  request keeps waiting until its bound.

No line carries a key, secret, nonce, ciphertext or plaintext.

**Upgrading to this format.** A page sealed in the earlier envelope, whether
in flight or held by the broker when the gateway is upgraded, is refused as
`export_format_unknown` and fails its export; the next export asks again.
Ship the gateway and the runtime in the same site update, so exports do not
fail between the two. Before upgrading either side, check every device's secret:
with encryption enabled, a device's current or previous secret that holds fewer than 32
bytes once surrounding white space is removed, or holds any of U+001C to
U+001F, stops the gateway at startup (`cannot key export encryption`), and the
runtime refuses it too. Replace such a secret on both sides before the
upgrade, from a CSPRNG with at least 256 bits of entropy (for example
`openssl rand -base64 32`).

## A runtime's health export reads unknown

The gateway reads the severity of a runtime's `health` export, for site
health, by gateway-api/v3's reading of `status` while runtimes adopt
runtime-health/v4: `ok`, `degraded`, `critical` or `unknown`. `critical`
always reads `critical`, from `critical: true` or a `critical` status, however
the rest of the export looks. `ok` comes only from an export the gateway
recognises as a runtime release's healthy snapshot, or from the projection's
explicit `ok`; a missing, mistyped or inconsistent member, a status no release
writes, or an export naming another device reads `unknown`, never `ok`. In
site health an export that reads `critical` makes its node `critical`, and one
that reads `degraded` or `unknown` makes a healthy node `degraded`; it never
lowers what the node's heartbeat reported. The node keeps the severity its
export last read through every later heartbeat, and through a failed or
skipped export fetch, until a later export reads otherwise; the other posture
members (`broker_hardening`, `encryption`, `alert_outbox`) are still replaced
by each heartbeat and filled again by the next fetch. So a node whose export
read `critical` stays `critical` while later exports fail, with only `WARN
runtime health fetch failed for posture update` in the log, until an export
reads otherwise. A critical reading that arrives
after its node was dropped for silence is kept too: the node shows unobserved,
`stale` and `critical`, and stays `critical` when it reports again, until an
export reads otherwise.

Both a heartbeat status retained `critical` and a `critical` export reading
survive a gateway restart, through the retained-critical store
`.ori-retained-critical-v1` in `gateway.state_directory`. After the restart
such a node shows unobserved, `stale` and `critical`, with no
`degradation_reasons`, until its next heartbeat (for the heartbeat source) or
a later export reading (for the export source) replaces it. A `critical`
set just before the gateway stopped is kept only once a write of the store
has completed. When the store cannot be read or written the gateway still
runs, reports itself `degraded`, and logs `WARN retained-critical store
unavailable`; it never replaces a store it cannot read, so fix or move the
file and the gateway reads it again within a second. A device removed from
`gateway.device_ids` is not restored, and its entry is logged as discarded.
The file keeps the entry until the next write, so a device added back
before any source changes is restored from it.

- `WARN runtime health export severity unreadable; reported unknown`, with the
  `device_id` and a `fault` naming why, such as `member_absent:uptime_s`,
  `status_unrecognised`, `device_mismatch` or `inconsistent_degradation_reasons`.
  It is logged once when the fault begins, and again only after the device's
  export has read without it. The fault never carries the export's content,
  its degradation reasons or its `health_socket_path`. A runtime release the
  gateway does not recognise, or a misbehaving runtime, causes it; check the
  runtime's version.
- `fault=projection_member_unmarked`: the export carries a projection's
  members without a projection mark this release reads
  (`runtime-health/v4/remote` or `runtime-health/v5/remote`). A runtime newer
  than the gateway can cause it; upgrade the gateway to the gateway release
  the runtime's release notes name.
- `fault=unmarked_after_projection`: once the gateway has read a
  runtime-health/v4 or v5 projection from a device, it refuses every later
  export from that device that is not the projection, until the gateway restarts. A
  runtime rolled back to an earlier release, as its installer does after a
  failed health check, reads `unknown` (or `critical`, if it reports critical)
  until then; restart the gateway once the rollback is intended. A runtime
  newer than the gateway, sending a mark this release does not read, reads the
  same way; upgrade the gateway instead.

## SMS webhook bridge forward target and source addresses

`webhook_bridge.target_url` is refused at load when it uses plain `http` to a
host that is not loopback (`localhost`, `127.x.x.x` written in full, or
`[::1]`), or when it carries a user name or password. Use `https` to reach a
runtime on another host; that forward is TLS link class
`gateway.webhook_forward`. The refusal names the key, never the URL.

The bridge itself listens in plain HTTP, so public provider traffic reaches it
through a TLS terminator. The source-address check (`provider_source_cidrs`,
or loopback only when none is set) then sees the terminator's address, not the
provider's: behind a terminator it no longer tells the provider from any other
caller. Until the bridge verifies a provider's own signature, the HMAC it adds
attests only that the request passed the bridge.

## SMS webhook bridge secret or token refused at start

The gateway does not start when the value named by
`webhook_bridge.hmac_secret_env` is not ASCII, or when it or the value named by
`webhook_bridge.runtime_token_env` begins or ends with whitespace or a control
character. The start error names the key, never the variable or its value.
Earlier releases trimmed surrounding whitespace silently. The runtime trims a
different set of characters, so a trimmed value could sign under one key and
verify under another, and the runtime would refuse every forwarded SMS. A
trailing newline from a secrets file is the usual cause. Write the value
without it, in the environment the gateway and the runtime both read
(webhook-bridge/v1 *Configured values*).

## SMS webhook bridge refuses requests with 429

The SMS webhook bridge bounds how many provider requests it signs and forwards
to the runtime, after the source check. Each sender (the provider's `from`,
read the runtime's way; a sender in any shape the bridge cannot read that way
shares one allowance with every other such sender) may send `webhook_bridge.sender_per_minute` a
minute, in bursts of `sender_burst` (default 10 and 5, the least allowed,
matching the runtime's own limit on approval replies; a number's remote
commands share the same allowance), and the bridge as a whole forwards at
most `global_per_minute`, in bursts of `global_burst` (default 120 and 20).
A delivery report, which names no sender, counts against the bridge-wide
limit only. A
request past either is answered `429` and not forwarded; the provider may
retry it. The bridge keeps state for at most `max_senders` senders (default
4096), forgetting the least recently seen.

The log carries `WARN webhook bridge refused requests over its rate` with the
`limit` (`sender` or `global`) and the number `refused`, at most once a second
for each. With `site_health` enabled, `gateway.webhook_bridge_refused` counts
`sender` and `global` refusals since the gateway started. Neither names a
sender, a number or message text.

A rising `sender` count is one number texting the site faster than an operator
would. A rising `global` count is many numbers at once, or a burst of delivery
reports: replies from the operator may then be refused at the bridge too until
it eases, without using up the operator's own allowance. The
bridge decides only volume; which senders may approve a proposal is the
runtime's decision.

## Log lines dropped behind a log destination that blocks

The gateway never waits on its log destination. If stderr, a pipe or journald
stops accepting writes, the gateway keeps running, and its heartbeat and
reasoning escalations still end the process (GW-6). Its log records queue, at
most 1,024. Later ones are counted, and once the destination accepts writes again a `WARN … log lines
dropped behind a logger that blocked` line reports how many with `dropped`.
A process ending on a heartbeat failure gives its last line about a second to
be written.

While the gateway's own heartbeat is not going out (before the first one,
after a failed attempt, or with none for three intervals), `GET /health`
reports the gateway `degraded`.

## Signed messages refused as stale, future or below the replay floor

Every signed MQTT message the gateway receives
from a runtime is checked for freshness and replay before anything else uses
it, against a skew of 5 minutes. A refusal names one of four reasons:
`stale_timestamp` (signed more than 5 minutes before the gateway's clock),
`future_timestamp` (more than 5 minutes after), `before_replay_floor` (signed
before the gateway's replay floor) or `replay_detected` (a message already
accepted, sent again).

The gateway keeps its replay floor and the messages it has accepted in memory
only. Each start sets the floor to the start time, so a message a runtime
signed just before the gateway started is refused once as
`before_replay_floor`; the runtime's next message is signed afresh and is
accepted. A runtime whose clock runs behind the gateway's has its messages
refused after a start until its clock passes the start time: keep both clocks
synchronised. When a refusal comes from a floor ahead of the clock, the
gateway logs `WARN mqtt auth refused an envelope below the replay floor, which
is ahead of the clock's stale bound` with `floor_ms` and `t_ms`; it clears
once the clock passes the floor.

Every message the gateway signs outside evidence forwarding takes its signing
time from a clock that never issues the same value twice. Its mark is kept in
`gateway.state_directory` (`.ori-signed-at-messages`), at most one second past
the wall clock and written about once a second off the signing path, so a
restart resumes above it even with the clock set back, and a gateway that
restarts over and over never drifts ahead of the wall clock. The state
directory is required in every configuration. Provision it before
the first start, private to the gateway's user:

```sh
sudo install -d -m 0700 -o "$GATEWAY_USER" -g "$GATEWAY_GROUP" /var/lib/ori-gateway/state
```

or let the gateway create it (0700) under a parent it may write. At every
start the gateway makes the path to the directory durable: it syncs the
directory's parent, and goes on up, syncing each parent above, while the
directory it just synced is a real directory (not a link) owned by the
gateway's user, the only kind it could have created; a link or another
owner ends the climb after its sync, and a mount root (a directory on another
filesystem than the directory that holds it, which for a parent that is a
link is the link's target) ends it before its parent, so a read-only image
below a mount is never synced; so levels a refused or
interrupted start created are synced by the next one. A sync opens the
directory read-only, so the gateway's user must be able to read, not only
search, each directory the climb syncs: a parent reached through a link is
its target. A gateway run as root climbs to `/` unless a mount root ends the
climb first. A level the gateway created and an
operator then gives to another user ends the climb, and keeping that level
durable is then the operator's. Under systemd's `DynamicUser`, `StateDirectory=` is a symbolic link
into the root-only `/var/lib/private`, and the state directory must not be a
link: put the state directory one level below it (for example
`StateDirectory=ori-gateway` with `state_directory:
/var/lib/ori-gateway/state`), so the directory is real, its parent is the
service's own directory, and the link above it is followed. The gateway
refuses to start when a directory on that path cannot be opened and synced
(`sync gateway state directory ancestor directory`, or `inspect …` when a
directory on the path cannot be inspected), when the directory is a symlink, is readable or writable by
group or other users, is owned by another user, is not empty and not marked as
the gateway's (`.ori-gateway-state-v1`), holds a corrupt mark, or cannot be
written. A directory holding only the lock file and staged
`.ori-gateway-state-v1.*` files, as an interrupted first start leaves it, is
adopted. A corrupt marker (`gateway state directory marker is corrupt`) is
not repaired by the gateway, and deleting it does not help: a directory that
already holds the signing mark is then refused as not empty. To recover, stop
the gateway, check that the directory is the gateway's (owned by its user,
holding only `.ori-gateway-state-v1`, `.ori-gateway-state.lock`,
`.ori-signed-at-messages` and staged copies of them), and restore the marker
exactly, as the gateway's user, leaving `.ori-signed-at-messages` in place so
the clock resumes above it:

```sh
sudo -u "$GATEWAY_USER" sh -c 'umask 077; printf "ori-gateway state directory v1\n" > /var/lib/ori-gateway/state/.ori-gateway-state-v1'
```

The state directory must not be, contain, or sit inside an evidence queue
directory, and it
belongs to one gateway: a running gateway holds an exclusive lock on it
(`.ori-gateway-state.lock`), so a second gateway started on the same directory
refuses to start with `gateway state directory is in use by another gateway`.
The lock is released when the gateway exits, however it exits. No file in an
evidence queue directory is read for this clock.

Put the state directory on persistent local storage: a filesystem on the
gateway's own host where `flock` excludes every other process, a rename is
atomic, and a successful sync makes a file durable. NFS and other network or
remote filesystems are not supported, and the gateway does not check this:
there, a gateway on another host could take the lock while a write from this
one is still outstanding and later lower its mark.

A write of the mark that fails, or has not completed within 1,000 ms, opens an
episode: the gateway logs `WARN signing clock mark could not be persisted;
signing goes on uncovered until a write completes` with the cause, once per
episode, reports `degraded` in its heartbeat and in site health, and keeps
signing without waiting on the disk. One write is outstanding at a time and it
is retried no sooner than a second after the previous one started. The episode
ends, logged as `signing clock mark persisted again; every value issued is
covered`, when a write completes that covers every signing time issued. A
restart during an episode can repeat a signing time issued meanwhile, which
runtimes refuse as a replay or, after evicting it, as `before_replay_floor`
until the gateway's clock passes their floor. Outside an episode, a message
whose signing time is past the saved mark waits for the write, no longer than
1,000 ms.

To stop, the gateway first stops signing (a request still being answered then
gets no reply, and its runtime falls back as on any stop) and waits up to 5
seconds for a write of the mark still outstanding. Shortly before the 5
seconds pass it logs `WARN a write of the signing clock mark is still
outstanding; the process ends at the quiescence bound unless it completes`.
If the write is still outstanding when they pass, it exits with status 1
without releasing the lock, which ends with the process, logging `ERROR
gateway state directory is not quiescent; ending the process without
releasing it` if there is time; restart it as usual once the disk answers.
The exit never waits on a log line: if the log destination is not accepting
writes, the process still ends at the 5 seconds. A start whose first write has not completed within
1,000 ms is refused the same way. The signing clock's own lines (the episode warning
and recovery, the ahead warning and `signing clock is stopped; refusing to
sign`, logged once per stop) are written in order by a background writer,
each stamped with the time it was decided, so a logger that blocks never
holds up signing. Behind such a logger at most 64 of them wait; later ones
are counted in `WARN signing clock log lines dropped behind a logger that
blocked` with `dropped`, and lines still waiting when the process ends,
including the status 1 exit, are lost. On a disk that has stopped answering, the
operating system may not end the process until it does, and the gateway stays
stuck: a second gateway on the same directory is still refused. A mark so
large that the clock would run out (at or above 9223372036854773806) refuses the
start as corrupt or `signing clock exhausted`; it can only be written by hand.

That mark means a clock that once ran fast is not forgotten at a restart: the
gateway keeps signing just above it. While its signing time is a second or
more ahead of the wall clock, every message it signs waits for its mark to be
written to disk first, up to 1,000 ms, so a slow disk slows every signed
message until the wall clock catches up or an episode opens. When it is more than 5 minutes ahead of
the wall clock, runtimes refuse what the gateway signs as `future_timestamp`
(the gateway looks unreachable and Tier 3 falls back), and the gateway logs
`WARN signing clock is ahead of the wall clock by more than receivers' default skew`
with `signed_at_ms` and `wall_ms`. It clears by itself once the wall clock
passes `signed_at_ms`. To clear it sooner, correct the clock, stop the gateway,
delete `.ori-signed-at-messages` from the gateway state directory and start it
again. A message signed at the same time as one before the restart,
with the same content, is then refused once as a replay; and a runtime whose
replay floor was raised past the gateway's earlier signing times refuses the
gateway's messages as `before_replay_floor` until its own clock passes that
floor, at most 5 minutes.


## A paired LAN application keeps reading offline

With `lan_app` enabled, an app that paired with the gateway can open a new
product session (site health, readings, posture and app notices) at any later
time, by a local challenge. It needs no internet, no new grant from the backend and no
qualified time, and this still works after a gateway restart
(lan-app-api/v2 *Offline product session*). A product session gives read
access only. It confers no Tier C approval, and every proposal still needs the
runtime's own disclosure and reply checks.

What the gateway keeps for this lives in its pairing store,
`.ori-lan-pairing-v2` in `gateway.state_directory`:

- **Each paired app key's redemption.** This is the customer, role and grant
  time of the pairing that last bound the key. A pairing lasts until it is
  revoked: it does not end when a session does.
- **The latest revocation answer the backend sent over the cloud hop.**

**Revoking an app.** Remove or change the customer's role in the backend. The
gateway applies it at its next `site_binding` answer, about once a minute
while the cloud hop is up. That answer destroys the customer's product
sessions, and once the gateway has written it, refuses the key's later
reopenings `revoked` for good; the key can come back only by pairing again. An
answer the gateway cannot write revokes every key until one is written. **A gateway that cannot reach the backend
learns no revocation:** a paired app keeps reading until the gateway is back
online and receives an answer that covers it.

**After a restart.** Paired apps can reopen at once under the answer held
from before the restart. New pairings are refused `revoked` until the cloud
hop stores its first answer of the new run.

**Every reopening refused `revoked`.** The latest answer was incomplete
(`revocations_complete: false`), or the gateway has never stored a complete
answer, or it could not write the latest one (the log says `lan pairing store:
a site_binding answer was not stored`). Check the cloud hop, and that the
state directory is writable.

**An app refused `unauthenticated` that paired before.** Its redemption names
the gateway's identity at the time of pairing: `lan_app.site_id`,
`lan_app.gateway_id`, `lan_app.device_id` and the gateway's TLS key. Changing
any of these unbinds every paired app, and each must pair again.

**At most 1024 distinct app keys** can be paired over the store's life, since
a pairing is never dropped, revoked ones included. Once they are reached,
pairing a new key is refused with a bare 429; this bound never refuses a key
already held. Deleting the pairing store, below, starts the count again.

**Deleting the pairing store** forgets every pairing and the held answer.
Every app must pair again, and no pairing succeeds until the cloud hop stores
an answer.

**Upgrading from a build that wrote `.ori-lan-pairing-v1`.** Builds of main
before offline product sessions kept pairing records in that file; this
version reads only `.ori-lan-pairing-v2` and never the old one. Upgrade when no
pairing has been attempted for the last 11 minutes, so every grant the old
file counted has expired (a grant is valid for at most 10 minutes, with 30 s
of tolerance) and none can be presented again. Then delete
`.ori-lan-pairing-v1`. Apps paired under the old file pair again. No released
version wrote it.


## App notices

With `lan_app` enabled, the gateway holds the runtime's app notices
(app-notice/v1) for the operators' application to read over the LAN
(`GET /lan/v1/notices`, lan-app-api/v2). A notice is an extra copy of an
alert for the app. It never replaces an SMS or WhatsApp message, and the
runtime never counts an accepted notice as the alert delivered. Each notice
carries a record the runtime signs; the gateway keeps that record's bytes
unchanged and does not check its signature.

**Where they are held.** The store is `app-notice-store` in
`gateway.state_directory`, one file per notice, at most 500 notices per
device. Back it up or move it only with the gateway stopped. Do not edit it.
A file the gateway cannot read, or a device holding more than 500, makes the
whole store unavailable, so the gateway never silently forgets a notice it
accepted.

**What site health shows.** `gateway.app_notices` has one `state` per
configured device:

- `available`: notices are being taken.
- `full`: the device holds 500 notices and no application has read any of
  them. Each new notice is refused `store_full` until an application reads.
  The site is not degraded: other channels are unaffected. At a site where
  nobody uses the app, this is the expected steady state. Read the notices,
  or turn the `app_notices` switch off in the device's policy.
- `unavailable`: the gateway cannot read or write the store, and the gateway
  reports `degraded`. Check the state directory's disk, ownership and free
  space. The gateway reads the store again at the next notice or app read;
  no restart is needed once the disk is healthy. A store written by a
  development build before notices carried their record stays unavailable:
  with the gateway stopped, move `app-notice-store` aside.

**What is not shown.** Nothing says that a person saw a notice. "Served"
means only that some application's read included it, and a served notice is
the first evicted when a device's 500 are full. Served marks are kept in
memory only, so after a gateway restart every held notice reads as unserved
again.

**With `lan_app` disabled** the gateway does not subscribe to notices. The
runtime sees no acknowledgement and records its app attempts `unconfirmed`.

**If the store is lost** (a new disk, or a deleted state directory), its
notices are gone and numbering starts again at 1. An application notices only
when the new store's highest number is below the last one it read.

## Keeping site clocks in step

Every signed message between a runtime and the gateway is refused when the
two clocks are more than 5 minutes apart (gateway-api/v2). Boards with no
real-time clock boot after a power cut with the clock they last saved, or
none, and at an offline site nothing corrects them: a runtime and the gateway
can drift past 5 minutes and refuse each other's heartbeats, Tier 3 requests,
exports and acknowledgements. Tier D and each device's own tiers carry on;
site coordination stops until the clocks agree.

So each site keeps one clock, and the window needs only the devices to agree
with each other, not with true time:

- **The gateway host serves time to the site.** Install chrony and
  [`packaging/chrony/ori-site-time.conf`](../packaging/chrony/ori-site-time.conf):
  it serves the site's LAN (set `allow` to the site's subnet), keeps serving
  when no upstream server is reachable, and follows the upstream servers when
  it has internet. On Raspberry Pi OS and Debian, installing chrony replaces
  systemd-timesyncd. Let the LAN reach UDP port 123 on the gateway host: a host
  firewall that blocks it leaves every client unsynchronised, with no other
  symptom than clocks that disagree.
- **The operator makes its clock credible.** Nothing in the configuration
  checks it: chrony serves whatever clock the host has. A site that can be
  offline needs a battery-backed real-time clock on the gateway host (a DS3231
  module, for example; NUCs and laptops have one; a Raspberry Pi 4 or earlier
  and a Compute Module 4 have none; a Pi 5 or Compute Module 5 has one only
  once its battery is fitted). Upstream NTP alone is enough only where the
  internet is always there, at the cost of a short wait at each boot until it
  syncs: a power cut while the internet is down would leave the site on a
  stale clock. With neither a real-time clock nor NTP, the host serves the clock
  it booted with: the clock it last saved, behind real time by the outage and
  by the time between that save and the power cut. Signers whose marks were
  set before the cut then sign ahead of that clock, and their messages are
  refused as `future_timestamp` until it catches up, for up to that saving
  interval (see the mark deletion under [Signed messages refused as stale,
  future or below the replay
  floor](#signed-messages-refused-as-stale-future-or-below-the-replay-floor)).
  A real-time clock removes that wait.
- **Every runtime takes its time from the gateway host,** with chrony as a
  client, which the runtime's install guide
  ([Keeping the clock in step with the site](https://github.com/ori-platform/ori-runtime/blob/main/docs/linux-install.md#keeping-the-clock-in-step-with-the-site))
  recommends, or systemd-timesyncd
  (`NTP=<gateway host>` in a drop-in), which it gives as the alternative. They differ in when they step: chrony
  with `makestep 1 3` steps a wrong clock only in its first three updates and
  slews after that, while timesyncd steps whenever its offset grows past its
  threshold, at any time. Under timesyncd a wrong step at the gateway host
  therefore reaches the runtimes at once, one more reason the gateway host's
  clock must be credible.
- **A runtime on the gateway host shares its clock.** When the runtime and
  the gateway run on one host, as on the Ori Edge Node, there is nothing to
  serve between them: the chrony server is needed only for runtimes on other
  hosts. The host's clock must still be credible, for the reasons above: after
  a stale boot both signers' marks sit ahead of the one clock, and each
  refuses the other's messages for the same wait.
- **Nothing waits for time synchronisation.** Neither the gateway's unit nor
  the runtime's waits on `time-sync.target`: at an offline site it never
  arrives, and the service would never start.

`timedatectl` on each host shows whether its clock is synchronised and which
service keeps it; on the gateway host `chronyc clients` lists the runtimes it
serves, and on a runtime `chronyc sources` (under chrony) or `timedatectl
timesync-status` (under timesyncd) shows the gateway host as its source. A site that already runs its own NTP server can point the
gateway host and the runtimes at it instead. Phone runtimes take their time
from Android and are outside this.

**A wrong forward step outlives its cause.** The gateway's signing mark only
rises (see above), and so does the runtime's: a clock stepped wrongly forward,
by a bad time source or a real-time clock reading the future, leaves both
signing ahead once it is corrected, and their messages are refused as
`future_timestamp` until real time catches up. This is why chrony clients step
only at start and the gateway host's clock must be credible. The gateway's
recovery is the mark deletion under [Signed messages refused as stale, future
or below the replay
floor](#signed-messages-refused-as-stale-future-or-below-the-replay-floor);
the runtime's is its own.

Clocks in step matter beyond the gateway: the runtime judges device-policy and
offline-token expiry against its wall clock, so a runtime booting behind can
accept a grant that has expired, for Tiers A to C only. Tier D never consults
expiry.


## Sites with no network of their own

A remote site may have no LAN or Wi-Fi. There the Ori site kit supplies a
router that does networking only, and the gateway host joins the network it
makes.

**The site network.** The router provides a 2.4 GHz access point (the firmware
nodes support 2.4 GHz only), DHCP, a firewall, an isolated Ori VLAN and,
optionally, a cellular data uplink. It runs no Ori software and holds no
authority: it is outside every authority boundary the gateway enforces.

**Where the gateway sits.** The gateway host and the MQTT broker sit on the
Ori VLAN. Bind the LAN application surface (`lan_app.listen_addr`) and the
time service to the Ori VLAN only, and set `allow` in
[`packaging/chrony/ori-site-time.conf`](../packaging/chrony/ori-site-time.conf)
to the Ori VLAN's subnet. The runtimes take their time from the same host, as
in [Keeping site clocks in step](#keeping-site-clocks-in-step); the runtime's
install guide
([Keeping the clock in step with the site](https://github.com/ori-platform/ori-runtime/blob/main/docs/linux-install.md#keeping-the-clock-in-step-with-the-site))
covers the runtime's side.

**The uplink.** It reaches nothing on the site inbound. The cloud hop, when
enabled (it is opt-in), leaves over the router's data uplink. With the uplink
down, the site keeps running: the gateway, the broker and the time service
need no internet, the runtimes keep agreeing on one clock, and a paired LAN
application keeps reading (see [A paired LAN application keeps reading
offline](#a-paired-lan-application-keeps-reading-offline)). What waits for the
uplink is what needs the backend: the cloud hop, and a revocation answer.

**VLAN isolation is defence in depth only.** No gateway authentication,
signing or TLS requirement is relaxed because a device is on the Ori VLAN. A
device on the VLAN is still refused unless it authenticates, and every signed
message still has to verify.

**Router credentials.** The router's admin and Wi-Fi credentials are secrets,
class K under data-at-rest/v1. They never go in the gateway's configuration
or in this repository.

**SMS stays on the runtime host's modem.** Tier C approvals and alerts by SMS
go through the runtime host's own serial GSM modem, never through the router.
The router's cellular carries data only and never replaces that modem. This is
a runtime concern: the runtime's own documentation covers the modem, and the
gateway has no part in it.

**Power.** Power the router from the same battery-backed supply as the
gateway host, so that a power cut does not take the site network down, and
count its draw when sizing the site's power. The battery-backed real-time
clock is still required on the gateway host: see [Keeping site clocks in
step](#keeping-site-clocks-in-step).


## A runtime's posture record reads unknown or stale

Each node in site health carries `posture_record`, the gateway's view of the
runtime's signed runtime-posture/v1 record. With `lan_app` enabled, a paired
application reads the same view at `GET /lan/v1/posture`. `record_b64` is the runtime's
exact bytes; `state`, `reason`, `received_at_ms`, `last_refusal` and
`last_refusal_at_ms` are the gateway's own assertions. None of it says what
the runtime may do: a `current` record is not protection, actuation
availability or authority, and it never changes the node's status.

**Pinning a key.** The gateway verifies a device's records only under the key
pinned for it in its configuration, and learns no key any other way:

```yaml
gateway:
  state_directory: /var/lib/ori-gateway/state # required; the posture store lives here
posture:
  runtime_keys:
    site-a-edge-01: "ed25519:<canonical padded Base64 of the 32-byte key>"
```

Read the key at the runtime device itself, through its operator socket's
`runtime_device_key` operation, and copy it in. A pin is refused at load
naming its rule: `unknown_device` (not in `gateway.device_ids`),
`malformed_key`, `inadmissible_key` (a key no Ed25519 holder can own, such as
one of small order) or `duplicate_key` (two devices with one key, or a key and
its negation). A changed pin takes effect at the next start, and changing it
never resets what the gateway holds under any key.

**What the states mean.**

- `unknown(no_pinned_key)`: no key is pinned for the device.
- `unknown(no_record)`: no record has been accepted under the pinned key. If
  `last_refusal` is `key_mismatch`, the runtime signs under another key, as
  after its evidence key was rotated or its sealed key remade: read the key
  again at the device and re-pin it.
- `unknown(lower_tuple_seen)` or `unknown(conflict)`: a validly signed record
  arrived that is older than, or contradicts, the one held. It holds across
  restarts until a newer record is accepted under that key. A runtime whose
  store was restored from a backup shows it until its counters pass the held
  record's; a broker session that queued records while the gateway was away
  can show it briefly.
- `stale`: the held record is older than 15 minutes, or was received before
  the gateway's last restart. It stays `stale` until a fresh record is
  accepted. A running runtime's next refresh becomes due no later than 60
  seconds after its previous submission, but its submission and delivery can
  come later, and a volume drop or delay can postpone acceptance further, so
  the contract bounds no interval between records. Check that the runtime
  runs with evidence and gateway authentication on (no posture key or signing
  clock, no record), and that its clock is within 5 minutes of the gateway's
  (`last_refusal` `stale_timestamp` or `future_timestamp`).
- `unknown(store_unavailable)` for every pinned device, with the gateway
  `degraded`: the posture store `.ori-runtime-posture-v1` in the state
  directory cannot be read or written. The log says which:
  `WARN posture store unavailable: unreadable`, `...: a write failed` or
  `...: a write is still outstanding at its bound`. The gateway keeps running
  and retries every second; `INFO posture store available again` ends it. A
  store that does not parse stays unreadable: the only recovery is to stop the
  gateway and remove the file, which forgets every held record and sticky
  reason (a validly signed record from the last 5 minutes it had superseded is
  then accepted once).

Counts of refusals and verdicts, by reason only, are logged at most once a
minute as `INFO posture record counts since start`.

### After a key rotation or a key compromise

A rotation and a compromise differ in what the gateway shows.

- **Rotation.** The runtime signs under its new key. The gateway refuses those
  records with `last_refusal` `key_mismatch` until the operator re-pins. A
  record already held under the old key stays and reads `stale` once it is
  older than 15 minutes; a device with none held reads `unknown(no_record)`.
  This fails closed and is visible.
- **Compromise.** When the cloud service revokes a runtime's evidence key
  because it was compromised, the gateway is not told. Its pin keeps admitting
  **fresh** posture and node-state records signed with the compromised key,
  under the same pin, until the operator removes or replaces that pin and
  restarts the gateway; a changed pin takes effect at the next start.
  Remediation is not complete until then. Posture and node-state records grant
  no authority, so the risk is misleading site health and, with the cloud hop
  sending `node_state`, a misleading node-state record sent to the cloud
  service; never actuation.

The step is manual. The gateway has no revocation feed for a runtime's key and
applies no time limit to a pin; a deployment that needs a bound sets it in its
own procedures.

To recover, read the new key at the device through the operator socket's
`runtime_device_key` operation, replace the pin in `posture.runtime_keys` and
restart the gateway. To stop trusting a compromised key before a new one
exists, remove the pin and restart: the device then reads
`unknown(no_pinned_key)`.

## Alert-delivery custody

With `alert_delivery.enabled`, the gateway takes custody of each configured
device's alert-delivery records, at `v` 1 or 3, on `ori/{device_id}/runtime/alert-delivery`
and answers each with a signed acknowledgement on
`ori/{device_id}/runtime/alert-delivery/ack`. It holds no device or authority signing key and
never verifies a record's signature or judges its outcome. It does read each
record: it judges the form of every member (alert-delivery/v1 checks 3 to 7, check 4 as alert-delivery/v3 *Versions* amends it),
and holds the bytes in plaintext in the queue directory. `queued` says only
that the gateway holds the bytes durably.

```yaml
alert_delivery:
  enabled: true
  queue_directory: /var/lib/ori-gateway/alert-delivery # absolute; apart from the state and evidence directories
  max_records_per_device: 4096 # 1 to 65536
```

The queue directory is opened at start under the state directory's ownership,
mode and symbolic-link rules and held exclusively for the run; one it cannot
take refuses the start. Each record is one file named by the SHA-256 of its
exact bytes, written, synced and renamed into place, the directory synced,
before `queued` is sent. At each start the directory's own entry is synced in
its parent, and the path above it, as the state directory's is; one the
gateway's user cannot read and sync refuses the start.

**Forwarding.** With `endpoint_env`, `client_id_env` and `secret_env` set,
the gateway forwards each record to the report receiver under
alert-delivery-transport/v1:

```yaml
alert_delivery:
  enabled: true
  queue_directory: /var/lib/ori-gateway/alert-delivery
  endpoint_env: ORI_ALERT_RECEIVER_ORIGIN    # e.g. https://reports.example:8443, no path
  client_id_env: ORI_ALERT_FORWARD_CLIENT    # 1 to 128 printable ASCII characters
  secret_env: ORI_ALERT_FORWARD_SECRET       # its own secret, at least 256 bits
```

The endpoint is an HTTPS origin: `https`, a host and an optional port, with no
path, user, query or fragment. The gateway posts to
`/v1/runtime/alert-delivery-records` under it. An empty or blank secret, one
equal to another credential's or forwarding key's value (as written or with
surrounding whitespace removed), an endpoint that is not an HTTPS origin, or a
client identifier outside 1 to 128 printable ASCII characters refuses the
start. Without the three keys, nothing is forwarded and no record leaves the
queue: once a device's share holds `max_records_per_device` records, each
further record is refused `queue_full`, which the runtime retries.

A record leaves custody only when the receiver answers `stored`, `duplicate`
or `superseded` for that record's digest. Every other answer, a network
failure, a redirect or a timeout keeps it, sent again after a back-off that
doubles from 1 s to 5 minutes (to an hour after `retry_later` with a reason,
or after the receiver's `Retry-After`). A record the receiver answers
`key_not_enrolled` or `not_owned` is held for at most 7 days from the first
such answer, across restarts; enrol the runtime's key, or grant the forwarding
permission, within that time. At most 4 requests are in flight.

Keep the clock steady. While the gateway runs, a clock set back does not
lengthen a hold. Set back while the gateway is stopped, it lengthens every
hold by that much; set forward, it ends holds early and removes rejected
records before their 30 days, uncounted as evictions. The rejection counts
are kept either way.

**Rejected records.** A record the receiver refuses (400 `not_canonical` or
`malformed`, 422 `key_revoked`, `signature_invalid`, `transition_refused`,
`class_refused` or `detail_refused`), or whose hold ends, moves to the
`rejected/` directory inside the queue directory, with its reason, the answer's
status and the time on the file's first line and the record's exact bytes
after it. Each device keeps up to `max_records_per_device` rejected records,
its oldest removed first when full, for 30 days. `rejected/counters` holds the
durable counts of rejections and of capacity evictions, by device and reason;
neither count ever decreases. Nothing re-sends a rejected record; if the
runtime publishes the same bytes again, they are a new record, forwarded and,
if refused again, counted again. Keep the
directory's files: they are the audit of what the receiver refused.

**What site health shows.** Each node carries `alert_delivery`:
`queued_count`, `oldest_queued_age_ms` (`null` when none is held),
`store_state` (`available`, `unavailable`, or `disabled`), and `refused`, the
count since start for each of `not_canonical`, `unsupported_version`,
`malformed`, `device_mismatch`, `queue_full` and `store_unavailable`. Five
more members describe the receiver's answers, all zero without forwarding:
`rejected` and `rejected_evicted`, the durable counts by rejection reason of
the device's records rejected and of rejected payloads evicted for capacity
(neither ever decreases, and removal after 30 days counts in neither);
`rejected_store_state` (`available`, `unavailable`, or `disabled`); `held`,
the records now held back by the receiver, by `key_not_enrolled` and
`not_owned`; and `unauthenticated_refusals`, the sends since start that the
receiver could not authenticate (a 400 without a record digest; check the
forwarding client identifier and secret). Every reason is listed, at zero
when none. None of it changes the node's status. A record replayed is answered `queued` again and
is not a refusal. Size, volume and member-rule refusals are counted under
`mqtt_ingress`, with every other topic's.

**An unavailable store.** `store_state` `unavailable`, with the gateway and its
heartbeat `degraded`, means a read, write or directory sync of the queue
failed, or a file named as a record is not a regular file, is not a record,
or holds bytes whose digest is not its name. Every record is
then refused `store_unavailable`, which the runtime retries, and the store is
read again at the next record. Never delete a record file: one the gateway
acknowledged `queued` is no longer held by the runtime. Fix the directory's
permissions or disk, or move a file that is not a record out of the
directory, and keep it.

**What the log shows.** Each step of a record's delivery writes a line:

- `alert delivery: record acknowledged`, INFO, with `device_id`, `outcome`
  (`queued` or `refused`), the `reason` of a refusal, `record_digest`, and
  `ack_published`, false when the acknowledgement could not be published;
- `alert delivery: forward stored`, INFO, with the receiver's `outcome` and
  `status`;
- `alert delivery: forward rejected into the rejected store`, WARN, with
  `status` and `reason`;
- `alert delivery: hold ended, record rejected`, WARN, with the hold's
  `reason`;
- `alert delivery: forward backed off`, INFO, with its `cause` (a response
  class, `exchange_failed` or `store_unavailable`), the answer's `status` when
  there was one, and `retry_in`.

The cloud hop writes `cloud hop: stored`, INFO, with `kind`, `status` and
`outcome`, for each stored send. Lines are paced: at most one every 10
seconds for each message and its members above, the record digest,
`retry_in`, `ack_published` and a back-off's `status` aside. The first is
written at once, with those details. The rest within the 10 seconds are
counted, and written as one line with `count` and no details when they end;
a count still pending when the gateway stops is not written. A backlog
therefore writes a bounded number of lines. No line carries the endpoint,
client identifier, secret or any record or body content.

## The gateway refuses a configuration that sets weekly_report

```
validate config "/etc/ori-gateway/gateway.yaml": weekly_report_removed: the reporting.weekly_report section is removed; delete it
```

The gateway no longer builds a weekly report; the customer weekly report is
the cloud service's. A configuration that still sets `reporting.weekly_report`
or `cloud_hop.weekly_report` is refused at load, whatever the value, `false`
and an empty mapping included, and whether or not the hop is enabled. The
refusal names the key, `reporting.weekly_report` or `cloud_hop.weekly_report`.

Delete the key and start again.

The gateway no longer serves Tier C enrichment (gateway-api/v3): it subscribes
to no `ori/{device_id}/tier_c/enrichment/...` topic, and a configuration that
still sets `reporting.tier_c_enrichment` is refused at load as
`tier_c_enrichment_removed`, whatever the value, `enabled: false` included.
Delete the section and start again, and drop the enrichment topics from the
broker's ACLs. `reporting.provider` and `reporting.gemini` may stay: they are
accepted and unused, and nothing connects with them. The cloud hop's other
kinds are unchanged. A
local report directory that file delivery wrote into is no longer written;
its files are yours to keep or remove.

## The gateway refuses its broker configuration

The broker connection follows gateway-config/v2 *Broker connection*. A
configuration that breaks one of its load rules is refused at start, and the
exit line names the rule as `gateway broker connection refused (<rule>)`:

| Rule | What to change |
| --- | --- |
| `unknown_gateway_key` | A key under `gateway`, `gateway.auth`, `gateway.encryption`, `gateway.custody`, `gateway.tls` or `gateway.broker_posture` that this version does not define, such as a misspelt key, a client certificate, or the runtime's `deployment_check`. Remove it. |
| `wrong_type` | A broker, secret-name or CA-path key that is not a string (a number, `null`, a list), `gateway.auth.enabled` that is not a boolean (`null` and a quoted `"true"` included), or one of those sections that is not a mapping. Quote the string; write the boolean bare. |
| `auth_disabled` | `gateway.auth.enabled: false`. The gateway never runs without authentication, whatever the broker's address. Remove the key, or write `true`, and set each device's secret. |
| `credentials_in_endpoint` | `broker_url` holds an `@`. Move the credentials to `broker_username` and `broker_password_env`. |
| `malformed_endpoint` | `broker_url` is not exactly `tcp`, `mqtt` or `mqtts`, then `://host:port`, with nothing after the port. |
| `malformed_username` | A control character, whitespace alone, or over 65,535 bytes. |
| `credentials_incomplete` | Set `broker_username` and `broker_password_env` together, or neither. |
| `malformed_password_env` | Not a variable name (`^[A-Za-z_][A-Za-z0-9_]*$`). |
| `password_env_shared` | The password variable is one another secret key names, defaults included (a device's `secret_env` or `previous_secret_env`, `ORI_SMS_WEBHOOK_TOKEN`, `ORI_SMS_WEBHOOK_HMAC_SECRET`). Give the broker password its own variable. |
| `plaintext_to_remote` | `tcp` or `mqtt` to a host that is not loopback. Use the broker's TLS listener and `mqtts`. |
| `anonymous_to_remote` | No credentials for a host that is not loopback. |
| `ca_without_tls` | `gateway.tls.ca_certfile` with `tcp` or `mqtt`. |
| `malformed_ca_path` | `gateway.tls.ca_certfile` is not an absolute, clean path to a file. |
| `malformed_broker_posture` | A `gateway.broker_posture` value outside its set: `anonymous_access` not exactly `unknown` or `disabled`, `acl_policy` not exactly `unknown` or `per_device_required`, `require_credentials` not `true` or `false`. Case and whitespace count; an empty string or `null` is refused. |

The exit line never repeats `broker_url` or the password.

Each runtime device holds its own secret, under `gateway.auth.devices`:

```yaml
gateway:
  device_ids: ["dev-01", "dev-02"]
  auth:
    devices:
      dev-01: {secret_env: DEV_01_GATEWAY_SECRET}
      dev-02: {secret_env: DEV_02_GATEWAY_SECRET, previous_secret_env: DEV_02_GATEWAY_SECRET_PREVIOUS}
```

| Rule | What to change |
| --- | --- |
| `device_secrets_mismatch` | `gateway.auth.devices` must name exactly the devices of `gateway.device_ids`, no more and no fewer. Add or remove entries. |
| `device_secret_incomplete` | An entry without `secret_env`, or with a value that is not a variable name. Name the current secret's variable. |
| `device_secret_shared` | Two entries, or an entry's two fields, name one variable. Give every device and every secret its own variable. |

At start the gateway also refuses a device whose current secret variable is
unset or empty once trimmed, and two devices whose secrets are equal; the exit
line names the variable and the device, never a value. An unset or empty
`previous_secret_env` means the device holds no previous secret. A mapped
firmware device (`evidence.firmware_devices`) has no entry: it uses its
managing runtime's secret. Each device's runtime holds that device's secret,
and no other. Replay state is each
device's own, so the gateway's replay memory grows with the number of runtime
devices: at the default skew each device is bounded at about 36,000 keys per
verifier, plus about 12,000 for each firmware device mapped to it. Only
authenticated envelopes fill it.

At start the gateway also refuses a password variable that is unset, empty or
over 65,535 bytes, and a password equal to any other secret this file names, compared
as each secret's consumer reads it, padding removed. It refuses a CA bundle that is not owned
by root along its path, is writable by group or others, is over 1 MiB, or
holds anything but CA certificates. A broker whose certificate does not chain
to the configured trust, or does not name the endpoint's host, is refused in
the TLS handshake: it receives no CONNECT, so it never learns the credentials,
and the gateway does not fall back to the platform store or to plaintext.

The gateway dials the broker directly and never through a proxy named in its
environment (`ALL_PROXY`, `all_proxy`): a plaintext loopback connection
carries the password in the clear, so it must not leave the host.

The password and the bundle are read once, at start, and reused on every
reconnect. Restart the gateway to rotate either.

**Upgrading.** Upgrade the gateway first, then move the credentials out of
`broker_url`. A gateway older than these rules ignores `broker_username`,
`broker_password_env` and `gateway.tls`, so moving the credentials first sends
it to the broker without them. A site that reaches a broker on another host
over plaintext stands up the broker's TLS listener first, or reaches it through
a loopback path such as an SSH tunnel.

## TLS key exchange on the gateway's links

The gateway's TLS links follow gateway-config/v3 *Transport security*, which
adopts transport-security/v1. The gateway is the client on each link class:

| Link class | Server | Used when |
| --- | --- | --- |
| `gateway.broker` | The MQTT broker | `broker_url` uses `mqtts` |
| `gateway.evidence_courier` | The evidence authority | `evidence.enabled` |
| `gateway.alert_delivery` | The report receiver | `alert_delivery.enabled` with its forwarding keys set; without them the gateway takes custody only and opens no connection |
| `gateway.cloud_hop` | The cloud receiver, under gateway-cloud-hop/v2 | `cloud_hop.enabled`; this version sends `site_health`, `tier_c_decisions` and `node_state`, each node-state/v1 record it accepts from a runtime, and relays each runtime's record batches as `record_relay` |
| `gateway.cloud_llm` | The model vendor's endpoint | `provider.cloud_llm` is used |
| `gateway.gemini` | The Gemini endpoint | `reporting.gemini` is used; this release wires no client that uses it |
| `gateway.llama_cpp` | The llama.cpp completion server | `provider.llama_cpp.url` uses `https://` |
| `gateway.webhook_forward` | The runtime's SMS webhook | `webhook_bridge.target_url` uses `https://` |

Every class is at generation 1, in `offer` mode. Each connection offers the
groups `X25519MLKEM768`, `x25519` and `secp256r1`, in that order, with a key
share for the hybrid, over TLS 1.2 or later. The policy is the release's: no
configuration key, on any class, selects a group, a mode or a protocol
version. Certificate and peer verification are unchanged: the broker's
`gateway.tls.ca_certfile`, the evidence authority's
`evidence.authority_ca_file`, and the platform store elsewhere.

What an operator sees:

- A server that supports the hybrid negotiates it. A server that offers only
  `x25519` or `secp256r1`, over TLS 1.3 or TLS 1.2, is accepted, as `offer`
  mode requires.
- A server that accepts only a group outside the policy, such as `secp384r1`
  or `secp521r1`, or only a static-RSA key exchange, fails the TLS
  handshake. Move the server to `x25519`, `secp256r1` or the hybrid, with an
  ECDHE cipher suite.
- After a failed handshake the gateway retries with the same offer. It never
  falls back to fewer groups, a classical-only offer or an older version.
- For a third party's server (`gateway.cloud_llm`, `gateway.gemini`), only
  the gateway's offer is covered; which group the server picks is the
  server's.
- An HTTPS link through a proxy named in the environment (`HTTPS_PROXY`)
  keeps the gateway's TLS end to end: an `http://` proxy carries it in a
  CONNECT tunnel, and an `https://` proxy is itself reached under the same
  policy and trust. The broker is never dialled through a proxy.
- Redirects behave as they did before this policy: a class that follows one
  follows it with the same client, so under the same policy and trust, and
  the evidence courier follows none. A redirect from `https://` to an
  `http://` address leaves TLS entirely, so neither the policy nor the trust
  covers that request; that also predates this policy and is unchanged.

**GODEBUG stops the start.** Go's GODEBUG variable can change which groups,
cipher suites or protocol versions the TLS library offers, and how it
verifies a certificate. Once its configuration loads, and before anything
else starts, the gateway refuses to start when GODEBUG names any setting that
begins with `tls`, `fips140`, `x509`, `rsa` or `crypto`, or names
`dataindependenttiming`, whatever its value; the exit line names the setting,
never its value. Remove the setting and start again; other settings, such as
`http2client`, are accepted. The refusal rests on two sources:

- `tls` and `fips140` settings change the groups, the mode or the protocol
  version, which transport-security/v1 (*Sources*) puts in the release.
- `x509`, `rsa` and `crypto` settings reach certificate verification.
  gateway-config/v2 *Broker connection* says "No setting disables either
  check" and that the gateway "MUST NOT connect ... under any trust other
  than the configured one". Refusing them wherever the gateway verifies a
  certificate, not on the broker link alone, is the gateway's own conformance
  choice.

`dataindependenttiming`, the one setting of a crypto package that neither
prefix reaches, changes neither; it is refused so that every setting of a
crypto package is, and a test reads the running toolchain's table of
settings to hold that.

The start is also refused when GODEBUG turns on standard-library debug output
that writes, to stderr and past the gateway's own log, what the gateway must
not expose:

- `http2debug` logs every HTTP/2 request header, including the provider and
  report API keys and bearer tokens the gateway sends. net/http turns it on
  when the text `http2debug=1` or `http2debug=2` appears anywhere in GODEBUG,
  even inside another setting's value (`foo=http2debug=1`). So any GODEBUG
  containing `http2debug` is refused.
- `netdns` at a debug level of 2 or more (`netdns=2`, `netdns=go+2`, and so
  on) prints every host name the resolver looks up, the evidence authority's
  included. Every non-zero level, `netdns=1` included, is refused.
  `netdns=go` and `netdns=cgo`, which only choose the resolver, are accepted.

A test reads the toolchain's table and holds that every setting of `net` or a
package under it is refused or has been reviewed. This covers GODEBUG, Go's
documented override channel; a debugger attached to the process is outside
it. A modified toolchain, `GOEXPERIMENT=boringcrypto` at build time, or a
patched binary is a release question, outside it too.

**How it is held.** Package `internal/transportsec` holds the policy and
builds every TLS configuration, TLS dial and HTTP client the gateway uses.
`TestEveryTLSClientTakesThePolicy` refuses, in any non-test file elsewhere:
building a `tls.Config`, a TLS dial, an `http.Client` or `http.Transport`;
naming the library's default client or transport; reading or writing any
field of `tls.Config` or `http.Transport`, or a client's `Transport`
(type-checked); overwriting a `*tls.Config`, `*http.Client` or
`*http.Transport` through its pointer; letting a value of one of those types,
or one that reaches one through pointers, containers or exported or embedded
fields, flow into a slot of any other type (an interface such as `any`, a
type parameter, or any non-identical type) in every context where the Go
specification asks a value to be assignable: an assignment, with tuple and
comma-ok forms; a variable declaration; a return, of a multi-value call
too; a call argument, spread from a multi-value call, variadic or passed
with `...`; a composite-literal element or key; a channel send; a range
variable; a conversion; a method receiver or method value; `append`,
`delete` and `panic`; a map index; and a comparison or switch case;
instantiating a generic function, method or type, explicitly or by
inference and called or used as a value, with a type argument that reaches
one of those types; serving TLS; importing a network-capable or external package, or `reflect`
or `unsafe`, that is not reviewed for that package, or a test kit
(`transportsectest`, `mochitest`); changing GODEBUG through the environment;
and any `//go:debug` directive or `godebug` line in `go.mod`. It also refuses
assigning or changing a field named for the policy (`CurvePreferences`,
`CipherSuites`, `MinVersion`, `MaxVersion`, `TLSClientConfig`, `Transport`) on
any type. Files not built for the test platform are checked by syntax alone,
and the `internal/transportsec` tree, subpackages included, is held only to
the directive rule. Outside its reach: code in a file reviewed for `reflect`
or `unsafe`; a policy pointer held in an unexported field, directly or in a
slice, map or channel there, which flows freely since no decoder reaches it
and zeroing or copying it yields a nil or shared pointer, never a new
configuration; and a function or interface value, which is not judged by what
it returns, so a reflection-based reader such as `text/template` can read a
configuration's fields through a method or closure, though never write them.

The offer-mode probes run through each class's real connection path: the
broker's resolved configuration, and the real MQTT client end to end through
a dropped session and a refused reconnect; the evidence courier's channel,
with and without its CA bundle; the provider factory and each provider's
default client; the Gemini report and cloud report clients; and the webhook
bridge. They show the exact offer; the hybrid negotiated against a
hybrid-only server; classical-only and TLS 1.2 servers accepted;
`secp384r1`-only, `secp521r1`-only and static-RSA servers refused; a
man-in-the-middle that strips the hybrid from the ClientHello refused by the
handshake transcript; one that drops every hybrid offer never yielding a
session; a server that selects a group the gateway never offered refused,
for that reason; and a retry making the same offer.

The broker and the evidence courier with its bundle trust the probe's CA, so
their probes complete the handshake. The other classes trust the platform
store alone and take no CA, so their probes are judged up to the certificate
check, which fails by design: in TLS 1.3 the certificate travels under keys
from the negotiated group, so reaching its check shows the group was accepted,
and the group is read from the server. For their TLS 1.2 probe, reaching the
check shows the version and offer were accepted, not the key exchange that
follows the certificate in TLS 1.2. The unoffered-group probe rewrites a TLS
1.3 ServerHello; in TLS 1.2 the same refusal rests on crypto/tls's client
check in `ecdheKeyAgreement.processServerKeyExchange`
(`tls: server selected unoffered curve`).

**Not in this version.** No class is in `require` mode, so
transport-security/v1's `require` probes are not run. This version defines no
path for a transport policy update to reach the gateway and names no policy
authority: a class changes policy only by release. That is a deliberate
deferral, not an equivalent, so the policy-update corpus and the transition
probes (admission after an update, resumption and early data after a
Require) do not apply. Certificate signature algorithms are unchanged.
