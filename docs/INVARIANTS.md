# Gateway invariants: full text

This file holds the full, binding text of every gateway invariant, with the tests that verify each one. [`AGENTS.md`](../AGENTS.md) carries a short summary of each and points here; where the two differ, this text governs. Change an invariant here and its summary in `AGENTS.md` together.

## GW-1: Topic names must match [`ori-specs/gateway-api/v3.md`](https://github.com/ori-platform/ori-specs/blob/main/gateway-api/v3.md) exactly

## GW-2: Every response must echo the request `request_id`

A missing or changed `request_id` causes [`ori-runtime`](https://github.com/ori-platform/ori-runtime) timeout and fallback behavior.
Provider timeout, provider error, provider panic, invalid provider response, and
publish-failure paths must still preserve the original `request_id` whenever the
incoming request is valid enough to correlate. Verified by:
`TestDispatcherTimeoutErrorResponse`, `TestDispatcherProviderErrorResponse`,
`TestDispatcherProviderPanicResponse`,
`TestDispatcherProviderInvalidResponsePublishesErrorResponse`,
`TestDispatcherPublishFailureIsSurfaced`, and
`TestEmittedReplyCarriesNoActionReport`.

## GW-3: Providers must satisfy one shared interface

Provider-specific settings belong in config, not in the provider interface.
Tier 3 reasoning providers are selected through the reasoning provider factory
only. Nothing in `reporting` is routed through that factory.
Verified by `TestReportingProviderDoesNotAffectReasoningProvider`.

## GW-4: Gateway never changes action authority

[`ori-runtime`](https://github.com/ori-platform/ori-runtime) owns action-tier authority. Gateway may echo tier hints but must not
promote or downgrade physical authority.

## GW-5: Gateway is not in the Tier D path

Tier D safety fires locally in the [runtime](https://github.com/ori-platform/ori-runtime) rule engine before gateway, cloud, or
network systems are consulted.
No gateway topic may reach a firmware node's inbound command or actuation
topic (`ori/fw/<device_id>/cmd`, `provision`, `runtime`, `config`). These tests
in `internal/contracts/tier_d_topics_test.go` hold this:
`TestGatewayTopicsNeverOverlapFirmwareInboundTopics` (no Payload Size family or
`ori/` constant of any contracts file can match one, for any device name),
`TestEveryTopicBuilderEmitsAFamilyOfTheTable` with
`TestEveryTopicBuilderIsListed` (every topic builder emits a family of the
table, and a new builder cannot be left out),
`TestFirmwareInboundPatternsArePinned` (the firmware list is the four topics
the cited specs name), `TestNoSourceNamesAFirmwareTopic` (no non-test source
holds a string literal naming `ori/fw/`) and `TestOnlyContractsWritesATopic`
(in a non-test source, a literal starting with `ori/` or equal to `ori` appears
only to compare a topic or as the prefix stripped from one, or in
`internal/contracts` as a whole topic, read as written with each `%s` as one
segment, that can match no firmware inbound topic; and no top-level name of `internal/contracts` is declared twice, as only build
constraints allow: tags or `_GOOS`/`_GOARCH` file names).
The gateway also keeps Tier D evaluation and actuation APIs out of this
repository.

The tests check the gateway's topic table, builders and whole topic literals
against the firmware command and actuation topics; by themselves they do not
prove that the gateway cannot publish there, which the refusal below does. The
source guards read whole string literals and
do not trace values: inside `internal/contracts` a topic assembled at run time
is not seen, whether from a prefix literal (`"ori/"` with `path.Join`, `+=`,
`fmt.Sprint` or a local variable), from one of its constants, from a `%s`
inside a segment or spanning segments, or from pieces none of which starts
with `ori` (for example `"or" + "i/"`). Topic assembly in `internal/contracts`
is left to review. They do not show that Tier D is independent of gateway
availability; the runtime owns that proof.

The gateway never publishes on a firmware node's inbound topic, however the
topic was assembled:
`broker.Client.Publish`, the one place the gateway publishes, refuses
`ori/fw/<device_id>/cmd`, `provision`, `runtime` and `config`, for any device
segment, with `ErrFirmwareTopic` before anything reaches the broker, retained
or not and connected or not. A retained message there, even an empty one,
would displace the runtime's retained provisioning approval. Verified by
`TestPublishRefusesAFirmwareInboundTopic`,
`TestPublishRefusesAFirmwareTopicWhileDisconnected` and
`TestFirmwareInboundTopicIsExact`. It does not show that Tier D is
independent of gateway availability; the runtime owns that proof.

## GW-6: Heartbeat must be reliable

If heartbeat publication cannot continue, the gateway must report failure or
exit rather than silently appearing available.
Under gateway-api/v3 a heartbeat goes out for each configured runtime device,
on `ori/{device_id}/gateway/health` and signed under that device's secret; an
interval in which any device's heartbeat fails to build or publish is one
failed interval, and the other devices' heartbeats still go out in it
(`TestAHeartbeatGoesOutForEachDevice`,
`TestOneDevicesFailedHeartbeatFailsTheInterval`,
`TestABuildFailureForOneDeviceFailsTheInterval`).
The gateway process must also surface repeated reasoning-response delivery
failures instead of logging forever while dropping all replies. Only a reply
it could not publish counts toward that limit (`dispatcher.ErrPublishResponse`):
a request it refuses, malformed, unauthenticated, not fresh or with a
`request_id` already in flight for the same device
(`dispatcher.ErrRequestInFlight`), neither
counts nor resets the count, so no sender can end the gateway by sending junk
or mask a delivery failure by repeating a request. A
heartbeat that the run's own stop interrupts, or that the signing clock the
stop has closed refuses, is not a failure, and neither is a reasoning reply
the stop refuses, by cancelling it or closing the signing clock, so a clean
stop is never reported as a failure. A request answered at the provider cap
(GW-21) is answered, not failed: its reply publishes like any other.
Verified by `TestHeartbeatFailureLimit`,
`TestGatewayHeartbeatFailureReturnsError`,
`TestMainEscalatesRepeatedRequestHandlerFailures`,
`TestMalformedReasoningRequestsNeverStopTheGateway`,
`TestADuplicateInFlightRequestNeitherCountsNorResetsTheFailureCount`,
`TestARequestAlreadyInFlightIsRefusedAndDeliversNothing`,
`TestTheSameRequestIDFromTwoDevicesIsAnsweredForEach`,
`TestTheSameRequestIDFromTwoDevicesIsAnsweredThroughTheGateway`,
`TestAPublishTheStopInterruptsIsNotAFailure`,
`TestAHeartbeatTheStoppedClockRefusesIsNotAFailure`,
`TestAReplyTheStopRefusesIsNotADeliveryFailure`,
`TestAReplyFailingAfterTheCallerCancelsIsNotCounted`, and
`TestARefusalByAClosedClockWhileTheRunIsLiveIsNotCounted`.
Neither escalation waits on the log destination. `runGateway` queues the
gateway's logger through `internal/asynclog`: records are written off every
caller's path, in order, by one drainer, with at most 1,024 waiting behind a
logger that blocks and later ones counted. Every component it hands that
logger to shares the one queue, the heartbeat publisher and the broker client
among them. Each of those also queues any other logger it is given, and a
replay verifier given none queues `slog.Default()`, so nothing on a callback
or an escalation logs synchronously. A heartbeat whose every log line would
block still reaches its failure limit and exits, after giving its last line a
bounded chance (`asynclog.ExitFlushBound`, 1 s) to reach the destination. The
request escalation still ends the run, and `runCLI` writes its final line
within the same bound and exits whether or not it was taken. Site
health reports the gateway `degraded` while its heartbeat is not going out:
before the first one, after a failed attempt, or with none for three
intervals. Verified by `TestALoggerThatBlocksNeverKeepsTheHeartbeatFromItsExit`,
`TestTheExitLineIsWrittenBeforeTheHeartbeatExits`,
`TestPublishingFollowsTheLatestAttempt`,
`TestTheRequestEscalationEndsTheGatewayBehindALoggerThatBlocks`,
`TestTheRequestEscalationEndsTheProcessBehindABlockedLoggerAndStderr`,
`TestABlockedDefaultLoggerNeverHoldsAVerifierOrAStop`,
`TestRunCLIExitsBehindAStderrThatBlocks`,
`TestSiteHealthIsDegradedOnceHeartbeatsStop`,
`TestALoggerThatBlocksNeverHoldsTheClientsDelivery` and the
`internal/asynclog` tests.

## GW-7: Cloud forwarding is opt-in

The cloud hop (gateway-cloud-hop/v2, gateway-config/v3 `cloud_hop`) is the
gateway's one northbound path. While `cloud_hop` is disabled the gateway
reads none of its variables for the hop, builds no sender and no client for
it, starts no goroutine for it and builds no runtime export client that only
it would use.
The one read is not the hop's: with broker credentials configured, the
variable a written `cloud_hop.secret_env` names is read at start, only to
check the broker password differs from it (gateway-config/v3 *Broker
connection*, rule `password_env_shared` and *Distinct from every other
secret*), whether or not the hop is enabled. Verified by
`TestCloudHopDisabledBuildsNothing`, and by every gateway test, whose
dependencies fail a run that builds the hop while it is disabled.

The hop's `site_binding` and `time_assertion` kinds have no switch: they are
sent only while both `cloud_hop` and `lan_app` are enabled. The binding
reports `lan_app.gateway_id`, the server certificate's SPKI digest and
`lan_app.device_id` after the start and then every 60 s; a time assertion is
sent only when lan-app-api/v1 pairing needs qualified time and the gateway
holds none, at most one at a time and one every 10 s, never on a schedule of
its own. Verified by `TestCloudHopWithLanAppSendsTheBinding`,
`TestNoBindingSendsNeitherKind`,
`TestTimeAssertionIsSentOnDemandAtMostOnceEveryTenSeconds`,
`TestTimeAssertionBacksOffAndHonoursRetryAfter` and
`TestOneTimeAssertionAtATime`.

The record relay (gateway-cloud-hop/v2 *Record relay*, gateway-api/v3
*Record Relay*) has no switch either: the gateway subscribes to
`ori/{device_id}/relay/batch` for each device in `gateway.device_ids` only
while `cloud_hop` is enabled. It admits a batch in the contract's order
(length, volume and the Payload Member Rule, then the envelope under the
topic device's secret, then the decoded batch under the rule against the
names gateway-cloud-hop/v2 gives each of its objects, then the batch's
`device_id` against the topic's) and hands the decoded bytes to the hop
unchanged; it verifies no record. A batch that fails a step is dropped,
neither answered nor forwarded. The hop holds a batch in memory only while it
is in flight, at most 4 a runtime and 32 in all, sends at most 2
`record_relay` requests at once in a pool of their own, serves the runtimes
with a batch waiting in turn, sends at most 16 a runtime in any 60 s, and
backs the kind off as a whole on an answer not stored. A batch not stored is
dropped, never sent again. A stored answer is carried to the runtime on
`ori/{device_id}/relay/acceptance` as its exact bytes, signed from the shared
signing clock under that device's secret; nothing else is published there.
Verified by `TestCloudHopRelaysEachDevicesBatchesAndCarriesTheAnswer`,
`TestCloudHopDisabledSubscribesNoRelayTopic`,
`TestRelayCorpusBatchesAreAdmittedOrDroppedAtTheirStep`,
`TestABatchFailingAStepIsDropped`, `TestARelayBatchIsAdmittedPerObject`,
`TestRelayCorpusBatchesAreCarriedAndAnswersClassed`,
`TestRelayAnswerFormsAreJudged`, `TestRelayHoldsAtMostItsWindowAndItsBound`,
`TestRelayHasItsOwnTwoRequests`, `TestRelayServesRuntimesInTurn`,
`TestRelaySendsAtMost16ARuntimeAMinute` and
`TestRelayNotStoredIsDroppedAndBacksOff`.

The whole hop is paced to its request rate R (gateway-cloud-hop/v2 *Bounds*):
at most 192 requests start in any 60 s of the gateway's send time, on its
monotonic clock, over every kind, and every attempt counts as it starts, a
retry and a send with no response included. A `record_relay` batch takes its
place before it is taken from its runtime's queue, so the runtime's 16 in any
60 s counts the time it starts. `tier_c_decisions` is best effort: it starts
only while no request of another kind waits for a place, and holds at most
192 less the other enabled kinds' most in any 60 s, from their own schedules
(184 at 8 runtimes with every kind on), never less than 1, so the other kinds
keep their share. A request waits for its place before it takes one of the
hop's 2 request slots, so one the pacer holds back holds no slot. That
reserve is the gateway's own accounting. Verified by
`TestPacerStartsAtMostRInAnyWindow`, `TestPacerTierCYieldsToAWaitingKind`,
`TestPacerTierCLeavesTheOtherKindsTheirShare`,
`TestPacerReserveIsTheOtherKindsSchedules`,
`TestTierCWindowOverRIsPacedAndTheOtherKindsStillSent`,
`TestARequestThePacerHoldsBackHoldsNoSlot`,
`TestAnAttemptWithNoResponseCounts`, `TestRelayWaitsForAPlaceUnderR` and
`TestNoRelayRequestStartsWithoutAPlace`.

## GW-8: Site coordination is LAN-scoped

Cross-device correlation is a site function. Fleet analytics and
billing belong in the fleet backend.

## GW-9: Gateway must not persist reasoning results

Stateful learning and causal memory belong in [runtime](https://github.com/ori-platform/ori-runtime) or cloud-defined stores, not
in the gateway request proxy.
No direct test currently enforces this; it is enforced by code review and by
keeping durable reasoning stores out of the gateway request path.

## GW-10: The `reporting` keys are separate from Tier 3 reasoning providers

gateway-config/v3 defines no reporting feature. `reporting.provider` and
`reporting.gemini.*` are accepted and unused: no rule reads them, no provider
is built from them, and they never reach the Tier 3 reasoning provider
factory. gateway-api/v3 removes Tier C enrichment: the gateway serves no
enrichment topic, and gateway-config/v3 *Removed sections* refuses a
configuration that sets `reporting.tier_c_enrichment`, whatever its value,
under `tier_c_enrichment_removed`, before any other load rule.
The gateway builds no weekly report. gateway-config/v3 *Removed sections*
refuses a configuration that sets `reporting.weekly_report` or
`cloud_hop.weekly_report`, whatever its value and whatever `cloud_hop.enabled`
is, under `weekly_report_removed`, before any other load rule; the cloud hop
has no `weekly_report` kind.
Verified by `TestReportingProviderDoesNotAffectReasoningProvider`,
`TestReportingAcceptsTheEchoProviderWithoutAGeminiSection`,
`TestReportingKeysAreAcceptedAndUnused`,
`TestMainSubscribesToNoEnrichmentTopic`,
`TestRemovedSectionsAreRefused`,
`TestWeeklyReportIsRefusedBeforeEveryOtherLoadRule` and
`TestCloudHopConfigVectors`.

## GW-11: Retired

Tier C enrichment is removed (gateway-api/v3), and the number is not reused.
The gateway sends nothing that could change a runtime action tier: a reasoning
reply carries no `action_tier`, `confidence` or `proposed_action`, and the
runtime remains the physical action authority (GW-4). Verified by
`TestReasoningReplyAndHeartbeatCarryNoDroppedMember` and
`TestEmittedReplyCarriesNoActionReport`.

## GW-12: Reporting provider credentials stay out of runtime config

Gemini/API keys and equivalent product-provider credentials belong in gateway
or product environment variables only. Secret values must never be committed,
and runtime config examples must remain provider-neutral.
Only environment variable names may appear in gateway config. Verified by
`TestCloudLLMAPIKeyEnvMustBeEnvVarName`.

Nor does the standard library's debug output expose them: before anything
starts, the gateway refuses to start when GODEBUG contains `http2debug`
anywhere (net/http finds it by text, not by key, and then logs every request
header) or sets `netdns` to any non-zero debug level (level 2 and up prints
every host name looked up, the evidence authority's included, GW-19). Every other setting of
`net` or a package under it is accepted only once reviewed against the
running toolchain's table. Verified by
`TestGODEBUGDebugOutputThatExposesWhatTheGatewaySendsIsRefused`,
`TestEveryCryptoSettingOfTheToolchainIsRefused` and
`TestAGODEBUGThatCanChangeThePolicyStopsTheStart`.

## GW-13: Retired

The SIM and fleet stubs are removed, and the number is not reused. The gateway
has no SIM module and touches no modem or serial hardware. gateway-config/v3
*Removed sections* refuses a configuration carrying `sim` or `fleet`, under
`sim_removed` or `fleet_removed`, before any other load rule. The heartbeat
carries no `sim_available` (gateway-api/v3). Verified by
`TestRemovedSectionsAreRefused` and `TestHeartbeatCarriesNoSIMAvailable`.

## GW-14: Gateway data access goes through runtime-owned interfaces

Gateway must not read runtime SQLite files directly. Sensor history, action
logs, Tier C decisions, and runtime health must be consumed through explicit
runtime-owned export interfaces. Runtime health posture fields such as broker
hardening, state-store encryption, and alert outbox backlog must be mapped from
the health export rather than inferred by reading runtime files. Current
enforcement is structural: the gateway has no SQLite driver dependency and
runtime-client tests such as `TestTierCDecisionLogRequestValidation` validate
the export request contract. Future transport tests must preserve this boundary
and must not add direct SQLite access.
The severity of a runtime health export is read once, in
`runtimeclient.MQTTClient.Health` after the export has verified, by
gateway-api/v3's reading of `status` while runtimes adopt runtime-health/v4,
and every consumer, site health among them, reads it
from `HealthSnapshot.Status`: `ok`, `degraded`, `critical` or `unknown`.
Critical is never read as less; `ok` comes only from an explicit `ok` in a
marked projection or from an unmarked item well formed for the after-v2.5.0 or
the v2.5.0 encoding that states no condition holds, so an absent, unknown,
mistyped or inconsistent member reads `unknown`, logged once with a fixed fault
name and never the export's content. Once a device has served the projection,
its unmarked items read `unknown`, unless critical, for as long as the client
runs; an item marked `runtime-health/v4/remote` or `runtime-health/v5/remote`
is marked, for the reading and for this latch; the device is the requested
one, never the item's `device_id`.
Verified by the `gateway-api/vectors/health-transition-v2.json` corpus and its
baselines through `TestHealthTransitionCorpus` (the verified export path, with
encryption off and on) and
`TestHealthTransitionReachesSiteHealth` (into the site posture and the site
health projection), and by
`TestProjectionCorpusV5`, `TestAProjectionMarkIsComparedWhole`,
`TestADisabledCapabilityPostureIsNeverRefused`,
`TestALatchBelongsToTheRequestedDevice`, `TestAFaultIsLoggedOncePerEpisode`,
`TestConcurrentReadingsShareOneReader` (under `-race`) and
`TestSiteExportSeverityNeverReadsAnUnknownValueAsOK`.

Every `sensor_history` and `tier_c_decision_log` item the gateway reads is
the device's whose export was requested, under whose topic its response was
verified, never the item's `device_id`, which the runtime writes as the
triggering event's device: the client delivers the item as admitted and reads
that member for nothing. Verified by
`TestExportRowsAreDeliveredWhateverDeviceTheyName`.

## GW-15: Gateway process startup and shutdown must be ordered and explicit

Startup order is config, the gateway state directory (in every configuration,
gateway-config/v2 `gateway.state_directory` rule `required`, with the
retained-critical store, the posture store when a posture key is pinned,
and the LAN reply outbox and the app-notice store when `lan_app` is enabled,
each read once under its lock), the evidence stores (when evidence is
enabled), the alert-delivery custody store (when alert delivery is enabled,
its forwarding secret checked first), provider, broker
connect, optional modules (with `cloud_hop` enabled, the hop's settings: its
secret checked against the other credentials and its endpoint and client
identifier against gateway-cloud-hop/v1, before anything is sent), heartbeat,
dispatcher, then MQTT subscribe. The cloud hop's sender starts after the
subscriptions, as a supervised runner whose requests the run's cancellation
ends. Failure at any required stage must prevent
later stages from starting. Shutdown must cancel background work and disconnect
the broker. Long-running app tasks must be supervised through the shared
`errgroup`-backed supervisor rather than open-coded result channels, so adding a
new runner does not require updating every early-return drain path by hand.
Every broker callback, on both broker clients, runs through one callback gate,
and reasoning requests and evidence carriages and
acknowledgements, which run off the callback, and posture fetches started from
the runtime heartbeat callback are owned the same way: once shutdown begins
none starts, and `runGateway` does not return while one is still running. A
message accepted off the callback but still waiting when the stop is decided
is released without being handled; its PUBACK was already sent, so the broker
does not deliver it again, and the runtime's own retry or fallback covers it. The decision to stop is one step
(gateway-config/v2 `gateway.state_directory` rule 13): it refuses every later
broker callback, on both broker clients, every later webhook request, which
the bridge answers 503 without reading it, every later LAN application
request, which the surface answers 503 without reading it, and every later
posture fetch,
stops the signing clock, which from then on refuses to sign and starts no
write of its mark, so a callback still running sends no reply, stops the
posture receiver, which from then on admits no record and starts no read or
write of the posture store, stops the retained-critical store, which from
then on starts no read or write, stops the LAN reply outbox, which from then on
starts no commit or removal, stops the LAN pairing store, which from then on
starts no write, stops the app-notice store, which from then on starts no
read or write, refuses every later operator-socket request
`stopping`, and cancels the run. It is taken where the stop happens: when the supervised runners' context ends, on the
parent's cancellation or a runner's failure, and in the callback that reaches
the request failure limit, as well as on every other stop path; it always
comes before any callback is joined or the state directory released. Every
supervised runner, the webhook bridge, site health server and site node
eviction among them, is cancelled by the decision itself, so none runs on
while runGateway is still in a startup step, and a startup step that then
fails, or a caller that cancels before it is noticed, reports the request
failure escalation, not its own cancellation;
callbacks, webhook requests and fetches already admitted are joined after
that. The state directory is released only once no write of the mark, of
the posture store, of the retained-critical store, of the LAN reply outbox,
of the LAN pairing store or of the app-notice store is outstanding; when one still is at the quiescence bound, 5 seconds measured once
from the decision to stop, the process ends with status 1 without releasing it,
and no further run begins in that process. A start refused while its first
write is outstanding ends the same way. Quiescence is awaited for the whole
bound, so a write completing just before it releases the directory; a warning
is logged shortly before the bound, and nothing on the exit path waits on the
logger beyond a stated bound, so a logger that blocks cannot keep the process
alive. The state-directory exit waits on it not at all. A run that ends gives
its queued log records up to `asynclog.ExitFlushBound` (1 s) to be written, and
`runCLI` gives its final line the same bound (GW-6).
Verified by `TestMainStartupMissingConfig`,
`TestGatewayStartupProviderFailureStopsBeforeBroker`,
`TestGatewayStartupConnectFailureStopsBeforeHeartbeat`,
`TestGatewayStartupSubscribeFailureCancelsHeartbeatAndDisconnects`,
`TestMainStartsHeartbeatBeforeSubscribe`, `TestGracefulShutdown`,
`TestSupervisedRunnersReportsRunnerErrors`,
`TestSupervisedRunnersWaitsForAllRunners`,
`TestSupervisedRunnersUnexpectedNilReturnIsError`,
`TestShutdownWaitsForAPostureFetchesSigningWrite`,
`TestShutdownJoinsEveryBrokerCallback`,
`TestShutdownJoinsARequestRunningOffTheCallback`,
`TestNoRequestStartsOnceTheStopIsDecided`,
`TestAMessageWaitingWhenTheRunStopsIsReleasedUnhandled`,
`TestAClosedPostureDebouncerStartsNothing`,
`TestShutdownWaitsForTheGatewaysOwnExtension`, `TestAClosedClockRefusesToSign`,
`TestAStoppingGatewayWithAStalledWriteEndsTheProcessHoldingTheLock`,
`TestAStoppingGatewayThatReachesQuiescenceReleasesTheLock`,
`TestAStalledRetainedCriticalWriteHoldsTheStateDirectoryAtAStop`,
`TestAGatewayWithoutAStateDirectoryRefusesToStart`,
`TestAStartWhoseFirstWriteStallsIsRefusedHoldingTheLock`,
`TestAStalledWriteHoldsTheLockUntilTheProcessEnds` (a child process),
`TestABlockedLoggerNeverDelaysTheRequiredExit`,
`TestAWriteCompletingWithinTheBoundReleasesTheLock`,
`TestQuiescenceAtTheBoundCountsACompletedWrite`,
`TestAStateDirectoryRefusalCreatesNoEvidenceQueue`,
`TestNoCallbackIsAdmittedAfterTheDecisionToStop`,
`TestARunnerFailureDecidesTheStopBeforeTheRunnersAreJoined`,
`TestTheDecisionToStopRefusesEveryAdmissionInOneStep`,
`TestARefusedGateStillJoinsWhatItAdmitted`,
`TestTheFailureLimitStopsEveryAdmissionBeforeTheGatewayNoticesIt`,
`TestTheFailureLimitIsReportedWhenStartupCompletes`,
`TestTheFailureLimitIsReportedWhenTheCallerCancelsLater`,
`TestShutdownJoinsAnAdmittedWebhookRequest` and
`TestARequestTheGatewayNoLongerAdmitsIsNeverReadOrForwarded`,
`TestStopWaitsForTheOutstandingWrite`, `TestStopWaitsForTheWriteOutstanding`.

## GW-16: Public SMS provider ingress must be signed before it reaches runtime

Providers such as Africa's Talking do not emit Ori HMAC headers. The gateway
webhook bridge is the allowed production adapter for that case: it validates
source CIDRs, caps request body size, preserves the raw provider body, adds
`X-Ori-Webhook-*` HMAC headers using environment-sourced secrets, and forwards
only to the runtime's webhook URL: over plain `http` to a loopback host alone
(`localhost` in any case, a dotted-decimal IPv4 address in 127.0.0.0/8, or
`[::1]`, any other spelling read as remote), and over `https` to any host,
under link class `gateway.webhook_forward` (gateway-config/v3). A target
carrying userinfo is refused under either scheme, and a redirect is never
followed: a 3xx is answered as a rejection. Gateway heartbeat may expose bridge
readiness and limit posture, but `ready` must reflect bridge-loop liveness rather
than static config. It must never expose target URLs, env var names, provider
CIDR values, SMS body content, phone numbers, bearer tokens, or HMAC secrets.
After the source check and before signing, the bridge bounds volume: a token
bucket per sender, keyed by HMAC-SHA256, under a key that never leaves the
process, of the sender read the runtime's way where both readings agree
(`from`, else `from_number`, from a form or JSON body, digits and `+` only;
any other shape naming a sender field shares one reserved, limited key), and a
bridge-wide ceiling. A message naming no sender, such as a delivery report,
draws on the ceiling alone, and a sender the ceiling refuses keeps its token. A
refused request is answered 429 and never forwarded. Sender state is capped
(`max_senders`), evicting the least recently seen. The per-sender limit is
refused at load if tighter than the runtime's own on approval replies (10 a
minute, burst 5), and the ceiling if below it; the bridge never decides
authority or filters by an approver list. Refusals are counted for site health (`webhook_bridge_refused`)
and logged paced with the limit name only. Once the gateway has decided to
stop, the bridge answers every request 503 without reading it, and releases
an admitted request only once it is answered (GW-15). The bridge follows
webhook-bridge/v1: it answers at the first admission check failed in that
contract's order, signs `timestamp`, LF, `nonce`, LF, then the body as
received, and refuses at start a shared secret that is not ASCII, and a secret
or runtime token that begins or ends with whitespace or a control character,
rather than trimming it.
Verified by
`TestBridgeSignsEveryWebhookBridgeV1SigningCase`,
`TestTheForwardedRequestCarriesWhatV1Signs`,
`TestNewRefusesASecretOrTokenV1RulesOut`,
`TestAdmissionAnswersTheFirstCheckFailedInV1Order`,
`TestOneSendersBurstIsRefusedWhileAnotherSenderIsForwarded`,
`TestEverySpellingOfOneNumberIsOneSender`,
`TestSendersTheBridgeCannotReadShareOneLimitedBucket`,
`TestDeliveryReportsDrawOnTheCeilingAlone`,
`TestAFloodNeverSpendsAnOperatorsOwnAllowance`,
`TestEveryRefusalIsLoggedEventually`,
`TestSiteHealthCountsTheBridgesRefusals`,
`TestDistinctSendersAreHeldByTheGlobalCeilingInBoundedMemory`,
`TestForwardedBodiesStayExactAndSignedUnderLimiting`,
`TestRefusalsLogNoSenderHashOrContent`,
`TestWebhookBridgeRejectsInvalidConfig`, `TestWebhookBridgeForwardTarget`,
`TestBridgeNeverFollowsARedirect` and
`TestARequestTheGatewayNoLongerAdmitsIsNeverReadOrForwarded`.

## GW-17: Runtime export clients must match runtime MQTT security posture

Authentication is always on (gateway-config/v3 `gateway.auth`): a
configuration with `gateway.auth.enabled: false` is refused at load under
`auth_disabled`, and a value that is not a boolean under `wrong_type`. Each
runtime device holds its own secret (gateway-api/v3 *Per-device credentials*):
`gateway.auth.devices` maps every configured runtime device to the variables
naming its current and, optionally, previous secret, and is judged at load
under `device_secrets_mismatch`, `device_secret_incomplete` and
`device_secret_shared`, in that order. The gateway refuses to start when a
device's current variable is unset or empty once trimmed, or when two devices'
secrets are equal, and never signs or verifies with an empty secret; an unset
or empty previous variable means the device holds no previous secret. An
envelope is signed and verified only under the secret of the device its topic
names, a mapped firmware device's under its managing runtime's, and nothing
outside `internal/mqttauth` chooses the secret. Verified by
`TestDisabledAuthIsRefused`,
`TestAuthEnabledThatIsNotABooleanIsRefused`,
`TestDeviceCredentialsVectors`,
`TestCredentialsRefuseASecretTwoDevicesHold`,
`TestTheGatewayRefusesToStartWithoutItsDeviceSecrets`,
`TestADevicesMissingSecretRefusesTheStart`,
`TestTwoDevicesHoldingOneSecretRefuseTheStart`,
`TestAnEmptyPreviousSecretMeansNone`,
`TestTheEncryptionFloorHoldsForEveryDevice`,
`TestAFirmwareDeviceHoldsASecretOnItsEvidenceTopicsAlone` and
`TestASiblingsSecretVerifiesNothing`, `TestASiblingsExportKeyOpensNothing`
and `TestCredentialsSignUnderTheTopicsDevice`.

Export requests must be HMAC-signed and export responses must be verified
with current-or-previous gateway secrets.
When `gateway.encryption.enabled=true`, sensitive runtime export responses
(`sensor_history` and `tier_c_decision_log`, the two exports the gateway
requests besides health) are opened after HMAC verification, in gateway-api/v2 Export Encryption's format
`ori.gateway_export.v1` and no other: the earlier `scheme` envelope is refused
as `export_format_unknown`, with no fallback to the clear payload, another
secret or another format. The export key and its `key_id` are derived by
HKDF-SHA256 from the destination device's secret, trimmed of the contract's white space
(exactly what `strings.TrimSpace` removes), for the current secret and, while
one is held, the previous one; a response is opened under the one secret whose
`key_id` it names, never a second. The associated data is built from the
request the gateway sent, never from the envelope. Refusals follow the
section's order and reasons: `export_format_unknown`, `export_key_unknown`,
`export_encoding_malformed` (strict unpadded URL-safe Base64, a 12-byte nonce,
a ciphertext of at least 16 bytes), `export_destination_mismatch`,
`export_decryption_failed`, the Payload Member Rule, then
`export_destination_mismatch` on the plaintext. A refusal at the member rule
drops the response and the request waits until its bound; every other fails
the export. Reasons appear in logs only, never in a reply, and no log carries
a key, secret, nonce, ciphertext or plaintext. With encryption enabled, the
gateway refuses to start in the config stage when the trimmed current or
previous secret holds fewer than 32 bytes or any of U+001C to U+001F. The
gateway never seals in this format. Health exports may remain plaintext but
still authenticated. New outbound signatures must use the current secret only;
previous secrets verify and open, and never sign.
Verified by `TestExportEncryptionCorpusThroughTheClient`,
`TestThePreviousSecretOpensOnlyItsOwnKeyID`,
`TestExportRequestsAreSignedUnderTheCurrentSecretOnly`,
`TestTheGatewayOpensPagesUnderItsPreviousSecret`,
`TestExportOpenerFollowsTheCorpus`, `TestExportKeysAndKeyIDsMatchTheContract`,
`TestTrimSecretRemovesExactlyTheContractWhiteSpace`, `TestExportSecretFloor`,
`TestOnlyTheInformationSeparatorsAreRefused`,
`TestAnExportSecretBelowTheFloorStopsTheStartInTheConfigStage`,
`TestNoSealedPageValueReachesAnErrorOrALog`,
`TestOnlyTestsImportTheSealer` (an import, not a copy of sealing code) and
`TestExportRefusalReasonsReachNoReplyVocabulary`.

## GW-18: Site health projection is read-only, advisory, and secrets-free

`internal/site.Projector` computes a `SiteHealth` snapshot from the node registry
and a caller-supplied `GatewayView`. It must not read runtime SQLite files, read
runtime config, or change action authority. `ActiveTriggers` from node heartbeats
are represented only as a count (`ActiveTriggerCount int`) to prevent trigger-name
strings from leaking. `GatewayView` must not contain target URLs, MQTT URLs, env
var names, bearer tokens, HMAC secrets, phone numbers, or filesystem paths.
Consumers depend on the `site.Viewer` interface, not on MQTT or registry internals.
The one exception is the remote health projection `Registry.DeviceHealth` hands
to the LAN surface, which lan-app-api/v1 has carried with its members
unchanged. The gateway holds one only when its top-level members are all in
its mark's projection table, runtime-health/v4's or runtime-health/v5's (v4's
and `safety_orphans`), and it carries none of the members those
contracts say are never projected (`health_socket_path`, `diagnostics`,
`contract_version`, `by_trigger`, `senders`, the firmware device-ID lists and
documents, `last_verdict.stage` and `.reason`); otherwise the device reads
`unknown`. Below that, the gateway relies on the runtime keeping that
contract's allowlist within each block, and does not check it. It reads no
`safety_zones` or `safety_orphans` entry and shows no protection claim of its
own: both reach the LAN surface together, unchanged.
The optional `site_health` HTTP server (`HealthHandler`) exposes `GET /health`
on a loopback address (default `127.0.0.1:8765`) and must not appear in the
JSON output. When `site_health.enabled=false`, no socket is opened and no goroutine
is started.
Severity is never folded: a node's own `critical` stays `critical` in the node
view and the site status, staleness and evidence-integrity problems only raise a
node's status, and the site status is the most severe of the gateway and every
node, `critical` over `degraded` over `healthy`. A node whose last heartbeat
was `critical` is never evicted for silence: it stays `critical` until it
reports again or is removed from `gateway.device_ids` (`docs/OPERATIONS.md`).
The severity read from a node's health export (GW-14) only raises its status,
critical to critical and anything but ok to degraded, and is not itself a
projected member. The registry keeps it through every heartbeat, a failed
fetch and eviction, and records a reading that arrives while the node is not
registered; only a later export reading changes it, and a node whose
export last read critical is retained on silence like a critical heartbeat.
The TTL for silence, eviction and staleness is one fixed value,
`site.NodeTTL`, 90 seconds (gateway-api/v2 Site Health), never derived from
`heartbeat_interval_s` and not configurable, so no TTL outside 90 seconds to
24 hours can be set. Verified by
`TestSiteHealthJudgesNodesOnTheNinetySecondTTLWhateverTheHeartbeatInterval`,
`TestEvictionAndTheProjectorShareTheNodeTTL` and
`TestTheNodeTTLIsTheContractsNinetySeconds`.
Whether a node is still reporting is decided by the gateway's receipt of its
heartbeats alone, measured on a monotonic clock the registry owns: silence,
eviction and `gateway_observed`. A node's `stale` flag is set when its report
has not moved for the TTL on the same clock: no heartbeat arrived, or none
whose `last_seen_ms` exceeded the previous heartbeat's (a live runtime's
advances on every heartbeat). No wall clock is read, so neither an offset node
clock nor a step of the gateway's own wall clock makes a node stale or fresh.
`last_seen_ms` is shown as reported. `gateway_seen_ms` is the wall-clock
receipt, for display only. A producer-supplied `gateway_seen_ms` is admitted
and never read.
Verified by `TestAReportingNodeIsNeverEvictedWhateverItsClockSays`,
`TestASilentNodeIsEvictedAtTheTTLFromItsLastReceipt`,
`TestAWallClockStepNeitherSilencesNorHidesANode`,
`TestProjectSiteHealthAnOffsetNodeClockIsNotStale`,
`TestProjectSiteHealthAStuckReportGoesStaleWhileReceived`,
`TestProjectSiteHealthASteppedBackNodeClockAdvancesAgain`,
`TestProjectSiteHealthAWallClockStepNeitherStalesNorFreshens`,
`TestAReportingNodeWithASkewedClockStaysObservedThroughGetHealth`,
`TestAWallClockStepNeitherSilencesNorHidesANodeThroughGetHealth` and
`TestRuntimeHeartbeatHandlerUpdatesRegistry`.
An expected node the registry does not hold is degraded, and critical when
its recorded export severity is critical or its heartbeat status was restored
critical.
Both sources, a heartbeat status retained `critical` and a `critical` export
floor, survive a gateway restart through the retained-critical store
(`.ori-retained-critical-v1` in `gateway.state_directory`, gateway-config/v2
The retained-critical store), read and written under the posture store's
storage rules: never through a symbolic link, at most 16,777,217 bytes read,
staged writes, a 1,000 ms write bound and retry cadence, one read or write
outstanding, every configured device in each write, and never an unreadable
store replaced. Only the severity is restored, never reasons; a restored
device is not observed and is stale until a heartbeat is accepted. A restored
heartbeat source lasts until the device's next accepted heartbeat and a
restored export source until a later export reading, and neither replaces an
observation accepted since the start. An entry for a device not in
`gateway.device_ids` is discarded and logged. Projection never waits on the
store. While it is unreadable or unwritten the gateway still runs and reports
`degraded` in its heartbeat and site health. A `critical` source no completed
write covers is not guaranteed across a restart (the contract's limit).
Verified by `TestACriticalNodeStaysCriticalAcrossAGatewayRestart`,
`TestARemovedDeviceIsNotRestored`,
`TestAnUnreadableRetainedCriticalStoreDegradesTheGatewayButStartsIt`,
`TestRetainedSourcesAreRestoredSeverityOnlyAndUnobserved`,
`TestEachRestoredSourceEndsOnlyByItsOwnReplacementRule`,
`TestARestoreNeverReplacesAnObservationAcceptedSinceTheStart`,
`TestNoWriteStartsWhileTheStoreIsUnreadable`,
`TestAFailedWriteLeavesTheStoreUnwrittenUntilAWriteOfTheStateCompletes`,
`TestAWriteOutstandingPastItsBoundMakesTheStoreUnwritten`,
`TestAWriteOfAnOlderStateDoesNotEndUnwritten`,
`TestEveryWriteCarriesEveryConfiguredDevicesSources`,
`TestStopWaitsForTheOutstandingWrite`, `TestACorruptStoreIsUnreadable`,
`TestAStoreThatIsNotARegularFileIsUnavailable`,
`TestAStoreOverItsBoundIsUnavailable` and
`TestHeartbeatIsDegradedWhileAStateStoreIsUnavailable`.
Verified by `TestCriticalHeartbeatKeptThroughGetHealth`,
`TestExportSeverityOnlyRaisesANode`,
`TestExportSeverityOutlivesEveryHeartbeat`,
`TestASilentNodeWhoseExportReadCriticalStaysCritical`,
`TestACriticalExportSurvivesHeartbeatsAndAFailedFetch`,
`TestALateExportReadingAfterEvictionIsKept`,
`TestAnUnobservedNodeKeepsItsRecordedExportSeverity`,
`TestProjectionReadsSeverityUnderTheLock`,
`TestEvictStaleRuntimeNodesReportsASilentCriticalExport`,
`TestARunningGatewayKeepsACriticalExportThroughAFailedFetch`,
`TestCriticalNodeNeverFoldedBelowCritical`,
`TestFallbackAfterEvidenceHistoryStaysCritical`,
`TestSilentCriticalNodeStaysCriticalUntilItReportsAgain`, and
`TestEvictStaleRuntimeNodesRetainsSilentCriticalNode`.
`internal/site` must never import `internal/runtimeclient`. Posture types are
defined independently in `internal/site` (`SiteNodePosture`, `SiteNodeBrokerPosture`,
`SiteNodeEncryptionPosture`, `SiteNodeAlertOutboxPosture`); mapping from
`runtimeclient.HealthSnapshot` to `site.SiteNodePosture` is done exclusively in
`cmd/ori-gateway/app.go` (`sitePostureFromHealth`). `LockoutRiskLevels` from the
health snapshot is intentionally excluded — its map keys are phone numbers.
Verified by `TestProjectSiteHealthAllNodesHealthy`,
`TestProjectSiteHealthStaleNode`, `TestProjectSiteHealthMissingNode`,
`TestProjectSiteHealthGatewayDegradedStatus`,
`TestProjectSiteHealthDisabledWebhookBridgeIsInert`,
`TestProjectSiteHealthActiveTriggerCountNotStrings`,
`TestProjectSiteHealthNoSecretsOrURLsInJSON`,
`TestProjectSiteHealthAnOffsetNodeClockIsNotStale`,
`TestProjectSiteHealthNodePosturePassedThrough`,
`TestProjectSiteHealthNodeWithNoPostureOmitsField`,
`TestProjectSiteHealthPostureLockoutRiskLevelsNeverInOutput`,
`TestHealthHandlerGETReturnsJSON`, `TestHealthHandlerMethodNotAllowed`,
`TestHealthHandlerProjectionStatusInBody`, `TestHealthHandlerNoSecretsInResponse`,
`TestHealthHandlerRunStartsAndStopsCleanly`, `TestHealthHandlerRunBindFailure`,
`TestGatewaySiteHealthServerStartsWhenEnabled`,
`TestGatewaySiteHealthDisabledDoesNotStartServer`,
`TestGatewaySiteHealthConstructsRuntimeClientForPosture`, and
`TestGatewaySiteHealthPostureFetchedAfterHeartbeat`.

## GW-19: The gateway is a durable evidence courier that holds no device or authority signing key

The gateway can read every artifact it holds: the bytes are kept in plaintext in
`evidence.queue_directory` and `evidence.return_queue_directory`, and it
parses their routing members (below). It holds no device or authority signing
key: it signs no artifact and verifies no device or authority signature. The
only secrets it holds on this path are shared HMAC secrets (the custody
secret, the evidence channel secret and the gateway auth secret). With them it
authenticates its own messages, the custody acknowledgement and the envelopes
it publishes, and verifies the HMACs on the runtime's envelopes and on an
authority response's stop projection and retention.

Outbound evidence artifacts must be queued byte-for-byte before custody is
acknowledged, and queue exhaustion must be an explicit retriable refusal.
Custody is authenticated under the dedicated `gateway_custody` secret and must
never be treated as an authority receipt. Delivery envelopes, registrations,
commissioning authorisations, and checkpoints remain end-to-end signed; the
gateway does not verify, rewrite, or re-sign them. Authority receipts, epoch
confirmations and evidence dispositions are carried unmodified and never judged,
and every one a response returns is durably
staged before the response's transition is applied: before a `200` retires
its entry, and before an authenticated refusal (a `400` bound to its digest,
`409`, `422` or `507`), which carries the device's return set, holds, backs off
or waits for a handoff. A return set on an unauthenticated `400`, on a `403`,
which failed device authorisation, or on a `pending` response is a malformed
response.
A response whose staging does not complete is an unrecognised outcome for that
attempt: the entry stays and backs off, what was staged stays staged, and the
next attempt stages the rest. Staging is idempotent by digest for the life of
the identity: the return store keeps, per device, a ledger of the type and
SHA-256 of every authority artifact it has staged, written after the artifact
is durably queued and before staging reports success, recorded again at open
for every artifact still queued, and recorded before the runtime's
acknowledgement retires it; an acknowledgement whose record cannot be written
retires nothing. An artifact the ledger holds, even one the runtime has since
acknowledged, is neither queued nor forwarded again, and is looked up before
any staging check, so its repetition is never a staging failure. An artifact
the return queue refuses is not recorded.
Nothing is removed from a ledger but a torn final record, one whose type
byte is zero, which no reported success ever covered and which the next
record is written over: it grows by 33 bytes for each distinct authority
artifact returned to the device, a limit of this gateway. A record's
type byte is 1 for a receipt, 2 for an epoch confirmation and 3 for an evidence
disposition; a gateway built before the third refuses to open a ledger holding
one. Custody
acknowledgements are the gateway's own and are not recorded. Verified by
`TestARefusalStagesItsReturnSetBeforeItsPolicyApplies`,
`TestAReturnSetStagedInPartIsCompletedByTheNextAttempt`,
`TestAHoldFollowsOnlyAStagedReturnSet`,
`TestAReturnSetRidesOnlyOnAnAuthorisedRefusal`,
`TestAStagedArtifactIsNeverStagedAgainOnceRetired`,
`TestAQueuedArtifactWhoseRecordWasLostIsRecordedAtOpen`,
`TestATornLedgerRecordIsReplaced`, `TestATornFinalLedgerRecordIsDropped`,
`TestALedgerRecordOfUnknownTypeBeforeTheLastFailsTheOpen`,
`TestALedgerThatIsNotItsOwnFailsTheOpen`,
`TestTheOutboundQueueRefusesALedger`, `TestAnArtifactIsNeverRetiredUnrecorded`,
`TestAnArtifactTheQueueRefusedIsNotRecorded`,
`TestACustodyAcknowledgementIsNeverLedgered`,
`TestALedgerWriteFailureRaisesStoreUnavailable` and
`TestARefusedEnvelopesReturnSetNeedsNoReceiptCoveringIt`. A staged queue
directory an interrupted creation left is removed only while it is a real
directory the gateway's user owns holding nothing but marker files, never
one holding a record, verified by
`TestAQueueDirectoryCreationInterruptedLeavesNothingToRefuse`,
`TestAStagedQueueDirectoryHoldingAnythingElseIsKept` and
`TestAStagedQueueDirectoryAnotherUserOwnsIsKept`. The gateway carries them to the runtime re-encoded as canonical
JSON, which changes no value (gateway-api/v2 Artifact Bytes), and an inbound
acknowledgement names one by the SHA-256 of those canonical bytes. The evidence channel shares no authority, keys, storage,
acknowledgement, or failure status with fleet management, and transport errors
must be reduced before reaching logs or status so the evidence authority's
identity and endpoint cannot leak.

Delivery order is per device and lane (`evidence-transport/v2`, refusal
policy). Each device has two lanes, its anchor registrations and every other
artifact it delivers; a record's lane is derived from its carriage artifact
type and never stored, so queue directories need no migration. Order, retry
state, back-off and holds are kept, persisted and restored per `device_id` and
lane, and a hold or back-off in one lane never delays the device's other lane
or another device. A handoff is a newly admitted artifact for the same device
(a handoff for both its lanes), signalled once it is held as a new entry,
committed or landed with its directory sync failed, whatever later step
fails, an authenticated admission for the same device
refused `queue_full` (a handoff for both its lanes that admits no bytes and
releases no authority-artifact hold), a `200` retiring an anchor registration for
the same device, confirmed or accepted pending (a handoff for its evidence
lane), or the courier starting again; it retries only a handoff-only refusal
and never brings a back-off forward. A carriage of bytes already queued is not
a handoff. The queue records each handoff, under the lock its admission or
retirement commits under, as an advance of the device's handoff generation,
which a lane reads with its head: a lane waiting after a receiver-state
refusal retries only once the generation has passed the one its attempt read,
so a signal for a handoff that attempt already answered retries nothing, and a
handoff recorded during the attempt retries it whether or not its signal
arrives. Queue capacity is reserved per configured
device, as an equal share of `max_items` and `max_bytes`: a device past its own
share is refused `queue_full` at admission and cannot exhaust another's. Each
share reserves one item and one maximum encoded registration record for
registrations only; the evidence lane is refused `queue_full` before it would
take that reserve. Each share must hold two items and one maximum encoded
registration record plus one maximum encoded evidence record, refused at load
when a device declares `gateway-evidence-carriage/v1` in
`evidence.device_carriage`; a site that declares none keeps the courier's own
validation (`gateway-config/v3`). A terminal refusal is held in either lane:
without a verified retention nothing is archived (`evidence-transport/v2`).
`refused_retained` is admitted only at an archiving row
(`refusal.Archives`: `400 malformed`, `409 conflict`, `422 bad_authenticator`,
`binding_mismatch`, `commissioning_digest_mismatch`), bound to the artifact's
digest, with a retention carrying exactly its ten members, `v` 1, an
`anchor_epoch_id` empty or a SHA-256 digest, a MAC under the request's ingest
secret that verifies, and digest, type, device, status and reason equal to the
request's and the response's; anything else, and a retention on any other
response, is an unrecognised outcome that releases nothing. A verified
retention archives the head: its digest joins the device's incident for that
epoch, type, status and reason, committed before the queue record is removed,
and the lane advances as on a retirement but records no handoff. If the archive
cannot commit, the head is held in memory only and each restart sends it once
more. A re-offer of an archived artifact's bytes is queued, counted and held
like any admission, and archiving it again changes no field of its incident;
so does the resend of a head whose incident committed but whose record could
not be removed. An incident is acknowledged only through the operator socket
(gateway-operator-socket/v2), served on Linux at `operator.sock` in
`gateway.state_directory` and admitting only a peer whose effective user ID,
read with `SO_PEERCRED`, is `0`. An acknowledgement records the time, that
user ID and the incident's member count in the incident's own file, and
changes nothing else: no queued artifact, lane, hold, back-off, handoff or
custody. An incident is acknowledged exactly while that count equals its
member count, so a distinct member archived after it reopens the incident and
a member archived again does not; the acknowledgement that no longer covers
it stays recorded. Every unacknowledged incident is projected in site health.
Site health reads the queue's and each lane's status as their last write left
it, never waiting on a write in progress. Verified by
`TestDeliveryStatusNeverWaitsOnAWrite`, `TestAcknowledgementIsAlertOnly`,
`TestIncidentReopensOnNewRefusal`, `TestTheOperatorSocketCorpus` and
`TestIncidentSequences`. Lane capacity, lane head
selection and the retirement handoff's signal are each decided in one place
(`laneShareRefusalLocked`, `deliveryLane.head`, `deliveryLane.retired`); the
handoffs the queue records are decided where an admission commits
(`DurableQueue.enqueueOrFind`) and where a registration retires
(`DurableQueue.removeLocked`), each advancing the generation through
`DurableQueue.handoffLocked`. A
While `evidence.enabled` is true, every `gateway.device_ids` entry must be
in the evidence routing domain, which refuses a control character (Cc, NUL
among them), whatever carriage any device declares; with evidence disabled an
entry is held only to the `gateway.device_ids` rule (gateway-config/v2).
Verified by `TestDeviceIDsMustBeInTheEvidenceRoutingDomain` and the
evidence-config corpus. A carriage whose topic names an unconfigured
device is rejected before admission: nothing is admitted, no custody is issued
and no acknowledgement is published, so the runtime keeps its bytes and
retries; `queue_full` is only ever a configured device's full share. A
carriage whose topic, carriage and artifact `device_id` disagree is no
admission: it creates no queue entry and no custody, signals no handoff, and
is answered only `refused` `binding_mismatch` (`evidence-transport/v2`
*Registration reservation*). Verified by
`TestIngressDeviceIDMismatchCreatesNothing`. A registration refused
`409 pending_registration_conflict` backs off in its device's registration
lane, which site health reports `backing_off` without its digest, and the
device's evidence lane keeps delivering. Verified by
`TestHealthReportsRegistrationConflict`. An artifact over 1,048,576 bytes is refused
`malformed` at admission, before custody. The courier does not read artifact
versions: it reads only the routing projection (`device_id`; `local_seq` of an
envelope; `anchor_epoch_id` of an anchor registration, envelope or checkpoint,
`sha256:` and 64 lowercase hex, present and read for its form only; `from_seq`
and `to_seq` of a returned receipt), each held to its domain:
`anchor_epoch_id`'s from `evidence-exchange/v2` *Stable routing projection*,
every other member's v1 domain from `evidence-exchange/v1`. A routing
projection that fails its domain is refused `malformed`. The courier never rejects,
holds, retires or classifies an artifact by its declared `v`, so a version it
does not know is admitted and delivered and the evidence authority alone decides
version support. Verified by `TestAVersionTheCourierDoesNotKnowIsAdmittedAndDelivered`.

Stopped custody follows `evidence-transport/v2` *Stopped scopes* and
`gateway-evidence-carriage/v1`. An evidence disposition the authority returns
is staged and carried to the runtime with every value unchanged, like any
authority artifact; the gateway reads only its routing projection (its
`device_id`). Only a verified stop projection moves custody: one
carrying exactly its members, `v` 1, scope `epoch` or `identity`, a MAC under
the request's ingest secret that verifies in constant time, `device_id`,
`artifact_digest` and `key_id` equal to the request's, and a
`disposition_digest` naming an evidence disposition the same response
carries. It can ride only on a response that carries a return set, a `200`
or an authenticated refusal (a `400` bound to its digest, `409`, `422` or
`507`); anything else, including a stop on a `401`, `403`, `429` or `503`, is
an unrecognised outcome that moves nothing (`verifyStop`). The
disposition is staged before the stop is applied, so a response whose staging
does not complete moves nothing. A disposition for a device that declares
`gateway-api/v1` is staged and kept outside every lane, as the return-order
paragraph below states, so a verified stop naming it moves custody as any
does. The stop is then kept as a durable stop record,
`.ori-evidence-stop-<SHA-256 of its scope>` in the outbound queue directory,
written atomically and never removed; an identity stop covers every entry of
its device in both lanes, an epoch stop every entry whose routing
`anchor_epoch_id` is that epoch. An entry is in stopped custody exactly when a
stop record covers it, so the move is that one write and a restart reads the
same state back. A stopped entry keeps its record, bytes and order; it is
never sent, retired, archived or held, the response the stop rode on applies
no transition to it, nor does any failure of an attempt whose head a stop
moved meanwhile, by its own response or another lane's: a lane applies a
back-off, wait or hold only while the head its attempt took is still the one
it attempts, checked in the same lock section as the transition, and a head
leaves its lane, retired, archived or stopped, only through `settle`, which
clears its hold, stall, back-off and failure in one section; a stop releases
another lane only by deciding, in that lane's same section, that the state it
releases names a stopped entry. A stopped entry is never held or backed off
durably, and is released in memory in the section that finds it stopped. A
stop's release of a lane, a durable hold's adoption and the start of an
attempt each decide that the entry is not stopped in the same lane-lock
section that acts on it; a stop that commits after an attempt has started is
concurrent with its send, which nothing can recall. No test can place a stop
inside these sections without a production hook, so review, not a test,
keeps each one a single section. When a stop
covers an entry whose last attempt failed to stage its response, that
response's own authority artifacts (a `delivery_receipt`, for example) are
never staged: the entry is never sent again, a limit of the contract. A
stopped entry counts toward the stopped-custody bounds
(`evidence.stopped_max_items`, `stopped_max_bytes`,
`stopped_device_max_items`, `stopped_device_max_bytes`), never toward active
capacity. Entries already in custody move whatever the bound. A later
admission a stop covers enters stopped custody directly; beyond any bound it
is refused with no custody and no acknowledgement, and nothing is evicted. A
queue that opens above a bound still opens and reports `stopped_custody_full`.
A delivery envelope's custody acknowledgement is durably staged before
`queued` is published, for every admission. Verified by
`TestStopProjectionVectors`, `TestStopSequencesAreReplayed`,
`TestAVerifiedStopWithItsDispositionMovesCustody`,
`TestNothingButAVerifiedStopWithItsDispositionMovesCustody`,
`TestAStopBeyondTheBoundStillMovesCustody`,
`TestAnAdmissionInAStoppedScopeThroughTheIngress`,
`TestAStoppedEntryIsNeverRetiredArchivedOrHeld`,
`TestAStopOnAHandoffOrBackoffRefusalMovesTheLaneOn`,
`TestAFailureOnAHeadAnotherLaneStoppedMovesTheLaneOn`,
`TestAStopClearsTheFailureOfTheHeadItTakes`,
`TestAStopLeavesAnUnstagedReturnSetUnstaged`,
`TestAStopDuringABackOffDecisionLeavesTheNextHeadFree`,
`TestAFailureOnAHeadNoLongerAttemptedChangesNothing`,
`TestAByteBoundRefusalBelowEveryBoundRaisesNoFault`,
`TestTheEvidenceStoresAreOpenedWithTheirConfiguration`,
`TestAnUnwritableStopRecordMovesNothing`, `TestAStopRecordIsReadBack`,
`TestADispositionIsForwardedByteForByteAndRetiredOnce`,
`TestAVerifiedStopForALegacyDeviceKeepsItsDisposition` and
`TestARealProjectionWithStoppedCustody`.

Return order is per device (`gateway-evidence-carriage/v1`). The return
publisher carries one head for each configured device, the oldest queued
authority artifact for that `device_id` (`DurableQueue.PeekDevice`), so an
unacknowledged, held or unencodable head for one device never delays another.
A non-retiring refusal holds that device's head alone; only a newly admitted
artifact from that device (`ReceiverStateChanged(deviceID)`) or a restart
releases it. The duplicate-publish guard and the re-send every
`evidence.retry_interval_s`, in a newly signed envelope, are per device. An
acknowledgement is matched to its own device's head by `device_id`,
`artifact_type` and `artifact_digest` under the publisher's lock. A device
outside `gateway.device_ids` has a paused lane: its entries, order and head stay
in the return store, never deleted, and nothing is published from it, retried on
it or processed for it, including an acknowledgement; an artifact staged for it
joins the lane after its entries, and when the same `device_id` is configured
again its lane resumes from its head, an entry published before the removal
being redelivered in a newly signed envelope. The paused lane is the queue's
own entries. This revision raises no fault for a paused lane, as the contract
states.

An authority artifact its device's declared inbound carriage contract
(`evidence.device_carriage`) cannot carry, an evidence disposition for a
`gateway-api/v1` device, is staged all the same and kept outside every lane:
in the return store, byte for byte, idempotent by digest through the ledger,
in the order the gateway received it, never published, retired or evicted, and
counted toward the return store's item and byte capacity as a lane entry is.
Whether an entry is kept is never stored: it follows from its type and its
device's declaration in force (`DurableQueue.carriesLocked`), so a declaration
changed to `gateway-api/v1` moves the entries it cannot carry out of the lane,
each held once in its place, and the lane continues from the first entry left.
A configured device's declaration is its configuration's. A device not
configured is staged as under the declaration it was removed under, which its
carriage record holds: `.ori-evidence-carriage-<SHA-256 of its device_id>` in
the return queue directory, holding exactly the contract, written atomically
at open, once the store is known good, for every configured device whose
record differs; a device with none is `gateway-api/v1`, which is recorded before
a disposition is kept for it, so its return restages it. A declaration changed to `gateway-evidence-carriage/v1`
restages the kept artifacts after the entries already in the lane, in arrival
order: each record is rewritten under a new queue sequence, the last first,
before the carriage record changes, so a start that stops part-way leaves
arrival order intact and the next start completes the restage. An
acknowledgement for a kept artifact retires nothing, since only a lane head is
matched; once restaged it is published and retired as any entry is.
`return_path_incompatible` is raised exactly while the return store keeps one,
read from its state, and names no device. A response the return store cannot
keep leaves its outbound entry unadvanced and backed off
(`runtime_sink_unavailable`), and no other device's lane waits. A restage can
lengthen a record by a digit of its sequence: one that would take the return
store above its byte bound writes nothing and the store does not open, as a
store found above its bounds does not. Every
return-path sequence of the contract corpus is replayed through the real sink,
publisher and worker, with none pinned. Verified by
`TestReturnPathSequencesAreReplayed`,
`TestARestageGoesAfterTheEntriesAlreadyInTheLane`,
`TestARestageCutShortKeepsArrivalOrder`,
`TestARemovedDevicesDispositionIsRestagedWhenItReturns`,
`TestAReturnStoreThatDoesNotOpenIsLeftAsFound`,
`TestARefusedDispositionWritesNoCarriageRecord`,
`TestAKeptArtifactCountsTowardTheByteBound`,
`TestAReturnStoreAboveItsBoundsDoesNotOpen`,
`TestARestageAboveTheByteBoundWritesNothing`, `TestACarriageRecordIsChecked`,
`TestADispositionForALegacyDeviceIsKeptOutsideItsLane` and
`TestTheEvidenceStoresAreOpenedWithTheirConfiguration`.

Each device's publication runs on its own and is never started while one for
that device is outstanding, so a transport call that waits for the broker
(a PUBACK) for one device never delays another device's head; the result is
handled under the publisher's lock. The loop starts no publication once it is
stopped and joins every outstanding one before `Run` returns, inside the
supervised runner group the stop decision cancels and joins before the broker
is disconnected.
Verified by `TestAStalledPublicationForOneDeviceDoesNotDelayAnother`,
`TestRunJoinsAnOutstandingPublication`,
`TestReturnPublisherUnacknowledgedHeadDoesNotDelayAnotherDevice`,
`TestReturnPublisherRefusalHoldsOnlyItsDevice`,
`TestReturnPublisherKeepsPerDeviceOrder`,
`TestARemovedDevicesReturnsAreKeptAndNeverDelayAnother` and
`TestReturnPathSequencesAreReplayed`.

A head the evidence authority refuses terminally without a verified retention
is held and never discarded, and the running process never re-sends it. The
gateway releases its copy of a refused artifact only by archiving it on a
verified retention, the authority then holding its exact bytes. The hold is persisted beside its
queue record, validated on load, and restored at startup without a delivery
attempt. The bound is per process: each process that starts without a durable
hold — because an earlier one died, or its hold write failed, between the
refusal and the durable hold — sends the head once and is refused again; once a
hold is durably written, no later start sends it. A back-off is persisted the
same way, so a restart never resends a backed-off head early. Evidence is never
discarded in any case: an archived artifact's bytes are the authority's to
hold.

What a refusal does is decided in one place, `refusal.Policy`, which is the
refusal policy table of `ori-specs/evidence-transport/v2.md`; nothing about
this hop is taken from `gateway-api/v1`. The `retriable` flag is never used to
select a well-formed refusal's class; `refusal.Archives`, derived from it,
names the rows a verified retention archives instead of holding. `400` holds; `409` holds, except
`409 pending_registration_conflict`, which is retained and backed off; `401` and `403` are
retried on the next handoff only, never on a timer; `422` holds for
`bad_authenticator`, `binding_mismatch` and `commissioning_digest_mismatch` and
is handoff-only for `unrecognised_version` and `unknown_key` (`422 malformed`
is invalid authority output and holds as `unrecognised`); `429` and `503` back
off, a `503` recorded `channel_unavailable`, and a `429 rate_limited` or `429 pending_registration_limit` waits no
less than its `Retry-After`; a `507` holds that device's lane, recorded
`channel_capacity_exhausted`, and a `503 retention_capacity_unavailable` is
recorded `authority_retention_capacity_unavailable`. A `refused_retained`
response archives the head only when its retention verifies, as above, and
otherwise backs off as unrecognised. When a device declares `gateway-evidence-carriage/v1`, back-off
runs from `backoff_base_s` to `backoff_max_s`, refused at load unless
`backoff_max_s >= backoff_base_s >= retry_interval_s`; a site that declares
nothing does not consume those keys and backs off from the delivery interval
to 300 seconds (or the delivery interval, if longer). Every wait is at least the
delivery interval, and a `Retry-After` is an additional floor. Each
status admits only its own closed reason list: a reason outside it is recorded
as `unrecognised` and takes the status's fail-closed action. Anything else — a
status outside the table, a response whose media type, body, fields, digest
binding, outcome or retry metadata is invalid or absent, a `429 rate_limited`
or `429 pending_registration_limit` without `Retry-After`, any `2xx` that is not a clean `200` acceptance — is an
unrecognised outcome: retained, recorded `unrecognised`, reported degraded and
backed off exponentially within a bound, never retired, never held, never
resent immediately. Only an admitted reason reaches a log or status. An
attempt that fails before the channel is contacted (nonce generation, an
ingest clock outside the integer zone, preimage encoding, request
construction) says nothing of the channel: it is recorded `delivery_pending`,
backs off, and is logged with its closed cause only (`nonce`,
`clock_out_of_range`, `preimage`, `request`), never the error's text.

Site health projects `evidence_delivery.devices` exactly as `gateway-evidence-carriage/v1`
states: one entry per device and lane that is not clean (`held`,
`waiting_handoff`, `backing_off`), each carrying its `lane`, no two sharing a
`device_id` and `lane`, `held` present exactly when the state is `held`,
`blocked` true exactly when pending is positive, every pending artifact is in a
listed lane and every listed lane is held, and `degraded` true exactly when
`faults`, `devices`, `incidents` or `stopped_custody` is not empty. `incidents` is always
carried, one entry per unacknowledged incident, each its coalescing key (`device_id`,
`anchor_epoch_id`, `artifact_type`, `refusal_status`, `reason`), `count` of
distinct member digests, `first_refused_at_ms`, `last_refused_at_ms`,
`first_digest` and `latest_digest`, all read from the durable incident archive
under the same lock as the queue counts;
an archived refusal is never pending, in `devices`, or a reason for `blocked`.
Beyond the contract, a lane's reported state and its failure are written
together: a back-off, a wait for a handoff or a hold started by an attempt in
this process is never visible without that attempt's failure, and a delivered
or archived head ends its lane's wait in the same step as it records its
outcome. A
back-off restored at startup carries no failure until the lane's next attempt,
which the contract permits, since `last_error` is optional.
`stopped_custody` is always carried, one entry per device and lane holding
stopped custody, each its `device_id`, `lane`, `scope` (`identity` when an
identity stop covers the device, otherwise `epoch`) and `count`, read under
the same lock as the queue counts; a stopped entry is never pending, in
`devices`, or a reason for `blocked`. A device removed from the
configuration is still named by each entry its evidence gives: its stopped
custody, its unacknowledged incidents, and in `devices` a lane of its queued
artifacts that is not delivering cleanly. Each keeps the courier degraded. `faults` is always carried, and a fault never makes `blocked` true:
`store_unavailable` per durable store, raised by any failed store operation and
by a failed store probe, and cleared only by that store's next successful
probe, never by a successful operation; `admission_failed` per admission form (durable outbound queueing, and
the durable staging of an envelope's custody return), cleared only by a later
completed admission of the same form and never by a probe, and never raised by
a failure to publish the acknowledgement after durable admission;
`device_unconfigured` when a carriage names an unconfigured device, persisted
without the device ID ever being projected, and cleared only when that device
is configured and a later handoff for it is admitted, a newly admitted
artifact and never a re-offer of bytes already held;
`reprovisioning_required` exactly while stopped custody is held; and
`stopped_custody_full` while stopped custody is at or beyond any of its
bounds. `delivery_impaired` is
never raised, because `devices` is always projected and complete. Each store is
probed right after opening and then every `store_probe_interval_s` (300 to 900,
refused outside the range at load) once a device declares
`gateway-evidence-carriage/v1`, and every 900 seconds on a site that declares
nothing, which does not consume the key: the probe reads the directory
and atomically replaces the fixed private file `.ori-evidence-probe`, which the
loader ignores; it never touches a queue record, and it then syncs the
directory holding the store's directory unless the store's directory is a
mount root, as in the climb below
(`TestAProbeMakesTheQueueDirectoryItselfDurable`,
`TestAProbeOfAMountedQueueDirectoryDoesNotSyncItsParent`). Each store opens only on a
directory the gateway's user owns, as the state directory is
(`TestAQueueDirectoryOwnedByAnotherUserDoesNotOpen`), and only once
the path to its directory is synced by the gateway state directory's climb
(`gatewaystate.SyncAncestors`), a failed sync failing the open
(`TestEveryQueueOpenSyncsThePathToItsDirectory`,
`TestAQueueWhosePathCannotBeSyncedDoesNotOpen`). `last_error` stays a one-event
summary.
Every stall that is not a hold is logged once on entry and again on the
reminder interval.

Verified by the tests in `internal/evidence/courier`, including
`TestTerminalRefusalIsAttemptedOnceHoldsTheQueueAndIsLoggedOnce`,
`TestReceiverStateRefusalRetriesOnNextHandoffAndNeverBlocks`,
`TestHoldOnOneDeviceNeverDelaysAnother`,
`TestBackoffOnOneDeviceNeverDelaysAnother`,
`TestAReofferOfHeldBytesNeverClearsDeviceUnconfigured`,
`TestAQueueFullHandoffIsSignalledOnlyOnceItsRefusalIsPublished`,
`TestTheGoldenInboundFixtureIsReproducedByteForByte`,
`TestTheGoldenQueuedAcknowledgementIsReproduced`,
`TestNoLaneIsReportedWithoutItsFailure`,
`TestHandoffForOneDeviceNeverRetriesAnother`,
`TestALateSignalForAnAlreadySentAdmissionIsNotTheNextHandoff`,
`TestAHandoffDuringTheRefusedAttemptIsTheNextHandoff`,
`TestTheQueueAdvancesADevicesHandoffGenerationAtEachHandoff`,
`TestPerDeviceCapacityRefusesOnlyTheExhaustedDevice`,
`TestAdmissionRefusesAnArtifactOverTheTransportMaximum`,
`TestGatewayWideQueueOpensPerDevice`, `TestBackoffSurvivesARestart`,
`TestRestartRestoresHoldWithoutSendingIt`,
`TestInvalidHoldRefusesTheQueueAndKeepsTheRecord`,
`TestEachProcessWithoutADurableHoldSendsOnceUntilOneIsWritten`,
`TestEveryNonAcceptingOutcomeIsLogged`,
`TestTheRetentionAttestationVerifiesAndEveryDefectBreaksIt`,
`TestARetentionBindsEveryMemberItNames`, `TestOnlyTheArchivingRowsArchive`,
`TestAnArchiveCommitsTheIncidentBeforeTheRecordLeavesAndSurvivesARestart`,
`TestAnArchiveThatCannotCommitLeavesTheRecordQueued`,
`TestAReOfferOfAnArchivedArtifactChangesNoIncidentField`,
`TestAnArchiveWhoseRecordCannotBeRemovedStaysHeldBesideItsIncident`,
`TestAStatusNeverCountsAnArchivedRefusalTwice`,
`TestAnIncidentFileThatDoesNotValidateFailsTheOpen`,
`TestIncidentSequences`, `TestLastErrorVectors`,
`TestLocalDeliveryFailuresAreNeverAChannelCondition`,
`TestALocalDeliveryFailureBacksOffAndLogsOnlyItsCause`, the
`evidence-transport/vectors/refusal-policy-v2.json` corpus through
`TestRefusalPolicyVectorCases` and `TestRefusalPolicyVectorSequences`, and in
`cmd/ori-gateway` by `TestRealProjectionsSatisfyTheContract`,
`TestRealProjectionCarriesIncidents`, `TestARemovedDeviceStaysInTheRealProjection` and
`TestProjectionOracleAgreesWithTheVectors`.

An authority artifact returned to a runtime retires only on an authenticated
acknowledgement from the device the artifact is for, naming it: `applied`, or a
refusal the `gateway-evidence-carriage/v1` retirement table marks retiring. The
site shares one envelope secret, so another device's correctly signed decision
on its own topic is refused by the queued-device binding, not by the envelope.
A refusal that does not retire, including one whose reason is outside the
`evidence-exchange/v3` receiver rejection vocabulary, holds the queue entry it
was decided on, and only that entry; it is carried again only on a receiver
state change for the device it is for: an artifact from that device newly
admitted, never a carriage of bytes already queued, another device's handoff,
a carriage the ingress refuses, or a queue wake. An unrecognised reason is logged quoted and bounded. Verified by
the `gateway-evidence-carriage/vectors/inbound-retirement-v1.json` corpus
through `TestInboundRetirementCorpus`, and by `TestUnknownInboundReasonIsHeld`,
`TestAHoldBindsOnlyTheHeadItWasDecidedOn`,
`TestAMisboundRetiringRefusalRetiresNothing`,
`TestInboundAckResultLogsAnUnrecognisedReasonQuoted`,
`TestAnotherDevicesHandoffNeverReleasesAHold`,
`TestAQueueWakeNeverReleasesAHold`, `TestARefusedAdmissionReleasesNoHold`,
`TestACarriageOfAnArtifactAlreadyQueuedIsNotAHandoff`,
`TestAHandoffSurvivesAFailureAfterDurableAdmission`,
`TestAStaleDecisionNeverReplacesAnotherHeadsHold`,
`TestARetiredHeldEntryQueuedAgainIsCarried` and
`TestAnIllTypedAcknowledgementIsNoDecision`, and in `cmd/ori-gateway` by
`TestRunningGatewayReleasesAHoldOnlyOnItsDevicesHandoff`. An acknowledgement member that is
absent, null or of another JSON type is no decision: a null or absent `reason`
never reads as `applied`'s empty one.

Every `artifact_b64` the courier reads, from the runtime's carriage and in
the authority's returned artifacts, is RFC 4648 standard Base64 with padding
in its one canonical text, decoded only by `internal/canonb64`: a line break,
which Go's strict decoder would skip, refuses the carriage or the response.
Verified by `TestRuntimeIngressRefusesAnAmbiguousCarriageMember` and
`TestHTTPChannelRefusesAnAmbiguousResponseMember`, and by
`TestNoOtherBase64Decode` with `TestTheGuardSeesEverySpelling`. These parse
every gateway source and admit one shape: outside `internal/canonb64`, under
every name `encoding/base64` is imported by, a reference to it is admitted only
when it is one of its Encoding values and the receiver of an encode method
called at once. Every other reference is refused, including the `Encoding`
type, every function and constant, and a dot import. The guard reads every
non-test `.go` file in the module tree, whatever its build constraints, so
every operating system and architecture: testdata, vendor and hidden
directories and the directories below `internal/canonb64` included, only
that package's own files, the root's `.git` and a nested module left out:
outside the root's `vendor` directory, a directory holding its own `go.mod`
regular file. It fails on a symlink or a `go.work` anywhere it reads, or a
`replace` directive in `go.mod`, any of which could build gateway code from
outside it; `go.work` and `vendor` match in any case, as a case-folding
filesystem finds them. The inventory is a walk that follows Go's rules as
written here (`TestTheInventoryReadsTheWholeTree`), and it is checked against
the go command's own package list: every non-test `.go` file of each
main-module package `go list` names for `./...`, for each directory holding a
`.go` file, and for the imports those make in the host's build (`-deps`), is
in it, `IgnoredGoFiles` included, so a listed package's files for every
platform and build tag (`TestTheInventoryCoversEveryFileTheGoCommandBuilds`; the check itself is
exercised by `TestTheCrossCheckNamesWhatTheInventoryMisses`,
`TestTheCrossCheckRefusesWhatTheGoCommandCannotLoad` and
`TestTheCrossCheckNamesACgoFileWithOrWithoutCgo`). A package under a
`testdata`, `_` or `.` directory imported only from another platform's file
or a test file is not listed; the walk reads those directories whole. Two
things are outside it: what another package does inside its own code
(`encoding/pem` decodes PEM bodies, a different format), and decoding into a
`[]byte` by `encoding/json`, whose only such field is the courier's own queue
record, which is not contract input.

Firmware devices (gateway-evidence-carriage/v2 *Firmware devices*,
gateway-config/v3 `evidence.firmware_devices`). A firmware device mapped to a
configured runtime is a configured device on its four evidence topics only:
the runtime's principal carries its `firmware_anchor_registration` on
`ori/{device_id}/evidence/outbound` and takes its authority artifacts on its
return lane, authenticated under the same secrets. A registration of either
type travels the device's registration lane (`isRegistration`, the one test
of the type, in `internal/evidence/courier`); the type is never judged against
the topic beyond the closed outbound vocabulary. Where shares are reserved, a
firmware device's share is the registration reserve alone (one item and one
maximum registration record, now the firmware type's), taken before the
runtimes' equal shares (`courier.RuntimeShare`), so evidence under its
identity is refused `queue_full`; where they are not, it shares the one
gateway-wide share like any device. Its return declaration is its managing
runtime's. A firmware device removed from the map is a removed device; the
loader refuses a key whose runtime is not configured, so removing a runtime
removes or remaps its keys in the same change. One mapped to another runtime
keeps its lanes, under the new manager's declaration. Each mapped firmware
device has its own ingress rate on the evidence client (GW-21). Retiring a
firmware registration is a handoff for its device's evidence lane.
Verified by `TestFirmwareShareIsTheRegistrationReserve`,
`TestFirmwareEvidenceIsAdmittedWhereSharesAreNotReserved`,
`TestFirmwareRegistrationTravelsItsDevicesRegistrationLane`,
`TestFirmwareDeviceRemovedFromTheMapIsARemovedDevice`,
`TestFirmwareReturnDeclarationIsItsManagers`,
`TestFirmwareReassignmentFollowsTheNewManagersDeclaration`,
`TestARetiredFirmwareRegistrationIsAHandoff`,
`TestRunningGatewayCarriesAMappedFirmwareDevice`,
`TestRunningGatewayServesAFirmwareDevicesReturnLane`,
`TestTheReturnStoreCarriesAMappedFirmwareDevicesDisposition`,
`TestAFirmwareDeviceKeepsItsOwnIngressRateThroughTheRealGate`,
`TestAFirmwareRegistrationUnderARuntimeIDTakesTheRuntimesLane`,
`TestAKeysArtifactTypeIsTheClosedOutboundVocabulary`,
`TestRealProjectionOfAHeldFirmwareRegistration`,
`TestFirmwareProjectionOracleAgreesWithTheVectors`,
`TestTheFirmwareOracleRefusesAnIncidentUnderAnUnknownDevice`,
`TestFirmwareDevicesAreAMapOfStringsAsWritten`,
`TestFirmwareDeviceDeclarationIsItsManagers` and the
gateway-config/v3 evidence corpus (`TestEvidenceConfigVectors`).

## GW-20: Contract vectors are vendored, and an unmet case is pinned, never skipped

Every `ori-specs` vector a test reads is vendored in `internal/specvectors`,
pinned to one `ori-specs` commit by its `MANIFEST.json` and read through
`specvectors.Read`; no code, script, build file or workflow reads an `ori-specs`
checkout. A contract case this gateway does not yet satisfy runs as an expected
failure, satisfied only by its exact observed deviation, and names a stable
`missing_requirement:<id>` and the issue that owns it; a pinned case that now
conforms fails until its pin is removed. No issue or pull request number
appears in production code, comments, test prose, documentation, error
messages or any string, with one exception: the structured `Issue` field of a
pin, a full `https://github.com/ori-platform/ori-gateway/issues/<n>` URL,
because a new pin must not acquire a requirement without an owned disposition.
Verified offline by `TestEveryVendoredFileMatchesTheManifest`,
`TestNoTestReadsASiblingCheckout` and `TestPinsLinkEachRequirementToOneIssue`:
one issue per requirement, each issue serving only the requirements its
registry entry lists, and no issue URL anywhere but that field.

## GW-21: MQTT ingress is bounded before it is read

Every subscription on either broker client belongs to a gateway-api/v2 Payload
Size family with a maximum and an ingress rate, or `broker.Client.Subscribe`
refuses it. The client's message wrapper compares a payload's length with the
family maximum, then applies the sending device's message and byte rate (a wildcard
subscription keeps one per configured device and one shared by every other
device segment), before the handler runs: a refused payload is never parsed,
decoded, verified, routed or answered, and changes no state. Refusals are
counted per family, projected as site health `gateway.mqtt_ingress`, and
logged paced, with family and size class only, never content, device ID or
topic. A retained message is refused before the member rule on every family
but the two gateway-api/v2 publishes retained, the runtime posture and
node-state records (`contracts.RetainedFamilies`), whose broker copy is judged
like any record.
Posture records are queued off the client's ordered delivery, a bounded
queue per run whose overflow is a counted volume drop, so a store write never
holds another message. No setting raises or lowers a maximum or a rate. Reasoning
requests, outbound evidence carriages and inbound evidence
acknowledgements are handled off the client's ordered delivery, so neither a
provider call nor a reply or acknowledgement waiting for its PUBACK holds any
other message. A device's carriages and acknowledgements share one queue and
are handled one at a time, in the order they arrived, as on the client. What
each device holds of a family is bounded as the rate is, at the family's
burst, and a message over the bound is dropped unanswered, counted as a volume
drop and logged apart from the rate. The client's message wrapper checks that
bound after size and rate and before the Payload Member Rule, so a message over
it is never parsed, decoded, verified, routed or answered. The check and the
place it reserves are one step, so concurrent deliveries never exceed the
allowance, and a message the member rule then refuses frees its place. A
message the pool's stop gate refuses, after the decision to stop, reserves no
place and adds no held-limit drop; size and rate are judged before it, so such
a message can still be counted a size or volume refusal. A pool refuses to subscribe a topic
outside the families it serves.
Provider calls are bounded site-wide, for the reasoning provider (4 calls at
once, 16 requests waiting), by constants the gateway owns for a Pi-class host; no request or
setting raises them (`internal/providercap`, a counting semaphore and a count
of waiters). A request is verified first, then finds the cap full and waits on
its own goroutine, never on the broker callback, within the one budget it
already has: the provider timeout, or the request's `timeout_ms` where that is
shorter. The limits are shared by every device, not divided among
them. The budget starts before the slot is taken, so the wait and the call
spend it together and taking a slot never restarts it. A request whose budget
ends while it waits, or the stop decided while it waits, is answered through
the family's existing correlated error response (`provider timeout`,
`provider canceled`); a slot is never used once its request's context has
ended, even when the slot frees before the stop reaches that request's own
budget. A request that finds the waiting room full is
answered at once with the existing `provider error`, never waiting; neither
is a volume drop, a delivery failure under GW-6 or a site-health field. The
slot is released on every exit, panic and error included. Waiting until the
budget ends does not guarantee the error reaches the runtime before its own
timeout, so a runtime must not rely on a prompt fallback. Waits and answered
refusals are logged paced, with the family and counts only.
Every required reply
the gateway produces (reasoning error responses, the outbound
evidence acknowledgement, the gateway heartbeat) fits the 4096-byte floor at
the contract's bounds: an error response, whoever built it, carries an `error`
of at most 128 scalars and no other free-form content, and a reasoning
request whose `request_id` is outside
`^[A-Za-z0-9._-]{1,128}$` is refused unanswered. A reasoning
response over its maximum is replaced by the error `response_too_large`. An
inbound evidence acknowledgement that decides nothing the gateway holds, and
an export response whose request is no longer pending, add no replay state. Inbound evidence is published as canonical JSON, and staging
admits no authority artifact over 1,048,576 canonical bytes; the evidence
channel's 1 MiB response cap already refuses one first, so the staging bound
is defence in depth.
Verified by `TestEverySubscriptionHasAPayloadMaximum`,
`TestAPayloadOverItsTopicMaximumIsRefusedBeforeParsing`,
`TestPayloadSizeVectorCases`,
`TestARefusedOversizePayloadChangesNothingAndIsNotAnswered`,
`TestAMessageOverTheHeldBoundCostsNoParse`,
`TestAMessageTheMemberRuleRefusesFreesItsPlace`,
`TestADeviceNeverExceedsItsAllowanceUnderConcurrentDelivery`,
`TestAnOversizePayloadCostsNoParse`, `TestAVolumeOverTheRateIsDroppedAndCounted`,
`TestABurstOfReasoningRequestsIsAnsweredWithoutStalling`,
`TestAHeartbeatIsNotDelayedByAReasoningCall`,
`TestEachDeviceHasItsOwnAllowanceOfRequestsInFlight`,
`TestABurstOfOutboundCarriagesIsAcknowledgedWithoutStalling`,
`TestAnOrderedPoolKeepsEachDevicesArrivalOrder`,
`TestAnOrderedPoolBoundsWhatADeviceHolds`,
`TestCarriagesAndAcknowledgementsShareEachDevicesOrder`,
`TestTheRunningGatewayKeepsEachDevicesEvidenceOrder`,
`TestAPoolRefusesATopicOutsideItsFamilies`,
`TestADropAtTheHeldBoundIsLoggedApartFromTheRate`,
`TestAPanickingRequestIsRecoveredAndReleased`,
`TestIngressRefusalsAreRecordedWithoutContent`,
`TestAWildcardSubscriptionRatesEachDevice`,
`TestAByteBudgetBoundsTheParseWorkEachDeviceCanCause`,
`TestRequiredRepliesFitTheFloor`,
`TestInboundEvidenceIsPublishedCanonical`,
`TestAProviderReturnedErrorIsSentAsTheBoundedErrorResponse`,
`TestAnAcknowledgementThatDecidesNothingAddsNoReplayState`,
`TestACancelledExportResponseAddsNoReplayState`,
`TestAnOversizeAuthorityArtifactHoldsOnlyItsLane` and
`TestProjectSiteHealthMQTTIngressIsExactlyTheReceivedFamilies`,
`TestWrapHandlerAdmitsRetainedOnlyForARetainedFamily` and
`TestAFullQueueDropsAsVolume`,
`TestABurstAcrossDevicesNeverExceedsTheProviderCap`,
`TestARequestWaitingOnTheCapIsAnsweredWithTheCorrelatedErrorInItsBudget`,
`TestTheBudgetIncludesTheWaitForASlot`,
`TestTheWaitingBoundHoldsAndAnOverBoundRequestIsAnsweredAtOnce`,
`TestAStopReleasesWaitersPromptly`,
`TestASlotIsReleasedOnPanicAndOnError`,
`TestTheWaitingBoundRefusesAtOnceAndFreesOnExit`,
`TestASlotIsNeverUsedOnceTheRequestHasEnded`,
`TestWaitsAreLoggedPacedByFamilyOnly`,
`TestAHeartbeatIsNotDelayedWhileTheProviderCapIsFull` and
`TestAStopReleasesRequestsWaitingOnTheProviderCap`.

## GW-22: A runtime-facing payload has one reading

Every payload the gateway receives from a runtime is admitted under
gateway-api/v2's Payload Member Rule in the broker's message wrapper, after
size and rate and before any handler runs, through `contracts.AdmitPayload`
and ori-canonicaljson's strict decode: invalid Unicode, malformed JSON,
nesting past 32, trailing data, a duplicate member, a name equal to another or
to a defined member under the closed fold, and a value that is not an object
are refused, unanswered, and logged with the reason only. Each family's defined
members are `contracts.DefinedMembers`, held equal to the vendored corpus. An
export response's item members (`contracts.ItemMembers`, also held equal to
the corpus) hold only for the direct members of each object in its top-level
`items` array, never for an object nested inside one. A
decrypted export plaintext is admitted the same way before it is read; one
the rule refuses is logged with its reason and changes nothing: no replay key
is recorded and the export request stays pending. An
authority artifact that routes correctly is judged at staging inside the
inbound message that would carry it; one the rule refuses is not staged and,
as for an artifact over the inbound maximum, the attempt is an unrecognised
outcome (evidence-transport/v2): the entry is retained and backs off. No
inbound message the rule refuses is ever published. Every struct a runtime payload is decoded
into, or encoded from, names only its family's defined members, so a struct
decode of an admitted payload reads members by exact name. A member no section
defines is still tolerated where its section tolerates unknown members.
Verified by `TestDefinedMembersMatchTheCorpus`,
`TestPayloadMemberVectorCases`,
`TestItemMembersHoldOnlyForItemsElements`,
`TestAPayloadTheMemberRuleRefusesChangesNothing`,
`TestRuntimeFacingStructsNameOnlyDefinedMembers`,
`TestEvidencePayloadStructsNameOnlyDefinedMembers`,
`TestExportPayloadStructsNameOnlyDefinedMembers`,
`TestEveryExportRequestTheClientPublishesIsAdmitted`,
`TestDecryptedPlaintextIsHeldToTheMemberRule`,
`TestARefusedExportPlaintextChangesNothing`,
`TestVerifierFoldsNamesOnlyByTheClosedFold`,
`TestAnAuthorityArtifactTheMemberRuleRefusesIsUnrecognised`,
`TestRoutingIsJudgedBeforeTheMemberRule`,
`TestAnInboundMessageTheMemberRuleRefusesIsNeverPublished` and
`TestARefusedCoveringReceiptLeavesTheAcceptanceUnrecognised`.

## GW-23: An export exchange ends only on a verified response or its bound

`runtimeclient.MQTTClient` verifies an export
response under the device_id and request_id of the request waiting for it,
correlated by the response topic, before delivering anything. A response that
is not verified is dropped and logged, records no replay key, and leaves the
request waiting, so no broker client can end an exchange by publishing on its
response topic. Every export request's wait is bounded inside the client, in
both auth modes: from publishing the request, the publish included, with
subscribing bounded the same way, and no message received extends it. On
expiry the request fails with `ErrExportTimeout`, is logged, and releases its
pending state; a later attempt is a new, newly signed request. A response is
handed over only while its request's wait has not expired, decided in the step
that hands it over, so one arriving after the deadline completes nothing and
records no replay key. One subscribe per response topic is in flight at a
time, and every export waits on it within its own remaining bound; no lock or
transport window extends that, and the shared subscribe ends with the run.
Requests are paced per device below the rate the runtime admits export
requests (the runtime admits 2 a second, bursts of 10, ori-runtime
`payload_bounds.py`, since gateway-api/v2 Payload Volume leaves the value to
the runtime; the gateway sends at most 1.6 a second, bursts of 8, each device
starting empty), because the runtime judges arrivals, not sends; pacing is
bounded like the wait. A response handed over in time completes its request
whichever the wait sees first, and even when the publish that carried the
request then reports failure; the request's pending state is released before
its response is last read, so none is handed over and then discarded, and
the handover itself ends that state, so no later response for the request is
handed over or records a replay key. A
broker `Connect`, `Subscribe` or `Publish` waits for its acknowledgement only
while its caller's context lasts, and 30 seconds at most without a deadline,
so ending the run ends a shared subscribe at the transport. The export
client's log records, its verifier's included, are written off every caller's
path, in order, by one drainer, which also asks the logger's level, at most 64
waiting behind a logger that blocks and later ones counted (in the gateway the
logger is its shared queue, GW-6, which never blocks, so the records wait
there among the 1,024 and a drop is counted there), so none of them holds an export past its bound, delays
the release of its pending state, or holds the broker callback that delivers
responses. An export page missing any
envelope member (`request_id`, `export_type`, `device_id`, `items`,
`next_page_token`, `complete`, `error`) fails the export as malformed and is
never read as complete, empty or successful, and a page whose `items` is not
an array of objects, `next_page_token` not a string, `complete` not a boolean,
or `error` neither null nor a non-empty string (a present `null` has the type
null) fails it the same way, judged on the page's JSON after decryption. The page count of one export is
bounded, so no caller waits on an export without a bound (gateway-api/v2
Export Auth Envelope). A page whose `error` is exactly `page_token_invalid`
restarts the traversal once from an empty token, discarding every row and
token collected; a second one, any other error, or a token already seen since
the traversal last began fails the export (Page Order). The restart is one
more page of the same bounded loop and adds no wait. Verified by
`TestExportTraversalFollowsTheTokensGatewayVectors`,
`TestTheRestartSpendsTheExportsPageBound`,
`TestAForgedExportResponseLeavesTheExchangePending`,
`TestASilentRuntimeEndsTheExportAtItsBound`,
`TestAStalledSubscribeOrPublishEndsAtTheBound`,
`TestRepeatedForgeriesNeverExtendTheBound`,
`TestAResponseOnAnotherDevicesTopicNeverAnswers`,
`TestAnExportRequestsABoundedNumberOfPages`,
`TestAResponseAfterTheDeadlineNeverCompletesTheExport`,
`TestAResponseIsRefusedOnceTheDeadlineHasPassedBeforeItsTimerFires`,
`TestConcurrentSubscribesEndWithinTheBound`,
`TestASharedSubscribeThatExpiresEndsEveryWaiterAsATimeout`,
`TestTheEnforcedEnvelopeIsTheContractsEnvelope`,
`TestAnExportPageMissingAnEnvelopeMemberFailsTheExport`,
`TestTheEnforcedEnvelopeTypesAreTheContractsTypes`,
`TestAnExportPageWithAMistypedEnvelopeMemberFailsTheExport`,
`TestExportsArePacedPerDeviceAtTheRuntimesRate`,
`TestAPacingWaitPastTheBoundEndsTheExport`,
`TestPacedExportsSurviveArrivalJitterAtTheRuntime`,
`TestProductionPacingWaitsOnTheRealClock`,
`TestPacingNeverSpinsOnAnInexactRate`,
`TestAResponseHandedOverInTimeCompletesTheExport`,
`TestEndingTheLifetimeAbandonsAStalledSubscribe`,
`TestTheRuntimeExportClientEndsWithTheRun`,
`TestAResponseHandedOverInTimeSurvivesAFailedPublish`,
`TestAResponseHandedOverAsItsRequestIsReleasedIsNeverDiscarded`,
`TestASecondResponseAfterTheFirstIsTakenAddsNothing`,
`TestATimeoutNeverWaitsOnTheLogger`,
`TestAResponseRefusedBelowTheFloorNeverHoldsTheCallback`,
`TestClientLogLinesKeepTheirOrderAndAreBoundedBehindABlockedLogger`,
`TestALoggerThatLocksItsLevelCheckNeverHoldsAnExport`,
`TestALoggerThatEnablesOnlyErrorsIsWrittenNothing`,
`TestASubscribeEndsWhenItsContextIsCancelled`,
`TestWaitTokenEndsWhenItsContextIsCancelled`,
`TestWaitTokenTakesATokenThatCompletedAsItsContextEnded`,
and `TestWaitTokenWithoutADeadlineIsBounded`.

## GW-24: Envelope freshness and replay follow gateway-api/v3

Every runtime-gateway HMAC envelope the gateway verifies is checked in the
contract's order, stale, future, below the replay floor, replay, each refused
under its own name (`mqttauth.ErrStaleTimestamp`, `ErrFutureTimestamp`,
`ErrBeforeReplayFloor`, `ErrReplayDetected`). A key is kept until its envelope
is stale; `replay_ttl_ms` is only a lower bound. Every dropped or evicted key
raises the floor past it in the same step, and a full verifier evicts its key
with the smallest signing time. The gateway stores neither its floor nor its
keys, so each verifier starts its floor at its clock: an envelope signed before
the start is refused, and the contract's stated limits for a receiver that
stores nothing apply. A family that records only once an envelope answers
something rechecks the floor and replay in one step with recording, and a
recorded key is never un-recorded. A refusal below a floor ahead of the stale
bound is logged with the floor and the clock, once the replay lock is
released, so a logger that blocks holds no other verification. Skew is fixed
at 5 minutes. Under gateway-api/v3 replay state is each device's own: a
device's floor and keys are its own, a mapped firmware device's are its
managing runtime's, and one device's envelopes never evict, raise or refuse
another's. Each device's key bound is derived from the Payload Volume rates of
the HMAC families it may send, times the time a key is held, never from a
setting (`TestOneDevicesReplayStateNeverTouchesAnothers`,
`TestTheKeyBoundCoversEveryAdmittedKey`, `TestEveryIngressFamilyIsClassified`).
Every envelope the gateway signs takes `signed_at_ms` from a signing clock: the
evidence families from their own durable clocks, and every envelope signed
under the runtime–gateway HMAC outside the evidence path (today the heartbeat,
reasoning responses and export requests) from one shared
`mqttauth.SigningClock`, the message clock. A signer added later on that path,
such as a LAN one, uses it too. Within a process no clock repeats a value.
The gateway keeps the message clock's mark in `gateway.state_directory` under
gateway-config/v2, which is required in every configuration (GW-25 keeps the
posture store there) and is owned by `internal/gatewaystate` alone: private (0700, the gateway's user,
never a symlink), the path to it synced on every open (its parent, and
each parent above while the one below is a real directory the gateway's user
owns, judged on the path as written; a mount root, a directory on another
filesystem than the directory holding it (its parent resolved, so a link's
target), ends the climb before its parent), a sync that fails refusing the
start
(`TestAPrivateDirectoryIsDurableInItsParent`,
`TestTheClimbCoversEveryLevelTheGatewayOwns`,
`TestARefusedStartIsRefusedAgain`,
`TestAStateDirectoryUnderALinkedParentOpens`,
`TestARootGatewayClimbsToTheRootAndStops`,
`TestTheClimbStopsAtAMountRoot`,
`TestALinkIntoAnotherFilesystemIsNotAMountRoot`), marked as the gateway's by a
marker written through a staged file, apart from evidence storage, and
confers no authority. A directory
without the marker is adopted only when it is empty but for the lock file and
staged marker files, each a regular file. The marker, the lock and the mark
are each refused unless they are regular files, the lock is never opened
through a link, and the marker is read only up to its own length. A mark is at
most 64 bytes: a longer one is corrupt, decided by reading at most 65. A run holds it exclusively (`gatewaystate.Acquire`, an OS
lock taken once the marker is in place and before the mark is read, released
by the OS if the process dies), so a second gateway on the same directory is
refused and two clocks never share a mark. The mark is read nowhere else: no
evidence queue directory is consulted. A mark that is not a regular file, not
the contract's decimal grammar, or at or above the ceiling
(`mqttauth.SigningCeiling`, 2^63 − 1 − 2,001) refuses the start. Each value is
the latest of the wall clock, one past the last value issued and one past the
mark found. Before issuing anything the start persists the later of the mark
found and the wall clock plus 1,000 ms, and refuses if that write fails or has
not completed within 1,000 ms; every later mark is the later of the wall clock
plus 1,000 ms and the value being issued, never measured from an earlier mark,
so restarts accumulate no lead. Marks are extended in the background, so
signing never waits on the disk within a reservation, and only an extension
that would move the mark forward starts, so after a step back the coverage
already persisted is used up first. A write completes only once its staged
file is synced, renamed over the mark and the directory synced; the covered
value is the highest completed mark. At most one write is outstanding, no
write runs under the lock that issues values, and no mark is lower than one
written before, whatever that write's outcome. A value past the covered value
waits for a write, no longer than `mqttauth.MarkWriteBound` (1,000 ms,
monotonic) in all and never past the moment an episode opens. An episode opens
when a write fails, is outstanding past the bound, or a value has waited that
long: it is warned about once, the heartbeat and site health report `degraded`
without waiting on the write, no value waits on the disk, and the write is
retried no sooner than 1,000 ms after the previous one started, never per
message. It closes, under the issuing lock, only on a completion covering the
last value issued. An episode is not a GW-6 heartbeat failure. The clock's log records are decided
under its lock, stamped then, and written in that order by one drainer off
every lock, so no caller waits on the logger; at most 64 wait behind a
logger that blocks, later ones are counted, and the refusal after a stop is
logged once. In the gateway the logger is its shared queue (GW-6), which
never blocks: the records wait there among the 1,024 and a drop is counted
there, so under a long stall other components' lines can crowd out the
clock's. A start whose
first value would reach the ceiling is refused, and `Next` refuses a value at
it (`ErrSigningClockExhausted`) or once stopped (`ErrSigningClockClosed`).
Rule 9's upper bound is judged against the wall clock read when a mark is
chosen. The state directory must be on persistent local storage
(gateway-config/v2 rule 14), which the gateway does not check. A signing time
first more than 300,000 ms ahead of the wall clock is logged as a warning. Verified by
`TestReplayVectorCases`, `TestAKeyIsKeptUntilItsEnvelopeIsStale`,
`TestADroppedKeyRaisesTheFloor`, `TestAStartFloorRefusesWhatWasSignedBefore`,
`TestFreshnessReasonsAreNamedApart`, `TestSignersNeverRepeatASignedAt`,
`TestHeartbeatsNeverShareASigningTime`,
`TestARestartLoopNeverAccumulatesALead`,
`TestTheStartWritesTheMarkItFound`, `TestAStartThatCannotWriteIsRefused`,
`TestTheClockNeverReachesTheCeiling`,
`TestAWriteNeverLandsBelowAValueAlreadyIssued`,
`TestEveryMarkStaysWithinItsBounds`, `TestAFailedWriteIsRetriedOnItsPace`,
`TestEachFailureEpisodeIsWarnedAboutAgain`,
`TestAnExtensionThatFailsOpensAnEpisode`,
`TestAStalledWriteOpensAnEpisodeAtTheWriteBound`,
`TestAValueWaitsOnlyTheRemainingDeadlineOfTheOutstandingWrite`,
`TestAValueThatWaitedTheWriteBoundOpensAnEpisode`,
`TestRetriesArePacedFromThePreviousWritesStart`, `TestALateFailureThenRecovery`,
`TestAMarkNeverLowersOneAlreadyWritten`, `TestAStartWhoseFirstWriteStallsIsRefused`,
`TestCloseWithinReportsAWriteStillOutstanding`,
`TestParallelSignersAcrossAStalledReservation`,
`TestAStalledMarkWriteDegradesTheHeartbeatWithoutStoppingIt`,
`TestSiteHealthReportsAnEpisodeWithoutWaitingOnTheWrite`,
`TestTheHeartbeatThatOpensAnEpisodeReportsIt`,
`TestAStopDuringAnEpisodeStartsNoWrite`, `TestAWriteFailingAfterStopArmsNoRetry`,
`TestALoggerThatBlocksNeverHoldsUpSigning`,
`TestLogLinesKeepTheOrderTheyWereDecidedIn`,
`TestLogLinesBehindABlockedLoggerAreBounded`,
`TestTheClocksRecordsHonourTheLoggersLevel`,
`TestTheAheadWarningIsAtThreeHundredThousandMilliseconds`,
`TestAFloorWarningNeverHoldsAnotherVerification`,
`TestNoMarkReachesTheCeilingNearIt`,
`TestAJumpPastTheReservationReservesAhead`,
`TestExtensionsKeepALeadAsTheWallClockMoves`,
`TestAStateDirectoryThatRefusesStopsTheStartBeforeTheBroker`,
`TestAMarkIsAtMostSixtyFourBytes`,
`TestARollbackUsesUpTheCoverageAlreadyPersistedFirst`,
`TestARestartResumesAboveEveryReservation`,
`TestTheValueOnePastAReservationIsPersisted`,
`TestASigningClockAheadOfTheWallIsReported`,
`TestAClosedClockRefusesToSign`,
`TestSigningNeverWaitsOnTheDiskWithinAReservation`,
`TestEverySignerSharesTheGatewaysSigningClock`,
`TestASignedAtNeverRepeatsAcrossARestart`,
`TestAMarkInTheEvidenceQueueDirectoryIsNeverRead`, the
`internal/gatewaystate` tests, and, for the load rules, the
`gateway-config/vectors/state-directory-v2.json` corpus through
`TestStateDirectoryVectors`.

## GW-25: Runtime posture and node-state records are carried, never authored

The gateway receives each configured device's runtime-posture/v1 record on
`ori/{device_id}/runtime/posture` and judges it under that contract's
Receiving, checks 3 to 11, in `internal/posture` alone: canonical bytes, the
record's form, the configured device, the topic's device, the pinned key, its
`key_identity`, the Ed25519 signature over `ori.runtime_posture.v1`, NUL and the
unsigned canonical bytes (crypto/ed25519's cofactorless, strict verifier,
under a key admitted by ed25519-key-admission/v1 at load), the 300,000 ms skew
bound, then ordering by (`boot_generation`, `posture_seq`) against the held
record of the device and recognised key, with the 300,000 ms regression bound.
A key is learned only from `posture.runtime_keys`, refused at load under its
four rules in order, never from MQTT or a record. The gateway never
re-serialises, summarises, re-signs, merges or edits a record, and answers
none: site health, as each expected node's `posture_record`, and
`GET /lan/v1/posture` carry the same view, with the held
record's exact bytes as `record_b64`, and `state`, `reason`, `received_at_ms`,
`last_refusal` and `last_refusal_at_ms` as the gateway's assertions. A record
grants nothing and never changes a node's status or any authority (GW-4).
Held state, sticky `lower_tuple_seen` and `conflict` reasons, per device and
recognised key, survive restarts and every change of pin in the posture store
`.ori-runtime-posture-v1` in `gateway.state_directory`, read and written only
by `internal/gatewaystate` under the run's lock, never through a link, at most
16,777,216 bytes, staged, synced and renamed. A change is in force only once a
write carrying it completes; at most one read or write is outstanding; a write
outstanding 1,000 ms, or one that fails, makes the store unavailable until a
write of the whole state in memory completes, retried no sooner than 1,000 ms
after the previous began; an unreadable store is read again on the same
pacing and never replaced. While the store is unavailable every pinned device
reads `unknown(store_unavailable)` and the heartbeat and site health report
`degraded`; the gateway still starts. A held record is `current` at most
900,000 ms old, by the greater of monotonic and wall elapsed time, and once
`stale` stays so until a fresh record is accepted.
Verified by `TestRecordVectors`, `TestReceiverSequences`,
`TestKeyAdmissionCorpus`, `TestPostureConfigVectors`,
`TestAnAcceptedRecordIsInForceOnlyOnceItsWriteCompletes`,
`TestAStalledWriteBlanksTheDeviceAndAWaitingRecordIsStoreUnavailable`,
`TestAWaitingRecordIsJudgedWhenTheWriteCompletesInsideItsBound`,
`TestAFailedWriteIsRetriedNoSoonerThanItsPacing`,
`TestAnUnreadableStoreIsReadAgainOffTheReceivePath`,
`TestNoPinNeedsNoStore`,
`TestAStoreThatIsNotARegularFileIsUnavailable`,
`TestAStoreOverItsBoundIsUnavailable`,
`TestAStoreWriteIsReadBackAndLeavesNoStagedFile`,
`TestHeartbeatIsDegradedWhileAStateStoreIsUnavailable`,
`TestAPinnedDevicesPostureRecordIsCarriedInSiteHealth` and
`TestAnUnreadablePostureStoreDegradesTheGatewayButStartsIt`.

Only while the cloud hop sends the `node_state` kind, the gateway subscribes
each configured device's `ori/{device_id}/runtime/node-state`, retained, and
judges each node-state/v1 record under that contract's Receiving, checks 3 to
10, in `internal/nodestate` alone: canonical bytes, the record's form (at most
64 nodes in strictly ascending `device_id` order, no revoked node with a
pending anchor), the configured device, the topic's device, the key
`posture.runtime_keys` pins, its `key_identity`, the Ed25519 signature over
`ori.node_state.v1`, NUL and the unsigned canonical bytes, then ordering by
(`boot_generation`, `node_state_seq`) against the held record of the device
and recognised key. The held record lives in memory only; after a restart the
broker's retained copy is accepted and sent again. Only an `accepted` record
is handed to the cloud hop, as its exact bytes, latest-wins per device, at
most one request at a time and once every 10 s per device. Every refusal and
verdict is counted by reason, with no device and no part of the record, and
none is answered. A record grants nothing and changes no authority (GW-4).
Verified by `TestNodeStateRecordVectors`,
`TestNodeStateGatewaySequenceVectors`,
`TestNodeStateHandleReadsTheTopicDevice`,
`TestNodeStateIntegerRefusesATokenThatWrapsIntoRange`,
`TestNodeStateAcceptedBytesAreTheReceiversOwn`,
`TestNodeStateReceiverRefusesAPinForAnUnconfiguredDevice`,
`TestCloudHopNodeStateRecordsAreReceivedAndSubmitted`,
`TestCloudHopWithoutNodeStateSubscribesNoNodeStateTopic`,
`TestNodeStateIsSentAsItsBytesUntilStored`,
`TestNodeStateIsLatestWinsPerDevice`,
`TestNodeStateWaitsItsIntervalPerDevice`,
`TestNodeStateStoredForAReplacedRecordKeepsTheNewer`,
`TestNodeStateHonoursRetryAfterPerDevice`,
`TestNodeStateBacksOffByDoubling`,
`TestNodeStateHoldsItsOwnCopy` and
`TestNodeStateOverTheBoundOrDisabledIsNotHeld`.

A mapped firmware device (GW-19) is no runtime node: no posture or node-state
record is pinned, subscribed or held for it.

## GW-26: Every gateway TLS client takes the release's transport policy

The gateway's TLS links adopt transport-security/v1 under gateway-config/v3
*Transport security*, with the gateway as the client on `gateway.broker`,
`gateway.evidence_courier`, `gateway.alert_delivery`, `gateway.cloud_hop`,
`gateway.cloud_llm`, `gateway.gemini`, `gateway.llama_cpp` and
`gateway.webhook_forward`. Every class is at generation 1, in offer mode,
offering the groups X25519MLKEM768, x25519 and secp256r1, in that order, with
a key share for the hybrid, over TLS 1.2 or later. `internal/transportsec`
holds that policy and builds every TLS configuration, TLS dial and HTTP
client the gateway uses. Outside that package and its subpackages, which the
guard holds only to its directive rule, no non-test code builds one, sets a
policy field on any type, overwrites a `*tls.Config`, `*http.Client` or
`*http.Transport` through its pointer, lets a value that reaches one
through pointers, containers or exported or embedded fields flow into a slot
of another type (an interface, a type parameter, or any type not identical
to its own) in any context where the Go specification asks a value to be
assignable (assignment, tuple and comma-ok forms included; a variable
declaration; a return, of a multi-value call too; a call argument, spread,
variadic or `...`; a composite-literal element or key; a send; a range
variable; a conversion; a method receiver or method value; `append`,
`delete` and `panic`; a map index; a comparison or switch case), or
instantiates a generic function, method or type, explicitly or by
inference, with a type argument that reaches one (`copy` and `append` with
`...` need identical element types and so change none). Reflect and unsafe,
in reviewed files only, a pointer held in an unexported field (directly or in
a slice, map or channel there), and a function or interface value, which a
reflection-based reader can read through but never write, are outside that
rule. A failed
handshake is retried under the same configuration, never a reduced one. No
configuration key selects a group, a mode or a protocol version, and this
version takes no policy update. The policy and the trust come from the
release and the configuration alone: once its configuration loads, and
before anything else starts, the gateway refuses to start when GODEBUG names
any setting beginning with `tls`, `fips140`, `x509`, `rsa` or `crypto`, or
`dataindependenttiming`, whatever its value, naming the key and never the
value. `tls` and `fips140` settings are refused under transport-security/v1
*Sources*; `x509`, `rsa` and `crypto` settings under gateway-config/v2
*Broker connection* ("No setting disables either check"; no trust "other
than the configured one"), applied to every verified link as the gateway's
own conformance choice; `dataindependenttiming` so that every crypto
package's setting is refused. Certificate and peer verification are
each link's own (the broker's `gateway.tls.ca_certfile`, the evidence
authority's `evidence.authority_ca_file`, the platform store elsewhere) and
are never weakened.

The gateway is the server on one class, `gateway.lan_app` (gateway-config/v3
*Transport security*), with `lan_app.enabled`: the same groups in the same
order, over TLS 1.3 only in every mode, as lan-app-api/v1 requires. Only
`transportsec.LanAppListener` serves it, with the gateway's Ed25519 server
certificate, and it requires exactly one client certificate whose key is an
RFC 8410 Ed25519 key, of any issuer; TLS 1.3's CertificateVerify proves the
client holds it. `transportsec.LanAppPeerSPKI` alone reads that key for a
request.
Verified by `TestEveryTLSClientTakesThePolicy`,
`TestTheGuardCatchesEveryPhrasing`, `TestThePolicyIsTheRelease`,
`TestEveryClassOffersThePolicy`, `TestTheBrokerConnectionMakesTheReleaseOffer`,
`TestTheGatewayOffersTheReleasePolicyToItsBroker`,
`TestTheChannelMakesTheReleaseOffer`,
`TestTheChannelWithoutABundleMakesTheReleaseOffer`,
`TestTheReasoningProvidersMakeTheReleaseOffer`,
`TestTheSenderMakesTheReleaseOffer`,
`TestTheForwardMakesTheReleaseOffer`,
`TestAnMQTTSDialWithoutAConfigurationIsRefused`,
`TestGODEBUGThatCanChangeThePolicyOrTrustIsRefused`,
`TestEveryCryptoSettingOfTheToolchainIsRefused`,
`TestTheGODEBUGTableReaderFailsClosed`,
`TestAGODEBUGThatCanChangeThePolicyStopsTheStart`,
`TestTheClassRefusesWhatItDoesNotAdmit` and
`TestTheClassOffersTheTableGroupsInOrder`.

## GW-27: Alert-delivery records are carried, never judged

With `alert_delivery.enabled`, the gateway subscribes to each configured
device's `ori/{device_id}/runtime/alert-delivery` and judges each message in
alert-delivery/v1 *Carriage and custody* order: Payload Size and Volume, the
member rule, then checks 3 to 7 in `internal/alertdelivery` alone. Check 4 is
alert-delivery/v3 *Versions*' own: a record is taken at `v` 1, on `sms` or
`whatsapp`, or at `v` 3, on `app` too, where a `capped` tally on `app` is
`malformed`, and any other version is `unsupported_version`. It never
verifies a record's signature, judges its outcome or orders records. A record
is committed, its exact bytes written, synced, renamed into place and the
directory synced, in the queue directory, opened at start under the state
directory's rule 2, the path to it synced as GW-24 states, and held exclusively
for the run, before it is acknowledged `queued`; a record read back from the
directory is held, and answered `replayed`, only once the directory has been
synced. A held digest is `replayed`; a full device share is
`queue_full`; while the store cannot be read or written every record is
`store_unavailable`, the node's custody reads `unavailable`, and the heartbeat
and site health report the gateway `degraded`, reading the store's state
without waiting on a commit (a node's custody counts are read under the
store's lock, and wait on a commit in progress). Each
commit, replay or refusal at checks 3 to 7 for a configured device is answered
on `.../alert-delivery/ack`, QoS 1, not retained, signed from the shared
signing clock; an unconfigured device is neither admitted nor
answered. A forwarding secret whose value is empty or another
credential's or forwarding key's refuses the start. Disabled, nothing
subscribes and no store is opened.

With forwarding configured, `alertdelivery.Forwarder` sends each record's
exact bytes to the receiver under alert-delivery-transport/v2, over the
`gateway.alert_delivery` link of `internal/transportsec`, sharing no client,
credential, queue or state with the evidence courier, fleet or reporting.
An endpoint that is not an HTTPS origin, or a client identifier outside 1 to
128 printable ASCII characters, refuses the start. At most 4 requests are in
flight; each exchange is bounded by 60 s, reads at most 4096 bytes of answer
and follows no redirect, and it is cancelled when the gateway stops and joined
before the store is released. Responses are classed in the contract's order
in `ClassifyForwardResponse` alone, each member judged by its JSON type
first: `v` is the integer token `1`, and `outcome`, `reason` and
`record_digest` are strings, never null. Only an authenticated 200 bound to the
record's digest retires it; only an authenticated 400 or 422 bound to it, or
the end of its hold, rejects it; everything else keeps it, with a back-off
doubling from 1 s to 300 s (3600 s after `retry_later` with a reason or 403 `not_owned`, and a
`Retry-After` of delta seconds within 3600 s replacing it). A 202
`key_not_enrolled` or 403 `not_owned` holds a record for 7 days from the first
such answer, recorded durably beside it; elapsed time is measured to the later
of the wall clock and the latest instant recorded plus the monotonic time since,
and each answer records the instant reached, so neither a restart, alternating
answers nor, within a run, a clock set back extend it, and the deadline is
checked at every scan. A clock set back while the gateway is down extends a
hold by that much, and one set forward ends holds and retention early: both
are stated limits. A rejection first renames the custody record to name the
rejected file it will become, commits that file with the record's exact
bytes, the reason, the status and the time, in the rejected store inside the
queue directory, and only then takes the record out of custody; a move cut
short is finished when its file is durable and undone otherwise. Bytes
committed again after a rejection are a new record, with their own hold, and
their rejection a new one. Each device keeps up to
`max_records_per_device` rejected payloads, evicting its oldest for capacity;
payloads are kept 30 days. Durable counters by device and reason count
rejections and capacity evictions and never decrease: a rejected file
committed before its count is counted when the store is next read, and an
eviction's count names its file so it is never counted twice. Each
expected node's site health `alert_delivery` carries, advisory and never
changing a status, the five members gateway-api/v2 *Alert-delivery custody*
adds, every key present, zero included: `rejected` and `rejected_evicted`,
the device's durable counts by each rejection reason; `rejected_store_state`;
`held`, the device's records in custody under a hold by the reason of the
latest held-back answer, a record whose hold has ended counting until it is
moved out; and `unauthenticated_refusals`, the device's sends answered with
the unauthenticated form under 400 this run, a retry included. Disabled,
every count is zero and both states read `disabled`. Site health reads custody
and rejections as the store's last write left them, never waiting on a write
in progress. Verified by `TestSiteHealthReadsNeverWaitOnAWrite`,
`TestADispatchTakesOneStoreSection`, `TestAlertDeliveryConfigVectors`, `TestJudgeRecordVectors`,
`TestAppChannelCustodySurvivesARestart`,
`TestJudgeAppChannelVectors`, `TestNoOtherRecordVersionIsTaken`,
`TestAnAppChannelRecordIsHeldAcknowledgedAndForwardedUnchanged`,
`TestSignatureFormIsCanonical`,
`TestCarriageSequenceVectors`, `TestCustodySurvivesARestart`,
`TestAnUnreadableStoreChangesNothing`, `TestAWriteFailureIsStoreUnavailable`,
`TestTheAcknowledgementIsTheContractsEnvelope`,
`TestEachAcknowledgementIsSignedLater`, `TestRefusalsAreCountedByReason`,
`TestAnUnconfiguredDeviceIsNeitherAdmittedNorAnswered`,
`TestTheAcknowledgementFitsTheFloor`,
`TestAnAlertDeliveryRecordIsHeldAndAcknowledged`,
`TestAnUnreadableCustodyStoreDegradesTheGateway`,
`TestAQueueDirectoryItCannotTakeRefusesTheStart`,
`TestDisabledAlertDeliveryTouchesNothing`,
`TestAForwardingSecretMustBeItsOwn`,
`TestARecordReadBackIsHeldOnlyOnceItsDirectoryIsSynced`,
`TestEachUnaccountedFileLeavesTheStoreUnavailable`,
`TestCustodyAgesTheOldestRecord`, `TestEveryRuleEightVariableIsCompared`,
`TestTheAcknowledgementIsSignedWithAuthOn`,
`TestForwardKeyIDMatchesCorpus`, `TestForwardHMACInputMatchesCorpus`,
`TestSignForwardReproducesEveryAcceptedRequest`,
`TestClassifyForwardResponseMatchesCorpus`,
`TestAStoredAnswerRetiresTheExactBytesSent`,
`TestNothingButABoundRetireAnswerRetires`,
`TestARefusalRejectsDurablyAndCounts`,
`TestAHoldEndsSevenDaysAfterItsFirstAnswer`,
`TestCapacityEvictsOnlyRejectedPayloadsAndCountsBoth`,
`TestAMoveCutShortIsFinishedOrUndoneOnce`,
`TestBytesRejectedAgainAreANewRejection`,
`TestACountedEvictionIsNeverCountedTwice`,
`TestAResponseMemberOfTheWrongTypeRetiresNothing`,
`TestAClockSetBackNeverStallsAHold`,
`TestARejectionThatCannotCommitLeavesTheRecordInCustody`,
`TestAnExchangeEndsAtItsDeadline`, `TestARetireThatFailsIsSentAgainLater`,
`TestAnUnreadableHoldLeavesTheStoreUnavailable`,
`TestACountersFileNamingAnotherFileIsRefused`,
`TestAHoldWhoseSyncFailedNeverStartsAgain`,
`TestAHoldEndsAtItsDeadlineWhileBackingOff`,
`TestAtMostFourRequestsAreInFlight`, `TestTheEndpointIsAnHTTPSOrigin`,
`TestTheBackOffDoublesToItsCeiling`,
`TestTheCustodyStoreIsReleasedAtStop`,
`TestHeldCountsCustodyUnderAHoldByItsLatestReason`,
`TestUnauthenticatedRefusalsCountEvery400Only`,
`TestSiteHealthCarriesTheForwardingCounts`,
`TestRuntimeRecordBoundsAdmitAtLeastTheContracts`,
`TestAPrivateDirectoryIsDurableInItsParent`,
`TestTheClimbCoversEveryLevelTheGatewayOwns`,
`TestARefusedStartIsRefusedAgain`,
`TestAStateDirectoryUnderALinkedParentOpens`,
`TestARootGatewayClimbsToTheRootAndStops`,
`TestTheClimbStopsAtAMountRoot`,
`TestEachNodeCarriesItsAlertDeliveryCustody` and
`TestHeartbeatIsDegradedWhileAStateStoreIsUnavailable`.

## GW-28: The LAN application surface holds no authority and bounds itself first

With `lan_app.enabled` (gateway-config/v3 `lan_app`, load rules 1 to 7 in
their order, after the state directory's and posture's), the gateway serves
lan-app-api/v2's surface in `internal/lanapp`, under the run's supervisor and
its stop decision. Disabled, it reads none of the section's files, opens no
socket and starts no goroutine. At start, a private key file that is a link or
not a regular file, grants group or other access, or is another user's, a key
file that is not exactly one PEM `PRIVATE KEY` block holding one DER RFC 8410
OneAsymmetricKey (version 0 with no attributes, or version 1 with the seed's
own public key and no attributes) with nothing after it, a certificate that is
not exactly one X.509 certificate of that key, or an anchor that is that key
refuses the start before the broker is constructed, naming no path or key.
This version serves `POST /lan/v1/pair`, `GET /lan/v1/proposal-challenge`,
`POST /lan/v1/proposal-session`, `POST /lan/v1/product-session`,
`GET /lan/v1/site/health`, `GET /lan/v1/posture`,
`GET /lan/v1/readings`, `GET /lan/v1/notices`, `GET /lan/v1/proposals` and
`POST /lan/v1/proposals/{proposal_id}/replies`, matched as the request target sends them,
with nothing cleaned or redirected; every other target is a bare 404. A challenge is
16 random bytes bound to the presenting client key, accepted at most once
across both session endpoints,
within 30 s of issue on the monotonic clock, and never after a restart: no
challenge or session is durable. A proposal-session body is judged in the
contract's order (shape, key proof, binding, live, unused), and a presentation
uses up the challenge it names when that challenge was issued to its key,
whatever the outcome. A session is a transport credential only, stored under
the SHA-256 of its 256-bit identifier with its kind, site, client key and a
30-minute monotonic deadline. A stop cancels a read in flight, which is answered a bare 503, a stop decided while a read's source is read included. A read is judged in order: the method, a
client certificate, the query's syntax (`malformed`), then a live product
session under the same key presented as `Authorization: Bearer` (a proposal
session reads `unauthenticated`) and its request rate, then, for readings,
`device_id`'s membership of `gateway.device_ids` (`malformed`), so no request
without a session learns which devices are configured. Site health lists each of
`gateway.device_ids`, sorted, `current` (the remote health projection the
device's last health export reading carried, members unchanged, with its
wall-clock receipt; a reading without one, or a failed export, leaves none) only while the device is observed with a report that is not stale
and the projection is critical whenever its projected severity is; otherwise
`retained_critical` when that severity is critical and `unknown` when not,
judged against `site.NodeTTL` like the site-health projection.
While the retained-critical store cannot be read it is a bare 503; a store
that only failed a write leaves it answered. Readings
traverse the named device's `sensor_history` export for the query's exact
window, sending `since_ms` and `until_ms` as given, and answer every row
unchanged in page order, or `runtime_readings_unavailable` for a failed
traversal or one over 3003 rows; no partial answer is given. Proposals
(gateway-api/v2 LAN Tier C Reply Relay, in `internal/lanrelay`) need the
runtime-gateway secret on every envelope. `lan_app.device_id`'s
`lan/proposal` and `lan/disclosure/response/+` are subscribed at QoS 1. A projection is verified
under its `proposal_id` before any authority-bearing member is read, and held
in memory only while its site, device, `v`, operation, times, 256-byte summary
and digest hold and its `expires_at_ms` is ahead of the wall clock; a `close`
removes it. A proposals read takes no query and either session kind, and
releases nothing, not even a count, before the runtime's decision: no open
projection answers an empty list with no runtime request; more than 100 is
`runtime_disclosure_unavailable`; otherwise one disclosure request, signed from
the shared signing clock under a fresh `request_id` and naming the presented
key's SPKI digest and the sorted candidates, waits at most 2 s on the monotonic
clock from its publish. Only a verified response matching every echoed member,
its allowed IDs a sorted unique subset with an epoch exactly when one is
allowed, ends the wait, and its handover ends the request's pending state, so
no later response for it is handed over or records a replay key; any other is
dropped, records no replay key, and leaves the request waiting. The answer lists the allowed candidates still open once
the runtime has answered, each with the runtime's epoch; no answer within the
bound, or a failed publish, is `runtime_disclosure_unavailable`, and a request
the gateway cannot sign is a bare 503. No decision is cached. A reply
is relayed, never judged or approved, under lan-app-api/v1's reply checks in
order: shape (a body over 8192 bytes, before it is parsed; anything but
exactly lan-app-api/v2's nine members under the strict member rule, `v` 2 and
each member but `app_signatures` in its form, so a v1 reply is `malformed`; a
path `proposal_id` not of its form; or a relay the gateway could not publish,
over `lan/reply`'s 16384 bytes with the longest `auth` or refused by its
Payload Member Rule, never truncated), a live session of either kind
(`session_expired`, no `Authorization` `unauthenticated`), the same client key
(`unauthenticated`), the signed site, device and `proposal_id` equal to the
gateway's and the path's (`proposal_mismatch`), then the session's own record
of the nonce: the same request bytes and path return the stored `queued`
with no second relay, even after a revocation or with the outbox unavailable,
and anything else is `nonce_reused`. A new reply is then held to its bounds
and committed to the outbox, or `relay_unavailable`; only a committed reply is
recorded in the session, for the session's life, and answered exactly `status` `queued`,
`proposal_id` and `client_nonce`. The relay is the body's members as received
(compacted, nothing re-encoded) with `message_type` `lan_customer_reply` and
`app_spki_b64`, the client certificate's DER SPKI. The outbox is
`lan-reply-outbox` in `gateway.state_directory` (gateway-config/v3), one file
per relay without its `auth`, named by its SHA-256, written, synced, renamed
and its directory synced before `queued`; a staged file is removed at open and
a file that does not match its name is left and not relayed. A slot is counted
for as long as its file may exist, across a crash too: a file named by a
commit whose directory sync then failed is removed again and never published
or answered `queued`, a published relay whose removal did not sync is not
published again in the run, and either keeps its slot until a later directory
sync succeeds; an unreadable file keeps its slot, and one gone when read frees
it. Each change to the outbox's files (a commit, that later sync with its
removals, a retirement) runs whole and one at a time, so none frees a slot or
removes a file another has since named or removed; one asked for after the
stop decision is refused at once. A supervised
runner publishes the relays oldest first on `lan/reply` at QoS 1, not
retained, each in an envelope newly signed from the shared signing clock with
`request_id` its `proposal_id`, and removes one only once the broker
acknowledges it (PUBACK); a failed publish is retried after 1 s doubling to
30 s, and a relay held at start is published again. The runtime's
deduplication on (`proposal_id`, `app_spki_b64`, `client_nonce`) makes a
republish harmless. The gateway's custody ends at PUBACK, which is never
runtime admission: a relay acknowledged while the runtime is away is held only
within the broker's bounded queue and the runtime's session expiry, and past
them it is lost and the proposal falls to its non-actuating safe default.
The surface's bounds are fixed in the release and
applied before the work they protect: connections at accept, before any
handshake (64 open, per source and in total), challenges per source, 256 live
sessions, a per-session request rate, a 4096-byte session body, an
8192-byte reply body, 32 replies kept per session, new relays per proposal (a
bucket of 4 gaining one every 5 s, 256 proposals held), 64 relays in the
outbox (beyond it `relay_unavailable`), four
readings traversals at once (429 before any export is asked), each within 12
s, four disclosure exchanges at once and a disclosure request bucket of 10
gaining 2 a second (each beyond them a bare 429, not queued and not
published), and held records (1024 sources, 4096 challenges, 1024 projections,
an upsert naming a new proposal beyond them dropped and counted as a volume
drop). Every response carries
`Cache-Control: no-store`. Answers follow lan-app-api/v1 *Status and refusal
body*: a refusal carries exactly `v` and `refusal` at its
reason's status, under exactly `Content-Type: application/json` and
`Cache-Control: no-store`; a rate or count bound is a bare 429, an unknown path
404, an unknown method 405, and a stop or a fault of the gateway's own a bare
503. A request the HTTP layer rejects for its framing before any endpoint
admits it (a malformed request line or header field, header fields over 8 KiB,
an unsupported protocol version, transfer coding or expectation) is answered
by that layer or closed, outside those rules; an oversize body, a bound, an
unknown path and an unknown method never are, and an interim 100 Continue
never replaces the final answer. Verified by `TestLanAppLoadRules`, `TestLanAppAbsentOrDisabledIsNotValidated`,
`TestLanAppPostureRulesComeFirst`, `TestLanAppRefusalNamesNoValue`,
`TestLoadIdentityRefusals`, `TestPKCS8Encodings`, `TestHTTPAnswerCorpus`,
`TestServedReadRefusalsMatchTheCorpus`, `TestSessionCorpus`,
`TestSessionPresentationUsesUpTheChallenge`, `TestSessionShape`,
`TestProposalSessionOverTLS`, `TestChallengeIsBoundToItsKey`,
`TestProposalSessionRefusalsOverTLS`, `TestUnknownPathsAndMethods`,
`TestNonCanonicalPathsAreBare404`, `TestWireBareIsZeroBytes`,
`TestChallengeBoundPerSource`, `TestConnectionsAreBoundedBeforeTheHandshake`,
`TestSessionsAreBoundedAndExpire`, `TestChallengeRecordsAreBounded`,
`TestSourceLimiterHoldsBoundedSources`, `TestStopDecisionRefusesRequests`,
`TestLanAppServesUnderTheRunAndStopsWithIt`,
`TestLanAppIdentityRefusalStopsTheStartBeforeTheBroker`,
`TestDisabledLanAppTouchesNothing`, `TestReadingsQueryCorpus`,
`TestReadingsQueryDecodesPercentOnly`, `TestHealthAnswerCorpus`,
`TestReadingsAnswerCorpus`, `TestReadsGateOrder`, `TestReadingsTraversal`,
`TestDeviceHealthStates`, `TestDeviceHealthRestoredCritical`,
`TestHeldProjectionCritical`,
`TestRemoteProjectionIsHeldOnlyWhenMarkedForTheDevice`,
`TestSensorHistoryPagesSendsTheExactWindow`,
`TestLanSiteHealthIsUnavailableWithTheRetainedStore` and
`TestLanAppAloneFetchesHealthOnHeartbeat`, `TestStopMidTraversalIsABare503`,
`TestAFailedHealthFetchForgetsTheProjection`,
`TestLanSiteHealthIsAnsweredWhileTheStoreIsOnlyUnwritten`,
`TestEveryProjectionCaseIsHeld`, `TestProjectionCorpusV5`,
`TestProposalResponseCorpus`,
`TestProposalsGateOrder`, `TestNewRequiresAProposalSourceAndAReplyRelay`,
`TestStopDuringDisclosureIsABare503`,
`TestStopDuringACandidateReadIsABare503`,
`TestStopDuringTheSiteHealthReadIsABare503`,
`TestPostureAnswer`, `TestStopDuringThePostureReadIsABare503`,
`TestLanPostureServesTheReceiversView`,
`TestProjectionsAreHeldOnlyWhenVerifiedAndCurrent`,
`TestHeldProjectionsAreBounded`, `TestDisclosureCorpus`,
`TestDisclosureRequestIsTheContractsShape`,
`TestDisclosureRefusesWhatItCannotAsk`, `TestDisclosureRateBound`,
`TestDisclosureResponseMustMatchEveryEchoedField`,
`TestALateOrUnrequestedResponseAddsNothing`,
`TestDisclosureEndsWithItsCaller`, `TestAMismatchedResponseRecordsNoReplayKey`,
`TestAResponseAfterTheBoundIsRefused`,
`TestSettleTakesADecisionHandedOverBeforeIt`,
`TestASecondResponseAfterTheDecisionIsTakenAddsNothing`,
`TestAnUnusableSigningClockIsAFault`, `TestLanProposalsEndToEnd`,
`TestReplyIsQueuedNeverApproved`, `TestReplyRetries`,
`TestReplyRefusalsInOrder`,
`TestReplyProposalBound`, `TestSessionReplyRecordsAreBounded`,
`TestReplyQueuedOnlyAfterTheCommit`, `TestRelayCarriesTheCorpusSizes`,
`TestRelayIsTheReplyAsReceived`, `TestUnsignedReplyKeepsTheBodysOwnEncoding`,
`TestUnsignedReplyRefusals`, `TestOutboxIsDurable`, `TestOutboxIsBounded`,
`TestOutboxStopWaitsForItsWrites`,
`TestRepliesAreRelayedAndRetiredAtTheBrokersAcknowledgement`,
`TestAFailedPublishIsRetriedInANewEnvelope`, `TestARestartRepublishes`,
`TestNoOutboxQueuesNothing`, `TestAFailedCommitIsUndoneOrCounted`,
`TestAFailedRetirementFreesItsSlot`, `TestAnUnsureRelayIsNotRecommitted`,
`TestAnUnsyncedRetirementStaysCountedUntilTheDiskSyncs`,
`TestAnOlderReconcileNeverFreesANewerRemoval`,
and `TestLanReplyOutboxIsPublishedAtStart`.

Pairing admission reads two things the gateway holds in memory only, in
`internal/lanpair`, and neither confers authority. **Qualified time** starts
unqualified at every start. It is qualified only by a lan-app-api/v1
`time-assertion/v1` document answering a fresh 16-byte nonce the gateway made
and sent once over the cloud hop. The answer must arrive within 10 s on the
monotonic clock and be judged before its signature (exact members and types,
`v` 1, the anchor's `signing_key_id`). It must verify under
`lan_app.time_assertion_key` alone and name the gateway's own site and
gateway. The estimate is `utc_ms` plus the monotonic time since receipt, and
names the assertion (its SHA-256) that qualified it. It lapses after 5 minutes
of monotonic age. Without the anchor or the hop it never qualifies. **The
revocation set** is the latest stored `site_binding` answer's, replaced
whole, and held in the pairing store, so it survives a restart
(lan-app-api/v2 *Revocation across restart*). An answer applies only once
written; one the store cannot write leaves every grant reading revoked until
one is, and an unchanged answer is not written again. While no complete set is
held, from the first start, from an answer with `revocations_complete`
`false`, and while the store has not been read, every grant reads revoked;
otherwise a customer's grant issued before its entry's `issued_before_ms`
does, compared on the backend's clock alone. A pairing also reads revoked from
each start until an answer is stored in that run, whatever answer survived the
restart. Verified by `TestTheCorpusTimeAssertionVerifies`,
`TestTimeAssertionRefusals`,
`TestTheClockQualifiesOnAnAnsweredChallenge`,
`TestTheClockRefusesWhatItCannotTrust`, `TestEachChallengeSendsAFreshNonce`,
`TestRevokedReadsTheHeldAnswer`, `TestTheAnswerAndRedemptionsSurviveARestart`,
`TestAnAnswerThatCannotBeWrittenRevokesEverything`,
`TestAnUnchangedAnswerIsNotRewritten`, `TestSiteBindingBodyIsTheCorpusBody`,
`TestSiteBindingIsSentAndItsRevocationsHandedOn`,
`TestANotStoredBindingHandsNothingOn`,
`TestRetryLaterIsJudgedWithoutAddedMembers` and
`TestTimeAssertionB64IsCanonical`.

**Pairing** (`POST /lan/v1/pair`) is admitted in lan-app-api/v1's fixed order,
the first failing step answering: the shape (exactly `grant_b64`, canonical
padded Base64 of the grant's bytes, and `code`, 12 uppercase Crockford Base32
characters), then the grant's own shape (its 16 members, each of its type and
form, `v` 1, a role of the closed vocabulary and a validity interval of at
most 10 minutes), all `malformed`; the grant's signature under
`lan_app.pairing_grant_key` alone, naming that anchor's `signing_key_id`
(`signature_invalid`, always without the anchor); the gateway's own
`gateway_id`, `site_id`, `lan_app.device_id` and certificate SPKI digest
(`binding_mismatch`); the client certificate's SPKI digest
(`wrong_application_key`); qualified time (`no_trusted_time`, 503) and
`not_before_ms - 30 s <= now <= expires_at_ms + 30 s` (`not_yet_valid`,
`expired`), judged before any record is read; then, under the pairing store's
lock, five wrong codes (`code_attempts_exhausted`), the code compared in
constant time (`code_mismatch`, its count written first), a redeemed grant
(`already_redeemed`) and the revocation set (`revoked`). Only then is the
redemption written, naming the time assertion that qualified the decision, in
the same write as the client key's redemption (lan-app-api/v2 *The key's
redemption*), and only after that write is a product session issued, keeping the grant's
customer, role and `issued_at_ms`. The revocation set is read again under the
sessions' lock as the session opens, and each stored `site_binding` answer
destroys every product session its set revokes (every one while the set is
incomplete) and no proposal session. A grant is redeemed only while a session
can follow: its session's slot is reserved, against the 256 live sessions,
before the redemption is written and given back if the write fails, so the
session bound never burns one. The
pairing store is `.ori-lan-pairing-v2` in `gateway.state_directory`, written
whole under the posture store's storage rules, each change before it applies,
read at the first use and again after a failed read. It holds one record per
grant, under the SHA-256 of its `grant_id`, of its wrong-code count, its
redemption and its `expires_at_ms`; one redemption per client key, under its
SPKI digest, of the grant's customer, role, `issued_at_ms` and the identities
it named; and the latest stored `site_binding` answer. A grant record is
dropped once qualified time passes its `expires_at_ms` by a day, and at most
1024 are held. A key's redemption has no expiry: a later pairing of the key
replaces it, a complete answer covering it ends it, none is ever dropped, and
at most 1024 are held: past them a pairing of a new key is a bare 429 at the
redemption's commit, after every earlier admission step, while a held key's
pairing is never refused by this bound. A
document missing a member, or with any member out of its form or bound, is
unreadable; an unreadable or unwritable store, or one stopped by the stop
decision, is a bare 503. Pairing attempts are bounded before the body
is read: 3 per source, regaining one every 5 s, and 10 across sources,
regaining one a second, each beyond them a bare 429; the body is at most 4096
bytes. A set stored before a later revocation is held until the next stored
answer, as lan-app-api/v1 states; the gateway sets no age on it. Verified by
`TestPairingCorpus`, `TestPairingRefusalsByOrder`, `TestPairingOverTLS`,
`TestRevocationDestroysProductSessions`,
`TestARevocationAppliedDuringPairingIsNotEscaped`,
`TestWrongCodesBurnTheGrantDurably`,
`TestRedemptionIsCommittedBeforeTheSession`,
`TestTheSessionSlotIsHeldThroughTheRedemptionCommit`,
`TestAReservedSlotIsCounted`, `TestARefusedPairingRedeemsNothing`,
`TestPairingAttemptsAreBoundedPerSource`, `TestTheStoreSurvivesARestart`,
`TestRecordsAreDroppedOnlyADayPastExpiry`, `TestTheStoreIsBounded`,
`TestAnUnavailableStoreChangesNothing`, `TestStopRefusesLaterWrites`,
`TestARedemptionCommitsWithItsGrant`, `TestRedemptionsAreBounded` and
`TestNoStoredAnswerRevokesEveryGrant`.

**Offline product session** (`POST /lan/v1/product-session`, lan-app-api/v2
*Offline product session*): a paired client key reopens a product session
after `GET /lan/v1/proposal-challenge`, with no product grant, backend contact
or trusted time. It is judged in the contract's seven steps, the first failing
answering: the proposal session's shape, key proof (signed under
`ori.lan.product-session.v1`; neither endpoint tries the other's domain),
binding, live and unused checks, the challenge used up as there; then the
key's redemption, which binds only while the site, gateway, device and gateway
SPKI digest are those its grant named (`unauthenticated`); then the held answer
(`revoked`: no complete answer held, a held set covering the redemption, or a
redemption a complete set ended, which no later answer or restart restores).
An unavailable store is a bare 503. The session opened is a v1 product session
with the redemption's customer, role and `issued_at_ms`. The store's lock is
held from the redemption's read until the session opens, as for pairing, so an
answer arriving meanwhile applies after it opens, and destroys it if it
revokes it; a restart destroys it, as every session. A redemption ends only
when a covering answer is written: one the store cannot write revokes every
grant until an answer is written, and the ending then rests on the backend
keeping the entry, as gateway-cloud-hop/v1 *Site binding* requires. Verified by `TestProductSessionCorpus`,
`TestAPairedKeyReopensAfterARestart`,
`TestAChallengeIsUsedOnceAcrossBothSessions`,
`TestAReopenedSessionFollowsRevocation`,
`TestARedemptionBindsOnlyItsGrantsIdentities`,
`TestAnswersRacingAReopeningEndIt`,
`TestNoRedemptionIsJudgedBeforeTheAnswer`,
`TestAHeldAnswerAdmitsNoPairingAfterARestart`,
`TestAnUnavailableStoreReopensNothing` and
`TestACoveredRedemptionStaysEnded`.

**App notices** (app-notice/v1, lan-app-api/v2 *App notices*, in
`internal/appnotice`): while `lan_app` is enabled, and only then, the gateway
subscribes at QoS 1 to `ori/{device_id}/runtime/app-notice` for each of
`gateway.device_ids`, a Payload Size family whose volume bound is the
contract's exactly (a bucket of 10 notices gaining one a second, a byte budget
of 10 maxima gaining one a second, GW-21). Notices are handled off the
client's ordered delivery, one device's one at a time in the order they
arrived, and judged in the contract's order: size and volume, the member rule,
the configured device, the envelope (the runtime-gateway secret, its
`device_id` the topic's, freshness and replay, under the `alert_id` as its
`request_id`), then the form (an `alert_id` out of its form unanswered, a `v`
other than 1 `unsupported_version`, anything else `malformed`), then the
store. The form takes in the notice's record, which `record_b64` carries in
canonical padded standard Base64: one JSON object written as its own
canonical bytes, holding gateway-cloud-hop/v2 *Verifying* checks 1 and 3, of
`kind` `app_notice`, its `device_id` the topic's and its body's `alert_id` the
notice's. The runtime signs the record; the gateway judges neither its key nor
its signature, holds no report key, and keeps the record's exact bytes. A
notice refused before its form is judged is not answered; every other
is answered on `.../app-notice/ack` at QoS 1, signed from the shared signing
clock under its `alert_id`. A notice is display text the runtime vouches for:
the gateway holds it and judges nothing else of it, and `accepted` never
counts as the alert delivered. The store is `app-notice-store` in
`gateway.state_directory`, one file per held notice, read whole at start under
the run's lock. A file holds the record's exact bytes, and beside them, never
inside them, the notice's `seq` and `received_at_ms`; the LAN read serves the
record body's members, and each file read back is judged again under the
record's form. A notice is answered `accepted` only once its file is written,
synced, renamed into place and its directory synced; a notice already held for
its device and `alert_id` is `accepted` and changes nothing. Each device holds
at most 500 (a release constant); a 501st evicts the device's served notice of
lowest `seq` by writing over its file in one rename, and is `store_full` when
none is served. `seq` is one above the device's highest held, so no counter is
kept and none is given twice. A commit whose directory sync fails after its
rename is refused `store_unavailable` and changes nothing: the slot's earlier
content is put back, or the file removed. While that undo is not known
durable the notice is not answered at all, so the runtime sees silence and
republishes; the next read of the store in the run finishes the undo before
it reads. An undo still pending at a stop or a crash is not finished, and the
notice can be held after the restart. The publication whose commit failed is
never answered `refused`. A republication handled while the undo is pending,
or after the stop decision, may be refused `store_unavailable`; only a
runtime that has recorded `unconfirmed` can receive it, and app-notice/v1 has
it not record a refusal of a republication. A later republication is answered
from what the store then holds.
While the store cannot be read or written every notice is
`store_unavailable`, the gateway's heartbeat and site health report
`degraded`, and the store is read again at the next notice or read; the
gateway still starts. After the stop decision the store gives no page and no
answer, an available store included, and a read whose stop is decided while
its page is read is a bare 503. A served mark is held in memory only, set
once a `GET /lan/v1/notices` answer holding the notice has been written whole
and flushed with 200 (a failed or short write, or a failed flush, serves
nothing), so a mark lost at a restart leaves its notice unserved and never
evictable. The
read takes a product session, exactly `device_id` and `after` (no sign or
leading zero, at most 2^53 − 1), checks `device_id` against
`gateway.device_ids` only after the session, answers at most 50 notices above
`after` in ascending `seq` with `highest_seq`, and is a bare 503 while the
store cannot be read, serving nothing. Site health carries `app_notices`, one
`state` per configured device (`unavailable`, `full` or `available`), only
while `lan_app` is enabled; only `unavailable` degrades. Site health reads that
state as the store's last write left it, never waiting on a write in
progress. Verified by `TestStateNeverWaitsOnAWrite`,
`TestTheStoreBoundsAreTheContracts`, `TestNoticeCases`,
`TestNoticeCasesAreJudgedOnTheTopicsDevice`, `TestStoreSequences`,
`TestCursorCases`, `TestASignedNoticeIsAcceptedAndAcknowledged`,
`TestARefusalBeforeTheEnvelopeIsTrustedIsNotAnswered`,
`TestAFormRefusalIsAnsweredRefused`, `TestAnAcceptedNoticeSurvivesARestart`,
`TestEachDeviceHasItsOwnBound`, `TestAnEvictionReplacesTheEvictedFile`,
`TestALostServedMarkLeavesTheNoticeUnserved`,
`TestServeMarksOnlyTheNoticeRead`, `TestAStoreThatCannotBeReadIsUnavailable`,
`TestAFailedCommitLeavesTheStoreUnavailableAndChangesNothing`,
`TestARefusedCommitsFileIsRemovedByTheNextRead`,
`TestARefusedEvictionPutsTheEvictedNoticeBack`, `TestNoSeqAboveTheBoundIsGiven`,
`TestARefusalIsWithheldWhileTheDiskStillFails`,
`TestAWithheldRefusalIsAnsweredTruthfullyAfterARestart`,
`TestARefusalNotYetUndoneIsNotAnswered`,
`TestOnlyWriteFileWrites`,
`TestNoticesQueryForms`, `TestNoticesPageInAscendingSeq`,
`TestARefusedNoticesReadServesNothing`, `TestStopDuringANoticesReadIsABare503`,
`TestANoticesAnswerServesOnlyAWholeFlushedWrite`,
`TestStopRefusesAnAvailableStore`, `TestAppNoticesMemberAndSeverity`,
`TestAnAppNoticeIsHeldAndAcknowledged`, `TestDisabledLanAppHoldsNoNotices` and
`TestAnUnreadableAppNoticeStoreDegradesTheGateway`.
