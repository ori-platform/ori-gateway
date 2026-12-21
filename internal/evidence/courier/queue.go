// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package courier

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/ori-platform/ori-gateway/internal/evidence/durable"
	"github.com/ori-platform/ori-gateway/internal/evidence/faults"
	"github.com/ori-platform/ori-gateway/internal/evidence/signingclock"
	"github.com/ori-platform/ori-gateway/internal/gatewaystate"
	"github.com/ori-platform/ori-gateway/internal/viewlock"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// ArtifactType is the closed set of device-signed artifacts the courier
// may carry outward. Authority artifacts travel in the opposite direction and
// never enter this queue.
type ArtifactType string

const (
	ArtifactDeliveryEnvelope   ArtifactType = "delivery_envelope"
	ArtifactAnchorRegistration ArtifactType = "anchor_registration"
	// ArtifactFirmwareAnchorRegistration is a firmware device's anchor
	// registration, carried by its managing runtime on the firmware device's
	// own topics (gateway-evidence-carriage/v2, Firmware devices).
	ArtifactFirmwareAnchorRegistration ArtifactType = "firmware_anchor_registration"
	ArtifactCheckpoint                 ArtifactType = "checkpoint"
	artifactDeliveryReceipt            ArtifactType = "delivery_receipt"
	artifactEpochConfirmation          ArtifactType = "epoch_confirmation"
	artifactCustodyAcknowledgement     ArtifactType = "custody_acknowledgement"
	artifactEvidenceDisposition        ArtifactType = "evidence_disposition"

	queueRecordVersion = 1
	queueFileSuffix    = ".json"
	queueMarkerName    = ".ori-evidence-queue-v1"
	queueMarkerBody    = "ori evidence durable queue v1\n"
	queueTempPrefix    = ".ori-evidence-queue-tmp-"
)

var (
	// ErrQueueFull is an explicit retriable refusal. Callers must not acknowledge
	// custody when Enqueue returns this error.
	ErrQueueFull = errors.New("evidence: durable queue is full")
	// ErrArtifactNotFound means a caller tried to remove an entry the queue does
	// not hold. Treating that as success would hide a retirement race.
	ErrArtifactNotFound = errors.New("evidence: queued artifact not found")
)

// QueueFullError reports which configured bound refused the artifact without
// exposing queue paths or any evidence-store identity.
type QueueFullError struct {
	Limit string
}

func (e *QueueFullError) Error() string {
	return fmt.Sprintf("%s (%s limit)", ErrQueueFull, e.Limit)
}

func (e *QueueFullError) Unwrap() error { return ErrQueueFull }

// QueuedArtifact is one byte-preserving durable queue entry.
//
// Payload is the exact wire artifact received from the runtime. It is never
// decoded and re-encoded by the queue or delivery worker.
type QueuedArtifact struct {
	ID           string
	Type         ArtifactType
	Payload      []byte
	EnqueuedAtMS int64
}

type queueRecord struct {
	V            int          `json:"v"`
	ID           string       `json:"id"`
	Type         ArtifactType `json:"artifact_type"`
	QueueSeq     int64        `json:"queue_seq"`
	EnqueuedAtMS int64        `json:"enqueued_at_ms"`
	Payload      []byte       `json:"payload"`
}

// QueueOptions configure the on-disk evidence queue.
type QueueOptions struct {
	Directory string
	MaxItems  int
	MaxBytes  int64
	// Devices, when set, is the configured device set: a device not named is
	// refused admission. Left empty, every device is admitted. The authority
	// return store refuses no device: there Devices names the devices whose
	// declared carriage VersionedDevices states, and any other device's is
	// its declaration when it was removed (return_carriage.go).
	Devices []string
	// ReserveDeviceShares reserves capacity per named device: each may hold at
	// most MaxItems/len(Devices) records and MaxBytes/len(Devices) bytes, so one
	// device exhausting its share cannot refuse another's admissions
	// (gateway-config/v2, once a device declares gateway-evidence-carriage/v1).
	// Unset, the queue is one gateway-wide share, as a site that declares
	// nothing has always had.
	ReserveDeviceShares bool
	// VersionedDevices are the devices that declare
	// gateway-evidence-carriage/v1, whose device_id is held to the
	// evidence-exchange/v2 routing domain. For every other device this queue
	// checks only that device_id is present. Configuration holds every
	// configured device to the domain while evidence is enabled, so that
	// check passes only a removed device's ID, or an ID refused next for
	// naming a device other than the queued one. On the authority
	// return store they are the configured devices whose lane carries an
	// evidence disposition.
	VersionedDevices []string
	// FirmwareDevices are the mapped firmware devices (gateway-config/v3
	// evidence.firmware_devices). Each is a configured device for admission
	// and lanes, never one of Devices. With ReserveDeviceShares its share is
	// the registration reserve alone, taken before the runtimes' equal shares
	// (RuntimeShare), so its evidence lane admits nothing.
	FirmwareDevices []string
	// Faults, when set, records store_unavailable under FaultSource while a
	// durable write, removal or directory sync fails, and clears it on the
	// next that succeeds.
	Faults      *faults.Recorder
	FaultSource string
	Now         func() time.Time
	// The stopped-custody bounds (gateway-config/v2): entries and encoded
	// bytes in stopped custody, in total and for one device identity. Zero is
	// the contract default: 10000 entries and 256 MiB in total, and each
	// per-device bound its total divided equally across Devices. Stopped
	// custody never counts toward MaxItems or MaxBytes.
	StoppedMaxItems       int
	StoppedMaxBytes       int64
	StoppedDeviceMaxItems int
	StoppedDeviceMaxBytes int64
}

// DurableQueue stores artifacts as independently atomic records. A committed
// entry is fsynced before Enqueue returns, which is the boundary after which a
// custody acknowledgement may be issued.
type DurableQueue struct {
	// mu publishes, at every unlock, the status snapshot site health reads
	// without it, so status never waits on a write a section holds mu
	// across.
	mu viewlock.Mutex[queueSnapshot]

	dir      string
	maxItems int
	maxBytes int64
	// reserved is whether capacity is reserved per configured device.
	reserved bool
	// firmware is the set of mapped firmware devices, each configured.
	firmware map[string]bool
	// versioned is the set of devices held to the v2 routing domain.
	versioned map[string]bool
	now       func() time.Time
	entries   map[string]queueRecord
	holds     map[string]HoldRecord
	backoffs  map[string]BackoffRecord
	// incidents is the incident archive, by file name; only the outbound
	// queue keeps one.
	incidents map[string]IncidentRecord
	sizes     map[string]int64
	order     []string
	// bytes and activeItems are the encoded bytes and entries charged to
	// active-delivery capacity: every entry not in stopped custody.
	bytes       int64
	activeItems int
	nextSeq     int64

	// Stopped custody (stopped.go): the durable stop records by file name,
	// the entries they cover, each entry's routing anchor_epoch_id, and what
	// stopped custody holds per lane, per device and in total.
	stops              map[string]StopRecord
	stopped            map[string]bool
	epochOf            map[string]string
	stoppedLane        map[LaneKey]int
	stoppedDeviceItems map[string]int
	stoppedDeviceBytes map[string]int64
	stoppedItems       int
	stoppedBytes       int64
	stoppedBounds      stoppedBounds

	// Per-lane delivery order and per-device reserved capacity. laneOf is
	// derived from each record's routing device_id and carriage artifact type;
	// nothing about it is stored separately, so a queue written before
	// delivery order was per device and lane needs no migration.
	laneOf      map[string]LaneKey
	laneItems   map[LaneKey]int
	laneBytes   map[LaneKey]int64
	deviceItems map[string]int
	deviceBytes map[string]int64
	configured  map[string]bool
	shareItems  int
	shareBytes  int64

	faults      *faults.Recorder
	faultSource string
	// renameFile and syncDirectory, when set, replace os.Rename and
	// durable.SyncDirectory in the atomic write; tests set them to fail.
	renameFile    func(oldpath, newpath string) error
	syncDirectory func(dir string) error

	unconfigured         map[string]bool
	unconfiguredOverflow bool

	// handoffs is each device's handoff generation (evidence-transport/v2):
	// it advances, under mu, at every handoff the queue decides, so a lane
	// that reads it with its head knows which handoffs its attempt answered.
	// It lives only in this process: a process start is itself a handoff,
	// which every lane's first attempt answers.
	handoffs map[string]uint64

	// returnStore is whether this is the authority return queue, whose
	// directory also holds the staged-digest ledger (stagedLedger) and each
	// device's carriage record (return_carriage.go).
	returnStore bool
	// carriage is the return store's carriage records, by file name: the
	// declaration each device was last configured under.
	carriage map[string]string
	// kept is the return store's entries a device's declared carriage cannot
	// carry: kept outside every lane, never published, retired or evicted,
	// and counted toward the store's capacity. It is derived at open from
	// each entry's type and its device's declaration, never stored.
	kept map[string]bool
}

// noteStore records the outcome of one durable-store operation: a failure
// raises the store's store_unavailable, and a success leaves it as it is.
// Only a successful probe of the store clears it (gateway-evidence-carriage/v1; see Probe).
func (q *DurableQueue) noteStore(err error) {
	if err != nil {
		q.faults.Note(faults.StoreUnavailable, q.faultSource, err)
	}
}

// OpenDurableQueue opens or creates a private queue and reconstructs its state.
// Corrupt, renamed, symlinked, or overly-permissive records fail startup rather
// than being skipped: silently skipping one would turn evidence loss into a
// healthy empty queue.
func OpenDurableQueue(opts QueueOptions) (*DurableQueue, error) {
	queue, err := openDurableQueue(opts, false)
	if err != nil {
		return nil, err
	}
	for _, id := range queue.order {
		if !validOutboundArtifactType(queue.entries[id].Type) {
			return nil, fmt.Errorf("evidence: outbound queue contains an authority artifact")
		}
	}
	return queue, nil
}

// openDurableQueue opens a queue. returnStore admits the staged-digest
// ledger files beside the records; only the authority return queue keeps one.
func openDurableQueue(opts QueueOptions, returnStore bool) (*DurableQueue, error) {
	dir := filepath.Clean(strings.TrimSpace(opts.Directory))
	if dir == "." || dir == "" {
		return nil, fmt.Errorf("evidence: queue directory must not be empty")
	}
	// One absolute path serves the open's climb and every later probe alike.
	dir, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("evidence: resolve queue directory: %w", err)
	}
	if opts.MaxItems <= 0 {
		return nil, fmt.Errorf("evidence: queue max items must be positive")
	}
	if opts.MaxBytes <= 0 {
		return nil, fmt.Errorf("evidence: queue max bytes must be positive")
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	if err := ensurePrivateQueueDirectory(dir); err != nil {
		return nil, err
	}

	q := &DurableQueue{
		dir:          dir,
		maxItems:     opts.MaxItems,
		maxBytes:     opts.MaxBytes,
		now:          now,
		entries:      make(map[string]queueRecord),
		holds:        make(map[string]HoldRecord),
		backoffs:     make(map[string]BackoffRecord),
		incidents:    make(map[string]IncidentRecord),
		sizes:        make(map[string]int64),
		nextSeq:      1,
		laneOf:       make(map[string]LaneKey),
		laneItems:    make(map[LaneKey]int),
		laneBytes:    make(map[LaneKey]int64),
		deviceItems:  make(map[string]int),
		deviceBytes:  make(map[string]int64),
		shareItems:   opts.MaxItems,
		shareBytes:   opts.MaxBytes,
		faults:       opts.Faults,
		faultSource:  opts.FaultSource,
		unconfigured: make(map[string]bool),
		returnStore:  returnStore,
		carriage:     make(map[string]string),
		kept:         make(map[string]bool),

		stops:              make(map[string]StopRecord),
		stopped:            make(map[string]bool),
		epochOf:            make(map[string]string),
		stoppedLane:        make(map[LaneKey]int),
		stoppedDeviceItems: make(map[string]int),
		stoppedDeviceBytes: make(map[string]int64),
		stoppedBounds:      newStoppedBounds(opts),
	}
	if len(opts.Devices) > 0 {
		q.configured = make(map[string]bool, len(opts.Devices)+len(opts.FirmwareDevices))
		for _, device := range opts.Devices {
			q.configured[device] = true
		}
	}
	q.firmware = make(map[string]bool, len(opts.FirmwareDevices))
	for _, device := range opts.FirmwareDevices {
		if q.configured == nil || q.configured[device] {
			return nil, fmt.Errorf("evidence: a firmware device needs configured runtimes and is never one of them")
		}
		q.firmware[device] = true
		q.configured[device] = true
	}
	q.versioned = make(map[string]bool, len(opts.VersionedDevices))
	for _, device := range opts.VersionedDevices {
		q.versioned[device] = true
	}
	if opts.ReserveDeviceShares {
		if len(q.configured) == 0 {
			return nil, fmt.Errorf("evidence: per-device queue shares require the configured devices")
		}
		q.reserved = true
		q.shareItems, q.shareBytes = RuntimeShare(opts.MaxItems, opts.MaxBytes, len(opts.Devices), len(q.firmware))
		if q.shareItems < MinDeviceShareItems || q.shareBytes < MinDeviceShareBytes {
			return nil, fmt.Errorf("evidence: per-device queue share (%d items, %d bytes over %d devices, less %d firmware registration reserves) cannot hold the registration reserve and one maximum-size evidence record",
				q.shareItems, q.shareBytes, len(opts.Devices), len(q.firmware))
		}
	}
	if returnStore {
		if err := q.loadCarriage(); err != nil {
			return nil, err
		}
	}
	if err := q.load(); err != nil {
		return nil, err
	}
	// The first view is the loaded queue's, so site health never reads an
	// empty queue for one a restart holds.
	q.mu.Init(q.snapshotLocked)
	// Probed immediately after opening; a failure is reported as the store's
	// store_unavailable, not as a failure to open.
	_ = q.Probe()
	return q, nil
}

// RoutingDeviceID reports whether device is a routable device_id for this
// queue: within the evidence-exchange/v2 routing domain for a device that
// declares gateway-evidence-carriage/v1, and present for any other.
// Configuration holds every configured device to the domain while evidence
// is enabled, so the second check passes only a removed device's ID, or an
// ID refused next for naming a device other than the queued one.
func (q *DurableQueue) RoutingDeviceID(device string) bool {
	if q != nil && q.versioned[device] {
		return validRoutingDeviceID(device)
	}
	return device != ""
}

// recordDevice is the device a record belongs to, from its routing fields.
func recordDevice(payload []byte) string {
	var routing struct {
		DeviceID string `json:"device_id"`
	}
	if err := decodeRouting(payload, &routing); err != nil {
		return ""
	}
	return routing.DeviceID
}

// Lane is one of a device's two delivery orders (evidence-transport/v2,
// refusal policy): its anchor registrations, and every other artifact it
// delivers.
type Lane string

const (
	LaneRegistration Lane = "registration"
	LaneEvidence     Lane = "evidence"
)

// LaneKey names one device's lane. Order, retry state and holds are kept per
// LaneKey; capacity is kept per device and shared by its two lanes.
type LaneKey struct {
	Device string
	Lane   Lane
}

// LaneOf is the lane an artifact of the given carriage type travels in. It is
// derived, never stored: an anchor registration of either type is in the
// registration lane, and every other artifact in the evidence lane
// (evidence-transport/v3, Delivery order).
func LaneOf(kind ArtifactType) Lane {
	if isRegistration(kind) {
		return LaneRegistration
	}
	return LaneEvidence
}

// isRegistration is the one test of whether a carriage type is an anchor
// registration: a runtime's or a firmware device's.
func isRegistration(kind ArtifactType) bool {
	return kind == ArtifactAnchorRegistration || kind == ArtifactFirmwareAnchorRegistration
}

func recordLane(record queueRecord) LaneKey {
	return LaneKey{Device: recordDevice(record.Payload), Lane: LaneOf(record.Type)}
}

// indexLocked counts a record toward stopped custody when a stop record
// covers it, and toward active-delivery capacity otherwise.
func (q *DurableQueue) indexLocked(record queueRecord, size int64) {
	key := recordLane(record)
	q.laneOf[record.ID] = key
	if !q.returnStore {
		q.epochOf[record.ID] = recordEpoch(record.Payload)
	}
	if q.coveredLocked(key.Device, q.epochOf[record.ID]) {
		q.indexStoppedLocked(record.ID, key, size)
		return
	}
	if q.returnStore && !q.carriesLocked(key.Device, record.Type) {
		// Kept outside every lane, and counted toward the store's capacity
		// as any entry is (gateway-evidence-carriage/v1).
		q.kept[record.ID] = true
	} else {
		q.laneItems[key]++
		q.laneBytes[key] += size
	}
	q.deviceItems[key.Device]++
	q.deviceBytes[key.Device] += size
	q.activeItems++
	q.bytes += size
}

// unindexLocked forgets a retired record. Only an active record is ever
// retired.
func (q *DurableQueue) unindexLocked(id string, size int64) {
	q.unindexActiveLocked(id, size)
	delete(q.laneOf, id)
	delete(q.epochOf, id)
}

// unindexActiveLocked releases an active record's capacity.
func (q *DurableQueue) unindexActiveLocked(id string, size int64) {
	key := q.laneOf[id]
	q.activeItems--
	q.bytes -= size
	q.laneItems[key]--
	q.laneBytes[key] -= size
	if q.laneItems[key] <= 0 {
		delete(q.laneItems, key)
		delete(q.laneBytes, key)
	}
	device := key.Device
	q.deviceItems[device]--
	q.deviceBytes[device] -= size
	if q.deviceItems[device] <= 0 {
		delete(q.deviceItems, device)
		delete(q.deviceBytes, device)
	}
}

// Enqueue durably admits the exact outbound artifact bytes. Re-enqueueing the
// same type and bytes is idempotent and returns the existing entry even when
// the queue is full; retrying a packet whose acknowledgement was lost must not
// consume the queue twice. A new entry, and a refusal queue_full, is a handoff
// for the artifact's device; a re-admission of bytes already queued is not.
func (q *DurableQueue) Enqueue(kind ArtifactType, payload []byte) (QueuedArtifact, error) {
	if q == nil {
		return QueuedArtifact{}, fmt.Errorf("evidence: nil durable queue")
	}
	queued, _, err := q.enqueueOutbound(kind, payload)
	return queued, err
}

// enqueueOutbound is Enqueue, also reporting whether the artifact is newly
// held rather than an entry already held for the same bytes, even when the
// write that holds it returns an error.
func (q *DurableQueue) enqueueOutbound(kind ArtifactType, payload []byte) (QueuedArtifact, bool, error) {
	if !validOutboundArtifactType(kind) {
		return QueuedArtifact{}, false, fmt.Errorf("evidence: unsupported outbound artifact type %q", kind)
	}
	return q.enqueueOrFind(kind, payload)
}

func (q *DurableQueue) enqueue(kind ArtifactType, payload []byte) (QueuedArtifact, error) {
	queued, _, err := q.enqueueOrFind(kind, payload)
	return queued, err
}

// enqueueOrFind queues payload, or returns the entry already held for the
// same bytes, and reports whether the entry is newly held: committed, or
// written and landed unsynced, which a reopen also reads. It advances the device's
// handoff generation, under the same lock as the admission commits, when the
// entry is new or the share refuses it queue_full. Only the outbound queue's
// generation is read; a return queue's is never a handoff.
func (q *DurableQueue) enqueueOrFind(kind ArtifactType, payload []byte) (QueuedArtifact, bool, error) {
	if !validQueueArtifactType(kind) {
		return QueuedArtifact{}, false, fmt.Errorf("evidence: unsupported queue artifact type %q", kind)
	}
	if len(payload) == 0 {
		return QueuedArtifact{}, false, fmt.Errorf("evidence: artifact payload must not be empty")
	}
	id := artifactID(kind, payload)

	q.mu.Lock()
	defer q.mu.Unlock()
	if existing, ok := q.entries[id]; ok {
		// An entry whose write landed but whose directory sync failed is held
		// before its directory entry is durable. Custody is acknowledged only
		// of bytes queued durably (GW-19), so no entry is answered while this
		// store holds store_unavailable, which only a probe that syncs the
		// directory clears.
		if q.faults.Holds(faults.StoreUnavailable, q.faultSource) {
			return QueuedArtifact{}, false, errStoreUnavailable
		}
		return recordArtifact(existing), false, nil
	}
	queued, err := q.insertLocked(kind, payload, id)
	// Newly held is a handoff, a write that landed unsynced included: a
	// retry finds the entry already held and is not one.
	_, held := q.entries[id]
	if held || errors.Is(err, ErrQueueFull) {
		q.handoffLocked(recordDevice(payload))
	}
	return queued, held, err
}

// handoffLocked advances device's handoff generation.
func (q *DurableQueue) handoffLocked(device string) {
	if q.handoffs == nil {
		q.handoffs = make(map[string]uint64)
	}
	q.handoffs[device]++
}

// HandoffGeneration is device's handoff generation: how many handoffs the
// queue has decided for it in this process.
func (q *DurableQueue) HandoffGeneration(device string) uint64 {
	if q == nil {
		return 0
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.handoffs[device]
}

func (q *DurableQueue) insertLocked(kind ArtifactType, payload []byte, id string) (QueuedArtifact, error) {
	device := recordDevice(payload)
	if !q.returnStore && q.configured != nil && !q.configured[device] {
		// Not queue_full: an unconfigured device holds no share to be full.
		return QueuedArtifact{}, faults.ErrUnconfiguredDevice
	}
	if !q.returnStore && q.coveredLocked(device, recordEpoch(payload)) {
		// A stop covers it: it enters stopped custody directly and never
		// becomes sendable, within the stopped-custody bounds alone.
		return q.insertStoppedLocked(kind, payload, id, device)
	}
	if q.activeItems >= q.maxItems {
		return QueuedArtifact{}, &QueueFullError{Limit: "item"}
	}
	key := LaneKey{Device: device, Lane: LaneOf(kind)}
	if err := q.laneShareRefusalLocked(key, 0); err != nil {
		return QueuedArtifact{}, err
	}

	record, encoded, err := q.newRecordLocked(kind, payload, id)
	if err != nil {
		return QueuedArtifact{}, err
	}
	if q.bytes+int64(len(encoded)) > q.maxBytes {
		return QueuedArtifact{}, &QueueFullError{Limit: "byte"}
	}
	if err := q.laneShareRefusalLocked(key, int64(len(encoded))); err != nil {
		return QueuedArtifact{}, err
	}
	if q.returnStore && kind == artifactEvidenceDisposition && q.configured != nil && !q.configured[device] {
		// A removed device's disposition is kept under the declaration it was
		// removed under; one with no record is gateway-api/v1, and recording
		// that, after every refusal and before the entry, lets its return
		// restage it.
		if err := q.recordRemovedCarriageLocked(device); err != nil {
			return QueuedArtifact{}, err
		}
	}
	err = q.writeRecord(record, encoded)
	if !landed(err) {
		return QueuedArtifact{}, err
	}
	q.commitLocked(record, int64(len(encoded)))
	if err != nil {
		return QueuedArtifact{}, err
	}
	return recordArtifact(record), nil
}

// newRecordLocked builds the queue record of a new entry and its encoding.
func (q *DurableQueue) newRecordLocked(kind ArtifactType, payload []byte, id string) (queueRecord, []byte, error) {
	enqueuedAtMS := q.now().UnixMilli()
	if enqueuedAtMS <= 0 {
		return queueRecord{}, nil, fmt.Errorf("evidence: queue clock must produce a positive timestamp")
	}
	record := queueRecord{
		V:            queueRecordVersion,
		ID:           id,
		Type:         kind,
		QueueSeq:     q.nextSeq,
		EnqueuedAtMS: enqueuedAtMS,
		Payload:      append([]byte(nil), payload...),
	}
	encoded, err := json.Marshal(record)
	if err != nil {
		return queueRecord{}, nil, fmt.Errorf("evidence: encode queue record: %w", err)
	}
	return record, encoded, nil
}

// commitLocked adds a record already durable on disk to the queue's state.
func (q *DurableQueue) commitLocked(record queueRecord, size int64) {
	q.entries[record.ID] = record
	q.sizes[record.ID] = size
	q.indexLocked(record, size)
	q.order = append(q.order, record.ID)
	q.sortOrder()
	q.nextSeq++
}

// insertStoppedLocked admits an artifact a stop covers into stopped custody,
// or refuses it ErrStoppedCustodyFull beyond a stopped-custody bound, evicting
// nothing. Its record is durable before it returns, so the caller may then
// stage its custody acknowledgement and acknowledge it.
func (q *DurableQueue) insertStoppedLocked(kind ArtifactType, payload []byte, id, device string) (QueuedArtifact, error) {
	record, encoded, err := q.newRecordLocked(kind, payload, id)
	if err != nil {
		return QueuedArtifact{}, err
	}
	if err := q.stoppedRefusalLocked(device, int64(len(encoded))); err != nil {
		return QueuedArtifact{}, err
	}
	err = q.writeRecord(record, encoded)
	if !landed(err) {
		return QueuedArtifact{}, err
	}
	q.commitLocked(record, int64(len(encoded)))
	if err != nil {
		return QueuedArtifact{}, err
	}
	return recordArtifact(record), nil
}

// laneShareRefusalLocked is the only place a lane's admission is refused for
// capacity (evidence-transport/v2). Capacity is reserved per device. With
// configured devices, every share reserves one anchor_registration slot and
// the maximum encoded registration record for registrations only: evidence
// admission may never take that reserve, so an evidence lane waiting on an
// unconfirmed epoch can never refuse the registration that would confirm it:
// the evidence lane holds at most the share less the reserve, and both lanes
// together at most the share. Without reserved shares the queue is one
// unreserved share. With size 0 it checks items; with a record's encoded size
// it checks bytes.
func (q *DurableQueue) laneShareRefusalLocked(key LaneKey, size int64) error {
	shareItems, shareBytes := q.shareItems, q.shareBytes
	reserved := q.reserved && key.Lane != LaneRegistration
	if q.reserved && q.firmware[key.Device] {
		// A firmware device's share is the registration reserve alone, which
		// evidence admission never takes: its evidence lane has no capacity,
		// and an entry for it is refused queue_full (gateway-config/v3, Its
		// share; evidence-transport/v2, Delivery order).
		shareItems, shareBytes = firmwareShareItems, firmwareShareBytes
	}
	if size == 0 {
		if q.deviceItems[key.Device] >= shareItems ||
			(reserved && q.laneItems[key] >= shareItems-1) {
			return &QueueFullError{Limit: "device item"}
		}
		return nil
	}
	if q.deviceBytes[key.Device]+size > shareBytes ||
		(reserved && q.laneBytes[key]+size > shareBytes-maxQueueRecordBytes) {
		return &QueueFullError{Limit: "device byte"}
	}
	return nil
}

// PeekLane returns the oldest queued artifact of one device's lane without
// retiring it. Delivery order is per device and lane: another device's
// records, and the device's other lane, never stand in front of it.
func (q *DurableQueue) PeekLane(key LaneKey) (QueuedArtifact, bool) {
	queued, _, ok := q.peekLaneAt(key)
	return queued, ok
}

// peekLaneAt is PeekLane together with the device's handoff generation, read
// under one lock: every handoff it counts came before the head was read.
func (q *DurableQueue) peekLaneAt(key LaneKey) (QueuedArtifact, uint64, bool) {
	if q == nil {
		return QueuedArtifact{}, 0, false
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	generation := q.handoffs[key.Device]
	for _, id := range q.order {
		if q.laneOf[id] == key && !q.stopped[id] {
			return recordArtifact(q.entries[id]), generation, true
		}
	}
	return QueuedArtifact{}, generation, false
}

// PeekDevice returns the oldest queued artifact of one device, in either lane.
func (q *DurableQueue) PeekDevice(device string) (QueuedArtifact, bool) {
	if q == nil {
		return QueuedArtifact{}, false
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	for _, id := range q.order {
		if q.laneOf[id].Device == device && !q.stopped[id] && !q.kept[id] {
			return recordArtifact(q.entries[id]), true
		}
	}
	return QueuedArtifact{}, false
}

// Lanes lists every lane with queued records, sorted by device then lane.
func (q *DurableQueue) Lanes() []LaneKey {
	if q == nil {
		return nil
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	out := make([]LaneKey, 0, len(q.laneItems))
	for key := range q.laneItems {
		out = append(out, key)
	}
	sortLaneKeys(out)
	return out
}

// LenLane is the number of records queued in one device's lane.
func (q *DurableQueue) LenLane(key LaneKey) int {
	if q == nil {
		return 0
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.laneItems[key]
}

func sortLaneKeys(keys []LaneKey) {
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].Device != keys[j].Device {
			return keys[i].Device < keys[j].Device
		}
		return keys[i].Lane < keys[j].Lane
	})
}

// Devices lists every device with queued records, in no particular order.
func (q *DurableQueue) Devices() []string {
	if q == nil {
		return nil
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	out := make([]string, 0, len(q.deviceItems))
	for device := range q.deviceItems {
		out = append(out, device)
	}
	sort.Strings(out)
	return out
}

// LenDevice is the number of records queued for one device.
func (q *DurableQueue) LenDevice(device string) int {
	if q == nil {
		return 0
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.deviceItems[device]
}

// Peek returns the oldest queued artifact of any device without retiring it.
func (q *DurableQueue) Peek() (QueuedArtifact, bool) {
	if q == nil {
		return QueuedArtifact{}, false
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	for _, id := range q.order {
		if !q.stopped[id] {
			return recordArtifact(q.entries[id]), true
		}
	}
	return QueuedArtifact{}, false
}

// Remove durably retires one artifact. It is called only after the independent
// evidence channel has affirmatively accepted the exact queued bytes, so the
// retirement of an anchor registration is a handoff for its device.
func (q *DurableQueue) Remove(id string) error {
	if q == nil {
		return fmt.Errorf("evidence: nil durable queue")
	}
	err := q.remove(id)
	if !errors.Is(err, ErrArtifactNotFound) {
		q.noteStore(err)
	}
	return err
}

func (q *DurableQueue) remove(id string) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.removeLocked(id, true)
}

// removeLocked durably removes one record and its sidecars and releases its
// capacity. A registration's removal is a handoff for its device only when
// handoff is set: a retirement, never an archive.
func (q *DurableQueue) removeLocked(id string, handoff bool) error {
	record, ok := q.entries[id]
	if !ok {
		return ErrArtifactNotFound
	}
	if q.stopped[id] {
		// A stopped entry is never retired or archived.
		return errEntryStopped
	}
	path := q.recordPath(id)
	encoded, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("evidence: encode queued artifact for retirement: %w", err)
	}
	if err := q.removeHoldLocked(id); err != nil {
		return err
	}
	if err := q.removeBackoffLocked(id); err != nil {
		return err
	}
	if err := os.Remove(path); err != nil {
		return fmt.Errorf("evidence: retire queued artifact: %w", err)
	}
	if err := durable.SyncDirectory(q.dir); err != nil {
		// The unlink reached the filesystem but its directory entry was not
		// confirmed durable. Restore the record before returning so this process
		// does not hold an in-memory entry whose retry can never remove a file that
		// is already gone. A restored record may cause an idempotent redelivery;
		// losing one would be worse.
		if restoreErr := q.writeRecord(record, encoded); restoreErr != nil {
			return fmt.Errorf("evidence: persist queue retirement: %v; restore failed: %w", err, restoreErr)
		}
		return fmt.Errorf("evidence: persist queue retirement: %w", err)
	}
	delete(q.entries, id)
	storedSize := q.sizes[id]
	delete(q.sizes, id)
	q.unindexLocked(id, storedSize)
	for i, queuedID := range q.order {
		if queuedID == id {
			q.order = append(q.order[:i], q.order[i+1:]...)
			break
		}
	}
	if handoff && isRegistration(record.Type) {
		q.handoffLocked(recordDevice(record.Payload))
	}
	return nil
}

// Len is the number of durably queued artifacts.
func (q *DurableQueue) Len() int {
	if q == nil {
		return 0
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.entries)
}

// StoredBytes is the number of encoded record bytes charged to the queue
// bound: every entry not in stopped custody.
func (q *DurableQueue) StoredBytes() int64 {
	if q == nil {
		return 0
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.bytes
}

func (q *DurableQueue) load() error {
	entries, err := os.ReadDir(q.dir)
	if err != nil {
		return fmt.Errorf("evidence: read durable queue: %w", err)
	}
	if err := q.loadStops(entries); err != nil {
		return err
	}
	seenQueueSeq := make(map[int64]struct{})
	var holdNames, backoffNames, incidentNames []string
	unconfiguredPresent := false
	for _, entry := range entries {
		name := entry.Name()
		if name == queueMarkerName || strings.HasPrefix(name, signingclock.FilePrefix) || name == probeFileName {
			continue
		}
		if name == unconfiguredFileName {
			unconfiguredPresent = true
			continue
		}
		if !q.returnStore && isIncidentFile(name) {
			incidentNames = append(incidentNames, name)
			continue
		}
		if !q.returnStore && strings.HasPrefix(name, stopFilePrefix) {
			// Read by loadStops.
			continue
		}
		if q.returnStore && strings.HasPrefix(name, stagedLedgerPrefix) {
			// Read and checked by the return sink's ledger.
			continue
		}
		if q.returnStore && strings.HasPrefix(name, carriageRecordPrefix) {
			// Read and checked by loadCarriage.
			continue
		}
		if strings.HasPrefix(name, holdFilePrefix) {
			holdNames = append(holdNames, name)
			continue
		}
		if strings.HasPrefix(name, backoffFilePrefix) {
			backoffNames = append(backoffNames, name)
			continue
		}
		if strings.HasPrefix(name, queueTempPrefix) {
			// A temp file was never committed by rename. Removing it cannot lose
			// an acknowledged artifact because Enqueue had not returned yet.
			if err := os.Remove(filepath.Join(q.dir, name)); err != nil {
				return fmt.Errorf("evidence: remove incomplete queue write: %w", err)
			}
			continue
		}
		if entry.IsDir() || !strings.HasSuffix(name, queueFileSuffix) {
			return fmt.Errorf("evidence: unexpected entry in durable queue")
		}
		info, err := entry.Info()
		if err != nil {
			return fmt.Errorf("evidence: inspect queue record: %w", err)
		}
		if info.Mode()&fs.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return fmt.Errorf("evidence: queue record must be a regular file")
		}
		if info.Mode().Perm()&0o077 != 0 {
			return fmt.Errorf("evidence: queue record permissions are not private")
		}
		raw, err := os.ReadFile(filepath.Join(q.dir, name))
		if err != nil {
			return fmt.Errorf("evidence: read queue record: %w", err)
		}
		var record queueRecord
		if err := json.Unmarshal(raw, &record); err != nil {
			return fmt.Errorf("evidence: corrupt queue record: %w", err)
		}
		if record.V != queueRecordVersion || record.QueueSeq <= 0 || record.EnqueuedAtMS <= 0 || !validQueueArtifactType(record.Type) || len(record.Payload) == 0 {
			return fmt.Errorf("evidence: invalid queue record")
		}
		if record.ID != artifactID(record.Type, record.Payload) {
			return fmt.Errorf("evidence: queue record identity does not match its bytes")
		}
		if name != record.ID+queueFileSuffix {
			return fmt.Errorf("evidence: queue record filename does not match its identity")
		}
		if _, exists := q.entries[record.ID]; exists {
			return fmt.Errorf("evidence: duplicate queue record")
		}
		if _, exists := seenQueueSeq[record.QueueSeq]; exists {
			return fmt.Errorf("evidence: duplicate durable queue sequence")
		}
		seenQueueSeq[record.QueueSeq] = struct{}{}
		q.entries[record.ID] = record
		q.sizes[record.ID] = int64(len(raw))
		q.indexLocked(record, int64(len(raw)))
		q.order = append(q.order, record.ID)
		if record.QueueSeq >= q.nextSeq {
			q.nextSeq = record.QueueSeq + 1
		}
	}
	q.sortOrder()
	// Stopped custody is bounded apart: a queue whose retained stopped
	// custody is above a stopped-custody bound still opens, reports it, and
	// refuses additional stopped custody (gateway-evidence-carriage/v1).
	if q.activeItems > q.maxItems || q.bytes > q.maxBytes {
		return fmt.Errorf("evidence: existing durable queue exceeds configured bounds")
	}
	// Per-device shares gate new admissions only. A queue written while
	// capacity was gateway-wide may hold more for one device than its share;
	// it opens, delivers, and refuses that device's admissions until it drains
	// below its share, rather than refusing to start.
	if err := q.loadHolds(holdNames); err != nil {
		return err
	}
	if err := q.loadIncidents(incidentNames); err != nil {
		return err
	}
	if err := q.loadBackoffs(backoffNames); err != nil {
		return err
	}
	return q.loadUnconfigured(unconfiguredPresent)
}

func (q *DurableQueue) writeRecord(record queueRecord, encoded []byte) error {
	return q.writeFileAtomic(record.ID+queueFileSuffix, encoded)
}

// errStoreUnavailable refuses an entry already held while the store holds
// store_unavailable.
var errStoreUnavailable = errors.New("evidence: the queue holds store_unavailable")

// landed reports whether an atomic write's file is in place: it succeeded,
// or its rename landed and only the directory sync failed. A record kept in
// memory follows a landed write, since a reopen reads the file in place; the
// write's error is still returned.
func landed(err error) bool { return err == nil || errors.Is(err, errRenamedUnsynced) }

// writeFileAtomic commits one private file into the queue directory: temp
// file, fsync, rename, directory fsync.
func (q *DurableQueue) writeFileAtomic(name string, encoded []byte) error {
	err := q.writeFileAtomicRaw(name, encoded)
	q.noteStore(err)
	return err
}

func (q *DurableQueue) writeFileAtomicRaw(name string, encoded []byte) error {
	syncDirectory := durable.SyncDirectory
	if q.syncDirectory != nil {
		syncDirectory = q.syncDirectory
	}
	return durable.WriteFile(q.dir, queueTempPrefix, filepath.Join(q.dir, name), encoded, durable.Labels{
		Stage: "evidence: create queue record", Protect: "evidence: protect queue record",
		Write: "evidence: write queue record", Sync: "evidence: sync queue record",
		Close: "evidence: close queue record", Commit: "evidence: commit queue record",
		// The file is in place, and its directory entry may not survive a
		// crash.
		SyncDirectory: "evidence: persist queue commit",
	}, durable.Hooks{Rename: q.renameFile, SyncDirectory: func(dir string) error {
		if err := syncDirectory(dir); err != nil {
			return errors.Join(errRenamedUnsynced, err)
		}
		return nil
	}})
}

func (q *DurableQueue) sortOrder() {
	sort.Slice(q.order, func(i, j int) bool {
		a, b := q.entries[q.order[i]], q.entries[q.order[j]]
		if a.QueueSeq == b.QueueSeq {
			return a.ID < b.ID
		}
		return a.QueueSeq < b.QueueSeq
	})
}

func (q *DurableQueue) recordPath(id string) string {
	return filepath.Join(q.dir, id+queueFileSuffix)
}

func ensurePrivateQueueDirectory(dir string) error {
	info, err := os.Lstat(dir)
	switch {
	case errors.Is(err, os.ErrNotExist):
		if err := createQueueDirectory(dir); err != nil {
			return err
		}
		info, err = os.Lstat(dir)
	case err != nil:
		return fmt.Errorf("evidence: inspect queue directory: %w", err)
	}
	if err != nil {
		return fmt.Errorf("evidence: inspect queue directory: %w", err)
	}
	if info.Mode()&fs.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("evidence: queue path must be a directory, not a symlink or file")
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("evidence: queue directory must not be accessible by group or other users")
	}
	// Held as the gateway state directory is, before the marker is read or
	// written. A directory created here was already refused under another
	// owner before its marker was written, and left nothing at dir.
	if !queueOwnedByGateway(info) {
		return fmt.Errorf("evidence: queue directory must be owned by the user the gateway runs as")
	}
	if err := ensureQueueMarker(dir); err != nil {
		return err
	}
	// The path to the queue directory, the levels MkdirAll made included, is
	// synced on every open by the climb the gateway state directory takes, so
	// an entry answered with custody never sits in a directory whose own
	// entry a power loss could drop. A failed sync fails the open. It runs
	// after the marker, so a directory created by an open that then fails is
	// still the queue's, and the next open climbs again.
	if err := syncQueueAncestors(dir, "evidence queue directory"); err != nil {
		return fmt.Errorf("evidence: %w", err)
	}
	return nil
}

// queueOwnedByGateway is gatewaystate.OwnedByGateway; a test replaces it.
var queueOwnedByGateway = gatewaystate.OwnedByGateway

// chmodQueueStage is os.Chmod; a test replaces it to stand for a file
// system that forces a mode.
var chmodQueueStage = os.Chmod

// syncQueueAncestors is gatewaystate.SyncAncestors; a test replaces it.
var syncQueueAncestors = gatewaystate.SyncAncestors

// createQueueDirectory creates dir with its ownership marker in place from
// the moment dir exists: the directory is built under a staged name beside
// it, refused before its marker if a file system reports it under another
// owner, given its marker, and renamed into place. A power loss at any step
// leaves either no directory at dir or a marked one, never an unmarked one
// the next start must refuse; the staged directory it may leave beside dir is
// removed by the next start that creates dir.
func createQueueDirectory(dir string) error {
	parent := filepath.Dir(dir)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return fmt.Errorf("evidence: create queue parent directory: %w", err)
	}
	removeStagedQueueDirectories(dir)
	stage, err := os.MkdirTemp(parent, queueStagePrefix(dir)+"*")
	if err != nil {
		return fmt.Errorf("evidence: create queue directory: %w", err)
	}
	renamed := false
	defer func() {
		// This open made stage, whatever owner a file system reports for it.
		if !renamed {
			removeStagedQueueDirectory(stage, false)
		}
	}()
	if err := chmodQueueStage(stage, 0o700); err != nil {
		return fmt.Errorf("evidence: protect queue directory: %w", err)
	}
	info, err := os.Lstat(stage)
	if err != nil {
		return fmt.Errorf("evidence: inspect queue directory: %w", err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("evidence: queue directory must not be accessible by group or other users")
	}
	if !queueOwnedByGateway(info) {
		return fmt.Errorf("evidence: queue directory must be owned by the user the gateway runs as")
	}
	if err := writeQueueMarker(stage); err != nil {
		return fmt.Errorf("evidence: write queue ownership marker: %w", err)
	}
	if queueStageCommitHook != nil {
		if err := queueStageCommitHook(); err != nil {
			return err
		}
	}
	// A rename can replace only an empty directory made at dir since
	// ensurePrivateQueueDirectory's Lstat of dir, which holds nothing and no
	// marker; one holding anything fails the rename and is checked as any
	// existing directory is.
	if err := os.Rename(stage, dir); err != nil {
		// Another open made dir first: its own checks follow.
		if _, statErr := os.Lstat(dir); statErr == nil {
			return nil
		}
		return fmt.Errorf("evidence: create queue directory: %w", err)
	}
	renamed = true
	if err := durable.SyncDirectory(parent); err != nil {
		return fmt.Errorf("evidence: persist queue directory: %w", err)
	}
	return nil
}

// queueStagePrefix names the staged directories a creation of dir builds
// beside it: a fixed prefix and a digest of dir's base name, so the name has
// one length whatever dir is called and holds no pattern character, and the
// staged directories of different queues in one parent never match.
func queueStagePrefix(dir string) string {
	sum := sha256.Sum256([]byte(filepath.Base(dir)))
	return ".ori-staged-queue-" + hex.EncodeToString(sum[:8]) + "-"
}

// removeStagedQueueDirectories removes the staged directories an interrupted
// creation of dir left beside it.
func removeStagedQueueDirectories(dir string) {
	parent := filepath.Dir(dir)
	entries, err := os.ReadDir(parent)
	if err != nil {
		return
	}
	prefix := queueStagePrefix(dir)
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), prefix) {
			removeStagedQueueDirectory(filepath.Join(parent, entry.Name()), true)
		}
	}
}

// removeStagedQueueDirectory removes one staged queue directory, and only
// while it holds nothing but the marker and staged marker files, each a
// regular file: nothing a queue could have answered custody for. One found
// beside the queue path is removed only when owned by the gateway's user.
func removeStagedQueueDirectory(stage string, checkOwner bool) {
	info, err := os.Lstat(stage)
	if err != nil || info.Mode()&fs.ModeSymlink != 0 || !info.IsDir() || (checkOwner && !queueOwnedByGateway(info)) {
		return
	}
	entries, err := os.ReadDir(stage)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if !entry.Type().IsRegular() || (entry.Name() != queueMarkerName && !queueMarkerStaged(entry.Name())) {
			return
		}
	}
	for _, entry := range entries {
		_ = os.Remove(filepath.Join(stage, entry.Name()))
	}
	_ = os.Remove(stage)
}

// queueStageCommitHook, when a test sets it, runs before a staged queue
// directory is renamed into place; an error stands for a creation
// interrupted there.
var queueStageCommitHook func() error

// ensureQueueMarker reads the directory's ownership marker. An unmarked
// directory is never adopted, and a marker that is not exactly its body is
// refused.
func ensureQueueMarker(dir string) error {
	path := filepath.Join(dir, queueMarkerName)
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("evidence: existing queue directory has no ownership marker")
	}
	if err != nil || info.Mode()&fs.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("evidence: invalid queue ownership marker")
	}
	body, err := readQueueMarker(path)
	if err != nil || body != queueMarkerBody {
		return fmt.Errorf("evidence: queue ownership marker does not match")
	}
	return nil
}

// readQueueMarker reads at most one byte more than the marker body, from a
// path its caller has seen as a private regular file.
func readQueueMarker(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	body, err := io.ReadAll(io.LimitReader(f, int64(len(queueMarkerBody)+1)))
	return string(body), err
}

// queueMarkerStaged reports whether name is a staged marker file, as
// writeQueueMarker leaves in a staged queue directory when it is interrupted
// before its rename.
func queueMarkerStaged(name string) bool {
	return strings.HasPrefix(name, queueMarkerName+".") && len(name) > len(queueMarkerName)+1
}

// writeQueueMarker writes the marker through a staged file in dir and a
// rename, and makes the rename durable before it returns.
func writeQueueMarker(dir string) error {
	return durable.WriteFile(dir, queueMarkerName+".*", filepath.Join(dir, queueMarkerName), []byte(queueMarkerBody), durable.Labels{
		Stage: "stage", Protect: "protect", Write: "write", Sync: "sync", Close: "close",
		Commit: "commit", SyncDirectory: "sync directory",
	}, durable.Hooks{})
}

func validOutboundArtifactType(kind ArtifactType) bool {
	switch kind {
	case ArtifactDeliveryEnvelope, ArtifactAnchorRegistration, ArtifactFirmwareAnchorRegistration, ArtifactCheckpoint:
		return true
	default:
		return false
	}
}

func validQueueArtifactType(kind ArtifactType) bool {
	return validOutboundArtifactType(kind) || kind == artifactDeliveryReceipt || kind == artifactEpochConfirmation ||
		kind == artifactCustodyAcknowledgement || kind == artifactEvidenceDisposition
}

func artifactID(kind ArtifactType, payload []byte) string {
	h := sha256.New()
	_, _ = h.Write([]byte(kind))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(payload)
	return hex.EncodeToString(h.Sum(nil))
}

func recordArtifact(record queueRecord) QueuedArtifact {
	return QueuedArtifact{
		ID:           record.ID,
		Type:         record.Type,
		Payload:      append([]byte(nil), record.Payload...),
		EnqueuedAtMS: record.EnqueuedAtMS,
	}
}
