// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package cloudhop

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	canonicaljson "github.com/ori-platform/ori-canonicaljson"
	"github.com/ori-platform/ori-gateway/internal/logpace"
	"github.com/ori-platform/ori-gateway/internal/transportsec"
)

// The gateway's bounds, gateway-cloud-hop/v1 *Bounds*.
const (
	// MaxRequests is the most requests in flight at once, over every kind;
	// each kind sends at most one at a time.
	MaxRequests = 2
	// Deadline bounds one exchange, response body included.
	Deadline = 60 * time.Second
	// SiteHealthInterval is the shortest time between site_health sends.
	SiteHealthInterval = 60 * time.Second
	// TierCInterval is the shortest time between tier_c_decisions sends for
	// one device.
	TierCInterval = 900 * time.Second
	// BindingInterval is site_binding's own schedule.
	BindingInterval = 60 * time.Second
	// TimeAssertionInterval is the shortest time between time_assertion
	// sends.
	TimeAssertionInterval = 10 * time.Second
	// NodeStateInterval is the shortest time between node_state sends for
	// one device.
	NodeStateInterval = 10 * time.Second
	// backoffFloor is the first back-off; each later one doubles, up to
	// backoffCeiling.
	backoffFloor   = time.Second
	backoffCeiling = 3600 * time.Second
)

// TierCSource reads the tier_c_decision_log export for device from sinceMS,
// newest first, handing each export page's items to visit as admitted under
// gateway-api/v2, numbers as json.Number, until the export ends or visit
// returns false. restarted reports that the export began again from its first
// page, so items visited before are visited again.
type TierCSource func(ctx context.Context, device string, sinceMS int64, visit func(items []map[string]any, restarted bool) bool) error

// Options configure a Sender. A kind whose source is nil, or whose switch is
// false, is never sent.
type Options struct {
	// Endpoint is the cloud receiver's HTTPS origin: scheme https, a host and an
	// optional port, with no path, userinfo, query or fragment.
	Endpoint string
	// ClientID is the gateway's hop client identifier.
	ClientID string
	// Secret is the gateway_cloud_sync secret, used as its exact bytes.
	Secret string
	// SiteHealth builds the current site-health projection's bytes.
	SiteHealth func() ([]byte, error)
	// WeeklyReport enables the weekly_report kind; reports arrive through
	// SubmitWeeklyReport.
	WeeklyReport bool
	// TierC reads a device's rows, for each of Devices.
	TierC   TierCSource
	Devices []string
	// NodeState enables the node_state kind; records arrive through
	// SubmitNodeState.
	NodeState bool
	// Binding, set only while lan_app is enabled, enables site_binding and
	// time_assertion.
	Binding *Binding
	// HTTPClient replaces the gateway.cloud_hop client; tests only.
	HTTPClient *http.Client
	// Now is the wall clock for sent-at, the window and the schedule; nil is
	// time.Now.
	Now    func() time.Time
	Logger *slog.Logger
}

// Binding is lan_app's identity, which site_binding reports, and where its
// stored answers go.
type Binding struct {
	// GatewayID, GatewaySPKISHA256 and DeviceID are lan_app.gateway_id, the
	// sha256: digest of lan_app.certificate_file's SubjectPublicKeyInfo and
	// lan_app.device_id.
	GatewayID         string
	GatewaySPKISHA256 string
	DeviceID          string
	// OnRevocations receives each stored answer's revocations, the site's
	// whole set, in the answer's order.
	OnRevocations func(revocations []Revocation, complete bool)
}

// ErrNoTimeAssertion is a time assertion not answered, or not sent: another
// is in flight, or the schedule, back-off or an honoured Retry-After does not
// yet allow one.
var ErrNoTimeAssertion = errors.New("cloudhop: no time assertion")

// ErrConfig refuses settings the contract does not admit. It names no value.
var ErrConfig = errors.New("cloudhop: settings refused")

// Sender sends each enabled kind on its own schedule, latest-wins, keeping
// nothing beyond the next send of each kind, in memory.
type Sender struct {
	origin   string
	clientID string
	keyID    string
	secret   string
	client   *http.Client
	now      func() time.Time
	logger   *slog.Logger
	// stored writes one paced line per kind and outcome stored.
	stored   *logpace.Pacer
	deadline time.Duration

	siteHealth func() ([]byte, error)
	weekly     bool
	tierC      TierCSource
	devices    []string

	slots chan struct{}

	mu sync.Mutex
	// report is the weekly report waiting to be stored, and reportGen its
	// generation, so a stored answer for a replaced report clears nothing.
	report    []byte
	reportGen uint64
	reportSig chan struct{}

	// nodeState holds each device's latest accepted node-state record not
	// yet stored, and nodeGen its generation, so a stored answer for a
	// replaced record clears nothing.
	nodeStateOn bool
	nodeState   map[string]nodeStateItem
	nodeGen     uint64
	nodeSig     chan struct{}

	binding     []byte
	onRevoked   func([]Revocation, bool)
	timeMu      sync.Mutex
	timeNext    time.Time
	timeBackoff retry
}

// NewSender checks the settings and builds the hop's client, which follows no
// redirect. It does no network work.
func NewSender(opts Options) (*Sender, error) {
	origin, err := Origin(opts.Endpoint)
	if err != nil {
		return nil, err
	}
	if !ValidClientID(opts.ClientID) {
		return nil, fmt.Errorf("%w: the client identifier is not in the X-Ori-Hop-Client form", ErrConfig)
	}
	if opts.Secret == "" {
		return nil, fmt.Errorf("%w: the secret is empty", ErrConfig)
	}
	keyID, err := KeyID(opts.Secret)
	if err != nil {
		return nil, err
	}
	client := opts.HTTPClient
	if client == nil {
		// gateway.cloud_hop, under the release's transport policy, over
		// HTTP/1.1 alone (gateway-cloud-hop/v1 *Endpoint*).
		client = transportsec.NewHTTP1Client(Deadline, nil)
	}
	clientCopy := *client
	clientCopy.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	s := &Sender{
		origin: origin, clientID: opts.ClientID, keyID: keyID, secret: opts.Secret,
		client: &clientCopy, now: now, logger: logger, deadline: Deadline,
		stored:     logpace.New(logger, "cloud hop log lines dropped behind a logger that blocked"),
		siteHealth: opts.SiteHealth, weekly: opts.WeeklyReport,
		slots: make(chan struct{}, MaxRequests), reportSig: make(chan struct{}, 1),
		nodeStateOn: opts.NodeState, nodeState: map[string]nodeStateItem{}, nodeSig: make(chan struct{}, 1),
	}
	if b := opts.Binding; b != nil {
		body, err := canonicaljson.Marshal(map[string]any{
			"v": json.Number("1"), "gateway_id": b.GatewayID, "gateway_spki_sha256": b.GatewaySPKISHA256, "device_id": b.DeviceID,
		})
		if err != nil || b.OnRevocations == nil {
			return nil, fmt.Errorf("%w: the site binding cannot be built", ErrConfig)
		}
		s.binding, s.onRevoked = body, b.OnRevocations
	}
	if opts.TierC != nil && len(opts.Devices) > 0 {
		s.tierC = opts.TierC
		s.devices = append([]string(nil), opts.Devices...)
	}
	return s, nil
}

// Origin checks endpoint is an HTTPS origin, gateway-cloud-hop/v1
// *Configuration*, and returns it.
func Origin(endpoint string) (string, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Hostname() == "" || u.User != nil ||
		u.Path != "" || u.RawPath != "" || u.Opaque != "" || u.RawQuery != "" || u.ForceQuery ||
		u.Fragment != "" || strings.Contains(endpoint, "#") {
		return "", fmt.Errorf("%w: the endpoint must be an HTTPS origin, with no path, userinfo, query or fragment", ErrConfig)
	}
	return "https://" + u.Host, nil
}

// Run sends until ctx ends, then waits for the requests in flight, which ctx
// cancels. It returns only when ctx ends, also when no kind it sends is
// active (weekly_report with reporting disabled): an inert hop is never a
// stopped one.
func (s *Sender) Run(ctx context.Context) error {
	var wg sync.WaitGroup
	start := func(loop func(context.Context)) {
		wg.Go(func() { loop(ctx) })
	}
	if s.siteHealth != nil {
		start(s.runSiteHealth)
	}
	if s.weekly {
		start(s.runWeeklyReport)
	}
	if s.tierC != nil {
		start(s.runTierC)
	}
	if s.binding != nil {
		start(s.runBinding)
	}
	if s.nodeStateOn {
		start(s.runNodeState)
	}
	<-ctx.Done()
	wg.Wait()
	return nil
}

// SubmitWeeklyReport makes payload the report to send, replacing any not yet
// stored. A report over the body bound is not sent, and still replaces the
// one before it.
func (s *Sender) SubmitWeeklyReport(payload []byte) {
	if s == nil || !s.weekly {
		return
	}
	s.mu.Lock()
	s.reportGen++
	if len(payload) > MaxBodyBytes {
		s.report = nil
		s.mu.Unlock()
		s.logger.Warn("cloud hop: the weekly report is over the body bound and is not sent", "kind", string(KindWeeklyReport))
		return
	}
	s.report = append([]byte(nil), payload...)
	s.mu.Unlock()
	select {
	case s.reportSig <- struct{}{}:
	default:
	}
}

type nodeStateItem struct {
	record []byte
	gen    uint64
}

// SubmitNodeState makes record, a node-state/v1 record the gateway accepted
// for device, that device's record to send, replacing any not yet stored. It
// never blocks. A record over the body bound is not sent, and still replaces
// the one before it.
func (s *Sender) SubmitNodeState(device string, record []byte) {
	if s == nil || !s.nodeStateOn {
		return
	}
	s.mu.Lock()
	s.nodeGen++
	if len(record) > MaxBodyBytes {
		delete(s.nodeState, device)
		s.mu.Unlock()
		s.logger.Warn("cloud hop: a node-state record is over the body bound and is not sent", "kind", string(KindNodeState))
		return
	}
	s.nodeState[device] = nodeStateItem{record: append([]byte(nil), record...), gen: s.nodeGen}
	s.mu.Unlock()
	select {
	case s.nodeSig <- struct{}{}:
	default:
	}
}

// runNodeState sends each device's latest record, one request at a time,
// for a device at most once every NodeStateInterval, with a back-off of the
// device's own. A stored record leaves the pending set unless a newer one
// replaced it meanwhile.
func (s *Sender) runNodeState(ctx context.Context) {
	retries := map[string]*retry{}
	next := map[string]time.Time{}
	for ctx.Err() == nil {
		now := s.now()
		var (
			device string
			item   nodeStateItem
			due    bool
			wake   time.Duration = -1
		)
		s.mu.Lock()
		for d, it := range s.nodeState {
			at := next[d]
			if at.After(now) {
				if w := at.Sub(now); wake < 0 || w < wake {
					wake = w
				}
				continue
			}
			// Any due device may go: one just sent is not due again for
			// NodeStateInterval, so none waits behind another for longer.
			if !due {
				device, item, due = d, it, true
			}
		}
		s.mu.Unlock()
		if !due {
			var (
				t     *time.Timer
				timer <-chan time.Time
			)
			if wake >= 0 {
				t = time.NewTimer(wake)
				timer = t.C
			}
			select {
			case <-ctx.Done():
			case <-s.nodeSig:
			case <-timer:
			}
			if t != nil {
				t.Stop()
			}
			continue
		}
		r := retries[device]
		if r == nil {
			r = &retry{}
			retries[device] = r
		}
		v, sent := s.send(ctx, KindNodeState, item.record)
		if sent && v.Stored {
			s.mu.Lock()
			if s.nodeState[device].gen == item.gen {
				delete(s.nodeState, device)
			}
			s.mu.Unlock()
		}
		next[device] = s.now().Add(r.after(v, sent, NodeStateInterval))
	}
}

// runBinding sends the binding after the start and then once every
// BindingInterval, the same body each time, and hands each stored answer's
// revocations on.
func (s *Sender) runBinding(ctx context.Context) {
	var r retry
	for {
		v, sent := s.send(ctx, KindSiteBinding, s.binding)
		if sent && v.Stored {
			s.onRevoked(v.Revocations, v.RevocationsComplete)
		}
		if !wait(ctx, r.after(v, sent, BindingInterval)) {
			return
		}
	}
}

// TimeAssertion sends one time_assertion carrying nonce, the canonical padded
// Base64 of 16 fresh bytes the caller made for it, and returns the answered
// document's exact bytes, unjudged. It sends at most one at a time and one
// every TimeAssertionInterval, never on a schedule of its own, with a
// back-off of its own that an answer resets; otherwise, and on any answer not
// answered, it returns ErrNoTimeAssertion. A nil Sender, or one without a
// binding, sends nothing.
func (s *Sender) TimeAssertion(ctx context.Context, nonce string) ([]byte, error) {
	if s == nil || s.binding == nil || !s.timeMu.TryLock() {
		return nil, ErrNoTimeAssertion
	}
	defer s.timeMu.Unlock()
	if s.now().Before(s.timeNext) {
		return nil, ErrNoTimeAssertion
	}
	body, err := canonicaljson.Marshal(map[string]any{"v": json.Number("1"), "nonce": nonce})
	if err != nil {
		return nil, ErrNoTimeAssertion
	}
	v, sent := s.send(ctx, KindTimeAssertion, body)
	s.timeNext = s.now().Add(s.timeBackoff.after(v, sent, TimeAssertionInterval))
	if !sent || !v.Stored {
		return nil, ErrNoTimeAssertion
	}
	return v.TimeAssertion, nil
}

// retry is one item's back-off state, for this run.
type retry struct {
	backoff time.Duration
}

// after returns the wait before the next send after a verdict, and resets
// the back-off on stored. floor is the kind's own schedule.
func (r *retry) after(v Verdict, sent bool, floor time.Duration) time.Duration {
	if sent && v.Stored {
		r.backoff = 0
		return floor
	}
	if r.backoff == 0 {
		r.backoff = backoffFloor
	} else {
		r.backoff = min(r.backoff*2, backoffCeiling)
	}
	delay := r.backoff
	if v.RetryAfter {
		delay = v.Delay
	}
	return max(delay, floor)
}

// wait sleeps for d or until ctx ends, and reports whether to go on.
func wait(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func (s *Sender) runSiteHealth(ctx context.Context) {
	var r retry
	for ctx.Err() == nil {
		body, err := s.siteHealth()
		next := SiteHealthInterval
		switch {
		case err != nil:
			s.logger.Warn("cloud hop: the site-health projection was not built", "kind", string(KindSiteHealth))
		case len(body) > MaxBodyBytes:
			s.logger.Warn("cloud hop: the site-health projection is over the body bound and is not sent", "kind", string(KindSiteHealth))
		default:
			v, sent := s.send(ctx, KindSiteHealth, body)
			next = r.after(v, sent, SiteHealthInterval)
		}
		if !wait(ctx, next) {
			return
		}
	}
}

func (s *Sender) runWeeklyReport(ctx context.Context) {
	var r retry
	for {
		s.mu.Lock()
		report, gen := s.report, s.reportGen
		s.mu.Unlock()
		if report == nil {
			r = retry{}
			select {
			case <-ctx.Done():
				return
			case <-s.reportSig:
			}
			continue
		}
		v, sent := s.send(ctx, KindWeeklyReport, report)
		if sent && v.Stored {
			s.mu.Lock()
			if s.reportGen == gen {
				s.report = nil
			}
			s.mu.Unlock()
			r = retry{}
			continue
		}
		if !s.waitReport(ctx, &r, r.after(v, sent, 0), gen) {
			return
		}
	}
}

// waitReport waits d before the report of generation gen is sent again, and
// reports whether to go on. A newer generation ends the wait at once, with a
// back-off of its own, by resetting r; a notification for gen itself, such as
// the one its submission left queued, neither ends the wait nor resets the
// back-off.
func (s *Sender) waitReport(ctx context.Context, r *retry, d time.Duration, gen uint64) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return false
		case <-t.C:
			return true
		case <-s.reportSig:
			s.mu.Lock()
			newer := s.reportGen != gen
			s.mu.Unlock()
			if newer {
				*r = retry{}
				return true
			}
		}
	}
}

func (s *Sender) runTierC(ctx context.Context) {
	retries := make([]retry, len(s.devices))
	next := make([]time.Time, len(s.devices))
	for ctx.Err() == nil {
		now := s.now()
		soonest := time.Duration(-1)
		for i, device := range s.devices {
			if now.Before(next[i]) {
				if d := next[i].Sub(now); soonest < 0 || d < soonest {
					soonest = d
				}
				continue
			}
			delay := s.sendTierC(ctx, device, &retries[i])
			if ctx.Err() != nil {
				return
			}
			now = s.now()
			next[i] = now.Add(delay)
			if soonest < 0 || delay < soonest {
				soonest = delay
			}
		}
		if soonest < 0 {
			soonest = TierCInterval
		}
		if !wait(ctx, soonest) {
			return
		}
	}
}

// sendTierC sends every row of device's window, reading the export page by
// page and sending each hop page as soon as it is full, so it holds at most
// one export page and one open hop page. It stops at the first hop page not
// stored, or once an export page reaches past the window's lower bound
// (the export is ordered created_at descending), and returns the wait before
// its next send. Rows already sent before a restart of the export, or in an
// earlier send, are sent again; the hop keeps no cursor.
func (s *Sender) sendTierC(ctx context.Context, device string, r *retry) time.Duration {
	since := s.now().UnixMilli() - TierCWindowMS
	notSent := map[string]int{}
	var pending []Row
	var refused *Verdict
	var refusedSent bool
	logNotSent := func() {
		for why, n := range notSent {
			s.logger.Warn("cloud hop: Tier C items not sent", "kind", string(KindTierCDecisions), "reason", why, "count", n)
		}
	}
	sendPages := func(pages [][]byte) bool {
		for _, page := range pages {
			v, sent := s.send(ctx, KindTierCDecisions, page)
			if !sent || !v.Stored {
				refused, refusedSent = &v, sent
				return false
			}
		}
		return true
	}
	err := s.tierC(ctx, device, since, func(items []map[string]any, restarted bool) bool {
		if restarted {
			pending = nil
		}
		pastWindow := false
		for _, item := range items {
			row, why := ReduceRow(item, device)
			if why != "" {
				notSent[why]++
				continue
			}
			if row.CreatedAt < since {
				pastWindow = true
				continue
			}
			pending = append(pending, row)
		}
		full, rest := splitPages(pending)
		if !sendPages(full) {
			return false
		}
		pending = append([]Row(nil), rest...)
		return !pastWindow
	})
	logNotSent()
	if refused != nil {
		return r.after(*refused, refusedSent, TierCInterval)
	}
	if err != nil {
		s.logger.Warn("cloud hop: the Tier C rows were not read", "kind", string(KindTierCDecisions))
		return TierCInterval
	}
	if !sendPages(Pages(pending)) {
		return r.after(*refused, refusedSent, TierCInterval)
	}
	r.backoff = 0
	return TierCInterval
}

// send makes one exchange for kind, within a slot of MaxRequests, and
// classes the answer. sent is false when no response arrived.
func (s *Sender) send(ctx context.Context, kind Kind, body []byte) (Verdict, bool) {
	select {
	case s.slots <- struct{}{}:
	case <-ctx.Done():
		return Verdict{}, false
	}
	defer func() { <-s.slots }()
	status, header, response, err := s.exchange(ctx, kind, body)
	if err != nil {
		if ctx.Err() == nil {
			s.logger.Warn("cloud hop: not stored, no response", "kind", string(kind))
		}
		return Verdict{}, false
	}
	v := Classify(kind, status, header, response, BodyDigest(body))
	if !v.Stored {
		// Only the status, and an outcome and reason a table row names.
		s.logger.Warn("cloud hop: not stored", "kind", string(kind), "status", v.Status, "outcome", v.Outcome, "reason", v.Reason)
		return v, true
	}
	// A stored send writes one paced line per kind and outcome: the same
	// members as the line above, never the endpoint, client or body.
	s.stored.Log(slog.LevelInfo, "cloud hop: stored",
		[]slog.Attr{slog.String("kind", string(kind)), slog.Int("status", v.Status), slog.String("outcome", v.Outcome)})
	return v, true
}

// errTransport is every transport failure, reduced: nothing of the endpoint
// or the request reaches a log through it.
var errTransport = errors.New("cloudhop: exchange failed")

// exchange sends one signed request and reads at most kind.MaxResponse() of
// the answer, all within the deadline. A longer answer is no answer.
func (s *Sender) exchange(ctx context.Context, kind Kind, body []byte) (int, http.Header, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, s.deadline)
	defer cancel()
	nonce, err := Nonce()
	if err != nil {
		return 0, nil, nil, err
	}
	signed, err := Sign(s.secret, s.clientID, s.keyID, s.now().UnixMilli(), nonce, kind.Path(), body)
	if err != nil {
		return 0, nil, nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.origin+kind.Path(), bytes.NewReader(body))
	if err != nil {
		return 0, nil, nil, errTransport
	}
	for _, h := range signed.Headers() {
		req.Header.Set(h[0], h[1])
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return 0, nil, nil, errTransport
	}
	defer resp.Body.Close()
	limit := kind.MaxResponse()
	response, err := io.ReadAll(io.LimitReader(resp.Body, int64(limit)+1))
	if err != nil || len(response) > limit {
		return 0, nil, nil, errTransport
	}
	return resp.StatusCode, resp.Header, response, nil
}
