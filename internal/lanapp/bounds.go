// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package lanapp

import (
	"net"
	"net/netip"
	"sync"
	"time"
)

// The surface's bounds. lan-app-api/v1 leaves these numbers to the gateway
// ("Gateways MUST limit handshake and pairing attempts before expensive
// work"); they are fixed in the release, and no setting, request or peer
// changes one. Each is applied before the work it protects.
const (
	// MaxConnections is the most connections open at once, counted from
	// accept, before any TLS handshake.
	MaxConnections = 64
	// ConnectionBurst and ConnectionsPerSecond bound accepted connections,
	// and so TLS handshakes, across every source.
	ConnectionBurst      = 32
	ConnectionsPerSecond = 8
	// SourceConnectionBurst and SourceConnectionsPerSecond bound them per
	// source address.
	SourceConnectionBurst      = 8
	SourceConnectionsPerSecond = 1
	// MaxSources is the most source addresses whose buckets are held at
	// once. A source whose bucket is full holds no more than a new one, so it
	// is forgotten first; with none to forget, a new source is refused.
	MaxSources = 1024
	// HandshakeTimeout bounds a connection's TLS handshake and its request
	// headers; RequestTimeout bounds one whole request.
	HandshakeTimeout = 10 * time.Second
	RequestTimeout   = 15 * time.Second
	// IdleTimeout ends a kept-alive connection with no request.
	IdleTimeout = 60 * time.Second
	// MaxHeaderBytes bounds a request's headers.
	MaxHeaderBytes = 8 << 10

	// SourceChallengeBurst and SourceChallengesPerSecond bound proposal
	// challenges issued per source address.
	SourceChallengeBurst      = 5
	SourceChallengesPerSecond = 1
	// MaxChallenges is the most challenge records held, live, consumed or
	// expired; the oldest is forgotten first.
	MaxChallenges = 4096
	// ChallengeRetention is how long a record is held after issue. A
	// challenge is accepted only within ChallengeLifetime of it; the record
	// outlives that only so that a proof naming another challenge of the
	// same key reads binding_mismatch, not session_expired.
	ChallengeRetention = 5 * time.Minute

	// MaxSessions is the most live sessions. A new session beyond it is
	// refused, never made by ending another.
	MaxSessions = 256
	// SessionRequestBurst and SessionRequestsPerSecond bound one session's
	// requests.
	SessionRequestBurst      = 10
	SessionRequestsPerSecond = 2

	// MaxSessionBody is the most bytes of a proposal-session body read; a
	// longer body is malformed.
	MaxSessionBody = 4096

	// SourcePairBurst and SourcePairsPerSecond bound pairing attempts per
	// source address, and PairBurst and PairsPerSecond across every source,
	// before the body is read: each attempt can cost a signature check, a
	// time challenge and a durable write.
	SourcePairBurst      = 3
	SourcePairsPerSecond = 0.2
	PairBurst            = 10
	PairsPerSecond       = 1
	// MaxPairBody is the most bytes of a pairing body read; a longer body is
	// malformed.
	MaxPairBody = 4096

	// MaxSessionReplies is the most replies one session may queue in its
	// life; each is kept for that life to answer a retry, so a reply beyond
	// it is answered 429.
	MaxSessionReplies = 32
	// ProposalReplyBurst and ProposalRepliesPerSecond bound new relays for
	// one proposal, across sessions; MaxReplyProposals is the most proposals
	// whose buckets are held at once.
	ProposalReplyBurst       = 4
	ProposalRepliesPerSecond = 0.2
	MaxReplyProposals        = 256

	// MaxReadingsInFlight is the most readings traversals run at once; a
	// read beyond it is answered 429 before any export is asked.
	MaxReadingsInFlight = 4
	// ReadingsTimeout bounds one readings traversal, every export page wait
	// included, inside RequestTimeout.
	ReadingsTimeout = 12 * time.Second
)

// The contract's own numbers (lan-app-api/v1 Session and HTTP surface).
const (
	// ChallengeLifetime is how long a proposal challenge is accepted after
	// issue, on the gateway's monotonic clock.
	ChallengeLifetime = 30 * time.Second
	// SessionLifetime is a session's monotonic lifetime.
	SessionLifetime = 30 * time.Minute
	// MaxReadingsRows is the most rows a readings answer carries; a
	// traversal that yields more is refused runtime_readings_unavailable.
	MaxReadingsRows = 3003
	// MinReadingsBucket and ReadingsBucketFactor bound a readings query:
	// bucket_ms is at least MinReadingsBucket, and the window at most
	// ReadingsBucketFactor buckets. MaxReadingsInteger is the largest
	// since_ms, until_ms or bucket_ms.
	MinReadingsBucket    = 300000
	ReadingsBucketFactor = 1000
	MaxReadingsInteger   = 9007199254740991
)

// The contract's own numbers (lan-app-api/v2 App notices).
const (
	// MaxNoticesPage is the most notices one notices answer carries: the
	// lowest after the cursor when more are held.
	MaxNoticesPage = 50
	// MaxNoticesAfter is the largest after a notices query names.
	MaxNoticesAfter = 9007199254740991
)

// bucket is a token bucket judged at each arrival. Its clock is the
// monotonic reading time.Time carries.
type bucket struct {
	tokens float64
	last   time.Time
}

func newBucket(burst int, now time.Time) bucket {
	return bucket{tokens: float64(burst), last: now}
}

// take refills the bucket to now and spends one token, if it holds one.
func (b *bucket) take(burst int, perSecond float64, now time.Time) bool {
	b.refill(burst, perSecond, now)
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

func (b *bucket) refill(burst int, perSecond float64, now time.Time) {
	if elapsed := now.Sub(b.last); elapsed > 0 {
		b.tokens = min(float64(burst), b.tokens+elapsed.Seconds()*perSecond)
		b.last = now
	}
}

func (b *bucket) full(burst int, perSecond float64, now time.Time) bool {
	b.refill(burst, perSecond, now)
	return b.tokens >= float64(burst)
}

// sourceLimiter bounds arrivals per source address and in total, holding at
// most MaxSources buckets.
type sourceLimiter struct {
	mu                    sync.Mutex
	totalBurst, burst     int
	totalRate, sourceRate float64
	total                 bucket
	sources               map[netip.Addr]*bucket
	now                   func() time.Time
}

func newSourceLimiter(totalBurst int, totalRate float64, burst int, rate float64, now func() time.Time) *sourceLimiter {
	return &sourceLimiter{
		totalBurst: totalBurst, totalRate: totalRate, burst: burst, sourceRate: rate,
		total: newBucket(totalBurst, now()), sources: map[netip.Addr]*bucket{}, now: now,
	}
}

// allow judges one arrival from source. The source's bucket is judged first,
// so a source over its own bound spends nothing of the total.
func (l *sourceLimiter) allow(source netip.Addr) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	b, ok := l.sources[source]
	if !ok {
		if len(l.sources) >= MaxSources && !l.forgetFull(now) {
			return false
		}
		fresh := newBucket(l.burst, now)
		b = &fresh
		l.sources[source] = b
	}
	if !b.take(l.burst, l.sourceRate, now) {
		return false
	}
	return l.total.take(l.totalBurst, l.totalRate, now)
}

// forgetFull drops every bucket that is full, which holds no more than a new
// one, and reports whether any was dropped.
func (l *sourceLimiter) forgetFull(now time.Time) bool {
	dropped := false
	for source, b := range l.sources {
		if b.full(l.burst, l.sourceRate, now) {
			delete(l.sources, source)
			dropped = true
		}
	}
	return dropped
}

// sourceOf is the address a connection or request comes from, with any IPv4
// mapping removed so one host has one bucket.
func sourceOf(addr string) (netip.Addr, bool) {
	ap, err := netip.ParseAddrPort(addr)
	if err != nil {
		return netip.Addr{}, false
	}
	return ap.Addr().Unmap(), true
}

// boundedListener admits a connection only within MaxConnections open at
// once and the connection bounds, before its TLS handshake starts. A refused
// connection is closed at once and costs no handshake.
type boundedListener struct {
	net.Listener
	limiter *sourceLimiter
	slots   chan struct{}
	refused func()
}

func newBoundedListener(inner net.Listener, now func() time.Time, refused func()) *boundedListener {
	return &boundedListener{
		Listener: inner,
		limiter:  newSourceLimiter(ConnectionBurst, ConnectionsPerSecond, SourceConnectionBurst, SourceConnectionsPerSecond, now),
		slots:    make(chan struct{}, MaxConnections),
		refused:  refused,
	}
}

func (l *boundedListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		source, ok := sourceOf(conn.RemoteAddr().String())
		if !ok || !l.limiter.allow(source) {
			conn.Close()
			l.refused()
			continue
		}
		select {
		case l.slots <- struct{}{}:
		default:
			conn.Close()
			l.refused()
			continue
		}
		// The handshake happens on the first read; this deadline bounds it
		// until the HTTP server sets its own.
		_ = conn.SetDeadline(time.Now().Add(HandshakeTimeout))
		return &slotConn{Conn: conn, release: func() { <-l.slots }}, nil
	}
}

// slotConn gives its slot back once, when it closes.
type slotConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *slotConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}
