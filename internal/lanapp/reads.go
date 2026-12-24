// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package lanapp

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/ori-platform/ori-gateway/internal/runtimeclient"
	"github.com/ori-platform/ori-gateway/internal/site"
)

// readGate admits a product-session read under lan-app-api/v1, in order: the
// method, a client certificate, the query (judge, which returns false for a
// malformed one), then a live product session under the same key and its
// request bound. It writes the refusal and returns false when one applies.
func (s *Server) readGate(w http.ResponseWriter, r *http.Request, judge func(rawQuery string, hasQuery bool) bool) bool {
	return s.sessionGate(w, r, judge, false)
}

// sessionGate is readGate, admitting a proposal session too when
// proposalSession is true: either session kind may request proposals.
func (s *Server) sessionGate(w http.ResponseWriter, r *http.Request, judge func(rawQuery string, hasQuery bool) bool, proposalSession bool) bool {
	if r.Method != http.MethodGet {
		s.refuseMethod(w, http.MethodGet)
		return false
	}
	digest, _, ok := peer(r)
	if !ok {
		s.refuse(w, ReasonUnauthenticated)
		return false
	}
	_, rawQuery, hasQuery := strings.Cut(r.RequestURI, "?")
	if !judge(rawQuery, hasQuery) {
		s.refuse(w, ReasonMalformed)
		return false
	}
	id, ok := bearerSession(r)
	if !ok {
		s.refuse(w, ReasonUnauthenticated)
		return false
	}
	kind, reason, limited := s.sessions.authenticate(id, digest, s.now())
	switch {
	case reason != "":
		s.refuse(w, reason)
		return false
	case kind != SessionProduct && !(proposalSession && kind == SessionProposal):
		// Only a product session may read; a proposal session is no
		// product session.
		s.refuse(w, ReasonUnauthenticated)
		return false
	case limited:
		s.refuseBound(w)
		return false
	}
	return true
}

// bearerSession reads the request's one Authorization: Bearer session ID,
// canonical padded Base64 of 32 bytes.
func bearerSession(r *http.Request) ([]byte, bool) {
	values := r.Header.Values("Authorization")
	if len(values) != 1 {
		return nil, false
	}
	token, ok := strings.CutPrefix(values[0], "Bearer ")
	if !ok {
		return nil, false
	}
	return canonicalBase64(token, 32)
}

// noQuery judges the site-health and posture query: there is none.
func noQuery(_ string, hasQuery bool) bool { return !hasQuery }

// siteHealth serves GET /lan/v1/site/health.
func (s *Server) siteHealth(w http.ResponseWriter, r *http.Request) {
	if !s.readGate(w, r, noQuery) {
		return
	}
	if s.opts.SiteHealth == nil {
		s.refuseUnavailable(w)
		return
	}
	entries, ok := s.opts.SiteHealth()
	if r.Context().Err() != nil {
		// The run decided to stop during the read: a bare 503.
		s.refuseUnavailable(w)
		return
	}
	if !ok {
		s.refuseUnavailable(w)
		return
	}
	writeJSON(w, siteHealthBody(entries))
}

// siteHealthBody is the site-health answer for entries, which DeviceHealth
// gives sorted by device ID: each entry exactly device_id, state and the
// members its state names.
func siteHealthBody(entries []site.DeviceHealth) map[string]any {
	devices := make([]map[string]any, 0, len(entries))
	for _, entry := range entries {
		device := map[string]any{"device_id": entry.DeviceID, "state": entry.State}
		if entry.State == site.DeviceStateCurrent {
			device["projection"] = entry.Projection
			device["received_at_ms"] = entry.ReceivedAtMS
		}
		devices = append(devices, device)
	}
	return map[string]any{"v": 1, "devices": devices}
}

// posture serves GET /lan/v1/posture: each configured device's posture as the
// gateway holds it, its signed record as exact bytes, sorted by device_id.
func (s *Server) posture(w http.ResponseWriter, r *http.Request) {
	if !s.readGate(w, r, noQuery) {
		return
	}
	if s.opts.Posture == nil {
		s.refuseUnavailable(w)
		return
	}
	views := s.opts.Posture()
	if r.Context().Err() != nil {
		// The run decided to stop during the read: a bare 503.
		s.refuseUnavailable(w)
		return
	}
	records := make([]postureEntry, 0, len(s.opts.DeviceIDs))
	for _, deviceID := range slices.Sorted(slices.Values(s.opts.DeviceIDs)) {
		view, ok := views[deviceID]
		if !ok {
			s.refuseUnavailable(w)
			return
		}
		records = append(records, postureEntry{DeviceID: deviceID, PostureRecord: view})
	}
	writeJSON(w, map[string]any{"v": 1, "records": records})
}

// postureEntry is one posture answer entry. runtime-posture/v1 *Carriage*
// gives the LAN API and site health the same members, so it is site health's
// posture record beside its device_id; a member that is absent is not
// rendered.
type postureEntry struct {
	DeviceID string `json:"device_id"`
	site.PostureRecord
}

// readingsQuery is an admitted readings query.
type readingsQuery struct {
	deviceID, sensorID         string
	sinceMS, untilMS, bucketMS int64
}

// readingsParameters are the query's parameters, each exactly once.
var readingsParameters = []string{"device_id", "sensor_id", "since_ms", "until_ms", "bucket_ms"}

// decimalForm is a decimal integer with no sign or leading zero.
var decimalForm = regexp.MustCompile(`^(0|[1-9][0-9]*)$`)

// parseReadingsQuery judges a raw readings query's syntax under
// lan-app-api/v1: the five parameters each once and nothing else, names and
// values compared after percent-decoding, the integer forms and the window
// bounds. Whether device_id is configured is judged after the session
// (knownDevice), so no request without one learns gateway.device_ids.
func (s *Server) parseReadingsQuery(rawQuery string) (readingsQuery, bool) {
	var q readingsQuery
	values, ok := exactQuery(rawQuery, readingsParameters)
	if !ok {
		return q, false
	}
	numbers := make(map[string]int64, 3)
	for _, name := range readingsParameters {
		value := values[name]
		if name == "device_id" || name == "sensor_id" {
			continue
		}
		if !decimalForm.MatchString(value) {
			return q, false
		}
		n, err := strconv.ParseInt(value, 10, 64)
		if err != nil || n > MaxReadingsInteger {
			return q, false
		}
		numbers[name] = n
	}
	q = readingsQuery{
		deviceID: values["device_id"], sensorID: values["sensor_id"],
		sinceMS: numbers["since_ms"], untilMS: numbers["until_ms"], bucketMS: numbers["bucket_ms"],
	}
	if q.deviceID == "" || q.sensorID == "" || q.bucketMS < MinReadingsBucket ||
		q.untilMS < q.sinceMS || q.untilMS-q.sinceMS > ReadingsBucketFactor*q.bucketMS {
		return readingsQuery{}, false
	}
	return q, true
}

// exactQuery reads a raw query that holds exactly names, each once and
// nothing else, names and values compared after percent-decoding alone (a
// literal + is a plus sign), each valid UTF-8.
func exactQuery(rawQuery string, names []string) (map[string]string, bool) {
	values := make(map[string]string, len(names))
	for pair := range strings.SplitSeq(rawQuery, "&") {
		rawName, rawValue, ok := strings.Cut(pair, "=")
		if !ok {
			return nil, false
		}
		name, err1 := url.PathUnescape(rawName)
		value, err2 := url.PathUnescape(rawValue)
		if err1 != nil || err2 != nil || !utf8.ValidString(name) || !utf8.ValidString(value) {
			return nil, false
		}
		if _, repeated := values[name]; repeated {
			return nil, false
		}
		values[name] = value
	}
	if len(values) != len(names) {
		return nil, false
	}
	for _, name := range names {
		if _, ok := values[name]; !ok {
			return nil, false
		}
	}
	return values, true
}

// knownDevice reports whether deviceID is one of gateway.device_ids.
func (s *Server) knownDevice(deviceID string) bool { return s.devices[deviceID] }

// readingsRead serves GET /lan/v1/readings: every row of one sensor's
// sensor_history traversal, unchanged, or a refusal.
func (s *Server) readingsRead(w http.ResponseWriter, r *http.Request) {
	var q readingsQuery
	judge := func(rawQuery string, hasQuery bool) bool {
		var ok bool
		q, ok = s.parseReadingsQuery(rawQuery)
		return hasQuery && ok
	}
	if !s.readGate(w, r, judge) {
		return
	}
	if !s.knownDevice(q.deviceID) {
		s.refuse(w, ReasonMalformed)
		return
	}
	select {
	case s.readings <- struct{}{}:
		defer func() { <-s.readings }()
	default:
		s.refuseBound(w)
		return
	}
	rows, ok := s.traverse(r.Context(), q)
	if r.Context().Err() != nil {
		// The run decided to stop: a stopping gateway answers a bare 503.
		s.refuseUnavailable(w)
		return
	}
	if !ok {
		s.refuse(w, ReasonRuntimeReadingsUnavailable)
		return
	}
	writeJSON(w, map[string]any{
		"v": 1, "device_id": q.deviceID, "sensor_id": q.sensorID, "bucket_ms": q.bucketMS, "rows": rows,
	})
}

// traverse runs q's export to its end within ReadingsTimeout and returns
// every row in page order, or false when it fails or yields more than
// MaxReadingsRows rows. A traversal that begins again from the first page
// drops the rows it had.
func (s *Server) traverse(ctx context.Context, q readingsQuery) ([]map[string]any, bool) {
	if s.opts.Readings == nil {
		return nil, false
	}
	ctx, cancel := context.WithTimeout(ctx, ReadingsTimeout)
	defer cancel()
	rows := make([]map[string]any, 0)
	over := false
	err := s.opts.Readings(ctx, runtimeclient.SensorHistoryWindow{
		DeviceID: q.deviceID, SensorID: q.sensorID, SinceMS: q.sinceMS, UntilMS: q.untilMS, BucketMS: q.bucketMS,
	}, func(items []map[string]any, restarted bool) bool {
		if restarted {
			rows = rows[:0]
		}
		if len(rows)+len(items) > MaxReadingsRows {
			over = true
			return false
		}
		rows = append(rows, items...)
		return true
	})
	if err != nil || over {
		return nil, false
	}
	return rows, true
}
