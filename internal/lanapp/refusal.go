// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package lanapp

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
)

// discardLogger receives the HTTP server's own error log, which can name a
// peer's address; the surface logs nothing through it.
var discardLogger = log.New(io.Discard, "", 0)

// refusalStatus is each reason's HTTP status on the endpoints of
// lan-app-api/v1 *Status and refusal body*: its status table, whole. No other
// reason is answered there.
var refusalStatus = map[string]int{
	ReasonMalformed:                    http.StatusBadRequest,
	ReasonUnauthenticated:              http.StatusUnauthorized,
	ReasonSessionExpired:               http.StatusUnauthorized,
	ReasonBindingMismatch:              http.StatusForbidden,
	ReasonProposalMismatch:             http.StatusForbidden,
	ReasonNonceReused:                  http.StatusConflict,
	ReasonRuntimeDisclosureUnavailable: http.StatusServiceUnavailable,
	ReasonRelayUnavailable:             http.StatusServiceUnavailable,
	ReasonRuntimeReadingsUnavailable:   http.StatusServiceUnavailable,
	ReasonSignatureInvalid:             http.StatusForbidden,
	ReasonWrongApplicationKey:          http.StatusForbidden,
	ReasonNotYetValid:                  http.StatusForbidden,
	ReasonExpired:                      http.StatusForbidden,
	ReasonCodeAttemptsExhausted:        http.StatusForbidden,
	ReasonCodeMismatch:                 http.StatusForbidden,
	ReasonAlreadyRedeemed:              http.StatusForbidden,
	ReasonRevoked:                      http.StatusForbidden,
	ReasonNoTrustedTime:                http.StatusServiceUnavailable,
}

// refuse writes a refusal: exactly v and refusal, under exactly
// Content-Type: application/json and Cache-Control: no-store, at the
// reason's status. A reason outside the table is a fault of the gateway's
// own, answered with a bare 503.
func (s *Server) refuse(w http.ResponseWriter, reason string) {
	status, ok := refusalStatus[reason]
	if !ok {
		s.refuseUnavailable(w)
		return
	}
	s.reqRef.Add(1)
	raw, _ := json.Marshal(map[string]any{"v": 1, "refusal": reason})
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(raw)
}

// refuseBound refuses a request over one of the gateway's own bounds.
func (s *Server) refuseBound(w http.ResponseWriter) {
	s.reqRef.Add(1)
	w.WriteHeader(http.StatusTooManyRequests)
}

// refuseUnavailable refuses a request the gateway cannot serve now.
func (s *Server) refuseUnavailable(w http.ResponseWriter) {
	s.reqRef.Add(1)
	w.WriteHeader(http.StatusServiceUnavailable)
}

// refuseMethod refuses a method the path does not serve.
func (s *Server) refuseMethod(w http.ResponseWriter, allowed string) {
	s.reqRef.Add(1)
	w.Header().Set("Allow", allowed)
	w.WriteHeader(http.StatusMethodNotAllowed)
}
