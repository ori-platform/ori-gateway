// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

// Package courier implements the gateway's role in evidence-exchange/v1.
//
// The gateway is a durable courier that holds no device or authority signing
// key. It reads the
// bytes it holds and their routing members. It signs no artifact and verifies
// no device or authority signature: outbound artifacts arrive already signed by
// the runtime's device key and leave unchanged, and inbound authority artifacts
// are handed back unchanged in value. Its own messages are authenticated with
// shared HMAC secrets; the custody acknowledgement is package custody's.
package courier
