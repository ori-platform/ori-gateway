// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package courier

import (
	"crypto/x509"

	"github.com/ori-platform/ori-gateway/internal/catrust"
)

// maxAuthorityTrustBytes bounds the CA bundle read at startup.
const maxAuthorityTrustBytes = catrust.MaxBytes

// LoadAuthorityTrust reads the CA bundle the courier trusts for the evidence
// authority, in place of the system trust store, under catrust's rules: the
// gateway passes root (0) as trustedOwner.
func LoadAuthorityTrust(path string, trustedOwner int) (*x509.CertPool, error) {
	return catrust.Load(path, trustedOwner, "evidence: authority CA bundle")
}
