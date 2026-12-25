// SPDX-License-Identifier: MIT

package lmtp

import (
	"crypto/tls"
	"errors"

	"github.com/bshaw/ses-lmtp-bridge/internal/pqtls"
)

// AllowedGroups are the key exchanges Config.Groups may list, for configuration and metric labels. [New]
// checks against package pqtls, so changing this slice can't widen the policy.
var AllowedGroups = pqtls.AllowedGroups()

// tlsConfig returns the client TLS configuration: package pqtls's policy (design §5.1) for groups, with
// server verification always on.
func tlsConfig(cfg *Config, groups []tls.CurveID) *tls.Config {
	c := pqtls.Config(groups)
	c.RootCAs = cfg.RootCAs
	c.ServerName = cfg.ServerName
	c.Certificates = cfg.Certificates
	return c
}

// handshakeReason classifies a failed handshake.
func handshakeReason(err error) Reason {
	if pqtls.IsPolicyError(err) {
		return ReasonTLSPolicy
	}
	if _, ok := errors.AsType[*tls.CertificateVerificationError](err); ok {
		return ReasonTLSVerify
	}
	return ReasonConnection
}
