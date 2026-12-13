// SPDX-License-Identifier: MIT

package lmtp

import (
	"crypto/tls"
	"errors"
	"net"
	"slices"
)

// AllowedGroups are the only key exchanges the client offers or accepts (design §5.1, invariant 6).
var AllowedGroups = []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}

// DefaultGroups is used when Config.Groups is empty.
var DefaultGroups = []tls.CurveID{tls.X25519MLKEM768}

var (
	errGroup       = errors.New("lmtp: TLS group not allowed: only ML-KEM hybrids are")
	errGroupRepeat = errors.New("lmtp: TLS group listed twice")
	errNegotiated  = errors.New("lmtp: server negotiated a key exchange or version outside the PQ policy")
)

// checkGroups validates a configured group list.
func checkGroups(groups []tls.CurveID) error {
	for i, g := range groups {
		if !slices.Contains(AllowedGroups, g) {
			return errGroup
		}
		if slices.Contains(groups[:i], g) {
			return errGroupRepeat
		}
	}
	return nil
}

// tlsConfig returns the client TLS configuration: TLS 1.3 only, the configured ML-KEM groups only, server
// verification always on, and no session cache, so every connection runs a full ML-KEM exchange.
func tlsConfig(cfg *Config, groups []tls.CurveID) *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: groups,
		RootCAs:          cfg.RootCAs,
		ServerName:       cfg.ServerName,
		Certificates:     cfg.Certificates,
	}
}

// checkState fails closed unless the handshake ended in TLS 1.3 with an allowed group. crypto/tls already
// refuses anything it didn't offer; this guards against a future library or runtime-setting change.
func checkState(cs tls.ConnectionState, groups []tls.CurveID) error {
	if cs.Version != tls.VersionTLS13 || !slices.Contains(groups, cs.CurveID) {
		return errNegotiated
	}
	return nil
}

// TLS alerts (RFC 8446 §6) that a server sends when it shares no group or version with the client.
const (
	alertHandshakeFailure     tls.AlertError = 40
	alertProtocolVersion      tls.AlertError = 70
	alertInsufficientSecurity tls.AlertError = 71
)

var policyAlerts = []tls.AlertError{alertHandshakeFailure, alertProtocolVersion, alertInsufficientSecurity}

// handshakeReason classifies a failed handshake.
func handshakeReason(err error) Reason {
	var verify *tls.CertificateVerificationError
	switch {
	case errors.Is(err, errNegotiated), isPolicyAlert(err):
		return ReasonTLSPolicy
	case errors.As(err, &verify):
		return ReasonTLSVerify
	}
	return ReasonConnection
}

// isPolicyAlert reports whether err is one of policyAlerts. crypto/tls returns an alert it sends as an
// AlertError, but one it receives as a *net.OpError with Op "remote error" around an unexported type whose
// message is the same as AlertError's.
func isPolicyAlert(err error) bool {
	if alert, ok := errors.AsType[tls.AlertError](err); ok {
		return slices.Contains(policyAlerts, alert)
	}
	var op *net.OpError
	if !errors.As(err, &op) || op.Op != "remote error" || op.Err == nil {
		return false
	}
	return slices.ContainsFunc(policyAlerts, func(a tls.AlertError) bool { return op.Err.Error() == a.Error() })
}
