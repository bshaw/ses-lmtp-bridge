// SPDX-License-Identifier: MIT

// Package pqtls is the post-quantum TLS policy (design §5.1, invariant 6) that every client the bridge
// builds shares: TLS 1.3 only, ML-KEM hybrid key exchange only, no opt-out.
package pqtls

import (
	"crypto/tls"
	"errors"
	"net"
	"slices"
)

// AllowedGroups returns the only key exchanges a client may offer or accept. Each call returns a fresh slice,
// so no caller can change the policy.
func AllowedGroups() []tls.CurveID {
	return []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}
}

// DefaultGroups returns what a client offers when nothing else is configured, as a fresh slice.
func DefaultGroups() []tls.CurveID { return []tls.CurveID{tls.X25519MLKEM768} }

var (
	// ErrGroup is a configured group outside AllowedGroups.
	ErrGroup = errors.New("pqtls: TLS group not allowed: only ML-KEM hybrids are")
	// ErrGroupRepeat is a group configured twice.
	ErrGroupRepeat = errors.New("pqtls: TLS group listed twice")
	// ErrNegotiated is a handshake that ended outside the policy.
	ErrNegotiated = errors.New("pqtls: peer negotiated a key exchange or version outside the PQ policy")
)

// CheckGroups validates a configured group list.
func CheckGroups(groups []tls.CurveID) error {
	for i, g := range groups {
		if !slices.Contains(AllowedGroups(), g) {
			return ErrGroup
		}
		if slices.Contains(groups[:i], g) {
			return ErrGroupRepeat
		}
	}
	return nil
}

// Config returns a client configuration that offers TLS 1.3 only and exactly groups, with no session
// cache, so every connection runs a full ML-KEM exchange. Certificate verification is left on; the caller
// adds roots, server name and client certificates. groups must have passed CheckGroups; Config copies it.
func Config(groups []tls.CurveID) *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: slices.Clone(groups),
	}
}

// Check fails closed with ErrNegotiated unless a handshake ended in TLS 1.3 with one of groups.
// crypto/tls already refuses anything it didn't offer; this guards against a future library or
// runtime-setting change.
func Check(cs tls.ConnectionState, groups []tls.CurveID) error {
	if cs.Version != tls.VersionTLS13 || !slices.Contains(groups, cs.CurveID) {
		return ErrNegotiated
	}
	return nil
}

// TLS alerts (RFC 8446 §6) that a peer sends when it shares no group or version with the client.
const (
	alertHandshakeFailure     tls.AlertError = 40
	alertProtocolVersion      tls.AlertError = 70
	alertInsufficientSecurity tls.AlertError = 71
)

var policyAlerts = []tls.AlertError{alertHandshakeFailure, alertProtocolVersion, alertInsufficientSecurity}

// IsPolicyError reports whether err is a handshake that failed the policy: ErrNegotiated, an alert that a
// peer without TLS 1.3 or ML-KEM sends, or a peer that doesn't speak TLS at all (a RecordHeaderError).
// crypto/tls returns an alert it sends as an AlertError, but one it receives as a *net.OpError with Op
// "remote error" around an unexported type whose message is the same as AlertError's; net/http can wrap that
// in another *net.OpError (Op "proxyconnect" for a proxy handshake), so every OpError in the chain is checked.
//
// A peer that answers a TLS 1.3 ClientHello with a TLS 1.2 ServerHello, or picks a group the client didn't
// offer, makes crypto/tls fail with a plain error that only its text identifies; those are not recognised.
func IsPolicyError(err error) bool {
	if errors.Is(err, ErrNegotiated) {
		return true
	}
	if _, ok := errors.AsType[tls.RecordHeaderError](err); ok {
		return true
	}
	if alert, ok := errors.AsType[tls.AlertError](err); ok {
		return slices.Contains(policyAlerts, alert)
	}
	for e := err; e != nil; {
		op, ok := errors.AsType[*net.OpError](e)
		if !ok {
			return false
		}
		if op.Op == "remote error" && op.Err != nil &&
			slices.ContainsFunc(policyAlerts, func(a tls.AlertError) bool { return op.Err.Error() == a.Error() }) {
			return true
		}
		e = op.Err
	}
	return false
}
