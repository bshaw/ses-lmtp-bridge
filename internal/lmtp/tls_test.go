// SPDX-License-Identifier: MIT

package lmtp

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/bshaw/ses-lmtp-bridge/internal/pqtls"
	"github.com/bshaw/ses-lmtp-bridge/internal/testutil/lmtpfake"
)

// TestClientHelloOffersOnlyPQ checks what the client offers (design §10, invariant 6): TLS 1.3 only, and
// exactly the configured ML-KEM groups.
func TestClientHelloOffersOnlyPQ(t *testing.T) {
	t.Parallel()
	for _, groups := range [][]tls.CurveID{nil, {tls.SecP384r1MLKEM1024, tls.SecP256r1MLKEM768}, AllowedGroups} {
		srv := lmtpfake.New(t, lmtpfake.Script{Groups: AllowedGroups})
		d := newClient(t, srv, func(c *Config) { c.Groups = groups }).Deliver(t.Context(),
			message(t, body, "a@example.com"))
		srv.Wait()
		sess := srv.Sessions()[0]
		want := groups
		if want == nil {
			want = pqtls.DefaultGroups()
		}
		if !slices.Equal(sess.HelloVersion, []uint16{tls.VersionTLS13}) {
			t.Errorf("groups %v: offered versions %x, want only TLS 1.3", groups, sess.HelloVersion)
		}
		got := slices.Clone(sess.HelloGroups)
		slices.Sort(got)
		want = slices.Clone(want)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("groups %v: offered %v, want %v", groups, sess.HelloGroups, want)
		}
		if d.Err != nil || !slices.Contains(want, d.Group) || d.Group != sess.Group {
			t.Errorf("groups %v: delivery %+v, server group %v", groups, d, sess.Group)
		}
	}
}

// TestTLSFailures covers §9 case 43 and certificate verification.
func TestTLSFailures(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		script lmtpfake.Script
		edit   func(*Config)
		want   Reason
		// tcp runs over loopback TCP with the default dialer. A client rejecting the certificate sends an
		// alert while the server is still writing its flight, which net.Pipe, having no buffer, can't hold.
		tcp bool
	}{
		{
			name:   "case 43: server without ML-KEM",
			script: lmtpfake.Script{Groups: []tls.CurveID{tls.X25519, tls.CurveP256}},
			want:   ReasonTLSPolicy,
		},
		{
			name:   "server with a different ML-KEM group",
			script: lmtpfake.Script{Groups: []tls.CurveID{tls.SecP384r1MLKEM1024}},
			want:   ReasonTLSPolicy,
		},
		{
			name: "server with TLS 1.2 only",
			script: lmtpfake.Script{TLS: func(c *tls.Config) {
				c.MinVersion, c.MaxVersion, c.CurvePreferences = tls.VersionTLS12, tls.VersionTLS12, nil
			}},
			want: ReasonTLSPolicy,
		},
		{
			name: "unknown CA",
			edit: func(c *Config) { c.RootCAs = x509.NewCertPool() },
			want: ReasonTLSVerify,
			tcp:  true,
		},
		{
			name: "wrong server name",
			edit: func(c *Config) { c.ServerName = "other.example.net" },
			want: ReasonTLSVerify,
			tcp:  true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			edit := tc.edit
			if tc.tcp {
				edit = func(c *Config) {
					c.Addr, c.Dial, c.ServerName = "", nil, lmtpfake.ServerName
					tc.edit(c)
				}
			}
			d, sess := deliver(t, tc.script, edit, message(t, body, "a@example.com"))
			checkResults(t, d, temp(tc.want, StageConnect, 0, Enhanced{}))
			if sess.HandshakeErr == nil || len(sess.Commands) != 0 || d.Group != 0 {
				t.Errorf("handshake error %v, commands %q, group %v", sess.HandshakeErr, sess.Commands, d.Group)
			}
		})
	}
}

// TestPlaintextServer covers §9 case 43 for a server that doesn't speak TLS, such as a plain LMTP port under
// implicit TLS: it's a policy failure (design §5.1), not an unreachable server.
func TestPlaintextServer(t *testing.T) {
	t.Parallel()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		_, _ = c.Write([]byte("220 lmtp.example.net ready\r\n"))
		// Read until the client hangs up: closing with its ClientHello unread could reset the connection
		// before it reads the greeting.
		_, _ = io.Copy(io.Discard, c)
	})
	defer wg.Wait()
	defer func() { _ = ln.Close() }()

	c := newClient(t, lmtpfake.New(t, lmtpfake.Script{}), func(c *Config) { c.Addr, c.Dial = ln.Addr().String(), nil })
	d := c.Deliver(t.Context(), message(t, body, "a@example.com"))
	checkResults(t, d, temp(ReasonTLSPolicy, StageConnect, 0, Enhanced{}))
	if d.Group != 0 || d.Committed {
		t.Errorf("delivery %+v", d)
	}
}

func TestHandshakeReason(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		err  error
		want Reason
	}{
		{pqtls.ErrNegotiated, ReasonTLSPolicy},
		{tls.RecordHeaderError{Msg: "not TLS"}, ReasonTLSPolicy},
		{tls.AlertError(40), ReasonTLSPolicy},
		{tls.AlertError(80), ReasonConnection},
		{&net.OpError{Op: "remote error", Err: tls.AlertError(71)}, ReasonTLSPolicy},
		{&tls.CertificateVerificationError{Err: x509.UnknownAuthorityError{}}, ReasonTLSVerify},
		{&net.OpError{Op: "read", Err: errNoStartTLS}, ReasonConnection},
	} {
		if r := handshakeReason(tc.err); r != tc.want {
			t.Errorf("handshakeReason(%v) = %v, want %v", tc.err, r, tc.want)
		}
	}
}

func TestStartTLS(t *testing.T) {
	t.Parallel()
	d, sess := deliver(t, lmtpfake.Script{StartTLS: true}, func(c *Config) { c.Mode = StartTLS },
		message(t, body, "a@example.com"))
	checkResults(t, d, ok())
	want := []string{
		"LHLO bridge.example.net", "STARTTLS", "LHLO bridge.example.net",
		"MAIL FROM:<sender@example.net> BODY=8BITMIME SIZE=24", "RCPT TO:<a@example.com>", "DATA", "QUIT",
	}
	if !slices.Equal(sess.Commands, want) || d.Group != tls.X25519MLKEM768 {
		t.Errorf("commands %q, group %v", sess.Commands, d.Group)
	}
}

func TestStartTLSFailures(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		script lmtpfake.Script
		want   Result
	}{
		{
			name:   "no STARTTLS capability",
			script: lmtpfake.Script{StartTLS: true, LHLO: "250-x\r\n250 SIZE"},
			want:   temp(ReasonTLSPolicy, StageStartTLS, 0, Enhanced{}),
		},
		{
			name:   "STARTTLS refused",
			script: lmtpfake.Script{StartTLS: true, StartTLSReply: "454 4.7.0 TLS not available"},
			want:   temp(ReasonSession, StageStartTLS, 454, Enhanced{}),
		},
		{
			name:   "STARTTLS dropped",
			script: lmtpfake.Script{StartTLS: true, StartTLSReply: lmtpfake.Drop},
			want:   temp(ReasonConnection, StageStartTLS, 0, Enhanced{}),
		},
		{
			name:   "bytes injected after the 220",
			script: lmtpfake.Script{StartTLS: true, Inject: "250 2.1.0 OK\r\n"},
			want:   temp(ReasonProtocol, StageStartTLS, 0, Enhanced{}),
		},
		{
			name:   "server without ML-KEM",
			script: lmtpfake.Script{StartTLS: true, Groups: []tls.CurveID{tls.X25519}},
			want:   temp(ReasonTLSPolicy, StageStartTLS, 0, Enhanced{}),
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			d, sess := deliver(t, tc.script, func(c *Config) { c.Mode = StartTLS }, message(t, body, "a@example.com"))
			checkResults(t, d, tc.want)
			for _, c := range sess.Commands {
				if c != "LHLO bridge.example.net" && c != "STARTTLS" {
					t.Errorf("command %q sent without TLS", c)
				}
			}
		})
	}
}

// TestNegotiatedGroupChecked checks that the client checks the negotiated group itself (fail closed), rather
// than relying on crypto/tls to refuse what it didn't offer: the policy list here differs from the offered
// one, as it would if a library or runtime-setting change widened the offer.
func TestNegotiatedGroupChecked(t *testing.T) {
	t.Parallel()
	srv := lmtpfake.New(t, lmtpfake.Script{})
	c := newClient(t, srv, nil)
	c.groups = []tls.CurveID{tls.SecP384r1MLKEM1024} // offered: X25519MLKEM768 only
	d := c.Deliver(t.Context(), message(t, body, "a@example.com"))
	srv.Wait()
	sess := srv.Sessions()[0]
	checkResults(t, d, temp(ReasonTLSPolicy, StageConnect, 0, Enhanced{}))
	if sess.Group != tls.X25519MLKEM768 || len(sess.Commands) != 0 || d.Group != 0 || !errors.Is(d.Err, pqtls.ErrNegotiated) {
		t.Errorf("server group %v, commands %q, delivery %+v", sess.Group, sess.Commands, d)
	}
}

// TestStartTLSDiscardsPreTLSCaps checks that capabilities from before STARTTLS are dropped (RFC 3207 §4.2,
// design §3.5): only the LHLO over TLS counts.
func TestStartTLSDiscardsPreTLSCaps(t *testing.T) {
	t.Parallel()
	mode := func(c *Config) { c.Mode = StartTLS }
	// A size limit advertised only in plaintext must not refuse the message.
	d, sess := deliver(t, lmtpfake.Script{StartTLS: true, PreTLSCaps: []string{"ENHANCEDSTATUSCODES", "SIZE 10"}},
		mode, message(t, body, "a@example.com"))
	checkResults(t, d, ok())
	if sess.Declared != 24 {
		t.Errorf("declared %d", sess.Declared)
	}
	// SMTPUTF8 advertised only in plaintext must not be used.
	d, sess = deliver(t, lmtpfake.Script{
		StartTLS: true, PreTLSCaps: lmtpfake.DefaultCaps, Caps: []string{"ENHANCEDSTATUSCODES", "SIZE"},
	}, mode, message(t, body, "b\u00fcro@example.com"))
	checkResults(t, d, perm(ReasonSMTPUTF8, StageRcpt, 0, Enhanced{}))
	if slices.ContainsFunc(sess.Commands, func(c string) bool { return strings.HasPrefix(c, "MAIL") }) {
		t.Errorf("commands %q", sess.Commands)
	}
}
