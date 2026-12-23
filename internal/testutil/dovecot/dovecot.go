// SPDX-License-Identifier: MIT

// Package dovecot runs Dovecot's LMTP server for integration tests (design §10), with one of five test
// profiles. Each server has its own CA and accepts LMTPS with TLS 1.3 and ML-KEM key exchange only.
//
// The test users are alice, carol and bob.ünicode, which accept mail, and full, whose mailbox holds the
// one message its quota allows, all at example.com. Any other user doesn't exist.
package dovecot

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"embed"
	"maps"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/bshaw/ses-lmtp-bridge/internal/testutil/container"
	"github.com/bshaw/ses-lmtp-bridge/internal/testutil/testcert"
)

// Image is Dovecot's own image, pinned by digest. SESLMTP_DOVECOT_IMAGE overrides it.
const Image = "docker.io/dovecot/dovecot:2.4.5@sha256:2564985c2ab4ed7e6390256ce6ecbe771c9a346241bc9e56f7d10585c7b51aa4"

// ServerName is the name in the server certificate.
const ServerName = "dovecot.example.net"

// Profile selects the server's settings.
type Profile string

// Profiles.
const (
	Default   Profile = "default"   // quota checked after DATA, a full mailbox is 552 5.2.2, no size limit
	RcptCheck Profile = "rcptcheck" // quota checked at RCPT
	Limits    Profile = "limits"    // messages over 1 KiB rejected; LHLO advertises SIZE 1024
	TempFail  Profile = "tempfail"  // a full mailbox is 452 4.2.2
	LMTPTLS   Profile = "lmtptls"   // as Default, but only LMTP is limited to PQ TLS, not IMAPS
)

// settings are the values each profile must show in doveconf, besides the TLS settings every profile
// shares: the self-check that the profile applied.
var settings = map[Profile]map[string]string{
	Default:   {"lmtp_rcpt_check_quota": "no", "quota_full_tempfail": "no", "quota_mail_size": "unlimited"},
	RcptCheck: {"lmtp_rcpt_check_quota": "yes", "quota_full_tempfail": "no", "quota_mail_size": "unlimited"},
	Limits:    {"lmtp_rcpt_check_quota": "no", "quota_full_tempfail": "no", "quota_mail_size": "1k"},
	TempFail:  {"lmtp_rcpt_check_quota": "no", "quota_full_tempfail": "yes", "quota_mail_size": "unlimited"},
	LMTPTLS:   {"lmtp_rcpt_check_quota": "no", "quota_full_tempfail": "no", "quota_mail_size": "unlimited"},
}

// Groups are the key exchange groups the server accepts.
var Groups = []tls.CurveID{tls.X25519MLKEM768}

const (
	port      = 31024 // LMTPS
	imapsPort = 31993
	confDir   = "/etc/dovecot/conf.d/"
	vmail     = 1000 // the image's vmail user and group
	users     = "alice@example.com:::::::\n" +
		"carol@example.com:::::::\n" +
		"bob.ünicode@example.com:::::::\n" +
		"full@example.com:::::::userdb_quota_message_count=1\n"
)

//go:embed conf/*.conf
var conf embed.FS

// Server is a running Dovecot.
type Server struct {
	Addr      string // the LMTPS port on 127.0.0.1
	IMAPSAddr string // the IMAPS port on 127.0.0.1
	RootCAs   *x509.CertPool
	CAPEM     []byte // the CA that RootCAs holds, for a client in another container
	c         *container.Container
}

// Start runs Dovecot with profile p for the rest of the test, and checks that the profile applied.
func Start(tb testing.TB, p Profile) *Server {
	tb.Helper()
	profile, ok := settings[p]
	if !ok {
		tb.Fatalf("dovecot: unknown profile %q", p)
	}
	want := map[string]string{"ssl_min_protocol": "TLSv1.3", "ssl_curve_list": "X25519MLKEM768"}
	maps.Copy(want, profile)
	image := Image
	if v := os.Getenv("SESLMTP_DOVECOT_IMAGE"); v != "" {
		image = v
	}
	cert := testcert.New(tb, ServerName)
	tlsConf := "conf/tls-server.conf"
	if p == LMTPTLS {
		tlsConf = "conf/tls-lmtp.conf"
	}
	files := []container.File{
		{Path: confDir + "zz-seslmtp-base.conf", Contents: read(tb, "conf/base.conf")},
		{Path: confDir + "zz-seslmtp-tls.conf", Contents: read(tb, tlsConf)},
		{Path: "/etc/dovecot/test-users", Contents: []byte(users)},
		{Path: "/etc/dovecot/ssl/tls.crt", Contents: cert.CertPEM, UID: vmail, GID: vmail},
		{Path: "/etc/dovecot/ssl/tls.key", Contents: cert.KeyPEM, Mode: 0o600, UID: vmail, GID: vmail},
	}
	if p != Default && p != LMTPTLS {
		files = append(files, container.File{
			Path: confDir + "zz-seslmtp-profile.conf", Contents: read(tb, "conf/profile-"+string(p)+".conf"),
		})
	}
	// The image gives its service binaries cap_sys_chroot as a file capability (its confined mode), and
	// the kernel refuses to run them unless the container may hold it.
	c := container.Start(tb, container.Spec{
		Image: image, Ports: []int{port, imapsPort}, Files: files,
		Options: []string{"--cap-add", "SYS_CHROOT"},
	})
	s := &Server{
		Addr: c.Addr(port), IMAPSAddr: c.Addr(imapsPort), RootCAs: cert.RootCAs, CAPEM: cert.CAPEM, c: c,
	}
	s.waitReady(tb, c)
	checkSettings(tb, c, want)
	fill(tb, c)
	return s
}

// fill saves the one message full's quota allows, so that its quota is already used up when a delivery
// starts: lmtp_rcpt_check_quota only rejects a recipient that is over quota before the message arrives.
func fill(tb testing.TB, c *container.Container) {
	tb.Helper()
	msg := strings.NewReader("From: sender@example.net\r\nSubject: fill\r\n\r\nfill\r\n")
	if _, err := c.Exec(msg, "/dovecot/bin/doveadm", "save", "-u", "full@example.com"); err != nil {
		tb.Fatalf("dovecot: fill full's mailbox: %v", err)
	}
}

func read(tb testing.TB, name string) []byte {
	tb.Helper()
	b, err := conf.ReadFile(name)
	if err != nil {
		tb.Fatal(err)
	}
	return b
}

// waitReady waits for a PQ handshake and a 220 greeting.
func (s *Server) waitReady(tb testing.TB, c *container.Container) {
	tb.Helper()
	cfg := s.tlsConfig()
	deadline := time.Now().Add(time.Minute)
	for {
		_, err := greet(tb.Context(), s.Addr, cfg, false)
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			tb.Fatalf("dovecot: not ready within a minute: %v\n%s", err, c.Logs())
		}
		time.Sleep(200 * time.Millisecond)
	}
}

type notReadyError string

func (e notReadyError) Error() string { return "dovecot: " + string(e) }

// greet completes a handshake and reads the greeting. If lhlo is true, it also sends LHLO and returns the
// capability keywords from the reply.
func greet(ctx context.Context, addr string, cfg *tls.Config, lhlo bool) ([]string, error) {
	d := tls.Dialer{NetDialer: &net.Dialer{Timeout: 2 * time.Second}, Config: cfg}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return nil, err
	}
	r := bufio.NewReader(conn)
	line, err := r.ReadString('\n')
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(line, "220 ") {
		return nil, notReadyError("unexpected greeting")
	}
	var caps []string
	if lhlo {
		if _, err := conn.Write([]byte("LHLO bridge.example.net\r\n")); err != nil {
			return nil, err
		}
		if caps, err = readCaps(r); err != nil {
			return nil, err
		}
	}
	_, _ = conn.Write([]byte("QUIT\r\n"))
	return caps, nil
}

// readCaps reads an LHLO reply and returns its keywords; the first line is the server's name.
func readCaps(r *bufio.Reader) ([]string, error) {
	var caps []string
	for first := true; ; first = false {
		line, err := r.ReadString('\n')
		if err != nil {
			return nil, err
		}
		if len(line) < 4 || line[:3] != "250" {
			return nil, notReadyError("LHLO refused")
		}
		if !first {
			caps = append(caps, strings.TrimRight(line[4:], "\r\n"))
		}
		if line[3] == ' ' {
			return caps, nil
		}
	}
}

// Caps returns the capability keywords the server advertises after LHLO, in its order.
func (s *Server) Caps(tb testing.TB) []string {
	tb.Helper()
	caps, err := greet(tb.Context(), s.Addr, s.tlsConfig(), true)
	if err != nil {
		tb.Fatalf("dovecot: LHLO: %v", err)
	}
	return caps
}

func (s *Server) tlsConfig() *tls.Config {
	return &tls.Config{
		RootCAs: s.RootCAs, ServerName: ServerName, MinVersion: tls.VersionTLS13, CurvePreferences: Groups,
	}
}

// checkSettings fails the test unless doveconf shows every wanted value as LMTP sees it. Without the filter,
// doveconf leaves out what a protocol lmtp block sets.
func checkSettings(tb testing.TB, c *container.Container, want map[string]string) {
	tb.Helper()
	args := []string{"/dovecot/bin/doveconf", "-f", "protocol=lmtp"}
	for k := range want {
		args = append(args, k)
	}
	out, err := c.Exec(nil, args...)
	if err != nil {
		tb.Fatalf("dovecot: doveconf: %v", err)
	}
	got := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		if k, v, ok := strings.Cut(sc.Text(), " = "); ok {
			got[k] = v
		}
	}
	var bad []string
	for k, v := range want {
		if got[k] != v {
			bad = append(bad, k+" = "+strconv.Quote(got[k])+", want "+strconv.Quote(v))
		}
	}
	if len(bad) > 0 {
		slices.Sort(bad)
		tb.Fatalf("dovecot: the profile didn't apply: %s", strings.Join(bad, "; "))
	}
}

// Messages returns the full text of every message in user's INBOX, in the order they were saved.
func (s *Server) Messages(tb testing.TB, user string) []string {
	tb.Helper()
	uids, err := s.c.Exec(nil, "/dovecot/bin/doveadm", "search", "-u", user, "mailbox", "INBOX", "ALL")
	if err != nil {
		tb.Fatalf("dovecot: search %s: %v", user, err)
	}
	var msgs []string
	for line := range strings.Lines(string(uids)) {
		// Each line is "<mailbox GUID> <UID>".
		_, uid, ok := strings.Cut(strings.TrimSpace(line), " ")
		if !ok {
			continue
		}
		text, err := s.c.Exec(nil, "/dovecot/bin/doveadm", "fetch", "-u", user, "text", "mailbox", "INBOX", "uid", uid)
		if err != nil {
			tb.Fatalf("dovecot: fetch %s: %v", user, err)
		}
		// doveadm prints "text:" on a line of its own before the message.
		msgs = append(msgs, strings.TrimPrefix(string(text), "text:\n"))
	}
	return msgs
}
