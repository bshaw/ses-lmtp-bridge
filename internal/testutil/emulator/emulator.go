// SPDX-License-Identifier: MIT

// Package emulator runs the AWS Emulator (test/images/aws-emulator) for integration tests (design §10).
//
// Clients reach it only through a TLS proxy that accepts TLS 1.3 with ML-KEM key exchange and nothing
// else. The emulator itself also accepts classical key exchange, so without the proxy a client path that
// skipped the PQ-only transport would still pass (invariant 6). The proxy is also the fault injector:
// SetFaults makes it throttle, fail, drop connections, delay or skew the clock, request by request.
package emulator

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/bshaw/ses-lmtp-bridge/internal/testutil/container"
)

// Image is the emulator image that the testenv-images workflow built from test/images/aws-emulator
// and signed, pinned by digest (design §10). SESLMTP_EMULATOR_IMAGE overrides it, for example with
// a local build.
// It stays on one line: CI reads it to verify the image's signature.
const Image = "ghcr.io/bshaw/ses-lmtp-bridge-testenv/aws-emulator:1.0.1312.1@sha256:805a5810b17afbd0d63df91c23a58f6687ba147466c1d58786350339d65b965c"

const (
	port = 9297
	home = "/var/lib/aws-emulator/.aws/emulator/9297/"
)

// Groups are the only key exchange groups the proxy accepts.
var Groups = []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}

// Emulator is a running emulator behind the PQ-only proxy.
type Emulator struct {
	// URL is the proxy's endpoint, https://127.0.0.1:<port>.
	URL string
	// RootCAs and CAPEM verify the proxy.
	RootCAs *x509.CertPool
	CAPEM   []byte
	// Region, AccessKeyID and SecretAccessKey are this run's settings; the keys are generated per run.
	Region          string
	AccessKeyID     string
	SecretAccessKey string

	proxy *proxy
}

// Start runs an emulator and its proxy for the rest of the test.
func Start(tb testing.TB) *Emulator {
	tb.Helper()
	image := Image
	if v := os.Getenv("SESLMTP_EMULATOR_IMAGE"); v != "" {
		image = v
	}
	c := container.Start(tb, container.Spec{Image: image, Ports: []int{port}})
	has := func(keys ...string) func([]byte) bool {
		return func(b []byte) bool {
			// A last line without its newline may still be being written.
			if !bytes.HasSuffix(b, []byte("\n")) {
				return false
			}
			m := ini(b)
			for _, k := range keys {
				if m[k] == "" {
					return false
				}
			}
			return true
		}
	}
	keys := ini(c.WaitFile(home+"emulator_credentials", time.Minute, has("aws_access_key_id", "aws_secret_access_key")))
	c.Redact(keys["aws_secret_access_key"])
	settings := ini(c.WaitFile(home+"config", time.Minute, has("region")))
	upstreamRoots := x509.NewCertPool()
	c.WaitFile(home+"ca.pem", time.Minute, upstreamRoots.AppendCertsFromPEM)
	upstream := &tls.Config{
		RootCAs: upstreamRoots, ServerName: "127.0.0.1",
		MinVersion: tls.VersionTLS13, CurvePreferences: Groups,
	}
	e := &Emulator{
		Region: settings["region"], AccessKeyID: keys["aws_access_key_id"], SecretAccessKey: keys["aws_secret_access_key"],
	}
	waitHealthy(tb, c, upstream, c.Addr(port))
	p := startProxy(tb, c.Addr(port), upstream)
	e.URL, e.RootCAs, e.CAPEM, e.proxy = "https://"+p.addr, p.roots, p.caPEM, p
	return e
}

// ini reads key = value lines, ignoring sections and indented sub-keys.
func ini(b []byte) map[string]string {
	m := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line := sc.Text()
		if line == "" || line[0] == ' ' || line[0] == '\t' || line[0] == '[' {
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok {
			m[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return m
}

func waitHealthy(tb testing.TB, c *container.Container, cfg *tls.Config, addr string) {
	tb.Helper()
	hc := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg}}
	defer hc.CloseIdleConnections()
	deadline := time.Now().Add(time.Minute)
	for {
		ctx, cancel := context.WithTimeout(tb.Context(), 2*time.Second)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+addr+"/__admin/health", http.NoBody)
		if err != nil {
			cancel()
			tb.Fatal(err)
		}
		resp, err := hc.Do(req)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				cancel()
				return
			}
		}
		cancel()
		if time.Now().After(deadline) {
			tb.Fatalf("emulator: not healthy within a minute: %v\n%s", err, c.Logs())
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// serverCert makes a one-off CA and a certificate for 127.0.0.1 signed by it.
func serverCert(tb testing.TB) (tls.Certificate, *x509.CertPool, []byte) {
	tb.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		tb.Fatal(err)
	}
	now := time.Now()
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "seslmtp emulator proxy CA"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		tb.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		tb.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		tb.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "127.0.0.1"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{netip.MustParseAddr("127.0.0.1").AsSlice()},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		tb.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, roots, caPEM
}
