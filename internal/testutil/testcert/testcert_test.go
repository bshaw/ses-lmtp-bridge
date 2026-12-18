// SPDX-License-Identifier: MIT

package testcert_test

import (
	"crypto/tls"
	"crypto/x509"
	"testing"

	"github.com/bshaw/ses-lmtp-bridge/internal/testutil/testcert"
)

func TestNew(t *testing.T) {
	t.Parallel()
	p := testcert.New(t, "server.example.net")
	pair, err := tls.X509KeyPair(p.CertPEM, p.KeyPEM)
	if err != nil {
		t.Fatalf("PEM pair: %v", err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	opts := x509.VerifyOptions{Roots: p.RootCAs, DNSName: "server.example.net"}
	if _, err := leaf.Verify(opts); err != nil {
		t.Errorf("verify: %v", err)
	}
	opts.DNSName = "other.example.net"
	if _, err := leaf.Verify(opts); err == nil {
		t.Error("certificate verified for another name")
	}
}
