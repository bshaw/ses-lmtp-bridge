// SPDX-License-Identifier: MIT

// Package awsclient builds the AWS SDK clients the bridge uses (design §5.1, §6). Every request they make,
// credential lookups included, goes through one HTTP client that speaks only TLS 1.3 with ML-KEM hybrid key
// exchange (invariant 6) and refuses plain HTTP except to the link-local AWS credential endpoints.
package awsclient

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials/endpointcreds"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/sqs"
	"github.com/aws/smithy-go/logging"

	"github.com/bshaw/ses-lmtp-bridge/internal/pqtls"
)

// Groups returns the key exchanges offered to AWS: X25519MLKEM768, which AWS endpoints negotiate (design
// §5.1). It returns a fresh slice, so no caller can change the policy.
func Groups() []tls.CurveID { return []tls.CurveID{tls.X25519MLKEM768} }

var (
	// ErrRegion is an empty Options.Region.
	ErrRegion = errors.New("awsclient: region is required")
	// ErrPlaintext is a request over plain HTTP to anything but a link-local AWS credential endpoint.
	ErrPlaintext = errors.New("awsclient: plain HTTP is allowed only to the link-local AWS credential endpoints")
	// ErrCABundle is a CA bundle set in the AWS configuration (AWS_CA_BUNDLE or ca_bundle). The SDK would
	// apply it to some clients and not others; SSL_CERT_FILE covers them all.
	ErrCABundle = errors.New("awsclient: AWS_CA_BUNDLE and ca_bundle are unsupported; use SSL_CERT_FILE")
	// ErrCredentialSource is a credential source the bridge refuses (design §4): SSO and login sessions
	// write token caches to disk (invariant 7), and credential_process runs a helper whose network traffic
	// is outside the PQ policy (invariant 6).
	ErrCredentialSource = errors.New("awsclient: SSO, login and credential_process credentials are unsupported")
	// ErrLoad is any other failure to load the SDK configuration. Its cause isn't kept: SDK load errors can
	// quote environment and file values (design §4).
	ErrLoad = errors.New("awsclient: can't load the AWS configuration (environment or shared config files)")
)

// refusedSources are the credential sources behind ErrCredentialSource.
var refusedSources = []aws.CredentialSource{
	aws.CredentialSourceSSO, aws.CredentialSourceSSOLegacy, aws.CredentialSourceProfileSSO,
	aws.CredentialSourceProfileSSOLegacy, aws.CredentialSourceLogin, aws.CredentialSourceProfileLogin,
	aws.CredentialSourceProcess, aws.CredentialSourceProfileProcess,
}

// credentialHosts are the link-local credential endpoints that serve plain HTTP by design (design §5.1):
// instance metadata (IPv4 and IPv6), ECS container credentials, and EKS Pod Identity (IPv4 and IPv6).
var credentialHosts = []netip.Addr{
	netip.MustParseAddr("169.254.169.254"),
	netip.MustParseAddr("fd00:ec2::254"),
	netip.MustParseAddr("169.254.170.2"),
	netip.MustParseAddr("169.254.170.23"),
	netip.MustParseAddr("fd00:ec2::23"),
}

// Options configures New.
type Options struct {
	// Region is the AWS region, always explicit (design §4).
	Region string
	// RootCAs verifies AWS endpoints; nil means the system roots, which SSL_CERT_FILE and SSL_CERT_DIR set.
	RootCAs *x509.CertPool
}

// Clients are the SDK clients. Every one of them, and every credential provider, uses the PQ-only HTTP
// client or a copy the SDK makes of it, which keeps its TLS configuration and proxy rule.
//
// Errors from these clients can carry request URLs (bucket, object key), server message text and response
// snippets. Callers log only Classify, Code, Status and the request ID, never the error or its text
// (design §5.2).
type Clients struct {
	SQS *sqs.Client
	S3  *s3.Client
}

// New loads the SDK's default configuration (environment, shared files, default credential chain) with the
// PQ-only HTTP client and builds the SQS and S3 clients.
func New(ctx context.Context, opts Options) (*Clients, error) {
	return newClients(ctx, opts)
}

func newClients(ctx context.Context, opts Options, extra ...func(*config.LoadOptions) error) (*Clients, error) {
	if opts.Region == "" {
		return nil, ErrRegion
	}
	hc := HTTPClient(opts.RootCAs)
	loadOpts := append([]func(*config.LoadOptions) error{
		config.WithRegion(opts.Region),
		config.WithHTTPClient(hc),
		// Container credentials (ECS, EKS Pod Identity) build their own HTTP client unless given one.
		config.WithEndpointCredentialOptions(func(o *endpointcreds.Options) { o.HTTPClient = hc }),
		// The SDK's default logger writes plain text to stderr, outside internal/obs (design §5.2).
		config.WithLogger(logging.Nop{}),
	}, extra...)
	cfg, err := config.LoadDefaultConfig(ctx, loadOpts...)
	if err != nil {
		return nil, ErrLoad
	}
	// A CA bundle makes the SDK replace the HTTP client with a copy that it changes; container credentials
	// would keep the original, so the two would trust different roots.
	if cfg.HTTPClient != hc {
		return nil, ErrCABundle
	}
	if src, ok := cfg.Credentials.(aws.CredentialProviderSource); ok {
		for _, s := range src.ProviderSources() {
			if slices.Contains(refusedSources, s) {
				return nil, ErrCredentialSource
			}
		}
	}
	// A profile with an SSO session also gets a bearer-token provider, whose refresh writes to disk.
	if cfg.BearerAuthTokenProvider != nil {
		return nil, ErrCredentialSource
	}
	if cfg.Credentials != nil {
		cfg.Credentials = aws.NewCredentialsCache(credentialErrors{cfg.Credentials})
	}
	return &Clients{SQS: sqs.NewFromConfig(cfg), S3: s3.NewFromConfig(cfg)}, nil
}

// CredentialError is a failure to get credentials before a request was sent. The SDK's service clients
// wrap such failures in plain fmt errors, so without this type they would look like network errors.
type CredentialError struct{ Err error }

func (e *CredentialError) Error() string { return "awsclient: get credentials: " + e.Err.Error() }

func (e *CredentialError) Unwrap() error { return e.Err }

// credentialErrors marks every error from a credential provider as a CredentialError.
type credentialErrors struct{ aws.CredentialsProvider }

// ProviderSources forwards the wrapped provider's sources, which the SDK reports in its user agent.
func (p credentialErrors) ProviderSources() []aws.CredentialSource {
	if src, ok := p.CredentialsProvider.(aws.CredentialProviderSource); ok {
		return src.ProviderSources()
	}
	return nil
}

func (p credentialErrors) Retrieve(ctx context.Context) (aws.Credentials, error) {
	c, err := p.CredentialsProvider.Retrieve(ctx)
	if err != nil {
		return c, &CredentialError{Err: err}
	}
	return c, nil
}

// HTTPClient returns the PQ-only HTTP client: the SDK's defaults (timeouts, HTTP/2), TLS 1.3 with Groups
// only, a handshake that fails closed outside them, and plain HTTP refused except to the link-local
// credential endpoints. HTTPS requests may use a proxy from the environment (HTTPS_PROXY): a CONNECT tunnel
// keeps TLS end to end, and an https:// proxy is held to the same TLS policy. Plain-HTTP credential requests
// never use a proxy, so they never leave the link.
func HTTPClient(roots *x509.CertPool) *awshttp.BuildableClient {
	groups := Groups()
	return awshttp.NewBuildableClient().WithTransportOptions(func(tr *http.Transport) {
		c := pqtls.Config(groups)
		c.RootCAs = roots
		c.VerifyConnection = func(cs tls.ConnectionState) error { return pqtls.Check(cs, groups) }
		tr.TLSClientConfig = c
		tr.Proxy = proxyFunc(http.ProxyFromEnvironment)
	})
}

// proxyFunc checks every request's URL and chooses its proxy. The transport consults Proxy for every
// request before it connects, and an error aborts the request, so this is where the scheme is checked.
func proxyFunc(fromEnv func(*http.Request) (*url.URL, error)) func(*http.Request) (*url.URL, error) {
	return func(req *http.Request) (*url.URL, error) {
		if err := CheckURL(req.URL); err != nil {
			return nil, err
		}
		if !strings.EqualFold(req.URL.Scheme, "https") {
			return nil, nil // a link-local credential endpoint: never proxied
		}
		return fromEnv(req)
	}
}

// CheckURL allows https, and plain http only to a link-local AWS credential endpoint named by IP address.
func CheckURL(u *url.URL) error {
	switch strings.ToLower(u.Scheme) {
	case "https":
		return nil
	case "http":
		if addr, err := netip.ParseAddr(u.Hostname()); err == nil && slices.Contains(credentialHosts, addr) {
			return nil
		}
	}
	return ErrPlaintext
}
