// SPDX-License-Identifier: MIT

package awsclient

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/sqs"
	"github.com/aws/smithy-go/logging"

	"github.com/bshaw/ses-lmtp-bridge/internal/pqtls"
)

// isolate clears every AWS_ variable and points the shared files at nothing, so the developer's or CI's AWS
// setup can't leak into a test. t.Setenv restores them afterwards.
func isolate(t *testing.T) {
	t.Helper()
	for _, kv := range os.Environ() {
		if k, _, _ := strings.Cut(kv, "="); strings.HasPrefix(k, "AWS_") {
			t.Setenv(k, "")
			if err := os.Unsetenv(k); err != nil {
				t.Fatal(err)
			}
		}
	}
	dir := t.TempDir()
	t.Setenv("AWS_CONFIG_FILE", filepath.Join(dir, "config"))
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(dir, "credentials"))
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
}

// server is a local HTTPS endpoint with a TLS configuration of the test's choice.
type server struct {
	*httptest.Server
	hits atomic.Int32
}

// Server TLS configurations the client must accept or refuse. The classical one stands for an AWS endpoint
// or proxy without ML-KEM; pqtls's tests also cover a TLS 1.2-only peer.
func pqServer() *tls.Config { return &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}} }

func classicalServer() *tls.Config {
	return &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}}
}

func newServer(t *testing.T, tlsConf func() *tls.Config, body, contentType string) *server {
	t.Helper()
	s := &server{}
	s.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		s.hits.Add(1)
		w.Header().Set("Content-Type", contentType)
		_, _ = w.Write([]byte(body))
	}))
	s.TLS = tlsConf()
	s.StartTLS()
	t.Cleanup(s.Close)
	return s
}

func (s *server) roots() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(s.Certificate())
	return p
}

var testCreds = config.WithCredentialsProvider(credentials.NewStaticCredentialsProvider("test-key-id", "test-secret", ""))

// oneAttempt stops the SDK retrying a refused handshake, which would only slow the test.
var oneAttempt = config.WithRetryMaxAttempts(1)

func mustNew(t *testing.T, roots *x509.CertPool, extra ...func(*config.LoadOptions) error) *Clients {
	t.Helper()
	cl, err := newClients(t.Context(), Options{Region: "eu-west-1", RootCAs: roots}, append([]func(*config.LoadOptions) error{oneAttempt}, extra...)...)
	if err != nil {
		t.Fatal(err)
	}
	return cl
}

// TestNew checks the region and that every client shares the PQ-only HTTP client (design §10).
func TestNew(t *testing.T) {
	isolate(t)
	t.Setenv("AWS_REGION", "us-east-2") // the configured region wins over the SDK's environment
	if _, err := New(t.Context(), Options{}); !errors.Is(err, ErrRegion) {
		t.Errorf("New without a region = %v, want ErrRegion", err)
	}
	cl, err := New(t.Context(), Options{Region: "eu-west-1"})
	if err != nil {
		t.Fatal(err)
	}
	if r := cl.SQS.Options().Region; r != "eu-west-1" {
		t.Errorf("SQS region %q", r)
	}
	if r := cl.S3.Options().Region; r != "eu-west-1" {
		t.Errorf("S3 region %q", r)
	}

	checkClients(t, cl)
}

// TestNewDefaultsMode checks the policy survives the SDK copying the HTTP client, which it does for a
// defaults mode other than legacy.
func TestNewDefaultsMode(t *testing.T) {
	isolate(t)
	t.Setenv("AWS_DEFAULTS_MODE", "standard")
	checkClients(t, mustNew(t, nil))
}

// checkClients checks what each SDK client's HTTP client does, not which object it is: the SDK may use a
// copy of the PQ-only client (design §10).
func checkClients(t *testing.T, cl *Clients) {
	t.Helper()
	// The SDK's default logger writes to stderr, outside internal/obs (design §5.2).
	if _, ok := cl.SQS.Options().Logger.(logging.Nop); !ok {
		t.Errorf("SQS logger %T, want logging.Nop", cl.SQS.Options().Logger)
	}
	if _, ok := cl.S3.Options().Logger.(logging.Nop); !ok {
		t.Errorf("S3 logger %T, want logging.Nop", cl.S3.Options().Logger)
	}
	for name, hc := range map[string]aws.HTTPClient{"sqs": cl.SQS.Options().HTTPClient, "s3": cl.S3.Options().HTTPClient} {
		t.Run(name, func(t *testing.T) {
			checkTLSConfig(t, hc)
			checkProxyRule(t, hc)
		})
	}
}

// checkProxyRule checks the transport's per-request rule: plain HTTP refused, and a credential endpoint
// never proxied.
func checkProxyRule(t *testing.T, hc aws.HTTPClient) {
	t.Helper()
	b, ok := hc.(interface{ GetTransport() *http.Transport })
	if !ok {
		t.Fatalf("HTTP client %T", hc)
	}
	tr := b.GetTransport()
	for raw, want := range map[string]error{"http://127.0.0.1/": ErrPlaintext, "http://169.254.170.2/": nil} {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, raw, nil)
		if u, err := tr.Proxy(req); !errors.Is(err, want) || u != nil {
			t.Errorf("Proxy(%s) = %v, %v; want no proxy and %v", raw, u, err, want)
		}
	}
}

// checkTLSConfig checks the PQ-only client's TLS settings and that VerifyConnection fails closed on
// anything but TLS 1.3 with the one group offered to AWS.
func checkTLSConfig(t *testing.T, hc aws.HTTPClient) {
	t.Helper()
	tr, ok := hc.(interface{ GetTransport() *http.Transport })
	if !ok {
		t.Fatalf("HTTP client %T", hc)
	}
	c := tr.GetTransport().TLSClientConfig
	if c.MinVersion != tls.VersionTLS13 || c.MaxVersion != tls.VersionTLS13 || len(c.CurvePreferences) != 1 ||
		c.CurvePreferences[0] != tls.X25519MLKEM768 || c.VerifyConnection == nil || c.InsecureSkipVerify ||
		c.ClientSessionCache != nil {
		t.Errorf("TLS config %+v", c)
	}
	for _, tc := range []struct {
		cs   tls.ConnectionState
		want error
	}{
		{tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.X25519MLKEM768}, nil},
		{tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.X25519}, pqtls.ErrNegotiated},
		{tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.SecP256r1MLKEM768}, pqtls.ErrNegotiated},
		{tls.ConnectionState{Version: tls.VersionTLS12, CurveID: tls.X25519MLKEM768}, pqtls.ErrNegotiated},
	} {
		if err := c.VerifyConnection(tc.cs); !errors.Is(err, tc.want) {
			t.Errorf("VerifyConnection(%x, %v) = %v, want %v", tc.cs.Version, tc.cs.CurveID, err, tc.want)
		}
	}
}

// TestVerificationAlwaysOn checks that a server the roots don't trust is refused, with and without a pool.
func TestVerificationAlwaysOn(t *testing.T) {
	for name, roots := range map[string]*x509.CertPool{"empty pool": x509.NewCertPool(), "system": nil} {
		t.Run(name, func(t *testing.T) {
			isolate(t)
			s := newServer(t, pqServer, `{"QueueUrls":[]}`, "application/x-amz-json-1.0")
			t.Setenv("AWS_ENDPOINT_URL_SQS", s.URL)
			err := sqsCall(t.Context(), mustNew(t, roots, testCreds))
			if _, ok := errors.AsType[*tls.CertificateVerificationError](err); !ok || s.hits.Load() != 0 {
				t.Errorf("err %v, hits %d; want a certificate error and no request", err, s.hits.Load())
			}
		})
	}
}

func sqsCall(ctx context.Context, cl *Clients) error {
	if _, err := cl.SQS.ListQueues(ctx, &sqs.ListQueuesInput{}); err != nil {
		return fmt.Errorf("list queues: %w", err)
	}
	return nil
}

func s3Call(ctx context.Context, cl *Clients) error {
	if _, err := cl.S3.ListBuckets(ctx, &s3.ListBucketsInput{}); err != nil {
		return fmt.Errorf("list buckets: %w", err)
	}
	return nil
}

// TestServicePolicy runs SQS and S3 calls against servers with and without ML-KEM (design §5.1, row 43).
func TestServicePolicy(t *testing.T) {
	services := []struct {
		name, env, body, ctype string
		call                   func(context.Context, *Clients) error
	}{
		{"sqs", "AWS_ENDPOINT_URL_SQS", `{"QueueUrls":[]}`, "application/x-amz-json-1.0", sqsCall},
		{"s3", "AWS_ENDPOINT_URL_S3", `<ListAllMyBucketsResult></ListAllMyBucketsResult>`, "application/xml", s3Call},
	}
	servers := []struct {
		name string
		opt  func() *tls.Config
		ok   bool
	}{{"pq", pqServer, true}, {"classical", classicalServer, false}}
	for _, svc := range services {
		for _, srv := range servers {
			t.Run(svc.name+"/"+srv.name, func(t *testing.T) {
				isolate(t)
				s := newServer(t, srv.opt, svc.body, svc.ctype)
				t.Setenv(svc.env, s.URL)
				err := svc.call(t.Context(), mustNew(t, s.roots(), testCreds))
				switch {
				case srv.ok && (err != nil || s.hits.Load() != 1):
					t.Errorf("err %v, hits %d", err, s.hits.Load())
				case !srv.ok && (Classify(err) != ClassTLSPolicy || s.hits.Load() != 0):
					t.Errorf("err %v (class %v), hits %d; want tls_policy and no request", err, Classify(err), s.hits.Load())
				}
			})
		}
	}
}

// TestPlainHTTPRefused checks that an http endpoint is refused before any connection, whatever sets it.
func TestPlainHTTPRefused(t *testing.T) {
	for _, env := range []string{"AWS_ENDPOINT_URL", "AWS_ENDPOINT_URL_SQS"} {
		t.Run(env, func(t *testing.T) {
			isolate(t)
			s := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				t.Error("plain HTTP request reached the server")
			}))
			t.Cleanup(s.Close)
			t.Setenv(env, s.URL)
			err := sqsCall(t.Context(), mustNew(t, nil, testCreds))
			if !errors.Is(err, ErrPlaintext) || Classify(err) != ClassTLSPolicy {
				t.Errorf("err %v (class %v), want ErrPlaintext", err, Classify(err))
			}
		})
	}
}

// TestCredentialProvidersUsePolicy checks the credential providers that make network calls: web identity
// through STS, and container credentials (ECS, EKS Pod Identity), which the SDK would otherwise give its
// own HTTP client.
func TestCredentialProvidersUsePolicy(t *testing.T) {
	const stsBody = `<AssumeRoleWithWebIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
<AssumeRoleWithWebIdentityResult><Credentials><AccessKeyId>test-sts-id</AccessKeyId>
<SecretAccessKey>test-sts-secret</SecretAccessKey><SessionToken>test-token</SessionToken>
<Expiration>2099-01-01T00:00:00Z</Expiration></Credentials></AssumeRoleWithWebIdentityResult>
</AssumeRoleWithWebIdentityResponse>`
	const containerBody = `{"AccessKeyId":"test-container-id","SecretAccessKey":"test-container-secret",
"Token":"test-token","Expiration":"2099-01-01T00:00:00Z"}`
	providers := []struct {
		name, body, ctype, wantID string
		env                       func(t *testing.T, url string) map[string]string
	}{
		{"web-identity", stsBody, "text/xml", "test-sts-id", func(t *testing.T, url string) map[string]string {
			t.Helper()
			token := filepath.Join(t.TempDir(), "token")
			if err := os.WriteFile(token, []byte("test-jwt"), 0o600); err != nil {
				t.Fatal(err)
			}
			return map[string]string{
				"AWS_WEB_IDENTITY_TOKEN_FILE": token,
				"AWS_ROLE_ARN":                "arn:aws:iam::123456789012:role/test",
				"AWS_ENDPOINT_URL_STS":        url,
			}
		}},
		{"container", containerBody, "application/json", "test-container-id", func(t *testing.T, url string) map[string]string {
			t.Helper()
			return map[string]string{"AWS_CONTAINER_CREDENTIALS_FULL_URI": url + "/creds"}
		}},
	}
	servers := []struct {
		name string
		opt  func() *tls.Config
		ok   bool
	}{{"pq", pqServer, true}, {"classical", classicalServer, false}}
	for _, p := range providers {
		for _, srv := range servers {
			t.Run(p.name+"/"+srv.name, func(t *testing.T) {
				isolate(t)
				s := newServer(t, srv.opt, p.body, p.ctype)
				for k, v := range p.env(t, s.URL) {
					t.Setenv(k, v)
				}
				cl := mustNew(t, s.roots())
				creds, err := cl.SQS.Options().Credentials.Retrieve(t.Context())
				switch {
				case srv.ok && (err != nil || creds.AccessKeyID != p.wantID):
					t.Errorf("err %v, key %q", err, creds.AccessKeyID)
				case !srv.ok && (Classify(err) != ClassTLSPolicy || s.hits.Load() != 0):
					t.Errorf("err %v (class %v), hits %d; want tls_policy and no request", err, Classify(err), s.hits.Load())
				}
			})
		}
	}
}

// TestCABundleRefused covers both ways to set a CA bundle (design §5.1).
func TestCABundleRefused(t *testing.T) {
	for _, via := range []string{"AWS_CA_BUNDLE", "ca_bundle"} {
		t.Run(via, func(t *testing.T) {
			isolate(t)
			s := newServer(t, pqServer, "", "text/plain")
			bundle := filepath.Join(t.TempDir(), "ca.pem")
			if err := os.WriteFile(bundle, pemCert(s), 0o600); err != nil {
				t.Fatal(err)
			}
			if via == "AWS_CA_BUNDLE" {
				t.Setenv("AWS_CA_BUNDLE", bundle)
			} else {
				cfgFile := filepath.Join(t.TempDir(), "config")
				if err := os.WriteFile(cfgFile, []byte("[default]\nca_bundle = "+bundle+"\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				t.Setenv("AWS_CONFIG_FILE", cfgFile)
			}
			if _, err := New(t.Context(), Options{Region: "eu-west-1"}); !errors.Is(err, ErrCABundle) {
				t.Errorf("New with %s = %v, want ErrCABundle", via, err)
			}
		})
	}
}

// TestCredentialPlainHTTPRefused checks that the credential providers that may use plain HTTP go through
// the same check: an IMDS or container endpoint that isn't a link-local credential host is refused before
// connecting (design §5.1). The SDK itself allows both loopback URLs.
func TestCredentialPlainHTTPRefused(t *testing.T) {
	for name, env := range map[string]func(url string) map[string]string{
		"imds": func(url string) map[string]string {
			return map[string]string{"AWS_EC2_METADATA_DISABLED": "false", "AWS_EC2_METADATA_SERVICE_ENDPOINT": url}
		},
		"container": func(url string) map[string]string {
			return map[string]string{"AWS_CONTAINER_CREDENTIALS_FULL_URI": url + "/creds"}
		},
	} {
		t.Run(name, func(t *testing.T) {
			isolate(t)
			var hits atomic.Int32
			s := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
			t.Cleanup(s.Close)
			for k, v := range env(s.URL) {
				t.Setenv(k, v)
			}
			// IMDS retries with backoff unless the config's retryer says otherwise.
			noRetry := config.WithRetryer(func() aws.Retryer { return aws.NopRetryer{} })
			_, err := mustNew(t, nil, noRetry).SQS.Options().Credentials.Retrieve(t.Context())
			if !errors.Is(err, ErrPlaintext) || Classify(err) != ClassTLSPolicy || hits.Load() != 0 {
				t.Errorf("err %v (class %v), hits %d; want ErrPlaintext and no request", err, Classify(err), hits.Load())
			}
		})
	}
}

// TestLoadError checks a load failure is ErrLoad and quotes no value (design §4).
func TestLoadError(t *testing.T) {
	isolate(t)
	t.Setenv("AWS_RETRY_MODE", "canary-retry-mode")
	_, err := New(t.Context(), Options{Region: "eu-west-1"})
	if !errors.Is(err, ErrLoad) || strings.Contains(err.Error(), "canary") {
		t.Errorf("New with a bad retry mode = %v, want ErrLoad without the value", err)
	}
}

// TestCredentialSourcesRefused checks the sources that write to disk or run a helper are refused at
// start-up (design §4), directly and behind an assumed role.
func TestCredentialSourcesRefused(t *testing.T) {
	for name, profile := range map[string]string{
		"sso": "sso_start_url = https://example.com/start\nsso_region = eu-west-1\n" +
			"sso_account_id = 123456789012\nsso_role_name = test\n",
		"sso-session": "sso_session = s\nsso_account_id = 123456789012\nsso_role_name = test\n" +
			"[sso-session s]\nsso_start_url = https://example.com/start\nsso_region = eu-west-1\n",
		"login":   "login_session = arn:aws:iam::123456789012:user/test\n",
		"process": "credential_process = /nonexistent/helper\n",
		"process-behind-role": "role_arn = arn:aws:iam::123456789012:role/test\nsource_profile = src\n" +
			"[profile src]\ncredential_process = /nonexistent/helper\n",
	} {
		t.Run(name, func(t *testing.T) {
			isolate(t)
			cfgFile := filepath.Join(t.TempDir(), "config")
			if err := os.WriteFile(cfgFile, []byte("[default]\n"+profile), 0o600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("AWS_CONFIG_FILE", cfgFile)
			if _, err := New(t.Context(), Options{Region: "eu-west-1"}); !errors.Is(err, ErrCredentialSource) {
				t.Errorf("New = %v, want ErrCredentialSource", err)
			}
		})
	}
}

// TestBearerTokenRefused checks a profile with static keys and an SSO session is refused: the SDK gives it a
// bearer-token provider whose refresh writes to disk.
func TestBearerTokenRefused(t *testing.T) {
	isolate(t)
	cfgFile := filepath.Join(t.TempDir(), "config")
	profile := "[default]\naws_access_key_id = test-key-id\naws_secret_access_key = test-secret\nsso_session = s\n" +
		"[sso-session s]\nsso_start_url = https://example.com/start\nsso_region = eu-west-1\n"
	if err := os.WriteFile(cfgFile, []byte(profile), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AWS_CONFIG_FILE", cfgFile)
	if _, err := New(t.Context(), Options{Region: "eu-west-1"}); !errors.Is(err, ErrCredentialSource) {
		t.Errorf("New = %v, want ErrCredentialSource", err)
	}
}

func TestCredentialErrorsSources(t *testing.T) {
	t.Parallel()
	static := credentials.NewStaticCredentialsProvider("test-key-id", "test-secret", "")
	if got := (credentialErrors{static}).ProviderSources(); len(got) != 1 || got[0] != aws.CredentialSourceCode {
		t.Errorf("sources %v, want the static provider's", got)
	}
	if got := (credentialErrors{aws.AnonymousCredentials{}}).ProviderSources(); got != nil {
		t.Errorf("sources %v, want none", got)
	}
}

// TestNoCredentials checks a real call without credentials is classed auth, not network (design §3.1).
func TestNoCredentials(t *testing.T) {
	isolate(t)
	s := newServer(t, pqServer, `{"QueueUrls":[]}`, "application/x-amz-json-1.0")
	t.Setenv("AWS_ENDPOINT_URL_SQS", s.URL)
	err := sqsCall(t.Context(), mustNew(t, s.roots()))
	if _, ok := errors.AsType[*CredentialError](err); !ok || Classify(err) != ClassAuth || s.hits.Load() != 0 {
		t.Errorf("err %v (class %v), hits %d; want a CredentialError classed auth", err, Classify(err), s.hits.Load())
	}
	if (&CredentialError{Err: errors.New("x")}).Error() != "awsclient: get credentials: x" {
		t.Error("CredentialError text")
	}
}

// TestProxyFunc checks which requests may use the environment's proxy.
func TestProxyFunc(t *testing.T) {
	t.Parallel()
	proxyURL := &url.URL{Scheme: "http", Host: "proxy.example.com:3128"}
	var asked atomic.Int32
	f := proxyFunc(func(*http.Request) (*url.URL, error) { asked.Add(1); return proxyURL, nil })
	for raw, want := range map[string]*url.URL{
		"https://sqs.eu-west-1.amazonaws.com/": proxyURL,
		"http://169.254.170.23/v1/credentials": nil,
		"http://169.254.169.254/latest/":       nil,
	} {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, raw, nil)
		if u, err := f(req); err != nil || u != want {
			t.Errorf("proxy for %s = %v, %v; want %v", raw, u, err, want)
		}
	}
	if asked.Load() != 1 {
		t.Errorf("environment consulted %d times, want only for https", asked.Load())
	}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://example.com/", nil)
	if u, err := f(req); !errors.Is(err, ErrPlaintext) || u != nil {
		t.Errorf("plain HTTP: %v, %v", u, err)
	}
}

func TestCheckURL(t *testing.T) {
	t.Parallel()
	for raw, want := range map[string]error{
		"https://sqs.eu-west-1.amazonaws.com/":    nil,
		"HTTPS://sqs.eu-west-1.amazonaws.com/":    nil,
		"http://169.254.169.254/latest/api/token": nil,
		"http://[fd00:ec2::254]/latest/api/token": nil,
		"http://169.254.170.2/v2/credentials/x":   nil,
		"http://169.254.170.23/v1/credentials":    nil,
		"http://[fd00:ec2::23]/v1/credentials":    nil,
		"http://169.254.169.254:80/":              nil,
		"http://sqs.eu-west-1.amazonaws.com/":     ErrPlaintext,
		"http://127.0.0.1/":                       ErrPlaintext,
		"http://localhost/":                       ErrPlaintext,
		"http://169.254.169.253/":                 ErrPlaintext,
		"http://[::ffff:169.254.169.254]/":        ErrPlaintext,
		"http://instance-data.ec2.internal/":      ErrPlaintext,
		"ftp://169.254.169.254/":                  ErrPlaintext,
		"ws://sqs.eu-west-1.amazonaws.com/":       ErrPlaintext,
		"":                                        ErrPlaintext,
	} {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if err := CheckURL(u); !errors.Is(err, want) {
			t.Errorf("CheckURL(%q) = %v, want %v", raw, err, want)
		}
	}
	// url.Parse lowercases the scheme; a URL built directly needn't be.
	for u, want := range map[url.URL]error{
		{Scheme: "HTTPS", Host: "sqs.eu-west-1.amazonaws.com"}: nil,
		{Scheme: "HTTP", Host: "169.254.170.2"}:                nil,
		{Scheme: "HTTP", Host: "127.0.0.1"}:                    ErrPlaintext,
	} {
		if err := CheckURL(&u); !errors.Is(err, want) {
			t.Errorf("CheckURL(%v) = %v, want %v", &u, err, want)
		}
	}
}

// TestCredentialHostsArePlainHTTPOnly guards the exception list (design §5.1): it may only shrink, and
// only to entries of this fixed set. Adding one changes invariant 6 and needs the owner.
func TestCredentialHostsArePlainHTTPOnly(t *testing.T) {
	t.Parallel()
	allowed := []string{"169.254.169.254", "fd00:ec2::254", "169.254.170.2", "169.254.170.23", "fd00:ec2::23"}
	for _, a := range credentialHosts {
		if !slices.Contains(allowed, a.String()) {
			t.Errorf("%v is not a documented link-local credential endpoint", a)
		}
	}
}

func TestGroupsIsFresh(t *testing.T) {
	t.Parallel()
	g := Groups()
	g[0] = tls.X25519
	if !slices.Equal(Groups(), []tls.CurveID{tls.X25519MLKEM768}) {
		t.Errorf("Groups() = %v after a caller changed its copy", Groups())
	}
}

func pemCert(s *server) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw})
}

var _ aws.HTTPClient = HTTPClient(nil)
