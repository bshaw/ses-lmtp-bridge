// SPDX-License-Identifier: MIT

package awsclient

import (
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
)

// net/http reads the proxy variables once per process, so the proxy is set for the whole test binary,
// before any request. Loopback targets bypass it, so only tests that name example.com go through it.
var proxy struct {
	classical atomic.Bool            // offer only classical groups to the client
	target    atomic.Pointer[string] // where a CONNECT is tunnelled
	connects  atomic.Int32           // CONNECT requests received
	host      atomic.Pointer[string] // the last CONNECT's authority
	srv       *httptest.Server       // an HTTPS proxy, so the client's TLS policy applies to it too
}

func TestMain(m *testing.M) {
	proxy.srv = httptest.NewUnstartedServer(http.HandlerFunc(connectHandler))
	proxy.srv.TLS = pqServer()
	proxy.srv.StartTLS()
	pq := proxy.srv.TLS.Clone()
	classical := proxy.srv.TLS.Clone()
	classical.CurvePreferences = classicalServer().CurvePreferences
	proxy.srv.TLS.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		if proxy.classical.Load() {
			return classical, nil
		}
		return pq, nil
	}
	for _, k := range []string{"HTTP_PROXY", "http_proxy", "https_proxy", "NO_PROXY", "no_proxy", "ALL_PROXY", "all_proxy"} {
		_ = os.Unsetenv(k)
	}
	_ = os.Setenv("HTTPS_PROXY", proxy.srv.URL)
	code := m.Run()
	proxy.srv.Close()
	os.Exit(code)
}

// connectHandler tunnels a CONNECT to proxy.target without looking inside, as a CONNECT proxy does.
func connectHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect {
		http.Error(w, "CONNECT only", http.StatusMethodNotAllowed)
		return
	}
	proxy.connects.Add(1)
	host := r.Host
	proxy.host.Store(&host)
	target := proxy.target.Load()
	if target == nil {
		http.Error(w, "no target", http.StatusBadGateway)
		return
	}
	up, err := (&net.Dialer{}).DialContext(r.Context(), "tcp", *target)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		_ = up.Close()
		http.Error(w, "no hijack", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusOK)
	down, buf, err := hj.Hijack()
	if err != nil {
		_ = up.Close()
		return
	}
	go func() {
		_, _ = io.Copy(up, buf)
		_ = up.Close()
	}()
	_, _ = io.Copy(down, up)
	_ = down.Close()
}

// TestHTTPSProxy checks that HTTPS_PROXY is honoured with TLS end to end (design §5.1), and that a target or
// a proxy without ML-KEM is a tls_policy error (design §9 row 43).
func TestHTTPSProxy(t *testing.T) {
	tests := []struct {
		name           string
		target         func() *tls.Config
		classicalProxy bool
		ok             bool
		connects       int32
	}{
		{"pq", pqServer, false, true, 1},
		{"classical target", classicalServer, false, false, 1},
		{"classical proxy", pqServer, true, false, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			isolate(t)
			s := newServer(t, tc.target, `{"QueueUrls":[]}`, "application/x-amz-json-1.0")
			addr := s.Listener.Addr().String()
			proxy.target.Store(&addr)
			proxy.classical.Store(tc.classicalProxy)
			proxy.connects.Store(0)
			proxy.host.Store(nil)
			t.Cleanup(func() { proxy.classical.Store(false); proxy.target.Store(nil) })
			// example.com is in the httptest certificate; it's never resolved, because the proxy dials the
			// target itself.
			t.Setenv("AWS_ENDPOINT_URL_SQS", "https://example.com")
			err := sqsCall(t.Context(), mustNew(t, s.roots(), testCreds))
			if got := proxy.connects.Load(); got != tc.connects {
				t.Errorf("proxy saw %d CONNECTs, want %d", got, tc.connects)
			}
			if tc.connects > 0 {
				if h := proxy.host.Load(); h == nil || *h != "example.com:443" {
					t.Errorf("CONNECT authority %v, want example.com:443", h)
				}
			}
			switch {
			case tc.ok && (err != nil || s.hits.Load() != 1):
				t.Errorf("err %v, hits %d", err, s.hits.Load())
			case !tc.ok && (err == nil || s.hits.Load() != 0):
				t.Errorf("err %v, hits %d; want an error and no request", err, s.hits.Load())
			// A classical proxy's alert arrives wrapped in a "proxyconnect" *net.OpError (design §9 row 43).
			case !tc.ok && Classify(err) != ClassTLSPolicy:
				t.Errorf("err %v (class %v), want tls_policy", err, Classify(err))
			}
		})
	}
}
