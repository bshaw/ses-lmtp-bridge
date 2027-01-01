// SPDX-License-Identifier: MIT

package objstore_test

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"
	"testing/synctest"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"

	"github.com/bshaw/ses-lmtp-bridge/internal/awsclient"
	"github.com/bshaw/ses-lmtp-bridge/internal/objstore"
)

// slowS3 is an S3 that answers GetObject after headers, then sends one byte of the body every gap. Like the
// SDK's, both waits end when the request's context does.
type slowS3 struct {
	objstore.API
	headers, gap time.Duration
	size         int64
	closes       int             // times the body was closed
	closedLive   bool            // the context was still live at the last close
	ctx          context.Context //nolint:containedctx // The request's context, which ends the body read too.
}

func (f *slowS3) wait(d time.Duration) error {
	select {
	case <-time.After(d):
		return nil
	case <-f.ctx.Done():
		return fmt.Errorf("slowS3: %w", f.ctx.Err())
	}
}

func (f *slowS3) GetObject(
	ctx context.Context, _ *s3.GetObjectInput, _ ...func(*s3.Options),
) (*s3.GetObjectOutput, error) {
	f.ctx = ctx
	if err := f.wait(f.headers); err != nil {
		return nil, err
	}
	return &s3.GetObjectOutput{Body: &slowBody{f, f.size}, ContentLength: &f.size, ETag: aws.String(etag)}, nil
}

type slowBody struct {
	s3   *slowS3
	left int64
}

func (b *slowBody) Read(p []byte) (int, error) {
	if b.left == 0 {
		return 0, io.EOF
	}
	if err := b.s3.wait(b.s3.gap); err != nil {
		return 0, err
	}
	b.left--
	p[0] = 'x'
	return 1, nil
}

func (b *slowBody) Close() error {
	b.s3.closes++
	b.s3.closedLive = b.s3.ctx.Err() == nil
	return nil
}

const never = 24 * time.Hour

// TestGetStall checks that an S3 connection that goes silent fails the read as a network error, before the
// headers or in the middle of the body, instead of holding a worker until SQS's 12-hour limit (design §3.5).
func TestGetStall(t *testing.T) {
	t.Parallel()
	t.Run("headers", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			start := time.Now()
			obj, err := objstore.New(&slowS3{headers: never, size: 1}).Get(t.Context(), ref)
			if obj != nil {
				t.Error("Get returned an object")
			}
			checkStalled(t, start, err)
		})
	})
	t.Run("body", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			obj, err := objstore.New(&slowS3{gap: never, size: 1}).Get(t.Context(), ref)
			if err != nil {
				t.Fatal(err)
			}
			closeBody(t, obj)
			start := time.Now()
			_, err = io.ReadAll(obj.Body)
			checkStalled(t, start, err)
		})
	})
}

// TestGetSlow checks that only silence counts as a stall: a body that keeps arriving, however slowly, is read
// to its end, and so is one whose reader (a slow LMTP server) waits longer than StallTimeout between reads.
func TestGetSlow(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const almost = objstore.StallTimeout - time.Second
		obj, err := objstore.New(&slowS3{headers: almost, gap: almost, size: 5}).Get(t.Context(), ref)
		if err != nil {
			t.Fatal(err)
		}
		closeBody(t, obj)
		buf := make([]byte, 8)
		for range 5 {
			time.Sleep(2 * objstore.StallTimeout)
			if n, err := obj.Body.Read(buf); n != 1 || err != nil {
				t.Fatalf("Read = %d, %v; want 1, nil", n, err)
			}
		}
		// The bridge sends the final dot only after a bare io.EOF (design §3.6 step 1).
		if n, err := obj.Body.Read(buf); n != 0 || err != io.EOF {
			t.Errorf("last Read = %d, %v; want 0, io.EOF", n, err)
		}
	})
}

// TestGetCanceledMidBody checks that the caller's own cancellation, such as shutdown, isn't reported as a stall,
// and that Close ends the request.
func TestGetCanceledMidBody(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		f := &slowS3{gap: never, size: 1}
		obj, err := objstore.New(f).Get(ctx, ref)
		if err != nil {
			t.Fatal(err)
		}
		time.AfterFunc(time.Second, cancel)
		_, err = io.ReadAll(obj.Body)
		if !errors.Is(err, context.Canceled) || errors.Is(err, objstore.ErrStalled) {
			t.Errorf("Read = %v, want context.Canceled", err)
		}
		if err := obj.Body.Close(); err != nil {
			t.Error(err)
		}
	})
	synctest.Test(t, func(t *testing.T) {
		f := &slowS3{size: 1}
		obj, err := objstore.New(f).Get(t.Context(), ref)
		if err != nil {
			t.Fatal(err)
		}
		if err := obj.Body.Close(); err != nil || f.ctx.Err() == nil {
			t.Errorf("Close = %v, request context error %v; want nil and an ended context", err, f.ctx.Err())
		}
		// A body closed after its context has ended loses the connection instead of returning it to the pool.
		if f.closes != 1 || !f.closedLive {
			t.Errorf("S3 body closed %d times, context live %v; want once, before the context ends", f.closes, f.closedLive)
		}
	})
}

// silentServer dials in-memory connections to a server that reads one request, sends reply, and then sends nothing
// more until the client hangs up.
type silentServer struct {
	t      *testing.T
	reply  string
	dials  int
	closed chan struct{} // gets a value when the client hangs up
}

func (s *silentServer) dial(context.Context, string, string) (net.Conn, error) {
	s.dials++
	client, server := net.Pipe()
	go func() {
		defer func() { _ = server.Close() }()
		r := bufio.NewReader(server)
		if _, err := http.ReadRequest(r); err != nil {
			s.t.Errorf("request: %v", err)
			return
		}
		_, _ = io.WriteString(server, s.reply)
		_, _ = r.ReadByte()
		s.closed <- struct{}{}
	}()
	return client, nil
}

// TestGetStallSDK is TestGetStall through the real SDK and net/http, which slowS3 stands in for: a server that
// goes silent before the headers, or halfway through the body, ends the read as ErrStalled after StallTimeout,
// with no retry, and closes the connection. The connection is an in-memory pipe, so the minute is synctest's.
func TestGetStallSDK(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct{ reply, body string }{
		"headers": {},
		"body":    {"HTTP/1.1 200 OK\r\nETag: " + etag + "\r\nContent-Length: 100\r\n\r\nhalf", "half"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				srv := &silentServer{t: t, reply: tt.reply, closed: make(chan struct{}, 8)}
				s := objstore.New(s3.New(s3.Options{
					Region: "eu-west-1", BaseEndpoint: aws.String("http://s3.example.com"), UsePathStyle: true,
					Credentials: credentials.NewStaticCredentialsProvider("test-key-id", "test-secret", ""),
					HTTPClient:  &http.Client{Transport: &http.Transport{DialContext: srv.dial}},
				}))
				start := time.Now()
				got, err := readObject(t, s)
				if got != tt.body {
					t.Errorf("read %q, want %q", got, tt.body)
				}
				checkStalled(t, start, err)
				<-srv.closed
				if srv.dials != 1 {
					t.Errorf("%d connections, want 1", srv.dials)
				}
			})
		})
	}
}

// readObject gets the object and reads its body to the first error, if any.
func readObject(t *testing.T, s *objstore.Store) (string, error) {
	t.Helper()
	obj, err := s.Get(t.Context(), ref)
	if err != nil {
		return "", err //nolint:wrapcheck // The test checks the store's own error.
	}
	closeBody(t, obj)
	b, err := io.ReadAll(obj.Body)
	return string(b), err
}

// checkStalled checks that err reports a stall that began at start.
func checkStalled(t *testing.T, start time.Time, err error) {
	t.Helper()
	if !errors.Is(err, objstore.ErrStalled) || awsclient.Classify(err) != awsclient.ClassNetwork {
		t.Errorf("error = %v (class %v), want ErrStalled, class network", err, awsclient.Classify(err))
	}
	if d := time.Since(start); d != objstore.StallTimeout {
		t.Errorf("failed after %v, want %v", d, objstore.StallTimeout)
	}
}
