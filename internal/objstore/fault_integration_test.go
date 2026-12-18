// SPDX-License-Identifier: MIT

//go:build integration

package objstore_test

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/s3"

	"github.com/bshaw/ses-lmtp-bridge/internal/objstore"
	"github.com/bshaw/ses-lmtp-bridge/internal/progress"
	"github.com/bshaw/ses-lmtp-bridge/internal/testutil/emulator"
)

// onFirst applies f to the first request match accepts and forwards everything else. It counts the
// requests match accepts.
func onFirst(e *emulator.Emulator, f emulator.Fault, match func(*http.Request) bool) *atomic.Int32 {
	var n atomic.Int32
	e.SetFaults(func(r *http.Request) emulator.Fault {
		if !match(r) {
			return emulator.Fault{}
		}
		if n.Add(1) == 1 {
			return f
		}
		return emulator.Fault{}
	})
	return &n
}

// tagging reports a request to an object's tagging subresource.
func tagging(r *http.Request) bool { return r.URL.Query().Has("tagging") }

// A conditional delete that took effect but lost its response is retried, finds the object gone and counts
// as deleted (design §3.7), so completion never stalls on a delete that already happened.
func TestIntegrationFaultDeleteLostResponse(t *testing.T) {
	t.Parallel()
	e, s, c, bucket := faultStore(t)
	ref := objstore.Ref{Bucket: bucket, Key: "mail/0000000000000001"}
	etag := put(t, c, &s3.PutObjectInput{Bucket: &ref.Bucket, Key: &ref.Key, Body: strings.NewReader("m")})
	deletes := onFirst(e, emulator.Fault{Action: emulator.DropAfter}, func(r *http.Request) bool {
		return r.Method == http.MethodDelete
	})
	defer e.SetFaults(nil)
	if err := s.Delete(t.Context(), ref, etag); err != nil {
		t.Errorf("Delete after a lost response = %v, want nil", err)
	}
	if n := deletes.Load(); n < 2 {
		t.Errorf("%d DeleteObject attempts, want the dropped one and a retry", n)
	}
	if _, err := s.Head(t.Context(), ref); !errors.Is(err, objstore.ErrNoSuchKey) {
		t.Errorf("Head after Delete = %v, want ErrNoSuchKey", err)
	}
}

// A tag write that took effect but lost its response is retried; it replaces the whole set, so the retry
// leaves the same tags (design §3.4).
func TestIntegrationFaultPutTagsLostResponse(t *testing.T) {
	t.Parallel()
	e, s, c, bucket := faultStore(t)
	ref := objstore.Ref{Bucket: bucket, Key: "mail/0000000000000001"}
	_ = put(t, c, &s3.PutObjectInput{Bucket: &ref.Bucket, Key: &ref.Key, Body: strings.NewReader("m")})
	want := []progress.Tag{{Key: "seslmtp-v1", Value: "abc=="}}
	puts := onFirst(e, emulator.Fault{Action: emulator.DropAfter}, func(r *http.Request) bool {
		return r.Method == http.MethodPut && tagging(r)
	})
	defer e.SetFaults(nil)
	if err := s.PutTags(t.Context(), ref, want); err != nil {
		t.Errorf("PutTags after a lost response = %v, want nil", err)
	}
	if n := puts.Load(); n < 2 {
		t.Errorf("%d PutObjectTagging attempts, want the dropped one and a retry", n)
	}
	if tags, err := s.Tags(t.Context(), ref); err != nil || !slices.Equal(tags, want) {
		t.Errorf("Tags = %v, %v; want %v", tags, err, want)
	}
}

// A body cut off mid-stream is a Read error, never a short body that ends in io.EOF (design §3.6 step 1), so
// the bridge can't send the final dot after a partial message.
func TestIntegrationFaultGetTruncated(t *testing.T) {
	t.Parallel()
	e, s, c, bucket := faultStore(t)
	ref := objstore.Ref{Bucket: bucket, Key: "mail/0000000000000001"}
	body := bytes.Repeat([]byte("Subject: t\r\n"), 4096)
	_ = put(t, c, &s3.PutObjectInput{Bucket: &ref.Bucket, Key: &ref.Key, Body: bytes.NewReader(body)})
	gets := onFirst(e, emulator.Fault{Action: emulator.Truncate}, func(r *http.Request) bool {
		return r.Method == http.MethodGet && !tagging(r)
	})
	defer e.SetFaults(nil)
	obj, err := s.Get(t.Context(), ref)
	if err != nil {
		t.Fatalf("Get = %v, want the object, whose headers arrived whole", err)
	}
	got, err := io.ReadAll(obj.Body)
	_ = obj.Body.Close()
	if err == nil || len(got) >= len(body) {
		t.Errorf("read %d of %d bytes with error %v, want fewer and an error", len(got), len(body), err)
	}
	if n := gets.Load(); n != 1 {
		t.Errorf("%d GetObject attempts, want 1: the SDK hands the body over and can't retry it", n)
	}
}
