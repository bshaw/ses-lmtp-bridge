// SPDX-License-Identifier: MIT

package objstore_test

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"hash/crc32"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"

	"github.com/bshaw/ses-lmtp-bridge/internal/awsclient"
	"github.com/bshaw/ses-lmtp-bridge/internal/objstore"
	"github.com/bshaw/ses-lmtp-bridge/internal/progress"
)

var ref = objstore.Ref{Bucket: "mail-bucket", Key: "inbound/0123abcd"}

const objectPath = "/mail-bucket/inbound/0123abcd"

// request is what the fake S3 endpoint saw.
type request struct {
	method, path, query string
	header              http.Header
	body                []byte
}

// endpoint is a local S3 endpoint behind the PQ-only client from awsclient, so the tests see the real SDK's
// request encoding and error decoding, including the untyped and bodiless error shapes design §6 names.
type endpoint struct {
	mu   sync.Mutex
	seen []request
}

func (e *endpoint) requests() []request {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.seen)
}

func newStore(t *testing.T, h http.HandlerFunc) (*objstore.Store, *endpoint) {
	t.Helper()
	e := &endpoint{}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		e.mu.Lock()
		e.seen = append(e.seen, request{r.Method, r.URL.Path, r.URL.RawQuery, r.Header.Clone(), body})
		e.mu.Unlock()
		h(w, r)
	}))
	srv.StartTLS()
	t.Cleanup(srv.Close)
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	client := s3.New(s3.Options{
		Region:           "eu-west-1",
		BaseEndpoint:     aws.String(srv.URL),
		UsePathStyle:     true,
		Credentials:      credentials.NewStaticCredentialsProvider("test-key-id", "test-secret", ""),
		HTTPClient:       awsclient.HTTPClient(roots),
		RetryMaxAttempts: 1,
	})
	return objstore.New(client), e
}

func s3Error(status int, code string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/xml")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, `<?xml version="1.0" encoding="UTF-8"?><Error><Code>`+code+
			`</Code><Message>m</Message><RequestId>r</RequestId></Error>`)
	}
}

// bodiless answers like S3 does to a failed HEAD: a status and no body, so the SDK has no code to read.
func bodiless(status int) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) }
}

func object(body string, header map[string]string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("ETag", `"9a0364b9e99bb480dd25e1f0284c8555"`)
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		for k, v := range header {
			w.Header().Set(k, v)
		}
		_, _ = io.WriteString(w, body)
	}
}

const etag = `"9a0364b9e99bb480dd25e1f0284c8555"`

func TestGet(t *testing.T) {
	t.Parallel()
	const body = "Subject: test\r\n\r\nbody\r\n"
	s, e := newStore(t, object(body, map[string]string{
		"X-Amz-Server-Side-Encryption": "aws:kms", // bucket default encryption is transparent
		"X-Amz-Meta-Owner":             "ops",     // ordinary user metadata isn't a client-side envelope
	}))
	obj, err := s.Get(t.Context(), ref)
	if err != nil {
		t.Fatal(err)
	}
	closeBody(t, obj)
	got, err := io.ReadAll(obj.Body)
	if err != nil {
		t.Fatal(err)
	}
	want := objstore.Info{Size: int64(len(body)), ETag: etag}
	if string(got) != body || obj.Info != want || obj.Checksummed {
		t.Fatalf("Get = %+v, checksummed %v, %q; want %+v, not checksummed, %q", obj.Info, obj.Checksummed, got, want, body)
	}
	reqs := e.requests()
	if len(reqs) != 1 || reqs[0].method != http.MethodGet || reqs[0].path != objectPath || reqs[0].query != "x-id=GetObject" {
		t.Fatalf("requests = %+v", reqs)
	}
}

// TestGetChecksum checks that a body failing its checksum never reads as a clean io.EOF, so the bridge never
// sends the final dot for it (design §3.6 step 1), and that a matching one reads normally.
func TestGetChecksum(t *testing.T) {
	t.Parallel()
	const body = "Subject: test\r\n\r\nbody\r\n"
	sum := crc32.ChecksumIEEE([]byte(body))
	good := base64.StdEncoding.EncodeToString(binary.BigEndian.AppendUint32(nil, sum))
	bad := base64.StdEncoding.EncodeToString(binary.BigEndian.AppendUint32(nil, sum^1))
	for name, c := range map[string]struct {
		sum         string
		ok          bool
		checksummed bool
	}{
		"match":    {good, true, true},
		"mismatch": {bad, false, true},
		// A multipart object's composite checksum isn't over the body, so the SDK skips it and so must
		// Checksummed; the wrong sum here shows nothing was checked.
		"composite": {bad + "-3", true, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, e := newStore(t, object(body, map[string]string{
				"X-Amz-Checksum-Crc32": c.sum,
				"X-Amz-Checksum-Type":  "FULL_OBJECT",
			}))
			obj, err := s.Get(t.Context(), ref)
			if err != nil {
				t.Fatal(err)
			}
			closeBody(t, obj)
			if obj.Checksummed != c.checksummed {
				t.Errorf("Checksummed = %v, want %v", obj.Checksummed, c.checksummed)
			}
			got, err := io.ReadAll(obj.Body)
			if c.ok && (err != nil || string(got) != body) {
				t.Fatalf("read %q, %v; want the body", got, err)
			}
			// Only the SDK's checksum check may fail this read: the whole body arrived.
			if !c.ok && (err == nil || !strings.Contains(err.Error(), "checksum did not match")) {
				t.Fatalf("read error = %v, want a checksum mismatch", err)
			}
			if got := e.requests()[0].header.Get("X-Amz-Checksum-Mode"); got != "ENABLED" {
				t.Errorf("x-amz-checksum-mode = %q, want ENABLED", got)
			}
		})
	}
}

// TestGetEncrypted checks client-side encryption detection (design §2.2, §9 row 19) and that the body is
// withheld, so no ciphertext can be delivered.
func TestGetEncrypted(t *testing.T) {
	t.Parallel()
	for _, h := range []string{
		"X-Amz-Meta-X-Amz-Key",     // S3 Encryption Client v1
		"X-Amz-Meta-X-Amz-Key-V2",  // v2
		"x-amz-meta-x-amz-cek-alg", // v2 (net/http canonicalises the case; see TestEncryptedMetadataKeys)
		"X-Amz-Meta-X-Amz-Iv",
		"X-Amz-Meta-X-Amz-Wrap-Alg",
		"X-Amz-Meta-X-Amz-Matdesc", // v1 and v2
		"X-Amz-Meta-X-Amz-Tag-Len",
		"X-Amz-Meta-X-Amz-Unencrypted-Content-Length",
		"X-Amz-Meta-X-Amz-C", // v3 short names
		"X-Amz-Meta-X-Amz-3",
		"X-Amz-Meta-X-Amz-W",
		"X-Amz-Meta-X-Amz-Future", // an unknown format still counts
	} {
		t.Run(h, func(t *testing.T) {
			t.Parallel()
			s, _ := newStore(t, object("ciphertext", map[string]string{h: "v"}))
			obj, err := s.Get(t.Context(), ref)
			if !errors.Is(err, objstore.ErrEncrypted) || obj != nil {
				t.Fatalf("Get = %v, %v; want nil, ErrEncrypted", obj, err)
			}
			info, err := s.Head(t.Context(), ref)
			if err != nil || !info.Encrypted {
				t.Fatalf("Head = %+v, %v; want Encrypted", info, err)
			}
		})
	}
}

// fake is an API whose GetObject and HeadObject return fixed outputs, for responses a real endpoint can't
// produce through the SDK.
type fake struct {
	objstore.API
	get  *s3.GetObjectOutput
	head *s3.HeadObjectOutput
}

func (f *fake) GetObject(context.Context, *s3.GetObjectInput, ...func(*s3.Options)) (*s3.GetObjectOutput, error) {
	return f.get, nil
}

func (f *fake) HeadObject(context.Context, *s3.HeadObjectInput, ...func(*s3.Options)) (*s3.HeadObjectOutput, error) {
	return f.head, nil
}

// errOf keeps only the error of a two-value call.
func errOf[T any](_ T, err error) error { return err }

// closeBody closes the object's body when the test ends.
func closeBody(t *testing.T, obj *objstore.Object) {
	t.Helper()
	t.Cleanup(func() {
		if err := obj.Body.Close(); err != nil {
			t.Error(err)
		}
	})
}

type trackedBody struct {
	io.Reader
	closed bool
}

func (b *trackedBody) Close() error { b.closed = true; return nil }

// TestIncompleteResponse checks that an answer without the size or the ETag the bridge depends on is an
// error, and that Get closes the body it won't hand out.
func TestIncompleteResponse(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		size *int64
		etag *string
	}{
		"no size":       {nil, aws.String(etag)},
		"negative size": {aws.Int64(-1), aws.String(etag)},
		"no etag":       {aws.Int64(1), nil},
		"empty etag":    {aws.Int64(1), aws.String("")},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := &trackedBody{Reader: strings.NewReader("x")}
			s := objstore.New(&fake{
				get:  &s3.GetObjectOutput{Body: b, ContentLength: c.size, ETag: c.etag},
				head: &s3.HeadObjectOutput{ContentLength: c.size, ETag: c.etag},
			})
			if obj, err := s.Get(t.Context(), ref); !errors.Is(err, objstore.ErrResponse) || obj != nil || !b.closed {
				t.Errorf("Get = %v, %v, closed %v; want nil, ErrResponse, closed", obj, err, b.closed)
			}
			if _, err := s.Head(t.Context(), ref); !errors.Is(err, objstore.ErrResponse) {
				t.Errorf("Head error = %v, want ErrResponse", err)
			}
		})
	}
}

func TestZeroByteObject(t *testing.T) {
	t.Parallel()
	s, _ := newStore(t, object("", nil))
	obj, err := s.Get(t.Context(), ref)
	if err != nil {
		t.Fatal(err)
	}
	closeBody(t, obj)
	if obj.Size != 0 { // the bridge makes it bad_object (design §2.2)
		t.Fatalf("Size = %d, want 0", obj.Size)
	}
}

func TestHead(t *testing.T) {
	t.Parallel()
	s, e := newStore(t, object("12345", nil))
	info, err := s.Head(t.Context(), ref)
	if err != nil {
		t.Fatal(err)
	}
	if want := (objstore.Info{Size: 5, ETag: etag}); info != want {
		t.Fatalf("Head = %+v, want %+v", info, want)
	}
	if reqs := e.requests(); len(reqs) != 1 || reqs[0].method != http.MethodHead || reqs[0].path != objectPath {
		t.Fatalf("requests = %+v", reqs)
	}
}

// TestNoSuchKey checks that a missing object is ErrNoSuchKey from every operation, whatever shape S3 uses
// (design §3.4), and that other errors aren't: the SDK error stays in the chain for awsclient.Classify.
func TestNoSuchKey(t *testing.T) {
	t.Parallel()
	ops := map[string]func(context.Context, *objstore.Store) error{
		"Get":     func(ctx context.Context, s *objstore.Store) error { return errOf(s.Get(ctx, ref)) },
		"Head":    func(ctx context.Context, s *objstore.Store) error { return errOf(s.Head(ctx, ref)) },
		"Tags":    func(ctx context.Context, s *objstore.Store) error { return errOf(s.Tags(ctx, ref)) },
		"PutTags": func(ctx context.Context, s *objstore.Store) error { return s.PutTags(ctx, ref, nil) },
	}
	for name, c := range map[string]struct {
		h         http.HandlerFunc
		ops       []string
		missing   bool
		wantClass awsclient.Class
	}{
		"NoSuchKey":        {s3Error(http.StatusNotFound, "NoSuchKey"), []string{"Get", "Tags", "PutTags"}, true, awsclient.ClassClient},
		"HEAD 404":         {bodiless(http.StatusNotFound), []string{"Head"}, true, awsclient.ClassClient},
		"NoSuchBucket":     {s3Error(http.StatusNotFound, "NoSuchBucket"), []string{"Get", "Tags", "PutTags"}, false, awsclient.ClassClient},
		"AccessDenied":     {s3Error(http.StatusForbidden, "AccessDenied"), []string{"Get", "Tags", "PutTags"}, false, awsclient.ClassAuth},
		"HEAD 403":         {bodiless(http.StatusForbidden), []string{"Head"}, false, awsclient.ClassAuth},
		"InternalError":    {s3Error(http.StatusInternalServerError, "InternalError"), []string{"Get", "Tags", "PutTags"}, false, awsclient.ClassServer},
		"NoSuchKey on 400": {s3Error(http.StatusBadRequest, "NotFound"), []string{"Get"}, false, awsclient.ClassClient},
	} {
		for _, op := range c.ops {
			t.Run(name+"/"+op, func(t *testing.T) {
				t.Parallel()
				s, _ := newStore(t, c.h)
				err := ops[op](t.Context(), s)
				if err == nil {
					t.Fatal("no error")
				}
				if errors.Is(err, objstore.ErrNoSuchKey) != c.missing {
					t.Errorf("errors.Is(%v, ErrNoSuchKey) = %v, want %v", err, !c.missing, c.missing)
				}
				if errors.Is(err, objstore.ErrChanged) {
					t.Errorf("%v is ErrChanged", err)
				}
				if got := awsclient.Classify(err); got != c.wantClass {
					t.Errorf("Classify(%v) = %v, want %v", err, got, c.wantClass)
				}
			})
		}
	}
}

func TestTags(t *testing.T) {
	t.Parallel()
	s, e := newStore(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `<?xml version="1.0" encoding="UTF-8"?><Tagging><TagSet>`+
			`<Tag><Key>seslmtp-v1</Key><Value>0a1b2c3d.QA</Value></Tag>`+
			`<Tag><Key>team</Key><Value></Value></Tag>`+
			`<Tag><Key>a</Key><Value>1</Value></Tag></TagSet></Tagging>`)
	})
	got, err := s.Tags(t.Context(), ref)
	if err != nil {
		t.Fatal(err)
	}
	want := []progress.Tag{{Key: "seslmtp-v1", Value: "0a1b2c3d.QA"}, {Key: "team"}, {Key: "a", Value: "1"}}
	if !slices.Equal(got, want) {
		t.Fatalf("Tags = %v, want %v", got, want)
	}
	if reqs := e.requests(); len(reqs) != 1 || reqs[0].method != http.MethodGet || reqs[0].path != objectPath || reqs[0].query != "tagging=" {
		t.Fatalf("requests = %+v", reqs)
	}
}

func TestTagsEmpty(t *testing.T) {
	t.Parallel()
	s, _ := newStore(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `<Tagging><TagSet></TagSet></Tagging>`)
	})
	got, err := s.Tags(t.Context(), ref)
	if err != nil || got == nil || len(got) != 0 {
		t.Fatalf("Tags = %#v, %v; want empty, nil", got, err)
	}
}

// TestPutTags checks that the whole set is written in the caller's order, empty values included.
func TestPutTags(t *testing.T) {
	t.Parallel()
	s, e := newStore(t, func(http.ResponseWriter, *http.Request) {})
	tags := []progress.Tag{{Key: "team"}, {Key: "seslmtp-v1", Value: "0a1b2c3d.QA"}, {Key: "seslmtp-hold", Value: "1"}}
	if err := s.PutTags(t.Context(), ref, tags); err != nil {
		t.Fatal(err)
	}
	reqs := e.requests()
	if len(reqs) != 1 || reqs[0].method != http.MethodPut || reqs[0].path != objectPath || reqs[0].query != "tagging=" {
		t.Fatalf("requests = %+v", reqs)
	}
	var sent struct {
		Tags []struct{ Key, Value string } `xml:"TagSet>Tag"`
	}
	if err := xml.Unmarshal(reqs[0].body, &sent); err != nil {
		t.Fatal(err)
	}
	got := make([]progress.Tag, 0, len(sent.Tags))
	for _, tag := range sent.Tags {
		got = append(got, progress.Tag{Key: tag.Key, Value: tag.Value})
	}
	if !slices.Equal(got, tags) {
		t.Fatalf("sent %v, want %v", got, tags)
	}
}

// route answers DeleteObject with del and HeadObject with head.
func route(del, head http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			head(w, r)
			return
		}
		del(w, r)
	}
}

// TestDelete checks the conditional delete (design §3.7): If-Match carries the ETag as S3 gave it, a missing
// object counts as deleted and a changed one is ErrChanged. A 412 is checked with a HEAD, because S3 also
// answers 412 when a versioned bucket's current version is a delete marker.
func TestDelete(t *testing.T) {
	t.Parallel()
	precondition := s3Error(http.StatusPreconditionFailed, "PreconditionFailed")
	for name, c := range map[string]struct {
		h         http.HandlerFunc
		changed   bool
		ok        bool
		wantClass awsclient.Class // of the error; the SDK error must stay in the chain
		methods   []string
	}{
		"deleted":   {bodiless(http.StatusNoContent), false, true, awsclient.ClassOther, nil},
		"missing":   {s3Error(http.StatusNotFound, "NoSuchKey"), false, true, awsclient.ClassOther, nil},
		"changed":   {route(precondition, object("new", nil)), true, false, awsclient.ClassClient, []string{http.MethodHead}},
		"gone":      {route(precondition, bodiless(http.StatusNotFound)), false, true, awsclient.ClassOther, []string{http.MethodHead}},
		"head fail": {route(precondition, bodiless(http.StatusForbidden)), true, false, awsclient.ClassAuth, []string{http.MethodHead}},
		"conflict":  {s3Error(http.StatusConflict, "OperationAborted"), true, false, awsclient.ClassClient, nil},
		"no bucket": {s3Error(http.StatusNotFound, "NoSuchBucket"), false, false, awsclient.ClassClient, nil},
		"denied":    {s3Error(http.StatusForbidden, "AccessDenied"), false, false, awsclient.ClassAuth, nil},
		"server":    {s3Error(http.StatusServiceUnavailable, "SlowDown"), false, false, awsclient.ClassThrottle, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, e := newStore(t, c.h)
			err := s.Delete(t.Context(), ref, etag)
			if (err == nil) != c.ok || errors.Is(err, objstore.ErrChanged) != c.changed {
				t.Fatalf("Delete = %v; want ok %v, changed %v", err, c.ok, c.changed)
			}
			if got := awsclient.Classify(err); got != c.wantClass {
				t.Errorf("Classify(%v) = %v, want %v", err, got, c.wantClass)
			}
			reqs := e.requests()
			methods := make([]string, 0, len(reqs))
			for _, r := range reqs[1:] {
				methods = append(methods, r.method)
			}
			if len(reqs) == 0 || reqs[0].method != http.MethodDelete || reqs[0].path != objectPath || !slices.Equal(methods, c.methods) {
				t.Fatalf("requests = %+v, want DELETE then %v", reqs, c.methods)
			}
			if got := reqs[0].header.Get("If-Match"); got != etag {
				t.Fatalf("If-Match = %q, want %q", got, etag)
			}
		})
	}
}

// TestDeleteWithoutETag checks that a delete is never sent unconditionally, or with "*", which matches any
// version of the object.
func TestDeleteWithoutETag(t *testing.T) {
	t.Parallel()
	for _, bad := range []string{"", "*", `"`, "abc", `"abc`, `abc"`} {
		t.Run(bad, func(t *testing.T) {
			t.Parallel()
			s, e := newStore(t, bodiless(http.StatusNoContent))
			if err := s.Delete(t.Context(), ref, bad); !errors.Is(err, objstore.ErrResponse) {
				t.Fatalf("Delete error = %v, want ErrResponse", err)
			}
			if reqs := e.requests(); len(reqs) != 0 {
				t.Fatalf("sent %d requests", len(reqs))
			}
		})
	}
}

// TestNotEncrypted checks that only user metadata starting x-amz- marks an object as encrypted (design §2.2):
// near misses are ordinary metadata, so the message isn't sent to the DLQ for them.
func TestNotEncrypted(t *testing.T) {
	t.Parallel()
	for _, h := range []string{
		"X-Amz-Meta-X-Amz",        // no dash after amz
		"X-Amz-Meta-X-Amzn-Trace", // x-amzn-, not x-amz-
		"X-Amz-Meta-X-Key-V2",
		"X-Amz-Meta-Xamz-Key-V2",
		"X-Amz-Meta-Amz-Key-V2",
		"X-Amz-Meta-Y-Amz-Key-V2",
	} {
		t.Run(h, func(t *testing.T) {
			t.Parallel()
			const body = "Subject: test\r\n\r\nbody\r\n"
			s, _ := newStore(t, object(body, map[string]string{h: "v"}))
			obj, err := s.Get(t.Context(), ref)
			if err != nil {
				t.Fatal(err)
			}
			closeBody(t, obj)
			if got, err := io.ReadAll(obj.Body); err != nil || string(got) != body || obj.Encrypted {
				t.Fatalf("Get = %+v, %q, %v; want the body, not encrypted", obj.Info, got, err)
			}
			if info, err := s.Head(t.Context(), ref); err != nil || info.Encrypted {
				t.Fatalf("Head = %+v, %v; want not encrypted", info, err)
			}
		})
	}
}

// TestEncryptedMetadataKeys checks the x-amz- rule on metadata maps the wire can't produce: any case, and any
// suffix, so detection can't depend on a list of known names. Get must close the body it withholds.
func TestEncryptedMetadataKeys(t *testing.T) {
	t.Parallel()
	keys := []string{"X-Amz-Key-V2", "X-AMZ-CEK-ALG", "x-Amz-iv"}
	for _, c := range "abcdefghijklmnopqrstuvwxyz0123456789-" {
		keys = append(keys, "x-amz-"+string(c))
	}
	for _, k := range keys {
		t.Run(k, func(t *testing.T) {
			t.Parallel()
			b := &trackedBody{Reader: strings.NewReader("ciphertext")}
			meta := map[string]string{"owner": "ops", k: "v"}
			s := objstore.New(&fake{
				get:  &s3.GetObjectOutput{Body: b, ContentLength: aws.Int64(10), ETag: aws.String(etag), Metadata: meta},
				head: &s3.HeadObjectOutput{ContentLength: aws.Int64(10), ETag: aws.String(etag), Metadata: meta},
			})
			if obj, err := s.Get(t.Context(), ref); !errors.Is(err, objstore.ErrEncrypted) || obj != nil || !b.closed {
				t.Errorf("Get = %v, %v, closed %v; want nil, ErrEncrypted, closed", obj, err, b.closed)
			}
			if info, err := s.Head(t.Context(), ref); err != nil || !info.Encrypted {
				t.Errorf("Head = %+v, %v; want Encrypted", info, err)
			}
		})
	}
}

// TestGetTruncatedBody checks that a body cut short mid-stream is a Read error, never a clean io.EOF, so the
// bridge never sends the final dot for it (design §3.6 step 1, §9 row 37).
func TestGetTruncatedBody(t *testing.T) {
	t.Parallel()
	const body = "Subject: test\r\n\r\nbody\r\n"
	s, _ := newStore(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("ETag", etag)
		w.Header().Set("Content-Length", strconv.Itoa(len(body)+100))
		_, _ = io.WriteString(w, body) // net/http drops the connection when the handler under-writes
	})
	obj, err := s.Get(t.Context(), ref)
	if err != nil {
		t.Fatal(err)
	}
	closeBody(t, obj)
	if obj.Size != int64(len(body)+100) {
		t.Fatalf("Size = %d, want the declared %d", obj.Size, len(body)+100)
	}
	if got, err := io.ReadAll(obj.Body); err == nil {
		t.Fatalf("read %d bytes with no error; want a read error", len(got))
	}
}

// TestCanceledContext checks that every operation honours its context: a canceled one sends nothing and
// classifies as canceled, so shutdown and post-dot deadlines reach S3.
func TestCanceledContext(t *testing.T) {
	t.Parallel()
	ops := map[string]func(context.Context, *objstore.Store) error{
		"Get":     func(ctx context.Context, s *objstore.Store) error { return errOf(s.Get(ctx, ref)) },
		"Head":    func(ctx context.Context, s *objstore.Store) error { return errOf(s.Head(ctx, ref)) },
		"Tags":    func(ctx context.Context, s *objstore.Store) error { return errOf(s.Tags(ctx, ref)) },
		"PutTags": func(ctx context.Context, s *objstore.Store) error { return s.PutTags(ctx, ref, nil) },
		"Delete":  func(ctx context.Context, s *objstore.Store) error { return s.Delete(ctx, ref, etag) },
	}
	for name, op := range ops {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, e := newStore(t, object("12345", nil))
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			err := op(ctx, s)
			if !errors.Is(err, context.Canceled) || awsclient.Classify(err) != awsclient.ClassCanceled {
				t.Fatalf("%s error = %v, want context.Canceled", name, err)
			}
			if reqs := e.requests(); len(reqs) != 0 {
				t.Fatalf("sent %d requests", len(reqs))
			}
		})
	}
}

// TestMissingMeta checks that metadata S3 couldn't return counts as encrypted: the envelope might be in it.
func TestMissingMeta(t *testing.T) {
	t.Parallel()
	s, _ := newStore(t, object("ciphertext", map[string]string{"X-Amz-Missing-Meta": "1"}))
	if obj, err := s.Get(t.Context(), ref); !errors.Is(err, objstore.ErrEncrypted) || obj != nil {
		t.Fatalf("Get = %v, %v; want nil, ErrEncrypted", obj, err)
	}
	if info, err := s.Head(t.Context(), ref); err != nil || !info.Encrypted {
		t.Fatalf("Head = %+v, %v; want Encrypted", info, err)
	}
}

// TestChecksummedAlgorithms checks Checksummed against what the SDK does, for every checksum S3 can send: it
// must be true exactly when a wrong sum makes the read fail. The SDK validates only some algorithms, so a
// test that followed the struct fields instead would call MD5 or XXHASH bodies validated.
func TestChecksummedAlgorithms(t *testing.T) {
	t.Parallel()
	var validated []string
	var mu sync.Mutex
	algs := []string{"CRC32", "CRC32C", "CRC64NVME", "MD5", "SHA1", "SHA256", "SHA512", "XXHASH64", "XXHASH3", "XXHASH128"}
	// Cleanup runs after the parallel subtests finish.
	t.Cleanup(func() {
		// S3's default for new objects is CRC64NVME (design §3.6 step 1); losing it would leave SES bodies
		// unvalidated.
		if !slices.Contains(validated, "CRC64NVME") {
			t.Errorf("the SDK validated %v, not CRC64NVME", validated)
		}
	})
	for _, alg := range algs {
		t.Run(alg, func(t *testing.T) {
			t.Parallel()
			s, _ := newStore(t, object("body", map[string]string{"X-Amz-Checksum-" + alg: "AAAAAA=="}))
			obj, err := s.Get(t.Context(), ref)
			if err != nil {
				t.Fatal(err)
			}
			closeBody(t, obj)
			_, err = io.ReadAll(obj.Body)
			failed := err != nil && strings.Contains(err.Error(), "checksum did not match")
			if obj.Checksummed != failed {
				t.Fatalf("Checksummed = %v, but the wrong sum failed the read: %v (%v)", obj.Checksummed, failed, err)
			}
			if failed {
				mu.Lock()
				validated = append(validated, alg)
				mu.Unlock()
			}
		})
	}
}
