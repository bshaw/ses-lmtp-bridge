// SPDX-License-Identifier: MIT

//go:build integration

package objstore_test

import (
	"bytes"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"

	"github.com/bshaw/ses-lmtp-bridge/internal/awsclient"
	"github.com/bshaw/ses-lmtp-bridge/internal/objstore"
	"github.com/bshaw/ses-lmtp-bridge/internal/progress"
	"github.com/bshaw/ses-lmtp-bridge/internal/testutil/emulator"
)

// emulatorStore starts an emulator with one bucket and returns the store and the raw client. The client is
// built like awsclient's (its PQ-only HTTP client), but from explicit settings rather than the environment,
// so tests can run in parallel; awsclient's own integration tests cover the environment path.
func emulatorStore(t *testing.T) (*objstore.Store, *s3.Client, string) {
	t.Helper()
	_, s, c, bucket := faultStore(t)
	return s, c, bucket
}

// faultStore is emulatorStore with the emulator, for tests that inject faults at its proxy.
func faultStore(t *testing.T) (*emulator.Emulator, *objstore.Store, *s3.Client, string) {
	t.Helper()
	e := emulator.Start(t)
	c := s3.New(s3.Options{
		Region: e.Region, BaseEndpoint: &e.URL, UsePathStyle: true,
		Credentials: credentials.NewStaticCredentialsProvider(e.AccessKeyID, e.SecretAccessKey, ""),
		HTTPClient:  awsclient.HTTPClient(e.RootCAs),
	})
	const bucket = "inbound"
	if _, err := c.CreateBucket(t.Context(), &s3.CreateBucketInput{Bucket: aws.String(bucket)}); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}
	return e, objstore.New(c), c, bucket
}

func put(t *testing.T, c *s3.Client, in *s3.PutObjectInput) string {
	t.Helper()
	out, err := c.PutObject(t.Context(), in)
	if err != nil {
		t.Fatalf("PutObject: %v", err)
	}
	return aws.ToString(out.ETag)
}

// Get returns the bytes exactly, with the size, the quoted ETag and a validated checksum, and Head agrees
// (design §3.6).
func TestIntegrationGet(t *testing.T) {
	t.Parallel()
	s, c, bucket := emulatorStore(t)
	ref := objstore.Ref{Bucket: bucket, Key: "mail/0000000000000001"}
	body := []byte("Subject: t\r\n\r\n.leading dot\r\nbare\nLF\r\n")
	etag := put(t, c, &s3.PutObjectInput{Bucket: &ref.Bucket, Key: &ref.Key, Body: bytes.NewReader(body)})

	obj, err := s.Get(t.Context(), ref)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	got, err := io.ReadAll(obj.Body)
	_ = obj.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, body) || obj.Size != int64(len(body)) || obj.ETag != etag || obj.Encrypted {
		t.Errorf("Get = size %d etag %q encrypted %v, body equal %v; want size %d etag %q, plain, equal",
			obj.Size, obj.ETag, obj.Encrypted, bytes.Equal(got, body), len(body), etag)
	}
	if !obj.Checksummed {
		t.Error("Get: the SDK did not validate a checksum for an object put with the SDK's default checksum")
	}
	info, err := s.Head(t.Context(), ref)
	if err != nil || info != obj.Info {
		t.Errorf("Head = %+v, %v; want %+v", info, err, obj.Info)
	}
}

// Tags round-trip; S3 may reorder them, so they're compared as a set (design §3.4).
func TestIntegrationTags(t *testing.T) {
	t.Parallel()
	s, c, bucket := emulatorStore(t)
	ref := objstore.Ref{Bucket: bucket, Key: "mail/0000000000000001"}
	_ = put(t, c, &s3.PutObjectInput{Bucket: &ref.Bucket, Key: &ref.Key, Body: strings.NewReader("m")})
	if tags, err := s.Tags(t.Context(), ref); err != nil || len(tags) != 0 {
		t.Fatalf("Tags of a new object = %v, %v; want none", tags, err)
	}
	want := []progress.Tag{{Key: "seslmtp-v1", Value: "abc=="}, {Key: "other", Value: "kept"}}
	if err := s.PutTags(t.Context(), ref, want); err != nil {
		t.Fatalf("PutTags: %v", err)
	}
	tags, err := s.Tags(t.Context(), ref)
	if err != nil {
		t.Fatal(err)
	}
	slices.SortFunc(tags, func(a, b progress.Tag) int { return strings.Compare(a.Key, b.Key) })
	if !slices.Equal(tags, []progress.Tag{want[1], want[0]}) {
		t.Errorf("Tags = %v, want %v", tags, want)
	}
}

// Delete honours If-Match, and a deleted object counts as deleted (design §3.7).
func TestIntegrationDelete(t *testing.T) {
	t.Parallel()
	s, c, bucket := emulatorStore(t)
	ref := objstore.Ref{Bucket: bucket, Key: "mail/0000000000000001"}
	etag := put(t, c, &s3.PutObjectInput{Bucket: &ref.Bucket, Key: &ref.Key, Body: strings.NewReader("m")})
	if err := s.Delete(t.Context(), ref, `"0123456789abcdef0123456789abcdef"`); !errors.Is(err, objstore.ErrChanged) {
		t.Fatalf("Delete with a stale ETag = %v, want ErrChanged", err)
	}
	if _, err := s.Head(t.Context(), ref); err != nil {
		t.Fatalf("object gone after a refused delete: %v", err)
	}
	if err := s.Delete(t.Context(), ref, etag); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := s.Get(t.Context(), ref); !errors.Is(err, objstore.ErrNoSuchKey) {
		t.Errorf("Get after Delete = %v, want ErrNoSuchKey", err)
	}
	if err := s.Delete(t.Context(), ref, etag); err != nil {
		t.Errorf("Delete of a deleted object = %v, want nil", err)
	}
}

// A missing key is ErrNoSuchKey from every read (design §3.4).
func TestIntegrationMissingKey(t *testing.T) {
	t.Parallel()
	s, _, bucket := emulatorStore(t)
	ref := objstore.Ref{Bucket: bucket, Key: "mail/missing"}
	if _, err := s.Get(t.Context(), ref); !errors.Is(err, objstore.ErrNoSuchKey) {
		t.Errorf("Get = %v, want ErrNoSuchKey", err)
	}
	if _, err := s.Head(t.Context(), ref); !errors.Is(err, objstore.ErrNoSuchKey) {
		t.Errorf("Head = %v, want ErrNoSuchKey", err)
	}
	if _, err := s.Tags(t.Context(), ref); !errors.Is(err, objstore.ErrNoSuchKey) {
		t.Errorf("Tags = %v, want ErrNoSuchKey", err)
	}
}

// An object with SES client-side encryption metadata is refused without a body (design §2.2).
func TestIntegrationEncrypted(t *testing.T) {
	t.Parallel()
	s, c, bucket := emulatorStore(t)
	ref := objstore.Ref{Bucket: bucket, Key: "mail/encrypted"}
	put(t, c, &s3.PutObjectInput{
		Bucket: &ref.Bucket, Key: &ref.Key, Body: strings.NewReader("ciphertext"),
		Metadata: map[string]string{"x-amz-key-v2": "a2V5", "x-amz-cek-alg": "AES/GCM/NoPadding"},
	})
	if obj, err := s.Get(t.Context(), ref); !errors.Is(err, objstore.ErrEncrypted) || obj != nil {
		t.Errorf("Get = %v, %v; want nil, ErrEncrypted", obj, err)
	}
	info, err := s.Head(t.Context(), ref)
	if err != nil || !info.Encrypted {
		t.Errorf("Head = %+v, %v; want Encrypted", info, err)
	}
}
