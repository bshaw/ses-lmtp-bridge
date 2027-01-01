// SPDX-License-Identifier: MIT

// Package objstore reads and writes the S3 objects SES stores (design §2.2, §3.4, §3.7): the streamed body,
// the progress tags and the conditional delete. It holds no policy; internal/bridge decides what to call and
// when.
package objstore

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"

	"github.com/bshaw/ses-lmtp-bridge/internal/awsclient"
	"github.com/bshaw/ses-lmtp-bridge/internal/progress"
)

// API is the part of *s3.Client the store uses.
type API interface {
	GetObject(ctx context.Context, in *s3.GetObjectInput, optFns ...func(*s3.Options)) (*s3.GetObjectOutput, error)
	HeadObject(ctx context.Context, in *s3.HeadObjectInput, optFns ...func(*s3.Options)) (*s3.HeadObjectOutput, error)
	GetObjectTagging(
		ctx context.Context, in *s3.GetObjectTaggingInput, optFns ...func(*s3.Options),
	) (*s3.GetObjectTaggingOutput, error)
	PutObjectTagging(
		ctx context.Context, in *s3.PutObjectTaggingInput, optFns ...func(*s3.Options),
	) (*s3.PutObjectTaggingOutput, error)
	DeleteObject(
		ctx context.Context, in *s3.DeleteObjectInput, optFns ...func(*s3.Options),
	) (*s3.DeleteObjectOutput, error)
}

var _ API = (*s3.Client)(nil)

var (
	// ErrNoSuchKey means the object doesn't exist, from any operation (design §3.4: it always follows the
	// NoSuchKey rule, never the generic temporary path).
	ErrNoSuchKey = errors.New("objstore: no such key")
	// ErrChanged means a conditional delete found a different ETag, or lost a race with a concurrent write:
	// temporary (design §3.7).
	ErrChanged = errors.New("objstore: object changed since it was read")
	// ErrResponse means S3 answered without a size or ETag the bridge needs, or Delete got no quoted ETag.
	ErrResponse = errors.New("objstore: missing size or ETag")
	// ErrEncrypted means Get found an object SES encrypted on the client side (design §2.2): DLQ
	// encrypted_object_unsupported. Get closes the body, so ciphertext can't reach LMTP.
	ErrEncrypted = errors.New("objstore: object is client-side encrypted")
	// ErrStalled means S3 sent nothing for StallTimeout while Get or a Body read waited for it. It counts as a
	// deadline, so awsclient classes it as a network error: temporary.
	ErrStalled = fmt.Errorf("objstore: S3 stopped sending: %w", context.DeadlineExceeded)
)

// StallTimeout is how long Get waits for the object's headers, the SDK's retries included, and how long one
// read of its body waits for data (design §3.5).
const StallTimeout = time.Minute

// Ref names an object. Keys are a prefix and an SES message ID (design §2.2), never an address.
type Ref struct {
	Bucket, Key string
}

// Info describes an object.
type Info struct {
	Size int64
	// ETag is the entity tag exactly as S3 returned it, quotes included, for Delete's If-Match.
	ETag string
	// Encrypted reports SES client-side encryption (see encrypted), or metadata S3 couldn't return, which
	// might have held the encryption envelope. Bucket default encryption (SSE-S3, SSE-KMS) is transparent and
	// doesn't count.
	Encrypted bool
}

// Object is an object being read. The caller must close Body. A checksum mismatch the SDK detects surfaces
// as a Read error, never as io.EOF (design §3.6 step 1).
type Object struct {
	Info
	// Checksummed reports that the SDK checks the body against a full-object checksum from the response.
	// Without one it can validate (no checksum, a multipart object's composite one, or an algorithm the SDK
	// doesn't implement) the body isn't validated; the bridge counts that in a metric.
	Checksummed bool
	Body        io.ReadCloser
}

// Store wraps an S3 client.
type Store struct {
	api API
}

// New returns a store on api, normally the *s3.Client from awsclient.
func New(api API) *Store { return &Store{api: api} }

// Get starts reading an object. An encrypted object is ErrEncrypted, with no body.
//
// It always asks for checksum validation rather than relying on the client's ResponseChecksumValidation,
// which only config.LoadDefaultConfig sets: when S3 returns a full-object checksum, the SDK checks the body
// against it and a mismatch is a Read error. An object stored without a checksum isn't validated.
//
// A connection that goes silent, before the headers or during the body, fails with ErrStalled. Time the caller
// spends between reads doesn't count, so a slow LMTP server can't cause it.
func (s *Store) Get(ctx context.Context, r Ref) (*Object, error) {
	ctx, cancel := context.WithCancelCause(ctx)
	w := &watchdog{ctx: ctx, cancel: cancel}
	t := w.start()
	out, err := s.api.GetObject(ctx, &s3.GetObjectInput{
		Bucket: &r.Bucket, Key: &r.Key, ChecksumMode: types.ChecksumModeEnabled,
	})
	if err = w.stop(t, err); err != nil {
		cancel(nil)
		return nil, wrap("GetObject", err)
	}
	i, err := info(out.ContentLength, out.ETag, out.Metadata, out.MissingMeta)
	if err == nil && i.Encrypted {
		err = ErrEncrypted
	}
	if err != nil {
		_ = out.Body.Close() // Nothing was read; a close error changes nothing.
		cancel(nil)
		return nil, err
	}
	return &Object{Info: i, Checksummed: validated(out), Body: &watchedBody{rc: out.Body, w: w}}, nil
}

// watchdog ends a request's context when one wait for S3 lasts longer than StallTimeout.
type watchdog struct {
	ctx    context.Context //nolint:containedctx // The request's own context, which also covers its body.
	cancel context.CancelCauseFunc
}

// start begins one wait for S3, which stop must end.
func (w *watchdog) start() *time.Timer {
	return time.AfterFunc(StallTimeout, func() { w.cancel(ErrStalled) })
}

// stop ends the wait that t times and returns its error. After a stall that is ErrStalled alone: the SDK's
// would say the request was canceled, which means shutdown to the bridge.
func (w *watchdog) stop(t *time.Timer, err error) error {
	t.Stop()
	if err != nil && errors.Is(context.Cause(w.ctx), ErrStalled) {
		return ErrStalled
	}
	return err
}

// watchedBody is an object's body whose every read is watched. Read errors pass through as they are: only a
// bare io.EOF ends a message (design §3.6 step 1).
type watchedBody struct {
	rc io.ReadCloser
	w  *watchdog
}

func (b *watchedBody) Read(p []byte) (int, error) {
	t := b.w.start()
	n, err := b.rc.Read(p)
	return n, b.w.stop(t, err)
}

// Close ends the request's context only after closing the body, so that net/http can drain a short unread body
// and keep the connection.
func (b *watchedBody) Close() error {
	defer b.w.cancel(nil)
	return b.rc.Close() //nolint:wrapcheck // The caller sees the SDK body's own error, as without the watchdog.
}

// Head describes an object without reading it.
func (s *Store) Head(ctx context.Context, r Ref) (Info, error) {
	out, err := s.api.HeadObject(ctx, &s3.HeadObjectInput{Bucket: &r.Bucket, Key: &r.Key})
	if err != nil {
		return Info{}, wrap("HeadObject", err)
	}
	return info(out.ContentLength, out.ETag, out.Metadata, out.MissingMeta)
}

// Tags returns an object's tags in S3's order. An error is never "no tags" (design §3.4).
func (s *Store) Tags(ctx context.Context, r Ref) ([]progress.Tag, error) {
	out, err := s.api.GetObjectTagging(ctx, &s3.GetObjectTaggingInput{Bucket: &r.Bucket, Key: &r.Key})
	if err != nil {
		return nil, wrap("GetObjectTagging", err)
	}
	tags := make([]progress.Tag, 0, len(out.TagSet))
	for _, t := range out.TagSet {
		tags = append(tags, progress.Tag{Key: aws.ToString(t.Key), Value: aws.ToString(t.Value)})
	}
	return tags, nil
}

// PutTags replaces an object's whole tag set; callers write what progress.Merge or progress.AddHold
// returned.
func (s *Store) PutTags(ctx context.Context, r Ref, tags []progress.Tag) error {
	set := make([]types.Tag, 0, len(tags))
	for _, t := range tags {
		set = append(set, types.Tag{Key: aws.String(t.Key), Value: aws.String(t.Value)})
	}
	_, err := s.api.PutObjectTagging(ctx, &s3.PutObjectTaggingInput{
		Bucket: &r.Bucket, Key: &r.Key, Tagging: &types.Tagging{TagSet: set},
	})
	return wrap("PutObjectTagging", err)
}

// Delete removes an object only if its ETag is still etag (design §3.7). A missing object counts as deleted;
// a changed one, or a delete that lost a race with a concurrent write (409), is ErrChanged.
//
// On a versioned bucket whose current version is a delete marker, S3 answers a conditional delete with 412,
// not 404, so a 412 is checked with HeadObject: an object that's gone counts as deleted there too.
func (s *Store) Delete(ctx context.Context, r Ref, etag string) error {
	// An empty ETag would make the delete unconditional, and "*" matches any version.
	if len(etag) < 2 || etag[0] != '"' || etag[len(etag)-1] != '"' {
		return ErrResponse
	}
	_, err := s.api.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: &r.Bucket, Key: &r.Key, IfMatch: &etag})
	if awsclient.Status(err) == http.StatusConflict {
		return fmt.Errorf("objstore: DeleteObject: %w: %w", ErrChanged, err)
	}
	switch err = wrap("DeleteObject", err); {
	case errors.Is(err, ErrNoSuchKey):
		return nil
	case errors.Is(err, ErrChanged):
		switch _, herr := s.Head(ctx, r); {
		case errors.Is(herr, ErrNoSuchKey):
			return nil
		case herr != nil:
			// Keep the HEAD's error in the chain so Classify sees it (auth, throttle, canceled), not the 412.
			return fmt.Errorf("objstore: DeleteObject: %w: %w", ErrChanged, herr)
		}
	}
	return err
}

// wrap names the operation and marks the errors the bridge must tell apart. The SDK error stays in the chain
// for awsclient.Classify.
func wrap(op string, err error) error {
	switch {
	case err == nil:
		return nil
	case isNoSuchKey(err):
		return fmt.Errorf("objstore: %s: %w: %w", op, ErrNoSuchKey, err)
	case awsclient.Status(err) == http.StatusPreconditionFailed:
		return fmt.Errorf("objstore: %s: %w: %w", op, ErrChanged, err)
	}
	return fmt.Errorf("objstore: %s: %w", op, err)
}

// isNoSuchKey matches by code and status, not type (design §6): GetObjectTagging and PutObjectTagging return
// an untyped NoSuchKey, and HeadObject, whose error response has no body, reports a 404 as NotFound. Other
// operations name a missing bucket NoSuchBucket, which isn't a missing object, but a HEAD can't tell the two
// apart: the bridge reads the tags (design §3.2 step 3) before any HEAD, so a missing bucket surfaces there.
func isNoSuchKey(err error) bool {
	switch awsclient.Code(err) {
	case "NoSuchKey":
		return true
	case "NotFound":
		return awsclient.Status(err) == http.StatusNotFound
	}
	return false
}

// validated reports whether the SDK wraps the body in a checksum check: it records the algorithm only when
// the response has a full-object checksum it supports. Composite (multipart) checksums and algorithms the
// SDK can't compute are skipped silently.
func validated(out *s3.GetObjectOutput) bool {
	_, ok := s3.GetChecksumValidationMetadata(out.ResultMetadata)
	return ok
}

func info(size *int64, etag *string, meta map[string]string, missingMeta *int32) (Info, error) {
	if size == nil || *size < 0 || aws.ToString(etag) == "" {
		return Info{}, ErrResponse
	}
	// x-amz-missing-meta counts user metadata S3 couldn't return as headers; it might be the envelope.
	return Info{Size: *size, ETag: *etag, Encrypted: encrypted(meta) || aws.ToInt32(missingMeta) > 0}, nil
}

// encrypted reports S3 Encryption Client metadata, which SES writes when its S3 action has a KMS key. The
// client stores its envelope as user metadata named x-amz-*: x-amz-key (v1), x-amz-key-v2, x-amz-cek-alg,
// x-amz-iv and x-amz-wrap-alg (v2), and short names such as x-amz-c, x-amz-3 and x-amz-w (v3 and later).
// Any x-amz-* user metadata counts, so a future format is caught too: a false positive keeps the object and
// sends the message to the DLQ, where delivering ciphertext would be silent. The SDK strips x-amz-meta- and
// lowercases the rest.
func encrypted(meta map[string]string) bool {
	for k := range meta {
		if strings.HasPrefix(strings.ToLower(k), "x-amz-") {
			return true
		}
	}
	return false
}
