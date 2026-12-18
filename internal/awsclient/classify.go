// SPDX-License-Identifier: MIT

package awsclient

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws/retry"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/aws/smithy-go"
	smithyhttp "github.com/aws/smithy-go/transport/http"

	"github.com/bshaw/ses-lmtp-bridge/internal/pqtls"
)

// Class is what kind of failure an AWS call had, for backoff, logging and metrics (design §3.1). The service
// packages look at Code for anything specific to an operation, such as NoSuchKey.
type Class int

// Classes. Classify checks error codes before HTTP statuses.
const (
	ClassOther     Class = iota // none of the below
	ClassCanceled               // the context ended
	ClassTLSPolicy              // no TLS 1.3 with ML-KEM, or plain HTTP (invariant 6)
	ClassClockSkew              // the request's signing time was rejected; check NTP
	ClassAuth                   // credentials missing, expired or rejected, or permission denied
	ClassThrottle               // throttled; back off
	ClassServer                 // an AWS 5xx
	ClassClient                 // any other 4xx; see Code
	ClassNetwork                // no complete HTTP response: DNS, connection, TLS, a deadline or a cut-off body
)

var classNames = [...]string{
	ClassOther:     "other",
	ClassCanceled:  "canceled",
	ClassTLSPolicy: "tls_policy",
	ClassClockSkew: "clock_skew",
	ClassAuth:      "auth",
	ClassThrottle:  "throttle",
	ClassServer:    "server",
	ClassClient:    "client",
	ClassNetwork:   "network",
}

// String returns the class's metric and log label.
func (c Class) String() string {
	if c < 0 || int(c) >= len(classNames) {
		return "unknown"
	}
	return classNames[c]
}

// clockSkewCodes are AWS error codes that mean the signing time was out of range.
var clockSkewCodes = map[string]bool{
	"RequestExpired":       true,
	"RequestTimeTooSkewed": true,
	"RequestInTheFuture":   true,
}

// authCodes are AWS error codes for credentials and permissions across STS, SQS, S3 and KMS.
var authCodes = map[string]bool{
	"AccessDenied":                true,
	"AccessDeniedException":       true,
	"AuthFailure":                 true,
	"ExpiredToken":                true,
	"ExpiredTokenException":       true,
	"IncompleteSignature":         true,
	"InvalidAccessKeyId":          true,
	"InvalidClientTokenId":        true,
	"InvalidIdentityToken":        true,
	"InvalidSecurity":             true,
	"InvalidSignatureException":   true,
	"InvalidToken":                true,
	"KMS.AccessDeniedException":   true,
	"KmsAccessDenied":             true,
	"MissingAuthenticationToken":  true,
	"SignatureDoesNotMatch":       true,
	"TokenRefreshRequired":        true,
	"UnauthorizedOperation":       true,
	"UnrecognizedClientException": true,
}

// skewCodes are codes that services also send for a skewed signing time; they mean clock skew only when the
// response's Date header is far from local time, as the SDK's own skew detection decides.
var skewCodes = map[string]bool{
	"AccessDeniedException":     true,
	"AuthFailure":               true,
	"InvalidSignatureException": true,
	"SignatureDoesNotMatch":     true,
}

// maxSkew is how far the server's Date may be from local time before a skewCodes error is clock skew. AWS
// accepts signatures up to 5 minutes off.
const maxSkew = 5 * time.Minute

// throttleCodes adds SQS's to the SDK's throttle codes: KMS throttling of an encrypted queue, and OverLimit
// (too many messages in flight), which only backing off resolves.
var throttleCodes = map[string]bool{
	"KmsThrottled":            true,
	"KMS.ThrottlingException": true,
	"OverLimit":               true,
}

// Classify sorts an error from an SDK call. It never inspects message text. The caller checks its own
// context first: ClassCanceled is only for cancellation, and a deadline that expires mid-request is
// ClassNetwork.
func Classify(err error) Class {
	return classify(err, time.Now())
}

func classify(err error, now time.Time) Class {
	code, status := Code(err), Status(err)
	switch {
	case err == nil:
		return ClassOther
	case errors.Is(err, context.Canceled):
		return ClassCanceled
	case errors.Is(err, ErrPlaintext), pqtls.IsPolicyError(err):
		return ClassTLSPolicy
	case clockSkewCodes[code], skewCodes[code] && skewed(err, now):
		return ClassClockSkew
	case authCodes[code]:
		return ClassAuth
	// Codes before statuses: SQS sends RequestThrottled with 403.
	case isThrottle(code), status == http.StatusTooManyRequests:
		return ClassThrottle
	case status == http.StatusUnauthorized, status == http.StatusForbidden:
		return ClassAuth
	case status >= http.StatusInternalServerError:
		return ClassServer
	case status >= http.StatusBadRequest:
		return ClassClient
	case isSendError(err), isCutOff(err), errors.Is(err, context.DeadlineExceeded):
		return ClassNetwork
	// Last, so a credential fetch that STS throttled or failed with a 5xx or a network error keeps that class:
	// only failures with no AWS cause, such as a missing token file, are auth.
	case isCredentialError(err):
		return ClassAuth
	}
	return ClassOther
}

func isThrottle(code string) bool {
	_, ok := retry.DefaultThrottleErrorCodes[code]
	return ok || throttleCodes[code]
}

// isCredentialError reports a failure to get credentials before the request was sent: the provider wrapper
// New installs marks it, and the v4 signing middleware some SDK paths use wraps it in a SigningError.
func isCredentialError(err error) bool {
	if _, ok := errors.AsType[*CredentialError](err); ok {
		return true
	}
	_, ok := errors.AsType[*v4.SigningError](err)
	return ok
}

// isSendError reports a request that got no HTTP response: DNS, connection, TLS or I/O failure.
func isSendError(err error) bool {
	_, ok := errors.AsType[*smithyhttp.RequestSendError](err)
	return ok
}

// isCutOff reports a response whose body ended early or broke while the SDK decoded it, as when the
// connection drops mid-body. The SDK doesn't retry these, and the status is the successful one the response
// started with, so nothing else would mark them as a network failure.
func isCutOff(err error) bool {
	de, ok := errors.AsType[*smithy.DeserializationError](err)
	if !ok {
		return false
	}
	if errors.Is(de.Err, io.ErrUnexpectedEOF) {
		return true
	}
	_, ok = errors.AsType[net.Error](de.Err)
	return ok
}

// skewed reports whether the response carrying err has a Date header more than maxSkew from now.
func skewed(err error, now time.Time) bool {
	// A smithy ResponseError always carries its response; Status already relies on that.
	re, ok := errors.AsType[responseError](err)
	if !ok {
		return false
	}
	date, perr := http.ParseTime(re.HTTPResponse().Header.Get("Date"))
	if perr != nil {
		return false
	}
	return now.Sub(date).Abs() > maxSkew
}

// responseError is an error that carries the HTTP response, as smithy's ResponseError does.
type responseError interface {
	error
	HTTPResponse() *smithyhttp.Response
}

// Code returns the AWS error code (smithy.APIError.ErrorCode), or "" when there is none.
func Code(err error) string {
	if apiErr, ok := errors.AsType[smithy.APIError](err); ok {
		return apiErr.ErrorCode()
	}
	return ""
}

// Status returns the HTTP status of the response that carried the error, or 0 when there was none.
func Status(err error) int {
	if re, ok := errors.AsType[statusError](err); ok {
		return re.HTTPStatusCode()
	}
	return 0
}

// statusError is an error that carries an HTTP response status, as smithy's ResponseError does.
type statusError interface {
	error
	HTTPStatusCode() int
}
