// SPDX-License-Identifier: MIT

package awsclient

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/smithy-go"
	smithyhttp "github.com/aws/smithy-go/transport/http"

	"github.com/bshaw/ses-lmtp-bridge/internal/pqtls"
)

// apiErr builds an error shaped like the SDK's: an operation error around a response error around the
// service's API error.
func apiErr(code string, status int) error {
	var inner error = &smithy.GenericAPIError{Code: code, Message: "detail"}
	if code == "" {
		inner = errors.New("no api error")
	}
	resp := &smithyhttp.ResponseError{
		Response: &smithyhttp.Response{Response: &http.Response{StatusCode: status}},
		Err:      inner,
	}
	return &smithy.OperationError{
		ServiceID:     "SQS",
		OperationName: "ReceiveMessage",
		Err:           &awshttp.ResponseError{ResponseError: resp, RequestID: "req"},
	}
}

func sendErr(err error) error {
	return &smithy.OperationError{ServiceID: "S3", OperationName: "GetObject", Err: &smithyhttp.RequestSendError{Err: err}}
}

// cutOff builds the SDK's error for a 200 whose body failed to decode, with err as the decoder's cause.
func cutOff(err error) error {
	resp := &smithyhttp.ResponseError{
		Response: &smithyhttp.Response{Response: &http.Response{StatusCode: http.StatusOK}},
		Err:      &smithy.DeserializationError{Err: err},
	}
	return &smithy.OperationError{
		ServiceID: "S3", OperationName: "ListObjectsV2",
		Err: &awshttp.ResponseError{ResponseError: resp, RequestID: "req"},
	}
}

type classCase struct {
	name string
	err  error
	want Class
}

// TestClassify is the hand-written classification table (design §10).
func TestClassify(t *testing.T) {
	t.Parallel()
	tests := []classCase{
		{"nil", nil, ClassOther},
		{"canceled", sendErr(context.Canceled), ClassCanceled},
		{"deadline", fmt.Errorf("op: %w", context.DeadlineExceeded), ClassNetwork},
		{"deadline sending", sendErr(context.DeadlineExceeded), ClassNetwork},
		{"not tls", sendErr(tls.RecordHeaderError{Msg: "first record does not look like a TLS handshake"}), ClassTLSPolicy},
		{"proxy alert", sendErr(&net.OpError{Op: "proxyconnect", Err: &net.OpError{Op: "remote error", Err: tls.AlertError(40)}}), ClassTLSPolicy},
		{"credential error", &smithy.OperationError{Err: &CredentialError{Err: errors.New("no provider")}}, ClassAuth},
		{"credential error tls", &CredentialError{Err: sendErr(tls.AlertError(40))}, ClassTLSPolicy},
		{"credential throttled", &CredentialError{Err: apiErr("Throttling", 400)}, ClassThrottle},
		{"credential 503", &CredentialError{Err: apiErr("ServiceUnavailable", 503)}, ClassServer},
		{"credential network", &CredentialError{Err: sendErr(errors.New("reset"))}, ClassNetwork},
		{"credential denied", &CredentialError{Err: apiErr("AccessDenied", 403)}, ClassAuth},
		{"kms throttled", apiErr("KmsThrottled", 400), ClassThrottle},
		{"kms throttling", apiErr("KMS.ThrottlingException", 400), ClassThrottle},
		{"over limit 403", apiErr("OverLimit", 403), ClassThrottle},
		{"local error", &smithy.OperationError{Err: errors.New("invalid params")}, ClassOther},
		{"plaintext", sendErr(fmt.Errorf("proxy: %w", ErrPlaintext)), ClassTLSPolicy},
		{"negotiated", sendErr(pqtls.ErrNegotiated), ClassTLSPolicy},
		{"remote alert", sendErr(&net.OpError{Op: "remote error", Err: tls.AlertError(40)}), ClassTLSPolicy},
		{"credential tls", &v4.SigningError{Err: sendErr(tls.AlertError(70))}, ClassTLSPolicy},
		{"expired", apiErr("RequestExpired", 400), ClassClockSkew},
		{"skewed", apiErr("RequestTimeTooSkewed", 403), ClassClockSkew},
		{"future", apiErr("RequestInTheFuture", 403), ClassClockSkew},
		{"access denied", apiErr("AccessDenied", 403), ClassAuth},
		{"sqs access denied", apiErr("AccessDeniedException", 400), ClassAuth},
		{"expired token", apiErr("ExpiredToken", 400), ClassAuth},
		{"bad key", apiErr("InvalidClientTokenId", 403), ClassAuth},
		{"bad sqs key", apiErr("UnrecognizedClientException", 400), ClassAuth},
		{"kms", apiErr("KMS.AccessDeniedException", 400), ClassAuth},
		{"bare 403", apiErr("", 403), ClassAuth},
		{"bare 401", apiErr("Weird", 401), ClassAuth},
		{"no credentials", &smithy.OperationError{Err: &v4.SigningError{Err: errors.New("no creds")}}, ClassAuth},
		{"throttling", apiErr("ThrottlingException", 400), ClassThrottle},
		{"slow down", apiErr("SlowDown", 503), ClassThrottle},
		{"sqs throttled", apiErr("RequestThrottled", 403), ClassThrottle},
		{"429", apiErr("", 429), ClassThrottle},
		{"500", apiErr("InternalError", 500), ClassServer},
		{"503", apiErr("ServiceUnavailable", 503), ClassServer},
		{"no such key", apiErr("NoSuchKey", 404), ClassClient},
		{"receipt handle", apiErr("ReceiptHandleIsInvalid", 400), ClassClient},
		{"connection refused", sendErr(&net.OpError{Op: "dial", Err: errors.New("refused")}), ClassNetwork},
		{"other alert", sendErr(&net.OpError{Op: "remote error", Err: tls.AlertError(80)}), ClassNetwork},
		{"cut-off body", cutOff(fmt.Errorf("failed to decode response body, %w", io.ErrUnexpectedEOF)), ClassNetwork},
		{"reset mid-body", cutOff(&net.OpError{Op: "read", Err: errors.New("connection reset by peer")}), ClassNetwork},
		{"malformed body", cutOff(errors.New("invalid character")), ClassOther},
		{"unexpected EOF elsewhere", fmt.Errorf("op: %w", io.ErrUnexpectedEOF), ClassOther},
		{"3xx", apiErr("Moved", 301), ClassOther},
		{"code only", &smithy.GenericAPIError{Code: "Odd"}, ClassOther},
		{"status only", apiErr("", 304), ClassOther},
		// Ordering: cancellation first, even inside a signing error or alongside a policy error; the policy
		// before credential errors; codes before statuses.
		{"credential canceled", &smithy.OperationError{Err: &v4.SigningError{Err: context.Canceled}}, ClassCanceled},
		{"canceled over policy", sendErr(errors.Join(context.Canceled, pqtls.ErrNegotiated)), ClassCanceled},
		{"credential plaintext", &v4.SigningError{Err: sendErr(ErrPlaintext)}, ClassTLSPolicy},
		{"policy over 403", errors.Join(apiErr("AccessDenied", 403), pqtls.ErrNegotiated), ClassTLSPolicy},
	}
	// Every code Classify names, at a status that wouldn't give the same class on its own.
	for _, code := range []string{"RequestExpired", "RequestTimeTooSkewed", "RequestInTheFuture"} {
		tests = append(tests, classCase{code, apiErr(code, 400), ClassClockSkew})
	}
	for _, code := range []string{
		"AccessDenied", "AccessDeniedException", "AuthFailure", "ExpiredToken", "ExpiredTokenException",
		"IncompleteSignature", "InvalidAccessKeyId", "InvalidClientTokenId", "InvalidIdentityToken",
		"InvalidSecurity", "InvalidSignatureException", "InvalidToken", "KMS.AccessDeniedException",
		"KmsAccessDenied", "MissingAuthenticationToken", "SignatureDoesNotMatch", "TokenRefreshRequired",
		"UnauthorizedOperation", "UnrecognizedClientException",
	} {
		tests = append(tests, classCase{code, apiErr(code, 400), ClassAuth})
	}
	for _, code := range []string{
		"Throttling", "ThrottlingException", "ThrottledException", "RequestThrottledException",
		"TooManyRequestsException", "ProvisionedThroughputExceededException", "RequestLimitExceeded",
		"BandwidthLimitExceeded", "LimitExceededException", "RequestThrottled", "SlowDown",
	} {
		tests = append(tests, classCase{code, apiErr(code, 400), ClassThrottle})
	}
	for _, tc := range tests {
		if got := Classify(tc.err); got != tc.want {
			t.Errorf("%s: Classify(%v) = %v, want %v", tc.name, tc.err, got, tc.want)
		}
	}
}

// TestClockSkewFromDate checks codes that services also use for skew are clock skew only when the
// response's Date is more than 5 minutes off (design §3.1).
func TestClockSkewFromDate(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	withDate := func(code, date string) error {
		resp := &http.Response{StatusCode: http.StatusForbidden, Header: http.Header{}}
		if date != "" {
			resp.Header.Set("Date", date)
		}
		return &smithy.OperationError{Err: &awshttp.ResponseError{ResponseError: &smithyhttp.ResponseError{
			Response: &smithyhttp.Response{Response: resp}, Err: &smithy.GenericAPIError{Code: code},
		}}}
	}
	off := func(d time.Duration) string { return now.Add(d).Format(http.TimeFormat) }
	for _, tc := range []classCase{
		{"behind", withDate("InvalidSignatureException", off(-10*time.Minute)), ClassClockSkew},
		{"ahead", withDate("SignatureDoesNotMatch", off(6*time.Minute)), ClassClockSkew},
		{"auth failure", withDate("AuthFailure", off(time.Hour)), ClassClockSkew},
		{"access denied", withDate("AccessDeniedException", off(-time.Hour)), ClassClockSkew},
		{"within limit", withDate("InvalidSignatureException", off(4*time.Minute)), ClassAuth},
		{"no date", withDate("InvalidSignatureException", ""), ClassAuth},
		{"bad date", withDate("InvalidSignatureException", "yesterday"), ClassAuth},
		{"other code", withDate("AccessDenied", off(time.Hour)), ClassAuth},
		{"no response", &smithy.GenericAPIError{Code: "AuthFailure"}, ClassAuth},
	} {
		if got := classify(tc.err, now); got != tc.want {
			t.Errorf("%s: classify = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestCodeAndStatus(t *testing.T) {
	t.Parallel()
	err := apiErr("NoSuchKey", 404)
	if Code(err) != "NoSuchKey" || Status(err) != 404 {
		t.Errorf("Code %q, Status %d", Code(err), Status(err))
	}
	if Code(nil) != "" || Status(nil) != 0 || Code(sendErr(errors.New("x"))) != "" || Status(sendErr(errors.New("x"))) != 0 {
		t.Error("Code or Status invented a value")
	}
}

func TestClassString(t *testing.T) {
	t.Parallel()
	seen := map[string]bool{}
	for c := ClassOther; c <= ClassNetwork; c++ {
		s := c.String()
		if s == "" || s == "unknown" || seen[s] {
			t.Errorf("Class(%d).String() = %q", c, s)
		}
		seen[s] = true
	}
	if Class(-1).String() != "unknown" || (ClassNetwork+1).String() != "unknown" {
		t.Error("out-of-range class not unknown")
	}
	// The labels are part of the metrics and log contract (design §5.1, §7).
	for c, want := range map[Class]string{
		ClassOther: "other", ClassCanceled: "canceled", ClassTLSPolicy: "tls_policy", ClassClockSkew: "clock_skew",
		ClassAuth: "auth", ClassThrottle: "throttle", ClassServer: "server", ClassClient: "client",
		ClassNetwork: "network",
	} {
		if got := c.String(); got != want {
			t.Errorf("Class(%d).String() = %q, want %q", c, got, want)
		}
	}
}
