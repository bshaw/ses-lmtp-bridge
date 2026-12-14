// SPDX-License-Identifier: MIT

package queue

import (
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/sqs"

	"github.com/bshaw/ses-lmtp-bridge/internal/awsclient"
)

func TestUpTo(t *testing.T) {
	t.Parallel()
	for _, n := range []int64{0, -1} {
		if got := upTo(n); got != 0 {
			t.Errorf("upTo(%d) = %d", n, got)
		}
	}
}

func TestSeconds(t *testing.T) {
	t.Parallel()
	for d, want := range map[time.Duration]int32{
		-time.Second: 0, 0: 0, 1999 * time.Millisecond: 1, 12 * time.Hour: 43200, 13 * time.Hour: 43200,
	} {
		if got := seconds(d); got != want {
			t.Errorf("seconds(%v) = %d; want %d", d, got, want)
		}
	}
}

// sdkBody is the message body in TestSDK, and sdkBodyMD5 its MD5 in hex, which SQS sends and the SDK checks.
const (
	sdkBody    = `{"Type":"Notification"}`
	sdkBodyMD5 = "c8abc6fc0fc93036212b178cefec2b77"
)

// sqsCall is a request the fake SQS endpoint saw: the operation from X-Amz-Target, and the JSON body.
type sqsCall struct {
	op   string
	body map[string]any
}

// TestSDK runs the queue against a local SQS endpoint through the real SDK client and the PQ-only transport,
// so it sees the JSON protocol's request encoding, the receive body checksum and query-compatible error
// codes, which the in-memory fake can't show.
func TestSDK(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	var calls []sqsCall
	q := sdkQueue(t, 10, func(w http.ResponseWriter, r *http.Request) {
		op := strings.TrimPrefix(r.Header.Get("X-Amz-Target"), "AmazonSQS.")
		raw, _ := io.ReadAll(r.Body)
		var in map[string]any
		if err := json.Unmarshal(raw, &in); err != nil {
			t.Errorf("%s body %q: %v", op, raw, err)
		}
		mu.Lock()
		calls = append(calls, sqsCall{op, in})
		mu.Unlock()
		sqsReply(w, op)
	})
	m := receiveOne(t, q)
	if m.ID != "m1" || m.Body != sdkBody || m.ReceiveCount != 2 || m.SentAt.UnixMilli() != 1700000000000 ||
		!m.RedriveBy.Equal(time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)) || m.handle != "h1" {
		t.Errorf("message %+v", m)
	}
	err := m.setVisibility(t.Context(), 30*time.Second)
	if !handleGone(err) {
		t.Errorf("ChangeMessageVisibility error %v (code %q) isn't a lost handle", err, awsclient.Code(err))
	}
	if err := m.SendToDLQ(t.Context(), DLQEntry{Reason: "bad_recipient", FailedIndices: []int{2}}); err != nil {
		t.Error(err)
	}
	if err := m.Delete(t.Context()); err != nil {
		t.Error(err)
	}

	want := []string{
		`GetQueueAttributes {"AttributeNames":["VisibilityTimeout"],"QueueUrl":"https://sqs.eu-west-1.amazonaws.com/123456789012/in"}`,
		`ReceiveMessage {"MaxNumberOfMessages":10,"MessageAttributeNames":["bridge_redrive_by"],` +
			`"MessageSystemAttributeNames":["ApproximateReceiveCount","SentTimestamp"],` +
			`"QueueUrl":"https://sqs.eu-west-1.amazonaws.com/123456789012/in","WaitTimeSeconds":10}`,
		`ChangeMessageVisibility {"QueueUrl":"https://sqs.eu-west-1.amazonaws.com/123456789012/in","ReceiptHandle":"h1","VisibilityTimeout":30}`,
		`SendMessage {"MessageAttributes":{"bridge_failed_indices":{"DataType":"String","StringValue":"2"},` +
			`"bridge_reason":{"DataType":"String","StringValue":"bad_recipient"}},"MessageBody":` + strconvQuote(sdkBody) +
			`,"QueueUrl":"https://sqs.eu-west-1.amazonaws.com/123456789012/dlq"}`,
		`DeleteMessage {"QueueUrl":"https://sqs.eu-west-1.amazonaws.com/123456789012/in","ReceiptHandle":"h1"}`,
	}
	mu.Lock()
	defer mu.Unlock()
	checkCalls(t, calls, want)
}

// sqsReply answers op as SQS would for TestSDK: a message with sdkBody, and a lost receipt handle.
func sqsReply(w http.ResponseWriter, op string) {
	w.Header().Set("Content-Type", "application/x-amz-json-1.0")
	switch op {
	case "GetQueueAttributes":
		_, _ = io.WriteString(w, `{"Attributes":{"VisibilityTimeout":"30"}}`)
	case "ReceiveMessage":
		_, _ = io.WriteString(w, `{"Messages":[{"MessageId":"m1","ReceiptHandle":"h1","Body":`+
			strconvQuote(sdkBody)+`,"MD5OfBody":"`+sdkBodyMD5+`",`+
			`"Attributes":{"ApproximateReceiveCount":"2","SentTimestamp":"1700000000000"},`+
			`"MessageAttributes":{"bridge_redrive_by":{"DataType":"String","StringValue":"2030-01-02T03:04:05Z"}}}]}`)
	case "ChangeMessageVisibility":
		w.Header().Set("X-Amzn-Query-Error", "AWS.SimpleQueueService.MessageNotInflight;Sender")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"__type":"com.amazonaws.sqs#MessageNotInflight","message":"m"}`)
	case "SendMessage":
		_, _ = io.WriteString(w, `{"MessageId":"d1","MD5OfMessageBody":"`+sdkBodyMD5+`"}`)
	default:
		_, _ = io.WriteString(w, `{}`)
	}
}

// receiveOne receives a batch that must hold one message.
func receiveOne(t *testing.T, q *Queue) *Message {
	t.Helper()
	msgs, err := q.receive(t.Context())
	if err != nil || len(msgs) != 1 {
		t.Fatalf("receive = %v, %v", msgs, err)
	}
	return msgs[0]
}

// checkCalls compares requests with want, each an operation and its body as JSON with sorted keys.
func checkCalls(t *testing.T, calls []sqsCall, want []string) {
	t.Helper()
	if len(calls) != len(want) {
		t.Fatalf("%d calls; want %d: %+v", len(calls), len(want), calls)
	}
	for i, c := range calls {
		enc, _ := json.Marshal(c.body)
		if got := c.op + " " + string(enc); got != want[i] {
			t.Errorf("call %d:\n got %s\nwant %s", i, got, want[i])
		}
	}
}

// TestSDKBodyChecksum checks that the SDK's MD5 check on received bodies is on: a corrupted body fails the
// whole receive, so the bridge never parses it.
func TestSDKBodyChecksum(t *testing.T) {
	t.Parallel()
	q := sdkQueue(t, 1, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-amz-json-1.0")
		if r.Header.Get("X-Amz-Target") == "AmazonSQS.GetQueueAttributes" {
			_, _ = io.WriteString(w, `{"Attributes":{"VisibilityTimeout":"30"}}`)
			return
		}
		_, _ = io.WriteString(w, `{"Messages":[{"MessageId":"m1","ReceiptHandle":"h1","Body":"x",`+
			`"MD5OfBody":"00000000000000000000000000000000"}]}`)
	})
	if msgs, err := q.receive(t.Context()); err == nil {
		t.Errorf("receive = %+v; want a checksum error", msgs)
	}
}

// TestSDKReceiveOneAttempt checks design §3.1: ReceiveMessage makes one attempt even on a client that
// retries, so a failed poll and a retry can't use up the time before a late arrival's first extension.
func TestSDKReceiveOneAttempt(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	receives := 0
	q := sdkQueueWith(t, 1, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-amz-json-1.0")
		if r.Header.Get("X-Amz-Target") == "AmazonSQS.GetQueueAttributes" {
			_, _ = io.WriteString(w, `{"Attributes":{"VisibilityTimeout":"30"}}`)
			return
		}
		mu.Lock()
		receives++
		mu.Unlock()
		w.Header().Set("X-Amzn-Query-Error", "InternalError;Receiver")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = io.WriteString(w, `{"__type":"com.amazonaws.sqs#InternalError","message":"m"}`)
	}, func(o *sqs.Options) { o.RetryMaxAttempts = 3 })
	if msgs, err := q.receive(t.Context()); err == nil {
		t.Errorf("receive = %+v; want a server error", msgs)
	}
	mu.Lock()
	defer mu.Unlock()
	if receives != 1 {
		t.Errorf("%d ReceiveMessage requests; want 1", receives)
	}
}

// sdkQueue opens a queue with a batch size of batch on the real SDK client, talking to a local TLS endpoint
// served by h.
func sdkQueue(t *testing.T, batch int, h http.HandlerFunc) *Queue {
	t.Helper()
	return sdkQueueWith(t, batch, h, func(o *sqs.Options) { o.RetryMaxAttempts = 1 })
}

// sdkQueueWith is sdkQueue with the SDK client's options edited by edit.
func sdkQueueWith(t *testing.T, batch int, h http.HandlerFunc, edit func(*sqs.Options)) *Queue {
	t.Helper()
	srv := httptest.NewUnstartedServer(h)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	client := sqs.New(sqs.Options{
		Region: "eu-west-1", BaseEndpoint: aws.String(srv.URL), HTTPClient: awsclient.HTTPClient(roots),
		Credentials: credentials.NewStaticCredentialsProvider("test-key-id", "test-secret", ""),
	}, edit)
	q, err := Open(t.Context(), client, Options{
		QueueURL: "https://sqs.eu-west-1.amazonaws.com/123456789012/in", DLQURL: "https://sqs.eu-west-1.amazonaws.com/123456789012/dlq",
		Concurrency: 1, MaxMessages: batch, BackoffCap: time.Minute, AWSBackoffCap: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	return q
}

func strconvQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// TestMarkAlive checks that Alive never goes back: a heartbeat that read the clock before a receive but
// finished after it mustn't make the queue look older than it is (design §7).
func TestMarkAlive(t *testing.T) {
	t.Parallel()
	q := &Queue{}
	t1 := time.Date(2001, 2, 3, 4, 5, 6, 0, time.UTC)
	q.markAlive(t1)
	q.markAlive(t1.Add(-time.Second))
	if !q.Alive().Equal(t1) {
		t.Errorf("Alive = %v after an older mark; want %v", q.Alive(), t1)
	}
	q.markAlive(t1.Add(time.Second))
	if !q.Alive().Equal(t1.Add(time.Second)) {
		t.Errorf("Alive = %v; want the newer mark", q.Alive())
	}
}

// TestAWSDelay checks the equal jitter of design §3.1: between half and all of the ceiling, spread over it.
func TestAWSDelay(t *testing.T) {
	t.Parallel()
	lo, hi := time.Hour, time.Duration(0)
	for range 200 {
		d := awsDelay(3, time.Minute) // ceiling 4 s
		if d < 2*time.Second || d > 4*time.Second {
			t.Fatalf("awsDelay(3, 1m) = %v; want 2 s to 4 s", d)
		}
		lo, hi = min(lo, d), max(hi, d)
	}
	if lo > 2500*time.Millisecond || hi < 3500*time.Millisecond {
		t.Errorf("awsDelay(3, 1m) ranged over [%v, %v] in 200 tries; want it spread over [2 s, 4 s]", lo, hi)
	}
}

// TestSDKHandleGone checks the codes the SDK reports for a refused extension, with SQS's query-compatible
// header and without it, so a lost receipt handle is recognised however SQS words it.
func TestSDKHandleGone(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		typ, query string
		gone       bool
	}{
		{"ReceiptHandleIsInvalid", "ReceiptHandleIsInvalid;Sender", true},
		{"ReceiptHandleIsInvalid", "", true},
		{"MessageNotInflight", "AWS.SimpleQueueService.MessageNotInflight;Sender", true},
		{"MessageNotInflight", "", true},
		{"InvalidParameterValue", "InvalidParameterValue;Sender", true},
		{"InternalError", "InternalError;Receiver", false},
	} {
		t.Run(tc.typ+"/"+tc.query, func(t *testing.T) {
			t.Parallel()
			q := sdkQueue(t, 1, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/x-amz-json-1.0")
				switch r.Header.Get("X-Amz-Target") {
				case "AmazonSQS.GetQueueAttributes":
					_, _ = io.WriteString(w, `{"Attributes":{"VisibilityTimeout":"30"}}`)
				case "AmazonSQS.ReceiveMessage":
					_, _ = io.WriteString(w, `{"Messages":[{"MessageId":"m1","ReceiptHandle":"h1"}]}`)
				default:
					if tc.query != "" {
						w.Header().Set("X-Amzn-Query-Error", tc.query)
					}
					w.WriteHeader(http.StatusBadRequest)
					_, _ = io.WriteString(w, `{"__type":"com.amazonaws.sqs#`+tc.typ+`","message":"m"}`)
				}
			})
			err := receiveOne(t, q).setVisibility(t.Context(), time.Second)
			if err == nil || handleGone(err) != tc.gone {
				t.Errorf("error %v (code %q): handleGone = %v; want %v", err, awsclient.Code(err), handleGone(err), tc.gone)
			}
		})
	}
}
