// SPDX-License-Identifier: MIT

package queue_test

import (
	"context"
	"errors"
	"math"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sqs"
	"github.com/aws/aws-sdk-go-v2/service/sqs/types"

	"github.com/bshaw/ses-lmtp-bridge/internal/queue"
)

const (
	day    = 24 * time.Hour
	dlqARN = "arn:aws:sqs:eu-west-1:123456789012:inbound-dlq"
)

// attrsAPI answers GetQueueAttributes from per-URL maps; every other call panics through the nil API.
type attrsAPI struct {
	queue.API
	byURL map[string]map[string]string
	err   map[string]error
	in    []*sqs.GetQueueAttributesInput
}

func (a *attrsAPI) GetQueueAttributes(
	_ context.Context, in *sqs.GetQueueAttributesInput, _ ...func(*sqs.Options),
) (*sqs.GetQueueAttributesOutput, error) {
	a.in = append(a.in, in)
	url := aws.ToString(in.QueueUrl)
	if err := a.err[url]; err != nil {
		return nil, err
	}
	return &sqs.GetQueueAttributesOutput{Attributes: a.byURL[url]}, nil
}

func secs(d time.Duration) string { return strconv.Itoa(int(d / time.Second)) }

// goodQueues are the worked example of design §3.10: visibility 5 min, maxReceiveCount 1000, 14-day retention.
func goodQueues() *attrsAPI {
	return &attrsAPI{byURL: map[string]map[string]string{
		queueURL: {
			"VisibilityTimeout":      secs(5 * time.Minute),
			"MessageRetentionPeriod": secs(14 * day),
			"RedrivePolicy":          `{"deadLetterTargetArn":"` + dlqARN + `","maxReceiveCount":1000}`,
		},
		dlqURL: {"QueueArn": dlqARN, "MessageRetentionPeriod": secs(14 * day)},
	}}
}

func readRetention(t *testing.T, a *attrsAPI) queue.Retention {
	t.Helper()
	r, err := queue.ReadRetention(t.Context(), a, queueURL, dlqURL)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestReadRetention(t *testing.T) {
	t.Parallel()
	a := goodQueues()
	r := readRetention(t, a)
	if r.Visibility != 5*time.Minute || r.SourceRetention != 14*day || r.DLQRetention != 14*day ||
		r.MaxReceiveCount != 1000 {
		t.Errorf("Retention = %+v", r)
	}
	if len(a.in) != 2 {
		t.Fatalf("%d GetQueueAttributes calls", len(a.in))
	}
	want := []struct {
		url   string
		names []types.QueueAttributeName
	}{
		{queueURL, []types.QueueAttributeName{"VisibilityTimeout", "MessageRetentionPeriod", "RedrivePolicy"}},
		{dlqURL, []types.QueueAttributeName{"QueueArn", "MessageRetentionPeriod"}},
	}
	for i, w := range want {
		if aws.ToString(a.in[i].QueueUrl) != w.url || !slices.Equal(a.in[i].AttributeNames, w.names) {
			t.Errorf("call %d: %s %v, want %s %v", i, aws.ToString(a.in[i].QueueUrl), a.in[i].AttributeNames,
				w.url, w.names)
		}
	}
	if rep := r.Evaluate(5*time.Minute, 45); len(rep.Failed) > 0 || len(rep.Warned) > 0 {
		t.Errorf("worked example: %+v", rep)
	}
}

func TestReadRetentionRedrivePolicy(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		policy string
		count  int
	}{
		"count as a string": {`{"deadLetterTargetArn":"` + dlqARN + `","maxReceiveCount":"7"}`, 7},
		"count of one":      {`{"deadLetterTargetArn":"` + dlqARN + `","maxReceiveCount":1}`, 1},
		"none":              {"", 0},
		"not JSON":          {"{", 0},
		"no target":         {`{"maxReceiveCount":5}`, 0},
		"no count":          {`{"deadLetterTargetArn":"` + dlqARN + `"}`, 0},
		"count zero":        {`{"deadLetterTargetArn":"` + dlqARN + `","maxReceiveCount":0}`, 0},
		// Only the console guide limits it to 1,000, so a larger count is read; it makes H longer.
		"count over 1000":    {`{"deadLetterTargetArn":"` + dlqARN + `","maxReceiveCount":1001}`, 1001},
		"count over int32":   {`{"deadLetterTargetArn":"` + dlqARN + `","maxReceiveCount":2147483648}`, 0},
		"count negative":     {`{"deadLetterTargetArn":"` + dlqARN + `","maxReceiveCount":-1}`, 0},
		"count null":         {`{"deadLetterTargetArn":"` + dlqARN + `","maxReceiveCount":null}`, 0},
		"count not a number": {`{"deadLetterTargetArn":"` + dlqARN + `","maxReceiveCount":"x"}`, 0},
		"count fractional":   {`{"deadLetterTargetArn":"` + dlqARN + `","maxReceiveCount":2.5}`, 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a := goodQueues()
			a.byURL[queueURL]["RedrivePolicy"] = tc.policy
			r := readRetention(t, a)
			if r.MaxReceiveCount != tc.count {
				t.Errorf("MaxReceiveCount = %d, want %d", r.MaxReceiveCount, tc.count)
			}
			rep := r.Evaluate(5*time.Minute, 45)
			if failed := slices.Contains(rep.Failed, queue.CheckRedrivePolicy); failed != (tc.count == 0) {
				t.Errorf("Failed = %v", rep.Failed)
			}
		})
	}
}

func TestReadRetentionErrors(t *testing.T) {
	t.Parallel()
	for name, edit := range map[string]func(*attrsAPI){
		"no visibility":         func(a *attrsAPI) { delete(a.byURL[queueURL], "VisibilityTimeout") },
		"bad source retention":  func(a *attrsAPI) { a.byURL[queueURL]["MessageRetentionPeriod"] = "1d" },
		"negative retention":    func(a *attrsAPI) { a.byURL[dlqURL]["MessageRetentionPeriod"] = "-1" },
		"huge retention":        func(a *attrsAPI) { a.byURL[dlqURL]["MessageRetentionPeriod"] = "99999999999" },
		"no DLQ retention":      func(a *attrsAPI) { delete(a.byURL[dlqURL], "MessageRetentionPeriod") },
		"no DLQ ARN":            func(a *attrsAPI) { delete(a.byURL[dlqURL], "QueueArn") },
		"no attributes at all":  func(a *attrsAPI) { a.byURL = nil },
		"source attributes nil": func(a *attrsAPI) { a.byURL[queueURL] = nil },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a := goodQueues()
			edit(a)
			if _, err := queue.ReadRetention(t.Context(), a, queueURL, dlqURL); !errors.Is(err, queue.ErrAttributes) {
				t.Errorf("err = %v, want ErrAttributes", err)
			}
		})
	}
	for url, which := range map[string]string{queueURL: queue.SourceQueue, dlqURL: queue.DeadLetterQueue} {
		a := goodQueues()
		cause := apiError("AccessDenied")
		a.err = map[string]error{url: cause}
		_, err := queue.ReadRetention(t.Context(), a, queueURL, dlqURL)
		var ae *queue.AttributesError
		if !errors.Is(err, cause) || !errors.As(err, &ae) || ae.Queue != which {
			t.Errorf("%s: err = %v, want the API error on the %s queue", url, err, which)
		}
		if want := "queue: GetQueueAttributes on the " + which + " queue failed"; err.Error() != want {
			t.Errorf("Error() = %q, want %q: the SDK text stays out", err.Error(), want)
		}
	}
}

func TestHorizon(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		n        int
		cap, vis time.Duration
		want     time.Duration
	}{
		// Design §3.10's examples: H ≈ 3.5 days, and ≈ 10.4 days with the default 15-minute cap.
		{1000, 5 * time.Minute, 5 * time.Minute, 300000 * time.Second},
		{1000, 15 * time.Minute, 5 * time.Minute, (9*300 + 512 + 990*900) * time.Second},
		// Four attempts at the visibility timeout (ceilings 1, 2, 4, 8 s), then 16 … 512 s, then two at the cap.
		{12, 15 * time.Minute, 10 * time.Second, 2848 * time.Second},
		{1, 15 * time.Minute, 10 * time.Second, 10 * time.Second},
		{0, 15 * time.Minute, 10 * time.Second, 0},
		{1000, 12 * time.Hour, 12 * time.Hour, 12000 * time.Hour},
		// A count SQS's API allows but nothing should use saturates instead of overflowing.
		{math.MaxInt32, 12 * time.Hour, 12 * time.Hour, math.MaxInt64},
		{math.MaxInt32, 12 * time.Hour, 10 * time.Second, math.MaxInt64},
	} {
		if got := queue.Horizon(tc.n, tc.cap, tc.vis); got != tc.want {
			t.Errorf("Horizon(%d, %v, %v) = %v, want %v", tc.n, tc.cap, tc.vis, got, tc.want)
		}
	}
	// The closed form past 30 attempts matches adding every attempt's ceiling, 1 s × 2^(n−1) up to the cap.
	for _, n := range []int{29, 30, 31, 32, 100, 5000} {
		for _, c := range []time.Duration{time.Second, 15 * time.Minute, 12 * time.Hour} {
			for _, v := range []time.Duration{10 * time.Second, 5 * time.Minute, 12 * time.Hour} {
				want := sumCeilings(n, c, v)
				if got := queue.Horizon(n, c, v); got != want {
					t.Errorf("Horizon(%d, %v, %v) = %v, want %v", n, c, v, got, want)
				}
			}
		}
	}
}

// sumCeilings adds every attempt's term one by one: the longer of the visibility timeout and the attempt's
// backoff ceiling, 1 s × 2^(n−1) up to the cap.
func sumCeilings(n int, limit, visibility time.Duration) time.Duration {
	var sum time.Duration
	for i := 1; i <= n; i++ {
		ceil := limit
		if i <= 30 { // 1 s × 2^33 overflows; by 2^30 every cap here is reached
			ceil = min(limit, time.Second<<(i-1))
		}
		sum += max(ceil, visibility)
	}
	return sum
}

func TestEvaluate(t *testing.T) {
	t.Parallel()
	// H = 1000 × 5 min ≈ 3.47 days throughout, unless edited.
	const h = 300000 * time.Second
	for name, tc := range map[string]struct {
		edit      func(*attrsAPI)
		lifecycle int
		failed    []queue.Check
		warned    []queue.Warning
	}{
		"worked example": {lifecycle: 45},
		"lifecycle at the full minimum": {
			// 14 + 14 + 2 days + H is 33.47 days; 34 is the first whole day above it.
			lifecycle: 34,
		},
		"lifecycle below the full minimum": {lifecycle: 33, warned: []queue.Warning{queue.WarnLifecycleMinimum}},
		"lifecycle at the DLQ bound": {
			lifecycle: 16, warned: []queue.Warning{queue.WarnLifecycleMinimum},
		},
		"lifecycle below the DLQ bound": {
			lifecycle: 15, failed: []queue.Check{queue.CheckLifecycle}, warned: []queue.Warning{queue.WarnLifecycleMinimum},
		},
		"source retention equal to H": {
			edit:      func(a *attrsAPI) { a.byURL[queueURL]["MessageRetentionPeriod"] = secs(h) },
			lifecycle: 45,
		},
		"source retention below H": {
			edit:      func(a *attrsAPI) { a.byURL[queueURL]["MessageRetentionPeriod"] = secs(h - time.Second) },
			lifecycle: 45, failed: []queue.Check{queue.CheckSourceRetention},
		},
		"DLQ margin exactly two days": {
			edit:      func(a *attrsAPI) { a.byURL[dlqURL]["MessageRetentionPeriod"] = secs(h + 2*day) },
			lifecycle: 45, warned: []queue.Warning{queue.WarnDLQRetentionMaximum},
		},
		"DLQ margin under two days": {
			edit:      func(a *attrsAPI) { a.byURL[dlqURL]["MessageRetentionPeriod"] = secs(h + 2*day - time.Second) },
			lifecycle: 45, failed: []queue.Check{queue.CheckDLQRetention}, warned: []queue.Warning{queue.WarnDLQRetentionMaximum},
		},
		"DLQ retention below H": {
			edit:      func(a *attrsAPI) { a.byURL[dlqURL]["MessageRetentionPeriod"] = secs(day) },
			lifecycle: 45, failed: []queue.Check{queue.CheckDLQRetention}, warned: []queue.Warning{queue.WarnDLQRetentionMaximum},
		},
		"H too long for any retention": {
			// Design §3.10: visibility 30 min × 1000 receives gives H ≈ 21 days, which can't work.
			edit:      func(a *attrsAPI) { a.byURL[queueURL]["VisibilityTimeout"] = secs(30 * time.Minute) },
			lifecycle: 100, failed: []queue.Check{queue.CheckSourceRetention, queue.CheckDLQRetention},
		},
		"redrive target is another queue": {
			edit: func(a *attrsAPI) {
				a.byURL[queueURL]["RedrivePolicy"] = `{"deadLetterTargetArn":"arn:aws:sqs:eu-west-1:123456789012:other","maxReceiveCount":5}`
			},
			lifecycle: 45, failed: []queue.Check{queue.CheckRedriveTarget},
		},
		"no redrive policy": {
			edit:      func(a *attrsAPI) { delete(a.byURL[queueURL], "RedrivePolicy") },
			lifecycle: 45, failed: []queue.Check{queue.CheckRedrivePolicy},
		},
		"visibility below the minimum": {
			edit:      func(a *attrsAPI) { a.byURL[queueURL]["VisibilityTimeout"] = "9" },
			lifecycle: 45, failed: []queue.Check{queue.CheckVisibility},
		},
		"visibility at the minimum": {
			// The 5-minute cap dominates a 10 s timeout, so H is as in the worked example.
			edit:      func(a *attrsAPI) { a.byURL[queueURL]["VisibilityTimeout"] = "10" },
			lifecycle: 45,
		},
		"visibility at 12 hours": {
			edit: func(a *attrsAPI) {
				a.byURL[queueURL]["VisibilityTimeout"] = secs(12 * time.Hour)
				a.byURL[queueURL]["RedrivePolicy"] = `{"deadLetterTargetArn":"` + dlqARN + `","maxReceiveCount":2}`
			},
			lifecycle: 45,
		},
		"huge receive count": {
			edit: func(a *attrsAPI) {
				a.byURL[queueURL]["RedrivePolicy"] = `{"deadLetterTargetArn":"` + dlqARN + `","maxReceiveCount":"2147483647"}`
			},
			lifecycle: 36500, failed: []queue.Check{queue.CheckSourceRetention, queue.CheckDLQRetention},
			warned: []queue.Warning{queue.WarnLifecycleMinimum},
		},
		"visibility over 12 hours": {
			edit:      func(a *attrsAPI) { a.byURL[queueURL]["VisibilityTimeout"] = secs(12*time.Hour + time.Second) },
			lifecycle: 45, failed: []queue.Check{queue.CheckVisibility},
		},
		"bad visibility and no redrive policy": {
			edit: func(a *attrsAPI) {
				a.byURL[queueURL]["VisibilityTimeout"] = "0"
				delete(a.byURL[queueURL], "RedrivePolicy")
			},
			lifecycle: 1, failed: []queue.Check{queue.CheckVisibility, queue.CheckRedrivePolicy},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a := goodQueues()
			if tc.edit != nil {
				tc.edit(a)
			}
			rep := readRetention(t, a).Evaluate(5*time.Minute, tc.lifecycle)
			if !slices.Equal(rep.Failed, tc.failed) || !slices.Equal(rep.Warned, tc.warned) {
				t.Errorf("Failed %v Warned %v, want %v %v", rep.Failed, rep.Warned, tc.failed, tc.warned)
			}
		})
	}
}

func TestEvaluateReport(t *testing.T) {
	t.Parallel()
	rep := readRetention(t, goodQueues()).Evaluate(5*time.Minute, 45)
	if want := 300000 * time.Second; rep.Horizon != want {
		t.Errorf("Horizon = %v, want %v", rep.Horizon, want)
	}
	if want := 30*day + 300000*time.Second; rep.Minimum != want {
		t.Errorf("Minimum = %v, want %v", rep.Minimum, want)
	}
	if want := 43*day - 300000*time.Second; rep.RedriveWindow != want {
		t.Errorf("RedriveWindow = %v, want %v", rep.RedriveWindow, want)
	}
	// The backoff cap counts: the default 15-minute cap makes H ≈ 10.4 days and the minimum ≈ 40.4 days,
	// which 45 still covers; 40 days doesn't.
	rep = readRetention(t, goodQueues()).Evaluate(15*time.Minute, 45)
	if want := (9*300 + 512 + 990*900) * time.Second; rep.Horizon != want || rep.Failed != nil || rep.Warned != nil {
		t.Errorf("at a 15-minute cap: %+v, want Horizon %v", rep, want)
	}
	rep = readRetention(t, goodQueues()).Evaluate(15*time.Minute, 40)
	if !slices.Equal(rep.Warned, []queue.Warning{queue.WarnLifecycleMinimum}) {
		t.Errorf("Warned at a 15-minute cap and 40 days = %v", rep.Warned)
	}
	// A failed policy leaves H unknown.
	a := goodQueues()
	delete(a.byURL[queueURL], "RedrivePolicy")
	if rep := readRetention(t, a).Evaluate(5*time.Minute, 45); rep.Horizon != 0 || rep.Minimum != 0 || rep.RedriveWindow != 0 ||
		rep.Warned != nil {
		t.Errorf("report without a policy = %+v", rep)
	}
	// A lifecycle that leaves no window fails CheckLifecycle; the window is zero, not negative.
	if rep := readRetention(t, goodQueues()).Evaluate(5*time.Minute, 1); rep.RedriveWindow != 0 ||
		!slices.Contains(rep.Failed, queue.CheckLifecycle) {
		t.Errorf("report at 1 day = %+v", rep)
	}
	if got := queue.Warnings(); !slices.Equal(got, []queue.Warning{queue.WarnLifecycleMinimum, queue.WarnDLQRetentionMaximum}) {
		t.Errorf("Warnings = %v", got)
	}
}
