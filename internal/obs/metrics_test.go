// SPDX-License-Identifier: MIT

package obs_test

import (
	"bytes"
	"errors"
	"math"
	"strings"
	"sync"
	"testing"

	"github.com/bshaw/ses-lmtp-bridge/internal/obs"
)

func expose(t *testing.T, r *obs.Registry) string {
	t.Helper()
	var b bytes.Buffer
	n, err := r.WriteTo(&b)
	if err != nil || n != int64(b.Len()) {
		t.Fatalf("WriteTo = %d, %v; wrote %d", n, err, b.Len())
	}
	return b.String()
}

const invalidHeader = `# HELP seslmtp_obs_invalid_label_values_total Metric updates dropped because a label value wasn't declared.
# TYPE seslmtp_obs_invalid_label_values_total counter
`

func TestExposition(t *testing.T) {
	t.Parallel()
	r := obs.NewRegistry()
	c := r.Counter("seslmtp_deliveries_total", "Deliveries by result.",
		obs.Label{Name: "result", Values: []string{"delivered", "temp_failed"}},
		obs.Label{Name: "stage", Values: []string{"rcpt", "data"}})
	c.Inc("delivered", "data")
	c.Add(4, "temp_failed", "rcpt")
	g := r.Gauge("seslmtp_last_poll_timestamp_seconds", "Last successful poll.")
	g.Set(1.5)
	g.Add(-0.25)
	h := r.Histogram("seslmtp_message_bytes", "Message size.", []float64{10, 100},
		obs.Label{Name: "op", Values: []string{"get"}})
	for _, v := range []float64{10, 11, 1000, -1} {
		h.Observe(v, "get")
	}
	r.Info("seslmtp_build_info", "Build information.", map[string]string{"version": "v1.2.3", "go": "go1.27.5"})

	want := `# HELP seslmtp_build_info Build information.
# TYPE seslmtp_build_info gauge
seslmtp_build_info{go="go1.27.5",version="v1.2.3"} 1
# HELP seslmtp_deliveries_total Deliveries by result.
# TYPE seslmtp_deliveries_total counter
seslmtp_deliveries_total{result="delivered",stage="rcpt"} 0
seslmtp_deliveries_total{result="delivered",stage="data"} 1
seslmtp_deliveries_total{result="temp_failed",stage="rcpt"} 4
seslmtp_deliveries_total{result="temp_failed",stage="data"} 0
# HELP seslmtp_last_poll_timestamp_seconds Last successful poll.
# TYPE seslmtp_last_poll_timestamp_seconds gauge
seslmtp_last_poll_timestamp_seconds 1.25
# HELP seslmtp_message_bytes Message size.
# TYPE seslmtp_message_bytes histogram
seslmtp_message_bytes_bucket{op="get",le="10"} 2
seslmtp_message_bytes_bucket{op="get",le="100"} 3
seslmtp_message_bytes_bucket{op="get",le="+Inf"} 4
seslmtp_message_bytes_sum{op="get"} 1020
seslmtp_message_bytes_count{op="get"} 4
` + invalidHeader + "seslmtp_obs_invalid_label_values_total 0\n"
	if got := expose(t, r); got != want {
		t.Errorf("exposition:\n%s\nwant:\n%s", got, want)
	}
}

func TestInvalidLabelValues(t *testing.T) {
	t.Parallel()
	r := obs.NewRegistry()
	c := r.Counter("seslmtp_x_total", "X.", obs.Label{Name: "result", Values: []string{"ok"}})
	h := r.Histogram("seslmtp_h", "H.", []float64{1}, obs.Label{Name: "op", Values: []string{"get"}})
	g := r.Gauge("seslmtp_g", "G.")
	c.Inc("bob@example.com") // undeclared
	c.Inc()                  // too few
	c.Inc("ok", "ok")        // too many
	g.Set(1, "extra")
	h.Observe(1, "put")
	h.Observe(math.NaN(), "get")
	c.Inc("ok")
	out := expose(t, r)
	if !strings.Contains(out, "seslmtp_obs_invalid_label_values_total 6\n") {
		t.Errorf("invalid count wrong:\n%s", out)
	}
	if !strings.Contains(out, `seslmtp_x_total{result="ok"} 1`+"\n") || strings.Contains(out, "example") {
		t.Errorf("series wrong:\n%s", out)
	}
	if !strings.Contains(out, `seslmtp_h_count{op="get"} 0`) || !strings.Contains(out, "seslmtp_g 0\n") {
		t.Errorf("dropped update applied:\n%s", out)
	}
}

func TestInfoInvalidValue(t *testing.T) {
	t.Parallel()
	r := obs.NewRegistry()
	r.Info("seslmtp_build_info", "B.", map[string]string{"version": "v1 (dirty)@x"})
	if out := expose(t, r); !strings.Contains(out, `seslmtp_build_info{version="invalid"} 1`) {
		t.Errorf("got:\n%s", out)
	}
}

func TestRegistrationPanics(t *testing.T) {
	t.Parallel()
	l := func(name string, vals ...string) obs.Label { return obs.Label{Name: name, Values: vals} }
	many := make([]string, 65)
	for i := range many {
		many[i] = "v" + strings.Repeat("x", i)
	}
	for name, f := range map[string]func(r *obs.Registry){
		"no prefix":      func(r *obs.Registry) { r.Gauge("other_g", "G.") },
		"bad name":       func(r *obs.Registry) { r.Gauge("seslmtp_a-b", "G.") },
		"counter suffix": func(r *obs.Registry) { r.Counter("seslmtp_c", "C.") },
		"duplicate":      func(r *obs.Registry) { r.Gauge("seslmtp_g", "G."); r.Gauge("seslmtp_g", "G.") },
		"histogram _count": func(r *obs.Registry) {
			r.Histogram("seslmtp_h", "H.", []float64{1})
			r.Gauge("seslmtp_h_count", "G.")
		},
		"gauge then histogram": func(r *obs.Registry) {
			r.Gauge("seslmtp_h_sum", "G.")
			r.Histogram("seslmtp_h", "H.", []float64{1})
		},
		"reserved name":    func(r *obs.Registry) { r.Counter("seslmtp_obs_invalid_label_values_total", "C.") },
		"empty help":       func(r *obs.Registry) { r.Gauge("seslmtp_g", "") },
		"help newline":     func(r *obs.Registry) { r.Gauge("seslmtp_g", "a\nb") },
		"help backslash":   func(r *obs.Registry) { r.Gauge("seslmtp_g", `a\b`) },
		"label name":       func(r *obs.Registry) { r.Gauge("seslmtp_g", "G.", l("1a", "x")) },
		"label dunder":     func(r *obs.Registry) { r.Gauge("seslmtp_g", "G.", l("__x", "x")) },
		"label colon":      func(r *obs.Registry) { r.Gauge("seslmtp_g", "G.", l("a:b", "x")) },
		"label twice":      func(r *obs.Registry) { r.Gauge("seslmtp_g", "G.", l("a", "x"), l("a", "y")) },
		"no values":        func(r *obs.Registry) { r.Gauge("seslmtp_g", "G.", l("a")) },
		"value twice":      func(r *obs.Registry) { r.Gauge("seslmtp_g", "G.", l("a", "x", "x")) },
		"address value":    func(r *obs.Registry) { r.Gauge("seslmtp_g", "G.", l("a", "bob@example.com")) },
		"quote value":      func(r *obs.Registry) { r.Gauge("seslmtp_g", "G.", l("a", `x"y`)) },
		"too many series":  func(r *obs.Registry) { r.Gauge("seslmtp_g", "G.", l("a", many...), l("b", many...)) },
		"le label":         func(r *obs.Registry) { r.Histogram("seslmtp_h", "H.", []float64{1}, l("le", "x")) },
		"no buckets":       func(r *obs.Registry) { r.Histogram("seslmtp_h", "H.", nil) },
		"unsorted buckets": func(r *obs.Registry) { r.Histogram("seslmtp_h", "H.", []float64{2, 1}) },
		"equal buckets":    func(r *obs.Registry) { r.Histogram("seslmtp_h", "H.", []float64{1, 1}) },
		"inf bucket":       func(r *obs.Registry) { r.Histogram("seslmtp_h", "H.", []float64{math.Inf(1)}) },
		"nan bucket":       func(r *obs.Registry) { r.Histogram("seslmtp_h", "H.", []float64{math.NaN()}) },
		"info bad label":   func(r *obs.Registry) { r.Info("seslmtp_i", "I.", map[string]string{"a b": "x"}) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			defer func() {
				if recover() == nil {
					t.Error("no panic")
				}
			}()
			f(obs.NewRegistry())
		})
	}
}

// TestLeOnCounter checks "le" is reserved only for histograms.
func TestLeOnCounter(t *testing.T) {
	t.Parallel()
	r := obs.NewRegistry()
	r.Counter("seslmtp_c_total", "C.", obs.Label{Name: "le", Values: []string{"x"}}).Inc("x")
	if !strings.Contains(expose(t, r), `seslmtp_c_total{le="x"} 1`) {
		t.Error("counter with le not exported")
	}
}

// TestConcurrent runs updates against scrapes; -race checks the synchronisation, and the totals must add up.
func TestConcurrent(t *testing.T) {
	t.Parallel()
	r := obs.NewRegistry()
	c := r.Counter("seslmtp_c_total", "C.", obs.Label{Name: "a", Values: []string{"x", "y"}})
	g := r.Gauge("seslmtp_g", "G.")
	h := r.Histogram("seslmtp_h", "H.", []float64{0.5})
	var wg sync.WaitGroup
	const workers, n = 8, 1000
	for range workers {
		wg.Go(func() {
			for i := range n {
				c.Inc("x")
				g.Add(1)
				h.Observe(float64(i % 2))
			}
		})
	}
	wg.Go(func() {
		for range 50 {
			_, _ = r.WriteTo(&bytes.Buffer{})
		}
	})
	wg.Wait()
	out := expose(t, r)
	for _, want := range []string{
		`seslmtp_c_total{a="x"} 8000`, "seslmtp_g 8000", `seslmtp_h_bucket{le="0.5"} 4000`,
		"seslmtp_h_count 8000", "seslmtp_h_sum 4000",
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
}

type failWriter struct{}

var errWrite = errors.New("write failed")

func (failWriter) Write([]byte) (int, error) { return 0, errWrite }

func TestWriteToError(t *testing.T) {
	t.Parallel()
	if _, err := obs.NewRegistry().WriteTo(failWriter{}); !errors.Is(err, errWrite) {
		t.Errorf("err = %v", err)
	}
}

func TestSpecialFloats(t *testing.T) {
	t.Parallel()
	r := obs.NewRegistry()
	g := r.Gauge("seslmtp_g", "G.", obs.Label{Name: "k", Values: []string{"pinf", "ninf", "nan"}})
	g.Set(math.Inf(1), "pinf")
	g.Set(math.Inf(-1), "ninf")
	g.Set(math.NaN(), "nan")
	out := expose(t, r)
	for _, want := range []string{`{k="pinf"} +Inf`, `{k="ninf"} -Inf`, `{k="nan"} NaN`} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
}

// TestExpositionMultiSeries catches series-index mistakes that one-series histograms and square label sets
// can't: a histogram with two series, and a counter whose labels have different numbers of values.
func TestExpositionMultiSeries(t *testing.T) {
	t.Parallel()
	r := obs.NewRegistry()
	h := r.Histogram("seslmtp_h", "H.", []float64{1, 2}, obs.Label{Name: "op", Values: []string{"get", "put"}})
	h.Observe(1, "put")
	c := r.Counter("seslmtp_c_total", "C.",
		obs.Label{Name: "x", Values: []string{"a", "b"}}, obs.Label{Name: "y", Values: []string{"u", "v", "z"}})
	c.Inc("b", "z")
	c.Add(2, "a", "v")
	want := `# HELP seslmtp_c_total C.
# TYPE seslmtp_c_total counter
seslmtp_c_total{x="a",y="u"} 0
seslmtp_c_total{x="a",y="v"} 2
seslmtp_c_total{x="a",y="z"} 0
seslmtp_c_total{x="b",y="u"} 0
seslmtp_c_total{x="b",y="v"} 0
seslmtp_c_total{x="b",y="z"} 1
# HELP seslmtp_h H.
# TYPE seslmtp_h histogram
seslmtp_h_bucket{op="get",le="1"} 0
seslmtp_h_bucket{op="get",le="2"} 0
seslmtp_h_bucket{op="get",le="+Inf"} 0
seslmtp_h_sum{op="get"} 0
seslmtp_h_count{op="get"} 0
seslmtp_h_bucket{op="put",le="1"} 1
seslmtp_h_bucket{op="put",le="2"} 1
seslmtp_h_bucket{op="put",le="+Inf"} 1
seslmtp_h_sum{op="put"} 1
seslmtp_h_count{op="put"} 1
` + invalidHeader + "seslmtp_obs_invalid_label_values_total 0\n"
	if got := expose(t, r); got != want {
		t.Errorf("exposition:\n%s\nwant:\n%s", got, want)
	}
}
