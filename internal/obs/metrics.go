// SPDX-License-Identifier: MIT

package obs

import (
	"bytes"
	"io"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

// Prefix starts every metric name (design §7).
const Prefix = "seslmtp_"

// ContentType is the Prometheus text exposition format, version 0.0.4, that WriteTo writes.
const ContentType = "text/plain; version=0.0.4; charset=utf-8"

// invalidLabelsName counts updates dropped because a label value wasn't declared.
const invalidLabelsName = Prefix + "obs_invalid_label_values_total"

// Label declares a label and every value it may take. A label value must pass the Token check, so no metric
// can carry an address (design §7); an update with an undeclared value is dropped and counted in
// seslmtp_obs_invalid_label_values_total. Every combination of values is exported from the start, at zero.
type Label struct {
	Name   string
	Values []string
}

// Registry holds metrics and writes them in the Prometheus text format. Registering is for start-up:
// an invalid or duplicate name or label panics, because it's a programming error. Updates are lock-free.
type Registry struct {
	mu       sync.Mutex
	families map[string]family
	samples  map[string]bool // every sample name written, to catch a histogram's _sum colliding with a gauge
	invalid  atomic.Uint64
}

type family interface {
	write(w *bytes.Buffer)
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry {
	r := &Registry{families: map[string]family{}, samples: map[string]bool{}}
	r.add(invalidLabelsName, invalidFamily{r})
	return r
}

type invalidFamily struct{ r *Registry }

func (f invalidFamily) write(w *bytes.Buffer) {
	header(w, invalidLabelsName, "Metric updates dropped because a label value wasn't declared.", "counter")
	w.WriteString(invalidLabelsName)
	w.WriteByte(' ')
	w.WriteString(strconv.FormatUint(f.r.invalid.Load(), 10))
	w.WriteByte('\n')
}

// add registers f under name; samples are the sample names it writes besides name itself.
func (r *Registry) add(name string, f family, samples ...string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	samples = append(samples, name)
	for _, s := range samples {
		if r.samples[s] {
			panic("obs: metric name used twice: " + s)
		}
	}
	for _, s := range samples {
		r.samples[s] = true
	}
	r.families[name] = f
}

// WriteTo writes every metric, sorted by name, in the Prometheus text format.
func (r *Registry) WriteTo(w io.Writer) (int64, error) {
	r.mu.Lock()
	names := make([]string, 0, len(r.families))
	for n := range r.families {
		names = append(names, n)
	}
	fams := make([]family, len(names))
	slices.Sort(names)
	for i, n := range names {
		fams[i] = r.families[n]
	}
	r.mu.Unlock()

	var b bytes.Buffer
	for _, f := range fams {
		f.write(&b)
	}
	n, err := w.Write(b.Bytes())
	return int64(n), err
}

// vec is a family's name, help and labels, and maps label values to a series index.
type vec struct {
	r      *Registry
	name   string
	help   string
	labels []Label
	index  []map[string]int // per label: value → position
	size   int              // number of series
}

func (r *Registry) newVec(name, help string, labels []Label, reserved ...string) *vec {
	if !strings.HasPrefix(name, Prefix) || !validName(name, true) {
		panic("obs: invalid metric name: " + name)
	}
	if help == "" || strings.ContainsAny(help, "\n\\") {
		panic("obs: invalid help for " + name)
	}
	v := &vec{r: r, name: name, help: help, labels: labels, index: make([]map[string]int, len(labels)), size: 1}
	seen := map[string]bool{}
	for i, l := range labels {
		if !validName(l.Name, false) || strings.HasPrefix(l.Name, "__") || seen[l.Name] || slices.Contains(reserved, l.Name) {
			panic("obs: invalid label " + l.Name + " on " + name)
		}
		seen[l.Name] = true
		if len(l.Values) == 0 {
			panic("obs: label " + l.Name + " on " + name + " has no values")
		}
		v.index[i] = make(map[string]int, len(l.Values))
		for j, val := range l.Values {
			if _, dup := v.index[i][val]; dup || !isToken(val) {
				panic("obs: invalid value for label " + l.Name + " on " + name)
			}
			v.index[i][val] = j
		}
		v.size *= len(l.Values)
		if v.size > maxSeries {
			panic("obs: too many series for " + name)
		}
	}
	return v
}

// maxSeries bounds one family's series, so a mistake can't make the registry huge.
const maxSeries = 4096

// validName reports whether s is a metric name (colons allowed) or a label name.
func validName(s string, metric bool) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		c := s[i]
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_' || i > 0 && c >= '0' && c <= '9' ||
			metric && c == ':'
		if !ok {
			return false
		}
	}
	return true
}

// series returns the series index for values, or -1 after counting an invalid update.
func (v *vec) series(values []string) int {
	if len(values) != len(v.labels) {
		v.r.invalid.Add(1)
		return -1
	}
	idx := 0
	for i, val := range values {
		j, ok := v.index[i][val]
		if !ok {
			v.r.invalid.Add(1)
			return -1
		}
		idx = idx*len(v.labels[i].Values) + j
	}
	return idx
}

// labelPairs returns `l1="v1",l2="v2"` for series idx, plus extra (already formatted) if any.
func (v *vec) labelPairs(idx int, extra string) string {
	parts := make([]string, len(v.labels))
	for i := len(v.labels) - 1; i >= 0; i-- {
		n := len(v.labels[i].Values)
		parts[i] = v.labels[i].Name + `="` + v.labels[i].Values[idx%n] + `"`
		idx /= n
	}
	if extra != "" {
		parts = append(parts, extra)
	}
	if len(parts) == 0 {
		return ""
	}
	return "{" + strings.Join(parts, ",") + "}"
}

func header(w *bytes.Buffer, name, help, typ string) {
	w.WriteString("# HELP " + name + " " + help + "\n# TYPE " + name + " " + typ + "\n")
}

func sample(w *bytes.Buffer, name, labels, value string) {
	w.WriteString(name)
	w.WriteString(labels)
	w.WriteByte(' ')
	w.WriteString(value)
	w.WriteByte('\n')
}

func formatFloat(f float64) string {
	switch {
	case math.IsInf(f, 1):
		return "+Inf"
	case math.IsInf(f, -1):
		return "-Inf"
	case math.IsNaN(f):
		return "NaN"
	default:
		return strconv.FormatFloat(f, 'g', -1, 64)
	}
}

// Counter is a family of monotonic counters.
type Counter struct {
	v *vec
	s []atomic.Uint64
}

// Counter registers a counter. Its name must end in _total.
func (r *Registry) Counter(name, help string, labels ...Label) *Counter {
	if !strings.HasSuffix(name, "_total") {
		panic("obs: counter name must end in _total: " + name)
	}
	c := &Counter{v: r.newVec(name, help, labels)}
	c.s = make([]atomic.Uint64, c.v.size)
	r.add(name, c)
	return c
}

// Inc adds one to the series with values, given in label order.
func (c *Counter) Inc(values ...string) { c.Add(1, values...) }

// Add adds n to the series with values, given in label order.
func (c *Counter) Add(n uint64, values ...string) {
	if i := c.v.series(values); i >= 0 {
		c.s[i].Add(n)
	}
}

func (c *Counter) write(w *bytes.Buffer) {
	header(w, c.v.name, c.v.help, "counter")
	for i := range c.s {
		sample(w, c.v.name, c.v.labelPairs(i, ""), strconv.FormatUint(c.s[i].Load(), 10))
	}
}

// Gauge is a family of values that go up and down.
type Gauge struct {
	v *vec
	s []atomic.Uint64 // float64 bits
}

// Gauge registers a gauge.
func (r *Registry) Gauge(name, help string, labels ...Label) *Gauge {
	g := &Gauge{v: r.newVec(name, help, labels)}
	g.s = make([]atomic.Uint64, g.v.size)
	r.add(name, g)
	return g
}

// Set sets the series with values, given in label order.
func (g *Gauge) Set(f float64, values ...string) {
	if i := g.v.series(values); i >= 0 {
		g.s[i].Store(math.Float64bits(f))
	}
}

// Add adds f (which may be negative) to the series with values, given in label order.
func (g *Gauge) Add(f float64, values ...string) {
	if i := g.v.series(values); i >= 0 {
		addFloat(&g.s[i], f)
	}
}

func addFloat(a *atomic.Uint64, f float64) {
	for {
		old := a.Load()
		if a.CompareAndSwap(old, math.Float64bits(math.Float64frombits(old)+f)) {
			return
		}
	}
}

func (g *Gauge) write(w *bytes.Buffer) {
	header(w, g.v.name, g.v.help, "gauge")
	for i := range g.s {
		sample(w, g.v.name, g.v.labelPairs(i, ""), formatFloat(math.Float64frombits(g.s[i].Load())))
	}
}

// Histogram is a family of histograms with fixed buckets.
type Histogram struct {
	v      *vec
	bounds []float64
	le     []string // formatted bounds, then "+Inf"
	counts []atomic.Uint64
	sums   []atomic.Uint64 // float64 bits, one per series
}

// Histogram registers a histogram with upper bounds buckets, which must be finite and increasing.
// The label "le" is reserved.
func (r *Registry) Histogram(name, help string, buckets []float64, labels ...Label) *Histogram {
	if len(buckets) == 0 {
		panic("obs: histogram without buckets: " + name)
	}
	for i, b := range buckets {
		if math.IsInf(b, 0) || math.IsNaN(b) || i > 0 && b <= buckets[i-1] {
			panic("obs: invalid buckets for " + name)
		}
	}
	h := &Histogram{v: r.newVec(name, help, labels, "le"), bounds: slices.Clone(buckets)}
	for _, b := range buckets {
		h.le = append(h.le, formatFloat(b))
	}
	h.le = append(h.le, "+Inf")
	h.counts = make([]atomic.Uint64, h.v.size*len(h.le))
	h.sums = make([]atomic.Uint64, h.v.size)
	r.add(name, h, name+"_bucket", name+"_sum", name+"_count")
	return h
}

// Observe records f in the series with values, given in label order. NaN is dropped and counted as
// invalid.
func (h *Histogram) Observe(f float64, values ...string) {
	if math.IsNaN(f) {
		h.v.r.invalid.Add(1)
		return
	}
	i := h.v.series(values)
	if i < 0 {
		return
	}
	b, _ := slices.BinarySearch(h.bounds, f) // first bound ≥ f, or len(bounds) for +Inf
	h.counts[i*len(h.le)+b].Add(1)
	addFloat(&h.sums[i], f)
}

func (h *Histogram) write(w *bytes.Buffer) {
	header(w, h.v.name, h.v.help, "histogram")
	for i := range h.sums {
		// _count is the +Inf bucket, so the two always agree even while observations land.
		var cum uint64
		for b, le := range h.le {
			cum += h.counts[i*len(h.le)+b].Load()
			sample(w, h.v.name+"_bucket", h.v.labelPairs(i, `le="`+le+`"`), strconv.FormatUint(cum, 10))
		}
		labels := h.v.labelPairs(i, "")
		sample(w, h.v.name+"_sum", labels, formatFloat(math.Float64frombits(h.sums[i].Load())))
		sample(w, h.v.name+"_count", labels, strconv.FormatUint(cum, 10))
	}
}

// invalidValue replaces an Info label value that fails the Token check.
const invalidValue = "invalid"

// Info registers a gauge fixed at 1 whose labels carry facts, such as the build version. A value that fails
// the Token check is exported as "invalid".
func (r *Registry) Info(name, help string, labels map[string]string) {
	names := slices.Sorted(maps.Keys(labels))
	ls := make([]Label, len(names))
	for i, n := range names {
		v := labels[n]
		if !isToken(v) {
			v = invalidValue
		}
		ls[i] = Label{Name: n, Values: []string{v}}
	}
	g := r.Gauge(name, help, ls...)
	vals := make([]string, len(ls))
	for i, l := range ls {
		vals[i] = l.Values[0]
	}
	g.Set(1, vals...)
}
