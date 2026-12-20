// SPDX-License-Identifier: MIT

//go:build e2e

package e2e

import (
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bshaw/ses-lmtp-bridge/internal/testutil/dovecot"
	"github.com/bshaw/ses-lmtp-bridge/internal/testutil/emulator"
)

const shutdownTimeout = 2 * time.Second

// SIGTERM while the message is mid-DATA, its S3 body stalled halfway, ends the attempt at SHUTDOWN_TIMEOUT
// without committing (design §3.11; invariant 5 at the system level, while internal/lmtp's unit tests pin the
// check before the final dot): the bridge exits 0 within the bound, Dovecot stores nothing, and the SQS message
// and the object stay. A restarted bridge then delivers the message exactly once.
func TestShutdownMidData(t *testing.T) {
	t.Parallel()
	e := newEnv(t, dovecot.Default, false)
	id := "e2eshutdown"
	head, subject, text := mail(id, "shutdown")
	// Large enough that the first half reaches Dovecot before the stall, past any write buffer.
	body := head + strings.Repeat("filler line for the stalled body\r\n", 8192)

	var stalled atomic.Int32
	e.em.SetFaults(func(r *http.Request) emulator.Fault {
		if r.Method != http.MethodGet || r.URL.Query().Has("tagging") || !strings.HasSuffix(r.URL.Path, "/"+id) {
			return emulator.Fault{}
		}
		return emulator.Fault{Action: emulator.Stall, Pause: 10 * time.Minute, OnStall: func() { stalled.Add(1) }}
	})
	e.startBridge("SHUTDOWN_TIMEOUT=" + shutdownTimeout.String())
	e.receive(message{id: id, sender: "sender@example.net", body: body, recipients: []string{"alice@example.com"}})
	// Half the body has left the proxy once the stall begins, but it can wait in socket buffers while the bridge
	// finishes RCPT, so allow a second for DATA to start. The "stage":"body" check below catches a SIGTERM that
	// came too early, so a slow runner can fail this test but never pass it falsely.
	e.waitFor("the body to stall halfway", time.Minute, func() bool { return stalled.Load() == 1 })
	time.Sleep(time.Second)

	start := time.Now()
	e.stop()
	if took := time.Since(start); took < shutdownTimeout-500*time.Millisecond || took > shutdownTimeout+5*time.Second {
		t.Errorf("bridge exited %v after SIGTERM, want about SHUTDOWN_TIMEOUT (%v)", took, shutdownTimeout)
	}
	if n := len(e.dc.Messages(t, "alice@example.com")); n != 0 {
		t.Fatalf("alice has %d messages after a shutdown mid-DATA, want 0: the final dot was sent", n)
	}
	if !e.objectExists(id) {
		t.Fatal("object deleted after an aborted attempt")
	}
	if v, f := e.queueDepth(e.queueURL); v+f != 1 {
		t.Errorf("source queue holds %d messages, want the undeleted one", v+f)
	}
	if v, f := e.queueDepth(e.dlqURL); v+f != 0 {
		t.Errorf("DLQ holds %d messages, want 0", v+f)
	}
	// The attempt ended in the body stage, uncommitted: the deadline came mid-DATA, not before it.
	if logs := e.bridge.Logs(); !strings.Contains(logs, `"stage":"body"`) {
		t.Errorf("bridge logs lack an attempt that ended in the body stage\n%s", logs)
	}
	canaries := []string{id + "@", "alice@", "sender@", "example.com", "example.net", subject, text, "zq7", "xk4", "filler line"}
	e.assertNoLeak(`"committed":false`, canaries...)

	e.em.SetFaults(nil)
	e.startBridge()
	e.waitFor("the message to complete after the restart", time.Minute, func() bool { return e.metric(completed) == 1 })
	if n := len(e.dc.Messages(t, "alice@example.com")); n != 1 {
		t.Errorf("alice has %d messages after the restart, want 1", n)
	}
	if e.objectExists(id) {
		t.Error("object kept after the restart completed, want deleted")
	}
	e.stop()
	e.assertNoLeak(`"msg":"stopped"`, canaries...)
}

// SIGTERM while the message's S3 body is stalled for less than SHUTDOWN_TIMEOUT lets the attempt finish (design
// §3.11): the bridge delivers the message, deletes the object and the SQS message, and only then exits 0, well
// before the deadline. SIGTERM must reach the bridge well inside the stall, or the test fails rather than test a
// delivery that had already finished.
func TestShutdownFinishesInFlight(t *testing.T) {
	t.Parallel()
	const pause, timeout = 8 * time.Second, 25 * time.Second // timeout stays below stop()'s 30 s wait
	e := newEnv(t, dovecot.Default, false)
	id := "e2eshutdownfinish"
	head, subject, text := mail(id, "shutdown finish")
	body := head + strings.Repeat("filler line for the stalled body\r\n", 8192)

	var stalled atomic.Int32
	var stallAt atomic.Int64
	e.em.SetFaults(func(r *http.Request) emulator.Fault {
		if r.Method != http.MethodGet || r.URL.Query().Has("tagging") || !strings.HasSuffix(r.URL.Path, "/"+id) {
			return emulator.Fault{}
		}
		return emulator.Fault{Action: emulator.Stall, Pause: pause, OnStall: func() {
			stallAt.Store(time.Now().UnixNano())
			stalled.Add(1)
		}}
	})
	e.startBridge("SHUTDOWN_TIMEOUT=" + timeout.String())
	e.receive(message{id: id, sender: "sender@example.net", body: body, recipients: []string{"alice@example.com"}})
	e.waitFor("the body to stall halfway", time.Minute, func() bool { return stalled.Load() == 1 })

	// The final dot can't be sent while half the body is held, so a SIGTERM sent this early in the stall reaches
	// the bridge mid-delivery.
	if in := time.Since(time.Unix(0, stallAt.Load())); in > pause-2*time.Second {
		t.Fatalf("SIGTERM would come %v into the %v stall, too late to be sure the delivery is still in flight", in, pause)
	}
	start := time.Now()
	e.stop()
	if took := time.Since(start); took > timeout/2 {
		t.Errorf("bridge exited %v after SIGTERM, want soon after the %v stall ends", took, pause)
	}
	if n := len(e.dc.Messages(t, "alice@example.com")); n != 1 {
		t.Fatalf("alice has %d messages after SIGTERM mid-delivery, want 1: the attempt didn't finish", n)
	}
	if e.objectExists(id) {
		t.Error("object kept after the attempt finished, want deleted")
	}
	for name, url := range map[string]string{"source queue": e.queueURL, "DLQ": e.dlqURL} {
		if v, f := e.queueDepth(url); v+f != 0 {
			t.Errorf("%s holds %d messages, want 0", name, v+f)
		}
	}
	if logs := e.bridge.Logs(); strings.Contains(logs, `"committed":false`) {
		t.Errorf("bridge logs show an attempt that ended uncommitted\n%s", logs)
	}
	e.assertNoLeak(`"msg":"stopped"`, id+"@", "alice@", "sender@", "example.com", "example.net", subject, text,
		"zq7", "xk4", "filler line")
}
