// SPDX-License-Identifier: MIT

package canary

import "testing"

func TestBanned(t *testing.T) {
	t.Parallel()
	if testing.Short() { // want forbidigo
		t.Skip("x") // want forbidigo
	}
	t.Skipf("%d", 1) // want forbidigo
	t.SkipNow()      // want forbidigo
	var tb testing.TB = t
	tb.Skip("x") // want forbidigo
}

func BenchmarkBanned(b *testing.B) {
	b.Skip("x") // want forbidigo
}
