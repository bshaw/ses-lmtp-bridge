// SPDX-License-Identifier: MIT

package queue

import (
	"crypto/rand"
	"math/big"
	"time"
)

// backoffBase is the first attempt's ceiling; each attempt doubles it up to the cap.
const backoffBase = time.Second

// maxDoublings bounds the shift: 1 s × 2^30 is decades, past any cap, and 1 s × 2^34 already overflows a
// time.Duration.
const maxDoublings = 30

// ceiling returns min(limit, backoffBase × 2^(n−1)), and limit for n < 1.
func ceiling(n int, limit time.Duration) time.Duration {
	if n < 1 || n > maxDoublings {
		return limit
	}
	return min(limit, backoffBase<<(n-1))
}

// Backoff returns the visibility delay for a temporary failure on a message's nth receive (design §3.1):
// exponential with full jitter, a whole number of seconds between 0 and min(limit, 1 s × 2^(n−1)). A message
// without a usable receive count (n < 1) gets the full range up to limit, so a missing count can't make it
// retry fast.
func Backoff(n int, limit time.Duration) time.Duration {
	return time.Duration(upTo(int64(ceiling(n, limit)/time.Second))) * time.Second
}

// awsDelay is the poll loop's wait after its kth consecutive failed receive: exponential with equal jitter,
// between half and all of min(limit, 1 s × 2^(k−1)), so it never retries at once.
func awsDelay(k int, limit time.Duration) time.Duration {
	c := ceiling(k, limit)
	return c/2 + time.Duration(upTo(int64(c/2)))
}

// upTo returns a uniformly random integer in [0, n], or 0 for n < 1. It uses crypto/rand, which never fails,
// so the linters' rule against math/rand needs no exception.
func upTo(n int64) int64 {
	if n < 1 {
		return 0
	}
	v, _ := rand.Int(rand.Reader, big.NewInt(n+1)) // errors only for a bound below 1
	return v.Int64()
}
