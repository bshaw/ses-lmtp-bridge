// SPDX-License-Identifier: MIT

package config

import (
	"net/url"
	"strings"
)

// queueRef is a parsed SQS queue URL. region is "" when the host doesn't name one (a VPC endpoint or an
// emulator), so AWS_REGION must.
type queueRef struct {
	raw, account, name, region string
}

// queueURL parses an SQS standard queue URL, https://<host>/<account>/<name>. The region comes from the
// AWS hosts sqs.<region>.amazonaws.com[.cn] and <region>.queue.amazonaws.com. FIFO queues (.fifo) aren't
// supported (design §4).
func (l *loader) queueURL(dst *string, q *queueRef, v string) error {
	u, err := url.Parse(v)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" ||
		u.ForceQuery || u.Fragment != "" || u.Opaque != "" || u.RawPath != "" {
		return ErrQueueURL
	}
	parts := strings.Split(u.Path, "/")
	if len(parts) != 3 || parts[0] != "" || !validAccount(parts[1]) || !validQueueName(parts[2]) {
		return ErrQueueURL
	}
	*q = queueRef{raw: v, account: parts[1], name: parts[2], region: hostRegion(strings.ToLower(u.Hostname()))}
	*dst = v
	return nil
}

func validAccount(s string) bool {
	if len(s) != 12 {
		return false
	}
	for _, c := range []byte(s) {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// validQueueName accepts 1 to 80 letters, digits, hyphens and underscores, so not a FIFO queue's .fifo.
func validQueueName(s string) bool {
	if s == "" || len(s) > 80 {
		return false
	}
	for _, c := range []byte(s) {
		if !isAlnum(c) && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

func hostRegion(host string) string {
	var r string
	switch {
	case strings.HasPrefix(host, "sqs.") && strings.HasSuffix(host, ".amazonaws.com"):
		r = host[len("sqs.") : len(host)-len(".amazonaws.com")]
	case strings.HasPrefix(host, "sqs.") && strings.HasSuffix(host, ".amazonaws.com.cn"):
		r = host[len("sqs.") : len(host)-len(".amazonaws.com.cn")]
	case strings.HasSuffix(host, ".queue.amazonaws.com"):
		r = host[:len(host)-len(".queue.amazonaws.com")]
	}
	if !validRegion(r) {
		return ""
	}
	return r
}

// validRegion accepts the shape of AWS region names: lowercase words joined by hyphens, ending in a number,
// such as eu-west-1 or us-gov-west-1.
func validRegion(s string) bool {
	words := strings.Split(s, "-")
	if len(words) < 3 || len(s) > 32 {
		return false
	}
	for i, w := range words {
		if w == "" {
			return false
		}
		for _, c := range []byte(w) {
			last := i == len(words)-1
			if (last && (c < '0' || c > '9')) || (!last && (c < 'a' || c > 'z')) {
				return false
			}
		}
	}
	return true
}

func isAlnum(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}
