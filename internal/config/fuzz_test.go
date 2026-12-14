// SPDX-License-Identifier: MIT

package config

import (
	"bytes"
	"errors"
	"regexp"
	"slices"
	"testing"

	"github.com/bshaw/ses-lmtp-bridge/internal/mailbox"
)

// mapErrorText is every message parseMap can return: fixed text and a line number, never file content.
var mapErrorText = regexp.MustCompile(`^config: CONFIG_FILE( line [0-9]+)?: (is not valid YAML|` +
	`must be a mapping with only the keys mailboxes and domains|must be a mapping of quoted or plain strings)$`)

func FuzzParseMap(f *testing.F) {
	for _, s := range []string{
		testMap, "", "mailboxes:\n", "- a\n", "mailboxes: &a {}\ndomains: *a\n",
		"mailboxes:\n  a@example.com: !!binary YQ==\n", "a: [\n", "mailboxes: {a: b}\n",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := parseMap(b)
		if err != nil {
			if !mapErrorText.MatchString(err.Error()) {
				t.Fatalf("unexpected error text %q", err)
			}
			if me, ok := errors.AsType[*MapError](err); !ok || me.Line < 0 || me.Line > fileLines(b) {
				t.Fatalf("error %v cites a line past the end", err)
			}
			return
		}
		for sec, entries := range map[string][]mailbox.Entry{"mailboxes": m.mailboxes, "domains": m.domains} {
			if len(m.lines[sec]) != len(entries) {
				t.Fatalf("%s: %d lines for %d entries", sec, len(m.lines[sec]), len(entries))
			}
			if slices.ContainsFunc(m.lines[sec], func(l int) bool { return l < 1 || l > fileLines(b) }) {
				t.Fatalf("%s: entry lines %v outside the file", sec, m.lines[sec])
			}
		}
	})
}

// fileLines counts the file's lines independently of lastLine: YAML breaks lines at CR LF, CR and LF, and a
// final break doesn't start another line.
func fileLines(b []byte) int {
	if len(b) == 0 {
		return 0
	}
	lb := bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n"))
	lb = bytes.ReplaceAll(lb, []byte("\r"), []byte("\n"))
	return len(bytes.Split(bytes.TrimSuffix(lb, []byte("\n")), []byte("\n")))
}
