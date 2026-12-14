// SPDX-License-Identifier: MIT

package config

import (
	"errors"
	"strconv"

	"go.yaml.in/yaml/v4"

	"github.com/bshaw/ses-lmtp-bridge/internal/mailbox"
)

// Mailbox map file errors. A [*MapError] wraps one of these, or a mailbox error for an entry.
var (
	ErrSyntax  = errors.New("is not valid YAML")
	ErrShape   = errors.New("must be a mapping with only the keys mailboxes and domains")
	ErrSection = errors.New("must be a mapping of quoted or plain strings")
)

// MapError reports a problem in the mailbox map file by line (1-based; 0 when the parser gave none), never
// by value: a YAML error message can quote the text it failed on.
type MapError struct {
	Line int
	Err  error
}

func (e *MapError) Error() string {
	s := "config: CONFIG_FILE"
	if e.Line > 0 {
		s += " line " + strconv.Itoa(e.Line)
	}
	return s + ": " + e.Err.Error()
}

func (e *MapError) Unwrap() error { return e.Err }

// mapFile is the parsed file: entries in file order, and each entry's line for error messages.
type mapFile struct {
	mailboxes, domains []mailbox.Entry
	lines              map[string][]int
}

// parseMap reads
//
//	mailboxes:
//	  "alice@example.com": "alice@example.com"
//	domains:
//	  "example.net": "alice@example.com"
//
// keeping the file's order. Both keys are optional here; mailbox.New rejects a map with no entries. Anchors,
// aliases, merge keys and explicit tags are refused, so every entry is written out where it applies.
//
// A panic inside the YAML library becomes ErrSyntax: its message could quote the file. A cited line is
// clamped to the file's last line, since the parser cites the line after the end for a truncated file.
func parseMap(b []byte) (*mapFile, error) { return parseMapWith(b, parseNodes) }

func parseMapWith(b []byte, parse func([]byte) (*mapFile, error)) (m *mapFile, err error) {
	defer func() {
		if recover() != nil {
			m, err = nil, &MapError{Err: ErrSyntax}
		}
		if me, ok := errors.AsType[*MapError](err); ok {
			me.Line = min(me.Line, lastLine(b))
		}
	}()
	return parse(b)
}

// lastLine is the number of the file's last line, counting CR, LF and CR LF as YAML does; 0 for an empty
// file.
func lastLine(b []byte) int {
	if len(b) == 0 {
		return 0
	}
	n := 1
	for i, c := range b {
		if c == '\n' || (c == '\r' && (i+1 == len(b) || b[i+1] != '\n')) {
			n++
		}
	}
	if c := b[len(b)-1]; c == '\n' || c == '\r' {
		n-- // a final line break doesn't start another line
	}
	return n
}

func parseNodes(b []byte) (*mapFile, error) {
	var doc yaml.Node
	if err := yaml.Load(b, &doc, yaml.WithV4Defaults()); err != nil {
		line := 0
		if le, ok := errors.AsType[*yaml.LoadError](err); ok {
			line = le.Mark.Line
		}
		return nil, &MapError{Line: line, Err: ErrSyntax}
	}
	root := &doc
	if root.Kind == yaml.DocumentNode && len(root.Content) == 1 {
		root = root.Content[0]
	}
	if !plainMapping(root) {
		return nil, &MapError{Line: root.Line, Err: ErrShape}
	}
	m := &mapFile{lines: map[string][]int{}}
	seen := map[string]bool{}
	for i := 0; i+1 < len(root.Content); i += 2 {
		k, v := root.Content[i], root.Content[i+1]
		if !plainString(k) || (k.Value != "mailboxes" && k.Value != "domains") || seen[k.Value] {
			return nil, &MapError{Line: k.Line, Err: ErrShape}
		}
		seen[k.Value] = true
		entries, lines, err := section(v)
		if err != nil {
			return nil, err
		}
		m.lines[k.Value] = lines
		if k.Value == "mailboxes" {
			m.mailboxes = entries
		} else {
			m.domains = entries
		}
	}
	return m, nil
}

func section(n *yaml.Node) ([]mailbox.Entry, []int, error) {
	if n.Kind == yaml.ScalarNode && n.Tag == "!!null" && n.Anchor == "" && n.Style&yaml.TaggedStyle == 0 {
		return nil, nil, nil // "mailboxes:" with nothing under it
	}
	if !plainMapping(n) {
		return nil, nil, &MapError{Line: n.Line, Err: ErrSection}
	}
	entries := make([]mailbox.Entry, 0, len(n.Content)/2)
	lines := make([]int, 0, len(n.Content)/2)
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i], n.Content[i+1]
		if !plainString(k) || !plainString(v) {
			return nil, nil, &MapError{Line: k.Line, Err: ErrSection}
		}
		entries = append(entries, mailbox.Entry{Source: k.Value, Target: v.Value})
		lines = append(lines, k.Line)
	}
	return entries, lines, nil
}

// plainMapping accepts a mapping without an anchor or an explicit tag.
func plainMapping(n *yaml.Node) bool {
	return n.Kind == yaml.MappingNode && n.Tag == "!!map" && n.Anchor == "" && n.Style&yaml.TaggedStyle == 0
}

// plainString accepts a scalar resolved as a string, without an anchor or an explicit tag.
func plainString(n *yaml.Node) bool {
	return n.Kind == yaml.ScalarNode && n.Tag == "!!str" && n.Anchor == "" && n.Style&yaml.TaggedStyle == 0
}

// entryError turns a mailbox entry error into a line-numbered one.
func (m *mapFile) entryError(e *mailbox.EntryError) error {
	lines := m.lines[e.Section]
	line := 0
	if e.Index >= 0 && e.Index < len(lines) {
		line = lines[e.Index]
	}
	err := e.Err
	if errors.Is(err, mailbox.ErrDuplicate) && e.Other >= 0 && e.Other < len(lines) {
		err = &duplicateError{line: lines[e.Other]}
	}
	return &MapError{Line: line, Err: &entryFieldError{section: e.Section, field: e.Field, err: err}}
}

type entryFieldError struct {
	section, field string
	err            error
}

func (e *entryFieldError) Error() string {
	return e.section + " entry " + e.field + ": " + e.err.Error()
}

func (e *entryFieldError) Unwrap() error { return e.err }

type duplicateError struct{ line int }

func (e *duplicateError) Error() string {
	return "duplicates the entry on line " + strconv.Itoa(e.line)
}

func (*duplicateError) Unwrap() error { return mailbox.ErrDuplicate }
