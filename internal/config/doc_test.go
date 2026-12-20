// SPDX-License-Identifier: MIT

package config

import (
	"bytes"
	"flag"
	"os"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite docs/configuration.md from Settings")

const docPath = "../../docs/configuration.md"

// docs/configuration.md is generated from Settings, so the reference can't drift from the code (design §4). After
// changing a setting, run `go test ./internal/config -run TestConfigurationDoc -update` and commit the result.
func TestConfigurationDoc(t *testing.T) {
	t.Parallel()
	want := configurationDoc(Settings())
	if *update {
		if err := os.WriteFile(docPath, want, 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	got, err := os.ReadFile(docPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Error("docs/configuration.md is stale: run `go test ./internal/config -run TestConfigurationDoc -update`")
	}
}

func configurationDoc(settings []Setting) []byte {
	var b strings.Builder
	b.WriteString(`<!-- Generated from internal/config by TestConfigurationDoc; don't edit. Regenerate with
     go test ./internal/config -run TestConfigurationDoc -update -->

# Configuration reference

Every setting is an environment variable, listed here in the order ` + "`--help`" + ` prints them. An empty variable
is the same as an unset one. Booleans are exactly ` + "`true` or `false`" + `; durations are Go durations
(` + "`30s`, `15m`, `12h`" + `). Start-up reports every invalid setting at once, by name, never quoting a value. The
[usage guide](usage.md) explains how the settings fit together, and
[design §4](design.md#4-configuration-and-deployment-contract) has the full rules.

| Setting | Default | Effect |
|---|---|---|
`)
	for _, s := range settings {
		def := "—" // none, or derived as the doc says
		switch {
		case s.Required:
			def = "**required**"
		case s.Default != "":
			def = "`" + s.Default + "`"
		}
		b.WriteString("| `" + s.Name + "` | " + def + " | " + escapeMarkdown(s.Doc) + " |\n")
	}
	return []byte(b.String())
}

// escapeMarkdown backslash-escapes the characters that would start emphasis, code, links or HTML, or end a table
// cell, so a doc string renders as written.
func escapeMarkdown(s string) string {
	var b strings.Builder
	for _, r := range s {
		if strings.ContainsRune("\\`*_<>[]|~", r) {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

func TestEscapeMarkdown(t *testing.T) {
	t.Parallel()
	if got, want := escapeMarkdown("a|b `c` <d> *e*"), `a\|b \`+"`"+`c\`+"`"+` \<d\> \*e\*`; got != want {
		t.Errorf("escapeMarkdown = %q, want %q", got, want)
	}
}
