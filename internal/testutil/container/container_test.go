// SPDX-License-Identifier: MIT

package container

import (
	"errors"
	"fmt"
	"slices"
	"testing"
)

// TestLaunchPortTaken checks that a container whose host port was taken between its creation and its start is
// replaced, that launch gives up after launchAttempts, and that any other error is final.
func TestLaunchPortTaken(t *testing.T) {
	t.Parallel()
	inUse := errors.New("rootlessport listen tcp 127.0.0.1:40113: bind: address already in use")
	pasta := errors.New("pasta failed with exit code 1:\nListen failed for HOST TCP port 127.0.0.1/32861: Address already in use")
	other := errors.New("no such image")
	for _, tt := range []struct {
		name    string
		err     error // what the first fails starts return
		fails   int
		wantErr error
		want    []string
	}{
		{"free", nil, 0, nil, []string{"create", "start 1"}},
		{"taken twice", inUse, 2, nil, []string{
			"create", "start 1", "rm 1", "create", "start 2", "rm 2", "create", "start 3",
		}},
		{"taken once, pasta", pasta, 1, nil, []string{"create", "start 1", "rm 1", "create", "start 2"}},
		{"always taken", inUse, 99, inUse, []string{
			"create", "start 1", "rm 1", "create", "start 2", "rm 2", "create", "start 3", "rm 3",
			"create", "start 4", "rm 4", "create", "start 5",
		}},
		{"other error", other, 99, other, []string{"create", "start 1"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var got []string
			created := 0
			cli := func(args ...string) ([]byte, error) {
				if args[0] == "create" {
					created++
					got = append(got, "create")
					return fmt.Appendln(nil, created), nil
				}
				got = append(got, args[0]+" "+args[len(args)-1])
				if args[0] == "start" && created <= tt.fails {
					return nil, tt.err
				}
				return nil, nil
			}
			c := &Container{t: t}
			if err := c.launch(cli, []string{"create", "image"}, nil); !errors.Is(err, tt.wantErr) {
				t.Errorf("launch = %v, want %v", err, tt.wantErr)
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("commands %q, want %q", got, tt.want)
			}
		})
	}
}
