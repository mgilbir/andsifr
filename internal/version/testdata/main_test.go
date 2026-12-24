package main

import (
	"sync"
	"testing"

	"github.com/mgilbir/andsifr/internal/testing/require"
	"github.com/mgilbir/andsifr/internal/version"
)

// TestGetWazeroVersion_Concurrent calls GetWazeroVersion from many goroutines,
// as concurrent wazero.NewRuntime calls do. The version used to be resolved
// and cached lazily on first call, an unsynchronized write that `go test
// -race` reports; it is now resolved once in init.
//
// It must stay the first test in this file: the lazy write happened only on
// the first call, so a test that reads the version earlier masks the race.
func TestGetWazeroVersion_Concurrent(t *testing.T) {
	const exp = "v0.0.0-20220818123113-1948909ec0b1"
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if v := version.GetWazeroVersion(); v != exp {
				t.Errorf("unexpected version %q", v)
			}
		}()
	}
	wg.Wait()
}

// TestGetWazeroVersion ensures that GetWazeroVersion returns the version of wazero in the go.mod in the
// downstream wazero users.
func TestGetWazeroVersion(t *testing.T) {
	// This matches the one in the "replace" statement in the go.mod.
	const exp = "v0.0.0-20220818123113-1948909ec0b1"
	require.Equal(t, exp, version.GetWazeroVersion())
}
