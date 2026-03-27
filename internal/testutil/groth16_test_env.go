//go:build !no_zk_snark
// +build !no_zk_snark

package testutil

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
)

// SetGroth16KeysFromBundledTestdataIfPresent sets TSIG_GROTH16_KEYS_DIR when
// test/testdata/groth16_nonrevocation/version.txt exists (committed or generated
// via scripts/generate-groth16-testdata). Otherwise it leaves the environment
// unchanged so zkproof uses the default cache dir — first run may compile R1CS
// and run trusted setup (slow / high RAM; WSL may OOM).
//
// Call from TestMain; the caller's file path locates testdata relative to test/unit/zkproof or test/integration.
func SetGroth16KeysFromBundledTestdataIfPresent() {
	_, file, _, ok := runtime.Caller(1)
	if !ok {
		panic("groth16 test: runtime.Caller failed")
	}
	base := filepath.Dir(file)
	candidates := []string{
		filepath.Join(base, "..", "..", "testdata", "groth16_nonrevocation"),
		filepath.Join(base, "..", "testdata", "groth16_nonrevocation"),
	}
	for _, c := range candidates {
		abs, err := filepath.Abs(c)
		if err != nil {
			continue
		}
		if _, err := os.Stat(filepath.Join(abs, "version.txt")); err == nil {
			if err := os.Setenv("TSIG_GROTH16_KEYS_DIR", abs); err != nil {
				panic(fmt.Errorf("groth16 test: set TSIG_GROTH16_KEYS_DIR: %w", err))
			}
			return
		}
	}
}
