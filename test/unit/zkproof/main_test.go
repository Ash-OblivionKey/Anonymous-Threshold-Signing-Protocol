//go:build !no_zk_snark
// +build !no_zk_snark

package zkproof_test

import (
	"os"
	"testing"

	"tsig/internal/testutil"
)

func TestMain(m *testing.M) {
	testutil.SetGroth16KeysFromBundledTestdataIfPresent()
	os.Exit(m.Run())
}
