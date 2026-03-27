package crypto_test

import (
	"testing"

	"tsig/internal/crypto/common"
)

// TestDSTConstants tests that domain separation tags are defined
func TestDSTConstants(t *testing.T) {
	tests := []struct {
		name string
		dst  string
	}{
		{"DST_TSIG_PSEUDONYM", common.DST_TSIG_PSEUDONYM},
		{"DST_TSIG_KDF", common.DST_TSIG_KDF},
		{"DST_TSIG_HASH", common.DST_TSIG_HASH},
		{"DST_TSIG_CRED", common.DST_TSIG_CRED},
		{"DST_TSIG_REVOKE", common.DST_TSIG_REVOKE},
		{"DST_CHALLENGE_CRED", common.DST_CHALLENGE_CRED},
		{"DST_CHALLENGE_DERIV", common.DST_CHALLENGE_DERIV},
		{"DST_CHALLENGE_UNIQUE", common.DST_CHALLENGE_UNIQUE},
		{"DST_MSG", common.DST_MSG},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.dst == "" {
				t.Errorf("%s is empty", tt.name)
			}
			// Verify DST format (wire prefix "UMPC_BLS12381_XMD:SHA-256_")
			if len(tt.dst) < 30 {
				t.Errorf("%s is too short", tt.name)
			}
		})
	}
}

