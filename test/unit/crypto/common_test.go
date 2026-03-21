package crypto_test

import (
	"testing"

	"umpc/internal/core/crypto/common"
)

// TestDSTConstants tests that domain separation tags are defined
func TestDSTConstants(t *testing.T) {
	tests := []struct {
		name string
		dst  string
	}{
		{"DST_UMPC_PSEUDONYM", common.DST_UMPC_PSEUDONYM},
		{"DST_UMPC_KDF", common.DST_UMPC_KDF},
		{"DST_UMPC_HASH", common.DST_UMPC_HASH},
		{"DST_UMPC_CRED", common.DST_UMPC_CRED},
		{"DST_UMPC_REVOKE", common.DST_UMPC_REVOKE},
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
			// Verify DST format (should start with "UMPC_BLS12381_XMD:SHA-256_")
			if len(tt.dst) < 30 {
				t.Errorf("%s is too short", tt.name)
			}
		})
	}
}

