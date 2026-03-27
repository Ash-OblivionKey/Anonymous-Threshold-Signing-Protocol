// Package common provides shared constants and utilities used across
// cryptographic implementations, including domain separation tags (DST)
// for hash operations.
package common

// Domain separation tags (DST) for TSIG (RFC 9380–style strings).

const (
	// DST_TSIG_PSEUDONYM is the RFC 9380 DST for H_sid = HashToG1(sid, DST) in pseudonym derivation
	DST_TSIG_PSEUDONYM = "UMPC_BLS12381_XMD:SHA-256_PSEUDONYM_"

	// DST_TSIG_KDF is used for key derivation function
	DST_TSIG_KDF = "UMPC_BLS12381_XMD:SHA-256_KDF_"

	// DST_TSIG_HASH is used for ad hoc hash-to-curve / tests (not session pseudonym base)
	DST_TSIG_HASH = "UMPC_BLS12381_XMD:SHA-256_HASH_"

	// DST_TSIG_CRED is used for credential message hashing
	DST_TSIG_CRED = "UMPC_BLS12381_XMD:SHA-256_CRED_"

	// DST_TSIG_KEY_COMMIT is used for key commitment derivation
	DST_TSIG_KEY_COMMIT = "UMPC_BLS12381_XMD:SHA-256_KEY_COMMIT_"

	// DST_TSIG_REVOKE is used for credential revocation ID
	DST_TSIG_REVOKE = "UMPC_BLS12381_XMD:SHA-256_REVOKE_"

	// DST_TSIG_REVOKE_SNAPSHOT is used for revocation snapshot signing
	DST_TSIG_REVOKE_SNAPSHOT = "UMPC_BLS12381_XMD:SHA-256_REVOKE_SNAPSHOT_"

	// DST_CHALLENGE_CRED is used for credential proof challenge
	DST_CHALLENGE_CRED = "UMPC_BLS12381_XMD:SHA-256_CHALLENGE_CRED_"

	// DST_CHALLENGE_DERIV is used for derivation proof challenge
	DST_CHALLENGE_DERIV = "UMPC_BLS12381_XMD:SHA-256_CHALLENGE_DERIV_"

	// DST_CHALLENGE_UNIQUE is used for uniqueness proof challenge
	DST_CHALLENGE_UNIQUE = "UMPC_BLS12381_XMD:SHA-256_CHALLENGE_UNIQUE_"

	// DST_MSG is used for message hashing in proofs
	DST_MSG = "UMPC_BLS12381_XMD:SHA-256_MSG_"
)
