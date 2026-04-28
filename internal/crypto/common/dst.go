// Package common provides shared constants and utilities used across
// cryptographic implementations, including domain separation tags (DST)
// for hash operations.
package common

// Domain separation tags (DST) for TSIG (RFC 9380–style strings).
//
// Naming note: all DST values carry the "UMPC_" prefix inherited from the
// earlier "UMPC" (Unlinkable MPC) research prototype name.  The system was
// subsequently renamed to TSIG (Anonymous Threshold Signing Protocol), but the
// wire DST values were kept unchanged to maintain compatibility with existing
// test vectors and deployed instances.  Do NOT rename the DST string values
// without a coordinated version bump; doing so would silently break proof
// verification across all participants.
//
// The Go constant names (DST_TSIG_*) correctly reflect the current project
// name; only the embedded string values still say "UMPC_".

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

	// DST_KEYSHARE_AUTH is the Fiat-Shamir DST for the key-share Schnorr proof-of-key-ownership.
	// The signer proves knowledge of k s.t. pid = k·H_sid before the coordinator releases
	// the FROST key share.
	DST_KEYSHARE_AUTH = "UMPC_BLS12381_XMD:SHA-256_KEYSHARE_AUTH_"

	// DST_ISSUANCE_POK is used for blind issuance Schnorr proof over K = k*G1.
	DST_ISSUANCE_POK = "UMPC_BLS12381_XMD:SHA-256_ISSUANCE_POK_"

	// DST_TSIG_ATTR is used for Path B disclosed attribute hash m2.
	DST_TSIG_ATTR = "UMPC_BLS12381_XMD:SHA-256_ATTR_"
)
