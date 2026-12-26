package zkproof

import (
	"errors"
	"tsig/internal/identity/credential"
)

// GenerateNonRevProof generates a non-revocation proof for a classical credential.
//
// Returns (nil, nil) when revocationList is nil or empty — this is not an error.
// An empty revocation list means no credential has been revoked; the verifier
// (VerifyZKProof) skips the non-revocation check when NonRevProof is nil.
// Callers that require an explicit proof even for empty lists must populate
// the revocation list with at least one entry before calling this function.
func GenerateNonRevProof(cred *credential.Credential, revocationList *credential.RevocationList) (*NonRevProof, error) {
	if cred == nil {
		return nil, errors.New("credential cannot be nil")
	}

	baseRevocationID, err := credential.ComputeRevocationIDFromSecret(cred.SecretKey)
	if err != nil {
		return nil, err
	}
	if cred.CredentialID != [32]byte{} && cred.CredentialID != baseRevocationID {
		return nil, errors.New("credential ID mismatch")
	}

	if revocationList == nil || revocationList.Size() == 0 {
		// Empty list: non-revocation is trivially true; no proof payload needed.
		// VerifyZKProof checks bundle.NonRevProof != nil before calling VerifyNonRevProof.
		return nil, nil
	}

	salt := revocationList.EpochSalt()
	revocationID, err := credential.ComputeRevocationIDFromSecretWithSalt(cred.SecretKey, salt)
	if err != nil {
		return nil, err
	}
	proof, err := revocationList.SparseMerkleProof(revocationID)
	if err != nil {
		return nil, err
	}
	root := revocationList.SparseMerkleRoot()

	zkProof, err := proveNonRevocationClassical(cred.SecretKey[:], salt, root, proof.Siblings)
	if err != nil {
		return nil, err
	}

	return &NonRevProof{
		EpochSalt:  salt,
		MerkleRoot: root,
		ZKProof:    zkProof,
	}, nil
}

// VerifyNonRevProof verifies a non-revocation proof against the revocation list.
func VerifyNonRevProof(proof *NonRevProof, secretKey [32]byte, revocationList *credential.RevocationList) (bool, error) {
	if proof == nil {
		return false, errors.New("non-revocation proof is nil")
	}
	if revocationList == nil {
		return false, errors.New("revocation list is nil")
	}
	if len(proof.ZKProof) == 0 {
		return false, errors.New("missing non-revocation proof payload")
	}
	// Read salt and root under a single lock to avoid a TOCTOU race between
	// separate EpochSalt() and SparseMerkleRoot() calls on a live revocation list.
	salt, root := revocationList.SaltAndRoot()
	if salt != proof.EpochSalt {
		return false, errors.New("revocation salt mismatch")
	}
	if root != proof.MerkleRoot {
		return false, errors.New("revocation root mismatch")
	}
	valid, err := verifyNonRevocationClassical(proof.ZKProof, secretKey[:], proof.EpochSalt, proof.MerkleRoot)
	if err != nil {
		return false, err
	}
	if !valid {
		return false, errors.New("non-revocation proof verification failed")
	}
	return true, nil
}

