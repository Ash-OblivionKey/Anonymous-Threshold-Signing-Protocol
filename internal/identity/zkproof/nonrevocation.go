package zkproof

import (
	"errors"
	"fmt"

	"umpc/internal/core/crypto/classical"
	"umpc/internal/identity/credential"
)

// GenerateNonRevProof generates a non-revocation proof for a classical credential.
func GenerateNonRevProof(cred *credential.Credential, revocationList *credential.RevocationList) (*NonRevProof, error) {
	if cred == nil {
		return nil, errors.New("credential cannot be nil")
	}

	if cred.KeyCommitment == nil {
		secretScalar, err := classical.ScalarFromBytes(cred.SecretKey[:])
		if err != nil {
			return nil, fmt.Errorf("invalid credential secret key: %w", err)
		}
		cred.KeyCommitment = classical.ScalarMult(secretScalar, classical.G1Generator())
	}

	baseRevocationID, err := credential.ComputeRevocationIDFromKeyCommitment(cred.KeyCommitment)
	if err != nil {
		return nil, err
	}
	if cred.CredentialID != [32]byte{} && cred.CredentialID != baseRevocationID {
		return nil, errors.New("credential ID mismatch")
	}

	if revocationList == nil || revocationList.Size() == 0 {
		return nil, nil
	}

	salt := revocationList.EpochSalt()
	revocationID, err := credential.ComputeRevocationIDFromKeyCommitmentWithSalt(cred.KeyCommitment, salt)
	if err != nil {
		return nil, err
	}
	proof, err := revocationList.SparseMerkleProof(revocationID)
	if err != nil {
		return nil, err
	}
	root := revocationList.SparseMerkleRoot()

	keyCommitmentBytes, err := classical.G1ToBytes(cred.KeyCommitment)
	if err != nil {
		return nil, err
	}
	if len(keyCommitmentBytes) < 48 {
		return nil, errors.New("key commitment serialization failed")
	}
	zkProof, err := proveNonRevocationClassical(keyCommitmentBytes[:48], salt, root, proof.Siblings)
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
func VerifyNonRevProof(proof *NonRevProof, keyCommitment *classical.G1, revocationList *credential.RevocationList) (bool, error) {
	if proof == nil {
		return false, errors.New("non-revocation proof is nil")
	}
	if revocationList == nil {
		return false, errors.New("revocation list is nil")
	}
	if proof.EpochSalt != revocationList.EpochSalt() {
		return false, errors.New("revocation salt mismatch")
	}
	if len(proof.ZKProof) == 0 {
		return false, errors.New("missing non-revocation proof payload")
	}
	if keyCommitment == nil {
		return false, errors.New("key commitment is nil")
	}
	root := revocationList.SparseMerkleRoot()
	if root != proof.MerkleRoot {
		return false, errors.New("revocation root mismatch")
	}
	keyCommitmentBytes, err := classical.G1ToBytes(keyCommitment)
	if err != nil {
		return false, err
	}
	if len(keyCommitmentBytes) < 48 {
		return false, errors.New("key commitment serialization failed")
	}
	valid, err := verifyNonRevocationClassical(proof.ZKProof, keyCommitmentBytes[:48], proof.EpochSalt, proof.MerkleRoot)
	if err != nil {
		return false, err
	}
	if !valid {
		return false, errors.New("non-revocation proof verification failed")
	}
	return true, nil
}

