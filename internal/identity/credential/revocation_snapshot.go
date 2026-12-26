package credential

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"time"

	"tsig/internal/crypto/classical"
	"tsig/internal/crypto/common"
)

// RevocationSnapshot is a signed snapshot of the revocation list.
type RevocationSnapshot struct {
	Version        string              `json:"version"`
	Algorithm      string              `json:"algorithm"`
	RevocationTags []string            `json:"revocation_tags,omitempty"`
	CredentialIDs  []string            `json:"credential_ids,omitempty"`
	EpochSalt      string              `json:"epoch_salt,omitempty"`
	MerkleRoot     string              `json:"merkle_root"`
	TreeSize       uint32              `json:"tree_size"`
	UpdatedAt      int64               `json:"updated_at"`
	Signature      RevocationSignature `json:"signature"`
}

// RevocationSignature carries the PS signature over the snapshot payload.
type RevocationSignature struct {
	Sigma1 string `json:"sigma1"`
	Sigma2 string `json:"sigma2"`
}

type revocationSnapshotPayload struct {
	Version        string   `json:"version"`
	Algorithm      string   `json:"algorithm"`
	RevocationTags []string `json:"revocation_tags"`
	EpochSalt      string   `json:"epoch_salt,omitempty"`
	MerkleRoot     string   `json:"merkle_root"`
	TreeSize       uint32   `json:"tree_size"`
	UpdatedAt      int64    `json:"updated_at"`
}

// CreateSignedRevocationSnapshot builds and signs a snapshot from a revocation list.
func CreateSignedRevocationSnapshot(rl *RevocationList, issuerKeyPair *classical.PSKeyPair) (*RevocationSnapshot, error) {
	if rl == nil {
		return nil, errors.New("revocation list is nil")
	}
	if issuerKeyPair == nil || issuerKeyPair.PrivateX == nil || issuerKeyPair.PrivateY == nil {
		return nil, errors.New("issuer key pair is nil")
	}

	// Hold a single read lock for both the root and the tag list to eliminate the
	// TOCTOU window that would exist between separate SparseMerkleRoot() and
	// revocationSortedTags() calls.
	root, tags := rl.snapshotRootAndSortedTags()
	size := uint32(len(tags))
	tagHex := make([]string, len(tags))
	for i, tag := range tags {
		tagHex[i] = hex.EncodeToString(tag[:])
	}

	snapshot := &RevocationSnapshot{
		Version:        "1.0",
		Algorithm:      "PS-BLS12-381",
		RevocationTags: tagHex,
		MerkleRoot:     base64.StdEncoding.EncodeToString(root[:]),
		TreeSize:       size,
		UpdatedAt:      time.Now().Unix(),
	}
	if salt := rl.EpochSalt(); salt != [32]byte{} {
		snapshot.EpochSalt = hex.EncodeToString(salt[:])
	}

	payloadBytes, err := snapshotPayloadBytes(snapshot)
	if err != nil {
		return nil, err
	}
	msgScalar, err := classical.HashToScalar(payloadBytes, []byte(common.DST_TSIG_REVOKE_SNAPSHOT))
	if err != nil {
		return nil, err
	}

	sig, err := classical.PSSign(issuerKeyPair, msgScalar)
	if err != nil {
		return nil, err
	}

	sigma1Bytes, err := classical.G1ToBytes(sig.Sigma1)
	if err != nil {
		return nil, err
	}
	sigma2Bytes, err := classical.G1ToBytes(sig.Sigma2)
	if err != nil {
		return nil, err
	}

	snapshot.Signature = RevocationSignature{
		Sigma1: base64.StdEncoding.EncodeToString(sigma1Bytes),
		Sigma2: base64.StdEncoding.EncodeToString(sigma2Bytes),
	}

	return snapshot, nil
}

// VerifyRevocationSnapshot verifies the snapshot signature and returns a revocation list.
func VerifyRevocationSnapshot(snapshot *RevocationSnapshot, issuerKeyPair *classical.PSKeyPair) (*RevocationList, error) {
	if snapshot == nil {
		return nil, errors.New("snapshot is nil")
	}
	if issuerKeyPair == nil || issuerKeyPair.PublicX == nil {
		return nil, errors.New("issuer key pair is nil")
	}
	if snapshot.Signature.Sigma1 == "" || snapshot.Signature.Sigma2 == "" {
		return nil, errors.New("snapshot signature is missing")
	}

	tags := snapshot.revocationTagStrings()
	parsedTags, err := ParseRevocationTagsHex(tags)
	if err != nil {
		return nil, err
	}

	rl := NewRevocationList()
	if snapshot.EpochSalt != "" {
		rawSalt, err := hex.DecodeString(snapshot.EpochSalt)
		if err != nil {
			return nil, fmt.Errorf("invalid epoch salt: %w", err)
		}
		if len(rawSalt) != 32 {
			return nil, fmt.Errorf("epoch salt has invalid length: %d", len(rawSalt))
		}
		var salt [32]byte
		copy(salt[:], rawSalt)
		rl.SetEpochSalt(salt)
	}
	rl.ReplaceAll(parsedTags)

	root := rl.SparseMerkleRoot()
	rootB64 := base64.StdEncoding.EncodeToString(root[:])
	if snapshot.MerkleRoot != rootB64 || snapshot.TreeSize != uint32(len(parsedTags)) {
		return nil, errors.New("revocation snapshot root mismatch")
	}

	payloadBytes, err := snapshotPayloadBytes(snapshot)
	if err != nil {
		return nil, err
	}
	msgScalar, err := classical.HashToScalar(payloadBytes, []byte(common.DST_TSIG_REVOKE_SNAPSHOT))
	if err != nil {
		return nil, err
	}

	sigma1Bytes, err := base64.StdEncoding.DecodeString(snapshot.Signature.Sigma1)
	if err != nil {
		return nil, fmt.Errorf("failed to decode signature sigma1: %w", err)
	}
	sigma2Bytes, err := base64.StdEncoding.DecodeString(snapshot.Signature.Sigma2)
	if err != nil {
		return nil, fmt.Errorf("failed to decode signature sigma2: %w", err)
	}

	sigma1, err := classical.G1FromBytes(sigma1Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to deserialize signature sigma1: %w", err)
	}
	sigma2, err := classical.G1FromBytes(sigma2Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to deserialize signature sigma2: %w", err)
	}

	if !classical.PSVerify(&classical.PSSignature{Sigma1: sigma1, Sigma2: sigma2}, issuerKeyPair, msgScalar) {
		return nil, errors.New("revocation snapshot signature verification failed")
	}

	return rl, nil
}

// LoadSignedRevocationSnapshot loads and verifies a signed revocation snapshot.
func LoadSignedRevocationSnapshot(filename string, issuerKeyPair *classical.PSKeyPair) (*RevocationSnapshot, *RevocationList, error) {
	data, err := os.ReadFile(filename)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to read revocation snapshot: %w", err)
	}

	var snapshot RevocationSnapshot
	if err := json.Unmarshal(data, &snapshot); err != nil {
		return nil, nil, fmt.Errorf("failed to parse revocation snapshot: %w", err)
	}

	rl, err := VerifyRevocationSnapshot(&snapshot, issuerKeyPair)
	if err != nil {
		return nil, nil, err
	}
	return &snapshot, rl, nil
}

// WriteRevocationSnapshot writes a snapshot to disk.
func WriteRevocationSnapshot(filename string, snapshot *RevocationSnapshot) error {
	if snapshot == nil {
		return errors.New("snapshot is nil")
	}
	data, err := json.MarshalIndent(snapshot, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to serialize revocation snapshot: %w", err)
	}
	if err := os.WriteFile(filename, data, 0644); err != nil {
		return fmt.Errorf("failed to write revocation snapshot: %w", err)
	}
	return nil
}

// ParseRevocationTagsHex parses hex-encoded revocation tags into byte arrays.
func ParseRevocationTagsHex(tags []string) ([][32]byte, error) {
	result := make([][32]byte, 0, len(tags))
	for _, tagHex := range tags {
		raw, err := hex.DecodeString(tagHex)
		if err != nil {
			return nil, fmt.Errorf("invalid revocation tag: %w", err)
		}
		if len(raw) != 32 {
			return nil, fmt.Errorf("revocation tag has invalid length: %d", len(raw))
		}
		var tag [32]byte
		copy(tag[:], raw)
		result = append(result, tag)
	}
	return result, nil
}

func (s *RevocationSnapshot) revocationTagStrings() []string {
	if len(s.RevocationTags) > 0 {
		return s.RevocationTags
	}
	return s.CredentialIDs
}

func snapshotPayloadBytes(snapshot *RevocationSnapshot) ([]byte, error) {
	rawTags := snapshot.revocationTagStrings()

	// Sort tags lexicographically before marshaling so that the JSON payload (and
	// thus the HashToScalar input) is deterministic regardless of the order in
	// which tags appear in the snapshot struct.  Without this, two snapshots that
	// contain the same set of revoked tags but in different order would produce
	// different signatures and fail cross-verification.
	sortedTags := make([]string, len(rawTags))
	copy(sortedTags, rawTags)
	sort.Strings(sortedTags)

	payload := revocationSnapshotPayload{
		Version:        snapshot.Version,
		Algorithm:      snapshot.Algorithm,
		RevocationTags: sortedTags,
		EpochSalt:      snapshot.EpochSalt,
		MerkleRoot:     snapshot.MerkleRoot,
		TreeSize:       snapshot.TreeSize,
		UpdatedAt:      snapshot.UpdatedAt,
	}
	return json.Marshal(payload)
}
