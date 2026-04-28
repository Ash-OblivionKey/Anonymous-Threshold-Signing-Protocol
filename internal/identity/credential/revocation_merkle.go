package credential

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"sort"
)

// BinaryMerkleProof contains a membership proof for a leaf at Index in a
// binary (non-sparse) Merkle tree.  Use SparseMerkleProof / VerifySparseMerkleProof
// for the SMT-based revocation proofs used in ZK non-revocation proofs.
type BinaryMerkleProof struct {
	Index    uint32
	Siblings [][32]byte
}

// revocationSortedTags returns a sorted snapshot of revocation tags.
func (rl *RevocationList) revocationSortedTags() [][32]byte {
	rl.mu.RLock()
	defer rl.mu.RUnlock()

	tags := make([][32]byte, 0, len(rl.creds))
	for tag := range rl.creds {
		tags = append(tags, tag)
	}
	sort.Slice(tags, func(i, j int) bool {
		return bytes.Compare(tags[i][:], tags[j][:]) < 0
	})
	return tags
}

// snapshotRootAndSortedTags returns the SMT root and lexicographically sorted
// revocation tags under a single read lock. Callers that need both values must
// use this method to avoid a TOCTOU race between separate SparseMerkleRoot()
// and revocationSortedTags() calls.
func (rl *RevocationList) snapshotRootAndSortedTags() ([32]byte, [][32]byte) {
	rl.mu.RLock()
	defer rl.mu.RUnlock()

	tags := make([][32]byte, 0, len(rl.creds))
	for tag := range rl.creds {
		tags = append(tags, tag)
	}
	sort.Slice(tags, func(i, j int) bool {
		return bytes.Compare(tags[i][:], tags[j][:]) < 0
	})

	root := smtRootFromTags(tags)
	return root, tags
}

// SaltAndRoot returns the epoch salt and SMT root under a single read lock.
// Callers that need both values must use this method to avoid a TOCTOU race
// between separate EpochSalt() and SparseMerkleRoot() calls.
func (rl *RevocationList) SaltAndRoot() (salt [32]byte, root [32]byte) {
	rl.mu.RLock()
	defer rl.mu.RUnlock()

	salt = rl.epochSalt
	tags := make([][32]byte, 0, len(rl.creds))
	for tag := range rl.creds {
		tags = append(tags, tag)
	}
	root = smtRootFromTags(tags)
	return
}

// smtRootFromTags computes the SMT root for the given (unsorted) tag slice
// without acquiring any lock. Must only be called while rl.mu is held.
//
// Panics if the top level contains more than one distinct root value, which
// would indicate a bug in buildSparseMerkleLevels.  This invariant must always
// hold for a well-formed SMT; silently returning the empty-tree default would
// mask the underlying corruption and allow callers to issue proofs against a
// stale root.
func smtRootFromTags(tags [][32]byte) [32]byte {
	levels, defaults := buildSparseMerkleLevels(tags)
	top := levels[smtDepth]
	if len(top) == 0 {
		return defaults[smtDepth]
	}
	var root [32]byte
	n := 0
	for _, r := range top {
		if n == 0 {
			root = r
		} else if root != r {
			panic("smtRootFromTags: invariant violated — SMT top level contains multiple distinct roots; this is a bug in buildSparseMerkleLevels")
		}
		n++
	}
	return root
}

// ComputeBinaryRevocationMerkleRoot computes the binary (non-sparse) Merkle
// root for the revocation list.  For ZK non-revocation proofs use
// SparseMerkleRoot / SparseMerkleProof instead.
// The list is sorted lexicographically to ensure deterministic roots.
func (rl *RevocationList) ComputeBinaryRevocationMerkleRoot() [32]byte {
	root, _ := rl.BinaryMerkleRootWithSize()
	return root
}

// BinaryMerkleRootWithSize computes the binary Merkle root and returns the
// list size.
func (rl *RevocationList) BinaryMerkleRootWithSize() ([32]byte, uint32) {
	tags := rl.revocationSortedTags()
	if len(tags) == 0 {
		return [32]byte{}, 0
	}
	levels := buildMerkleLevels(tags)
	return levels[len(levels)-1][0], uint32(len(tags))
}

// BinaryMembershipProof generates a binary Merkle membership proof for the
// given tag.
func (rl *RevocationList) BinaryMembershipProof(tag [32]byte) (*BinaryMerkleProof, error) {
	tags := rl.revocationSortedTags()
	if len(tags) == 0 {
		return nil, errors.New("revocation list is empty")
	}

	idx := sort.Search(len(tags), func(i int) bool {
		return bytes.Compare(tags[i][:], tag[:]) >= 0
	})
	if idx >= len(tags) || tags[idx] != tag {
		return nil, errors.New("tag not in revocation list")
	}

	levels := buildMerkleLevels(tags)
	return buildMembershipProof(levels, idx), nil
}

// BinaryNonMembershipProof generates binary Merkle proofs for neighboring
// leaves that certify tag is not revoked.
// Returns left/right neighbor tags and their proofs (one may be nil for edge cases).
func (rl *RevocationList) BinaryNonMembershipProof(tag [32]byte) ([32]byte, *BinaryMerkleProof, [32]byte, *BinaryMerkleProof, [32]byte, uint32, error) {
	tags := rl.revocationSortedTags()
	if len(tags) == 0 {
		return [32]byte{}, nil, [32]byte{}, nil, [32]byte{}, 0, nil
	}

	idx := sort.Search(len(tags), func(i int) bool {
		return bytes.Compare(tags[i][:], tag[:]) >= 0
	})
	if idx < len(tags) && tags[idx] == tag {
		return [32]byte{}, nil, [32]byte{}, nil, [32]byte{}, 0, errors.New("tag is revoked")
	}

	levels := buildMerkleLevels(tags)
	root := levels[len(levels)-1][0]
	size := uint32(len(tags))

	var leftTag [32]byte
	var rightTag [32]byte
	var leftProof *BinaryMerkleProof
	var rightProof *BinaryMerkleProof

	if idx == 0 {
		rightTag = tags[0]
		rightProof = buildMembershipProof(levels, 0)
		return leftTag, leftProof, rightTag, rightProof, root, size, nil
	}
	if idx >= len(tags) {
		leftTag = tags[len(tags)-1]
		leftProof = buildMembershipProof(levels, len(tags)-1)
		return leftTag, leftProof, rightTag, rightProof, root, size, nil
	}

	leftTag = tags[idx-1]
	rightTag = tags[idx]
	leftProof = buildMembershipProof(levels, idx-1)
	rightProof = buildMembershipProof(levels, idx)

	return leftTag, leftProof, rightTag, rightProof, root, size, nil
}

// VerifyBinaryMembershipProof verifies that tag is included in the binary
// Merkle tree with given root/size.
func VerifyBinaryMembershipProof(tag [32]byte, proof *BinaryMerkleProof, root [32]byte, size uint32) bool {
	if proof == nil {
		return false
	}
	if size == 0 || int(proof.Index) >= int(size) {
		return false
	}
	hash := hashLeaf(tag)
	idx := proof.Index
	for _, sibling := range proof.Siblings {
		if idx%2 == 0 {
			hash = hashNode(hash, sibling)
		} else {
			hash = hashNode(sibling, hash)
		}
		idx /= 2
	}
	return hash == root
}

// VerifyBinaryNonMembershipProof verifies that tag is not in the binary Merkle
// tree using neighbor proofs.
func VerifyBinaryNonMembershipProof(
	tag [32]byte,
	leftTag [32]byte,
	leftProof *BinaryMerkleProof,
	rightTag [32]byte,
	rightProof *BinaryMerkleProof,
	root [32]byte,
	size uint32,
) bool {
	if size == 0 {
		return root == [32]byte{} && leftProof == nil && rightProof == nil
	}
	if leftProof == nil && rightProof == nil {
		return false
	}

	if leftProof != nil {
		if !VerifyBinaryMembershipProof(leftTag, leftProof, root, size) {
			return false
		}
	}
	if rightProof != nil {
		if !VerifyBinaryMembershipProof(rightTag, rightProof, root, size) {
			return false
		}
	}

	if leftProof != nil && rightProof != nil {
		if rightProof.Index != leftProof.Index+1 {
			return false
		}
		if bytes.Compare(leftTag[:], tag[:]) >= 0 {
			return false
		}
		if bytes.Compare(tag[:], rightTag[:]) >= 0 {
			return false
		}
		return true
	}

	if leftProof != nil {
		// leftTag must be the last (maximum) element in the sorted tree, i.e.
		// leftProof.Index + 1 == size. Without this check, a malicious prover
		// could supply any earlier element whose proof is valid and whose tag
		// is less than the target, bypassing the non-membership guarantee.
		if leftProof.Index+1 != size {
			return false
		}
		return bytes.Compare(leftTag[:], tag[:]) < 0
	}
	// rightProof only: rightTag must be the first (minimum) element (index 0).
	if rightProof.Index != 0 {
		return false
	}
	return bytes.Compare(tag[:], rightTag[:]) < 0
}

// binaryMerkleEmptyNode is the domain-separated placeholder used to pad an
// odd-length level in the binary Merkle tree.  Domain byte 0x02 is distinct
// from the leaf prefix (0x00) and the internal-node prefix (0x01), so it
// cannot collide with any real leaf or internal node hash.  Using this fixed
// value — rather than duplicating the last real node — prevents the Bitcoin
// Merkle leaf-duplication vulnerability where duplicating the last leaf makes
// two different tree contents hash to the same root.
var binaryMerkleEmptyNode = sha256.Sum256([]byte{0x02})

func buildMerkleLevels(tags [][32]byte) [][][32]byte {
	leaves := make([][32]byte, len(tags))
	for i, tag := range tags {
		leaves[i] = hashLeaf(tag)
	}

	levels := make([][][32]byte, 0, 1)
	levels = append(levels, leaves)
	for len(levels[len(levels)-1]) > 1 {
		prev := levels[len(levels)-1]
		next := make([][32]byte, 0, (len(prev)+1)/2)
		for i := 0; i < len(prev); i += 2 {
			left := prev[i]
			// When the level has an odd number of nodes, pair the last node with
			// the domain-separated empty placeholder rather than duplicating it.
			// Duplicating the last node (Bitcoin-style) allows two distinct leaf
			// sets to produce the same root, breaking non-membership proofs.
			right := binaryMerkleEmptyNode
			if i+1 < len(prev) {
				right = prev[i+1]
			}
			next = append(next, hashNode(left, right))
		}
		levels = append(levels, next)
	}
	return levels
}

func buildMembershipProof(levels [][][32]byte, index int) *BinaryMerkleProof {
	proof := &BinaryMerkleProof{
		Index:    uint32(index),
		Siblings: make([][32]byte, 0, len(levels)-1),
	}

	idx := index
	for level := 0; level < len(levels)-1; level++ {
		nodes := levels[level]
		var sibling [32]byte
		if idx%2 == 0 {
			if idx+1 < len(nodes) {
				sibling = nodes[idx+1]
			} else {
				// Last node on an odd-length level: pair with the same empty
				// placeholder used in buildMerkleLevels so the proof verifies correctly.
				sibling = binaryMerkleEmptyNode
			}
		} else {
			sibling = nodes[idx-1]
		}
		proof.Siblings = append(proof.Siblings, sibling)
		idx /= 2
	}

	return proof
}

func hashLeaf(tag [32]byte) [32]byte {
	h := sha256.Sum256(append([]byte{0x00}, tag[:]...))
	return h
}

func hashNode(left, right [32]byte) [32]byte {
	buf := make([]byte, 0, 1+32+32)
	buf = append(buf, 0x01)
	buf = append(buf, left[:]...)
	buf = append(buf, right[:]...)
	return sha256.Sum256(buf)
}
