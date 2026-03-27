//go:build !no_zk_snark
// +build !no_zk_snark

// Package zkproof provides Groth16 ZK-SNARK proofs for non-revocation.
//
// BUILD PERFORMANCE NOTE: This file uses gnark/gnark-crypto which are
// very heavy dependencies that significantly slow down builds (5-10+ minutes).
// To build without ZK-SNARK support (faster builds), use:
//   go build -tags no_zk_snark ./...
//
// Without this tag, non-revocation proofs will return errors indicating
// that ZK-SNARK support is not compiled in.
package zkproof

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"sync"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/hash/sha2"
	"github.com/consensys/gnark/std/math/bits"
	"github.com/consensys/gnark/std/math/uints"

	"tsig/internal/crypto/common"
)

const smtDepth = 256

var (
	revocationDSTBytes = []byte(common.DST_TSIG_REVOKE)
	smtLeafZeroHash    = sha256.Sum256([]byte{0x00, 0x00})
)

type nonRevocationCircuitClassical struct {
	KeyCommitment [48]uints.U8 `gnark:",public"`
	EpochSalt     [32]uints.U8 `gnark:",public"`
	MerkleRoot    [32]uints.U8 `gnark:",public"`
	Siblings      [smtDepth][32]uints.U8
}

func (c *nonRevocationCircuitClassical) Define(api frontend.API) error {
	return defineNonRevocationCircuit(api, c.KeyCommitment[:], c.EpochSalt[:], c.MerkleRoot[:], c.Siblings)
}

type nonRevocationKeys struct {
	ccs constraint.ConstraintSystem
	pk  groth16.ProvingKey
	vk  groth16.VerifyingKey
}

var (
	nonRevKeysMu        sync.Mutex
	nonRevKeysClassical nonRevocationKeys
	nonRevKeysReady     bool // set only after a successful loadOrInit
)

// getNonRevocationKeysClassical returns the compiled R1CS and Groth16 keys.
// Keys are loaded from disk (see [EnvGroth16KeysDir] / default cache dir) or
// created via compile+Setup on first use; artifacts are shared across processes
// on the same machine. For separate hosts, distribute the same key directory
// or run a one-time trusted setup and copy r1cs.bin, pk.bin, vk.bin, version.txt.
//
// If loadOrInit fails (e.g. transient I/O), the error is returned and a later
// call will retry; only successful loads are cached for the process lifetime.
func getNonRevocationKeysClassical() (nonRevocationKeys, error) {
	nonRevKeysMu.Lock()
	defer nonRevKeysMu.Unlock()
	if nonRevKeysReady {
		return nonRevKeysClassical, nil
	}
	keys, err := loadOrInitGroth16KeysClassical()
	if err != nil {
		return nonRevocationKeys{}, err
	}
	nonRevKeysClassical = keys
	nonRevKeysReady = true
	return keys, nil
}

func defineNonRevocationCircuit(api frontend.API, keyCommitment []uints.U8, epochSalt []uints.U8, merkleRoot []uints.U8, siblings [smtDepth][32]uints.U8) error {
	bapi, err := uints.NewBytes(api)
	if err != nil {
		return fmt.Errorf("init bytes api: %w", err)
	}

	hasher, err := sha2.New(api)
	if err != nil {
		return fmt.Errorf("init sha256: %w", err)
	}
	input := make([]uints.U8, 0, len(keyCommitment)+len(epochSalt)+len(revocationDSTBytes))
	input = append(input, keyCommitment...)
	input = append(input, epochSalt...)
	input = append(input, uints.NewU8Array(revocationDSTBytes)...)
	hasher.Write(input)
	tag := hasher.Sum()

	tagBits := bytesToBitsLSB(api, bapi, tag)
	curr := u8ArrayFromBytes(smtLeafZeroHash[:])
	for depth := 0; depth < smtDepth; depth++ {
		sibling := siblings[depth][:]
		bit := tagBits[depth]
		left := selectBytes(bapi, bit, sibling, curr)
		right := selectBytes(bapi, bit, curr, sibling)
		curr = smtNodeHashU8(api, left, right)
	}

	for i := 0; i < len(merkleRoot); i++ {
		bapi.AssertIsEqual(curr[i], merkleRoot[i])
	}
	return nil
}

func bytesToBitsLSB(api frontend.API, bapi *uints.Bytes, data []uints.U8) []frontend.Variable {
	bitsOut := make([]frontend.Variable, 0, smtDepth)
	for i := len(data) - 1; i >= 0; i-- {
		byteBits := bits.ToBinary(api, bapi.Value(data[i]), bits.WithNbDigits(8))
		bitsOut = append(bitsOut, byteBits...)
	}
	return bitsOut
}

func smtNodeHashU8(api frontend.API, left, right []uints.U8) []uints.U8 {
	hasher, err := sha2.New(api)
	if err != nil {
		// gnark circuit Define cannot return errors; SHA-256 gadget init should not fail.
		panic("zkproof: sha256 gadget init failed")
	}
	input := make([]uints.U8, 0, 1+len(left)+len(right))
	input = append(input, uints.NewU8(0x01))
	input = append(input, left...)
	input = append(input, right...)
	hasher.Write(input)
	return hasher.Sum()
}

func selectBytes(bapi *uints.Bytes, selector frontend.Variable, ifTrue, ifFalse []uints.U8) []uints.U8 {
	out := make([]uints.U8, len(ifTrue))
	for i := range ifTrue {
		out[i] = bapi.Select(selector, ifTrue[i], ifFalse[i])
	}
	return out
}

func u8ArrayFromBytes(data []byte) []uints.U8 {
	out := make([]uints.U8, len(data))
	for i := range data {
		out[i] = uints.NewU8(data[i])
	}
	return out
}

func fillU8Array(dst []uints.U8, src []byte) error {
	if len(dst) != len(src) {
		return fmt.Errorf("byte array length mismatch: got %d want %d", len(src), len(dst))
	}
	for i := range src {
		dst[i] = uints.NewU8(src[i])
	}
	return nil
}

func fillU8Siblings(dst *[smtDepth][32]uints.U8, siblings [][32]byte) error {
	if len(siblings) != smtDepth {
		return fmt.Errorf("invalid sibling count: got %d want %d", len(siblings), smtDepth)
	}
	for i := 0; i < smtDepth; i++ {
		for j := 0; j < 32; j++ {
			dst[i][j] = uints.NewU8(siblings[i][j])
		}
	}
	return nil
}

func proveNonRevocationClassical(keyCommitment []byte, salt [32]byte, root [32]byte, siblings [][32]byte) ([]byte, error) {
	if len(keyCommitment) != 48 {
		return nil, fmt.Errorf("invalid key commitment length: %d", len(keyCommitment))
	}
	keys, err := getNonRevocationKeysClassical()
	if err != nil {
		return nil, err
	}
	var assignment nonRevocationCircuitClassical
	if err := fillU8Array(assignment.KeyCommitment[:], keyCommitment); err != nil {
		return nil, err
	}
	if err := fillU8Array(assignment.EpochSalt[:], salt[:]); err != nil {
		return nil, err
	}
	if err := fillU8Array(assignment.MerkleRoot[:], root[:]); err != nil {
		return nil, err
	}
	if err := fillU8Siblings(&assignment.Siblings, siblings); err != nil {
		return nil, err
	}

	witness, err := frontend.NewWitness(&assignment, ecc.BLS12_381.ScalarField())
	if err != nil {
		return nil, fmt.Errorf("create witness: %w", err)
	}
	proof, err := groth16.Prove(keys.ccs, keys.pk, witness)
	if err != nil {
		return nil, fmt.Errorf("prove non-revocation: %w", err)
	}
	return serializeGroth16Proof(proof)
}

func verifyNonRevocationClassical(proofBytes []byte, keyCommitment []byte, salt [32]byte, root [32]byte) (bool, error) {
	if len(keyCommitment) != 48 {
		return false, fmt.Errorf("invalid key commitment length: %d", len(keyCommitment))
	}
	keys, err := getNonRevocationKeysClassical()
	if err != nil {
		return false, err
	}
	var assignment nonRevocationCircuitClassical
	if err := fillU8Array(assignment.KeyCommitment[:], keyCommitment); err != nil {
		return false, err
	}
	if err := fillU8Array(assignment.EpochSalt[:], salt[:]); err != nil {
		return false, err
	}
	if err := fillU8Array(assignment.MerkleRoot[:], root[:]); err != nil {
		return false, err
	}

	publicWitness, err := frontend.NewWitness(&assignment, ecc.BLS12_381.ScalarField(), frontend.PublicOnly())
	if err != nil {
		return false, fmt.Errorf("create public witness: %w", err)
	}
	proof, err := deserializeGroth16Proof(proofBytes)
	if err != nil {
		return false, err
	}
	if err := groth16.Verify(proof, keys.vk, publicWitness); err != nil {
		return false, err
	}
	return true, nil
}

func serializeGroth16Proof(proof groth16.Proof) ([]byte, error) {
	if proof == nil {
		return nil, errors.New("proof is nil")
	}
	var buf bytes.Buffer
	if _, err := proof.WriteTo(&buf); err != nil {
		return nil, fmt.Errorf("serialize proof: %w", err)
	}
	return buf.Bytes(), nil
}

func deserializeGroth16Proof(data []byte) (groth16.Proof, error) {
	if len(data) == 0 {
		return nil, errors.New("proof bytes are empty")
	}
	proof := groth16.NewProof(ecc.BLS12_381)
	if _, err := proof.ReadFrom(bytes.NewReader(data)); err != nil {
		return nil, fmt.Errorf("deserialize proof: %w", err)
	}
	return proof, nil
}
