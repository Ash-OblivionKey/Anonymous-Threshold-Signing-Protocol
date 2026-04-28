//go:build !no_zk_snark
// +build !no_zk_snark

package zkproof

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
)

// EnvGroth16KeysDir overrides the directory for persisted Groth16 CRS (R1CS + pk + vk).
// Default: UserCacheDir()/tsig/groth16_nonrevocation/
const EnvGroth16KeysDir = "TSIG_GROTH16_KEYS_DIR"

// groth16ArtifactVersion must be bumped when the non-revocation circuit or serialization changes.
const groth16ArtifactVersion = "nonrevocation_classical_r1cs_v2"

func groth16KeysDir() string {
	if d := os.Getenv(EnvGroth16KeysDir); d != "" {
		return d
	}
	cache, err := os.UserCacheDir()
	if err != nil {
		cache = os.TempDir()
	}
	return filepath.Join(cache, "tsig", "groth16_nonrevocation")
}

func compileNonRevocationCircuitR1CS() (constraint.ConstraintSystem, error) {
	var circuit nonRevocationCircuitClassical
	return frontend.Compile(ecc.BLS12_381.ScalarField(), r1cs.NewBuilder, &circuit)
}

func writeAtomic(path string, write func(io.Writer) error) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".groth16-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	ok := false
	defer func() {
		_ = tmp.Close()
		if !ok {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := write(tmp); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	ok = true
	return nil
}

func saveGroth16Keys(dir string, ccs constraint.ConstraintSystem, pk groth16.ProvingKey, vk groth16.VerifyingKey) error {
	if err := writeAtomic(filepath.Join(dir, "r1cs.bin"), func(w io.Writer) error {
		_, err := ccs.WriteTo(w)
		return err
	}); err != nil {
		return fmt.Errorf("write r1cs: %w", err)
	}
	var pkBuf bytes.Buffer
	if _, err := pk.WriteTo(&pkBuf); err != nil {
		return fmt.Errorf("serialize proving key: %w", err)
	}
	pkBytes := pkBuf.Bytes()
	if err := writeAtomic(filepath.Join(dir, "pk.bin"), func(w io.Writer) error {
		_, err := w.Write(pkBytes)
		return err
	}); err != nil {
		return fmt.Errorf("write proving key: %w", err)
	}
	pkSum := sha256.Sum256(pkBytes)
	if err := writeAtomic(filepath.Join(dir, "pk.sha256"), func(w io.Writer) error {
		_, err := io.WriteString(w, hex.EncodeToString(pkSum[:])+"\n")
		return err
	}); err != nil {
		return fmt.Errorf("write proving key checksum: %w", err)
	}
	if err := writeAtomic(filepath.Join(dir, "vk.bin"), func(w io.Writer) error {
		_, err := vk.WriteTo(w)
		return err
	}); err != nil {
		return fmt.Errorf("write verifying key: %w", err)
	}
	if err := writeAtomic(filepath.Join(dir, "version.txt"), func(w io.Writer) error {
		_, err := io.WriteString(w, groth16ArtifactVersion+"\n")
		return err
	}); err != nil {
		return fmt.Errorf("write version: %w", err)
	}
	return nil
}

func tryLoadGroth16Keys(dir string) (nonRevocationKeys, error) {
	vb, err := os.ReadFile(filepath.Join(dir, "version.txt"))
	if err != nil {
		return nonRevocationKeys{}, err
	}
	if strings.TrimSpace(string(vb)) != groth16ArtifactVersion {
		return nonRevocationKeys{}, errors.New("groth16 artifact version mismatch")
	}

	r1csData, err := os.ReadFile(filepath.Join(dir, "r1cs.bin"))
	if err != nil {
		return nonRevocationKeys{}, err
	}
	ccs := groth16.NewCS(ecc.BLS12_381)
	if _, err := ccs.ReadFrom(bytes.NewReader(r1csData)); err != nil {
		return nonRevocationKeys{}, fmt.Errorf("read r1cs: %w", err)
	}

	pkData, err := os.ReadFile(filepath.Join(dir, "pk.bin"))
	if err != nil {
		return nonRevocationKeys{}, err
	}
	sumHex, err := os.ReadFile(filepath.Join(dir, "pk.sha256"))
	if err != nil {
		return nonRevocationKeys{}, fmt.Errorf("read proving key checksum: %w", err)
	}
	expected, err := hex.DecodeString(strings.TrimSpace(string(sumHex)))
	if err != nil || len(expected) != 32 {
		return nonRevocationKeys{}, errors.New("invalid pk.sha256 contents")
	}
	got := sha256.Sum256(pkData)
	if subtle.ConstantTimeCompare(got[:], expected) != 1 {
		return nonRevocationKeys{}, errors.New("proving key failed integrity check (pk.bin vs pk.sha256)")
	}
	pk := groth16.NewProvingKey(ecc.BLS12_381)
	if _, err := pk.ReadFrom(bytes.NewReader(pkData)); err != nil {
		return nonRevocationKeys{}, fmt.Errorf("read proving key: %w", err)
	}

	vkData, err := os.ReadFile(filepath.Join(dir, "vk.bin"))
	if err != nil {
		return nonRevocationKeys{}, err
	}
	vk := groth16.NewVerifyingKey(ecc.BLS12_381)
	if _, err := vk.ReadFrom(bytes.NewReader(vkData)); err != nil {
		return nonRevocationKeys{}, fmt.Errorf("read verifying key: %w", err)
	}

	return nonRevocationKeys{ccs: ccs, pk: pk, vk: vk}, nil
}

// MaterializeGroth16KeysToDir writes R1CS + proving/verifying keys to dir when missing.
// It runs R1CS compile and trusted setup on a cache miss (high CPU/RAM). Used by
// scripts/generate-groth16-testdata and CI; runtime code uses loadOrInitGroth16KeysClassical instead.
//
// Cross-process safety: this function acquires the same POSIX flock as
// loadOrInitGroth16KeysClassical (via loadOrInitGroth16KeysInDir), so concurrent
// callers are serialized — the winner compiles and writes; the loser loads what
// the winner wrote. Without the flock, two concurrent processes would each generate
// independent randomness for the trusted setup, then race on writeAtomic, potentially
// leaving mismatched pk.bin and vk.bin on disk.
func MaterializeGroth16KeysToDir(dir string) error {
	_, err := loadOrInitGroth16KeysInDir(dir)
	return err
}

// compileAndPersistGroth16KeysIfNeeded runs R1CS compile + trusted setup + disk write
// when valid keys are not already present under dir. Callers must hold setup serialization
// (POSIX flock on Unix; see nonrevocation_groth16_keys_load_*.go).
func compileAndPersistGroth16KeysIfNeeded(dir string) (nonRevocationKeys, error) {
	if keys, err := tryLoadGroth16Keys(dir); err == nil {
		return keys, nil
	} else {
		log.Printf("tsig: Groth16 keys not loaded from %s (%v); compiling R1CS (first run can take many minutes on slow disks)...", dir, err)
	}
	ccs, err := compileNonRevocationCircuitR1CS()
	if err != nil {
		return nonRevocationKeys{}, fmt.Errorf("compile non-revocation circuit (classical): %w", err)
	}
	// ╔══════════════════════════════════════════════════════════════════════════╗
	// ║  SECURITY WARNING — IN-PROCESS TRUSTED SETUP (TOXIC WASTE IN MEMORY)  ║
	// ╠══════════════════════════════════════════════════════════════════════════╣
	// ║  groth16.Setup produces a secret trapdoor τ (the "toxic waste").       ║
	// ║  Knowledge of τ allows forging a valid proof for ANY public input,     ║
	// ║  including proving non-revocation for a credential that IS revoked.    ║
	// ║                                                                        ║
	// ║  In this implementation τ is generated in-process and discarded by    ║
	// ║  the garbage collector — it is never written to disk. However, any    ║
	// ║  process with access to this binary at setup time (debuggers, core    ║
	// ║  dumps, memory-mapped files, a compromised runtime) can extract τ and  ║
	// ║  permanently break the non-revocation ZK argument for these keys.     ║
	// ║                                                                        ║
	// ║  For a RESEARCH PROTOTYPE this risk is accepted. For production use:  ║
	// ║    1. Run a multi-party trusted setup (e.g. Zcash Powers-of-Tau) to  ║
	// ║       ensure τ is destroyed if at least one participant is honest.     ║
	// ║    2. Or replace Groth16 with a transparent proof system (e.g.        ║
	// ║       STARK, Bulletproofs) that has no trusted setup at all.          ║
	// ╚══════════════════════════════════════════════════════════════════════════╝
	log.Printf("tsig: Groth16 non-revocation: running trusted setup (high CPU/RAM; do not interrupt)...")
	pk, vk, err := groth16.Setup(ccs)
	if err != nil {
		return nonRevocationKeys{}, fmt.Errorf("setup non-revocation circuit (classical): %w", err)
	}
	log.Printf("tsig: Groth16 non-revocation: writing keys to %s ...", dir)
	if err := saveGroth16Keys(dir, ccs, pk, vk); err != nil {
		return nonRevocationKeys{}, fmt.Errorf("persist groth16 keys: %w", err)
	}
	return nonRevocationKeys{ccs: ccs, pk: pk, vk: vk}, nil
}
