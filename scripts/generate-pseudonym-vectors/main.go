// Run: go run ./scripts/generate-pseudonym-vectors
// Prints reference hex for H_sid = HashToG1(sid, DST_TSIG_PSEUDONYM), K = k*G1, pid = k*H_sid (DST strings are legacy names; wire-compatible with tests).
// for fixed sid and k (deterministic reference for tests).
package main

import (
	"encoding/hex"
	"fmt"

	"tsig/internal/crypto/classical"
	"tsig/internal/crypto/common"
)

func main() {
	// Fixed 32-byte scalar k (non-zero, valid in r)
	kHex := "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
	kBytes, err := hex.DecodeString(kHex)
	if err != nil {
		panic(err)
	}
	k, err := classical.ScalarFromBytes(kBytes)
	if err != nil {
		panic(err)
	}

	sid := []byte("TSIG_REF_VECTOR_SESSION_v1")
	hSid, err := classical.HashToG1(sid, []byte(common.DST_TSIG_PSEUDONYM))
	if err != nil {
		panic(err)
	}
	g1 := classical.G1Generator()
	kG1 := classical.ScalarMult(k, g1)
	pid := classical.ScalarMult(k, hSid)

	hSidBytes, err := classical.G1ToBytes(hSid)
	if err != nil {
		panic(err)
	}
	kBytesOut, err := classical.G1ToBytes(kG1)
	if err != nil {
		panic(err)
	}
	pidBytes, err := classical.G1ToBytes(pid)
	if err != nil {
		panic(err)
	}

	fmt.Println("# Reference vectors (BLS12-381 G1 compressed, 48 bytes each)")
	fmt.Println("# k (32-byte scalar, hex):")
	fmt.Println(kHex)
	fmt.Println("# sid (ASCII):", string(sid))
	fmt.Println("# H_sid = HashToG1(sid, DST_TSIG_PSEUDONYM):")
	fmt.Println(hex.EncodeToString(hSidBytes))
	fmt.Println("# K = k * G1:")
	fmt.Println(hex.EncodeToString(kBytesOut))
	fmt.Println("# pid = k * H_sid:")
	fmt.Println(hex.EncodeToString(pidBytes))
}
