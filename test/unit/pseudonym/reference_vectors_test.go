package pseudonym_test

import (
	"encoding/hex"
	"testing"

	"umpc/internal/core/crypto/classical"
	"umpc/internal/core/crypto/common"
)

// Golden vectors from docs/test-vectors.md (scripts/generate-pseudonym-vectors).
func TestPseudonymHashToG1Golden(t *testing.T) {
	kHex := "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
	kBytes, err := hex.DecodeString(kHex)
	if err != nil {
		t.Fatal(err)
	}
	k, err := classical.ScalarFromBytes(kBytes)
	if err != nil {
		t.Fatal(err)
	}

	sid := []byte("UMPC_REF_VECTOR_SESSION_v1")
	hSid, err := classical.HashToG1(sid, []byte(common.DST_UMPC_PSEUDONYM))
	if err != nil {
		t.Fatal(err)
	}
	g1 := classical.G1Generator()
	kG1 := classical.ScalarMult(k, g1)
	pid := classical.ScalarMult(k, hSid)

	wantHSid := "8eda351fc01d52559d3e28d2f789f0f0dc2a9562a36fd1de09720c7aafaa27b3ed1dd734d555e7f86288f06d162859c0"
	wantK := "96a20bb9485ff6d8950955a629e8043a43775968ac133eb7b19c5f0389a2253676abdd6c86c7b68d38a1b7f6af8650e7"
	wantPid := "93896f90531ab04207adca2a8392c2d278ab8a3305c193c6f6c8deaf64e9d43c54b660115b6540b22185bf7f27720c7c"

	gotHSid, _ := classical.G1ToBytes(hSid)
	gotK, _ := classical.G1ToBytes(kG1)
	gotPid, _ := classical.G1ToBytes(pid)

	if hex.EncodeToString(gotHSid) != wantHSid {
		t.Fatalf("H_sid mismatch")
	}
	if hex.EncodeToString(gotK) != wantK {
		t.Fatalf("K mismatch")
	}
	if hex.EncodeToString(gotPid) != wantPid {
		t.Fatalf("pid mismatch")
	}
}
