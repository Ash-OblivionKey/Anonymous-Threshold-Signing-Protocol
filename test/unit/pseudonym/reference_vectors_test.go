package pseudonym_test

import (
	"encoding/hex"
	"testing"

	"tsig/internal/crypto/classical"
	"tsig/internal/crypto/common"
)

// Golden vectors from scripts/generate-pseudonym-vectors (deterministic reference).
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

	sid := []byte("TSIG_REF_VECTOR_SESSION_v1")
	hSid, err := classical.HashToG1(sid, []byte(common.DST_TSIG_PSEUDONYM))
	if err != nil {
		t.Fatal(err)
	}
	g1 := classical.G1Generator()
	kG1 := classical.ScalarMult(k, g1)
	pid := classical.ScalarMult(k, hSid)

	wantHSid := "8a6a045ebbe0cb809097f0daf1cac9bea4a6ea47093934ad6c43d90726d4a9e09a0678e061b8afa9d874abbb9dfa3608"
	wantK := "96a20bb9485ff6d8950955a629e8043a43775968ac133eb7b19c5f0389a2253676abdd6c86c7b68d38a1b7f6af8650e7"
	wantPid := "ad703983fdd59523db80797e44da262e7f06f2230a1971e548ef9b7c48cd3be8d1e9d9a62c4a86aef8edd798df50c611"

	gotHSid, err := classical.G1ToBytes(hSid)
	if err != nil {
		t.Fatal(err)
	}
	gotK, err := classical.G1ToBytes(kG1)
	if err != nil {
		t.Fatal(err)
	}
	gotPid, err := classical.G1ToBytes(pid)
	if err != nil {
		t.Fatal(err)
	}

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
