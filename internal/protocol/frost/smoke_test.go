package frost_test

import (
	"crypto/rand"
	"testing"

	"tsig/internal/protocol/frost"
)

func TestFROSTRoundTrip(t *testing.T) {
	const threshold, participants = 3, 5
	msg := []byte("TSIG threshold signing test message")

	// Key generation
	gpk, shares, err := frost.TrustedDealerKeyGen(threshold, participants, rand.Reader)
	if err != nil {
		t.Fatalf("TrustedDealerKeyGen: %v", err)
	}

	// VSS verification
	for _, s := range shares {
		if !frost.VerifyKeyShare(s, gpk) {
			t.Fatalf("share %d failed VSS check", s.Index)
		}
	}

	// Pick t signers: 1, 3, 5
	signers := []*frost.KeyShare{shares[0], shares[2], shares[4]}

	// Round 1
	nonces := make([]*frost.Nonce, len(signers))
	commitments := make([]frost.NonceCommitment, len(signers))
	for i, signer := range signers {
		n, c, err := frost.Commit(signer.Index, signer, rand.Reader)
		if err != nil {
			t.Fatalf("Commit[%d]: %v", signer.Index, err)
		}
		nonces[i] = n
		commitments[i] = *c
	}

	// Round 2
	partials := make([]frost.PartialSignature, len(signers))
	for i, signer := range signers {
		ps, err := frost.Sign(msg, signer, gpk, nonces[i], commitments)
		if err != nil {
			t.Fatalf("Sign[%d]: %v", signer.Index, err)
		}
		partials[i] = *ps
	}

	// Aggregate
	pubKeys := frost.PublicKeySharesFromKeyShares(signers)
	sig, err := frost.Aggregate(msg, commitments, partials, gpk, pubKeys)
	if err != nil {
		t.Fatalf("Aggregate: %v", err)
	}

	// Verify
	valid, err := frost.Verify(msg, sig, gpk)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if !valid {
		t.Fatal("signature verification failed")
	}
}

func TestFROSTWrongMessage(t *testing.T) {
	gpk, shares, err := frost.TrustedDealerKeyGen(2, 3, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signers := shares[:2]
	msg := []byte("correct message")

	nonces := make([]*frost.Nonce, 2)
	comms := make([]frost.NonceCommitment, 2)
	for i, s := range signers {
		n, c, err := frost.Commit(s.Index, s, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		nonces[i] = n
		comms[i] = *c
	}

	partials := make([]frost.PartialSignature, 2)
	for i, s := range signers {
		ps, err := frost.Sign(msg, s, gpk, nonces[i], comms)
		if err != nil {
			t.Fatal(err)
		}
		partials[i] = *ps
	}

	pubKeys := frost.PublicKeySharesFromKeyShares(signers)
	sig, err := frost.Aggregate(msg, comms, partials, gpk, pubKeys)
	if err != nil {
		t.Fatal(err)
	}

	// Verify against the wrong message — must fail
	valid, err := frost.Verify([]byte("wrong message"), sig, gpk)
	if err != nil {
		t.Fatal(err)
	}
	if valid {
		t.Fatal("expected verification to fail on wrong message")
	}
}
