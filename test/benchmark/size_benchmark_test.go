package benchmark_test

import (
	"crypto/rand"
	"testing"
	"time"

	"tsig/internal/crypto/classical"
	"tsig/internal/identity/credential"
	"tsig/internal/identity/pseudonym"
	"tsig/internal/identity/zkproof"
	"tsig/internal/protocol"
	"tsig/internal/protocol/frost"
	"tsig/internal/protocol/messages"
)

// BenchmarkMessageSizes measures the serialized byte size of all protocol objects.
// Sizes are measured via b.SetBytes / b.ReportMetric so they appear in B/op column
// and in message_sizes.csv.
//
// ZK bundle note: π_unique is NOT included in the Total or Submission rows because
// the production signer no longer generates it (architecture.md §4.4). A standalone
// "Classical_ZKProof_Unique" row is kept for reference / literature comparison only.
func BenchmarkMessageSizes(b *testing.B) {
	// ---- Setup: credential layer ----
	issuerKeyPairClassical, err := classical.GeneratePSKeyPair2()
	if err != nil {
		b.Fatalf("Failed to generate Path-B issuer key pair: %v", err)
	}

	attributes := []byte("authorized")
	expiryTime := time.Now().Add(365 * 24 * time.Hour).Unix()
	sessionID := []byte("benchmark_session")

	secret, err := classical.GenerateRandomScalar()
	if err != nil {
		b.Fatalf("GenerateRandomScalar: %v", err)
	}
	secretBytes, err := classical.ScalarToBytes(secret)
	if err != nil {
		b.Fatalf("ScalarToBytes: %v", err)
	}
	var sk [32]byte
	copy(sk[:], secretBytes[:])
	req, err := credential.IssueCredentialRequest(sk, attributes, expiryTime, 0, [32]byte{})
	if err != nil {
		b.Fatalf("IssueCredentialRequest: %v", err)
	}
	sig, err := credential.IssueCredentialSign(issuerKeyPairClassical, req)
	if err != nil {
		b.Fatalf("IssueCredentialSign: %v", err)
	}
	credClassical, err := credential.IssueCredentialFinalize(sk, sig, issuerKeyPairClassical.Public(), req.Attributes, req.ExpiryTime)
	if err != nil {
		b.Fatalf("IssueCredentialFinalize: %v", err)
	}

	var secretKey [32]byte
	copy(secretKey[:], credClassical.SecretKey[:])
	_, derivData, err := pseudonym.DerivePseudonym(secretKey, sessionID)
	if err != nil {
		b.Fatalf("Failed to derive classical pseudonym: %v", err)
	}
	pidG1 := derivData.Pseudonym

	zkBundle, _, err := zkproof.GenerateAdmissionBundle(credClassical, sessionID)
	if err != nil {
		b.Fatalf("GenerateAdmissionBundle: %v", err)
	}
	credProofClassical := &zkBundle.CredProof
	derivProofClassical := &zkBundle.DerivProof
	uniqueProofClassical, _ := zkproof.GenerateUniqueProof(secretKey, pidG1, sessionID)

	// ---- Setup: FROST layer (t=2, n=2 as smallest representative) ----
	const frostT = uint16(2)
	const frostN = uint16(2)
	frostMsg := []byte("benchmark-frost-message")

	gpk, shares, err := frost.TrustedDealerKeyGen(frostT, frostN, rand.Reader)
	if err != nil {
		b.Fatalf("TrustedDealerKeyGen: %v", err)
	}
	_, comm0, err := frost.Commit(shares[0].Index, shares[0], rand.Reader)
	if err != nil {
		b.Fatalf("Commit: %v", err)
	}
	_, comm1, err := frost.Commit(shares[1].Index, shares[1], rand.Reader)
	if err != nil {
		b.Fatalf("Commit: %v", err)
	}
	allComms := []frost.NonceCommitment{*comm0, *comm1}

	partials := make([]frost.PartialSignature, frostN)
	nonces := make([]*frost.Nonce, frostN)
	for j, ks := range shares {
		n2, c2, _ := frost.Commit(ks.Index, ks, rand.Reader)
		nonces[j] = n2
		allComms[j] = *c2
	}
	for j, ks := range shares {
		ps, _ := frost.Sign(frostMsg, ks, gpk, nonces[j], allComms)
		partials[j] = *ps
	}
	_ = partials

	// ---- Credential layer sizes ----

	b.Run("Classical_Credential", func(b *testing.B) {
		credBytes, _ := credential.SerializeCredentialForSize(credClassical)
		b.ReportMetric(float64(len(credBytes)), "bytes/op")
		b.SetBytes(int64(len(credBytes)))
		for i := 0; i < b.N; i++ {
			_ = len(credBytes)
		}
	})

	b.Run("Classical_Signature_Only", func(b *testing.B) {
		sig1Bytes, _ := classical.G1ToBytes(credClassical.Signature.Sigma1)
		sig2Bytes, _ := classical.G1ToBytes(credClassical.Signature.Sigma2)
		sigBytes := append(sig1Bytes[:48], sig2Bytes[:48]...)
		b.ReportMetric(float64(len(sigBytes)), "bytes/op")
		b.SetBytes(int64(len(sigBytes)))
		for i := 0; i < b.N; i++ {
			_ = len(sigBytes)
		}
	})

	b.Run("Classical_Pseudonym", func(b *testing.B) {
		pidBytes, _ := classical.G1ToBytes(pidG1)
		b.ReportMetric(float64(len(pidBytes)), "bytes/op")
		b.SetBytes(int64(len(pidBytes)))
		for i := 0; i < b.N; i++ {
			_ = len(pidBytes)
		}
	})

	b.Run("Classical_ZKProof_Cred", func(b *testing.B) {
		proofBytes, _ := protocol.SerializeSingleProof(credProofClassical)
		b.ReportMetric(float64(len(proofBytes)), "bytes/op")
		b.SetBytes(int64(len(proofBytes)))
		for i := 0; i < b.N; i++ {
			_ = len(proofBytes)
		}
	})

	b.Run("Classical_ZKProof_Deriv", func(b *testing.B) {
		proofBytes, _ := protocol.SerializeSingleProof(derivProofClassical)
		b.ReportMetric(float64(len(proofBytes)), "bytes/op")
		b.SetBytes(int64(len(proofBytes)))
		for i := 0; i < b.N; i++ {
			_ = len(proofBytes)
		}
	})

	// Kept for literature reference; NOT part of the production signer bundle.
	b.Run("Classical_ZKProof_Unique_ref", func(b *testing.B) {
		proofBytes, _ := protocol.SerializeSingleProof(uniqueProofClassical)
		b.ReportMetric(float64(len(proofBytes)), "bytes/op")
		b.SetBytes(int64(len(proofBytes)))
		for i := 0; i < b.N; i++ {
			_ = len(proofBytes)
		}
	})

	// Production bundle: π_cred + π_deriv only (no π_unique).
	b.Run("Classical_ZKProof_Total", func(b *testing.B) {
		zkProofBundle := &zkproof.ZKProof{
			CredProof:  *credProofClassical,
			DerivProof: *derivProofClassical,
		}
		proofBytes, _ := protocol.SerializeZKProof(zkProofBundle)
		b.ReportMetric(float64(len(proofBytes)), "bytes/op")
		b.SetBytes(int64(len(proofBytes)))
		for i := 0; i < b.N; i++ {
			_ = len(proofBytes)
		}
	})

	// Production submission: pseudonym + session + ZK bundle (π_cred + π_deriv).
	b.Run("Classical_PseudonymSubmission", func(b *testing.B) {
		pidBytes, _ := classical.G1ToBytes(pidG1)
		var pidBytesArray [48]byte
		copy(pidBytesArray[:], pidBytes[:48])

		zkProofBundle := &zkproof.ZKProof{
			CredProof:  *credProofClassical,
			DerivProof: *derivProofClassical,
		}
		zkProofBytes, _ := protocol.SerializeZKProof(zkProofBundle)

		submission := &protocol.PseudonymSubmission{
			Pseudonym:      pidG1,
			PseudonymBytes: pidBytesArray,
			SessionID:      sessionID,
			Attributes:     credClassical.Attributes,
			ExpiryTime:     credClassical.ExpiryTime,
			ZKProof:        zkProofBytes,
		}

		subBytes, _ := protocol.SerializePseudonymSubmission(submission)
		b.ReportMetric(float64(len(subBytes)), "bytes/op")
		b.SetBytes(int64(len(subBytes)))
		for i := 0; i < b.N; i++ {
			_ = len(subBytes)
		}
	})

	// ---- FROST layer sizes ----

	b.Run("FROST_GroupPublicKey", func(b *testing.B) {
		gpkBytes, err := frost.MarshalGroupPublicKeyWire(gpk)
		if err != nil {
			b.Fatalf("MarshalGroupPublicKeyWire: %v", err)
		}
		b.ReportMetric(float64(len(gpkBytes)), "bytes/op")
		b.SetBytes(int64(len(gpkBytes)))
		for i := 0; i < b.N; i++ {
			_ = len(gpkBytes)
		}
	})

	b.Run("FROST_KeyShare", func(b *testing.B) {
		ksBytes, err := frost.MarshalKeyShareWire(shares[0])
		if err != nil {
			b.Fatalf("MarshalKeyShareWire: %v", err)
		}
		b.ReportMetric(float64(len(ksBytes)), "bytes/op")
		b.SetBytes(int64(len(ksBytes)))
		for i := 0; i < b.N; i++ {
			_ = len(ksBytes)
		}
	})

	// FROST Commitment (per signer, with pseudonym auth field stripped = coordinator strips it).
	b.Run("FROST_Commitment_PerSigner", func(b *testing.B) {
		hiding, _ := comm0.Hiding.MarshalBinary()
		binding, _ := comm0.Binding.MarshalBinary()
		commMsg := &messages.FROSTCommitment{
			SessionID: sessionID,
			Index:     comm0.Index,
			Hiding:    hiding,
			Binding:   binding,
		}
		commBytes, err := messages.SerializeFROSTCommitment(commMsg)
		if err != nil {
			b.Fatalf("SerializeFROSTCommitment: %v", err)
		}
		b.ReportMetric(float64(len(commBytes)), "bytes/op")
		b.SetBytes(int64(len(commBytes)))
		for i := 0; i < b.N; i++ {
			_ = len(commBytes)
		}
	})

	// FROST CommitmentList broadcast (coordinator → all signers) for t=2.
	b.Run("FROST_CommitmentList_t2", func(b *testing.B) {
		var commEntries []messages.FROSTCommitment
		for _, c := range allComms {
			hiding, _ := c.Hiding.MarshalBinary()
			binding, _ := c.Binding.MarshalBinary()
			commEntries = append(commEntries, messages.FROSTCommitment{
				SessionID: sessionID,
				Index:     c.Index,
				Hiding:    hiding,
				Binding:   binding,
			})
		}
		listMsg := &messages.FROSTCommitmentList{
			SessionID:   sessionID,
			Commitments: commEntries,
		}
		listBytes, err := messages.SerializeFROSTCommitmentList(listMsg)
		if err != nil {
			b.Fatalf("SerializeFROSTCommitmentList: %v", err)
		}
		b.ReportMetric(float64(len(listBytes)), "bytes/op")
		b.SetBytes(int64(len(listBytes)))
		for i := 0; i < b.N; i++ {
			_ = len(listBytes)
		}
	})

	// FROST PartialSig (per signer, without pseudonym auth field).
	b.Run("FROST_PartialSig_PerSigner", func(b *testing.B) {
		zb, _ := partials[0].ZI.MarshalBinary()
		sigMsg := &messages.FROSTPartialSig{
			SessionID: sessionID,
			Index:     partials[0].Index,
			ZI:        zb,
		}
		sigBytes, err := messages.SerializeFROSTPartialSig(sigMsg)
		if err != nil {
			b.Fatalf("SerializeFROSTPartialSig: %v", err)
		}
		b.ReportMetric(float64(len(sigBytes)), "bytes/op")
		b.SetBytes(int64(len(sigBytes)))
		for i := 0; i < b.N; i++ {
			_ = len(sigBytes)
		}
	})

	// FROST CommitmentList for t=5 (to show linear growth with t).
	b.Run("FROST_CommitmentList_t5", func(b *testing.B) {
		const t5 = uint16(5)
		gpk5, shares5, err := frost.TrustedDealerKeyGen(t5, t5, rand.Reader)
		if err != nil {
			b.Fatalf("TrustedDealerKeyGen t5: %v", err)
		}
		_ = gpk5
		var comms5 []messages.FROSTCommitment
		for _, ks := range shares5 {
			_, c, _ := frost.Commit(ks.Index, ks, rand.Reader)
			hiding, _ := c.Hiding.MarshalBinary()
			binding, _ := c.Binding.MarshalBinary()
			comms5 = append(comms5, messages.FROSTCommitment{
				SessionID: sessionID,
				Index:     c.Index,
				Hiding:    hiding,
				Binding:   binding,
			})
		}
		listMsg := &messages.FROSTCommitmentList{
			SessionID:   sessionID,
			Commitments: comms5,
		}
		listBytes, err := messages.SerializeFROSTCommitmentList(listMsg)
		if err != nil {
			b.Fatalf("SerializeFROSTCommitmentList t5: %v", err)
		}
		b.ReportMetric(float64(len(listBytes)), "bytes/op")
		b.SetBytes(int64(len(listBytes)))
		for i := 0; i < b.N; i++ {
			_ = len(listBytes)
		}
	})

	// FROST aggregate signature (R, Z on Ristretto255 = 32 + 32 = 64 bytes binary,
	// larger in JSON/base64 wire format).
	b.Run("FROST_AggregateSignature", func(b *testing.B) {
		pubKeys := frost.PublicKeySharesFromKeyShares(shares)
		sig, err := frost.Aggregate(frostMsg, allComms, partials, gpk, pubKeys)
		if err != nil {
			b.Fatalf("Aggregate: %v", err)
		}
		rBytes, _ := sig.R.MarshalBinary()
		zBytes, _ := sig.Z.MarshalBinary()
		sigSize := len(rBytes) + len(zBytes)
		b.ReportMetric(float64(sigSize), "bytes/op")
		b.SetBytes(int64(sigSize))
		for i := 0; i < b.N; i++ {
			_ = sigSize
		}
	})

	// Full FROST Round 1 message a signer sends: Commitment + PseudonymBytes auth.
	b.Run("FROST_Commitment_WithPseudonym", func(b *testing.B) {
		hiding, _ := comm0.Hiding.MarshalBinary()
		binding, _ := comm0.Binding.MarshalBinary()
		pidBytes, _ := classical.G1ToBytes(pidG1)
		commMsg := &messages.FROSTCommitment{
			SessionID:      sessionID,
			Index:          comm0.Index,
			Hiding:         hiding,
			Binding:        binding,
			PseudonymBytes: pidBytes[:48],
		}
		commBytes, err := messages.SerializeFROSTCommitment(commMsg)
		if err != nil {
			b.Fatalf("SerializeFROSTCommitment: %v", err)
		}
		b.ReportMetric(float64(len(commBytes)), "bytes/op")
		b.SetBytes(int64(len(commBytes)))
		for i := 0; i < b.N; i++ {
			_ = len(commBytes)
		}
	})

	// Full FROST Round 2 message: PartialSig + PseudonymBytes auth.
	b.Run("FROST_PartialSig_WithPseudonym", func(b *testing.B) {
		zb, _ := partials[0].ZI.MarshalBinary()
		pidBytes, _ := classical.G1ToBytes(pidG1)
		sigMsg := &messages.FROSTPartialSig{
			SessionID:      sessionID,
			Index:          partials[0].Index,
			ZI:             zb,
			PseudonymBytes: pidBytes[:48],
		}
		sigBytes, err := messages.SerializeFROSTPartialSig(sigMsg)
		if err != nil {
			b.Fatalf("SerializeFROSTPartialSig: %v", err)
		}
		b.ReportMetric(float64(len(sigBytes)), "bytes/op")
		b.SetBytes(int64(len(sigBytes)))
		for i := 0; i < b.N; i++ {
			_ = len(sigBytes)
		}
	})

}
