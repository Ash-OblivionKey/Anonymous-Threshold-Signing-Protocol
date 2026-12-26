package benchmark_test

import (
	"testing"
	"time"

	"tsig/internal/crypto/classical"
	"tsig/internal/crypto/common"
	"tsig/internal/identity/credential"
)

// BenchmarkPSKeyGen benchmarks Pointcheval-Sanders key pair generation on BLS12-381.
func BenchmarkPSKeyGen(b *testing.B) {
	b.ResetTimer()
	b.ReportAllocs()

	for i := 0; i < b.N; i++ {
		_, err := classical.GeneratePSKeyPair2()
		if err != nil {
			b.Fatalf("GeneratePSKeyPair2: %v", err)
		}
	}
}

// BenchmarkCredentialIssuancePathB benchmarks 3-step blind issuance:
// request -> issuer sign -> signer finalize.
func BenchmarkCredentialIssuancePathB(b *testing.B) {
	issuerKeyPair, err := classical.GeneratePSKeyPair2()
	if err != nil {
		b.Fatalf("Failed to generate issuer key pair2: %v", err)
	}

	attributes := []byte("authorized")
	expiryTime := time.Now().Add(365 * 24 * time.Hour).Unix()

	b.ResetTimer()
	b.ReportAllocs()

	for i := 0; i < b.N; i++ {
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
		sig, err := credential.IssueCredentialSign(issuerKeyPair, req)
		if err != nil {
			b.Fatalf("IssueCredentialSign: %v", err)
		}
		_, err = credential.IssueCredentialFinalize(sk, sig, issuerKeyPair.Public(), req.Attributes, req.ExpiryTime)
		if err != nil {
			b.Fatalf("IssueCredentialFinalize: %v", err)
		}
	}
}

// BenchmarkCredentialVerificationPathB benchmarks verification of a Path-B issued credential.
func BenchmarkCredentialVerificationPathB(b *testing.B) {
	issuerKeyPair, err := classical.GeneratePSKeyPair2()
	if err != nil {
		b.Fatalf("Failed to generate issuer key pair2: %v", err)
	}

	attributes := []byte("authorized")
	expiryTime := time.Now().Add(365 * 24 * time.Hour).Unix()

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
	sig, err := credential.IssueCredentialSign(issuerKeyPair, req)
	if err != nil {
		b.Fatalf("IssueCredentialSign: %v", err)
	}
	cred, err := credential.IssueCredentialFinalize(sk, sig, issuerKeyPair.Public(), req.Attributes, req.ExpiryTime)
	if err != nil {
		b.Fatalf("IssueCredentialFinalize: %v", err)
	}
	k, err := classical.ScalarFromBytes(cred.SecretKey[:])
	if err != nil {
		b.Fatalf("ScalarFromBytes(secret): %v", err)
	}
	m2Input, err := credential.BuildAttributeMessageInput(cred.ExpiryTime, cred.Attributes)
	if err != nil {
		b.Fatalf("BuildAttributeMessageInput: %v", err)
	}
	m2, err := classical.HashToScalar(m2Input, []byte(common.DST_TSIG_ATTR))
	if err != nil {
		b.Fatalf("HashToScalar(m2): %v", err)
	}
	psSig := &classical.PSSignature{Sigma1: cred.Signature.Sigma1, Sigma2: cred.Signature.Sigma2}

	b.ResetTimer()
	b.ReportAllocs()

	for i := 0; i < b.N; i++ {
		valid := classical.PSVerify2(psSig, issuerKeyPair, k, m2)
		if !valid {
			b.Fatal("Path-B credential should verify under PSVerify2")
		}
	}
}
