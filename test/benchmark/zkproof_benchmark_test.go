package benchmark_test

import (
	"testing"
	"time"

	"tsig/internal/crypto/classical"
	"tsig/internal/identity/credential"
	"tsig/internal/identity/zkproof"
)

func issuePathBCredentialForBench(b *testing.B) (*credential.Credential, *classical.PSKeyPair2Public) {
	b.Helper()
	issuerKP2, err := classical.GeneratePSKeyPair2()
	if err != nil {
		b.Fatalf("GeneratePSKeyPair2: %v", err)
	}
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
	attrs := []byte("authorized")
	expiry := time.Now().Add(365 * 24 * time.Hour).Unix()
	req, err := credential.IssueCredentialRequest(sk, attrs, expiry, 0, [32]byte{})
	if err != nil {
		b.Fatalf("IssueCredentialRequest: %v", err)
	}
	sig, err := credential.IssueCredentialSign(issuerKP2, req)
	if err != nil {
		b.Fatalf("IssueCredentialSign: %v", err)
	}
	cred, err := credential.IssueCredentialFinalize(sk, sig, issuerKP2.Public(), req.Attributes, req.ExpiryTime)
	if err != nil {
		b.Fatalf("IssueCredentialFinalize: %v", err)
	}
	return cred, issuerKP2.Public()
}

// BenchmarkGenerateAdmissionBundle benchmarks Path-B joint proof generation.
func BenchmarkGenerateAdmissionBundle(b *testing.B) {
	cred, _ := issuePathBCredentialForBench(b)
	sessionID := []byte("benchmark_session_classical")

	b.ResetTimer()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_, _, err := zkproof.GenerateAdmissionBundle(cred, sessionID)
		if err != nil {
			b.Fatalf("GenerateAdmissionBundle: %v", err)
		}
	}
}

// BenchmarkVerifyAdmissionBundle benchmarks Path-B joint proof verification.
func BenchmarkVerifyAdmissionBundle(b *testing.B) {
	cred, issuerPK2 := issuePathBCredentialForBench(b)
	sessionID := []byte("benchmark_session_classical")

	bundle, pid, err := zkproof.GenerateAdmissionBundle(cred, sessionID)
	if err != nil {
		b.Fatalf("GenerateAdmissionBundle: %v", err)
	}

	b.ResetTimer()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		ok, err := zkproof.VerifyZKProof(bundle, pid, issuerPK2, nil, sessionID, cred.Attributes, cred.ExpiryTime)
		if err != nil {
			b.Fatalf("VerifyZKProof: %v", err)
		}
		if !ok {
			b.Fatal("VerifyZKProof returned false")
		}
	}
}
