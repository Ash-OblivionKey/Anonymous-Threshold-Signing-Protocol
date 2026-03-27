package unit_test

import (
	"bytes"
	"encoding/json"
	"testing"

	"tsig/internal/crypto/classical"
	"tsig/internal/identity/credential"
	"tsig/internal/identity/pseudonym"
	"tsig/internal/identity/zkproof"
	"tsig/internal/protocol/messages"
)

// TestSerializeDeserializeMessage tests message serialization and deserialization
func TestSerializeDeserializeMessage(t *testing.T) {
	// Create test message
	originalMsg := &messages.Message{
		Type:      messages.MessageTypePseudonymSubmission,
		SessionID: []byte("test_session_123"),
		Payload:   []byte("test_payload_data"),
		Timestamp: 1234567890,
	}

	// Serialize
	data, err := messages.SerializeMessage(originalMsg)
	if err != nil {
		t.Fatalf("Failed to serialize message: %v", err)
	}
	if len(data) == 0 {
		t.Fatal("Serialized data is empty")
	}

	// Deserialize
	deserializedMsg, err := messages.DeserializeMessage(data)
	if err != nil {
		t.Fatalf("Failed to deserialize message: %v", err)
	}

	// Verify fields
	if deserializedMsg.Type != originalMsg.Type {
		t.Errorf("Type mismatch: expected %v, got %v", originalMsg.Type, deserializedMsg.Type)
	}
	if string(deserializedMsg.SessionID) != string(originalMsg.SessionID) {
		t.Errorf("SessionID mismatch: expected %s, got %s", string(originalMsg.SessionID), string(deserializedMsg.SessionID))
	}
	if string(deserializedMsg.Payload) != string(originalMsg.Payload) {
		t.Errorf("Payload mismatch: expected %s, got %s", string(originalMsg.Payload), string(deserializedMsg.Payload))
	}
	if deserializedMsg.Timestamp != originalMsg.Timestamp {
		t.Errorf("Timestamp mismatch: expected %d, got %d", originalMsg.Timestamp, deserializedMsg.Timestamp)
	}
}

// TestSerializeMessageNil tests nil message handling
func TestSerializeMessageNil(t *testing.T) {
	_, err := messages.SerializeMessage(nil)
	if err == nil {
		t.Fatal("Expected error for nil message")
	}
}

// TestDeserializeMessageInvalid tests invalid message deserialization
func TestDeserializeMessageInvalid(t *testing.T) {
	// Test with invalid JSON
	_, err := messages.DeserializeMessage([]byte("invalid json"))
	if err == nil {
		t.Fatal("Expected error for invalid JSON")
	}

	// Test with empty data
	_, err = messages.DeserializeMessage([]byte("{}"))
	if err == nil {
		t.Fatal("Expected error for message without type")
	}
}

// TestSerializeDeserializePseudonymSubmission tests pseudonym submission serialization
func TestSerializeDeserializePseudonymSubmission(t *testing.T) {
	// Create a valid pseudonym for testing
	pseudonym := classical.G1Generator()
	pseudonymBytes, err := classical.G1ToBytes(pseudonym)
	if err != nil {
		t.Fatalf("Failed to serialize pseudonym: %v", err)
	}
	var pidBytes [48]byte
	copy(pidBytes[:], pseudonymBytes[:48])

	sub := &messages.PseudonymSubmission{
		PseudonymBytes: pidBytes,
		SessionID:      []byte("test_session"),
		Attributes:     []byte("test_attrs"),
		ExpiryTime:     1234567890,
		ZKProof:        []byte("test_zk_proof"),
	}

	// Serialize
	data, err := messages.SerializePseudonymSubmission(sub)
	if err != nil {
		t.Fatalf("Failed to serialize: %v", err)
	}

	// Deserialize
	deserialized, err := messages.DeserializePseudonymSubmission(data)
	if err != nil {
		t.Fatalf("Failed to deserialize: %v", err)
	}

	// Verify
	if string(deserialized.SessionID) != string(sub.SessionID) {
		t.Errorf("SessionID mismatch")
	}
}

// TestSerializeDeserializeZKProof tests ZK proof serialization (classical)
func TestSerializeDeserializeZKProof(t *testing.T) {
	// Create minimal ZK proof for testing
	// Note: This is a structural test - full proof would require proper initialization
	proof := &zkproof.ZKProof{
		// Proof fields would be initialized here
	}

	// Serialize
	data, err := messages.SerializeZKProof(proof)
	if err != nil {
		t.Fatalf("Failed to serialize ZK proof: %v", err)
	}
	if len(data) == 0 {
		t.Fatal("Serialized data is empty")
	}

	// Deserialize
	deserialized, err := messages.DeserializeZKProof(data)
	if err != nil {
		t.Fatalf("Failed to deserialize ZK proof: %v", err)
	}
	if deserialized == nil {
		t.Fatal("Deserialized proof is nil")
	}
}

func TestZKProofSerializedSizes(t *testing.T) {
	sessionID := []byte("size_check_session")

	issuer, err := classical.GeneratePSKeyPair()
	if err != nil {
		t.Fatalf("Failed to generate issuer key pair: %v", err)
	}

	cred, err := credential.IssueCredential(issuer, nil, nil, 0, 0, [32]byte{})
	if err != nil {
		t.Fatalf("Failed to issue credential: %v", err)
	}

	_, derivData, err := pseudonym.DerivePseudonym(cred.SecretKey, sessionID)
	if err != nil {
		t.Fatalf("Failed to derive pseudonym: %v", err)
	}

	credProof, err := zkproof.GenerateCredProof(cred, derivData.Pseudonym, sessionID)
	if err != nil {
		t.Fatalf("Failed to generate cred proof: %v", err)
	}
	derivProof, err := zkproof.GenerateDerivProof(cred.SecretKey, derivData.Pseudonym, sessionID)
	if err != nil {
		t.Fatalf("Failed to generate deriv proof: %v", err)
	}
	uniqueProof, err := zkproof.GenerateUniqueProof(cred.SecretKey, derivData.Pseudonym, sessionID)
	if err != nil {
		t.Fatalf("Failed to generate unique proof: %v", err)
	}

	zk := &zkproof.ZKProof{
		CredProof:   *credProof,
		DerivProof:  *derivProof,
		UniqueProof: *uniqueProof,
	}

	classicalBytes, err := messages.SerializeZKProof(zk)
	if err != nil {
		t.Fatalf("Failed to serialize ZK proof: %v", err)
	}

	classicalParts := make(map[string]json.RawMessage)
	if err := json.Unmarshal(classicalBytes, &classicalParts); err != nil {
		t.Fatalf("Failed to parse serialized ZK proof: %v", err)
	}

	t.Logf("Classical ZKProof total size: %d bytes", len(classicalBytes))
	t.Logf("Classical cred_proof size: %d bytes", len(classicalParts["cred_proof"]))
	t.Logf("Classical deriv_proof size: %d bytes", len(classicalParts["deriv_proof"]))
	t.Logf("Classical unique_proof size: %d bytes", len(classicalParts["unique_proof"]))

	if len(classicalBytes) == 0 {
		t.Fatal("Classical ZKProof serialized to empty bytes")
	}
	if len(classicalParts["cred_proof"]) == 0 {
		t.Fatal("Classical cred_proof is empty")
	}
	if len(classicalParts["deriv_proof"]) == 0 {
		t.Fatal("Classical deriv_proof is empty")
	}
	if len(classicalParts["unique_proof"]) == 0 {
		t.Fatal("Classical unique_proof is empty")
	}

	roundtrip, err := messages.DeserializeZKProof(classicalBytes)
	if err != nil || roundtrip == nil {
		t.Fatalf("round-trip deserialize ZKProof: %v", err)
	}
	if roundtrip.CredProof.CredentialExpiry != cred.ExpiryTime {
		t.Fatalf("CredentialExpiry round-trip: got %d want %d", roundtrip.CredProof.CredentialExpiry, cred.ExpiryTime)
	}
	if !bytes.Equal(roundtrip.CredProof.CredentialAttributes, cred.Attributes) {
		t.Fatalf("CredentialAttributes round-trip mismatch")
	}
}

// TestSerializeDeserializeSessionAnnouncement tests session announcement serialization
func TestSerializeDeserializeSessionAnnouncement(t *testing.T) {
	ann := &messages.SessionAnnouncement{
		SessionID:       []byte("test_session"),
		MPCFunction:     "sum",
		MinParticipants: 2,
		MaxParticipants: 5,
		Deadline:        1234567890,
	}

	// Serialize
	data, err := messages.SerializeSessionAnnouncement(ann)
	if err != nil {
		t.Fatalf("Failed to serialize: %v", err)
	}

	// Deserialize
	deserialized, err := messages.DeserializeSessionAnnouncement(data)
	if err != nil {
		t.Fatalf("Failed to deserialize: %v", err)
	}

	// Verify
	if string(deserialized.SessionID) != string(ann.SessionID) {
		t.Errorf("SessionID mismatch")
	}
	if deserialized.MPCFunction != ann.MPCFunction {
		t.Errorf("MPCFunction mismatch")
	}
	if deserialized.MinParticipants != ann.MinParticipants {
		t.Errorf("MinParticipants mismatch")
	}
	if deserialized.MaxParticipants != ann.MaxParticipants {
		t.Errorf("MaxParticipants mismatch")
	}
}

// TestSerializeDeserializeAdmissionResponse tests admission response serialization
func TestSerializeDeserializeAdmissionResponse(t *testing.T) {
	resp := &messages.AdmissionResponse{
		Accepted:            true,
		Reason:              "admitted",
		SessionStatus:       1,
		CurrentParticipants: 3,
	}

	// Serialize
	data, err := messages.SerializeAdmissionResponse(resp)
	if err != nil {
		t.Fatalf("Failed to serialize: %v", err)
	}
	if len(data) == 0 {
		t.Fatal("Serialized data is empty")
	}

	deserialized, err := messages.DeserializeAdmissionResponse(data)
	if err != nil {
		t.Fatalf("Failed to deserialize admission response: %v", err)
	}

	if deserialized.Accepted != resp.Accepted {
		t.Errorf("Accepted mismatch")
	}
	if deserialized.Reason != resp.Reason {
		t.Errorf("Reason mismatch")
	}
	if deserialized.SessionStatus != resp.SessionStatus {
		t.Errorf("SessionStatus mismatch")
	}
	if deserialized.CurrentParticipants != resp.CurrentParticipants {
		t.Errorf("CurrentParticipants mismatch")
	}
}

func TestSerializeDeserializeResultQuery(t *testing.T) {
	sessionID := []byte("result_query_session")
	var pidBytes [48]byte
	for i := range pidBytes {
		pidBytes[i] = byte(i + 1)
	}
	classicalQuery := &messages.ResultQuery{
		SessionID:      sessionID,
		PseudonymBytes: pidBytes,
	}

	classicalData, err := messages.SerializeResultQuery(classicalQuery)
	if err != nil {
		t.Fatalf("Failed to serialize classical result query: %v", err)
	}
	classicalOut, err := messages.DeserializeResultQuery(classicalData)
	if err != nil {
		t.Fatalf("Failed to deserialize classical result query: %v", err)
	}
	if string(classicalOut.SessionID) != string(sessionID) {
		t.Errorf("Classical SessionID mismatch")
	}
	if classicalOut.PseudonymBytes != pidBytes {
		t.Errorf("Classical pseudonym bytes mismatch")
	}
}

func TestSerializeDeserializeKeyShareResponse(t *testing.T) {
	orig := &messages.KeyShareResponse{
		SessionID:      []byte{1, 2, 3, 0xff},
		Index:          7,
		SecretShare:    []byte{0xab, 0xcd, 0x00, 0xfe},
		GroupPublicKey: bytes.Repeat([]byte{0x42}, 32),
		VSSCommitments: [][]byte{{0x01}, {0x02, 0x03}},
		MessageToSign:  []byte("msg-under-test"),
	}
	data, err := messages.SerializeKeyShareResponse(orig)
	if err != nil {
		t.Fatalf("SerializeKeyShareResponse: %v", err)
	}
	got, err := messages.DeserializeKeyShareResponse(data)
	if err != nil {
		t.Fatalf("DeserializeKeyShareResponse: %v", err)
	}
	if !bytes.Equal(got.SessionID, orig.SessionID) || got.Index != orig.Index ||
		!bytes.Equal(got.SecretShare, orig.SecretShare) || !bytes.Equal(got.GroupPublicKey, orig.GroupPublicKey) ||
		!bytes.Equal(got.MessageToSign, orig.MessageToSign) {
		t.Fatalf("KeyShareResponse field mismatch: %+v vs %+v", got, orig)
	}
	if len(got.VSSCommitments) != len(orig.VSSCommitments) {
		t.Fatalf("VSS len: %d vs %d", len(got.VSSCommitments), len(orig.VSSCommitments))
	}
	for i := range orig.VSSCommitments {
		if !bytes.Equal(got.VSSCommitments[i], orig.VSSCommitments[i]) {
			t.Fatalf("VSS[%d] mismatch", i)
		}
	}
}

func TestSerializeDeserializeFROSTRound1Start(t *testing.T) {
	orig := &messages.FROSTRound1Start{
		SessionID:     []byte("sess-round1"),
		MessageToSign: []byte{0, 1, 2, 3},
	}
	data, err := messages.SerializeFROSTRound1Start(orig)
	if err != nil {
		t.Fatalf("SerializeFROSTRound1Start: %v", err)
	}
	got, err := messages.DeserializeFROSTRound1Start(data)
	if err != nil {
		t.Fatalf("DeserializeFROSTRound1Start: %v", err)
	}
	if !bytes.Equal(got.SessionID, orig.SessionID) || !bytes.Equal(got.MessageToSign, orig.MessageToSign) {
		t.Fatal("FROSTRound1Start mismatch")
	}
}

func TestSerializeDeserializeFROSTCommitment(t *testing.T) {
	orig := &messages.FROSTCommitment{
		SessionID: []byte("s"),
		Index:     3,
		Hiding:    bytes.Repeat([]byte{0x11}, 32),
		Binding:   bytes.Repeat([]byte{0x22}, 32),
	}
	data, err := messages.SerializeFROSTCommitment(orig)
	if err != nil {
		t.Fatalf("SerializeFROSTCommitment: %v", err)
	}
	got, err := messages.DeserializeFROSTCommitment(data)
	if err != nil {
		t.Fatalf("DeserializeFROSTCommitment: %v", err)
	}
	if !bytes.Equal(got.SessionID, orig.SessionID) || got.Index != orig.Index ||
		!bytes.Equal(got.Hiding, orig.Hiding) || !bytes.Equal(got.Binding, orig.Binding) {
		t.Fatal("FROSTCommitment mismatch")
	}
}

func TestSerializeDeserializeFROSTCommitmentList(t *testing.T) {
	orig := &messages.FROSTCommitmentList{
		SessionID: []byte("list-sess"),
		Commitments: []messages.FROSTCommitment{
			{SessionID: []byte("list-sess"), Index: 1, Hiding: []byte{1}, Binding: []byte{2}},
			{SessionID: []byte("list-sess"), Index: 2, Hiding: []byte{3}, Binding: []byte{4}},
		},
	}
	data, err := messages.SerializeFROSTCommitmentList(orig)
	if err != nil {
		t.Fatalf("SerializeFROSTCommitmentList: %v", err)
	}
	got, err := messages.DeserializeFROSTCommitmentList(data)
	if err != nil {
		t.Fatalf("DeserializeFROSTCommitmentList: %v", err)
	}
	if !bytes.Equal(got.SessionID, orig.SessionID) || len(got.Commitments) != len(orig.Commitments) {
		t.Fatal("FROSTCommitmentList top-level mismatch")
	}
	for i := range orig.Commitments {
		a, b := got.Commitments[i], orig.Commitments[i]
		if !bytes.Equal(a.SessionID, b.SessionID) || a.Index != b.Index ||
			!bytes.Equal(a.Hiding, b.Hiding) || !bytes.Equal(a.Binding, b.Binding) {
			t.Fatalf("commitment %d mismatch", i)
		}
	}
}

func TestSerializeDeserializeFROSTPartialSig(t *testing.T) {
	orig := &messages.FROSTPartialSig{
		SessionID: []byte("ps"),
		Index:     5,
		ZI:        bytes.Repeat([]byte{0xee}, 32),
	}
	data, err := messages.SerializeFROSTPartialSig(orig)
	if err != nil {
		t.Fatalf("SerializeFROSTPartialSig: %v", err)
	}
	got, err := messages.DeserializeFROSTPartialSig(data)
	if err != nil {
		t.Fatalf("DeserializeFROSTPartialSig: %v", err)
	}
	if !bytes.Equal(got.SessionID, orig.SessionID) || got.Index != orig.Index || !bytes.Equal(got.ZI, orig.ZI) {
		t.Fatal("FROSTPartialSig mismatch")
	}
}

// TestSerializeNilHandling tests nil handling for all serialization functions
func TestSerializeNilHandling(t *testing.T) {
	// Test nil message
	_, err := messages.SerializeMessage(nil)
	if err == nil {
		t.Error("Expected error for nil message")
	}

	// Test nil pseudonym submission
	_, err = messages.SerializePseudonymSubmission(nil)
	if err == nil {
		t.Error("Expected error for nil submission")
	}

	// Test nil ZK proof
	_, err = messages.SerializeZKProof(nil)
	if err == nil {
		t.Error("Expected error for nil ZK proof")
	}

	// Test nil session announcement
	_, err = messages.SerializeSessionAnnouncement(nil)
	if err == nil {
		t.Error("Expected error for nil announcement")
	}

	// Test nil admission response
	_, err = messages.SerializeAdmissionResponse(nil)
	if err == nil {
		t.Error("Expected error for nil response")
	}

	// Test nil result query
	_, err = messages.SerializeResultQuery(nil)
	if err == nil {
		t.Error("Expected error for nil result query")
	}

	if _, err := messages.SerializeKeyShareResponse(nil); err == nil {
		t.Error("Expected error for nil KeyShareResponse")
	}
	if _, err := messages.SerializeFROSTRound1Start(nil); err == nil {
		t.Error("Expected error for nil FROSTRound1Start")
	}
	if _, err := messages.SerializeFROSTCommitment(nil); err == nil {
		t.Error("Expected error for nil FROSTCommitment")
	}
	if _, err := messages.SerializeFROSTCommitmentList(nil); err == nil {
		t.Error("Expected error for nil FROSTCommitmentList")
	}
	if _, err := messages.SerializeFROSTPartialSig(nil); err == nil {
		t.Error("Expected error for nil FROSTPartialSig")
	}
}
