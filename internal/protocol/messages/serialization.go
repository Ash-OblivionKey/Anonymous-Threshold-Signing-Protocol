package messages

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"

	"umpc/internal/core/crypto/classical"
	"umpc/internal/identity/credential"
	"umpc/internal/identity/zkproof"
)

// ============================================================================
// MESSAGE SERIALIZATION
// ============================================================================

// SerializeMessage serializes a protocol message to bytes
//
// PERFORMANCE NOTE: This function uses JSON serialization, which has significant performance implications:
//   - JSON encoding is 3-5x slower than binary encoding
//   - JSON messages are 2-3x larger than binary encoding (due to base64 encoding of byte arrays)
//   - JSON parsing is more CPU-intensive than binary deserialization
//
// For production use, consider implementing binary encoding (e.g., Protocol Buffers, MessagePack, or custom binary format)
// which would provide:
//   - Faster serialization/deserialization (3-5x speedup)
//   - Smaller message sizes (2-3x reduction)
//   - Lower CPU usage
//
// Current implementation uses JSON for:
//   - Experimental/research purposes (easier debugging, human-readable)
//   - Compatibility with text-based protocols
//   - Simplicity during development
func SerializeMessage(msg *Message) ([]byte, error) {
	if msg == nil {
		return nil, errors.New("message cannot be nil")
	}

	// Simple JSON serialization for experimental purposes
	// For full implementation, would use binary encoding for efficiency
	// Convert byte slices to strings for JSON compatibility
	data := map[string]interface{}{
		"type":       int(msg.Type),
		"session_id": string(msg.SessionID), // Convert to string for JSON
		"payload":    string(msg.Payload),   // Convert to string for JSON
		"timestamp":  msg.Timestamp,
	}

	return json.Marshal(data)
}

// DeserializeMessage deserializes bytes to a protocol message
func DeserializeMessage(data []byte) (*Message, error) {
	var msgData map[string]interface{}
	if err := json.Unmarshal(data, &msgData); err != nil {
		return nil, err
	}

	msg := &Message{}

	if typeVal, ok := msgData["type"].(float64); ok {
		msg.Type = MessageType(int(typeVal))
	} else {
		return nil, errors.New("invalid message type")
	}

	if sessionIDStr, ok := msgData["session_id"].(string); ok {
		msg.SessionID = []byte(sessionIDStr)
	} else if sessionIDVal, ok := msgData["session_id"].([]interface{}); ok {
		// Fallback to array format
		msg.SessionID = make([]byte, len(sessionIDVal))
		for i, v := range sessionIDVal {
			if b, ok := v.(float64); ok {
				msg.SessionID[i] = byte(b)
			}
		}
	}

	if payloadStr, ok := msgData["payload"].(string); ok {
		msg.Payload = []byte(payloadStr)
	} else if payloadVal, ok := msgData["payload"].([]interface{}); ok {
		// Fallback to array format
		msg.Payload = make([]byte, len(payloadVal))
		for i, v := range payloadVal {
			if b, ok := v.(float64); ok {
				msg.Payload[i] = byte(b)
			}
		}
	}

	if timestampVal, ok := msgData["timestamp"].(float64); ok {
		msg.Timestamp = int64(timestampVal)
	}

	return msg, nil
}

// SerializePseudonymSubmission serializes a pseudonym submission
func SerializePseudonymSubmission(sub *PseudonymSubmission) ([]byte, error) {
	if sub == nil {
		return nil, errors.New("submission cannot be nil")
	}

	// Serialize pseudonym (if Pseudonym is nil, use PseudonymBytes)
	var pseudonymBytes []byte
	var err error
	if sub.Pseudonym != nil {
		pseudonymBytes, err = classical.G1ToBytes(sub.Pseudonym)
		if err != nil {
			return nil, err
		}
		// Ensure we have exactly 48 bytes (compressed format)
		if len(pseudonymBytes) < 48 {
			return nil, fmt.Errorf("G1ToBytes returned insufficient bytes: got %d, expected at least 48", len(pseudonymBytes))
		}
		pseudonymBytes = pseudonymBytes[:48]
	} else {
		// Use PseudonymBytes if Pseudonym is nil
		pseudonymBytes = sub.PseudonymBytes[:]
	}

	// Serialize all byte arrays as base64 strings for consistency
	// This ensures deserialization always receives base64 strings, not JSON arrays
	data := map[string]interface{}{
		"pseudonym_bytes":    base64.StdEncoding.EncodeToString(sub.PseudonymBytes[:]),
		"session_id":         base64.StdEncoding.EncodeToString(sub.SessionID),
		"attributes":         base64.StdEncoding.EncodeToString(sub.Attributes),
		"expiry_time":        sub.ExpiryTime,
		"zk_proof":           base64.StdEncoding.EncodeToString(sub.ZKProof),
		"cryptographic_mode": int(sub.CryptographicMode),
	}

	// Include pseudonym bytes (always include for consistency)
	data["pseudonym"] = base64.StdEncoding.EncodeToString(pseudonymBytes)

	return json.Marshal(data)
}

// DeserializePseudonymSubmission deserializes a pseudonym submission
func DeserializePseudonymSubmission(data []byte) (*PseudonymSubmission, error) {
	var subData map[string]interface{}
	if err := json.Unmarshal(data, &subData); err != nil {
		return nil, fmt.Errorf("failed to unmarshal JSON: %w", err)
	}

	sub := &PseudonymSubmission{}

	// Deserialize cryptographic mode early (defaults to classical if missing).
	if modeVal, ok := subData["cryptographic_mode"]; ok {
		if mode, ok := modeVal.(float64); ok {
			sub.CryptographicMode = CryptographicMode(int(mode))
		}
	}

	// Deserialize pseudonym_bytes (try primary field first, then fallback to pseudonym field)
	var deserializationErr error
	if pidBytesVal, ok := subData["pseudonym_bytes"]; ok {
		deserializationErr = deserializeFixedByteArrayFromJSON(pidBytesVal, &sub.PseudonymBytes, "pseudonym_bytes")
	}

	// Fallback to "pseudonym" field if pseudonym_bytes failed
	if deserializationErr != nil {
		if pseudonymVal, ok := subData["pseudonym"]; ok {
			if err := deserializeFixedByteArrayFromJSON(pseudonymVal, &sub.PseudonymBytes, "pseudonym"); err == nil {
				deserializationErr = nil
			}
		}
	}

	if deserializationErr != nil {
		return nil, fmt.Errorf("failed to deserialize pseudonym_bytes: %w", deserializationErr)
	}

	// Validate PseudonymBytes is not all zeros
	isAllZeros := true
	for _, b := range sub.PseudonymBytes {
		if b != 0 {
			isAllZeros = false
			break
		}
	}
	if isAllZeros {
		return nil, errors.New("pseudonym_bytes is all zeros after deserialization")
	}

	// Reconstruct G1 point from PseudonymBytes
	pseudonym, err := classical.G1FromBytes(sub.PseudonymBytes[:])
	if err != nil {
		return nil, fmt.Errorf("failed to reconstruct pseudonym from bytes: %w", err)
	}
	if pseudonym == nil {
		return nil, errors.New("G1FromBytes returned nil pseudonym")
	}
	sub.Pseudonym = pseudonym

	// Deserialize session ID
	if sessionIDVal, ok := subData["session_id"]; ok {
		bytes, err := deserializeVariableByteArrayFromJSON(sessionIDVal, "session_id")
		if err != nil {
			return nil, fmt.Errorf("failed to deserialize session_id: %w", err)
		}
		sub.SessionID = bytes
	}

	// Deserialize attributes (optional)
	if attributesVal, ok := subData["attributes"]; ok {
		bytes, err := deserializeVariableByteArrayFromJSON(attributesVal, "attributes")
		if err != nil {
			return nil, fmt.Errorf("failed to deserialize attributes: %w", err)
		}
		sub.Attributes = bytes
	}

	// Deserialize expiry time (optional)
	if expiryVal, ok := subData["expiry_time"]; ok {
		if expiryFloat, ok := expiryVal.(float64); ok {
			sub.ExpiryTime = int64(expiryFloat)
		}
	}

	// Deserialize ZK proof (classical)
	if zkProofVal, ok := subData["zk_proof"]; ok {
		bytes, err := deserializeVariableByteArrayFromJSON(zkProofVal, "zk_proof")
		if err != nil {
			return nil, fmt.Errorf("failed to deserialize zk_proof: %w", err)
		}
		sub.ZKProof = bytes
	}

	return sub, nil
}

// SerializeZKProof serializes a ZK proof bundle
func SerializeZKProof(proof *zkproof.ZKProof) ([]byte, error) {
	if proof == nil {
		return nil, errors.New("proof cannot be nil")
	}

	// Simplified serialization - for full implementation would use binary encoding
	// For now, serialize each proof component separately
	data := map[string]interface{}{
		"cred_proof":   serializeProof(&proof.CredProof),
		"deriv_proof":  serializeProof(&proof.DerivProof),
		"unique_proof": serializeProof(&proof.UniqueProof),
	}
	if proof.NonRevProof != nil {
		data["non_rev_proof"] = serializeNonRevProof(proof.NonRevProof)
	}

	return json.Marshal(data)
}

// SerializeSingleProof serializes a single classical proof using the same encoding as SerializeZKProof.
// This ensures size measurements are consistent between standalone proofs and bundles.
func SerializeSingleProof(proof *zkproof.Proof) ([]byte, error) {
	if proof == nil {
		return nil, errors.New("proof cannot be nil")
	}
	proofData := serializeProof(proof)
	return json.Marshal(proofData)
}

// DeserializeZKProof deserializes a ZK proof bundle from bytes
func DeserializeZKProof(data []byte) (*zkproof.ZKProof, error) {
	if len(data) == 0 {
		return nil, errors.New("proof data is empty")
	}

	// Validate that data is valid JSON before parsing
	// This helps catch issues early (e.g., test code using []byte("test_proof"))
	if !json.Valid(data) {
		// Log first 100 bytes for debugging (only if debug logging enabled)
		preview := data
		if len(preview) > 100 {
			preview = preview[:100]
		}
		if os.Getenv("UMPC_DEBUG_SERIALIZATION") == "1" {
			log.Printf("DEBUG DeserializeZKProof: Invalid JSON data (length: %d, first 100 bytes: %q)", len(data), string(preview))
		}
		return nil, fmt.Errorf("ZK proof data is not valid JSON (first 100 bytes: %q)", string(preview))
	}

	// Debug logging: log data length and preview (only if debug logging enabled)
	if len(data) > 0 && os.Getenv("UMPC_DEBUG_SERIALIZATION") == "1" {
		preview := data
		if len(preview) > 200 {
			preview = preview[:200]
		}
		log.Printf("DEBUG DeserializeZKProof: Parsing ZK proof (length: %d bytes, preview: %q)", len(data), string(preview))
	}

	var proofData map[string]interface{}
	if err := json.Unmarshal(data, &proofData); err != nil {
		// Log first 100 bytes for debugging
		preview := data
		if len(preview) > 100 {
			preview = preview[:100]
		}
		return nil, fmt.Errorf("failed to parse ZK proof JSON (first 100 bytes: %q): %w", string(preview), err)
	}

	proof := &zkproof.ZKProof{}

	// Deserialize cred_proof
	if credData, ok := proofData["cred_proof"].(map[string]interface{}); ok {
		credProof, err := deserializeProof(credData)
		if err != nil {
			return nil, fmt.Errorf("failed to deserialize cred_proof: %w", err)
		}
		proof.CredProof = *credProof
	} else {
		return nil, errors.New("missing cred_proof in ZK proof data")
	}

	// Deserialize deriv_proof
	if derivData, ok := proofData["deriv_proof"].(map[string]interface{}); ok {
		derivProof, err := deserializeProof(derivData)
		if err != nil {
			return nil, fmt.Errorf("failed to deserialize deriv_proof: %w", err)
		}
		proof.DerivProof = *derivProof
	} else {
		return nil, errors.New("missing deriv_proof in ZK proof data")
	}

	// Deserialize unique_proof
	if uniqueData, ok := proofData["unique_proof"].(map[string]interface{}); ok {
		uniqueProof, err := deserializeProof(uniqueData)
		if err != nil {
			return nil, fmt.Errorf("failed to deserialize unique_proof: %w", err)
		}
		proof.UniqueProof = *uniqueProof
	} else {
		return nil, errors.New("missing unique_proof in ZK proof data")
	}

	// Deserialize non_rev_proof (optional)
	if nonRevData, ok := proofData["non_rev_proof"].(map[string]interface{}); ok {
		nonRevProof, err := deserializeNonRevProof(nonRevData)
		if err != nil {
			return nil, fmt.Errorf("failed to deserialize non_rev_proof: %w", err)
		}
		proof.NonRevProof = nonRevProof
	}

	return proof, nil
}

// SerializeSessionAnnouncement serializes a session announcement
func SerializeSessionAnnouncement(ann *SessionAnnouncement) ([]byte, error) {
	if ann == nil {
		return nil, errors.New("announcement cannot be nil")
	}

	data := map[string]interface{}{
		"session_id":         ann.SessionID,
		"mpc_function":       ann.MPCFunction,
		"min_participants":   ann.MinParticipants,
		"max_participants":   ann.MaxParticipants,
		"deadline":           ann.Deadline,
		"cryptographic_mode": int(ann.CryptographicMode),
	}
	if len(ann.RequiredAttributes) > 0 {
		data["required_attributes"] = base64.StdEncoding.EncodeToString(ann.RequiredAttributes)
	}

	return json.Marshal(data)
}

// DeserializeSessionAnnouncement deserializes a session announcement
func DeserializeSessionAnnouncement(data []byte) (*SessionAnnouncement, error) {
	// First unmarshal into a map to handle []byte fields correctly
	var rawData map[string]interface{}
	if err := json.Unmarshal(data, &rawData); err != nil {
		return nil, err
	}

	ann := &SessionAnnouncement{}

	// Handle session_id (can be base64 string or array)
	if sessionIDVal, ok := rawData["session_id"]; ok {
		if sessionIDStr, ok := sessionIDVal.(string); ok {
			// Base64 encoded string - decode it
			decoded, err := base64.StdEncoding.DecodeString(sessionIDStr)
			if err != nil {
				// If base64 decode fails, treat as raw string
				ann.SessionID = []byte(sessionIDStr)
			} else {
				ann.SessionID = decoded
			}
		} else if sessionIDArr, ok := sessionIDVal.([]interface{}); ok {
			// Array of numbers
			ann.SessionID = make([]byte, len(sessionIDArr))
			for i, v := range sessionIDArr {
				if b, ok := v.(float64); ok {
					ann.SessionID[i] = byte(b)
				}
			}
		}
	}

	// Handle other fields
	if mpcFunc, ok := rawData["mpc_function"].(string); ok {
		ann.MPCFunction = mpcFunc
	}
	if minPart, ok := rawData["min_participants"].(float64); ok {
		ann.MinParticipants = int(minPart)
	}
	if maxPart, ok := rawData["max_participants"].(float64); ok {
		ann.MaxParticipants = int(maxPart)
	}
	if deadline, ok := rawData["deadline"].(float64); ok {
		ann.Deadline = int64(deadline)
	}

	// Handle cryptographic mode
	if modeVal, ok := rawData["cryptographic_mode"]; ok {
		if mode, ok := modeVal.(float64); ok {
			ann.CryptographicMode = CryptographicMode(int(mode))
		}
	}

	// Handle required attributes (optional)
	if attrsVal, ok := rawData["required_attributes"]; ok {
		attrs, err := deserializeVariableByteArrayFromJSON(attrsVal, "required_attributes")
		if err != nil {
			return nil, fmt.Errorf("failed to deserialize required_attributes: %w", err)
		}
		ann.RequiredAttributes = attrs
	}

	return ann, nil
}

// SerializeAdmissionResponse serializes an admission response
func SerializeAdmissionResponse(resp *AdmissionResponse) ([]byte, error) {
	if resp == nil {
		return nil, errors.New("response cannot be nil")
	}

	data := map[string]interface{}{
		"accepted":             resp.Accepted,
		"reason":               resp.Reason,
		"session_status":       resp.SessionStatus,
		"current_participants": resp.CurrentParticipants,
	}

	return json.Marshal(data)
}

// DeserializeAdmissionResponse deserializes an admission response
func DeserializeAdmissionResponse(data []byte) (*AdmissionResponse, error) {
	if len(data) == 0 {
		return nil, errors.New("response data is empty")
	}

	var raw map[string]interface{}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, err
	}

	resp := &AdmissionResponse{}

	if accepted, ok := raw["accepted"].(bool); ok {
		resp.Accepted = accepted
	}
	if reason, ok := raw["reason"].(string); ok {
		resp.Reason = reason
	}
	if status, ok := raw["session_status"].(float64); ok {
		resp.SessionStatus = int(status)
	} else if status, ok := raw["SessionStatus"].(float64); ok {
		resp.SessionStatus = int(status)
	}
	if count, ok := raw["current_participants"].(float64); ok {
		resp.CurrentParticipants = int(count)
	} else if count, ok := raw["CurrentParticipants"].(float64); ok {
		resp.CurrentParticipants = int(count)
	}

	return resp, nil
}

// SerializeResultQuery serializes a result query
func SerializeResultQuery(query *ResultQuery) ([]byte, error) {
	if query == nil {
		return nil, errors.New("result query cannot be nil")
	}

	data := map[string]interface{}{
		"session_id":         base64.StdEncoding.EncodeToString(query.SessionID),
		"pseudonym_bytes":    base64.StdEncoding.EncodeToString(query.PseudonymBytes[:]),
		"cryptographic_mode": int(query.CryptographicMode),
	}

	return json.Marshal(data)
}

// DeserializeResultQuery deserializes a result query
func DeserializeResultQuery(data []byte) (*ResultQuery, error) {
	if len(data) == 0 {
		return nil, errors.New("result query data is empty")
	}

	var queryData map[string]interface{}
	if err := json.Unmarshal(data, &queryData); err != nil {
		return nil, err
	}

	query := &ResultQuery{}

	if sessionVal, ok := queryData["session_id"]; ok {
		sessionID, err := deserializeVariableByteArrayFromJSON(sessionVal, "session_id")
		if err != nil {
			return nil, err
		}
		query.SessionID = sessionID
	}

	if pseudoVal, ok := queryData["pseudonym_bytes"]; ok {
		if err := deserializeFixedByteArrayFromJSON(pseudoVal, &query.PseudonymBytes, "pseudonym_bytes"); err != nil {
			return nil, err
		}
	}

	if modeVal, ok := queryData["cryptographic_mode"].(float64); ok {
		query.CryptographicMode = CryptographicMode(int(modeVal))
	}

	return query, nil
}

// ============================================================================
// HELPER FUNCTIONS
// ============================================================================

// deserializeProof deserializes a single proof (helper function)
func deserializeProof(data map[string]interface{}) (*zkproof.Proof, error) {
	proof := &zkproof.Proof{}

	if commitment1Val, ok := data["commitment1"]; ok {
		bytes, err := deserializeVariableByteArrayFromJSON(commitment1Val, "commitment1")
		if err != nil {
			return nil, err
		}
		if len(bytes) > 0 {
			commitment, err := classical.G1FromBytes(bytes)
			if err != nil {
				return nil, fmt.Errorf("failed to deserialize commitment1: %w", err)
			}
			proof.Commitment1 = commitment
		}
	}

	if commitmentKeyVal, ok := data["commitment_key"]; ok {
		bytes, err := deserializeVariableByteArrayFromJSON(commitmentKeyVal, "commitment_key")
		if err != nil {
			return nil, err
		}
		if len(bytes) > 0 {
			commitmentKey, err := classical.G1FromBytes(bytes)
			if err != nil {
				return nil, fmt.Errorf("failed to deserialize commitment_key: %w", err)
			}
			proof.CommitmentKey = commitmentKey
		}
	}

	if keyCommitmentVal, ok := data["key_commitment"]; ok {
		bytes, err := deserializeVariableByteArrayFromJSON(keyCommitmentVal, "key_commitment")
		if err != nil {
			return nil, err
		}
		if len(bytes) > 0 {
			keyCommitment, err := classical.G1FromBytes(bytes)
			if err != nil {
				return nil, fmt.Errorf("failed to deserialize key_commitment: %w", err)
			}
			proof.KeyCommitment = keyCommitment
		}
	}

	if commitmentGTVal, ok := data["commitment_gt"]; ok {
		bytes, err := deserializeVariableByteArrayFromJSON(commitmentGTVal, "commitment_gt")
		if err != nil {
			return nil, err
		}
		if len(bytes) > 0 {
			gt, err := classical.GTFromBytes(bytes)
			if err != nil {
				return nil, fmt.Errorf("failed to deserialize commitment_gt: %w", err)
			}
			proof.CommitmentGT = gt
		}
	}

	if response1Val, ok := data["response1"]; ok {
		bytes, err := deserializeVariableByteArrayFromJSON(response1Val, "response1")
		if err != nil {
			return nil, err
		}
		if len(bytes) >= 32 {
			response, err := classical.ScalarFromBytes(bytes[:32])
			if err != nil {
				return nil, fmt.Errorf("failed to deserialize response1: %w", err)
			}
			proof.Response1 = response
		}
	}

	if msgHashVal, ok := data["message_hash"]; ok {
		bytes, err := deserializeVariableByteArrayFromJSON(msgHashVal, "message_hash")
		if err != nil {
			return nil, err
		}
		if len(bytes) == 32 {
			copy(proof.MessageHash[:], bytes)
		}
	}

	if expVal, ok := data["credential_expiry"]; ok {
		switch v := expVal.(type) {
		case float64:
			proof.CredentialExpiry = int64(v)
		case int64:
			proof.CredentialExpiry = v
		}
	}
	if attrVal, ok := data["credential_attributes"]; ok {
		if s, ok := attrVal.(string); ok && s == "" {
			proof.CredentialAttributes = nil
		} else {
			bytes, err := deserializeVariableByteArrayFromJSON(attrVal, "credential_attributes")
			if err == nil {
				proof.CredentialAttributes = bytes
			}
		}
	}

	if sigData, ok := data["randomized_sig"].(map[string]interface{}); ok {
		sigProof := &zkproof.PSSignatureProof{}

		if sigma1Val, ok := sigData["sigma1"]; ok {
			bytes, err := deserializeVariableByteArrayFromJSON(sigma1Val, "sigma1")
			if err != nil {
				return nil, err
			}
			if len(bytes) > 0 {
				sigma1, err := classical.G1FromBytes(bytes)
				if err != nil {
					return nil, fmt.Errorf("failed to deserialize sigma1: %w", err)
				}
				sigProof.Sigma1 = sigma1
			}
		}

		if sigma2Val, ok := sigData["sigma2"]; ok {
			bytes, err := deserializeVariableByteArrayFromJSON(sigma2Val, "sigma2")
			if err != nil {
				return nil, err
			}
			if len(bytes) > 0 {
				sigma2, err := classical.G1FromBytes(bytes)
				if err != nil {
					return nil, fmt.Errorf("failed to deserialize sigma2: %w", err)
				}
				sigProof.Sigma2 = sigma2
			}
		}

		proof.RandomizedSig = sigProof
	}

	return proof, nil
}

// deserializeNonRevProof deserializes a non-revocation proof (helper function)
func deserializeNonRevProof(data map[string]interface{}) (*zkproof.NonRevProof, error) {
	proof := &zkproof.NonRevProof{}
	saltVal, ok := data["epoch_salt"]
	if !ok {
		return nil, errors.New("missing epoch_salt in non_rev_proof")
	}
	if err := deserializeFixedByteArray32FromJSON(saltVal, &proof.EpochSalt, "epoch_salt"); err != nil {
		return nil, err
	}
	rootVal, ok := data["merkle_root"]
	if !ok {
		return nil, errors.New("missing merkle_root in non_rev_proof")
	}
	if err := deserializeFixedByteArray32FromJSON(rootVal, &proof.MerkleRoot, "merkle_root"); err != nil {
		return nil, err
	}
	proofVal, ok := data["zk_proof"]
	if !ok {
		return nil, errors.New("missing zk_proof in non_rev_proof")
	}
	proofBytes, err := deserializeVariableByteArrayFromJSON(proofVal, "zk_proof")
	if err != nil {
		return nil, err
	}
	if len(proofBytes) == 0 {
		return nil, errors.New("empty zk_proof in non_rev_proof")
	}
	proof.ZKProof = proofBytes
	return proof, nil
}

// serializeNonRevProof serializes a non-revocation proof (helper function)
func serializeNonRevProof(proof *zkproof.NonRevProof) map[string]interface{} {
	if proof == nil {
		return nil
	}
	data := map[string]interface{}{
		"epoch_salt":  base64.StdEncoding.EncodeToString(proof.EpochSalt[:]),
		"merkle_root": base64.StdEncoding.EncodeToString(proof.MerkleRoot[:]),
	}
	if len(proof.ZKProof) > 0 {
		data["zk_proof"] = base64.StdEncoding.EncodeToString(proof.ZKProof)
	}
	return data
}

func deserializeMerkleProof(data map[string]interface{}) (*credential.MerkleProof, error) {
	proof := &credential.MerkleProof{}
	if indexVal, ok := data["index"].(float64); ok {
		proof.Index = uint32(indexVal)
	}
	if siblingsVal, ok := data["siblings"].([]interface{}); ok {
		siblings := make([][32]byte, 0, len(siblingsVal))
		for i, raw := range siblingsVal {
			var sibling [32]byte
			if err := deserializeFixedByteArray32FromJSON(raw, &sibling, fmt.Sprintf("siblings[%d]", i)); err != nil {
				return nil, err
			}
			siblings = append(siblings, sibling)
		}
		proof.Siblings = siblings
	}
	return proof, nil
}

func serializeMerkleProof(proof *credential.MerkleProof) map[string]interface{} {
	if proof == nil {
		return nil
	}
	siblings := make([]string, 0, len(proof.Siblings))
	for _, sibling := range proof.Siblings {
		siblings = append(siblings, base64.StdEncoding.EncodeToString(sibling[:]))
	}
	return map[string]interface{}{
		"index":    proof.Index,
		"siblings": siblings,
	}
}

// serializeProof serializes a single proof (helper function)
func serializeProof(proof *zkproof.Proof) map[string]interface{} {
	data := make(map[string]interface{})

	if proof.Commitment1 != nil {
		commitmentBytes, _ := classical.G1ToBytes(proof.Commitment1)
		data["commitment1"] = base64.StdEncoding.EncodeToString(commitmentBytes)
	}

	if proof.CommitmentKey != nil {
		commitmentKeyBytes, err := classical.G1ToBytes(proof.CommitmentKey)
		if err == nil {
			data["commitment_key"] = base64.StdEncoding.EncodeToString(commitmentKeyBytes)
		}
	}

	if proof.KeyCommitment != nil {
		keyCommitmentBytes, err := classical.G1ToBytes(proof.KeyCommitment)
		if err == nil {
			data["key_commitment"] = base64.StdEncoding.EncodeToString(keyCommitmentBytes)
		}
	}

	if proof.CommitmentGT != nil {
		gtBytes, err := classical.GTToBytes(proof.CommitmentGT)
		if err == nil {
			data["commitment_gt"] = base64.StdEncoding.EncodeToString(gtBytes)
		}
	}

	if proof.Response1 != nil {
		responseBytes := classical.ScalarToBytes(proof.Response1)
		data["response1"] = base64.StdEncoding.EncodeToString(responseBytes[:])
	}

	if proof.MessageHash != [32]byte{} {
		data["message_hash"] = base64.StdEncoding.EncodeToString(proof.MessageHash[:])
	}

	if proof.RandomizedSig != nil {
		data["credential_expiry"] = float64(proof.CredentialExpiry)
		if len(proof.CredentialAttributes) > 0 {
			data["credential_attributes"] = base64.StdEncoding.EncodeToString(proof.CredentialAttributes)
		} else {
			data["credential_attributes"] = ""
		}
		sigData := make(map[string]interface{})
		if proof.RandomizedSig.Sigma1 != nil {
			sigma1Bytes, _ := classical.G1ToBytes(proof.RandomizedSig.Sigma1)
			sigData["sigma1"] = base64.StdEncoding.EncodeToString(sigma1Bytes)
		}
		if proof.RandomizedSig.Sigma2 != nil {
			sigma2Bytes, _ := classical.G1ToBytes(proof.RandomizedSig.Sigma2)
			sigData["sigma2"] = base64.StdEncoding.EncodeToString(sigma2Bytes)
		}
		data["randomized_sig"] = sigData
	}

	return data
}

// Helper functions for byte array deserialization

// deserializeByteArrayFromJSON deserializes a byte array from JSON value
// Supports: base64 string, []interface{} (JSON array), []byte
// Returns the byte array and an error if deserialization fails
func deserializeByteArrayFromJSON(val interface{}, expectedLen int, fieldName string) ([]byte, error) {
	if val == nil {
		return nil, fmt.Errorf("%s is nil", fieldName)
	}

	switch v := val.(type) {
	case string:
		// Base64 string format (preferred)
		decoded, err := base64.StdEncoding.DecodeString(v)
		if err != nil {
			return nil, fmt.Errorf("%s: failed to decode base64: %w", fieldName, err)
		}
		if expectedLen > 0 && len(decoded) != expectedLen {
			return nil, fmt.Errorf("%s: decoded length mismatch: expected %d, got %d", fieldName, expectedLen, len(decoded))
		}
		return decoded, nil

	case []interface{}:
		// JSON array format (legacy support)
		if expectedLen > 0 && len(v) != expectedLen {
			return nil, fmt.Errorf("%s: array length mismatch: expected %d, got %d", fieldName, expectedLen, len(v))
		}
		result := make([]byte, len(v))
		for i, item := range v {
			var b byte
			switch n := item.(type) {
			case float64:
				if n < 0 || n > 255 {
					return nil, fmt.Errorf("%s[%d]: value %f out of byte range", fieldName, i, n)
				}
				b = byte(n)
			case int:
				if n < 0 || n > 255 {
					return nil, fmt.Errorf("%s[%d]: value %d out of byte range", fieldName, i, n)
				}
				b = byte(n)
			case int64:
				if n < 0 || n > 255 {
					return nil, fmt.Errorf("%s[%d]: value %d out of byte range", fieldName, i, n)
				}
				b = byte(n)
			default:
				return nil, fmt.Errorf("%s[%d]: unsupported type %T", fieldName, i, item)
			}
			result[i] = b
		}
		return result, nil

	case []byte:
		// Raw bytes format (unlikely in JSON, but handle it)
		if expectedLen > 0 && len(v) != expectedLen {
			return nil, fmt.Errorf("%s: []byte length mismatch: expected %d, got %d", fieldName, expectedLen, len(v))
		}
		return v, nil

	case bool:
		// Boolean values are invalid for byte arrays - this indicates a serialization error
		return nil, fmt.Errorf("%s: received boolean %v instead of byte array (likely serialization error)", fieldName, v)

	case float64:
		// Single number - invalid for byte arrays
		return nil, fmt.Errorf("%s: received number %f instead of byte array (expected base64 string or array)", fieldName, v)

	default:
		return nil, fmt.Errorf("%s: unsupported type %T (expected base64 string, array, or []byte)", fieldName, val)
	}
}

// deserializeFixedByteArrayFromJSON deserializes a fixed-size byte array from JSON
// Returns true if successful, false otherwise
func deserializeFixedByteArrayFromJSON(val interface{}, dest *[48]byte, fieldName string) error {
	bytes, err := deserializeByteArrayFromJSON(val, 48, fieldName)
	if err != nil {
		return err
	}
	copy(dest[:], bytes)
	return nil
}

// deserializeFixedByteArray32FromJSON deserializes a 32-byte array from JSON
func deserializeFixedByteArray32FromJSON(val interface{}, dest *[32]byte, fieldName string) error {
	bytes, err := deserializeByteArrayFromJSON(val, 32, fieldName)
	if err != nil {
		return err
	}
	copy(dest[:], bytes)
	return nil
}

// deserializeVariableByteArrayFromJSON deserializes a variable-length byte array from JSON
// Returns the byte array or nil if field is missing
func deserializeVariableByteArrayFromJSON(val interface{}, fieldName string) ([]byte, error) {
	if val == nil {
		return nil, nil
	}
	return deserializeByteArrayFromJSON(val, 0, fieldName)
}
