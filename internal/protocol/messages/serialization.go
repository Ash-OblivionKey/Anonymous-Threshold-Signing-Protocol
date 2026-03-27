package messages

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"

	"tsig/internal/crypto/classical"
	"tsig/internal/identity/credential"
	"tsig/internal/identity/zkproof"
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
	// Use base64 encoding for binary fields to prevent UTF-8 corruption
	data := map[string]interface{}{
		"type":       int(msg.Type),
		"session_id": base64.StdEncoding.EncodeToString(msg.SessionID),
		"payload":    base64.StdEncoding.EncodeToString(msg.Payload),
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
		decoded, err := base64.StdEncoding.DecodeString(sessionIDStr)
		if err != nil {
			// Fallback: treat as raw string for backward compatibility
			msg.SessionID = []byte(sessionIDStr)
		} else {
			msg.SessionID = decoded
		}
	} else if sessionIDVal, ok := msgData["session_id"].([]interface{}); ok {
		// Legacy array format
		msg.SessionID = make([]byte, len(sessionIDVal))
		for i, v := range sessionIDVal {
			if b, ok := v.(float64); ok {
				msg.SessionID[i] = byte(b)
			}
		}
	}

	if payloadStr, ok := msgData["payload"].(string); ok {
		decoded, err := base64.StdEncoding.DecodeString(payloadStr)
		if err != nil {
			// Fallback: treat as raw string for backward compatibility
			msg.Payload = []byte(payloadStr)
		} else {
			msg.Payload = decoded
		}
	} else if payloadVal, ok := msgData["payload"].([]interface{}); ok {
		// Legacy array format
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
		if os.Getenv("TSIG_DEBUG_SERIALIZATION") == "1" {
			log.Printf("DEBUG DeserializeZKProof: Invalid JSON data (length: %d, first 100 bytes: %q)", len(data), string(preview))
		}
		return nil, fmt.Errorf("ZK proof data is not valid JSON (first 100 bytes: %q)", string(preview))
	}

	// Debug logging: log data length and preview (only if debug logging enabled)
	if len(data) > 0 && os.Getenv("TSIG_DEBUG_SERIALIZATION") == "1" {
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
		"session_id":      base64.StdEncoding.EncodeToString(query.SessionID),
		"pseudonym_bytes": base64.StdEncoding.EncodeToString(query.PseudonymBytes[:]),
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

	return query, nil
}

// SerializeKeyShareResponse serializes a KeyShareResponse to JSON (byte fields base64).
func SerializeKeyShareResponse(r *KeyShareResponse) ([]byte, error) {
	if r == nil {
		return nil, errors.New("key share response cannot be nil")
	}
	vss := make([]string, len(r.VSSCommitments))
	for i, c := range r.VSSCommitments {
		vss[i] = base64.StdEncoding.EncodeToString(c)
	}
	data := map[string]interface{}{
		"session_id":        base64.StdEncoding.EncodeToString(r.SessionID),
		"index":             r.Index,
		"secret_share":      base64.StdEncoding.EncodeToString(r.SecretShare),
		"group_public_key":  base64.StdEncoding.EncodeToString(r.GroupPublicKey),
		"vss_commitments":   vss,
		"message_to_sign":   base64.StdEncoding.EncodeToString(r.MessageToSign),
		"signing_group_id":  base64.StdEncoding.EncodeToString(r.SigningGroupID),
	}
	return json.Marshal(data)
}

// DeserializeKeyShareResponse deserializes JSON produced by SerializeKeyShareResponse.
func DeserializeKeyShareResponse(data []byte) (*KeyShareResponse, error) {
	if len(data) == 0 {
		return nil, errors.New("key share response data is empty")
	}
	var raw map[string]interface{}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	out := &KeyShareResponse{}
	if v, ok := raw["session_id"]; ok {
		b, err := deserializeVariableByteArrayFromJSON(v, "session_id")
		if err != nil {
			return nil, err
		}
		out.SessionID = b
	}
	if err := jsonUint16(raw["index"], &out.Index); err != nil {
		return nil, err
	}
	if v, ok := raw["secret_share"]; ok {
		b, err := deserializeVariableByteArrayFromJSON(v, "secret_share")
		if err != nil {
			return nil, err
		}
		out.SecretShare = b
	}
	if v, ok := raw["group_public_key"]; ok {
		b, err := deserializeVariableByteArrayFromJSON(v, "group_public_key")
		if err != nil {
			return nil, err
		}
		out.GroupPublicKey = b
	}
	if v, ok := raw["vss_commitments"]; ok {
		arr, ok := v.([]interface{})
		if !ok {
			return nil, fmt.Errorf("vss_commitments: expected array")
		}
		out.VSSCommitments = make([][]byte, len(arr))
		for i, el := range arr {
			b, err := deserializeVariableByteArrayFromJSON(el, "vss_commitments[]")
			if err != nil {
				return nil, err
			}
			out.VSSCommitments[i] = b
		}
	}
	if v, ok := raw["message_to_sign"]; ok {
		b, err := deserializeVariableByteArrayFromJSON(v, "message_to_sign")
		if err != nil {
			return nil, err
		}
		out.MessageToSign = b
	}
	if v, ok := raw["signing_group_id"]; ok {
		b, err := deserializeVariableByteArrayFromJSON(v, "signing_group_id")
		if err != nil {
			return nil, err
		}
		out.SigningGroupID = b
	}
	return out, nil
}

// SerializeFROSTRound1Start serializes a FROSTRound1Start to JSON.
func SerializeFROSTRound1Start(r *FROSTRound1Start) ([]byte, error) {
	if r == nil {
		return nil, errors.New("FROST round1 start cannot be nil")
	}
	data := map[string]interface{}{
		"session_id":      base64.StdEncoding.EncodeToString(r.SessionID),
		"message_to_sign": base64.StdEncoding.EncodeToString(r.MessageToSign),
	}
	return json.Marshal(data)
}

// DeserializeFROSTRound1Start deserializes JSON produced by SerializeFROSTRound1Start.
func DeserializeFROSTRound1Start(data []byte) (*FROSTRound1Start, error) {
	if len(data) == 0 {
		return nil, errors.New("FROST round1 start data is empty")
	}
	var raw map[string]interface{}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	out := &FROSTRound1Start{}
	if v, ok := raw["session_id"]; ok {
		b, err := deserializeVariableByteArrayFromJSON(v, "session_id")
		if err != nil {
			return nil, err
		}
		out.SessionID = b
	}
	if v, ok := raw["message_to_sign"]; ok {
		b, err := deserializeVariableByteArrayFromJSON(v, "message_to_sign")
		if err != nil {
			return nil, err
		}
		out.MessageToSign = b
	}
	return out, nil
}

// SerializeFROSTCommitment serializes a FROSTCommitment to JSON.
func SerializeFROSTCommitment(c *FROSTCommitment) ([]byte, error) {
	if c == nil {
		return nil, errors.New("FROST commitment cannot be nil")
	}
	data := map[string]interface{}{
		"session_id": base64.StdEncoding.EncodeToString(c.SessionID),
		"index":      c.Index,
		"hiding":     base64.StdEncoding.EncodeToString(c.Hiding),
		"binding":    base64.StdEncoding.EncodeToString(c.Binding),
	}
	return json.Marshal(data)
}

// DeserializeFROSTCommitment deserializes JSON produced by SerializeFROSTCommitment.
func DeserializeFROSTCommitment(data []byte) (*FROSTCommitment, error) {
	if len(data) == 0 {
		return nil, errors.New("FROST commitment data is empty")
	}
	var raw map[string]interface{}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	out := &FROSTCommitment{}
	if v, ok := raw["session_id"]; ok {
		b, err := deserializeVariableByteArrayFromJSON(v, "session_id")
		if err != nil {
			return nil, err
		}
		out.SessionID = b
	}
	if err := jsonUint16(raw["index"], &out.Index); err != nil {
		return nil, err
	}
	if v, ok := raw["hiding"]; ok {
		b, err := deserializeVariableByteArrayFromJSON(v, "hiding")
		if err != nil {
			return nil, err
		}
		out.Hiding = b
	}
	if v, ok := raw["binding"]; ok {
		b, err := deserializeVariableByteArrayFromJSON(v, "binding")
		if err != nil {
			return nil, err
		}
		out.Binding = b
	}
	return out, nil
}

// SerializeFROSTCommitmentList serializes a FROSTCommitmentList to JSON.
func SerializeFROSTCommitmentList(l *FROSTCommitmentList) ([]byte, error) {
	if l == nil {
		return nil, errors.New("FROST commitment list cannot be nil")
	}
	entries := make([]map[string]interface{}, len(l.Commitments))
	for i := range l.Commitments {
		c := &l.Commitments[i]
		entries[i] = map[string]interface{}{
			"session_id": base64.StdEncoding.EncodeToString(c.SessionID),
			"index":      c.Index,
			"hiding":     base64.StdEncoding.EncodeToString(c.Hiding),
			"binding":    base64.StdEncoding.EncodeToString(c.Binding),
		}
	}
	data := map[string]interface{}{
		"session_id":    base64.StdEncoding.EncodeToString(l.SessionID),
		"commitments": entries,
	}
	return json.Marshal(data)
}

// DeserializeFROSTCommitmentList deserializes JSON produced by SerializeFROSTCommitmentList.
func DeserializeFROSTCommitmentList(data []byte) (*FROSTCommitmentList, error) {
	if len(data) == 0 {
		return nil, errors.New("FROST commitment list data is empty")
	}
	var raw map[string]interface{}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	out := &FROSTCommitmentList{}
	if v, ok := raw["session_id"]; ok {
		b, err := deserializeVariableByteArrayFromJSON(v, "session_id")
		if err != nil {
			return nil, err
		}
		out.SessionID = b
	}
	if v, ok := raw["commitments"]; ok {
		arr, ok := v.([]interface{})
		if !ok {
			return nil, fmt.Errorf("commitments: expected array")
		}
		out.Commitments = make([]FROSTCommitment, len(arr))
		for i, el := range arr {
			m, ok := el.(map[string]interface{})
			if !ok {
				return nil, fmt.Errorf("commitments[%d]: expected object", i)
			}
			if sid, ok := m["session_id"]; ok {
				b, err := deserializeVariableByteArrayFromJSON(sid, "session_id")
				if err != nil {
					return nil, err
				}
				out.Commitments[i].SessionID = b
			}
			if err := jsonUint16(m["index"], &out.Commitments[i].Index); err != nil {
				return nil, err
			}
			if h, ok := m["hiding"]; ok {
				b, err := deserializeVariableByteArrayFromJSON(h, "hiding")
				if err != nil {
					return nil, err
				}
				out.Commitments[i].Hiding = b
			}
			if bnd, ok := m["binding"]; ok {
				b, err := deserializeVariableByteArrayFromJSON(bnd, "binding")
				if err != nil {
					return nil, err
				}
				out.Commitments[i].Binding = b
			}
		}
	}
	return out, nil
}

// SerializeFROSTPartialSig serializes a FROSTPartialSig to JSON.
func SerializeFROSTPartialSig(s *FROSTPartialSig) ([]byte, error) {
	if s == nil {
		return nil, errors.New("FROST partial signature cannot be nil")
	}
	data := map[string]interface{}{
		"session_id": base64.StdEncoding.EncodeToString(s.SessionID),
		"index":      s.Index,
		"z_i":        base64.StdEncoding.EncodeToString(s.ZI),
	}
	return json.Marshal(data)
}

// DeserializeFROSTPartialSig deserializes JSON produced by SerializeFROSTPartialSig.
func DeserializeFROSTPartialSig(data []byte) (*FROSTPartialSig, error) {
	if len(data) == 0 {
		return nil, errors.New("FROST partial signature data is empty")
	}
	var raw map[string]interface{}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	out := &FROSTPartialSig{}
	if v, ok := raw["session_id"]; ok {
		b, err := deserializeVariableByteArrayFromJSON(v, "session_id")
		if err != nil {
			return nil, err
		}
		out.SessionID = b
	}
	if err := jsonUint16(raw["index"], &out.Index); err != nil {
		return nil, err
	}
	if v, ok := raw["z_i"]; ok {
		b, err := deserializeVariableByteArrayFromJSON(v, "z_i")
		if err != nil {
			return nil, err
		}
		out.ZI = b
	}
	return out, nil
}

// jsonUint16 decodes a JSON number or integer into a uint16 field.
func jsonUint16(v interface{}, out *uint16) error {
	if v == nil {
		return errors.New("missing uint16 field")
	}
	switch x := v.(type) {
	case float64:
		if x < 0 || x > 65535 || x != float64(uint16(x)) {
			return fmt.Errorf("uint16 out of range: %v", x)
		}
		*out = uint16(x)
		return nil
	case json.Number:
		n, err := x.Int64()
		if err != nil {
			return err
		}
		if n < 0 || n > 65535 {
			return fmt.Errorf("uint16 out of range: %d", n)
		}
		*out = uint16(n)
		return nil
	default:
		return fmt.Errorf("uint16: unsupported JSON type %T", v)
	}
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
		commitmentBytes, err := classical.G1ToBytes(proof.Commitment1)
		if err == nil {
			data["commitment1"] = base64.StdEncoding.EncodeToString(commitmentBytes)
		}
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
		responseBytes, err := classical.ScalarToBytes(proof.Response1)
		if err == nil {
			data["response1"] = base64.StdEncoding.EncodeToString(responseBytes[:])
		}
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
			sigma1Bytes, err := classical.G1ToBytes(proof.RandomizedSig.Sigma1)
			if err == nil {
				sigData["sigma1"] = base64.StdEncoding.EncodeToString(sigma1Bytes)
			}
		}
		if proof.RandomizedSig.Sigma2 != nil {
			sigma2Bytes, err := classical.G1ToBytes(proof.RandomizedSig.Sigma2)
			if err == nil {
				sigData["sigma2"] = base64.StdEncoding.EncodeToString(sigma2Bytes)
			}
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
