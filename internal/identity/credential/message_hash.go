package credential

import (
	"encoding/binary"
	"errors"
)

// PolicyAttrsPrefixLen is the byte length of the policy prefix prepended to
// application attributes by EncodePolicyAttrs.
// Layout: KeyShareIndex (4 B, big-endian) | SigningGroupID (32 B)
const PolicyAttrsPrefixLen = 36

// EncodePolicyAttrs encodes KeyShareIndex and SigningGroupID as a 36-byte
// prefix prepended to appAttrs. The result is stored in Credential.Attributes
// and is what BuildCredentialMessageInput hashes into m.
//
// Layout: KeyShareIndex (4 B, big-endian) | SigningGroupID (32 B) | appAttrs (variable)
func EncodePolicyAttrs(keyShareIndex uint32, signingGroupID [32]byte, appAttrs []byte) []byte {
	out := make([]byte, PolicyAttrsPrefixLen+len(appAttrs))
	binary.BigEndian.PutUint32(out[:4], keyShareIndex)
	copy(out[4:36], signingGroupID[:])
	copy(out[36:], appAttrs)
	return out
}

// DecodePolicyAttrs decodes the policy prefix from an encoded attrs blob.
// Returns ok=false if attrs is shorter than PolicyAttrsPrefixLen.
func DecodePolicyAttrs(attrs []byte) (keyShareIndex uint32, signingGroupID [32]byte, appAttrs []byte, ok bool) {
	if len(attrs) < PolicyAttrsPrefixLen {
		return 0, [32]byte{}, attrs, false
	}
	keyShareIndex = binary.BigEndian.Uint32(attrs[:4])
	copy(signingGroupID[:], attrs[4:36])
	appAttrs = attrs[36:]
	return keyShareIndex, signingGroupID, appAttrs, true
}

// BuildCredentialMessageInput builds the canonical message input that binds
// key commitment, expiry, and attributes into the credential signature.
// When using policy binding, pass the full encoded Attributes blob (from
// EncodePolicyAttrs) as the attributes argument so the policy prefix is
// included in m.
//
// Legacy note: this function is for the pre-Path-B construction where
// m = HashToScalar(K || expiry || attrs, DST_TSIG_CRED). Path B uses
// BuildAttributeMessageInput for m2.
func BuildCredentialMessageInput(keyCommitment []byte, attributes []byte, expiryTime int64) ([]byte, error) {
	if len(keyCommitment) == 0 {
		return nil, errors.New("key commitment bytes cannot be empty")
	}
	if expiryTime < 0 {
		return nil, errors.New("expiry time must be non-negative")
	}

	message := make([]byte, 0, len(keyCommitment)+8+4+len(attributes))
	message = append(message, keyCommitment...)

	var expiryBytes [8]byte
	binary.BigEndian.PutUint64(expiryBytes[:], uint64(expiryTime))
	message = append(message, expiryBytes[:]...)

	var attrLenBytes [4]byte
	binary.BigEndian.PutUint32(attrLenBytes[:], uint32(len(attributes)))
	message = append(message, attrLenBytes[:]...)

	message = append(message, attributes...)
	return message, nil
}

// BuildAttributeMessageInput builds the canonical input for the Path B
// disclosed attribute scalar m2:
// m2 = HashToScalar(expiry || len(attrs) || attrs, DST_ATTR).
//
// Layout: expiry_u64_be (8 B) | attrs_len_u32_be (4 B) | attrs (variable)
func BuildAttributeMessageInput(expiryTime int64, attributes []byte) ([]byte, error) {
	if expiryTime < 0 {
		return nil, errors.New("expiry time must be non-negative")
	}

	message := make([]byte, 0, 8+4+len(attributes))
	var expiryBytes [8]byte
	binary.BigEndian.PutUint64(expiryBytes[:], uint64(expiryTime))
	message = append(message, expiryBytes[:]...)

	var attrLenBytes [4]byte
	binary.BigEndian.PutUint32(attrLenBytes[:], uint32(len(attributes)))
	message = append(message, attrLenBytes[:]...)

	message = append(message, attributes...)
	return message, nil
}
