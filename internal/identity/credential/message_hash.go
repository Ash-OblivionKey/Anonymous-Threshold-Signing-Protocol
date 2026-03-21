package credential

import (
	"encoding/binary"
	"errors"
)

// BuildCredentialMessageInput builds the canonical message input that binds
// key commitment, expiry, and attributes into the credential signature.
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
