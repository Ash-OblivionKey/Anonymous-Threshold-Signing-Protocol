package frost

import (
	"fmt"
	"io"

	"github.com/cloudflare/circl/group"
)

// Commit executes Round 1 of FROST for participant participantIndex.
// It generates an ephemeral nonce pair and the corresponding public commitments
// (RFC 9591 §5.1).
//
// The returned Nonce MUST be stored securely and passed unchanged to Sign.
// Each Nonce MUST be used for exactly one signing operation — reuse breaks
// the scheme's security (see RFC 9591 §7.3).
func Commit(participantIndex uint16, keyShare *KeyShare, rand io.Reader) (*Nonce, *NonceCommitment, error) {
	if keyShare == nil {
		return nil, nil, fmt.Errorf("frost: key share cannot be nil")
	}

	hidingNonce, err := generateNonce(keyShare.Secret, rand)
	if err != nil {
		return nil, nil, fmt.Errorf("frost: generate hiding nonce: %w", err)
	}
	bindingNonce, err := generateNonce(keyShare.Secret, rand)
	if err != nil {
		return nil, nil, fmt.Errorf("frost: generate binding nonce: %w", err)
	}

	// D_i = d_i·G,  E_i = e_i·G
	hidingCommitment := g.NewElement().MulGen(hidingNonce)
	bindingCommitment := g.NewElement().MulGen(bindingNonce)

	nonce := &Nonce{
		Hiding:  hidingNonce,
		Binding: bindingNonce,
	}
	commitment := &NonceCommitment{
		Index:   participantIndex,
		Hiding:  hidingCommitment,
		Binding: bindingCommitment,
	}
	return nonce, commitment, nil
}

// generateNonce samples an ephemeral scalar per RFC 9591 §4.1:
//
//	nonce = H3(random_bytes || SerializeScalar(secret))
//
// Binding the secret into the nonce provides defense-in-depth against
// bad randomness without sacrificing forward secrecy when randomness is good.
//
// The byte slices that hold sensitive material (randomBytes, secretBytes,
// input) are explicitly zeroed before the function returns.  This is the
// maximum guarantee achievable in Go: the GC may have copied the backing
// arrays at any point, so memory safety depends on the OS/runtime not
// swapping process memory.  The returned scalar (a circl interface value)
// cannot be zeroed via the public API; the caller is responsible for
// replacing it with a fresh zero scalar after use (see round2.go).
func generateNonce(secret group.Scalar, rand io.Reader) (group.Scalar, error) {
	randomBytes := make([]byte, 32)
	if _, err := rand.Read(randomBytes); err != nil {
		return nil, fmt.Errorf("frost: read random bytes: %w", err)
	}
	defer zeroBytes(randomBytes)

	secretBytes, err := secret.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("frost: serialize secret: %w", err)
	}
	defer zeroBytes(secretBytes)

	input := make([]byte, len(randomBytes)+len(secretBytes))
	copy(input, randomBytes)
	copy(input[len(randomBytes):], secretBytes)
	defer zeroBytes(input)

	return h3(input), nil
}

// zeroBytes overwrites b with zeros to reduce the window during which
// sensitive material is readable in process memory.
func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
