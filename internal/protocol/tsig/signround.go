package tsig

import (
	"crypto/rand"
	"fmt"
	"math/big"

	"github.com/cloudflare/circl/group"

	"tsig/internal/crypto/classical"
)

// SetupGroup issues n credentials, runs the one-time dealer setup, and returns the honest parties.
func SetupGroup(n, t int, attr []byte, epoch string) (PublicParams, *classical.PSKeyPair2, *GroupKey, []*Signer, []IssuanceView, error) {
	pp, issuer, err := Setup(attr, epoch)
	if err != nil {
		return PublicParams{}, nil, nil, nil, nil, err
	}
	gk, shares, err := KeyDistribute(n, t)
	if err != nil {
		return PublicParams{}, nil, nil, nil, nil, err
	}
	signers := make([]*Signer, n)
	views := make([]IssuanceView, n)
	for i := 0; i < n; i++ {
		cred, view, err := Issue(pp, issuer)
		if err != nil {
			return PublicParams{}, nil, nil, nil, nil, err
		}
		signers[i] = NewSigner(cred, shares[i])
		signers[i].groupPK = gk.PublicKey
		views[i] = view
	}
	return pp, issuer, gk, signers, views, nil
}

type move2Post struct {
	from string
	to   string
	ct   []byte
}

func shuffleMove1(msgs []Move1) error {
	for i := len(msgs) - 1; i > 0; i-- {
		jBig, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		if err != nil {
			return err
		}
		j := int(jBig.Int64())
		msgs[i], msgs[j] = msgs[j], msgs[i]
	}
	return nil
}

func shuffleMove2(posts []move2Post) error {
	for i := len(posts) - 1; i > 0; i-- {
		jBig, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		if err != nil {
			return err
		}
		j := int(jBig.Int64())
		posts[i], posts[j] = posts[j], posts[i]
	}
	return nil
}

func broadcastRoster(roster []Move1, n int) ([][]byte, error) {
	enc, err := encodeRoster(roster)
	if err != nil {
		return nil, err
	}
	out := make([][]byte, n)
	for i := 0; i < n; i++ {
		out[i] = append([]byte(nil), enc...)
	}
	return out, nil
}

func broadcastBag(bag []move2Post, n int) [][]move2Post {
	out := make([][]move2Post, n)
	for i := 0; i < n; i++ {
		out[i] = append([]move2Post(nil), bag...)
	}
	return out
}

// SignRound runs one honest loopback round for the quorum Q (0-based signer indices).
// The coordinator path uses shuffled posts and public roster/bag delivery.
// The local shuffle is bookkeeping for loopback delivery. It is not a realization of F_abc.
func SignRound(pp PublicParams, pk *classical.PSKeyPair2Public, gk *GroupKey, signers []*Signer, Q []int, roundID, msg []byte) (*Signature, error) {
	if gk == nil || pk == nil {
		return nil, fmt.Errorf("nil group or issuer key")
	}
	t := gk.T
	n := len(signers)
	if len(Q) != t {
		return nil, fmt.Errorf("quorum size %d, want %d", len(Q), t)
	}

	inQ := make([]bool, n)
	statesByDevice := make([]*roundState, n)
	posts := make([]Move1, 0, t)
	for _, idx := range Q {
		if idx < 0 || idx >= n {
			return nil, fmt.Errorf("signer index %d out of range", idx)
		}
		if inQ[idx] {
			return nil, fmt.Errorf("duplicate signer index %d", idx)
		}
		inQ[idx] = true
		st, err := generateMove1(signers[idx], pk, roundID, msg)
		if err != nil {
			return nil, fmt.Errorf("Move 1 signer %d: %w", idx, err)
		}
		statesByDevice[idx] = st
		posts = append(posts, st.move1)
	}
	if err := shuffleMove1(posts); err != nil {
		return nil, err
	}

	accepted := make([]Move1, 0, t)
	for _, m := range posts {
		if AdmVerify(pp, pk, roundID, m) {
			accepted = append(accepted, m)
		}
	}
	if len(accepted) != t {
		return nil, fmt.Errorf("coordinator collected %d valid Move 1 messages, want %d", len(accepted), t)
	}
	roster, err := sortRoster(accepted)
	if err != nil {
		return nil, err
	}
	if _, err := broadcastRoster(roster, n); err != nil {
		return nil, err
	}

	stateByPid := map[string]*roundState{}
	signerByPid := map[string]*Signer{}
	for i, st := range statesByDevice {
		if st == nil {
			continue
		}
		kb, err := encodeG1(st.pid)
		if err != nil {
			return nil, err
		}
		stateByPid[string(kb)] = st
		signerByPid[string(kb)] = signers[i]
	}

	bag := make([]move2Post, 0, t*(t-1))
	for _, m := range roster {
		kb, err := encodeG1(m.Pid)
		if err != nil {
			return nil, err
		}
		st, ok := stateByPid[string(kb)]
		if !ok {
			return nil, fmt.Errorf("roster pseudonym has no participating signer")
		}
		cts, err := move2Encrypt(pp, pk, t, roundID, msg, st, roster)
		if err != nil {
			return nil, fmt.Errorf("Move 2: %w", err)
		}
		for peerKey, ct := range cts {
			bag = append(bag, move2Post{from: string(kb), to: peerKey, ct: ct})
		}
	}
	if err := shuffleMove2(bag); err != nil {
		return nil, err
	}
	published := broadcastBag(bag, n)

	partials := make([]group.Scalar, len(roster))
	for i, m := range roster {
		kb, err := encodeG1(m.Pid)
		if err != nil {
			return nil, err
		}
		incoming := map[string][]byte{}
		for _, post := range published[0] {
			if post.to != string(kb) {
				continue
			}
			if _, exists := incoming[post.from]; exists {
				return nil, fmt.Errorf("duplicate Move 2 tuple")
			}
			incoming[post.from] = post.ct
		}
		zi, err := move3Partial(signerByPid[string(kb)], stateByPid[string(kb)], roster, incoming, gk.N)
		if err != nil {
			return nil, fmt.Errorf("Move 3: %w", err)
		}
		partials[i] = zi
	}
	sig, err := aggregate(gk, roster, partials, msg)
	if err != nil {
		return nil, err
	}
	if !Verify(gk, msg, sig) {
		return nil, fmt.Errorf("output failed Verify")
	}
	return sig, nil
}
