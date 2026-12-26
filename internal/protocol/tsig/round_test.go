package tsig

import (
	"testing"

	"github.com/cloudflare/circl/group"
)

func TestDealerHonest(t *testing.T) {
	gk, shares, err := KeyDistribute(5, 3)
	if err != nil {
		t.Fatal(err)
	}
	if gk.PublicKey.IsIdentity() {
		t.Fatal("dealer group key is the identity")
	}
	if len(shares) != 5 || len(gk.VSS) != 3 {
		t.Fatalf("dealer output sizes shares=%d vss=%d", len(shares), len(gk.VSS))
	}
	seen := map[uint32]struct{}{}
	for _, sh := range shares {
		if sh.Index < 1 || sh.Index > 5 {
			t.Fatalf("index %d out of range", sh.Index)
		}
		if _, dup := seen[sh.Index]; dup {
			t.Fatalf("duplicate index %d", sh.Index)
		}
		seen[sh.Index] = struct{}{}
		if err := checkFeldmanShare(sh.Index, sh.Secret, gk.VSS); err != nil {
			t.Fatal(err)
		}
	}
}

func TestDealerRejectsBadShare(t *testing.T) {
	_, _, err := dealerKeyDistribute(5, 3, &dealerFault{device: 2})
	if err == nil {
		t.Fatal("dealer accepted a corrupted share")
	}
}

func TestDealerRejectsWrongShare(t *testing.T) {
	one := ristretto.NewScalar().SetUint64(1)
	three := ristretto.NewScalar().SetUint64(3)
	vec := []group.Element{
		ristretto.NewElement().MulGen(one),
		ristretto.NewElement().MulGen(one),
	}
	if err := checkFeldmanShare(1, three, vec); err == nil {
		t.Fatal("accepted a share that does not match VSS")
	}
}

func TestReferenceRounds(t *testing.T) {
	attr := []byte("tsig-eval")
	epoch := "2026-12"

	pp, issuer, gk, signers, _, err := SetupGroup(5, 3, attr, epoch)
	if err != nil {
		t.Fatalf("SetupGroup t=3 n=5: %v", err)
	}
	sig, err := SignRound(pp, issuer.Public(), gk, signers, []int{0, 2, 4}, []byte("round-t3"), []byte("msg-t3"))
	if err != nil {
		t.Fatalf("SignRound t=3: %v", err)
	}
	if !Verify(gk, []byte("msg-t3"), sig) {
		t.Fatal("Verify failed at t=3")
	}

	pp, issuer, gk, signers, _, err = SetupGroup(5, 5, attr, epoch)
	if err != nil {
		t.Fatalf("SetupGroup t=n=5: %v", err)
	}
	sig, err = SignRound(pp, issuer.Public(), gk, signers, []int{0, 1, 2, 3, 4}, []byte("round-tn"), []byte("msg-tn"))
	if err != nil {
		t.Fatalf("SignRound t=n=5: %v", err)
	}
	if !Verify(gk, []byte("msg-tn"), sig) {
		t.Fatal("Verify failed at t=n=5")
	}
}

func TestMove2RejectsBadRosterBundle(t *testing.T) {
	pp, issuer, gk, signers, _, err := SetupGroup(5, 3, []byte("tsig-eval"), "2026-12")
	if err != nil {
		t.Fatal(err)
	}
	roundID := []byte("move2-roster")
	msg := []byte("msg")
	states := make([]*roundState, 3)
	move1s := make([]Move1, 3)
	for i := 0; i < 3; i++ {
		st, err := generateMove1(signers[i], issuer.Public(), roundID, msg)
		if err != nil {
			t.Fatal(err)
		}
		states[i] = st
		move1s[i] = st.move1
	}
	roster, err := sortRoster(move1s)
	if err != nil {
		t.Fatal(err)
	}
	bad := append([]Move1(nil), roster...)
	bad[0].Cmt = make([]byte, len(roster[0].Cmt))
	if _, err := move2Encrypt(pp, issuer.Public(), gk.T, roundID, msg, states[0], bad); err == nil {
		t.Fatal("Move 2 accepted a roster bundle that fails AdmVerify")
	}
	if !states[0].move2 {
		t.Fatal("failed Move 2 left the round state reusable")
	}
}

func TestMove1Length(t *testing.T) {
	pp, issuer, gk, signers, _, err := SetupGroup(5, 3, []byte("tsig-eval"), "2026-12")
	if err != nil {
		t.Fatal(err)
	}
	st, err := generateMove1(signers[0], issuer.Public(), []byte("len-round"), []byte("msg"))
	if err != nil {
		t.Fatal(err)
	}
	enc, err := encodeMove1(st.move1)
	if err != nil {
		t.Fatal(err)
	}
	if len(enc) != 336 {
		t.Fatalf("Move 1 length %d, want 336", len(enc))
	}
	if ctLen != 52 {
		t.Fatalf("ciphertext length constant %d, want 52", ctLen)
	}
	if _, err := decodeMove1(enc); err != nil {
		t.Fatal(err)
	}
	_ = gk
	_ = pp
}
