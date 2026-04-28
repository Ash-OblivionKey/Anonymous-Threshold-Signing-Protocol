package coordinator

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"sort"

	"tsig/internal/crypto/classical"
	"tsig/internal/identity/credential"
	"tsig/internal/identity/pseudonym"
	"tsig/internal/identity/zkproof"
	"tsig/internal/protocol/frost"
	"tsig/internal/protocol/messages"
)

// NewProtocolFlow creates a new protocol flow instance.
func NewProtocolFlow(issuerKeyPair interface{}) *ProtocolFlow {
	return &ProtocolFlow{
		IssuerKeyPair: issuerKeyPair,
	}
}

// InitializeSession initializes a new signing session.
func (pf *ProtocolFlow) InitializeSession(
	sessionID []byte,
	minParticipants, maxParticipants int,
	mpcFunction string,
) error {
	return pf.InitializeSessionWithDeadline(sessionID, minParticipants, maxParticipants, mpcFunction, 0)
}

// InitializeSessionWithDeadline initializes a new session with a deadline.
// Returns an error if a previous session is still active (not yet completed or
// cancelled), to prevent accidental overwrite of an in-progress session.
func (pf *ProtocolFlow) InitializeSessionWithDeadline(
	sessionID []byte,
	minParticipants, maxParticipants int,
	mpcFunction string,
	deadline int64,
) error {
	if pf.Coordinator != nil {
		pf.Coordinator.ParticipantMutex.RLock()
		existingStatus := pf.Coordinator.Status
		pf.Coordinator.ParticipantMutex.RUnlock()
		if existingStatus != SessionStatusCompleted && existingStatus != SessionStatusCancelled {
			return fmt.Errorf("cannot initialize new session: existing session is still active (status %d)", existingStatus)
		}
	}

	session, err := NewSession(sessionID, minParticipants, maxParticipants, mpcFunction, deadline)
	if err != nil {
		return err
	}

	if pf.RevocationList != nil {
		session.RevocationList = pf.RevocationList
	}

	pf.Coordinator = session

	return nil
}

func convertAdmissionResponse(resp *AdmissionResponse) *messages.AdmissionResponse {
	if resp == nil {
		return nil
	}
	return &messages.AdmissionResponse{
		Accepted:            resp.Accepted,
		Reason:              resp.Reason,
		SessionStatus:       int(resp.SessionStatus),
		CurrentParticipants: resp.CurrentParticipants,
	}
}

// ProcessPseudonymSubmission processes a pseudonym submission and returns admission response.
func (pf *ProtocolFlow) ProcessPseudonymSubmission(sub *messages.PseudonymSubmission) (*messages.AdmissionResponse, error) {
	if pf.Coordinator == nil {
		return nil, ErrSessionNotInitialized
	}

	return pf.processClassicalPseudonymSubmission(sub)
}

func (pf *ProtocolFlow) processClassicalPseudonymSubmission(sub *messages.PseudonymSubmission) (*messages.AdmissionResponse, error) {
	zkProof, err := pf.deserializeAndValidateZKProof(sub.ZKProof)
	if err != nil {
		return convertAdmissionResponse(&AdmissionResponse{
			Accepted: false,
			Reason:   err.Error(),
		}), nil
	}

	if err := pf.validateClassicalPseudonym(sub); err != nil {
		return convertAdmissionResponse(&AdmissionResponse{
			Accepted: false,
			Reason:   err.Error(),
		}), nil
	}

	req := &AdmissionRequest{
		Pseudonym:      sub.Pseudonym,
		PseudonymBytes: sub.PseudonymBytes,
		SessionID:      sub.SessionID,
		Attributes:     sub.Attributes,
		ExpiryTime:     sub.ExpiryTime,
		ZKProof:        zkProof,
	}

	if pf.IssuerKeyPair == nil {
		return nil, ErrInvalidValue("issuer key pair", "nil for classical mode")
	}
	coordResp, err := VerifyAdmissionRequest(req, pf.Coordinator, pf.IssuerKeyPair)
	if err != nil {
		return nil, err
	}

	return convertAdmissionResponse(coordResp), nil
}

func (pf *ProtocolFlow) deserializeAndValidateZKProof(zkProofBytes []byte) (*zkproof.ZKProof, error) {
	if len(zkProofBytes) == 0 {
		return nil, ErrEmptyValue("ZK proof")
	}

	zkProof, err := messages.DeserializeZKProof(zkProofBytes)
	if err != nil {
		log.Printf("ERROR ProcessPseudonymSubmission: Failed to deserialize ZK proof: %v", err)
		return nil, ErrOperationFailed("deserialize ZK proof", err)
	}

	if zkProof == nil {
		log.Printf("ERROR ProcessPseudonymSubmission: Deserialized ZK proof is nil")
		return nil, ErrInvalidValue("ZK proof", "deserialization returned nil")
	}

	return zkProof, nil
}

func (pf *ProtocolFlow) validateClassicalPseudonym(sub *messages.PseudonymSubmission) error {
	if sub.Pseudonym == nil {
		return ErrInvalidValue("pseudonym", "nil after deserialization - indicates deserialization error")
	}

	if isAllZeros(sub.PseudonymBytes) {
		return ErrInvalidValue("pseudonym_bytes", "all zeros")
	}

	expectedBytes, err := classical.G1ToBytes(sub.Pseudonym)
	if err != nil {
		return ErrOperationFailed("serialize pseudonym for validation", err)
	}
	if len(expectedBytes) < 48 {
		return ErrTooSmall("pseudonym serialization bytes", len(expectedBytes), 48)
	}

	var expectedBytesArray [48]byte
	copy(expectedBytesArray[:], expectedBytes[:48])
	if expectedBytesArray != sub.PseudonymBytes {
		return ErrMismatch("pseudonym_bytes", "deserialized G1 point", "provided bytes")
	}

	return nil
}

func isAllZeros(bytes [48]byte) bool {
	for i := range bytes {
		if bytes[i] != 0 {
			return false
		}
	}
	return true
}

func sortedParticipantKeys(participants map[string]*Participant) []string {
	keys := make([]string, 0, len(participants))
	for k := range participants {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// PrepareFROSTKeys runs trusted-dealer key generation for the first t admitted
// participants (lexicographic pseudonym key order) and stores wire-encoded shares
// in FROSTKeyShares. Sets FROSTGroupPK, FROSTMessageToSign, and SessionStatusFROSTKeyDist.
// Idempotent if distributed FROST key material is already prepared.
//
// Lock discipline: ParticipantMutex is held only during the cheap participant-data
// collection phase and the final write-back phase.  The expensive TrustedDealerKeyGen
// call is made without any session lock so that concurrent admission, relay, and status
// queries are not blocked for the duration of keygen.
func PrepareFROSTKeys(s *Session, threshold int) error {
	if s == nil {
		return errors.New("nil session")
	}
	if threshold < 1 {
		return fmt.Errorf("invalid threshold %d", threshold)
	}

	// ── Phase 1: collect participant data under ParticipantMutex ─────────────
	s.ParticipantMutex.Lock()
	if s.Status >= SessionStatusFROSTKeyDist {
		s.ParticipantMutex.Unlock()
		return nil
	}
	keys := sortedParticipantKeys(s.Participants)
	if len(keys) < threshold {
		s.ParticipantMutex.Unlock()
		return fmt.Errorf("need at least %d admitted participants, have %d", threshold, len(keys))
	}
	keys = keys[:threshold]

	// Verify all t signers share the same SigningGroupID (policy ↔ group binding).
	// Participants with no policy prefix (zero SigningGroupID) are treated as a
	// homogeneous group with zero ID, which is the backward-compatible legacy case.
	var agreedGroupID [32]byte
	for i, pk := range keys {
		p := s.Participants[pk]
		if i == 0 {
			agreedGroupID = p.SigningGroupID
		} else if p.SigningGroupID != agreedGroupID {
			s.ParticipantMutex.Unlock()
			return fmt.Errorf("SigningGroupID mismatch at signer %d: got %x, want %x",
				i, p.SigningGroupID[:8], agreedGroupID[:8])
		}
		// KeyShareIndex from the credential is informational only.  The actual
		// FROST signer indices (1…t) are assigned by TrustedDealerKeyGen in
		// admission order below, not derived from the credential.  Enforcing
		// equality here would reject valid participants whose credential was
		// issued with a pre-planned index that differs from their lexicographic
		// admission position — an ordering the coordinator does not control.
	}
	sessionID := append([]byte(nil), s.SessionID...)
	s.ParticipantMutex.Unlock()
	// ─────────────────────────────────────────────────────────────────────────

	// ── Phase 2: keygen — no session locks held ───────────────────────────────
	t := uint16(threshold)
	gpk, shares, err := frost.TrustedDealerKeyGen(t, t, rand.Reader)
	if err != nil {
		return fmt.Errorf("FROST keygen: %w", err)
	}

	gpkWire, err := frost.MarshalGroupPublicKeyWire(gpk)
	if err != nil {
		return fmt.Errorf("marshal group public key: %w", err)
	}

	wireShares := make([][]byte, len(keys))
	for j := range keys {
		wire, err := frost.MarshalKeyShareWire(shares[j])
		if err != nil {
			return fmt.Errorf("marshal key share %d: %w", j, err)
		}
		wireShares[j] = wire
	}
	// ─────────────────────────────────────────────────────────────────────────

	// ── Phase 3: write FROST state under FROSTMu ─────────────────────────────
	s.FROSTMu.Lock()
	if s.FROSTKeyShares == nil {
		s.FROSTKeyShares = make(map[string][]byte)
	}
	for j, pk := range keys {
		s.FROSTKeyShares[pk] = wireShares[j]
	}
	s.FROSTGroupPK = gpkWire
	s.FROSTSigningGroupID = agreedGroupID
	s.FROSTMessageToSign = sessionID
	s.FROSTMu.Unlock()
	// ─────────────────────────────────────────────────────────────────────────

	// ── Phase 4: update participant indices and session status ────────────────
	s.ParticipantMutex.Lock()
	// Re-check idempotency: another concurrent caller may have completed keygen
	// while the locks were released in phases 2–3.
	if s.Status >= SessionStatusFROSTKeyDist {
		s.ParticipantMutex.Unlock()
		return nil
	}
	for j, pk := range keys {
		if p, ok := s.Participants[pk]; ok {
			// Record the coordinator-assigned signer index so the commitment and
			// partial-sig handlers can authenticate submissions (see AssignedFROSTIndex).
			p.AssignedFROSTIndex = uint16(j + 1)
		}
	}
	s.Status = SessionStatusFROSTKeyDist
	s.ParticipantMutex.Unlock()
	// ─────────────────────────────────────────────────────────────────────────

	return nil
}

// ProcessInputSubmission is a compatibility stub for MessageTypeInputSubmission.
// Coordinator-side FROST execution was removed; signing uses distributed /frost/* endpoints.
func (pf *ProtocolFlow) ProcessInputSubmission(sub *messages.InputSubmission) error {
	s := pf.Coordinator
	if s == nil {
		return ErrSessionNotInitialized
	}
	if !s.HasParticipant(sub.PseudonymBytes) {
		return ErrInvalidValue("pseudonym", "participant not admitted for this session")
	}
	return ErrInputSubmissionDeprecated
}

// FinalizeDistributedFROSTSigning aggregates collected partial signatures after all t
// Round 2 messages are stored. Sets LastResult and SessionStatusCompleted on success.
func FinalizeDistributedFROSTSigning(s *Session) error {
	if s == nil {
		return errors.New("nil session")
	}
	threshold := s.MinParticipants
	admittedCount := s.GetParticipantCount()

	s.FROSTMu.Lock()
	if len(s.FROSTPartialSigs) != threshold {
		s.FROSTMu.Unlock()
		return fmt.Errorf("want %d partial signatures, have %d", threshold, len(s.FROSTPartialSigs))
	}
	if s.FROSTCommitmentListReady == nil || len(s.FROSTCommitmentListReady.Commitments) != threshold {
		s.FROSTMu.Unlock()
		return fmt.Errorf("invalid commitment list: need %d commitments", threshold)
	}

	gpk, err := frost.UnmarshalGroupPublicKeyWire(s.FROSTGroupPK)
	if err != nil {
		s.FROSTMu.Unlock()
		return fmt.Errorf("group public key: %w", err)
	}
	msg := s.FROSTMessageToSign
	if len(msg) == 0 {
		s.FROSTMu.Unlock()
		return errors.New("empty message to sign")
	}

	nComm := make([]frost.NonceCommitment, len(s.FROSTCommitmentListReady.Commitments))
	for i, c := range s.FROSTCommitmentListReady.Commitments {
		nc, err := frost.NonceCommitmentFromBytes(c.Index, c.Hiding, c.Binding)
		if err != nil {
			s.FROSTMu.Unlock()
			return fmt.Errorf("commitment %d: %w", i, err)
		}
		nComm[i] = nc
	}

	indices := make([]uint16, 0, len(s.FROSTPartialSigs))
	for idx := range s.FROSTPartialSigs {
		indices = append(indices, idx)
	}
	sort.Slice(indices, func(i, j int) bool { return indices[i] < indices[j] })
	partials := make([]frost.PartialSignature, len(indices))
	for i, idx := range indices {
		ps := s.FROSTPartialSigs[idx]
		p, err := frost.PartialSignatureFromBytes(ps.Index, ps.ZI)
		if err != nil {
			s.FROSTMu.Unlock()
			return fmt.Errorf("partial %d: %w", idx, err)
		}
		partials[i] = p
	}

	pubKeys := make([]frost.SignerPublicKey, len(nComm))
	for i, nc := range nComm {
		pk, err := frost.SignerPublicKeyForIndex(gpk, nc.Index)
		if err != nil {
			s.FROSTMu.Unlock()
			return err
		}
		pubKeys[i] = pk
	}
	s.FROSTMu.Unlock()

	sig, err := frost.Aggregate(msg, nComm, partials, gpk, pubKeys)
	if err != nil {
		return fmt.Errorf("FROST Aggregate: %w", err)
	}
	valid, err := frost.Verify(msg, sig, gpk)
	if err != nil {
		return fmt.Errorf("FROST Verify: %w", err)
	}
	if !valid {
		return fmt.Errorf("FROST: aggregated signature failed verification")
	}

	rBytes, err := sig.R.MarshalBinary()
	if err != nil {
		return fmt.Errorf("FROST: marshal R: %w", err)
	}
	zBytes, err := sig.Z.MarshalBinary()
	if err != nil {
		return fmt.Errorf("FROST: marshal Z: %w", err)
	}
	gpkBytes, err := gpk.PublicKey.MarshalBinary()
	if err != nil {
		return fmt.Errorf("FROST: marshal group PK: %w", err)
	}

	type resultPayload struct {
		R        []byte `json:"R"`
		Z        []byte `json:"Z"`
		GPK      []byte `json:"GPK"`
		T        int    `json:"threshold"`
		Admitted int    `json:"admitted"`
	}
	sigJSON, err := json.Marshal(resultPayload{
		R:        rBytes,
		Z:        zBytes,
		GPK:      gpkBytes,
		T:        threshold,
		Admitted: admittedCount,
	})
	if err != nil {
		return fmt.Errorf("FROST: marshal result JSON: %w", err)
	}
	h := sha256.Sum256(sigJSON)

	s.ResultMutex.Lock()
	s.LastResult = &messages.ResultDistribution{
		SessionID:        s.SessionID,
		Result:           sigJSON,
		Success:          true,
		ParticipantCount: admittedCount,
		SigningThreshold: threshold,
		MPCFunction:      "FROST-ristretto255-SHA512",
		VerificationHash: h[:],
	}
	s.ResultMutex.Unlock()

	s.ParticipantMutex.Lock()
	s.Status = SessionStatusCompleted
	s.ParticipantMutex.Unlock()

	return nil
}

// GeneratePseudonymAndProof generates pseudonym and ZK proof for a participant.
func GeneratePseudonymAndProof(
	secretKey [32]byte,
	sessionID []byte,
	cred *credential.Credential,
	issuerKeyPair *classical.PSKeyPair,
	revocationList *credential.RevocationList,
) (*messages.PseudonymSubmission, error) {
	if cred == nil {
		return nil, errors.New("credential cannot be nil")
	}
	if issuerKeyPair == nil || issuerKeyPair.PublicX == nil {
		return nil, errors.New("issuer key pair cannot be nil")
	}

	_, derivData, err := pseudonym.DerivePseudonym(secretKey, sessionID)
	if err != nil {
		return nil, err
	}

	pidG1 := derivData.Pseudonym
	if pidG1 == nil {
		return nil, errors.New("failed to get pseudonym G1 point")
	}

	var pidBytes [48]byte
	pidBytesSlice, err := classical.G1ToBytes(pidG1)
	if err != nil {
		return nil, err
	}
	copy(pidBytes[:], pidBytesSlice[:48])

	credProof, err := zkproof.GenerateCredProof(cred, pidG1, sessionID)
	if err != nil {
		return nil, fmt.Errorf("failed to generate credential proof: %w", err)
	}

	derivProof, err := zkproof.GenerateDerivProof(secretKey, pidG1, sessionID)
	if err != nil {
		return nil, fmt.Errorf("failed to generate derivation proof: %w", err)
	}

	nonRevProof, err := zkproof.GenerateNonRevProof(cred, revocationList)
	if err != nil {
		return nil, fmt.Errorf("failed to generate non-revocation proof: %w", err)
	}

	zkProof := &zkproof.ZKProof{
		CredProof:  *credProof,
		DerivProof: *derivProof,
		NonRevProof: nonRevProof,
	}

	zkProofBytes, err := messages.SerializeZKProof(zkProof)
	if err != nil {
		return nil, fmt.Errorf("failed to serialize ZK proof: %w", err)
	}

	return &messages.PseudonymSubmission{
		Pseudonym:      pidG1,
		PseudonymBytes: pidBytes,
		SessionID:      sessionID,
		Attributes:     cred.Attributes,
		ExpiryTime:     cred.ExpiryTime,
		ZKProof:        zkProofBytes,
	}, nil
}
