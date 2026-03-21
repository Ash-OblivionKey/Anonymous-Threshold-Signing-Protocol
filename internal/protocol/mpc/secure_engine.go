package mpc

import (
	"bytes"
	"errors"
	"fmt"
	"math/big"
	"sort"

	"github.com/cloudflare/circl/ecc/bls12381"

	"umpc/internal/core/crypto/classical"
)

// Ensure SecureMPCEngine implements the MPC interfaces
var (
	_ MPCEngine        = (*SecureMPCEngine)(nil)
	_ MPCEngineAdapter = (*SecureMPCEngine)(nil)
)

// SecureMPCEngine computes on shares without reconstructing individual secrets
// for additive functions (sum, average). Non-linear functions (max/min/product)
// reconstruct per-participant inputs and are not privacy-preserving.
type SecureMPCEngine struct {
	SessionID []byte

	// ExpectedParticipants is the number of participants/shares per index.
	ExpectedParticipants int

	// shareLength tracks the expected share byte length.
	shareLength int

	// participants tracks unique participant identifiers (classical or PQ pseudonym bytes).
	participants map[string]struct{}

	// seenPerParticipant tracks which share indices each participant has submitted.
	seenPerParticipant map[string]map[int]bool

	// participantShares stores shares per participant for non-linear computations.
	participantShares map[string][]SecretShare

	// aggregatedShares holds the share-wise sum (mod field25519) for each index.
	aggregatedShares map[int][]byte

	// contributionsPerIndex counts how many unique participants contributed to an index.
	contributionsPerIndex map[int]int

	// inputShareCount is the total number of input shares accepted.
	inputShareCount int

	// Result holds the latest computation result.
	Result []byte

	// Initialized indicates whether the engine has been initialized.
	Initialized bool

	// MPCFunction is the function to compute.
	MPCFunction MPCFunction

	// MACKey enables authenticated share verification (nil disables MAC checks).
	MACKey []byte

	// BeaverTriples provides preprocessing material for secure multiplication.
	BeaverTriples []*BeaverTriple

	tripleCursor int
	
	// tripleUsageCount tracks how many times each triple has been used (for refresh policy)
	tripleUsageCount []int
	
	// maxTripleUsage is the maximum number of times a triple can be used before refresh
	maxTripleUsage int
}

// Initialize sets up the MPC session. Participants are optional in PQ mode
// (they will be learned from shares), but required in classical mode for validation.
func (e *SecureMPCEngine) Initialize(participants []*bls12381.G1, sessionID []byte) error {
	if len(sessionID) == 0 {
		return errors.New("session ID cannot be empty")
	}

	// Reset state
	e.Reset()

	e.SessionID = make([]byte, len(sessionID))
	copy(e.SessionID, sessionID)

	e.participants = make(map[string]struct{})
	e.seenPerParticipant = make(map[string]map[int]bool)
	e.aggregatedShares = make(map[int][]byte)
	e.contributionsPerIndex = make(map[int]int)
	e.participantShares = make(map[string][]SecretShare)
	e.tripleUsageCount = nil
	e.maxTripleUsage = 0 // Default: no refresh policy (triples can be reused)

	// Register classical participants up-front if provided
	if len(participants) > 0 {
		for _, p := range participants {
			if p == nil {
				return errors.New("participant pseudonym cannot be nil")
			}
			bytes, err := classical.G1ToBytes(p)
			if err != nil {
				return fmt.Errorf("failed to serialize participant pseudonym: %w", err)
			}
			if len(bytes) < 48 {
				return fmt.Errorf("serialized pseudonym too short: %d bytes", len(bytes))
			}
			var pidBytes [48]byte
			copy(pidBytes[:], bytes[:48])
			key := string(pidBytes[:])
			e.participants[key] = struct{}{}
		}
		e.ExpectedParticipants = len(e.participants)
	}

	if e.MPCFunction == "" {
		e.MPCFunction = MPCFunctionSum
	}

	e.Initialized = true
	return nil
}

// AddInputShare adds an input share and accumulates it per index without reconstructing individual secrets.
func (e *SecureMPCEngine) AddInputShare(share *InputShare) error {
	if !e.Initialized {
		return errors.New("MPC engine not initialized")
	}
	if share == nil {
		return errors.New("share cannot be nil")
	}
	if share.TotalShares < 2 {
		return errors.New("total shares must be at least 2")
	}

	// Validate session ID
	if len(share.SessionID) != len(e.SessionID) || !bytes.Equal(share.SessionID, e.SessionID) {
		return errors.New("session ID mismatch")
	}

	if e.ExpectedParticipants == 0 {
		e.ExpectedParticipants = share.TotalShares
	}
	if share.TotalShares != e.ExpectedParticipants {
		return fmt.Errorf("share total shares %d does not match expected participants %d", share.TotalShares, e.ExpectedParticipants)
	}

	if share.ShareIndex < 1 || share.ShareIndex > e.ExpectedParticipants {
		return fmt.Errorf("share index %d out of bounds (1..%d)", share.ShareIndex, e.ExpectedParticipants)
	}

	if len(share.ShareValue) == 0 {
		return errors.New("share value cannot be empty")
	}

	if e.shareLength == 0 {
		e.shareLength = len(share.ShareValue)
	} else if e.shareLength != len(share.ShareValue) {
		return fmt.Errorf("share length mismatch: expected %d, got %d", e.shareLength, len(share.ShareValue))
	}

	// Validate share encoding
	if err := validateFieldElements(share.ShareValue); err != nil {
		return err
	}
	if len(e.MACKey) > 0 {
		if len(share.ShareMAC) == 0 {
			return errors.New("share MAC required but missing")
		}
		if err := VerifyShareMAC(share.ShareValue, share.ShareMAC, e.MACKey); err != nil {
			return err
		}
	}

	// Derive participant key
	var participantKey string
	switch {
	case share.PseudonymBytes != [48]byte{}:
		participantKey = string(share.PseudonymBytes[:])
	case share.PseudonymPQ != [32]byte{}:
		participantKey = string(share.PseudonymPQ[:])
	default:
		return errors.New("input share missing participant identifier")
	}

	if participantKey == "" {
		return errors.New("participant identifier cannot be empty")
	}

	// Register participant if new
	if _, ok := e.participants[participantKey]; !ok {
		if e.ExpectedParticipants > 0 && len(e.participants)+1 > e.ExpectedParticipants {
			return fmt.Errorf("received shares from more participants than expected: %d > %d", len(e.participants)+1, e.ExpectedParticipants)
		}
		e.participants[participantKey] = struct{}{}
	}

	// Cache map lookup to avoid redundant access
	seenMap := e.seenPerParticipant[participantKey]
	if seenMap == nil {
		seenMap = make(map[int]bool)
		e.seenPerParticipant[participantKey] = seenMap
	}
	if seenMap[share.ShareIndex] {
		return fmt.Errorf("duplicate share for participant at index %d", share.ShareIndex)
	}
	seenMap[share.ShareIndex] = true

	shareCopy := make([]byte, len(share.ShareValue))
	copy(shareCopy, share.ShareValue)
	
	// Store MAC if available (for malicious-secure MPC)
	var macCopy []byte
	if len(share.ShareMAC) > 0 {
		macCopy = make([]byte, len(share.ShareMAC))
		copy(macCopy, share.ShareMAC)
	}
	
	e.participantShares[participantKey] = append(e.participantShares[participantKey], SecretShare{
		Share:       shareCopy,
		Index:       share.ShareIndex,
		TotalShares: e.ExpectedParticipants,
		ShareMAC:    macCopy,
	})

	// Accumulate share for this index
	if _, ok := e.aggregatedShares[share.ShareIndex]; !ok {
		e.aggregatedShares[share.ShareIndex] = make([]byte, e.shareLength)
	}
	agg := e.aggregatedShares[share.ShareIndex]
	if err := addFieldElementsInPlace(agg, share.ShareValue); err != nil {
		return err
	}
	e.contributionsPerIndex[share.ShareIndex]++
	e.inputShareCount++

	return nil
}

// Execute computes the aggregate function on the accumulated shares.
// Supported: sum, average. Non-linear functions reconstruct per-participant inputs.
func (e *SecureMPCEngine) Execute() ([]byte, error) {
	if !e.Initialized {
		return nil, errors.New("MPC engine not initialized")
	}
	if !e.IsReady() {
		return nil, fmt.Errorf("MPC engine not ready: have %d shares, need %d participants and %d shares per index",
			e.inputShareCount, e.ExpectedParticipants, e.ExpectedParticipants)
	}

	fn := e.MPCFunction
	if fn == "" {
		fn = MPCFunctionSum
	}

	var (
		result []byte
		err    error
	)

	switch fn {
	case MPCFunctionSum:
		result, err = e.computeAggregateSum()
	case MPCFunctionAverage:
		result, err = e.computeAggregateAverage()
	case MPCFunctionMax:
		result, err = e.computeMax()
	case MPCFunctionMin:
		result, err = e.computeMin()
	case MPCFunctionProduct:
		result, err = e.computeProduct()
	default:
		return nil, fmt.Errorf("unsupported MPC function: %s", fn)
	}

	if err != nil {
		return nil, err
	}

	e.Result = result
	return result, nil
}

func (e *SecureMPCEngine) computeAggregateSum() ([]byte, error) {
	if !e.IsReady() {
		return nil, errors.New("not enough shares to reconstruct aggregate")
	}

	shares := make([]SecretShare, 0, e.ExpectedParticipants)
	for idx := 1; idx <= e.ExpectedParticipants; idx++ {
		agg, ok := e.aggregatedShares[idx]
		if !ok {
			return nil, fmt.Errorf("missing aggregated share for index %d", idx)
		}
		shareCopy := make([]byte, len(agg))
		copy(shareCopy, agg)
		// Note: Aggregated shares don't have MACs (they're sums of shares with MACs)
		// MAC verification happens at input share level, not at aggregate level
		shares = append(shares, SecretShare{
			Share:       shareCopy,
			Index:       idx,
			TotalShares: e.ExpectedParticipants,
			ShareMAC:    nil, // Aggregated shares don't have individual MACs
		})
	}

	return ReconstructShamirSecret(shares)
}

func (e *SecureMPCEngine) computeAggregateAverage() ([]byte, error) {
	sum, err := e.computeAggregateSum()
	if err != nil {
		return nil, err
	}

	participantCount := e.ExpectedParticipants
	if participantCount == 0 {
		participantCount = len(e.participants)
	}
	if participantCount < MinParticipants {
		return nil, fmt.Errorf("invalid participant count for average: %d (must be at least %d)", participantCount, MinParticipants)
	}

	inv, err := fieldInv(big.NewInt(int64(participantCount)))
	if err != nil {
		return nil, fmt.Errorf("failed to invert participant count %d: %w", participantCount, err)
	}
	return scaleFieldElements(sum, inv)
}

// reconstructSecretsFromShares reconstructs each participant's secret from stored shares.
// This is required for non-linear functions (max/min/product) and is not privacy-preserving.
func (e *SecureMPCEngine) reconstructSecretsFromShares() (map[string][]byte, error) {
	if len(e.participantShares) == 0 {
		return nil, errors.New("no shares to reconstruct")
	}
	if e.ExpectedParticipants < 2 {
		return nil, errors.New("not enough participants for reconstruction")
	}

	reconstructed := make(map[string][]byte)
	for participantKey, shares := range e.participantShares {
		if len(shares) < e.ExpectedParticipants {
			keyPrefix := participantKey
			if len(keyPrefix) > 8 {
				keyPrefix = keyPrefix[:8]
			}
			return nil, fmt.Errorf("participant %x has only %d shares, need %d",
				[]byte(keyPrefix), len(shares), e.ExpectedParticipants)
		}

		for i := range shares {
			shares[i].TotalShares = e.ExpectedParticipants
		}

		secret, err := ReconstructShamirSecret(shares)
		if err != nil {
			// Cache keyPrefix calculation (reuse same logic)
			keyPrefix := participantKey
			if len(keyPrefix) > 8 {
				keyPrefix = keyPrefix[:8]
			}
			return nil, fmt.Errorf("failed to reconstruct secret for participant %x: %w",
				[]byte(keyPrefix), err)
		}
		reconstructed[participantKey] = secret
	}

	return reconstructed, nil
}

func (e *SecureMPCEngine) computeMax() ([]byte, error) {
	// SecureMPCEngine does not implement privacy-preserving max.
	// The secure path (computeMaxSecurely) requires a complete bitwise comparison
	// circuit that is not yet implemented (see comparison.go).
	// The previous standard-mode path reconstructed all individual secrets, which
	// is not privacy-preserving and belongs only in PlaceholderMPCEngine.
	return nil, errors.New("SecureMPCEngine: max is not implemented; " +
		"requires a secure comparison circuit (see comparison.go). " +
		"Use PlaceholderMPCEngine (UMPC_ALLOW_INSECURE_MPC=1) for research-only reconstruction-based max")
}


func (e *SecureMPCEngine) computeMin() ([]byte, error) {
	// SecureMPCEngine does not implement privacy-preserving min.
	// Same blocker as computeMax: requires secureMinSecurely which depends on
	// the unimplemented bitwise comparison circuit.
	return nil, errors.New("SecureMPCEngine: min is not implemented; " +
		"requires a secure comparison circuit (see comparison.go). " +
		"Use PlaceholderMPCEngine (UMPC_ALLOW_INSECURE_MPC=1) for research-only reconstruction-based min")
}


func (e *SecureMPCEngine) computeProduct() ([]byte, error) {
	if len(e.participantShares) == 0 {
		return nil, errors.New("no shares to compute product")
	}

	participants := make([]string, 0, len(e.participantShares))
	for key := range e.participantShares {
		participants = append(participants, key)
	}
	sort.Strings(participants)

	var resultShares []SecretShare
	for i, key := range participants {
		shares := e.participantShares[key]
		ordered, err := orderSharesByIndex(shares, e.ExpectedParticipants)
		if err != nil {
			return nil, err
		}
		if i == 0 {
			resultShares = ordered
			continue
		}
		resultShares, err = e.multiplyShares(resultShares, ordered)
		if err != nil {
			return nil, err
		}
	}

	if resultShares == nil {
		return nil, errors.New("no shares to compute product")
	}

	return ReconstructShamirSecret(resultShares)
}

func (e *SecureMPCEngine) multiplyShares(xShares []SecretShare, yShares []SecretShare) ([]SecretShare, error) {
	if len(xShares) == 0 || len(yShares) == 0 {
		return nil, errors.New("empty share set")
	}
	if len(xShares) != len(yShares) {
		return nil, errors.New("share count mismatch")
	}

	elementCount := len(xShares[0].Share) / FieldElementSize
	if elementCount == 0 {
		return nil, errors.New("invalid share length")
	}

	triple, err := e.nextBeaverTriple(elementCount)
	if err != nil {
		return nil, err
	}
	
	// Validate triple consistency (malicious-secure MPC)
	// Verify that c = a * b for the Beaver triple
	if len(e.MACKey) > 0 {
		if err := ValidateBeaverTriple(triple); err != nil {
			return nil, fmt.Errorf("Beaver triple consistency check failed: %w", err)
		}
	}

	xOrdered, err := orderSharesByIndex(xShares, e.ExpectedParticipants)
	if err != nil {
		return nil, err
	}
	yOrdered, err := orderSharesByIndex(yShares, e.ExpectedParticipants)
	if err != nil {
		return nil, err
	}

	aOrdered, err := orderSharesByIndex(triple.AShares, e.ExpectedParticipants)
	if err != nil {
		return nil, err
	}
	bOrdered, err := orderSharesByIndex(triple.BShares, e.ExpectedParticipants)
	if err != nil {
		return nil, err
	}
	cOrdered, err := orderSharesByIndex(triple.CShares, e.ExpectedParticipants)
	if err != nil {
		return nil, err
	}

	dShares := make([]SecretShare, len(xOrdered))
	eShares := make([]SecretShare, len(yOrdered))

	// Track whether we need MAC validation (malicious mode)
	needsMACValidation := len(e.MACKey) > 0

	for i := range xOrdered {
		dShare, err := subtractShares(xOrdered[i].Share, aOrdered[i].Share)
		if err != nil {
			return nil, err
		}
		eShare, err := subtractShares(yOrdered[i].Share, bOrdered[i].Share)
		if err != nil {
			return nil, err
		}
		
		// Compute MACs for d and e shares (MAC(d) = MAC(x) - MAC(a), MAC(e) = MAC(y) - MAC(b))
		var dMAC, eMAC []byte
		if needsMACValidation {
			// Get MACs for x and y shares (if available)
			var xMAC, yMAC, aMAC, bMAC []byte
			if len(xOrdered[i].ShareMAC) > 0 {
				xMAC = xOrdered[i].ShareMAC
			} else {
				// Compute MAC on-the-fly if not stored
				var err error
				xMAC, err = ComputeShareMAC(xOrdered[i].Share, e.MACKey)
				if err != nil {
					return nil, fmt.Errorf("failed to compute MAC for x share: %w", err)
				}
			}
			if len(yOrdered[i].ShareMAC) > 0 {
				yMAC = yOrdered[i].ShareMAC
			} else {
				var err error
				yMAC, err = ComputeShareMAC(yOrdered[i].Share, e.MACKey)
				if err != nil {
					return nil, fmt.Errorf("failed to compute MAC for y share: %w", err)
				}
			}
			
			// Compute MACs for a and b (Beaver triple shares)
			// Note: Beaver triples should have MACs, but if not, compute on-the-fly
			if len(aOrdered[i].ShareMAC) > 0 {
				aMAC = aOrdered[i].ShareMAC
			} else {
				var err error
				aMAC, err = ComputeShareMAC(aOrdered[i].Share, e.MACKey)
				if err != nil {
					return nil, fmt.Errorf("failed to compute MAC for a share: %w", err)
				}
			}
			if len(bOrdered[i].ShareMAC) > 0 {
				bMAC = bOrdered[i].ShareMAC
			} else {
				var err error
				bMAC, err = ComputeShareMAC(bOrdered[i].Share, e.MACKey)
				if err != nil {
					return nil, fmt.Errorf("failed to compute MAC for b share: %w", err)
				}
			}
			
			// Compute MAC(d) = MAC(x) - MAC(a) and MAC(e) = MAC(y) - MAC(b)
			dMAC, err = subtractShareMACs(xMAC, aMAC, e.MACKey)
			if err != nil {
				return nil, fmt.Errorf("failed to compute MAC for d share: %w", err)
			}
			eMAC, err = subtractShareMACs(yMAC, bMAC, e.MACKey)
			if err != nil {
				return nil, fmt.Errorf("failed to compute MAC for e share: %w", err)
			}
		}
		
		dShares[i] = SecretShare{
			Share:       dShare,
			Index:       xOrdered[i].Index,
			TotalShares: e.ExpectedParticipants,
			ShareMAC:    dMAC,
		}
		eShares[i] = SecretShare{
			Share:       eShare,
			Index:       yOrdered[i].Index,
			TotalShares: e.ExpectedParticipants,
			ShareMAC:    eMAC,
		}
	}

	// Verify MACs on d and e shares before reconstructing (malicious-secure MPC)
	if needsMACValidation {
		for _, dShare := range dShares {
			if len(dShare.ShareMAC) == 0 {
				return nil, fmt.Errorf("d share at index %d missing MAC (malicious mode requires MAC validation)", dShare.Index)
			}
			if err := VerifyShareMAC(dShare.Share, dShare.ShareMAC, e.MACKey); err != nil {
				return nil, fmt.Errorf("MAC verification failed for d share at index %d: %w", dShare.Index, err)
			}
		}
		for _, eShare := range eShares {
			if len(eShare.ShareMAC) == 0 {
				return nil, fmt.Errorf("e share at index %d missing MAC (malicious mode requires MAC validation)", eShare.Index)
			}
			if err := VerifyShareMAC(eShare.Share, eShare.ShareMAC, e.MACKey); err != nil {
				return nil, fmt.Errorf("MAC verification failed for e share at index %d: %w", eShare.Index, err)
			}
		}
	}

	dValue, err := ReconstructShamirSecret(dShares)
	if err != nil {
		return nil, fmt.Errorf("failed to open d: %w", err)
	}
	eValue, err := ReconstructShamirSecret(eShares)
	if err != nil {
		return nil, fmt.Errorf("failed to open e: %w", err)
	}
	
	// Verify MACs on opened values d and e (malicious-secure MPC)
	if needsMACValidation {
		// Reconstruct MACs for d and e from their share MACs
		dMACShares := make([]SecretShare, len(dShares))
		eMACShares := make([]SecretShare, len(eShares))
		for i := range dShares {
			dMACShares[i] = SecretShare{
				Share:       dShares[i].ShareMAC,
				Index:       dShares[i].Index,
				TotalShares: dShares[i].TotalShares,
			}
			eMACShares[i] = SecretShare{
				Share:       eShares[i].ShareMAC,
				Index:       eShares[i].Index,
				TotalShares: eShares[i].TotalShares,
			}
		}
		
		dMACValue, err := ReconstructShamirSecret(dMACShares)
		if err != nil {
			return nil, fmt.Errorf("failed to reconstruct MAC for d: %w", err)
		}
		eMACValue, err := ReconstructShamirSecret(eMACShares)
		if err != nil {
			return nil, fmt.Errorf("failed to reconstruct MAC for e: %w", err)
		}
		
		// Verify opened d value has correct MAC
		if err := VerifyShareMAC(dValue, dMACValue, e.MACKey); err != nil {
			return nil, fmt.Errorf("MAC verification failed for opened d value: %w", err)
		}
		
		// Verify opened e value has correct MAC
		if err := VerifyShareMAC(eValue, eMACValue, e.MACKey); err != nil {
			return nil, fmt.Errorf("MAC verification failed for opened e value: %w", err)
		}
	}

	resultShares := make([]SecretShare, len(xOrdered))
	for i := range resultShares {
		zShare, err := computeShareFromTriple(aOrdered[i].Share, bOrdered[i].Share, cOrdered[i].Share, dValue, eValue)
		if err != nil {
			return nil, err
		}
		
		// Compute MAC for result share z (malicious-secure MPC)
		// MAC(z) = MAC(c) + d * MAC(b) + e * MAC(a) + d * e * α
		// where α is the MAC key
		var zMAC []byte
		if needsMACValidation {
			// Get MACs for a, b, c shares
			var aMAC, bMAC, cMAC []byte
			if len(aOrdered[i].ShareMAC) > 0 {
				aMAC = aOrdered[i].ShareMAC
			} else {
				var err error
				aMAC, err = ComputeShareMAC(aOrdered[i].Share, e.MACKey)
				if err != nil {
					return nil, fmt.Errorf("failed to compute MAC for a share: %w", err)
				}
			}
			if len(bOrdered[i].ShareMAC) > 0 {
				bMAC = bOrdered[i].ShareMAC
			} else {
				var err error
				bMAC, err = ComputeShareMAC(bOrdered[i].Share, e.MACKey)
				if err != nil {
					return nil, fmt.Errorf("failed to compute MAC for b share: %w", err)
				}
			}
			if len(cOrdered[i].ShareMAC) > 0 {
				cMAC = cOrdered[i].ShareMAC
			} else {
				var err error
				cMAC, err = ComputeShareMAC(cOrdered[i].Share, e.MACKey)
				if err != nil {
					return nil, fmt.Errorf("failed to compute MAC for c share: %w", err)
				}
			}
			
			// Compute MAC(z) = MAC(c) + d * MAC(b) + e * MAC(a) + d * e * α
			zMAC, err = computeResultShareMAC(cMAC, bMAC, aMAC, dValue, eValue, e.MACKey)
			if err != nil {
				return nil, fmt.Errorf("failed to compute MAC for result share z: %w", err)
			}
		}
		
		resultShares[i] = SecretShare{
			Share:       zShare,
			Index:       xOrdered[i].Index,
			TotalShares: e.ExpectedParticipants,
			ShareMAC:    zMAC,
		}
	}

	return resultShares, nil
}

func (e *SecureMPCEngine) nextBeaverTriple(elementCount int) (*BeaverTriple, error) {
	// Check if we have pre-generated triples available
	if e.tripleCursor < len(e.BeaverTriples) {
		triple := e.BeaverTriples[e.tripleCursor]
		
		// Check triple usage count (refresh policy)
		if e.maxTripleUsage > 0 && len(e.tripleUsageCount) > e.tripleCursor {
			if e.tripleUsageCount[e.tripleCursor] >= e.maxTripleUsage {
				// Triple has been used too many times, generate a new one
				e.tripleCursor++
				return e.generateBeaverTripleWithMAC(elementCount)
			}
			e.tripleUsageCount[e.tripleCursor]++
		}
		
		e.tripleCursor++
		return triple, nil
	}
	
	// Generate new triple on-demand
	return e.generateBeaverTripleWithMAC(elementCount)
}

// generateBeaverTripleWithMAC generates a Beaver triple and attaches MACs if in malicious mode.
func (e *SecureMPCEngine) generateBeaverTripleWithMAC(elementCount int) (*BeaverTriple, error) {
	triple, err := GenerateBeaverTriple(e.ExpectedParticipants, elementCount)
	if err != nil {
		return nil, err
	}
	
	// Attach MACs to triple shares if in malicious mode
	if len(e.MACKey) > 0 {
		// Generate MACs for a, b, c shares
		for i := range triple.AShares {
			mac, err := ComputeShareMAC(triple.AShares[i].Share, e.MACKey)
			if err != nil {
				return nil, fmt.Errorf("failed to compute MAC for a share: %w", err)
			}
			triple.AShares[i].ShareMAC = mac
		}
		for i := range triple.BShares {
			mac, err := ComputeShareMAC(triple.BShares[i].Share, e.MACKey)
			if err != nil {
				return nil, fmt.Errorf("failed to compute MAC for b share: %w", err)
			}
			triple.BShares[i].ShareMAC = mac
		}
		for i := range triple.CShares {
			mac, err := ComputeShareMAC(triple.CShares[i].Share, e.MACKey)
			if err != nil {
				return nil, fmt.Errorf("failed to compute MAC for c share: %w", err)
			}
			triple.CShares[i].ShareMAC = mac
		}
	}
	
	return triple, nil
}

// GetResult returns the previously computed result.
func (e *SecureMPCEngine) GetResult() ([]byte, error) {
	if !e.Initialized {
		return nil, errors.New("MPC engine not initialized")
	}
	if e.Result == nil {
		return nil, errors.New("computation not executed")
	}
	return e.Result, nil
}

// Reset clears engine state.
// Note: Result zeroing is skipped for performance (security-sensitive code should zero explicitly).
func (e *SecureMPCEngine) Reset() error {
	e.SessionID = nil
	e.ExpectedParticipants = 0
	e.shareLength = 0
	e.participants = nil
	e.seenPerParticipant = nil
	e.aggregatedShares = nil
	e.contributionsPerIndex = nil
	e.participantShares = nil
	e.inputShareCount = 0
	e.Result = nil // Skip zeroing for performance (security-sensitive code should zero explicitly)
	e.MACKey = nil
	e.BeaverTriples = nil
	e.tripleCursor = 0
	e.tripleUsageCount = nil
	e.maxTripleUsage = 0
	e.Initialized = false
	return nil
}

// GetParticipantCount returns the expected participant count if known, otherwise the number of distinct participants seen.
func (e *SecureMPCEngine) GetParticipantCount() int {
	if e.ExpectedParticipants > 0 {
		return e.ExpectedParticipants
	}
	return len(e.participants)
}

// GetInputShareCount returns the number of input shares accepted.
func (e *SecureMPCEngine) GetInputShareCount() int {
	return e.inputShareCount
}

// IsReady reports whether all required shares have been collected.
func (e *SecureMPCEngine) IsReady() bool {
	if !e.Initialized {
		return false
	}
	if e.ExpectedParticipants < 2 {
		return false
	}
	if len(e.participants) > e.ExpectedParticipants {
		return false
	}

	for idx := 1; idx <= e.ExpectedParticipants; idx++ {
		agg, ok := e.aggregatedShares[idx]
		if !ok || len(agg) != e.shareLength {
			return false
		}
		if e.contributionsPerIndex[idx] != e.ExpectedParticipants {
			return false
		}
	}
	return true
}

// SetMPCFunction sets the function to compute.
func (e *SecureMPCEngine) SetMPCFunction(fn MPCFunction) {
	e.MPCFunction = fn
}

// GetMPCFunction returns the configured MPC function.
func (e *SecureMPCEngine) GetMPCFunction() MPCFunction {
	return e.MPCFunction
}

// SetMACKey configures the MAC key used to authenticate incoming shares.
func (e *SecureMPCEngine) SetMACKey(key []byte) error {
	if len(key) == 0 {
		return errors.New("mac key cannot be empty")
	}
	if _, err := fieldElementFromBytes(key); err != nil {
		return err
	}
	e.MACKey = make([]byte, len(key))
	copy(e.MACKey, key)
	return nil
}

// AddBeaverTriples appends preprocessing triples for secure multiplication.
// If in malicious mode, MACs are attached to triple shares and consistency is validated.
func (e *SecureMPCEngine) AddBeaverTriples(triples []*BeaverTriple) error {
	if len(triples) == 0 {
		return nil
	}
	
	// Validate and attach MACs to triples if in malicious mode
	for _, triple := range triples {
		if len(e.MACKey) > 0 {
			// Validate triple consistency
			if err := ValidateBeaverTriple(triple); err != nil {
				return fmt.Errorf("invalid Beaver triple: %w", err)
			}
			
			// Attach MACs if not already present
			for i := range triple.AShares {
				if len(triple.AShares[i].ShareMAC) == 0 {
					mac, err := ComputeShareMAC(triple.AShares[i].Share, e.MACKey)
					if err != nil {
						return fmt.Errorf("failed to compute MAC for a share: %w", err)
					}
					triple.AShares[i].ShareMAC = mac
				}
			}
			for i := range triple.BShares {
				if len(triple.BShares[i].ShareMAC) == 0 {
					mac, err := ComputeShareMAC(triple.BShares[i].Share, e.MACKey)
					if err != nil {
						return fmt.Errorf("failed to compute MAC for b share: %w", err)
					}
					triple.BShares[i].ShareMAC = mac
				}
			}
			for i := range triple.CShares {
				if len(triple.CShares[i].ShareMAC) == 0 {
					mac, err := ComputeShareMAC(triple.CShares[i].Share, e.MACKey)
					if err != nil {
						return fmt.Errorf("failed to compute MAC for c share: %w", err)
					}
					triple.CShares[i].ShareMAC = mac
				}
			}
		}
		
		e.BeaverTriples = append(e.BeaverTriples, triple)
	}
	
	// Initialize usage count tracking if refresh policy is enabled
	if e.maxTripleUsage > 0 {
		if e.tripleUsageCount == nil {
			e.tripleUsageCount = make([]int, len(e.BeaverTriples))
		} else {
			// Extend usage count array
			for len(e.tripleUsageCount) < len(e.BeaverTriples) {
				e.tripleUsageCount = append(e.tripleUsageCount, 0)
			}
		}
	}
	
	return nil
}

// SetMaxTripleUsage sets the maximum number of times a Beaver triple can be used before refresh.
// Set to 0 to disable refresh policy (triples can be reused indefinitely).
// Recommended: 1 (use each triple once) for maximum security, or higher for performance.
func (e *SecureMPCEngine) SetMaxTripleUsage(maxUsage int) {
	if maxUsage < 0 {
		maxUsage = 0
	}
	e.maxTripleUsage = maxUsage
	if e.tripleUsageCount == nil && maxUsage > 0 {
		e.tripleUsageCount = make([]int, len(e.BeaverTriples))
	}
}
