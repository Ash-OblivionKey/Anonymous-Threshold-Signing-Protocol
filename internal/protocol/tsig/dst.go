package tsig

// Domain-separation strings locked in Setup (Table tab:dst).
const (
	DSTPid    = "TSIG-V1-BLS12381G1_XMD:SHA-256_SSWU_RO_PSEUDONYM_"
	DSTAttr   = "TSIG-V1-BLS12381_XMD:SHA-256_ATTR_"
	DSTIssue  = "TSIG-V1-ISSUE_"
	DSTAdmit  = "TSIG-V1-ADMIT_"
	DSTCommit = "TSIG-V1-COMMIT_"
	DSTBind   = "TSIG-V1-RISTRETTO255_BIND_"
	DSTMask   = "TSIG-V1-MASK_"
	DSTKDF    = "TSIG-V1-KDF_"
	DSTDkg    = "TSIG-V1-DKG-COMMIT_"

	frostContext = "FROST-RISTRETTO255-SHA512-v1"
)

const (
	move1Len     = 336
	pcredLen     = 160
	g1Len        = 48
	scalarLen    = 32
	ristrettoLen = 32
	commitLen    = 32
	indexLen     = 4
	aeadTagLen   = 16
	ctLen        = indexLen + scalarLen + aeadTagLen // 52
)
