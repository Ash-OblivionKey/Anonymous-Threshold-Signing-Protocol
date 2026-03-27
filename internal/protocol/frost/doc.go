// Package frost is where RFC 9591 FROST (two-round threshold Schnorr) signing lives for TSIG.
//
// TSIG scope is only:
//
//	unlinkable admission (PS + pseudonyms + ZK in identity/)  +  FROST signing (here)
//
// Implementation of RFC 9591 FROST belongs here.
//
// References: IETF RFC 9591; docs/architecture.md.
package frost
