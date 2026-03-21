package mpc

// Phase 5 Step 3a — Goroutine-separated Gilboa execution.
//
// This file provides:
//
//   RunGilboaSender   — Party A's half of the protocol (one goroutine / host).
//   RunGilboaReceiver — Party B's half of the protocol (one goroutine / host).
//   gilboaMulConcurrent — in-process goroutine-separated wrapper; replaces the
//                         fused gilboaMulInMemory simulation.
//
// # Network deployment
//
// For cross-host execution:
//
//  Party A (host A):
//    conn := mpc.NewGilboaTCPSenderConn(tlsConn)
//    senderShare, err := mpc.RunGilboaSender(x, conn)
//
//  Party B (host B):
//    conn := mpc.NewGilboaTCPReceiverConn(tlsConn)
//    receiverShare, err := mpc.RunGilboaReceiver(y, conn)
//
// Prerequisites (before removing trusted simulation):
//   - Authenticated channel (TLS with mutual auth or equivalent).
//   - Session coordination so both parties know each other's role.
//
// See phase5-future-work.md §OT Steps 1 & 2 — What is still needed.

import (
	"fmt"
	"math/big"
)

// RunGilboaSender executes Party A's (sender's) side of the interactive Gilboa
// 2-party multiplication protocol over conn.
//
// Returns senderShare = −Σr_i mod p, where senderShare + receiverShare = x·y.
//
// Must be called from a goroutine (or host) separate from RunGilboaReceiver;
// the two sides communicate by exchanging round messages through conn.
func RunGilboaSender(x *big.Int, conn GilboaSenderConn) (*big.Int, error) {
	sender, r1, err := NewGilboaSender(x)
	if err != nil {
		return nil, fmt.Errorf("RunGilboaSender: init: %w", err)
	}

	if err := conn.SendRound1(r1); err != nil {
		return nil, fmt.Errorf("RunGilboaSender: send round 1: %w", err)
	}

	r2, err := conn.RecvRound2()
	if err != nil {
		return nil, fmt.Errorf("RunGilboaSender: recv round 2: %w", err)
	}

	r3, senderShare, err := sender.Round3(r2)
	if err != nil {
		return nil, fmt.Errorf("RunGilboaSender: round 3: %w", err)
	}

	if err := conn.SendRound3(r3); err != nil {
		return nil, fmt.Errorf("RunGilboaSender: send round 3: %w", err)
	}

	return senderShare, nil
}

// RunGilboaReceiver executes Party B's (receiver's) side of the interactive
// Gilboa 2-party multiplication protocol over conn.
//
// Returns receiverShare = Σr_i + x·y mod p, where senderShare + receiverShare = x·y.
//
// Must be called from a goroutine (or host) separate from RunGilboaSender.
func RunGilboaReceiver(y *big.Int, conn GilboaReceiverConn) (*big.Int, error) {
	r1, err := conn.RecvRound1()
	if err != nil {
		return nil, fmt.Errorf("RunGilboaReceiver: recv round 1: %w", err)
	}

	receiver, r2, err := NewGilboaReceiver(y, r1)
	if err != nil {
		return nil, fmt.Errorf("RunGilboaReceiver: init: %w", err)
	}

	if err := conn.SendRound2(r2); err != nil {
		return nil, fmt.Errorf("RunGilboaReceiver: send round 2: %w", err)
	}

	r3, err := conn.RecvRound3()
	if err != nil {
		return nil, fmt.Errorf("RunGilboaReceiver: recv round 3: %w", err)
	}

	receiverShare, err := receiver.Finalize(r3)
	if err != nil {
		return nil, fmt.Errorf("RunGilboaReceiver: finalize: %w", err)
	}

	return receiverShare, nil
}

// gilboaMulConcurrent runs the interactive Gilboa protocol with Party A and
// Party B in separate goroutines, exchanging round messages via in-process
// channels (GilboaChanPair).
//
// This is the goroutine-separated replacement for the fused gilboaMulInMemory
// simulation.  The channel transport correctly models the back-pressure of a
// real network: each goroutine blocks waiting for the other's message before
// proceeding to the next step.
//
// To move to a real network: replace the GilboaChanPair with a TCP connection
// and call RunGilboaSender / RunGilboaReceiver from the respective hosts.
func gilboaMulConcurrent(x, y *big.Int) (*big.Int, *big.Int, error) {
	sc, rc := GilboaChanPair()

	type shareResult struct {
		share *big.Int
		err   error
	}

	senderCh := make(chan shareResult, 1)
	receiverCh := make(chan shareResult, 1)

	go func() {
		share, err := RunGilboaSender(x, sc)
		senderCh <- shareResult{share, err}
	}()

	go func() {
		share, err := RunGilboaReceiver(y, rc)
		receiverCh <- shareResult{share, err}
	}()

	sr := <-senderCh
	rr := <-receiverCh

	if sr.err != nil {
		return nil, nil, fmt.Errorf("gilboaMulConcurrent: sender: %w", sr.err)
	}
	if rr.err != nil {
		return nil, nil, fmt.Errorf("gilboaMulConcurrent: receiver: %w", rr.err)
	}
	return sr.share, rr.share, nil
}
