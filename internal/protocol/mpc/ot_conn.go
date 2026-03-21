package mpc

// Phase 5 Step 3a — Network transport for the interactive Gilboa protocol.
//
// This file provides the connection abstractions that decouple the Gilboa
// state machines (GilboaSender / GilboaReceiver, ot_gilboa.go) from the
// underlying transport.
//
// # Transport options
//
//   GilboaChanPair          — in-process Go channels; used by gilboaMulConcurrent
//                             for goroutine-separated simulation and unit tests.
//   GilboaTCPSenderConn /
//   GilboaTCPReceiverConn  — wraps any net.Conn (TCP, TLS, net.Pipe) for real
//                             network execution.
//
// # Wire encoding
//
// All three Gilboa round messages consist solely of fixed-size byte arrays, so
// the wire format is a flat byte stream — no length framing is needed.
//
//   GilboaRound1: 255 × 48 bytes = 12 240 bytes
//   GilboaRound2: 255 × 48 bytes = 12 240 bytes
//   GilboaRound3: 255 × 32 bytes (E0) + 255 × 32 bytes (E1) = 16 320 bytes
//
// # Real deployment
//
// To run Party A and Party B on separate hosts:
//
//  1. Party A dials Party B (or vice-versa) on an authenticated channel (TLS).
//  2. Party A wraps its end with NewGilboaTCPSenderConn; Party B wraps its
//     end with NewGilboaTCPReceiverConn.
//  3. Each party calls RunGilboaSender / RunGilboaReceiver (ot_run.go).
//
// See phase5-future-work.md §OT Steps 1 & 2 — What is still needed.

import (
	"fmt"
	"io"
	"net"
)

// ─────────────────────────── Transport interfaces ─────────────────────────────

// GilboaSenderConn is the message-passing interface for Party A (the sender).
//
// Implementations must be goroutine-safe only to the extent that Send* and
// Recv* are called sequentially by a single goroutine (the sender goroutine).
type GilboaSenderConn interface {
	SendRound1(GilboaRound1) error
	RecvRound2() (GilboaRound2, error)
	SendRound3(GilboaRound3) error
	Close() error
}

// GilboaReceiverConn is the message-passing interface for Party B (the receiver).
type GilboaReceiverConn interface {
	RecvRound1() (GilboaRound1, error)
	SendRound2(GilboaRound2) error
	RecvRound3() (GilboaRound3, error)
	Close() error
}

// ─────────────────────── Channel (in-process) transport ──────────────────────

// GilboaChanPair returns a linked sender/receiver pair backed by buffered Go
// channels.  Each channel holds at most one message, so the protocol is
// naturally back-pressured: the sender blocks on RecvRound2 until the receiver
// goroutine has called SendRound2, matching real network behaviour.
//
// Both returned connections must be consumed in separate goroutines — calling
// them from a single goroutine will deadlock.
func GilboaChanPair() (GilboaSenderConn, GilboaReceiverConn) {
	r1ch := make(chan GilboaRound1, 1)
	r2ch := make(chan GilboaRound2, 1)
	r3ch := make(chan GilboaRound3, 1)
	return &gilboaChanSender{r1ch: r1ch, r2ch: r2ch, r3ch: r3ch},
		&gilboaChanReceiver{r1ch: r1ch, r2ch: r2ch, r3ch: r3ch}
}

type gilboaChanSender struct {
	r1ch chan<- GilboaRound1
	r2ch <-chan GilboaRound2
	r3ch chan<- GilboaRound3
}

func (c *gilboaChanSender) SendRound1(r1 GilboaRound1) error { c.r1ch <- r1; return nil }
func (c *gilboaChanSender) RecvRound2() (GilboaRound2, error) {
	return <-c.r2ch, nil
}
func (c *gilboaChanSender) SendRound3(r3 GilboaRound3) error { c.r3ch <- r3; return nil }
func (c *gilboaChanSender) Close() error                     { return nil }

type gilboaChanReceiver struct {
	r1ch <-chan GilboaRound1
	r2ch chan<- GilboaRound2
	r3ch <-chan GilboaRound3
}

func (c *gilboaChanReceiver) RecvRound1() (GilboaRound1, error) { return <-c.r1ch, nil }
func (c *gilboaChanReceiver) SendRound2(r2 GilboaRound2) error  { c.r2ch <- r2; return nil }
func (c *gilboaChanReceiver) RecvRound3() (GilboaRound3, error) { return <-c.r3ch, nil }
func (c *gilboaChanReceiver) Close() error                      { return nil }

// ─────────────────────────── TCP / net.Conn transport ────────────────────────

// GilboaTCPSenderConn implements GilboaSenderConn over any net.Conn.
//
// In production the connection should be TLS-authenticated.  In tests,
// net.Pipe() provides a synchronous in-memory net.Conn pair.
type GilboaTCPSenderConn struct{ c net.Conn }

// NewGilboaTCPSenderConn wraps an established connection for Party A.
func NewGilboaTCPSenderConn(c net.Conn) *GilboaTCPSenderConn {
	return &GilboaTCPSenderConn{c: c}
}

func (t *GilboaTCPSenderConn) SendRound1(r1 GilboaRound1) error  { return writeRound1(t.c, r1) }
func (t *GilboaTCPSenderConn) RecvRound2() (GilboaRound2, error) { return readRound2(t.c) }
func (t *GilboaTCPSenderConn) SendRound3(r3 GilboaRound3) error  { return writeRound3(t.c, r3) }
func (t *GilboaTCPSenderConn) Close() error                      { return t.c.Close() }

// GilboaTCPReceiverConn implements GilboaReceiverConn over any net.Conn.
type GilboaTCPReceiverConn struct{ c net.Conn }

// NewGilboaTCPReceiverConn wraps an established connection for Party B.
func NewGilboaTCPReceiverConn(c net.Conn) *GilboaTCPReceiverConn {
	return &GilboaTCPReceiverConn{c: c}
}

func (t *GilboaTCPReceiverConn) RecvRound1() (GilboaRound1, error) { return readRound1(t.c) }
func (t *GilboaTCPReceiverConn) SendRound2(r2 GilboaRound2) error  { return writeRound2(t.c, r2) }
func (t *GilboaTCPReceiverConn) RecvRound3() (GilboaRound3, error) { return readRound3(t.c) }
func (t *GilboaTCPReceiverConn) Close() error                      { return t.c.Close() }

// ─────────────────────────── Wire encoding ───────────────────────────────────
//
// All message sizes are compile-time constants; no length framing is needed.
// Each write/read iterates over the fixed-size slots and calls Write / ReadFull.

func writeRound1(w io.Writer, r1 GilboaRound1) error {
	for i := 0; i < numGilboaBits; i++ {
		if _, err := w.Write(r1.RotMsgs[i].A[:]); err != nil {
			return fmt.Errorf("writeRound1 slot %d: %w", i, err)
		}
	}
	return nil
}

func readRound1(r io.Reader) (GilboaRound1, error) {
	var r1 GilboaRound1
	for i := 0; i < numGilboaBits; i++ {
		if _, err := io.ReadFull(r, r1.RotMsgs[i].A[:]); err != nil {
			return GilboaRound1{}, fmt.Errorf("readRound1 slot %d: %w", i, err)
		}
	}
	return r1, nil
}

func writeRound2(w io.Writer, r2 GilboaRound2) error {
	for i := 0; i < numGilboaBits; i++ {
		if _, err := w.Write(r2.RotMsgs[i].B[:]); err != nil {
			return fmt.Errorf("writeRound2 slot %d: %w", i, err)
		}
	}
	return nil
}

func readRound2(r io.Reader) (GilboaRound2, error) {
	var r2 GilboaRound2
	for i := 0; i < numGilboaBits; i++ {
		if _, err := io.ReadFull(r, r2.RotMsgs[i].B[:]); err != nil {
			return GilboaRound2{}, fmt.Errorf("readRound2 slot %d: %w", i, err)
		}
	}
	return r2, nil
}

func writeRound3(w io.Writer, r3 GilboaRound3) error {
	for i := 0; i < numGilboaBits; i++ {
		if _, err := w.Write(r3.E0[i][:]); err != nil {
			return fmt.Errorf("writeRound3 E0 slot %d: %w", i, err)
		}
	}
	for i := 0; i < numGilboaBits; i++ {
		if _, err := w.Write(r3.E1[i][:]); err != nil {
			return fmt.Errorf("writeRound3 E1 slot %d: %w", i, err)
		}
	}
	return nil
}

func readRound3(r io.Reader) (GilboaRound3, error) {
	var r3 GilboaRound3
	for i := 0; i < numGilboaBits; i++ {
		if _, err := io.ReadFull(r, r3.E0[i][:]); err != nil {
			return GilboaRound3{}, fmt.Errorf("readRound3 E0 slot %d: %w", i, err)
		}
	}
	for i := 0; i < numGilboaBits; i++ {
		if _, err := io.ReadFull(r, r3.E1[i][:]); err != nil {
			return GilboaRound3{}, fmt.Errorf("readRound3 E1 slot %d: %w", i, err)
		}
	}
	return r3, nil
}
