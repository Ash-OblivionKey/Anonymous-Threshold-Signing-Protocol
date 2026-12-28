# TSIG — Anonymous Threshold Signing Protocol

Research prototype. TSIG keeps one long-lived FROST group key and still outputs a standard Schnorr signature. Signers are admitted under fresh round pseudonyms. The share index is opened only to the other signers in the round, and each partial the coordinator receives is masked. Not production software.

The current protocol path is `internal/protocol/tsig` and `cmd/tsig-measure`. The older HTTP coordinator, signer, and issuer commands, the Groth16 revocation path, and the `results/*.csv` files from `make all` belong to the previous prototype.

---

## Prerequisites

**Go 1.24+.** The paper measurements used Go 1.25.6 and Cloudflare Circl v1.3.9.

```bash
go version
git clone https://github.com/Ash-OblivionKey/Anonymous-Threshold-Signing-Protocol.git
cd Anonymous-Threshold-Signing-Protocol
go mod download
```

---

## Tests

Run the current protocol tests:

```bash
go test ./internal/protocol/tsig
```

Those tests include dealer checks, Move 1 encoding length, Move 2 roster rejection, and honest signing rounds at `t=3` and at `t=n=5`.

`make test` still runs the previous prototype suite, including Groth16. That target is not the current TSIG signing round.

---

## Measurements

The paper reports local loopback timings. The measurement command prints sample means and sample standard deviations.

Issuance and admission setup costs:

```bash
go run ./cmd/tsig-measure issue 40
```

Dealer setup, admission, and signing-round costs at `n=16` and `t` in `{2,5,10,15}`:

```bash
go run ./cmd/tsig-measure 40
```

The default sample count of `go run ./cmd/tsig-measure` is 50. The paper used 40 samples.

The path is loopback inside one process. The local shuffle is bookkeeping for that loopback path. It is not a realization of anonymous broadcast. The prototype does not implement the public timeout wait `τ`.

`make all` still runs the previous prototype benchmarks and writes `results/*.csv`. Those files are not the current paper numbers.

---

## Reproducibility

Record these when reporting a new measurement run:

1. `git rev-parse HEAD` — commit hash
2. `go version` — toolchain
3. OS and machine
4. Command used — e.g. `go run ./cmd/tsig-measure 40`

The paper numbers remain the numbers in the paper. A new run on another machine is a new measurement.

---

## Documentation

| File | Contents |
|------|----------|
| [`docs/architecture.md`](docs/architecture.md) | Current construction, security model, and prototype path |

The paper is the normative specification of the games, the theorems, and the measured numbers.

---

*Experimental research code — not audited for deployment.*
