# TSIG: Architecture and Security Model

## What this project is

This is a cryptographic systems paper artifact. The goal is a cryptographic result, not a deployed system.

**In scope:**

- Formal definitions and proofs for coordinator unlinkability, index-set hiding, admission soundness, issuer privacy, and threshold unforgeability
- Concrete construction: PS-2 credentials, round pseudonyms, one-time dealer setup, and fixed-key FROST
- Go prototype that checks honest-round correctness of that construction
- Local prototype measurements of that construction

**Out of scope:**

- Deployment, production hardening, and network security
- A realized anonymous-broadcast network
- Dummy or cover traffic
- Revocation and Groth16

The implementation exists to check the construction. The paper remains the normative specification of the games, the theorems, and the measured numbers.

---

## TSIG scope

TSIG, Anonymous Threshold Signing Protocol, keeps one long-lived FROST group key and still outputs a standard Schnorr signature.

```
TSIG = PS-2 admission under a fresh round pseudonym
     + one-time dealer sharing of a fixed FROST key
     + three-move signing with hidden share indices and masked partials
```

The scheme is
`Π = (Setup, Issue, KeyDistribute, SignRound, Verify)`.

| Layer | Curve | Technology |
|-------|-------|------------|
| Credential issuance | BLS12-381 | Two-attribute Pointcheval–Sanders signatures |
| Round admission | BLS12-381 | `pid_i = k_i H_roundid`, compact joint Fiat–Shamir proof |
| Key setup | Ristretto255 | One honest dealer, Feldman `VSS`, long-lived shares |
| Signing | Ristretto255 | FROST(ristretto255, SHA-512) of RFC 9591, with TSIG binding and masks |
| Output | Ristretto255 | Standard Schnorr signature `(R, z)` |

The credential scalar `k_i` is independent of the FROST share `s_{j_i}`. The share index `j_i` is a long-lived FROST index. It is not placed in the credential.

---

## 1. System overview

RFC 9591 FROST lets any `t` of `n` signers produce one Schnorr signature under one group key. The coordinator that relays that round records the share index, and the share index stays fixed from round to round.

TSIG keeps `pk^{FROST}` fixed. Each signer is admitted under a fresh pseudonym. The share index is sent only to the other signers in the round. Each partial the coordinator receives is masked. The masks cancel, and the coordinator outputs a standard Schnorr signature.

The coordinator is a relay. It holds no FROST share, no credential scalar, no issuer secret, and no index map. It does not address a signer by a long-lived share index. It receives `pk^{FROST}` and `VSS`.

### 1.1 Parties

- **Issuer.** Issues one PS-2 credential to each signer. Issuance uses one public pair `(attr, epoch)` for every signer.
- **Dealer.** Generates the FROST sharing once, assigns share indices by a random permutation, and delivers each share and `VSS` on a confidential and authenticated channel that does not pass through the coordinator. The dealer then erases the polynomial, the shares, and the index map.
- **Signer.** Holds a credential, one long-lived share, and `VSS`. The signer checks that share against `VSS`. In a round, the signer decides locally whether to post Move 1, then posts the peer openings and a masked partial if it is on the roster.
- **Coordinator.** Broadcasts `(roundid, msg)`, admits Move 1 messages, publishes the roster and the Move 2 bag, and aggregates the masked partials.

### 1.2 Design rules

1. The group key stays fixed. Verifiers keep one long-lived `pk^{FROST}`.
2. The coordinator must not accumulate a participation log from share indices.
3. Signers in the same round still learn the admitted pseudonyms and the share indices.
4. The excluded topology is a coordinator that is also a signer.

---

## 2. Protocol flow

The signing round uses `2 ≤ t ≤ n`. Coordinator unlinkability and index-set hiding are claimed for `2 ≤ t ≤ n-1`, on a round in which exactly `t` signers post Move 1.

The construction permits concurrent rounds on distinct `roundid` values. The unlinkability games cover sequential signing queries.

```
Coordinator broadcasts (roundid, msg) to all n signers.
Each signer records roundid in a lifetime replay cache.

Move 1. Each participating signer posts
        M_1 = (pid, π_cred, epk, D, E, C)
        through anonymous broadcast.
        The coordinator keeps the messages that pass AdmVerify.
        The roster is formed only when exactly t such messages
        with distinct pseudonyms arrive before timeout τ.

Move 2. Each roster signer rechecks the roster and encrypts
        the opening (j_i, r_i) to each other roster signer.
        The coordinator publishes the shuffled bag.

Move 3. Each roster signer opens the bag, reconstructs the
        index set S, computes a FROST partial, and posts
        (pid_i, z̃_i).
        The coordinator sums the masked partials, checks
        the Schnorr equation, and outputs (R, z) or ⊥.
```

Signer posts of each move go through ideal anonymous broadcast `F_abc`. The theorems assume that functionality. A deployed mix network is not shown here to realize `F_abc`.

The prototype path is loopback inside one process. The local shuffle is an internal step of that loopback path, and it is not a realization of `F_abc`. The prototype does not implement the public timeout wait `τ`.

### 2.1 Replay, timeout, and abort

Each honest signer keeps a replay cache for the signer's lifetime. On receiving `(roundid, msg)`, a signer that has already recorded that identifier posts no Move 1 message. The recorded identifier stays in the cache if the round later aborts. A retry uses a new `roundid`.

`Setup` fixes a public timeout `τ`. Every roster wait and every Move 2 or Move 3 wait uses that same `τ`. A signer that has posted Move 1 and receives no roster within `τ` erases its round state and posts nothing further for that identifier. A roster signer that receives no Move 2 bag within `τ` does the same.

A roster abort names no pseudonym. A missing-tuple abort names each roster pseudonym that posted fewer than `t-1` Move 2 tuples. Any other Move 2 abort names no pseudonym. A missing Move 3 partial names each missing pseudonym of that round. A failed aggregate check names no pseudonym.

### 2.2 Move 1

On receiving `(roundid, msg)`, each signer stores `msg` with `roundid`. A participating signer then derives the fresh pseudonym and posts one Move 1 message.

The admission proof shows one hidden scalar `k_i` that derives `pid_i = k_i H_roundid` and that satisfies the credential. The proof does not contain the share index. The admission proof does not bind `msg`. The message is bound later by the KDF, the AEAD associated data, `H_1`, and `H_2`.

Before the roster exists, the admission message carries the ephemeral DH key, the FROST nonce commitments `(D_i, E_i)`, and a commitment `C` to `j_i` under a fresh opening `r_i`. The joint proof is compact Fiat–Shamir: the commitments `A_gt` and `A_pid` are not sent, and the verifier reconstructs them.

The coordinator and every admitted signer run `AdmVerify` on each Move 1 message. The coordinator keeps the messages that pass that check. The roster is formed only when that collection contains exactly `t` messages with distinct pseudonyms before `τ`. The roster is those `t` messages, sorted by the compressed encoding of `pid`, and it is broadcast to all `n` signers. A signer whose Move 1 message is absent from the roster posts no further message for that `roundid`.

### 2.3 Move 2

Every roster signer verifies every admission proof in the roster. The roster signers derive pairwise keys from the ephemeral DH keys. The KDF input includes `roundid`, the roster, `msg`, the DH encoding, and the two pseudonyms. They post AES-256-GCM ciphertexts opening `(j_i, r_i)`. Each labeled tuple is `(pid_i, pid_m, CT)`. Within one round, each ordered pair encrypts once, and the two directions use the distinct nonces `0^11 || 0` and `0^11 || 1`.

The coordinator publishes the shuffled bag returned by `F_abc` to all `n` signers only when every roster pseudonym has posted exactly `t-1` tuples, each labeled by that pseudonym and one other roster pseudonym, with no repeated ordered pair. A signer outside the roster ignores the published bag.

### 2.4 Move 3

Each roster signer opens the published bag, checks the index commitments, reconstructs `S`, and computes the FROST partial `z_i`. On each pair, one signer adds the edge mask and the other subtracts it, so `∑_i Δ_i = 0`. The posted value is `z̃_i = z_i + Δ_i`. After posting, the signer erases its round state, including the nonces, and never reuses those nonces.

The coordinator requires exactly one partial `(pid_m, z̃_m)` for each roster pseudonym. It recomputes `R` from the roster, sums the `t` masked partials into `z`, checks the Schnorr equation under `pk^{FROST}`, and outputs `(R, z)` or aborts. In an honest round with `R = 0`, every roster signer posts no partial, and the coordinator names those missing pseudonyms.

RFC 9591 computes the binding factor from the group public key, the message, the commitment list, and the share index. TSIG `H_1` hashes the round pseudonym, `msg`, and `B_pid`. `B_pid` carries every roster commitment `(D, E)`, together with the round pseudonym and the index commitment `C`.

### 2.5 Verification

`Verify(pk^{FROST}, msg, (R, z))` is standard Schnorr verification on Ristretto255. It accepts if and only if `z G_r = R + c_sig pk^{FROST}`, where `c_sig` is the RFC 9591 challenge `H_2` on the RFC encodings of `R`, `pk^{FROST}`, and `msg`.

---

## 3. Setup and issuance

### 3.1 Setup

The construction `Setup` takes the public strings `attr` and `epoch` and the public timeout `τ`. It rejects an empty `epoch`. It samples PS-2 issuer keys from `(Z_p^*)^3`. Every signer uses the same `(attr, epoch)`, so the credential carries no signer-specific attribute.

The prototype `Setup` takes `attr` and `epoch` only. Prototype public parameters store that pair and do not store `τ`.

### 3.2 Issuance

The signer samples `k_i`, sends `K_i = k_i G_1` with a proof of knowledge, and receives a blind PS-2 signature on `(k_i, m_2)`. The issuer sees `K_i` and does not see `k_i`. The construction sends `(K_i, π_k)` on an authenticated channel. The prototype runs issuance as a local function call.

### 3.3 Key distribution

`KeyDistribute` is a one-time dealer setup for `2 ≤ t ≤ n`. The dealer is honest and distinct from the coordinator.

The dealer samples a degree-`(t-1)` polynomial `f`, forms the Feldman verification vector `VSS`, and sets `pk^{FROST} = VSS[0]`. If that key is the identity, setup aborts and no signer keeps a share. The dealer samples a random permutation `π` and sets `j_i = π(i)`. It sends `(j_i, f(j_i))` and `VSS` to signer `i`. Signer `i` checks `j_i ∈ [n]` and the Feldman equation against `VSS`. A failed check aborts setup for every signer, and no signer keeps a share from that setup. The dealer then erases `f`, every share, and `π`.

The coordinator receives `pk^{FROST}` and `VSS` only. The coordinator and every other signer learn `PK_j` for each index `j`. They do not learn which signer holds `j`. The dealer learns `f(0)` and the index map.

In the construction, dealer shares and `VSS` travel on confidential and authenticated channels that do not pass through the coordinator. The prototype is one process. `KeyDistribute` returns the shares in memory, checks each share against `VSS`, and zeros the polynomial coefficients.

---

## 4. Security model

The paper states five games. Their adversaries are separate.

| Claim | Adversary | Main assumptions |
|-------|-----------|------------------|
| Admission soundness, and one credential, one pseudonym | Malicious coordinator; corrupt credentials; honest issuer | PS assumption and DLOG in `G_1`; ROM |
| Issuer privacy | Malicious issuer; honest signers; no relay transcript | DLOG in `G_1`; ROM |
| Coordinator unlinkability of the relay transcript | Malicious coordinator; honest dealer; honest issuer; every signer honest; ideal `F_abc`; hidden index map; `2 ≤ t ≤ n-1`; sequential queries; exactly `t` Move 1 posts | Admission soundness; DDH in `G_R`; XDH in `G_1`; AES-256-GCM; ROM |
| Challenge index-set hiding | Same trust assumptions as coordinator unlinkability | Admission soundness; DDH in `G_R`; AES-256-GCM; ROM |
| Threshold unforgeability | Malicious coordinator; malicious issuer; at most `t-1` statically corrupt signers; honest dealer | AOMDL in `G_R`, in the ROM, after one-time dealer setup |

Coordinator unlinkability means that, for a fresh round identifier, the relay transcript does not show which signers participated. Challenge index-set hiding means that the same coordinator view does not reveal the challenge index set. The relay transcript is the `F_abc` outputs, the published roster, the published Move 2 bag, the output, and the abort.

The unlinkability games cover sequential signing queries. Concurrent unlinkability is outside those games. A local participation decision that produces any Move 1 count other than `t` aborts at roster formation, and that abort is outside those two games. Unforgeability covers interleaved sessions. The theorems assume that each honest signer retains its replay cache. Loss of the cache is outside the games.

### 4.1 Cases outside the theorems

- The coordinator holds a FROST share, or is a signer.
- The dealer or the issuer colludes with the coordinator, or is the coordinator.
- One or more signers later report a local view to the coordinator.
- A fully malicious signer watermarks a nonce or a timing pattern.
- `F_abc` is broken, or the coordinator sees the inputs to `F_abc`.
- Timing, addresses, message size, and availability against a weak realization of `F_abc`.
- Hiding `S` from the roster signers.
- A round in which the number of Move 1 posts is not exactly `t`.
- Concurrent unlinkability.

Unlinkability remains open when the coordinator is a signer, and when one signer later reports its local view to the coordinator.

---

## 5. Encodings and domain separation

The current prototype encodings are:

| Object | Size |
|--------|------|
| Pseudonym | 48 B |
| Compact admission proof | 160 B |
| Move 1 message | 336 B |
| Move 2 ciphertext | 52 B |
| Move 2 labeled tuple | 148 B |
| Move 2 bag | `148 t (t-1)` B |
| Move 3 post | 80 B |
| Aggregate signature | 64 B |

The setup pair `(attr, epoch)` is public and is not sent in the Move 1 message. Compact Fiat–Shamir omits the reconstructed commitments. An index is a 4-byte big-endian integer. A Ristretto255 element or scalar is 32 bytes.

Domain-separation strings of the current prototype:

| Oracle | String |
|--------|--------|
| `HashToG` | `TSIG-V1-BLS12381G1_XMD:SHA-256_SSWU_RO_PSEUDONYM_` |
| `HashToS` | `TSIG-V1-BLS12381_XMD:SHA-256_ATTR_` |
| Issuance proof | `TSIG-V1-ISSUE_` |
| Admission challenge | `TSIG-V1-ADMIT_` |
| Index commitment | `TSIG-V1-COMMIT_` |
| Binding factor `H_1` | `TSIG-V1-RISTRETTO255_BIND_` |
| Mask hash | `TSIG-V1-MASK_` |
| Pairwise KDF | `TSIG-V1-KDF_` |
| `H_2` | RFC 9591 `H_2`; context `FROST-RISTRETTO255-SHA512-v1` |

---

## 6. Current implementation

The current protocol path is:

```
internal/protocol/tsig/     issuance, dealer setup, admission, three-move round, measurement timers
cmd/tsig-measure/           measurement command
```

`SignRound` in that package runs one honest loopback round. The local shuffle is bookkeeping for loopback delivery. It is not a realization of `F_abc`. The prototype does not implement the public timeout wait `τ`. The prototype checks honest-round correctness. It does not check the unlinkability theorems.

The older HTTP coordinator, signer, and issuer commands, and the Groth16 revocation path, belong to the previous prototype. They are not the current TSIG signing round.

A reference run of issuance and the signing round checks that an honest round outputs a signature at `t=3` and at `t=n=5`. The protocol allows `t=n`. The unlinkability claim requires `t ≤ n-1`.

---

## 7. Status

This document describes the current TSIG construction and the current prototype path.

The previous architecture note, dated 2026-04-28, described admission-only unlinkability, coordinator-held dealer shares, and `KeyShareIndex` in the credential. That note does not describe the current protocol.
