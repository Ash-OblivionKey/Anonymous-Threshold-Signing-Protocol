# UMPC Cryptographic Test Vectors

**EXPERIMENTAL RESEARCH PROJECT — NOT FOR PRODUCTION USE**

This document gives **concrete hex values** for the BLS12-381 **pseudonym layer** so third-party implementations can cross-check `HashToG1` and scalar multiplication. Full `π_cred` / PS vectors require issuer keys and randomized signatures; regenerate those from the Go tests or extend `scripts/generate-pseudonym-vectors/`.

**Curve:** BLS12-381, G1 points in **compressed** form (48 bytes = 96 hex digits).  
**DST for `H_sid`:** `DST_UMPC_PSEUDONYM` = `UMPC_BLS12381_XMD:SHA-256_PSEUDONYM_` (see `internal/core/crypto/common/dst.go`).

---

## 1. Pseudonym reference (`H_sid`, `K`, `pid`)

**Scalar `k` (32 bytes, hex)** — test-only pattern; must be a valid BLS12-381 scalar:

```
0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20
```

**Session id `sid` (ASCII):**

```
UMPC_REF_VECTOR_SESSION_v1
```

**Computed in reference code as:**

- `H_sid = HashToG1(sid, DST_UMPC_PSEUDONYM)`
- `K = k * G1`
- `pid = k * H_sid`

**Expected compressed G1 hex (48 bytes each):**

| Value | Hex (96 chars) |
|-------|----------------|
| `H_sid` | `8eda351fc01d52559d3e28d2f789f0f0dc2a9562a36fd1de09720c7aafaa27b3ed1dd734d555e7f86288f06d162859c0` |
| `K` | `96a20bb9485ff6d8950955a629e8043a43775968ac133eb7b19c5f0389a2253676abdd6c86c7b68d38a1b7f6af8650e7` |
| `pid` | `93896f90531ab04207adca2a8392c2d278ab8a3305c193c6f6c8deaf64e9d43c54b660115b6540b22185bf7f27720c7c` |

**Regenerate:** from repo root,

```bash
go run ./scripts/generate-pseudonym-vectors
```

If output differs, the implementation’s `HashToG1`, generator, or scalar reduction does not match **github.com/cloudflare/circl** as used in this project.

---

## 2. Fiat–Shamir and credential message layout

| Item | Spec |
|------|------|
| Credential message input | `BuildCredentialMessageInput`: `K` (48 bytes) `\|\|` `expiry` (8 BE) `\|\|` `len(attrs)` (4 BE) `\|\|` `attrs` |
| `m` | `HashToScalar(message_input, DST_UMPC_CRED)` |
| `π_cred` challenge | See [architecture.md](architecture.md) §4.2 (includes `expiry` and `attrs` in the transcript) |

---

## 3. Automated tests

```bash
go test ./test/unit/zkproof/... -count=1 -short -v
go test ./test/unit/... -count=1 -short
```

**See also:** [architecture.md](architecture.md) §3.1, §4.2, §4.3, §4.6, §8.3.
