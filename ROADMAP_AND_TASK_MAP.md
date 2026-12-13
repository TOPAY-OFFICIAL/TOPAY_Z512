# TOPAY-Z512: 10-Year Post-Quantum Roadmap & Task Map

> [!NOTE]
> **Target:** A production-grade, **10+ year post-quantum cryptographic system** (NIST Level 5 / ≥256-bit quantum security) with `<50ms` mobile latency. **Rust** is the primary implementation; **Go** and **JS/TS** will follow once Rust is locked in.

---

## Architecture & Phase Flow

```mermaid
flowchart LR
    P1["Phase 1: Rust Core Hardening (DONE)"] --> P2["Phase 2: Signatures & Hashing"]
    P2 --> P3["Phase 3: Optimization & Fragmentation"]
    P3 --> P4["Phase 4: Security Audit & Test Vectors"]
    P4 --> P5["Phase 5: Go & JS/TS Parity"]
```

---

## Detailed Task Map

### Phase 1 — Rust Core Hardening (`COMPLETED`)

- [x] **1.1** Upgrade `rust/Cargo.toml` with `ml-kem = "0.2"`, `rand_core` (`getrandom`), `zeroize`, `subtle`, `sha3`.
- [x] **1.2** Replace demonstration KEM in `rust/src/kem.rs` with **NIST FIPS 203 ML-KEM-1024** (`OsRng`, `ZeroizeOnDrop`, `ConstantTimeEq`).
- [x] **1.3** Replace `OptimizedRng` (`Xoshiro256**` + `SystemTime`) in `rust/src/keypair.rs` with `OsRng`, `ZeroizeOnDrop`, and `ConstantTimeEq`.
- [x] **1.4** Update `rust/tests/integration_tests.rs` & `rust/examples/` and verify `cargo test` (20 unit + 8 integration passing).

---

### Phase 2 — Post-Quantum Signatures & Hashing (`COMPLETED`)

- [x] **2.1** Add **NIST FIPS 204 ML-DSA-87** (`ml-dsa` crate) for 256-bit quantum-safe digital signatures (`sign`, `verify`, validator keypairs).
- [x] **2.2** Audit `rust/src/hash.rs` to ensure **SHAKE256 / SHA3-512** with explicit domain separation (`TOPAY-Z512-v2`).
- [x] **2.3** Add unit & integration tests for ML-DSA-87 signing, verification, and malformed-signature rejection.

---

### Phase 3 — Performance Optimization & Fragmented-Block Architecture (`COMPLETED`)

- [x] **3.1** Add `criterion` benchmarks in `rust/benches/` for `keygen`, `encapsulate`, `decapsulate`, `sign`, `verify`, and `fragment`.
- [x] **3.2** Optimize `rust/src/fragment.rs` for parallel block processing (targeting `<50ms` mobile latency and 40%+ throughput).
- [x] **3.3** Profile memory allocations and ensure zero-copy / stack-bounded hot paths where possible.

---

### Phase 4 — Security Audit & Canonical Test Vectors (`COMPLETED`)

- [x] **4.1** Run `crypto-allowlist-scan` across `rust/` to confirm zero legacy/weak primitives remain.
- [x] **4.2** Generate canonical Known-Answer Tests (KATs) in `test-vectors/` (ML-KEM-1024, ML-DSA-87, SHAKE256, `fragment`).
- [x] **4.3** Update `docs/design_spec.md` and `docs/api_reference.md` to reflect NIST Level 5 parameters and benchmarks.

---

### Phase 5 — Cross-Language Parity (`Go` & `JS/TS` — Deferred)

- [ ] **5.1** Update `go/` (`cloudflare/circl` or equivalent ML-KEM-1024 / ML-DSA-87) to match Rust's wire format and pass `test-vectors/`.
- [ ] **5.2** Update `js/` (WASM-compiled Rust core + TypeScript wrapper) to match Rust's API and pass `test-vectors/`.
