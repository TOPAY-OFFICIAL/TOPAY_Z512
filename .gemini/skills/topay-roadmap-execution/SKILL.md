---
name: topay-roadmap-execution
description: Execute TOPAY-Z512 project targets from project-idea.md—cross-language parity (Rust, Go, JS/TS), fragmented-block architecture, canonical test vectors, and <50ms mobile latency benchmarks. Use when implementing features, running tests, or advancing Phases B–D.
---

# TOPAY-Z512 Roadmap & Target Execution

Use this skill when building, testing, or refactoring **TOPAY-Z512** toward the milestones in `project-idea.md`.

## Core Project Targets

- **Phase A (Core Crypto):** `keygen`, `encapsulate`, `decapsulate`, hashing, and keypair generation with canonical `test-vectors/`.
- **Phase B (Fragmented-Block Architecture):** Parallel block processing (`fragment.rs` in Rust + Go/JS parity) targeting **<50ms mobile latency** and 40%+ throughput gains.
- **Phase C (Blockchain Integration):** PoS consensus primitives, validator signatures with slashing protection, and reversible-transaction cryptography.
- **Phase D (Ecosystem SDK):** Consistent one-line payment, refund, and monitoring APIs across Rust (`crates.io`), Go modules, and JS/TS (`npm`).

## Execution Rules

1. **Cross-Language Parity:** Any new primitive or behavior change must be reflected across `rust/`, `go/`, and `js/` with matching canonical test vectors.
2. **Verify Everything:** Run the language-specific test suites (`cargo test`, `go test ./...`, `npm test` / `jest`) after edits.
3. **Benchmark Performance:** Measure latency and memory footprint for fragmentation and crypto operations to validate the `<50ms` mobile target.
4. **Keep Docs & CI in Sync:** Update `docs/` and `.github/` workflows when APIs or build steps change.
