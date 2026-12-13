---
name: topay-pqc-research
description: Research post-quantum cryptography (PQC), lattice-based LWE parameters, NIST PQC standards (ML-KEM, ML-DSA), and security/audit requirements for TOPAY-Z512. Use when researching PQC algorithms, evaluating cryptographic security levels, or comparing TOPAY-Z512 against current standards.
---

# TOPAY-Z512 Post-Quantum Cryptography Research

Use this skill when conducting cryptographic research, security analysis, or standards alignment for **TOPAY-Z512**.

## Research Focus Areas

1. **Lattice-Based LWE & Parameter Security**
   - Verify `(N, Q, σ)` parameters against the target **≥512-bit classical / ~256-bit quantum** security level.
   - Check for known lattice-reduction attacks (BKZ, primal/dual attacks) and side-channel/timing-attack mitigations (constant-time operations).
2. **NIST PQC Standards Alignment**
   - Compare TOPAY-Z512 primitives (`keygen`, `encapsulate`, `decapsulate`, signatures) against **NIST FIPS 203 (ML-KEM / Kyber)** and **FIPS 204 (ML-DSA / Dilithium)**.
   - Identify opportunities for hybrid modes, standard interoperability, or parameter hardening.
3. **Blockchain & Reversible Transaction Cryptography**
   - Research quantum-safe PoS validator signature schemes, slashing-protection primitives, and cryptographic designs for reversible/refundable transactions.

## Workflow

1. **Inspect existing code & docs first**: Check `rust/`, `go/`, `js/`, and `docs/` before proposing changes.
2. **Verify against current standards**: Use `search_web` for up-to-date NIST PQC advisories, CVEs, or cryptanalysis papers.
3. **Document findings**: Summarize trade-offs (key size, ciphertext size, latency, security margin) clearly and tie recommendations directly to `project-idea.md` objectives.
