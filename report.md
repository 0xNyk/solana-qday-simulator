# Solana Q-Day Cutover and Two-Stage PQ Recovery Simulator (SIMD-0782)

**Date:** December 20, 2026
**Environment:** Intel(R) Xeon(R) Processor (8 logical cores), `rustc 1.85.1`, `cargo run --release` (`opt-level = 3`, `lto = "thin"`, `codegen-units = 1`)
**Slot Model:** 200ms Solana slots (5 slots/sec)
**Spec Parity:** Byte-for-byte wire layout, SHA-256 domain separation, Merkle proof height (`TREE_HEIGHT = 5`, 32 leaves), and two-stage SigVerify rules matching **SIMD-0782** and `apfitzge/agave#23` (`runtime-transaction/src/qday_recovery.rs`).

![Q-Day Simulator Benchmark](qday_simulator_benchmark.png)

## 1. Executive Summary

This compiled Rust `--release` harness simulates the full 4-phase SIMD-0782 Q-Day cutover on one machine using real NIST post-quantum cryptographic crates (**FIPS 204 ML-DSA-44** via `fips204 0.4`, **FIPS 206 FN-DSA-512** via `tide-fn-dsa 0.5.0`, and **FIPS 205 SLH-DSA-SHA2-128s** via `fips205 0.5.0`) alongside **Ed25519** (`ed25519-dalek 2.2`).

- **Phase 1 (Pre-Q-Day State):** 5 legacy Ed25519 account fixtures (Native SOL wallet, SPL Token USDC ATA, Token-2022 TransferFee ATA, Stake Account, BPF Loader Upgradeable ProgramData) initialized and committed to `pq-key-registry` PDAs. Pre-Q-Day Ed25519 verification passed **5/5 (100.0%)**.
- **Phase 2 (Snapshot and Cutover):** Simulated ledger state frozen at snapshot slot `400,000,000` (SHA-256 state hash `04754b3ffd5b90abfb2c6faf4cdcc695db32d559ea5bbe17e830adb09db09e2e`) and Q-Day gates activated (`disable_ed25519_sigverify = true`, `enable_pq_registry_recovery = true`).
- **Phase 3 (Adversarial DoS Protection):** **1,000/1,000 (100.0%)** adversarial transactions rejected post-Q-Day. All **800** Stage-1 attacks (400 valid Ed25519 drain txs, 200 forged PQ sigs, 200 invalid Merkle proof depths) triggered **0 AccountsDB lookups**. Only the **200** cryptographically valid PQ signatures with unregistered Merkle roots reached Stage 2 and were cleanly rejected on `RegistryRootMismatch` (200 AccountsDB lookups).
- **Phase 4 (Simulated Recovery and Benchmarks):** All **5/5** account types were fully swept or authority-rotated to native SIMD-0759 PQ addresses under every scheme, post-recovery ledger invariants passed **100%**, and replay-protection nonce checks blocked **5/5 (100%)** replayed recovery transactions per scheme.

## 2. Phase 3: Adversarial and Stateful DoS Scorecard

| Attack Category | Total Txs | Rejected | Rejection Rate | AccountsDB Lookups | Rejection Stage |
|---|---:|---:|---:|---:|---|
| Legacy Ed25519 Drain Txs | 400 | 400 | 100.0% | **0** | Stage 1 (Stateless) |
| Forged PQ Signature Recovery Txs | 200 | 200 | 100.0% | **0** | Stage 1 (Stateless) |
| Invalid Merkle Proof Depth Txs (depth != 5) | 200 | 200 | 100.0% | **0** | Stage 1 (Stateless) |
| Valid PQ Sig + Wrong Merkle Root | 200 | 200 | 100.0% | **200** | Stage 2 (AccountsDB Root Check) |
| **Total** | **1,000** | **1,000** | **100.0%** | **200 (0 on Stage-1 drops)** | **Two-Stage Enforced** |

## 3. Recovery Wire Size Matrix: 8 KB (SIMD-0742) vs 12 KB (Solana 3.0)

Each recovery witness encodes: `key_set` (10 B canonical 3-scheme set) + `scheme_id` (2 B) + `key_index` (2 B) + `merkle_proof` (5 x 32 B = 160 B) + `public_key` + `signature`, prefixed by the 1 B TxV2 recovery discriminant (`0xFE`) plus the compiled TxV2 message.

- **FN-DSA-512 (`0x02`, padded 666 B sig):** Witness `1,737 B` -> **5/5 PASS at 8 KB**, **5/5 PASS at 12 KB**. (Note: under FN-DSA-R3-512 max 752 B sig, witness is `1,823 B`, also 5/5 PASS at 8 KB.)
- **ML-DSA-44 (`0x01`):** Witness `3,906 B` -> **5/5 PASS at 8 KB**, **5/5 PASS at 12 KB**.
- **SLH-DSA-SHA2-128s (`0x03`):** Witness `8,062 B` (leaving only `130 B` before discriminant under `8,192 B`) -> **0/5 PASS at 8 KB** (overflows by `39 B` to `125 B`), **5/5 PASS at 12 KB** (`3,971 B` to `4,057 B` headroom).

| Scheme | Account Type | Witness (B) | Message (B) | Total Wire (B) | 8 KB (8,192 B) | 12 KB (12,288 B) | Headroom 8 KB | Headroom 12 KB |
|---|---|---:|---:|---:|:---:|:---:|---:|---:|
| FN-DSA-512 (0x02) | Native SOL Wallet | 1,737 | 168 | 1,906 | PASS | PASS | +6,286 B | +10,382 B |
| FN-DSA-512 (0x02) | SPL Token ATA (USDC) | 1,737 | 238 | 1,976 | PASS | PASS | +6,216 B | +10,312 B |
| FN-DSA-512 (0x02) | Token-2022 ATA (TransferFee) | 1,737 | 254 | 1,992 | PASS | PASS | +6,200 B | +10,296 B |
| FN-DSA-512 (0x02) | Stake Account Authority | 1,737 | 212 | 1,950 | PASS | PASS | +6,242 B | +10,338 B |
| FN-DSA-512 (0x02) | BPF Upgradeable Authority | 1,737 | 196 | 1,934 | PASS | PASS | +6,258 B | +10,354 B |
| ML-DSA-44 (0x01) | Native SOL Wallet | 3,906 | 168 | 4,075 | PASS | PASS | +4,117 B | +8,213 B |
| ML-DSA-44 (0x01) | SPL Token ATA (USDC) | 3,906 | 238 | 4,145 | PASS | PASS | +4,047 B | +8,143 B |
| ML-DSA-44 (0x01) | Token-2022 ATA (TransferFee) | 3,906 | 254 | 4,161 | PASS | PASS | +4,031 B | +8,127 B |
| ML-DSA-44 (0x01) | Stake Account Authority | 3,906 | 212 | 4,119 | PASS | PASS | +4,073 B | +8,169 B |
| ML-DSA-44 (0x01) | BPF Upgradeable Authority | 3,906 | 196 | 4,103 | PASS | PASS | +4,089 B | +8,185 B |
| SLH-DSA-SHA2-128s (0x03) | Native SOL Wallet | 8,062 | 168 | 8,231 | **FAIL** | PASS | -39 B | +4,057 B |
| SLH-DSA-SHA2-128s (0x03) | SPL Token ATA (USDC) | 8,062 | 238 | 8,301 | **FAIL** | PASS | -109 B | +3,987 B |
| SLH-DSA-SHA2-128s (0x03) | Token-2022 ATA (TransferFee) | 8,062 | 254 | 8,317 | **FAIL** | PASS | -125 B | +3,971 B |
| SLH-DSA-SHA2-128s (0x03) | Stake Account Authority | 8,062 | 212 | 8,275 | **FAIL** | PASS | -83 B | +4,013 B |
| SLH-DSA-SHA2-128s (0x03) | BPF Upgradeable Authority | 8,062 | 196 | 8,259 | **FAIL** | PASS | -67 B | +4,029 B |

## 4. Two-Stage Latency and 8-Core Parallel Recovery Throughput

All measurements are from compiled Rust `--release` execution with warmup (500 single-thread iterations for FN-DSA-512 and ML-DSA-44, 100 iterations for SLH-DSA-SHA2-128s; 7 parallel `rayon` rounds per scheme).

| Scheme | Stage 1 p50 / p95 (us) | Stage 2 p50 / p95 (us) | Total p50 / p95 (us) | 1-Thread (tx/s) | 8-Core Parallel (tx/s) | Per 200ms Slot (50% CPU) | Per 200ms Slot (20% CPU) |
|---|---:|---:|---:|---:|---:|---:|---:|
| **FN-DSA-512 (0x02)** | 16.64 / 18.95 | 0.24 / 0.27 | **16.88 / 19.17** | 56,850.5 | **398,814.5** | **39,881** | **15,953** |
| **ML-DSA-44 (0x01)** | 97.56 / 102.62 | 0.24 / 0.28 | **97.81 / 102.88** | 10,141.0 | **79,292.1** | **7,929** | **3,172** |
| **SLH-DSA-SHA2-128s (0x03)** | 278.44 / 309.18 | 0.30 / 0.35 | **278.73 / 309.48** | 3,520.6 | **27,466.5** | **2,747** | **1,099** |

### Key Takeaways
1. **Stage 2 AccountsDB lookup overhead is negligible (`0.24-0.30 us` p50):** Over 98.5% of recovery verification time is pure stateless Stage 1 cryptography, proving that SIMD-0782's two-stage split eliminates stateful AccountsDB DoS at virtually zero cost to honest recovery transactions.
2. **SLH-DSA-SHA2-128s requires Solana 3.0's 12 KB cap:** At `8,062 B` witness size, SLH-DSA-SHA2-128s fails 100% of recovery transactions under SIMD-0742's `8,192 B` cap and passes 100% under `12,288 B`, confirming why SIMD-0782's `WireBudgetTier::Requires12Kb` classification is mandatory.
3. **Emergency Q-Day recovery throughput is not CPU-bottlenecked:** Even on an 8-core Xeon at 20% validator CPU budget, a single validator processes `3,172` ML-DSA-44 recoveries per 200ms slot (`15,858/sec`) or `15,953` FN-DSA-512 recoveries per 200ms slot (`79,763/sec`), and even hash-based SLH-DSA-SHA2-128s clears `1,099` recoveries per 200ms slot (`5,493/sec`).

## 5. Reproduction

```bash
cargo run --release
```

Outputs:
- `./qday_sim_results.json`
- `./qday_sim_summary.csv`
- `./qday_simulator_benchmark.png`
- `./report.md`
