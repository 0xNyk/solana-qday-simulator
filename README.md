# solana-qday-simulator

Reproducible compiled Rust (`--release`) simulator proving **SIMD-0782** and `apfitzge/agave#23` (Q-Day Ed25519 cutover and two-stage DoS-safe post-quantum account recovery) end-to-end.

## What It Simulates

1. **Phase 1 (Pre-Q-Day State and Registry Commitment):** Initializes 5 legacy Ed25519 Solana account fixtures (Native SOL wallet, SPL Token USDC ATA, Token-2022 TransferFee ATA, Stake Account, BPF Loader Upgradeable ProgramData), commits 32-leaf SHA-256 Merkle roots (`TREE_HEIGHT = 5`) into `pq-key-registry` PDAs, and verifies pre-Q-Day Ed25519 transactions succeed 100% (5/5).
2. **Phase 2 (Snapshot and Q-Day Cutover):** Computes a deterministic SHA-256 ledger snapshot hash at slot `400,000,000` and flips `disable_ed25519_sigverify = true` and `enable_pq_registry_recovery = true`.
3. **Phase 3 (Adversarial DoS Verification):** Replays 1,000 post-Q-Day attack transactions (400 Ed25519 drains, 200 forged PQ signatures, 200 invalid Merkle proof depths, 200 valid PQ signatures with wrong Merkle roots) and verifies 100% rejection with **0 AccountsDB lookups** on all 800 Stage-1 drops.
4. **Phase 4 (Live Recovery Sweeps and Benchmarks):** Executes full SOL/SPL/Token-2022 sweeps and Stake/BPF Upgradeable authority rotations across **ML-DSA-44 (FIPS 204)**, **FN-DSA-512 (FIPS 206)**, and **SLH-DSA-SHA2-128s (FIPS 205)**, tests 8 KB vs 12 KB TxV2 wire caps, verifies post-recovery ledger invariants and replay-protection nonces, and benchmarks single-thread and 8-core parallel throughput (200ms slots).

## Quick Start

```bash
git clone https://github.com/0xNyk/solana-qday-simulator.git
cd solana-qday-simulator
cargo run --release
```

## Project Layout

- `src/registry.rs`: Exact SIMD-0782 / `pq-key-registry` SHA-256 domain separation, `CanonicalKeySet`, Merkle tree/proof builder, PDA derivation, and v1/v2 account codec.
- `src/accounts.rs`: Simulated `AccountsDb` with atomic lookup counter, deterministic snapshot hashing, and all 5 Solana account fixture types.
- `src/recovery_tx.rs`: Real Ed25519 (`ed25519-dalek`), ML-DSA-44 (`fips204`), FN-DSA-512 (`tide-fn-dsa`), and SLH-DSA-SHA2-128s (`fips205`) keygen, signing, verification, and TxV2 message encoding.
- `src/validator.rs`: Two-stage stateless/stateful SIMD-0782 validator recovery engine and state transition executor.
- `src/main.rs`: 4-phase runner, latency/throughput benchmark harness, and JSON/CSV exporter.

## Artifacts

- `report.md`: Full verified benchmark report and analysis.
- `qday_simulator_benchmark.png`: 2x2 dark-theme benchmark chart.
- `qday_sim_results.json`: Full machine-readable telemetry.
- `qday_sim_summary.csv`: Wire-size and 8 KB / 12 KB pass/fail matrix.

## Included Agave v5.0 & Registry Reference Artifacts

In addition to the standalone `cargo run --release` simulator at the repository root, this repository preserves the earlier Agave v5.0 and `pq-key-registry` reference patches:

- `agave-qday-recovery-engine.patch`: Agave v5.0 two-stage recovery engine and Q-Day feature gates (submitted as [apfitzge/agave#23](https://github.com/apfitzge/agave/pull/23)).
- `pq-key-registry-v2/` and `pq-key-registry-v2.patch`: Prototype registry v2 layout and tests.
- `SIMD-DRAFT-qday-cutover-and-two-stage-recovery.md`: Original SIMD draft (submitted as [SIMD-0782](https://github.com/solana-foundation/solana-improvement-documents/pull/782)).
- `simulator/`: Earlier Agave-coupled harness superseded by the standalone root crate.

## License

MIT
