# solana-qday-simulator

Reproducible compiled Rust (`--release`) local simulator of **SIMD-0782** and `apfitzge/agave#23` (Q-Day Ed25519 cutover and two-stage DoS-safe post-quantum account recovery), end to end. It isn't a validator or a network test.

## What It Simulates

1. **Phase 1 (Pre-Q-Day State and Registry Commitment):** Initializes 5 legacy Ed25519 Solana account fixtures (Native SOL wallet, SPL Token USDC ATA, Token-2022 TransferFee ATA, Stake Account, BPF Loader Upgradeable ProgramData), commits 32-leaf SHA-256 Merkle roots (`TREE_HEIGHT = 5`) into `pq-key-registry` PDAs, and verifies pre-Q-Day Ed25519 transactions succeed 100% (5/5).
2. **Phase 2 (Snapshot and Q-Day Cutover):** Computes a deterministic SHA-256 ledger snapshot hash at slot `400,000,000` and flips `disable_ed25519_sigverify = true` and `enable_pq_registry_recovery = true`.
3. **Phase 3 (Adversarial DoS Verification):** Replays 1,000 post-Q-Day attack transactions (400 Ed25519 drains, 200 forged PQ signatures, 200 invalid Merkle proof depths, 200 valid PQ signatures with wrong Merkle roots) and verifies 100% rejection with **0 AccountsDB lookups** on all 800 Stage-1 drops.
4. **Phase 4 (Simulated Recovery Sweeps and Benchmarks):** Executes full SOL/SPL/Token-2022 sweeps and Stake/BPF Upgradeable authority rotations across **ML-DSA-44 (FIPS 204)**, **FN-DSA-512 (FIPS 206)**, and **SLH-DSA-SHA2-128s (FIPS 205)**, tests 8 KB vs 12 KB TxV2 wire caps, verifies post-recovery ledger invariants and replay-protection nonces, and benchmarks single-thread and 8-core parallel throughput (200ms slots).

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

## Phase 5: CRQC Time-to-Drain vs SIMD-0782 Emergency Cutover

`src/crqc.rs` models at-rest Ed25519 key harvesting with 4 cited 2026 presets and compares the time to drain the top-K exposed keys against the 200ms slots (5 slots/s) SIMD-0782 needs for cutover activation (1 slot) plus one ML-DSA-44 recovery tx per target at the measured 20% block budget. Results go to stdout and `qday_sim_results.json` (`phase5_time_to_drain`).

| Preset | Source | Fleet | Logical qubits | s/key | Keys/day |
|---|---|---|---|---|---|
| `Babbush2026_SinglePrimed` | arXiv:2603.28846 (Mar 30, 2026) | 1 machine, <500k physical superconducting qubits | 1,200-1,450 | ~540 (9 min primed) | 160 |
| `Khattar2026_ClassicalFleet_n37` | arXiv:2612.13694 (Dec 8, 2026) | 37 machines, classical networking only | 1,457/machine | ~21 (1 WPA, reusable primed state) | ~4,114 |
| `Khattar2026_QuantumFleet_n13` | arXiv:2612.13694 (Dec 8, 2026) | 13 pre-key quantum-linked machines (<=41 fleet WPAs, >15x fewer) | 1,457/machine | ~21 | ~4,114 |
| `Khattar2026_SlowClock_100x` | arXiv:2612.13694 (Dec 8, 2026) | 100x slower neutral-atom / ion-trap fleet | 1,457/machine | ~2,100 | ~41.1 |

Sample output (default tiers: top-100 authorities/treasuries, top-1,000, top-10,000 EOAs):

```
preset                           targets     drain_h   drain_d   drain_slots  cut_slots
Babbush2026_SinglePrimed           10000     1500.00     62.50      27000000          5
Khattar2026_ClassicalFleet_n37       100        0.58      0.02         10500          2
Khattar2026_ClassicalFleet_n37     10000       58.33      2.43       1050000          5
Khattar2026_SlowClock_100x         10000     5833.33    243.06     105000000          5
```

Takeaway: a reusable n=37 classical fleet drains the top-100 authorities in ~35 minutes and the top-10,000 EOAs in ~2.4 days. On-chain recovery capacity is not the constraint (a few slots); the real limit is how fast SIMD-0782 activation can be decided and shipped once a CRQC exists. Slot counts assume cutover starts the moment the CRQC comes online and exclude governance and release lead time.

Citations: Babbush et al., arXiv:2603.28846 (2026); Khattar, Zalcman, Ekera, Babbush, Gidney, arXiv:2612.13694 (2026).
