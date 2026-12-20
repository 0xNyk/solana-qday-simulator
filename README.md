# Track 1: Live Agave v5.0 Q-Day Cutover Simulator & Two-Stage DoS-Safe Recovery Engine

End-to-end post-quantum emergency cutover implementation built on `apfitzge/agave` (`pq_tx_sdk_integration` @ `6f54b247`, branch `qday-cutover-recovery-engine`) and `solana-program/pq-key-registry` (`a1fb25a3`, branch `pq-key-registry-v2`).

![Agave v5.0 Q-Day Cutover Telemetry](./qday-cutover-chart.png)

## Deliverables

- `pq-key-registry-v2/` & `pq-key-registry-v2.patch`:
  - Payload-bound commit-reveal (`CreateV2`, `CommitAction`, `RevealUpdate`, `RevealClose`, `CancelCommit`) with configurable slot timelocks (`RegistryV2`, 162 B zero-copy layout).
  - Explicit SLH-DSA wire-budget tiering (`WireBudgetTier`, `EncodedKeySet::check_wire_budget`) catching the 8,062 B SLH-DSA-128s overflow under SIMD-0742 (8,192 B) and 192s/256s overflows under Solana 3.0 (12,288 B).
  - Safe PDA / protocol authority registration extension (`pda_authority.rs`) preserving `NotTopLevel` EOA spoof protection.
- `agave-qday-recovery-engine.patch` (from `/workspace/agave-pq-qday`, branch `qday-cutover-recovery-engine`):
  - Feature gates `qday_disable_ed25519` and `qday_registry_recovery` in `feature-set/src/lib.rs`.
  - Two-Stage DoS-Safe Q-Day Recovery Engine in `runtime-transaction/src/qday_recovery.rs` (real FIPS 204 ML-DSA-44 verification via `solana-typed-signature`, exact `pq-key-registry` SHA-256 Merkle hashing, zero AccountsDB I/O in Stage 1, snapshot-frozen Stage 2 lookup).
  - Q-Day Ed25519 hard-disable hooks in `perf/src/sigverify.rs` and `runtime/src/bank/check_transactions.rs`.
- `simulator/` & `qday-simulation-results.json`:
  - Compiled release-mode Rust simulator exercising the full Q-Day cutover lifecycle across 5 asset/authority classes (Native SOL, SPL Token, Token-2022, Stake authority, BPFLoaderUpgradeable authority), 10,000 adversarial DoS packets, and 1,500 PQ recovery transactions.
- `SIMD-DRAFT-qday-cutover-and-two-stage-recovery.md`: Publication-ready Solana Improvement Document draft.

## Measured Results Summary

| Benchmark / Check | Result |
|---|---|
| `pq-key-registry` v2 unit tests (`solana-pq-key-registry-interface`) | **17 / 17 passed** (+ `solana-pq-key-registry-program` checks clean) |
| Agave unit tests (`agave-feature-set`, `solana-runtime-transaction`, `solana-entry`) | **420 / 420 passed** (+ `solana-perf` `--lib` checks clean) |
| Post-Q-Day Ed25519 rejection (5 asset/authority classes) | **500 / 500 rejected (100.0%)** |
| Adversarial DoS flood (10,000 packets, 4 attack vectors) | **0 / 10,000 AccountsDB lookups (0.00%)** |
| Stage 1 reject latency (bad depth / non-canonical keyset / 8 KB overflow) | **0.04 to 0.05 us** (11.4M to 12.3M pkt/s/core) |
| Stage 1 reject latency (forged FIPS 204 ML-DSA-44 signature) | **90.38 us** mean, **99.08 us** p99 (11,058 pkt/s/core) |
| Real FIPS 204 ML-DSA-44 recovery (3,906 B witness) | **90.91 us** Stage 1 + **1.74 us** Stage 2 = **92.65 us** total (**10,782 tx/s/core**) |
| FN-DSA-R3-512 recovery (1,823 B witness, envelope verify) | **4.43 us** Stage 1 + **1.58 us** Stage 2 = **6.01 us** total |
| SLH-DSA-SHA2-128s (8,062 B witness) | **Blocked 100% under 8,192 B** / **Recovered 100% under 12,288 B** (23.34 us total) |
| v2 Commit-Reveal front-running hijack tests | **1,000 / 1,000 blocked (100.0%)** |

## Reproducible Commands

```bash
export PATH="/home/box/.rustup/toolchains/1.99.1-x86_64-unknown-linux-gnu/bin:$PATH"

# 1. Run pq-key-registry v2 tests and program check
cd /workspace/solana-pq-track1-qday-simulator/pq-key-registry-v2
cargo test -p solana-pq-key-registry-interface --all-features
cargo check -p solana-pq-key-registry-program

# 2. Run patched Agave v5.0 unit tests
export CARGO_TARGET_DIR=/workspace/agave-pq/target
cd /workspace/agave-pq-qday
cargo test -p agave-feature-set -p solana-runtime-transaction -p solana-entry --lib
cargo check -p solana-perf --lib

# 3. Run release-mode Q-Day Cutover Simulator
cd /workspace/solana-pq-track1-qday-simulator/simulator
cargo run --release
```
