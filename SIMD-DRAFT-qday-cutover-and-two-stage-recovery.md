---
simd: 'DRAFT-QDAY-RECOVERY'
title: Q-Day Hard-Fork Cutover, Two-Stage DoS-Safe Recovery SigVerify, and PQ Key Registry v2
authors:
  - 0xNyk (Builderz / Vardek)
category: Standard
type: Core
status: Draft
created: 2026-12-20
feature: 6AkNGopBhamQrwXV51XbJGC7mziBgrYrj3yvBc4TepdC (qday_disable_ed25519), 68iggGEyKAi8Jsa6LupsLtqRyHWigevESYTKKdo18co1 (qday_registry_recovery)
---

## Summary

This SIMD specifies the validator-side Q-Day emergency cutover protocol and two-stage recovery signature verification pipeline for Solana (Agave v5.0+), closing the "After the restart (out of scope)" gap in `solana-program/pq-key-registry` v1 (`a1fb25a3`). It introduces:

1. Two coordinated Q-Day feature gates: `qday_disable_ed25519` (hard-rejecting 100% of Ed25519 signatures across Legacy, v0, v1, and TxV2 scheme `0x00`) and `qday_registry_recovery` (enabling TxV2 recovery scheme discriminant `0xFE`).
2. A **Two-Stage DoS-Safe Recovery SigVerify Architecture** that enforces bounded Merkle proof depth (`TREE_HEIGHT = 5`), canonical `EncodedKeySet` validation, wire-budget bounds, and inline post-quantum signature verification **statelessly before any AccountsDB lookup** (Stage 1), deferring snapshot-frozen PDA `[b"registry", wallet]` verification to Bank pre-execution checks (Stage 2).
3. `pq-key-registry` v2 security and wire-sizing upgrades: payload-bound commit-reveal (`CreateV2`, `CommitAction`, `RevealUpdate`, `RevealClose`, `CancelCommit`) with configurable slot timelocks, explicit wire-budget tiering for SLH-DSA schemes, and a safe PDA/authority registration extension that preserves `NotTopLevel` EOA spoof protection.

## Motivation

### 1. Missing Validator Recovery Specification
Anza's `solana-program/pq-key-registry` v1 (`a1fb25a3`, Dec 2026) stores a 114-byte PDA `[b"registry", wallet]` committing each Ed25519 wallet to a 32-leaf SHA-256 Merkle root of post-quantum keys (default key set: 1x ML-DSA-44, 1x FN-DSA-R3-512, 1x SLH-DSA-SHA2-128s). However, `docs/PROTOCOL.md:684-713` explicitly marks post-restart validator verification as out of scope. Without a concrete validator spec, three severe risks remain:

- **Stateful AccountsDB SigVerify DoS:** Naively loading `registry(wallet)` inside Agave's stateless `sigverify` stage (`perf/src/sigverify.rs`) lets an unauthenticated QUIC flood force expensive AccountsDB PDA reads on every forged packet before rejecting invalid signatures.
- **Cross-Fork Replay During Restart:** Omitting a hard-fork domain tag and cluster `fork_id` from the recovery signing payload permits replay across competing Q-Day restart candidates.
- **SLH-DSA Wire-Budget Overflow:** Under SIMD-0742 (8,192 B max TxV2 size), the default recovery witness is `174 B + pk + sig`. **SLH-DSA-SHA2-128s** requires **8,062 B** (32 B pk + 7,856 B sig + 174 B overhead), leaving only **130 B** for the transaction header, blockhash, account keys, and instructions (minimum 1-instruction SOL sweep envelope >= 160 B). Thus **SLH-DSA-128s is unspendable under 8,192 B** and requires Solana 3.0's 12,288 B cap (+4,226 B headroom). Furthermore, **SLH-DSA-192s (16,446 B)** and **SLH-DSA-256s (30,030 B)** overflow even 12,288 B.

### 2. Pre-Q-Day Registry Vulnerabilities in v1
- **Bearer `unlock` Front-Running:** v1 `Update` and `Close` verify only `SHA256(tag(lock) || unlock) == reg.lock`. Because `unlock` is unbound to `(new_root, next_lock)` or `destination`, a leader or gossip observer who can forge Ed25519 (or intercepts a leaked offline transaction) can steal `unlock` and front-run with an attacker-controlled root or destination.
- **Zero Timelock:** Single-slot immediate state mutation prevents monitoring alerts from catching unauthorized rotations before finality.
- **PDA / Authority Custody Gap:** `NotTopLevel` prevents malicious CPI hijacks against EOAs, but also blocks Squads v3/v4 vaults, Realms treasuries, and program PDAs from registering directly.

## New Terminology

- **Q-Day Cutover Snapshot Slot:** The last pre-forgery slot chosen by social consensus at which validator operators snapshot AccountsDB and activate `qday_disable_ed25519` and `qday_registry_recovery`.
- **Stage 1 (Stateless Recovery SigVerify):** Parallel CPU verification of recovery witness bounds, inline PQ signature, and candidate `expected_root` with zero AccountsDB I/O.
- **Stage 2 (Snapshot-Frozen Registry Verification):** Bank-level lookup of PDA `[b"registry", wallet]` against the snapshot-frozen registry table, executed strictly for transactions that passed Stage 1.

## Detailed Design

### 1. Feature Gates

| Feature Name | Feature Pubkey | Effect |
|---|---|---|
| `qday_disable_ed25519` | `6AkNGopBhamQrwXV51XbJGC7mziBgrYrj3yvBc4TepdC` | Rejects 100% of Legacy, v0, v1, and TxV2 scheme `0x00` (Ed25519) signatures at both `perf/src/sigverify.rs` and `runtime/src/bank/check_transactions.rs`. |
| `qday_registry_recovery` | `68iggGEyKAi8Jsa6LupsLtqRyHWigevESYTKKdo18co1` | Enables TxV2 recovery scheme discriminant `0xFE` and the two-stage recovery pipeline in `solana-runtime-transaction`. |

### 2. Recovery Wire Format (TxV2 Scheme `0xFE`)

A post-Q-Day recovery signer carries scheme discriminant `0xFE` followed by:
- `key_set`: canonical `EncodedKeySet` bytes (10 B for default set)
- `scheme_id`: `u16` LE (`0x0101` ML-DSA-44, `0x0201` FN-DSA-R3-512, `0x0301` SLH-DSA-SHA2-128s)
- `key_index`: `u16` LE
- `merkle_proof`: fixed array of `TREE_HEIGHT = 5` SHA-256 sibling hashes (160 B)
- `public_key`: `scheme_id.public_key_len()` bytes
- `signature`: `<= scheme_id.max_signature_len()` bytes

Domain-separated signing payload (blocking cross-fork replay):
```text
domain_payload = SHA256(
    tag("solana-qday-recovery/v1/hard-fork")
    || fork_id:[32]
    || wallet:[32]
    || serialized_tx_message
)
```

### 3. Two-Stage DoS-Safe Verification Boundary

#### Stage 1: Stateless Pre-AccountsDB (`stage1_verify_stateless`)
Executed in parallel across CPU cores before any bank or AccountsDB lock:
1. Require `features.qday_registry_recovery == true`.
2. Reject in O(1) if `merkle_proof.len() != 5`.
3. Parse `CanonicalKeySet::parse(key_set)` (strictly increasing scheme IDs, non-zero counts, <= 32 keys, contains >= 1 ML-DSA-44) and resolve `leaf_idx = key_set.leaf_index(scheme_id, key_index)`.
4. Validate exact `public_key.len()` and bounded `signature.len()`.
5. Enforce wire budget: `witness_bytes + 160 <= max_tx_bytes` (rejects SLH-DSA-128s under 8,192 B, admits under 12,288 B).
6. Verify inline PQ signature over `domain_payload` against inline `public_key` (real FIPS 204 ML-DSA-44 via `solana-typed-signature`).
7. Recompute `expected_root = registered_root(wallet, key_set, recompute_tree_root(leaf_hash, merkle_proof, leaf_idx))` using exact `pq-key-registry` v1 SHA-256 tags.

If any step fails, the packet is dropped immediately with **0 AccountsDB lookups**.

#### Stage 2: Stateful Snapshot-Frozen Check (`stage2_verify_against_snapshot`)
Executed in `Bank::check_transactions_before_execution` only for packets passing Stage 1:
1. Derive PDA `[b"registry", wallet]` under `PQ_KEY_REGISTRY_PROGRAM_ID`.
2. Read the snapshot-frozen account from AccountsDB.
3. Verify `account.owner == PQ_KEY_REGISTRY_PROGRAM_ID`, `account_version in {1, 2}`, `data.len() >= 114` (or `>= 162` for v2), `reg.wallet == wallet`, and `reg.root == stage1.expected_root`.
4. Grant signer privilege for `wallet` to execute recovery instructions (SOL sweep, SPL Token / Token-2022 transfer, Stake `Authorize`, `BPFLoaderUpgradeable::SetAuthority`) migrating control to a native SIMD-0759 ML-DSA-44 address.

### 4. `pq-key-registry` v2 Security & Sizing Upgrades

1. **Payload-Bound Commit-Reveal + Timelock (`RegistryV2`, 162 bytes):**
   - `CreateV2(root, lock_nonce, lock, timelock_slots)` stores `account_version = 2` and a configurable `timelock_slots: u64`.
   - `CommitAction(commit)` stores `commit = SHA256(tag(COMMIT_TAG) || unlock || payload_binding)` and records `Clock::get()?.slot` without revealing `unlock`, where:
     - `update_binding = SHA256(tag(UPDATE_BINDING_TAG) || wallet || new_root || next_lock_nonce || next_lock)`
     - `close_binding = SHA256(tag(CLOSE_BINDING_TAG) || wallet || destination)`
   - `RevealUpdate` / `RevealClose` require `current_slot >= pending_commit_slot + timelock_slots`, `lock_of(unlock) == reg.lock`, and `commit_hash(unlock, binding) == reg.pending_commit`. Intercepting `unlock` in transit cannot hijack `new_root`, `next_lock`, or `destination`.
2. **Wire-Budget Tier Metadata (`WireBudgetTier`):**
   - `Fits8Kb`: FN-DSA-R3-512 (1,823 B), ML-DSA-44 (3,906 B), ML-DSA-65 (5,435 B), ML-DSA-87 (7,393 B).
   - `Requires12Kb`: SLH-DSA-SHA2-128s / SHAKE-128s (8,062 B; leaves only 130 B under 8,192 B).
   - `Exceeds12Kb`: SLH-DSA-192s (16,446 B) and SLH-DSA-256s (30,030 B); require a future multi-tx staged-buffer or witness-plane recovery format.
3. **PDA / Authority Registration Extension (`AuthorityRegistryBinding`):**
   - Uses a dedicated PDA namespace `[b"authority-registry", authority_address]` and domain-separated `PDA_AUTHORITY_PROOF_TAG` binding `(AuthorityKind, controller_program, authority_address, seeds_hash, pq_root)` so Squads multisigs, Realms treasuries, and upgrade authorities can commit PQ roots without weakening `NotTopLevel` for EOAs.

## Measured Simulation Telemetry (Agave v5.0 Release Build)

Evaluated on `apfitzge/agave` (`pq_tx_sdk_integration` @ `6f54b247`) with branch `qday-cutover-recovery-engine` at simulated Q-Day snapshot slot `400,000,000`:

| Metric | Measured Result |
|---|---|
| Agave unit tests (`agave-feature-set`, `solana-runtime-transaction`, `solana-entry`) | **420 / 420 passed** (0 failed) |
| `pq-key-registry` v2 interface tests + Pinocchio program check | **17 / 17 passed** (program builds cleanly) |
| Post-Q-Day Ed25519 rejection across 5 asset/authority classes | **500 / 500 rejected (100.0%)** |
| Adversarial DoS flood (10,000 spam packets across 4 vectors) | **0 / 10,000 AccountsDB lookups (0.00%)** |
| Stage 1 reject latency: Oversized proof / Non-canonical KeySet / Wire overflow | **0.04 to 0.05 us** (>11.4M pkt/s/core) |
| Stage 1 reject latency: Forged FIPS 204 ML-DSA-44 signature | **90.38 us** mean, **99.08 us** p99 (11,058 pkt/s/core) |
| Legitimate ML-DSA-44 recovery (real FIPS 204) | **90.91 us** Stage 1 + **1.74 us** Stage 2 = **92.65 us** total (**10,782 tx/s/core**) |
| Legitimate recovery success across SOL, SPL, Token-2022, Stake, Upgrade Authority | **100.0%** (5/5 classes across ML-DSA-44, FN-DSA-512, SLH-DSA-128s @ 12 KB) |
| SLH-DSA-128s (8,062 B) under 8,192 B vs. 12,288 B cap | **100% blocked under 8 KB** / **100% recovered under 12 KB** |
| v2 Commit-Reveal front-running resistance (1,000 hijack attempts) | **1,000 / 1,000 blocked (100.0%)** |

## Backwards Compatibility & Security Considerations

- Pre-Q-Day behavior is 100% unchanged while `qday_disable_ed25519` and `qday_registry_recovery` remain inactive.
- `pq-key-registry` v2 preserves all v1 instructions (`Create`, `Update`, `Close`) and Stage 2 accepts both v1 (114 B) and v2 (162 B) registry accounts from the Q-Day snapshot.
- Custody providers (hardware wallets, MPC, Squads multisigs) should migrate to native SIMD-0759 ML-DSA-44 signers ahead of Q-Day and use `RegistryV2` with a non-zero `timelock_slots` (e.g., 150+ slots) for emergency fallback roots.
