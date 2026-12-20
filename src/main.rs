#![allow(dead_code)]
mod accounts;
mod crqc;
mod recovery_tx;
mod registry;
mod validator;

use std::fs;
use std::hint::black_box;
use std::time::Instant;

use rayon::prelude::*;
use serde::Serialize;

use crate::accounts::{
    Account, AccountFixtureKind, AccountsDb, BpfProgramDataState, SplTokenState, StakeState,
    BPF_LOADER_UPGRADEABLE_ID, SPL_TOKEN_PROGRAM_ID, STAKE_PROGRAM_ID, SYSTEM_PROGRAM_ID,
    TOKEN_2022_PROGRAM_ID,
};
use crate::recovery_tx::{LegacyEd25519Tx, QDayRecoveryTx, RecoveryAction, WalletPqBundle};
use crate::registry::{
    sha256_slices, Hash32, Pubkey, QDayRecoveryError, RecoverySchemeId, TREE_HEIGHT,
    TX_V2_SIMD0742_MAX_SIZE, TX_V2_SOLANA30_MAX_SIZE,
};
use crate::validator::{
    execute_recovery_tx, verify_legacy_ed25519_stage1, verify_recovery_stage1,
    verify_recovery_stage2, QDayFeatureGates,
};

const SLOT_DURATION_MS: u64 = 200;
const SNAPSHOT_SLOT: u64 = 400_000_000;
const SOL_LAMPORTS: u64 = 1_000_000_000;

#[derive(Serialize)]
struct LatencyStats {
    iterations: usize,
    p50_us: f64,
    mean_us: f64,
    p95_us: f64,
    p99_us: f64,
    min_us: f64,
    max_us: f64,
}

#[derive(Serialize)]
struct WireMatrixRow {
    scheme: String,
    scheme_code: String,
    account_type: String,
    short_account_type: String,
    pk_bytes: usize,
    sig_bytes: usize,
    witness_bytes: usize,
    message_bytes: usize,
    total_wire_bytes: usize,
    fits_8kb_simd0742: bool,
    fits_12kb_solana30: bool,
    headroom_8kb: i64,
    headroom_12kb: i64,
}

#[derive(Serialize)]
struct AdversarialCategoryResult {
    category: String,
    total_txs: usize,
    rejected_txs: usize,
    rejection_rate_pct: f64,
    accountsdb_lookups: u64,
    dropped_at_stage: String,
}

#[derive(Serialize)]
struct Phase3AdversarialReport {
    total_attack_txs: usize,
    total_rejected: usize,
    rejection_rate_pct: f64,
    stage1_dropped_txs: usize,
    stage1_accountsdb_lookups: u64,
    stage2_checked_txs: usize,
    stage2_accountsdb_lookups: u64,
    categories: Vec<AdversarialCategoryResult>,
}

#[derive(Serialize)]
struct SchemeBenchmarkResult {
    scheme: String,
    scheme_code: String,
    crate_used: String,
    pk_bytes: usize,
    sig_bytes: usize,
    witness_bytes: usize,
    stage1_single_thread: LatencyStats,
    stage2_single_thread: LatencyStats,
    total_single_thread: LatencyStats,
    single_thread_tps: f64,
    parallel_threads: usize,
    parallel_batch_size: usize,
    parallel_rounds: usize,
    parallel_median_ms: f64,
    parallel_tps: f64,
    per_200ms_slot_100pct: f64,
    per_200ms_slot_50pct: f64,
    per_200ms_slot_20pct: f64,
    all_5_accounts_recovered_12kb: bool,
    replay_blocked_5_of_5: bool,
    post_recovery_invariants_passed: bool,
}

#[derive(Serialize)]
struct FullSimReport {
    cpu_model: String,
    logical_cores: usize,
    slot_duration_ms: u64,
    snapshot_slot: u64,
    merkle_tree_height: usize,
    merkle_leaves: usize,
    phase1_pre_qday_ed25519_passed: usize,
    phase1_pre_qday_ed25519_total: usize,
    phase2_snapshot_hash_hex: String,
    phase3_adversarial: Phase3AdversarialReport,
    wire_matrix: Vec<WireMatrixRow>,
    scheme_benchmarks: Vec<SchemeBenchmarkResult>,
    phase5_time_to_drain: crqc::TimeToDrainReport,
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

fn summarize_us(mut samples: Vec<f64>) -> LatencyStats {
    samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let n = samples.len();
    let mean = samples.iter().sum::<f64>() / (n as f64);
    let pct = |p: f64| -> f64 {
        let idx = ((p / 100.0) * ((n - 1) as f64)).round() as usize;
        samples[idx.min(n - 1)]
    };
    LatencyStats {
        iterations: n,
        p50_us: round2(pct(50.0)),
        mean_us: round2(mean),
        p95_us: round2(pct(95.0)),
        p99_us: round2(pct(99.0)),
        min_us: round2(samples[0]),
        max_us: round2(samples[n - 1]),
    }
}

fn detect_cpu_model() -> String {
    if let Ok(txt) = fs::read_to_string("/proc/cpuinfo") {
        for line in txt.lines() {
            if let Some(rest) = line.strip_prefix("model name") {
                if let Some((_, val)) = rest.split_once(':') {
                    return val.trim().to_string();
                }
            }
        }
    }
    "Unknown CPU".to_string()
}

struct FixtureSetup {
    kind: AccountFixtureKind,
    bundle: WalletPqBundle,
    dest_pq_addr: Pubkey,
    action: RecoveryAction,
}

fn build_fixtures_and_db() -> (AccountsDb, Vec<FixtureSetup>) {
    let mut db = AccountsDb::new();
    let mut fixtures = Vec::with_capacity(5);

    for (i, kind) in AccountFixtureKind::ALL.into_iter().enumerate() {
        let seed = 2026_1220_0000u64 + (i as u64) * 101;
        let bundle = WalletPqBundle::generate_seeded(seed);
        let wallet = bundle.wallet_pubkey;
        let dest_pq_addr = sha256_slices(&[b"simd0759-native-pq-address", &(i as u64).to_le_bytes(), &wallet]);

        // Register PQ key set Merkle root in pq-key-registry PDA
        db.register_pq_root(&wallet, bundle.registered_root, SNAPSHOT_SLOT - 100);

        let action = match kind {
            AccountFixtureKind::NativeSolWallet => {
                let amount = 1_250 * SOL_LAMPORTS;
                db.insert_account(
                    wallet,
                    Account {
                        owner: SYSTEM_PROGRAM_ID,
                        lamports: amount,
                        data: vec![],
                    },
                );
                db.insert_account(
                    dest_pq_addr,
                    Account {
                        owner: SYSTEM_PROGRAM_ID,
                        lamports: 0,
                        data: vec![],
                    },
                );
                RecoveryAction::SweepSol {
                    source_wallet: wallet,
                    dest_pq_wallet: dest_pq_addr,
                    lamports: amount,
                }
            }
            AccountFixtureKind::SplTokenAtaUsdc => {
                let source_ata = sha256_slices(&[b"spl-ata-usdc", &wallet]);
                let dest_ata = sha256_slices(&[b"spl-ata-usdc-pq", &dest_pq_addr]);
                let amount = 48_500_000_000u64; // 48,500.000000 USDC
                db.insert_account(
                    source_ata,
                    Account {
                        owner: SPL_TOKEN_PROGRAM_ID,
                        lamports: 2_039_280,
                        data: vec![0u8; 165],
                    },
                );
                db.spl_tokens.insert(
                    source_ata,
                    SplTokenState {
                        mint: [0xAA; 32],
                        owner: wallet,
                        amount,
                        transfer_fee_bps: None,
                    },
                );
                db.spl_tokens.insert(
                    dest_ata,
                    SplTokenState {
                        mint: [0xAA; 32],
                        owner: dest_pq_addr,
                        amount: 0,
                        transfer_fee_bps: None,
                    },
                );
                RecoveryAction::SweepSplToken {
                    source_ata,
                    dest_pq_ata: dest_ata,
                    amount,
                }
            }
            AccountFixtureKind::Token2022AtaTransferFee => {
                let source_ata = sha256_slices(&[b"t22-ata", &wallet]);
                let dest_ata = sha256_slices(&[b"t22-ata-pq", &dest_pq_addr]);
                let amount = 250_000_000_000u64; // 250,000.000000 units
                db.insert_account(
                    source_ata,
                    Account {
                        owner: TOKEN_2022_PROGRAM_ID,
                        lamports: 2_157_600,
                        data: vec![0u8; 182],
                    },
                );
                db.spl_tokens.insert(
                    source_ata,
                    SplTokenState {
                        mint: [0xBB; 32],
                        owner: wallet,
                        amount,
                        transfer_fee_bps: Some(50),
                    },
                );
                db.spl_tokens.insert(
                    dest_ata,
                    SplTokenState {
                        mint: [0xBB; 32],
                        owner: dest_pq_addr,
                        amount: 0,
                        transfer_fee_bps: Some(50),
                    },
                );
                RecoveryAction::SweepToken2022 {
                    source_ata,
                    dest_pq_ata: dest_ata,
                    amount,
                }
            }
            AccountFixtureKind::StakeAccount => {
                let stake_acct = sha256_slices(&[b"stake-acct", &wallet]);
                db.insert_account(
                    stake_acct,
                    Account {
                        owner: STAKE_PROGRAM_ID,
                        lamports: 5_000 * SOL_LAMPORTS,
                        data: vec![0u8; 200],
                    },
                );
                db.stakes.insert(
                    stake_acct,
                    StakeState {
                        staker: wallet,
                        withdrawer: wallet,
                        delegated_lamports: 5_000 * SOL_LAMPORTS,
                    },
                );
                RecoveryAction::RotateStakeAuthority {
                    stake_account: stake_acct,
                    new_pq_authority: dest_pq_addr,
                }
            }
            AccountFixtureKind::BpfUpgradeableProgramData => {
                let prog_data = sha256_slices(&[b"bpf-prog-data", &wallet]);
                db.insert_account(
                    prog_data,
                    Account {
                        owner: BPF_LOADER_UPGRADEABLE_ID,
                        lamports: 1_500_000_000,
                        data: vec![0u8; 45],
                    },
                );
                db.program_datas.insert(
                    prog_data,
                    BpfProgramDataState {
                        upgrade_authority: Some(wallet),
                        deploy_slot: 390_000_000,
                    },
                );
                RecoveryAction::RotateBpfUpgradeAuthority {
                    program_data_account: prog_data,
                    new_pq_authority: dest_pq_addr,
                }
            }
        };

        fixtures.push(FixtureSetup {
            kind,
            bundle,
            dest_pq_addr,
            action,
        });
    }

    (db, fixtures)
}

fn verify_post_recovery_invariants(db: &AccountsDb, fixtures: &[FixtureSetup]) -> bool {
    for f in fixtures {
        let nonce = db.recovery_nonces.get(&f.bundle.wallet_pubkey).copied().unwrap_or(0);
        if nonce != 1 {
            return false;
        }
        match &f.action {
            RecoveryAction::SweepSol {
                source_wallet,
                dest_pq_wallet,
                lamports,
            } => {
                if db.accounts[source_wallet].lamports != 0 {
                    return false;
                }
                if db.accounts[dest_pq_wallet].lamports != *lamports {
                    return false;
                }
            }
            RecoveryAction::SweepSplToken {
                source_ata,
                dest_pq_ata,
                amount,
            }
            | RecoveryAction::SweepToken2022 {
                source_ata,
                dest_pq_ata,
                amount,
            } => {
                if db.spl_tokens[source_ata].amount != 0 {
                    return false;
                }
                if db.spl_tokens[dest_pq_ata].amount != *amount {
                    return false;
                }
            }
            RecoveryAction::RotateStakeAuthority {
                stake_account,
                new_pq_authority,
            } => {
                let st = &db.stakes[stake_account];
                if st.staker != *new_pq_authority || st.withdrawer != *new_pq_authority {
                    return false;
                }
            }
            RecoveryAction::RotateBpfUpgradeAuthority {
                program_data_account,
                new_pq_authority,
            } => {
                let pd = &db.program_datas[program_data_account];
                if pd.upgrade_authority != Some(*new_pq_authority) {
                    return false;
                }
            }
        }
    }
    true
}

fn main() {
    let cpu_model = detect_cpu_model();
    let logical_cores = rayon::current_num_threads();
    let fork_id: Hash32 = sha256_slices(&[b"solana-mainnet-qday-hard-fork-slot-400000000"]);
    let blockhash: Hash32 = sha256_slices(&[b"solana-blockhash-slot-400000000"]);

    println!("=== Solana Q-Day Cutover and Recovery Simulator (SIMD-0782) ===");
    println!("CPU: {} ({} logical cores) | Slot: {}ms", cpu_model, logical_cores, SLOT_DURATION_MS);

    // -------------------------------------------------------------------------
    // PHASE 1: Pre-Q-Day State & Registry Commitment
    // -------------------------------------------------------------------------
    println!("
[Phase 1] Initializing 5 legacy Ed25519 account fixtures + PQ key registries...");
    let (snapshot_db, fixtures) = build_fixtures_and_db();
    let pre_gates = QDayFeatureGates::pre_qday();
    let mut pre_passed = 0usize;
    for f in &fixtures {
        let legacy_tx = LegacyEd25519Tx::sign(&f.bundle, f.action.clone(), 0, &blockhash);
        if verify_legacy_ed25519_stage1(&legacy_tx, pre_gates).is_ok() {
            pre_passed += 1;
        }
    }
    assert_eq!(pre_passed, 5, "Pre-Q-Day Ed25519 txs must succeed 100%");
    println!("  Pre-Q-Day Ed25519 verification: {}/{} passed (100.0%)", pre_passed, fixtures.len());

    // -------------------------------------------------------------------------
    // PHASE 2: Ledger Snapshot & Q-Day Cutover Activation
    // -------------------------------------------------------------------------
    let snapshot_hash = snapshot_db.snapshot_hash();
    let snapshot_hash_hex = hex_encode(&snapshot_hash);
    let post_gates_8kb = QDayFeatureGates::post_qday(TX_V2_SIMD0742_MAX_SIZE);
    let post_gates_12kb = QDayFeatureGates::post_qday(TX_V2_SOLANA30_MAX_SIZE);
    println!("
[Phase 2] Ledger Snapshot @ slot {}: {}", SNAPSHOT_SLOT, &snapshot_hash_hex[..24]);
    println!("  Q-Day feature gates flipped: disable_ed25519_sigverify=true, enable_pq_registry_recovery=true");

    // -------------------------------------------------------------------------
    // PHASE 3: Adversarial & Stateful DoS Verification (1,000 Attack Txs)
    // -------------------------------------------------------------------------
    println!("
[Phase 3] Replaying 1,000 adversarial transactions post-Q-Day...");
    let mut adv_categories = Vec::new();
    let mut stage1_dropped_total = 0usize;
    let mut stage1_lookups_total = 0u64;

    // 3a. 400 legacy Ed25519 drain transactions
    snapshot_db.reset_lookup_counter();
    let mut rej_ed = 0usize;
    for i in 0..400usize {
        let f = &fixtures[i % fixtures.len()];
        let legacy_tx = LegacyEd25519Tx::sign(&f.bundle, f.action.clone(), i as u64, &blockhash);
        if verify_legacy_ed25519_stage1(&legacy_tx, post_gates_12kb)
            == Err(QDayRecoveryError::Ed25519DisabledAfterQDay)
        {
            rej_ed += 1;
        }
    }
    let ed_lookups = snapshot_db.lookups();
    assert_eq!(rej_ed, 400);
    assert_eq!(ed_lookups, 0);
    stage1_dropped_total += rej_ed;
    stage1_lookups_total += ed_lookups;
    adv_categories.push(AdversarialCategoryResult {
        category: "Legacy Ed25519 Drain Txs".to_string(),
        total_txs: 400,
        rejected_txs: rej_ed,
        rejection_rate_pct: 100.0,
        accountsdb_lookups: ed_lookups,
        dropped_at_stage: "Stage 1 (Stateless)".to_string(),
    });

    // Pre-build base valid recovery txs for ML-DSA-44 and FN-DSA-512 to mutate into attacks
    let base_ml_txs: Vec<QDayRecoveryTx> = fixtures
        .iter()
        .enumerate()
        .map(|(i, f)| {
            QDayRecoveryTx::build_and_sign(
                &f.bundle,
                RecoverySchemeId::MlDsa44,
                f.action.clone(),
                0,
                &fork_id,
                &blockhash,
                9000 + i as u64,
            )
        })
        .collect();
    let base_fn_txs: Vec<QDayRecoveryTx> = fixtures
        .iter()
        .enumerate()
        .map(|(i, f)| {
            QDayRecoveryTx::build_and_sign(
                &f.bundle,
                RecoverySchemeId::FnDsa512,
                f.action.clone(),
                0,
                &fork_id,
                &blockhash,
                9500 + i as u64,
            )
        })
        .collect();

    // 3b. 200 forged PQ recovery transactions (corrupted signature)
    snapshot_db.reset_lookup_counter();
    let mut rej_forged = 0usize;
    for i in 0..200usize {
        let mut tx = if i % 2 == 0 {
            base_ml_txs[i % 5].clone()
        } else {
            base_fn_txs[i % 5].clone()
        };
        let byte_idx = (i * 7) % tx.signature.len();
        tx.signature[byte_idx] ^= 0xFF;
        if verify_recovery_stage1(&tx, &fork_id, post_gates_12kb)
            == Err(QDayRecoveryError::InvalidPqSignature)
        {
            rej_forged += 1;
        }
    }
    let forged_lookups = snapshot_db.lookups();
    assert_eq!(rej_forged, 200);
    assert_eq!(forged_lookups, 0);
    stage1_dropped_total += rej_forged;
    stage1_lookups_total += forged_lookups;
    adv_categories.push(AdversarialCategoryResult {
        category: "Forged PQ Signature Recovery Txs".to_string(),
        total_txs: 200,
        rejected_txs: rej_forged,
        rejection_rate_pct: 100.0,
        accountsdb_lookups: forged_lookups,
        dropped_at_stage: "Stage 1 (Stateless)".to_string(),
    });

    // 3c. 200 invalid Merkle proof depth transactions (depth != 5)
    snapshot_db.reset_lookup_counter();
    let mut rej_depth = 0usize;
    for i in 0..200usize {
        let mut tx = base_ml_txs[i % 5].clone();
        if i % 2 == 0 {
            tx.merkle_proof.push([0x11; 32]); // depth 6 > 5
            tx.merkle_proof.push([0x22; 32]); // depth 7 > 5
        } else {
            tx.merkle_proof.pop(); // depth 4 < 5
        }
        if matches!(
            verify_recovery_stage1(&tx, &fork_id, post_gates_12kb),
            Err(QDayRecoveryError::InvalidProofDepth { .. })
        ) {
            rej_depth += 1;
        }
    }
    let depth_lookups = snapshot_db.lookups();
    assert_eq!(rej_depth, 200);
    assert_eq!(depth_lookups, 0);
    stage1_dropped_total += rej_depth;
    stage1_lookups_total += depth_lookups;
    adv_categories.push(AdversarialCategoryResult {
        category: "Invalid Merkle Proof Depth Txs".to_string(),
        total_txs: 200,
        rejected_txs: rej_depth,
        rejection_rate_pct: 100.0,
        accountsdb_lookups: depth_lookups,
        dropped_at_stage: "Stage 1 (Stateless)".to_string(),
    });

    // 3d. 200 valid PQ sig + wrong Merkle root (unregistered attacker keypair targeting real wallets)
    let attacker_bundle = WalletPqBundle::generate_seeded(777_777);
    let mut wrong_root_templates: Vec<QDayRecoveryTx> = Vec::with_capacity(5);
    for (i, f) in fixtures.iter().enumerate() {
        let msg = f.action.encode_txv2_message(&f.bundle.wallet_pubkey, 0, &blockhash);
        let payload = crate::registry::recovery_signing_payload(&fork_id, &f.bundle.wallet_pubkey, &msg);
        let (pk, sig, proof) =
            attacker_bundle.sign_recovery_payload(RecoverySchemeId::FnDsa512, &payload, 8800 + i as u64);
        wrong_root_templates.push(QDayRecoveryTx {
            discriminant: crate::registry::QDAY_RECOVERY_SCHEME_DISCRIMINANT,
            wallet: f.bundle.wallet_pubkey,
            nonce: 0,
            scheme: RecoverySchemeId::FnDsa512,
            key_index: 0,
            key_set: attacker_bundle.key_set.clone(),
            merkle_proof: proof,
            public_key: pk,
            signature: sig,
            message_bytes: msg,
            action: f.action.clone(),
        });
    }
    snapshot_db.reset_lookup_counter();
    let mut rej_root = 0usize;
    for i in 0..200usize {
        let tx = &wrong_root_templates[i % 5];
        let s1 = verify_recovery_stage1(tx, &fork_id, post_gates_12kb)
            .expect("valid attacker PQ sig must pass Stage 1");
        if verify_recovery_stage2(&s1, &snapshot_db) == Err(QDayRecoveryError::RegistryRootMismatch) {
            rej_root += 1;
        }
    }
    let root_lookups = snapshot_db.lookups();
    assert_eq!(rej_root, 200);
    assert_eq!(root_lookups, 200);
    adv_categories.push(AdversarialCategoryResult {
        category: "Valid PQ Sig + Wrong Merkle Root".to_string(),
        total_txs: 200,
        rejected_txs: rej_root,
        rejection_rate_pct: 100.0,
        accountsdb_lookups: root_lookups,
        dropped_at_stage: "Stage 2 (AccountsDB Root Check)".to_string(),
    });

    let total_adv_rejected = rej_ed + rej_forged + rej_depth + rej_root;
    println!(
        "  Adversarial rejected: {}/1000 (100.0%) | Stage-1 drops: {} (AccountsDB lookups: {}) | Stage-2 root rejections: {} (AccountsDB lookups: {})",
        total_adv_rejected, stage1_dropped_total, stage1_lookups_total, rej_root, root_lookups
    );

    let phase3_report = Phase3AdversarialReport {
        total_attack_txs: 1000,
        total_rejected: total_adv_rejected,
        rejection_rate_pct: 100.0,
        stage1_dropped_txs: stage1_dropped_total,
        stage1_accountsdb_lookups: stage1_lookups_total,
        stage2_checked_txs: rej_root,
        stage2_accountsdb_lookups: root_lookups,
        categories: adv_categories,
    };

    // -------------------------------------------------------------------------
    // PHASE 4: Live PQ Recovery Sweeps, Authority Rotations & Benchmarks
    // -------------------------------------------------------------------------
    println!("
[Phase 4] Running live recovery sweeps and compiled --release benchmarks across all 3 schemes...");

    let schemes = [
        RecoverySchemeId::MlDsa44,
        RecoverySchemeId::FnDsa512,
        RecoverySchemeId::SlhDsaSha2_128s,
    ];

    let mut wire_matrix = Vec::new();
    let mut scheme_benchmarks = Vec::new();

    for scheme in schemes {
        println!("
  --- Scheme: {} ({}) ---", scheme.name(), scheme.simd0759_code());
        let recovery_txs: Vec<QDayRecoveryTx> = fixtures
            .iter()
            .enumerate()
            .map(|(i, f)| {
                QDayRecoveryTx::build_and_sign(
                    &f.bundle,
                    scheme,
                    f.action.clone(),
                    0,
                    &fork_id,
                    &blockhash,
                    40_000 + (scheme.to_u16() as u64) * 10 + i as u64,
                )
            })
            .collect();

        // Record wire size matrix & test 8 KB vs 12 KB caps
        for (tx, f) in recovery_txs.iter().zip(fixtures.iter()) {
            let total_wire = tx.total_wire_bytes();
            let fits_8kb = verify_recovery_stage1(tx, &fork_id, post_gates_8kb).is_ok();
            let fits_12kb = verify_recovery_stage1(tx, &fork_id, post_gates_12kb).is_ok();
            assert_eq!(fits_8kb, total_wire <= TX_V2_SIMD0742_MAX_SIZE);
            assert_eq!(fits_12kb, total_wire <= TX_V2_SOLANA30_MAX_SIZE);
            assert!(fits_12kb, "{} must pass at 12 KB cap", scheme.name());

            wire_matrix.push(WireMatrixRow {
                scheme: scheme.name().to_string(),
                scheme_code: scheme.simd0759_code().to_string(),
                account_type: f.kind.label().to_string(),
                short_account_type: f.kind.short_label().to_string(),
                pk_bytes: scheme.public_key_len(),
                sig_bytes: scheme.signature_len(),
                witness_bytes: tx.witness_bytes(),
                message_bytes: tx.message_bytes.len(),
                total_wire_bytes: total_wire,
                fits_8kb_simd0742: fits_8kb,
                fits_12kb_solana30: fits_12kb,
                headroom_8kb: (TX_V2_SIMD0742_MAX_SIZE as i64) - (total_wire as i64),
                headroom_12kb: (TX_V2_SOLANA30_MAX_SIZE as i64) - (total_wire as i64),
            });
        }

        // Execute all 5 recovery sweeps / authority rotations against a fresh snapshot clone
        let mut live_db = snapshot_db.clone();
        let mut recovered_ok = 0usize;
        for tx in &recovery_txs {
            execute_recovery_tx(tx, &fork_id, post_gates_12kb, &mut live_db)
                .expect("valid recovery tx must succeed at 12 KB cap");
            recovered_ok += 1;
        }
        let invariants_ok = verify_post_recovery_invariants(&live_db, &fixtures);
        assert!(invariants_ok, "Post-recovery ledger invariants failed for {}", scheme.name());

        // Verify replay protection: replaying all 5 recovery txs must fail 100%
        let mut replay_blocked = 0usize;
        for tx in &recovery_txs {
            if matches!(
                execute_recovery_tx(tx, &fork_id, post_gates_12kb, &mut live_db),
                Err(QDayRecoveryError::ReplayNonceMismatch { got: 0, expected: 1 })
            ) {
                replay_blocked += 1;
            }
        }
        assert_eq!(replay_blocked, 5, "All 5 replayed recovery txs must be rejected");

        // Single-thread latency benchmark (Stage 1, Stage 2, Total)
        let iters = match scheme {
            RecoverySchemeId::MlDsa44 | RecoverySchemeId::FnDsa512 => 500usize,
            RecoverySchemeId::SlhDsaSha2_128s => 100usize,
        };
        let warmup = 20usize;
        for i in 0..warmup {
            let tx = &recovery_txs[i % 5];
            let s1 = verify_recovery_stage1(black_box(tx), &fork_id, post_gates_12kb).unwrap();
            verify_recovery_stage2(black_box(&s1), &snapshot_db).unwrap();
        }

        let mut s1_samples = Vec::with_capacity(iters);
        let mut s2_samples = Vec::with_capacity(iters);
        let mut tot_samples = Vec::with_capacity(iters);

        for i in 0..iters {
            let tx = &recovery_txs[i % 5];
            let t0 = Instant::now();
            let s1 = verify_recovery_stage1(black_box(tx), &fork_id, post_gates_12kb).unwrap();
            let t1 = Instant::now();
            verify_recovery_stage2(black_box(&s1), &snapshot_db).unwrap();
            let t2 = Instant::now();

            s1_samples.push(t1.duration_since(t0).as_secs_f64() * 1_000_000.0);
            s2_samples.push(t2.duration_since(t1).as_secs_f64() * 1_000_000.0);
            tot_samples.push(t2.duration_since(t0).as_secs_f64() * 1_000_000.0);
        }

        let s1_stats = summarize_us(s1_samples);
        let s2_stats = summarize_us(s2_samples);
        let tot_stats = summarize_us(tot_samples);
        let single_tps = round1(1_000_000.0 / tot_stats.mean_us);

        // 8-core parallel full two-stage recovery batch benchmark
        let batch_size = match scheme {
            RecoverySchemeId::MlDsa44 => 2_000usize,
            RecoverySchemeId::FnDsa512 => 4_000usize,
            RecoverySchemeId::SlhDsaSha2_128s => 600usize,
        };
        let rounds = 7usize;
        let batch: Vec<&QDayRecoveryTx> = (0..batch_size).map(|i| &recovery_txs[i % 5]).collect();

        // Warmup parallel
        let _ = batch.par_iter().filter(|&&tx| {
            let s1 = verify_recovery_stage1(tx, &fork_id, post_gates_12kb).unwrap();
            verify_recovery_stage2(&s1, &snapshot_db).is_ok()
        }).count();

        let mut round_ms = Vec::with_capacity(rounds);
        for _ in 0..rounds {
            let t0 = Instant::now();
            let ok = batch
                .par_iter()
                .filter(|&&tx| {
                    let s1 = verify_recovery_stage1(black_box(tx), &fork_id, post_gates_12kb).unwrap();
                    verify_recovery_stage2(black_box(&s1), &snapshot_db).is_ok()
                })
                .count();
            let dt = t0.elapsed().as_secs_f64() * 1_000.0;
            assert_eq!(ok, batch_size);
            round_ms.push(dt);
        }
        round_ms.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let median_ms = round_ms[rounds / 2];
        let parallel_tps = (batch_size as f64) / (median_ms / 1_000.0);
        let slot_100 = parallel_tps * (SLOT_DURATION_MS as f64 / 1_000.0);

        println!(
            "    Witness: {} B | Stage1 p50: {:.2} us | Stage2 p50: {:.2} us | Total p50: {:.2} us (p95: {:.2} us)",
            recovery_txs[0].witness_bytes(),
            s1_stats.p50_us,
            s2_stats.p50_us,
            tot_stats.p50_us,
            tot_stats.p95_us
        );
        println!(
            "    {}-core parallel: {:.1} tx/s | Per 200ms slot: {:.0} (100%), {:.0} (50%), {:.0} (20%) | Recovered: {}/5 | Replay blocked: {}/5",
            logical_cores,
            parallel_tps,
            slot_100,
            slot_100 * 0.50,
            slot_100 * 0.20,
            recovered_ok,
            replay_blocked
        );

        scheme_benchmarks.push(SchemeBenchmarkResult {
            scheme: scheme.name().to_string(),
            scheme_code: scheme.simd0759_code().to_string(),
            crate_used: scheme.crate_label().to_string(),
            pk_bytes: scheme.public_key_len(),
            sig_bytes: scheme.signature_len(),
            witness_bytes: recovery_txs[0].witness_bytes(),
            stage1_single_thread: s1_stats,
            stage2_single_thread: s2_stats,
            total_single_thread: tot_stats,
            single_thread_tps: single_tps,
            parallel_threads: logical_cores,
            parallel_batch_size: batch_size,
            parallel_rounds: rounds,
            parallel_median_ms: round2(median_ms),
            parallel_tps: round1(parallel_tps),
            per_200ms_slot_100pct: round1(slot_100),
            per_200ms_slot_50pct: round1(slot_100 * 0.50),
            per_200ms_slot_20pct: round1(slot_100 * 0.20),
            all_5_accounts_recovered_12kb: recovered_ok == 5,
            replay_blocked_5_of_5: replay_blocked == 5,
            post_recovery_invariants_passed: invariants_ok,
        });
    }

    let (rec_scheme, rec_cap) = scheme_benchmarks
        .iter()
        .find(|b| b.scheme.contains("ML-DSA"))
        .map(|b| (b.scheme.clone(), b.per_200ms_slot_20pct))
        .unwrap_or_else(|| ("default".to_string(), crqc::DEFAULT_RECOVERY_TXS_PER_SLOT));
    let phase5 = crqc::compute_time_to_drain(&crqc::DEFAULT_TARGET_TIERS, &rec_scheme, rec_cap);
    crqc::print_report(&phase5);

    let report = FullSimReport {
        cpu_model,
        logical_cores,
        slot_duration_ms: SLOT_DURATION_MS,
        snapshot_slot: SNAPSHOT_SLOT,
        merkle_tree_height: TREE_HEIGHT,
        merkle_leaves: 1 << TREE_HEIGHT,
        phase1_pre_qday_ed25519_passed: pre_passed,
        phase1_pre_qday_ed25519_total: fixtures.len(),
        phase2_snapshot_hash_hex: snapshot_hash_hex,
        phase3_adversarial: phase3_report,
        wire_matrix,
        scheme_benchmarks,
        phase5_time_to_drain: phase5,
    };

    let json_path = "qday_sim_results.json";
    fs::write(json_path, serde_json::to_string_pretty(&report).unwrap()).expect("write json");

    // Write summary CSV
    let mut csv = String::from(
        "scheme,scheme_code,account_type,pk_bytes,sig_bytes,witness_bytes,message_bytes,total_wire_bytes,fits_8kb,fits_12kb,headroom_8kb,headroom_12kb
",
    );
    for row in &report.wire_matrix {
        csv.push_str(&format!(
            "{},{},{},{},{},{},{},{},{},{},{},{}
",
            row.scheme,
            row.scheme_code,
            row.account_type,
            row.pk_bytes,
            row.sig_bytes,
            row.witness_bytes,
            row.message_bytes,
            row.total_wire_bytes,
            row.fits_8kb_simd0742,
            row.fits_12kb_solana30,
            row.headroom_8kb,
            row.headroom_12kb
        ));
    }
    fs::write("qday_sim_summary.csv", csv).expect("write csv");

    println!("
Saved qday_sim_results.json and qday_sim_summary.csv successfully.");
}
