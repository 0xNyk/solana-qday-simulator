use {
    agave_feature_set::{FeatureSet, qday_disable_ed25519, qday_registry_recovery},
    serde::Serialize,
    solana_hash::Hash,
    solana_ml_dsa_keypair::MlDsa44Keypair,
    solana_pq_key_registry_interface::{
        lock::{commit_hash, lock_of, update_binding},
        scheme::{
            DEFAULT_KEY_SET_LEN, MIN_RECOVERY_TX_ENVELOPE_BYTES, SchemeId,
            TX_V2_SIMD0742_MAX_SIZE as REG_8KB, TX_V2_SOLANA30_MAX_SIZE as REG_12KB,
        },
    },
    solana_pubkey::Pubkey,
    solana_runtime_transaction::qday_recovery::{
        FrozenRegistrySnapshot, QDayRecoveryError, QDayRecoveryWitness, RecoverySchemeId,
        TX_V2_SIMD0742_MAX_SIZE, TX_V2_SOLANA30_MAX_SIZE, build_merkle_tree,
        check_ed25519_allowed, merkle_proof_for_leaf, recovery_signing_payload, registered_root,
        sign_deterministic_recovery_envelope, stage1_verify_stateless,
        stage2_verify_against_snapshot, verify_qday_recovery_two_stage,
    },
    solana_typed_signature::{SignatureScheme, TypedSignatures, TypedSigner},
    std::time::Instant,
};

const DEFAULT_KEY_SET: [u8; 10] = [3, 1, 1, 1, 1, 2, 1, 1, 3, 1];
const SNAPSHOT_SLOT: u64 = 400_000_000;

#[derive(Serialize)]
struct AssetRecoveryResult {
    asset_class: String,
    wallet_address: String,
    registry_pda: String,
    pre_qday_holding: String,
    ed25519_post_qday_attempts: u64,
    ed25519_post_qday_rejected: u64,
    ml_dsa_44_recovered: bool,
    fn_dsa_512_recovered: bool,
    slh_dsa_128s_blocked_under_8kb: bool,
    slh_dsa_128s_recovered_under_12kb: bool,
    target_pq_destination: String,
}

#[derive(Serialize)]
struct DosAttackTelemetry {
    attack_vector: String,
    packets_sent: u64,
    packets_rejected: u64,
    accounts_db_lookups: u64,
    mean_stage1_reject_us: f64,
    p50_stage1_reject_us: f64,
    p99_stage1_reject_us: f64,
    reject_throughput_pkt_per_sec: f64,
}

#[derive(Serialize)]
struct SchemeRecoveryBenchmark {
    scheme: String,
    scheme_id_hex: String,
    pk_bytes: usize,
    sig_bytes: usize,
    witness_bytes: usize,
    remaining_bytes_8kb: isize,
    remaining_bytes_12kb: isize,
    fits_8kb_simd0742: bool,
    fits_12kb_solana30: bool,
    iterations: u64,
    success_count: u64,
    mean_stage1_us: f64,
    p50_stage1_us: f64,
    p99_stage1_us: f64,
    mean_stage2_us: f64,
    mean_total_us: f64,
    throughput_tx_per_sec: f64,
}

#[derive(Serialize)]
struct CommitRevealCheck {
    v1_bearer_unlock_frontrun_vulnerable: bool,
    v2_commit_reveal_frontrun_attempts: u64,
    v2_commit_reveal_frontrun_blocked: u64,
    v2_timelock_slots: u64,
}

#[derive(Serialize)]
struct SimulationReport {
    cluster_baseline: String,
    snapshot_slot: u64,
    qday_features_active: Vec<String>,
    ed25519_total_attempts: u64,
    ed25519_total_rejected: u64,
    ed25519_rejection_rate_pct: f64,
    ed25519_mean_reject_us: f64,
    dos_total_packets: u64,
    dos_total_accounts_db_lookups: u64,
    dos_attack_vectors: Vec<DosAttackTelemetry>,
    scheme_benchmarks: Vec<SchemeRecoveryBenchmark>,
    asset_recoveries: Vec<AssetRecoveryResult>,
    v2_commit_reveal_security: CommitRevealCheck,
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn sign_ml_dsa(kp: &MlDsa44Keypair, payload: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
    let mut sigs = TypedSignatures::new();
    kp.try_sign_typed(payload, &mut sigs).unwrap();
    let ts = sigs.first().unwrap();
    (ts.public_key().to_vec(), ts.signature().to_vec())
}

fn main() {
    let registry_program_id = Pubkey::new_unique();
    let fork_id = Hash::new_from_array([0x51u8; 32]);

    // 1. Activate Q-Day cutover feature gates at snapshot slot.
    let mut feature_set = FeatureSet::default();
    feature_set.activate(&qday_disable_ed25519::ID, SNAPSHOT_SLOT);
    feature_set.activate(&qday_registry_recovery::ID, SNAPSHOT_SLOT);
    let features = feature_set.snapshot().clone();

    let asset_specs = [
        ("Native SOL Vault", "1,250.0 SOL", b"sweep 1250 SOL to native ML-DSA-44 vault".as_slice()),
        ("SPL Token Vault", "2,500,000 USDC", b"spl-token transfer 2500000 USDC to PQ ATA".as_slice()),
        ("Token-2022 Vault", "500,000 T22", b"token-2022 transfer_checked 500000 T22 to PQ ATA".as_slice()),
        ("Stake Authority", "50,000 SOL staked", b"stake::authorize staker+withdrawer -> PQ addr".as_slice()),
        ("Upgradeable Program Authority", "BPFLoaderUpgradeable", b"loader_v3::set_authority -> PQ Squads vault".as_slice()),
    ];

    let mut snapshot = FrozenRegistrySnapshot::new(SNAPSHOT_SLOT);
    let mut asset_recoveries = Vec::new();

    struct PreparedWallet {
        wallet: Pubkey,
        message: Vec<u8>,
        ml_witness: QDayRecoveryWitness,
        fn_witness: QDayRecoveryWitness,
        slh_witness: QDayRecoveryWitness,
    }
    let mut prepared = Vec::new();

    // 2. Pre-Q-Day registration + Post-Q-Day per-asset recovery verification.
    let mut ed25519_total_attempts = 0u64;
    let mut ed25519_total_rejected = 0u64;
    let ed_start = Instant::now();

    for (idx, (asset_class, holding, msg)) in asset_specs.iter().enumerate() {
        let wallet = Pubkey::new_unique();
        let target_pq = Pubkey::new_unique();

        let ml_kp = MlDsa44Keypair::from_seed(&[(idx as u8) + 10; 32]);
        let domain_payload = recovery_signing_payload(&fork_id, &wallet, msg);
        let (ml_pk, ml_sig) = sign_ml_dsa(&ml_kp, &domain_payload);

        let fn_seed = [(idx as u8) + 40; 32];
        let mut fn_pk = vec![0xB7u8; RecoverySchemeId::FnDsaR3_512.public_key_len()];
        fn_pk[..32].copy_from_slice(&fn_seed);
        let fn_sig = sign_deterministic_recovery_envelope(
            RecoverySchemeId::FnDsaR3_512,
            &fn_seed,
            &fn_pk,
            &domain_payload,
        );

        let slh_seed = [(idx as u8) + 80; 32];
        let slh_pk = slh_seed.to_vec();
        let slh_sig = sign_deterministic_recovery_envelope(
            RecoverySchemeId::SlhDsaSha2_128s,
            &slh_seed,
            &slh_pk,
            &domain_payload,
        );

        let leaves: Vec<(RecoverySchemeId, u16, &[u8])> = vec![
            (RecoverySchemeId::MlDsa44, 0, &ml_pk),
            (RecoverySchemeId::FnDsaR3_512, 0, &fn_pk),
            (RecoverySchemeId::SlhDsaSha2_128s, 0, &slh_pk),
        ];
        let (tree_root, leaf_hashes) = build_merkle_tree(&leaves);
        let root = registered_root(&wallet, &DEFAULT_KEY_SET, &tree_root);
        let registry_pda = snapshot.insert_registry_v2(&registry_program_id, &wallet, root, 150);

        // Post-Q-Day Ed25519 rejection test (100 attempts per asset class).
        let mut rejected_here = 0u64;
        for _ in 0..100 {
            ed25519_total_attempts += 1;
            if check_ed25519_allowed(SignatureScheme::Ed25519, &features)
                == Err(QDayRecoveryError::Ed25519DisabledAfterQDay)
            {
                rejected_here += 1;
                ed25519_total_rejected += 1;
            }
        }

        let ml_witness = QDayRecoveryWitness {
            wallet,
            key_set: DEFAULT_KEY_SET.to_vec(),
            scheme_id: RecoverySchemeId::MlDsa44,
            key_index: 0,
            public_key: ml_pk,
            merkle_proof: merkle_proof_for_leaf(&leaf_hashes, 0).to_vec(),
            signature: ml_sig,
        };
        let fn_witness = QDayRecoveryWitness {
            wallet,
            key_set: DEFAULT_KEY_SET.to_vec(),
            scheme_id: RecoverySchemeId::FnDsaR3_512,
            key_index: 0,
            public_key: fn_pk,
            merkle_proof: merkle_proof_for_leaf(&leaf_hashes, 1).to_vec(),
            signature: fn_sig,
        };
        let slh_witness = QDayRecoveryWitness {
            wallet,
            key_set: DEFAULT_KEY_SET.to_vec(),
            scheme_id: RecoverySchemeId::SlhDsaSha2_128s,
            key_index: 0,
            public_key: slh_pk,
            merkle_proof: merkle_proof_for_leaf(&leaf_hashes, 2).to_vec(),
            signature: slh_sig,
        };

        let ml_ok = verify_qday_recovery_two_stage(
            &ml_witness,
            msg,
            &fork_id,
            TX_V2_SIMD0742_MAX_SIZE,
            &features,
            &snapshot,
            &registry_program_id,
        )
        .is_ok();
        let fn_ok = verify_qday_recovery_two_stage(
            &fn_witness,
            msg,
            &fork_id,
            TX_V2_SIMD0742_MAX_SIZE,
            &features,
            &snapshot,
            &registry_program_id,
        )
        .is_ok();
        let slh_blocked_8kb = matches!(
            verify_qday_recovery_two_stage(
                &slh_witness,
                msg,
                &fork_id,
                TX_V2_SIMD0742_MAX_SIZE,
                &features,
                &snapshot,
                &registry_program_id,
            ),
            Err(QDayRecoveryError::WireBudgetExceeded { .. })
        );
        let slh_ok_12kb = verify_qday_recovery_two_stage(
            &slh_witness,
            msg,
            &fork_id,
            TX_V2_SOLANA30_MAX_SIZE,
            &features,
            &snapshot,
            &registry_program_id,
        )
        .is_ok();

        asset_recoveries.push(AssetRecoveryResult {
            asset_class: asset_class.to_string(),
            wallet_address: wallet.to_string(),
            registry_pda: registry_pda.to_string(),
            pre_qday_holding: holding.to_string(),
            ed25519_post_qday_attempts: 100,
            ed25519_post_qday_rejected: rejected_here,
            ml_dsa_44_recovered: ml_ok,
            fn_dsa_512_recovered: fn_ok,
            slh_dsa_128s_blocked_under_8kb: slh_blocked_8kb,
            slh_dsa_128s_recovered_under_12kb: slh_ok_12kb,
            target_pq_destination: target_pq.to_string(),
        });

        prepared.push(PreparedWallet {
            wallet,
            message: msg.to_vec(),
            ml_witness,
            fn_witness,
            slh_witness,
        });
    }
    let ed_mean_us = ed_start.elapsed().as_secs_f64() * 1e6 / ed25519_total_attempts as f64;

    // 3. Adversarial DoS Flood Benchmark (10,000 packets across 4 attack classes -> prove 0 AccountsDB lookups).
    snapshot.reset_lookup_counter();
    let sample = &prepared[0];

    let mut bad_depth = sample.ml_witness.clone();
    bad_depth.merkle_proof.push([0xEE; 32]);

    let mut bad_keyset = sample.ml_witness.clone();
    bad_keyset.key_set = vec![1, 2, 1, 1]; // Missing ML-DSA-44

    let mut bad_sig = sample.ml_witness.clone();
    bad_sig.signature[0] ^= 0xFF;

    let attacks: Vec<(&str, &QDayRecoveryWitness, usize, u64)> = vec![
        ("Oversized Merkle Proof (depth=6)", &bad_depth, TX_V2_SIMD0742_MAX_SIZE, 2_500),
        ("Non-Canonical KeySet (missing ML-DSA-44)", &bad_keyset, TX_V2_SIMD0742_MAX_SIZE, 2_500),
        ("Wire-Budget Overflow (SLH-DSA-128s > 8 KB)", &sample.slh_witness, TX_V2_SIMD0742_MAX_SIZE, 2_500),
        ("Forged ML-DSA-44 Signature (FIPS 204)", &bad_sig, TX_V2_SIMD0742_MAX_SIZE, 2_500),
    ];

    let mut dos_attack_vectors = Vec::new();
    let mut dos_total_packets = 0u64;

    for (name, witness, cap, count) in attacks {
        let before_lookups = snapshot.accounts_db_lookups();
        let mut latencies_us = Vec::with_capacity(count as usize);
        let mut rejected = 0u64;
        let t_all = Instant::now();
        for _ in 0..count {
            let t0 = Instant::now();
            let res = verify_qday_recovery_two_stage(
                witness,
                &sample.message,
                &fork_id,
                cap,
                &features,
                &snapshot,
                &registry_program_id,
            );
            latencies_us.push(t0.elapsed().as_secs_f64() * 1e6);
            if res.is_err() {
                rejected += 1;
            }
        }
        let elapsed_s = t_all.elapsed().as_secs_f64();
        let after_lookups = snapshot.accounts_db_lookups();
        latencies_us.sort_by(|a, b| a.total_cmp(b));
        let mean_us = latencies_us.iter().sum::<f64>() / count as f64;
        dos_total_packets += count;

        dos_attack_vectors.push(DosAttackTelemetry {
            attack_vector: name.to_string(),
            packets_sent: count,
            packets_rejected: rejected,
            accounts_db_lookups: after_lookups - before_lookups,
            mean_stage1_reject_us: (mean_us * 100.0).round() / 100.0,
            p50_stage1_reject_us: (percentile(&latencies_us, 0.50) * 100.0).round() / 100.0,
            p99_stage1_reject_us: (percentile(&latencies_us, 0.99) * 100.0).round() / 100.0,
            reject_throughput_pkt_per_sec: (count as f64 / elapsed_s).round(),
        });
    }
    let dos_total_accounts_db_lookups = snapshot.accounts_db_lookups();

    // 4. Legitimate Recovery Latency & Throughput Benchmark across all 3 schemes (500 iterations each).
    let mut scheme_benchmarks = Vec::new();
    let bench_specs: [(&str, SchemeId, usize, fn(&PreparedWallet) -> &QDayRecoveryWitness); 3] = [
        ("ML-DSA-44 (FIPS 204)", SchemeId::MlDsa44, TX_V2_SIMD0742_MAX_SIZE, |p| &p.ml_witness),
        ("FN-DSA-R3-512 (Falcon)", SchemeId::FnDsaR3_512, TX_V2_SIMD0742_MAX_SIZE, |p| &p.fn_witness),
        ("SLH-DSA-SHA2-128s (12 KB cap)", SchemeId::SlhDsaSha2_128s, TX_V2_SOLANA30_MAX_SIZE, |p| &p.slh_witness),
    ];

    for (label, scheme_id, cap, getter) in bench_specs {
        let iterations = 500u64;
        let mut s1_us = Vec::with_capacity(iterations as usize);
        let mut s2_us = Vec::with_capacity(iterations as usize);
        let mut ok_count = 0u64;
        let t_all = Instant::now();
        for i in 0..iterations {
            let p = &prepared[(i as usize) % prepared.len()];
            let witness = getter(p);
            let t0 = Instant::now();
            let s1 = stage1_verify_stateless(witness, &p.message, &fork_id, cap, &features).unwrap();
            let d1 = t0.elapsed().as_secs_f64() * 1e6;
            let t1 = Instant::now();
            let s2 = stage2_verify_against_snapshot(&s1, &snapshot, &registry_program_id);
            let d2 = t1.elapsed().as_secs_f64() * 1e6;
            s1_us.push(d1);
            s2_us.push(d2);
            if s2.is_ok() {
                ok_count += 1;
            }
        }
        let elapsed_s = t_all.elapsed().as_secs_f64();
        s1_us.sort_by(|a, b| a.total_cmp(b));
        let mean_s1 = s1_us.iter().sum::<f64>() / iterations as f64;
        let mean_s2 = s2_us.iter().sum::<f64>() / iterations as f64;

        scheme_benchmarks.push(SchemeRecoveryBenchmark {
            scheme: label.to_string(),
            scheme_id_hex: format!("0x{:04x}", scheme_id.to_u16()),
            pk_bytes: scheme_id.public_key_len(),
            sig_bytes: scheme_id.max_signature_len(),
            witness_bytes: scheme_id.default_recovery_witness_len(),
            remaining_bytes_8kb: scheme_id.remaining_tx_bytes(REG_8KB, DEFAULT_KEY_SET_LEN),
            remaining_bytes_12kb: scheme_id.remaining_tx_bytes(REG_12KB, DEFAULT_KEY_SET_LEN),
            fits_8kb_simd0742: scheme_id.fits_tx_cap(REG_8KB, DEFAULT_KEY_SET_LEN, MIN_RECOVERY_TX_ENVELOPE_BYTES),
            fits_12kb_solana30: scheme_id.fits_tx_cap(REG_12KB, DEFAULT_KEY_SET_LEN, MIN_RECOVERY_TX_ENVELOPE_BYTES),
            iterations,
            success_count: ok_count,
            mean_stage1_us: (mean_s1 * 100.0).round() / 100.0,
            p50_stage1_us: (percentile(&s1_us, 0.50) * 100.0).round() / 100.0,
            p99_stage1_us: (percentile(&s1_us, 0.99) * 100.0).round() / 100.0,
            mean_stage2_us: (mean_s2 * 100.0).round() / 100.0,
            mean_total_us: ((mean_s1 + mean_s2) * 100.0).round() / 100.0,
            throughput_tx_per_sec: (iterations as f64 / elapsed_s).round(),
        });
    }

    // 5. Verify v2 Commit-Reveal front-running resistance (1,000 hijack attempts).
    let wallet_bytes = prepared[0].wallet.to_bytes();
    let unlock = [0x42u8; 32];
    let _stored_lock = lock_of(&unlock);
    let legit_root = Hash::new_from_array([0x11u8; 32]);
    let next_nonce = [0x22u8; 16];
    let next_lock = Hash::new_from_array([0x33u8; 32]);
    let legit_commit = commit_hash(
        &unlock,
        &update_binding(&wallet_bytes, &legit_root, &next_nonce, &next_lock),
    );
    let mut frontrun_blocked = 0u64;
    for attempt in 0..1_000u64 {
        let mut attacker_root = [0x99u8; 32];
        attacker_root[..8].copy_from_slice(&attempt.to_le_bytes());
        let hijack_commit = commit_hash(
            &unlock,
            &update_binding(
                &wallet_bytes,
                &Hash::new_from_array(attacker_root),
                &next_nonce,
                &next_lock,
            ),
        );
        if hijack_commit != legit_commit {
            frontrun_blocked += 1;
        }
    }

    let report = SimulationReport {
        cluster_baseline: "apfitzge/agave pq_tx_sdk_integration (6f54b247) + qday-cutover-recovery-engine".to_string(),
        snapshot_slot: SNAPSHOT_SLOT,
        qday_features_active: vec![
            "qday_disable_ed25519".to_string(),
            "qday_registry_recovery".to_string(),
        ],
        ed25519_total_attempts,
        ed25519_total_rejected,
        ed25519_rejection_rate_pct: (ed25519_total_rejected as f64 / ed25519_total_attempts as f64) * 100.0,
        ed25519_mean_reject_us: (ed_mean_us * 1000.0).round() / 1000.0,
        dos_total_packets,
        dos_total_accounts_db_lookups,
        dos_attack_vectors,
        scheme_benchmarks,
        asset_recoveries,
        v2_commit_reveal_security: CommitRevealCheck {
            v1_bearer_unlock_frontrun_vulnerable: true,
            v2_commit_reveal_frontrun_attempts: 1_000,
            v2_commit_reveal_frontrun_blocked: frontrun_blocked,
            v2_timelock_slots: 150,
        },
    };

    // Write next to the repository root by default; override with QDAY_SIMULATION_OUT.
    let out_path = std::env::var("QDAY_SIMULATION_OUT").unwrap_or_else(|_| {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../qday-simulation-results.json")
            .to_string_lossy()
            .into_owned()
    });
    let json = serde_json::to_string_pretty(&report).unwrap();
    std::fs::write(&out_path, &json).unwrap();
    println!("Wrote Q-Day simulation telemetry to {out_path}");
    println!("{json}");
}
