use crate::accounts::{AccountsDb, PQ_KEY_REGISTRY_PROGRAM_ID};
use crate::recovery_tx::{verify_pq_signature, LegacyEd25519Tx, QDayRecoveryTx, RecoveryAction};
use crate::registry::{
    decode_registry_account, derive_registry_pda, leaf_hash, public_key_hash, recompute_tree_root,
    recovery_signing_payload, registered_root, CanonicalKeySet, Hash32, Pubkey, QDayRecoveryError,
    TREE_HEIGHT, TX_V2_SIMD0742_MAX_SIZE,
};

#[derive(Clone, Copy, Debug)]
pub struct QDayFeatureGates {
    pub disable_ed25519_sigverify: bool,
    pub enable_pq_registry_recovery: bool,
    pub max_tx_bytes: usize,
}

impl QDayFeatureGates {
    pub const fn pre_qday() -> Self {
        Self {
            disable_ed25519_sigverify: false,
            enable_pq_registry_recovery: false,
            max_tx_bytes: TX_V2_SIMD0742_MAX_SIZE,
        }
    }

    pub const fn post_qday(max_tx_bytes: usize) -> Self {
        Self {
            disable_ed25519_sigverify: true,
            enable_pq_registry_recovery: true,
            max_tx_bytes,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stage1Passed {
    pub wallet: Pubkey,
    pub expected_root: Hash32,
    pub nonce: u64,
}

pub fn verify_legacy_ed25519_stage1(
    tx: &LegacyEd25519Tx,
    gates: QDayFeatureGates,
) -> Result<(), QDayRecoveryError> {
    if gates.disable_ed25519_sigverify {
        return Err(QDayRecoveryError::Ed25519DisabledAfterQDay);
    }
    tx.verify_ed25519()
}

/// Stage 1: Stateless, parallel, pre-AccountsDB verification (ZERO AccountsDB lookups).
pub fn verify_recovery_stage1(
    tx: &QDayRecoveryTx,
    fork_id: &Hash32,
    gates: QDayFeatureGates,
) -> Result<Stage1Passed, QDayRecoveryError> {
    if !gates.enable_pq_registry_recovery {
        return Err(QDayRecoveryError::RecoveryFeatureNotActive);
    }

    let wire_bytes = tx.total_wire_bytes();
    if wire_bytes > gates.max_tx_bytes {
        return Err(QDayRecoveryError::WireBudgetExceeded {
            wire_bytes,
            max_tx_bytes: gates.max_tx_bytes,
        });
    }

    // O(1) Merkle proof depth bound before any crypto or state access.
    if tx.merkle_proof.len() != TREE_HEIGHT {
        return Err(QDayRecoveryError::InvalidProofDepth {
            got: tx.merkle_proof.len(),
            expected: TREE_HEIGHT,
        });
    }

    let key_set = CanonicalKeySet::parse(&tx.key_set)?;
    let leaf_index = key_set
        .leaf_index(tx.scheme, tx.key_index)
        .ok_or(QDayRecoveryError::KeyNotInKeySet)?;

    let payload = recovery_signing_payload(fork_id, &tx.wallet, &tx.message_bytes);
    verify_pq_signature(tx.scheme, &tx.public_key, &tx.signature, &payload)?;

    let pk_hash = public_key_hash(&tx.public_key);
    let leaf = leaf_hash(tx.scheme, tx.key_index, &pk_hash);
    let tree_root = recompute_tree_root(leaf, &tx.merkle_proof, leaf_index);
    let expected_root = registered_root(&tx.wallet, &tx.key_set, &tree_root);

    Ok(Stage1Passed {
        wallet: tx.wallet,
        expected_root,
        nonce: tx.nonce,
    })
}

/// Stage 2: Stateful AccountsDB registry(wallet) PDA lookup + root check + replay nonce check.
pub fn verify_recovery_stage2(
    stage1: &Stage1Passed,
    db: &AccountsDb,
) -> Result<(), QDayRecoveryError> {
    let (pda, _bump) = derive_registry_pda(&PQ_KEY_REGISTRY_PROGRAM_ID, &stage1.wallet);
    let acc = db
        .get_account(&pda)
        .ok_or(QDayRecoveryError::RegistryAccountNotFound)?;
    if acc.owner != PQ_KEY_REGISTRY_PROGRAM_ID {
        return Err(QDayRecoveryError::RegistryInvalidOwner);
    }
    let (_version, reg_wallet, reg_root) = decode_registry_account(&acc.data)?;
    if reg_wallet != stage1.wallet {
        return Err(QDayRecoveryError::RegistryWalletMismatch);
    }
    if reg_root != stage1.expected_root {
        return Err(QDayRecoveryError::RegistryRootMismatch);
    }
    let expected_nonce = db.recovery_nonces.get(&stage1.wallet).copied().unwrap_or(0);
    if stage1.nonce != expected_nonce {
        return Err(QDayRecoveryError::ReplayNonceMismatch {
            got: stage1.nonce,
            expected: expected_nonce,
        });
    }
    Ok(())
}

/// Executes a verified recovery transaction against AccountsDB and increments the replay nonce.
pub fn execute_recovery_tx(
    tx: &QDayRecoveryTx,
    fork_id: &Hash32,
    gates: QDayFeatureGates,
    db: &mut AccountsDb,
) -> Result<(), QDayRecoveryError> {
    let s1 = verify_recovery_stage1(tx, fork_id, gates)?;
    verify_recovery_stage2(&s1, db)?;

    match &tx.action {
        RecoveryAction::SweepSol {
            source_wallet,
            dest_pq_wallet,
            lamports,
        } => {
            let src = db
                .accounts
                .get_mut(source_wallet)
                .ok_or(QDayRecoveryError::ExecutionFailed)?;
            if src.lamports < *lamports {
                return Err(QDayRecoveryError::ExecutionFailed);
            }
            src.lamports -= *lamports;
            let dst = db
                .accounts
                .get_mut(dest_pq_wallet)
                .ok_or(QDayRecoveryError::ExecutionFailed)?;
            dst.lamports += *lamports;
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
            let src = db
                .spl_tokens
                .get_mut(source_ata)
                .ok_or(QDayRecoveryError::ExecutionFailed)?;
            if src.amount < *amount {
                return Err(QDayRecoveryError::ExecutionFailed);
            }
            src.amount -= *amount;
            let dst = db
                .spl_tokens
                .get_mut(dest_pq_ata)
                .ok_or(QDayRecoveryError::ExecutionFailed)?;
            dst.amount += *amount;
        }
        RecoveryAction::RotateStakeAuthority {
            stake_account,
            new_pq_authority,
        } => {
            let st = db
                .stakes
                .get_mut(stake_account)
                .ok_or(QDayRecoveryError::ExecutionFailed)?;
            st.staker = *new_pq_authority;
            st.withdrawer = *new_pq_authority;
        }
        RecoveryAction::RotateBpfUpgradeAuthority {
            program_data_account,
            new_pq_authority,
        } => {
            let pd = db
                .program_datas
                .get_mut(program_data_account)
                .ok_or(QDayRecoveryError::ExecutionFailed)?;
            pd.upgrade_authority = Some(*new_pq_authority);
        }
    }

    if let Some(nonce) = db.recovery_nonces.get_mut(&tx.wallet) {
        *nonce += 1;
    }
    Ok(())
}
