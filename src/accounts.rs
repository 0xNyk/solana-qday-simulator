#![allow(dead_code)]
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::Serialize;

use crate::registry::{
    derive_registry_pda, encode_registry_account_v2, sha256_slices, Hash32, Pubkey,
};

pub const SYSTEM_PROGRAM_ID: Pubkey = [0x00; 32];
pub const SPL_TOKEN_PROGRAM_ID: Pubkey = [0x06; 32];
pub const TOKEN_2022_PROGRAM_ID: Pubkey = [0x22; 32];
pub const STAKE_PROGRAM_ID: Pubkey = [0x57; 32];
pub const BPF_LOADER_UPGRADEABLE_ID: Pubkey = [0xBF; 32];
pub const PQ_KEY_REGISTRY_PROGRAM_ID: Pubkey = [0x99; 32];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
pub enum AccountFixtureKind {
    NativeSolWallet,
    SplTokenAtaUsdc,
    Token2022AtaTransferFee,
    StakeAccount,
    BpfUpgradeableProgramData,
}

impl AccountFixtureKind {
    pub const ALL: [Self; 5] = [
        Self::NativeSolWallet,
        Self::SplTokenAtaUsdc,
        Self::Token2022AtaTransferFee,
        Self::StakeAccount,
        Self::BpfUpgradeableProgramData,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::NativeSolWallet => "Native SOL Wallet",
            Self::SplTokenAtaUsdc => "SPL Token ATA (USDC)",
            Self::Token2022AtaTransferFee => "Token-2022 ATA (TransferFee)",
            Self::StakeAccount => "Stake Account Authority",
            Self::BpfUpgradeableProgramData => "BPF Upgradeable Authority",
        }
    }

    pub const fn short_label(self) -> &'static str {
        match self {
            Self::NativeSolWallet => "Native SOL",
            Self::SplTokenAtaUsdc => "SPL USDC",
            Self::Token2022AtaTransferFee => "Token-2022",
            Self::StakeAccount => "Stake Auth",
            Self::BpfUpgradeableProgramData => "BPF Upgrade",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Account {
    pub owner: Pubkey,
    pub lamports: u64,
    pub data: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct SplTokenState {
    pub mint: Pubkey,
    pub owner: Pubkey,
    pub amount: u64,
    pub transfer_fee_bps: Option<u16>,
}

#[derive(Clone, Debug)]
pub struct StakeState {
    pub staker: Pubkey,
    pub withdrawer: Pubkey,
    pub delegated_lamports: u64,
}

#[derive(Clone, Debug)]
pub struct BpfProgramDataState {
    pub upgrade_authority: Option<Pubkey>,
    pub deploy_slot: u64,
}

pub struct AccountsDb {
    pub accounts: BTreeMap<Pubkey, Account>,
    pub spl_tokens: BTreeMap<Pubkey, SplTokenState>,
    pub stakes: BTreeMap<Pubkey, StakeState>,
    pub program_datas: BTreeMap<Pubkey, BpfProgramDataState>,
    pub recovery_nonces: BTreeMap<Pubkey, u64>,
    pub lookup_count: AtomicU64,
}

impl Clone for AccountsDb {
    fn clone(&self) -> Self {
        Self {
            accounts: self.accounts.clone(),
            spl_tokens: self.spl_tokens.clone(),
            stakes: self.stakes.clone(),
            program_datas: self.program_datas.clone(),
            recovery_nonces: self.recovery_nonces.clone(),
            lookup_count: AtomicU64::new(0),
        }
    }
}

impl AccountsDb {
    pub fn new() -> Self {
        Self {
            accounts: BTreeMap::new(),
            spl_tokens: BTreeMap::new(),
            stakes: BTreeMap::new(),
            program_datas: BTreeMap::new(),
            recovery_nonces: BTreeMap::new(),
            lookup_count: AtomicU64::new(0),
        }
    }

    pub fn reset_lookup_counter(&self) {
        self.lookup_count.store(0, Ordering::SeqCst);
    }

    pub fn lookups(&self) -> u64 {
        self.lookup_count.load(Ordering::SeqCst)
    }

    pub fn get_account(&self, key: &Pubkey) -> Option<&Account> {
        self.lookup_count.fetch_add(1, Ordering::Relaxed);
        self.accounts.get(key)
    }

    pub fn insert_account(&mut self, key: Pubkey, account: Account) {
        self.accounts.insert(key, account);
    }

    pub fn register_pq_root(&mut self, wallet: &Pubkey, root: Hash32, slot: u64) -> Pubkey {
        let (pda, bump) = derive_registry_pda(&PQ_KEY_REGISTRY_PROGRAM_ID, wallet);
        let lock = sha256_slices(&[b"lock-v2", wallet, &root]);
        let data = encode_registry_account_v2(bump, wallet, &root, &lock, 0, slot);
        self.insert_account(
            pda,
            Account {
                owner: PQ_KEY_REGISTRY_PROGRAM_ID,
                lamports: 1_990_080,
                data,
            },
        );
        self.recovery_nonces.insert(*wallet, 0);
        pda
    }

    pub fn snapshot_hash(&self) -> Hash32 {
        let mut chunks: Vec<u8> = Vec::with_capacity(4096);
        for (k, acc) in &self.accounts {
            chunks.extend_from_slice(k);
            chunks.extend_from_slice(&acc.owner);
            chunks.extend_from_slice(&acc.lamports.to_le_bytes());
            chunks.extend_from_slice(&(acc.data.len() as u32).to_le_bytes());
            chunks.extend_from_slice(&acc.data);
        }
        for (k, tok) in &self.spl_tokens {
            chunks.extend_from_slice(k);
            chunks.extend_from_slice(&tok.owner);
            chunks.extend_from_slice(&tok.amount.to_le_bytes());
        }
        for (k, st) in &self.stakes {
            chunks.extend_from_slice(k);
            chunks.extend_from_slice(&st.staker);
            chunks.extend_from_slice(&st.withdrawer);
            chunks.extend_from_slice(&st.delegated_lamports.to_le_bytes());
        }
        for (k, pd) in &self.program_datas {
            chunks.extend_from_slice(k);
            if let Some(auth) = pd.upgrade_authority {
                chunks.extend_from_slice(&auth);
            }
        }
        sha256_slices(&[b"solana-qday-ledger-snapshot/v1", &chunks])
    }
}
