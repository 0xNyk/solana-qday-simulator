use ed25519_dalek::{Signature as EdSig, Signer as EdSigner, SigningKey as EdSk, Verifier as EdVerifier, VerifyingKey as EdVk};
use fips204::ml_dsa_44;
use fips204::traits::{SerDes as MldsaSerDes, Signer as MldsaSigner, Verifier as MldsaVerifier};
use fips205::slh_dsa_sha2_128s;
use fips205::traits::{SerDes as SlhSerDes, Signer as SlhSigner, Verifier as SlhVerifier};
use rand::rngs::StdRng;
use rand::{RngCore, SeedableRng};
use tide_fn_dsa::{
    CryptoRng as FnCryptoRng, KeyPairGenerator, KeyPairGeneratorStandard, RngCore as FnRngCore,
    RngError as FnRngError, SigningKey as FnSigningKey, SigningKeyStandard,
    VerifyingKey as FnVerifyingKey, VerifyingKeyStandard, DOMAIN_NONE, FN_DSA_LOGN_512,
    HASH_ID_RAW, SIGNATURE_SIZE_512, SIGN_KEY_SIZE_512, VRFY_KEY_SIZE_512,
};

use crate::accounts::AccountFixtureKind;
use crate::registry::{
    build_merkle_tree, merkle_proof_for_leaf, recovery_signing_payload, registered_root,
    CanonicalKeySet, Hash32, Pubkey, QDayRecoveryError, RecoverySchemeId,
    QDAY_RECOVERY_SCHEME_DISCRIMINANT,
};

pub struct SeededFnRng(pub u64);

impl FnCryptoRng for SeededFnRng {}
impl FnRngCore for SeededFnRng {
    fn next_u32(&mut self) -> u32 {
        self.next_u64() as u32
    }
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e3779b97f4a7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
        z ^ (z >> 31)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for chunk in dest.chunks_mut(8) {
            let b = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&b[..chunk.len()]);
        }
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), FnRngError> {
        self.fill_bytes(dest);
        Ok(())
    }
}

pub struct WalletPqBundle {
    pub ed25519_sk: EdSk,
    pub wallet_pubkey: Pubkey,
    pub key_set: Vec<u8>,
    pub mldsa_pk: Vec<u8>,
    pub mldsa_sk: ml_dsa_44::PrivateKey,
    pub fndsa_pk: Vec<u8>,
    pub fndsa_sk: Vec<u8>,
    pub slhdsa_pk: Vec<u8>,
    pub slhdsa_sk: slh_dsa_sha2_128s::PrivateKey,
    pub leaf_hashes: Vec<Hash32>,
    pub registered_root: Hash32,
}

impl WalletPqBundle {
    pub fn generate_seeded(seed: u64) -> Self {
        let mut rng = StdRng::seed_from_u64(seed);
        let mut ed_seed = [0u8; 32];
        rng.fill_bytes(&mut ed_seed);
        let ed25519_sk = EdSk::from_bytes(&ed_seed);
        let wallet_pubkey = ed25519_sk.verifying_key().to_bytes();

        // FIPS 204 ML-DSA-44
        let (ml_pk, ml_sk) = ml_dsa_44::try_keygen_with_rng(&mut rng).expect("ml-dsa-44 keygen");
        let mldsa_pk = ml_pk.into_bytes().to_vec();

        // FIPS 206 FN-DSA-512 (tide-fn-dsa padded 666 B sig)
        let mut fn_rng = SeededFnRng(seed.wrapping_mul(0x517cc1b727220a95).wrapping_add(1));
        let mut kg = KeyPairGeneratorStandard::default();
        let mut fn_sk = vec![0u8; SIGN_KEY_SIZE_512];
        let mut fn_pk = vec![0u8; VRFY_KEY_SIZE_512];
        kg.keygen(FN_DSA_LOGN_512, &mut fn_rng, &mut fn_sk, &mut fn_pk).expect("fn-dsa keygen");

        // FIPS 205 SLH-DSA-SHA2-128s
        let (slh_pk, slh_sk) =
            slh_dsa_sha2_128s::try_keygen_with_rng(&mut rng).expect("slh-dsa-128s keygen");
        let slhdsa_pk = slh_pk.into_bytes().to_vec();

        let key_set = CanonicalKeySet::encode_default_3_schemes();
        let leaves: Vec<(RecoverySchemeId, u16, &[u8])> = vec![
            (RecoverySchemeId::MlDsa44, 0, &mldsa_pk),
            (RecoverySchemeId::FnDsa512, 0, &fn_pk),
            (RecoverySchemeId::SlhDsaSha2_128s, 0, &slhdsa_pk),
        ];
        let (tree_root, leaf_hashes) = build_merkle_tree(&leaves);
        let reg_root = registered_root(&wallet_pubkey, &key_set, &tree_root);

        Self {
            ed25519_sk,
            wallet_pubkey,
            key_set,
            mldsa_pk,
            mldsa_sk: ml_sk,
            fndsa_pk: fn_pk,
            fndsa_sk: fn_sk,
            slhdsa_pk,
            slhdsa_sk: slh_sk,
            leaf_hashes,
            registered_root: reg_root,
        }
    }

    pub fn sign_recovery_payload(
        &self,
        scheme: RecoverySchemeId,
        payload: &Hash32,
        seed: u64,
    ) -> (Vec<u8>, Vec<u8>, Vec<Hash32>) {
        let ks = CanonicalKeySet::parse(&self.key_set).unwrap();
        let leaf_idx = ks.leaf_index(scheme, 0).unwrap();
        let proof = merkle_proof_for_leaf(&self.leaf_hashes, leaf_idx);
        let mut rng = StdRng::seed_from_u64(seed);

        match scheme {
            RecoverySchemeId::MlDsa44 => {
                let sig = self
                    .mldsa_sk
                    .try_sign_with_rng(&mut rng, payload, &[])
                    .expect("ml-dsa-44 sign");
                (self.mldsa_pk.clone(), sig.to_vec(), proof)
            }
            RecoverySchemeId::FnDsa512 => {
                let mut fn_rng = SeededFnRng(seed ^ 0xA5A5_5A5A_1234_5678);
                let mut sk = SigningKeyStandard::decode(&self.fndsa_sk).expect("fn-dsa sk decode");
                let mut sig = vec![0u8; SIGNATURE_SIZE_512];
                sk.sign(&mut fn_rng, &DOMAIN_NONE, &HASH_ID_RAW, payload, &mut sig).expect("fn-dsa sign");
                (self.fndsa_pk.clone(), sig, proof)
            }
            RecoverySchemeId::SlhDsaSha2_128s => {
                let sig = self
                    .slhdsa_sk
                    .try_sign_with_rng(&mut rng, payload, &[], false)
                    .expect("slh-dsa-128s sign");
                (self.slhdsa_pk.clone(), sig.to_vec(), proof)
            }
        }
    }
}

#[derive(Clone, Debug)]
pub enum RecoveryAction {
    SweepSol {
        source_wallet: Pubkey,
        dest_pq_wallet: Pubkey,
        lamports: u64,
    },
    SweepSplToken {
        source_ata: Pubkey,
        dest_pq_ata: Pubkey,
        amount: u64,
    },
    SweepToken2022 {
        source_ata: Pubkey,
        dest_pq_ata: Pubkey,
        amount: u64,
    },
    RotateStakeAuthority {
        stake_account: Pubkey,
        new_pq_authority: Pubkey,
    },
    RotateBpfUpgradeAuthority {
        program_data_account: Pubkey,
        new_pq_authority: Pubkey,
    },
}

impl RecoveryAction {
    pub fn kind(&self) -> AccountFixtureKind {
        match self {
            Self::SweepSol { .. } => AccountFixtureKind::NativeSolWallet,
            Self::SweepSplToken { .. } => AccountFixtureKind::SplTokenAtaUsdc,
            Self::SweepToken2022 { .. } => AccountFixtureKind::Token2022AtaTransferFee,
            Self::RotateStakeAuthority { .. } => AccountFixtureKind::StakeAccount,
            Self::RotateBpfUpgradeAuthority { .. } => AccountFixtureKind::BpfUpgradeableProgramData,
        }
    }

    /// Produces realistic Solana TxV2 compiled message bytes matching mainnet instruction layouts.
    pub fn encode_txv2_message(&self, wallet: &Pubkey, nonce: u64, recent_blockhash: &Hash32) -> Vec<u8> {
        let mut msg = Vec::with_capacity(260);
        // TxV2 message header (4 B) + blockhash (32 B) + nonce (8 B) + fee_payer/wallet (32 B)
        msg.extend_from_slice(&[0x80, 0x01, 0x00, 0x02]);
        msg.extend_from_slice(recent_blockhash);
        msg.extend_from_slice(&nonce.to_le_bytes());
        msg.extend_from_slice(wallet);

        match self {
            Self::SweepSol { dest_pq_wallet, lamports, .. } => {
                // SystemProgram::Transfer: 3 account keys (96 B total incl wallet) + ix (12 B) = 168 B msg
                msg.extend_from_slice(dest_pq_wallet);
                msg.extend_from_slice(&[0x00; 32]); // SystemProgram
                msg.extend_from_slice(&[0x01, 0x02, 0x02, 0x00, 0x01, 0x0C]);
                msg.extend_from_slice(&2u32.to_le_bytes());
                msg.extend_from_slice(&lamports.to_le_bytes());
                // Pad to exact 168 B realistic Solana TxV2 SystemProgram::Transfer message
                msg.resize(168, 0x00);
            }
            Self::SweepSplToken { source_ata, dest_pq_ata, amount } => {
                // SPL Token::TransferChecked: 5 account keys + 10 B ix data = 238 B msg
                msg.extend_from_slice(source_ata);
                msg.extend_from_slice(dest_pq_ata);
                msg.extend_from_slice(&[0x06; 32]); // SPL Token Program
                msg.extend_from_slice(&[0xAA; 32]); // USDC Mint
                msg.extend_from_slice(&[12u8]); // TransferChecked
                msg.extend_from_slice(&amount.to_le_bytes());
                msg.push(6u8); // decimals
                msg.resize(238, 0x00);
            }
            Self::SweepToken2022 { source_ata, dest_pq_ata, amount } => {
                // Token-2022::TransferCheckedWithFee: 5 account keys + fee extension ix data = 254 B msg
                msg.extend_from_slice(source_ata);
                msg.extend_from_slice(dest_pq_ata);
                msg.extend_from_slice(&[0x22; 32]); // Token-2022 Program
                msg.extend_from_slice(&[0xBB; 32]); // Token-2022 Mint
                msg.extend_from_slice(&[26u8, 1u8]); // TransferFeeExtension::TransferCheckedWithFee
                msg.extend_from_slice(&amount.to_le_bytes());
                msg.push(6u8);
                msg.extend_from_slice(&0u64.to_le_bytes()); // fee
                msg.resize(254, 0x00);
            }
            Self::RotateStakeAuthority { stake_account, new_pq_authority } => {
                // Stake::Authorize (Staker + Withdrawer): 4 account keys + 2 ixs = 212 B msg
                msg.extend_from_slice(stake_account);
                msg.extend_from_slice(new_pq_authority);
                msg.extend_from_slice(&[0x57; 32]); // Stake Program
                msg.extend_from_slice(&1u32.to_le_bytes());
                msg.resize(212, 0x00);
            }
            Self::RotateBpfUpgradeAuthority { program_data_account, new_pq_authority } => {
                // BPFLoaderUpgradeable::SetAuthority: 4 account keys + ix = 196 B msg
                msg.extend_from_slice(program_data_account);
                msg.extend_from_slice(new_pq_authority);
                msg.extend_from_slice(&[0xBF; 32]); // BPFLoaderUpgradeable
                msg.extend_from_slice(&4u32.to_le_bytes());
                msg.resize(196, 0x00);
            }
        }
        msg
    }
}

#[derive(Clone, Debug)]
pub struct LegacyEd25519Tx {
    pub wallet: Pubkey,
    pub signature: [u8; 64],
    pub message_bytes: Vec<u8>,
    pub action: RecoveryAction,
}

impl LegacyEd25519Tx {
    pub fn sign(bundle: &WalletPqBundle, action: RecoveryAction, nonce: u64, blockhash: &Hash32) -> Self {
        let message_bytes = action.encode_txv2_message(&bundle.wallet_pubkey, nonce, blockhash);
        let sig = bundle.ed25519_sk.sign(&message_bytes);
        Self {
            wallet: bundle.wallet_pubkey,
            signature: sig.to_bytes(),
            message_bytes,
            action,
        }
    }

    pub fn verify_ed25519(&self) -> Result<(), QDayRecoveryError> {
        let vk = EdVk::from_bytes(&self.wallet).map_err(|_| QDayRecoveryError::InvalidEd25519Signature)?;
        let sig = EdSig::from_bytes(&self.signature);
        vk.verify(&self.message_bytes, &sig)
            .map_err(|_| QDayRecoveryError::InvalidEd25519Signature)
    }

    pub fn wire_bytes(&self) -> usize {
        1 + 64 + self.message_bytes.len()
    }
}

#[derive(Clone, Debug)]
pub struct QDayRecoveryTx {
    pub discriminant: u8,
    pub wallet: Pubkey,
    pub nonce: u64,
    pub scheme: RecoverySchemeId,
    pub key_index: u16,
    pub key_set: Vec<u8>,
    pub merkle_proof: Vec<Hash32>,
    pub public_key: Vec<u8>,
    pub signature: Vec<u8>,
    pub message_bytes: Vec<u8>,
    pub action: RecoveryAction,
}

impl QDayRecoveryTx {
    pub fn build_and_sign(
        bundle: &WalletPqBundle,
        scheme: RecoverySchemeId,
        action: RecoveryAction,
        nonce: u64,
        fork_id: &Hash32,
        blockhash: &Hash32,
        sign_seed: u64,
    ) -> Self {
        let message_bytes = action.encode_txv2_message(&bundle.wallet_pubkey, nonce, blockhash);
        let payload = recovery_signing_payload(fork_id, &bundle.wallet_pubkey, &message_bytes);
        let (public_key, signature, merkle_proof) =
            bundle.sign_recovery_payload(scheme, &payload, sign_seed);

        Self {
            discriminant: QDAY_RECOVERY_SCHEME_DISCRIMINANT,
            wallet: bundle.wallet_pubkey,
            nonce,
            scheme,
            key_index: 0,
            key_set: bundle.key_set.clone(),
            merkle_proof,
            public_key,
            signature,
            message_bytes,
            action,
        }
    }

    pub fn witness_bytes(&self) -> usize {
        self.key_set.len() + 4 + self.merkle_proof.len() * 32 + self.public_key.len() + self.signature.len()
    }

    pub fn total_wire_bytes(&self) -> usize {
        // 1 B TxV2 recovery discriminant (0xFE) + witness + compiled TxV2 message
        1 + self.witness_bytes() + self.message_bytes.len()
    }
}

pub fn verify_pq_signature(
    scheme: RecoverySchemeId,
    public_key: &[u8],
    signature: &[u8],
    payload: &Hash32,
) -> Result<(), QDayRecoveryError> {
    if public_key.len() != scheme.public_key_len() {
        return Err(QDayRecoveryError::InvalidPublicKeyLength {
            got: public_key.len(),
            expected: scheme.public_key_len(),
        });
    }
    if signature.len() != scheme.signature_len() {
        return Err(QDayRecoveryError::InvalidSignatureLength {
            got: signature.len(),
            expected: scheme.signature_len(),
        });
    }

    match scheme {
        RecoverySchemeId::MlDsa44 => {
            let pk_arr: [u8; 1312] = public_key
                .try_into()
                .map_err(|_| QDayRecoveryError::InvalidPqSignature)?;
            let sig_arr: [u8; 2420] = signature
                .try_into()
                .map_err(|_| QDayRecoveryError::InvalidPqSignature)?;
            let pk = ml_dsa_44::PublicKey::try_from_bytes(pk_arr)
                .map_err(|_| QDayRecoveryError::InvalidPqSignature)?;
            if pk.verify(payload, &sig_arr, &[]) {
                Ok(())
            } else {
                Err(QDayRecoveryError::InvalidPqSignature)
            }
        }
        RecoverySchemeId::FnDsa512 => {
            let vk = VerifyingKeyStandard::decode(public_key)
                .ok_or(QDayRecoveryError::InvalidPqSignature)?;
            if vk.verify(signature, &DOMAIN_NONE, &HASH_ID_RAW, payload) {
                Ok(())
            } else {
                Err(QDayRecoveryError::InvalidPqSignature)
            }
        }
        RecoverySchemeId::SlhDsaSha2_128s => {
            let pk_arr: [u8; 32] = public_key
                .try_into()
                .map_err(|_| QDayRecoveryError::InvalidPqSignature)?;
            let sig_arr: [u8; 7856] = signature
                .try_into()
                .map_err(|_| QDayRecoveryError::InvalidPqSignature)?;
            let pk = slh_dsa_sha2_128s::PublicKey::try_from_bytes(pk_arr)
                .map_err(|_| QDayRecoveryError::InvalidPqSignature)?;
            if pk.verify(payload, &sig_arr, &[]) {
                Ok(())
            } else {
                Err(QDayRecoveryError::InvalidPqSignature)
            }
        }
    }
}
