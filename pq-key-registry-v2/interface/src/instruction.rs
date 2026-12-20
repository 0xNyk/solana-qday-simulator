//! Instruction encoding: a one-byte discriminator followed by fixed-layout
//! fields. Preserves all v1 instructions and adds v2 commit-reveal instructions
//! with payload-bound unlock and configurable slot timelocks.

#[cfg(feature = "wincode")]
use wincode::{SchemaRead, SchemaWrite};
#[cfg(feature = "alloc")]
use {
    crate::find_registry_address,
    alloc::vec::Vec,
    solana_address::Address,
    solana_instruction::{AccountMeta, Instruction},
    wincode::config::DefaultConfig,
};
use {crate::lock::LockNonce, solana_hash::Hash};

#[cfg(feature = "alloc")]
const SYSTEM_PROGRAM_ID: solana_address::Address = solana_address::Address::new_from_array([0; 32]);

#[repr(u8)]
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "wincode", derive(SchemaWrite, SchemaRead))]
#[cfg_attr(feature = "wincode", wincode(tag_encoding = "u8"))]
pub enum RegistryInstruction {
    /// v1 Create: `[0, root:[32], lock_nonce:[16], lock:[32]]`.
    Create,
    /// v1 Update: `[1, new_root:[32], unlock:[32], next_lock_nonce:[16], next_lock:[32]]`.
    Update,
    /// v1 Close: `[2, unlock:[32]]`.
    Close,
    /// v2 CreateV2: `[3, root:[32], lock_nonce:[16], lock:[32], timelock_slots:[8]]`.
    /// Allocates 162-byte `RegistryV2` with commit-reveal and slot timelock support.
    CreateV2,
    /// v2 CommitAction: `[4, commit_hash:[32]]`.
    /// Step 1 of commit-reveal: commits `SHA256(tag(COMMIT_TAG) || unlock || payload_binding)`
    /// on chain without revealing `unlock`, recording the current slot.
    CommitAction,
    /// v2 RevealUpdate: `[5, new_root:[32], unlock:[32], next_lock_nonce:[16], next_lock:[32]]`.
    /// Step 2 for Update: verifies timelock elapsed, `lock_of(unlock)`, and `commit_hash`.
    RevealUpdate,
    /// v2 RevealClose: `[6, unlock:[32]]`.
    /// Step 2 for Close: verifies timelock elapsed, `lock_of(unlock)`, and bound `destination`.
    RevealClose,
    /// v2 CancelCommit: `[7]`. Clears a pending commit.
    CancelCommit,
}

#[repr(C)]
#[cfg_attr(feature = "wincode", derive(SchemaWrite, SchemaRead))]
#[cfg_attr(feature = "wincode", wincode(assert_zero_copy))]
#[cfg_attr(test, derive(Debug, PartialEq))]
pub struct CreateData {
    pub root: Hash,
    pub lock_nonce: LockNonce,
    pub lock: Hash,
}

#[repr(C)]
#[cfg_attr(feature = "wincode", derive(SchemaWrite, SchemaRead))]
#[cfg_attr(feature = "wincode", wincode(assert_zero_copy))]
#[cfg_attr(test, derive(Debug, PartialEq))]
pub struct UpdateData {
    pub new_root: Hash,
    pub unlock: Hash,
    pub next_lock_nonce: LockNonce,
    pub next_lock: Hash,
}

#[repr(C)]
#[cfg_attr(feature = "wincode", derive(SchemaWrite, SchemaRead))]
#[cfg_attr(feature = "wincode", wincode(assert_zero_copy))]
#[cfg_attr(test, derive(Debug, PartialEq))]
pub struct CloseData {
    pub unlock: Hash,
}

#[repr(C)]
#[cfg_attr(feature = "wincode", derive(SchemaWrite, SchemaRead))]
#[cfg_attr(feature = "wincode", wincode(assert_zero_copy))]
#[cfg_attr(test, derive(Debug, PartialEq))]
pub struct CreateV2Data {
    pub root: Hash,
    pub lock_nonce: LockNonce,
    pub lock: Hash,
    pub timelock_slots: [u8; 8],
}

#[repr(C)]
#[cfg_attr(feature = "wincode", derive(SchemaWrite, SchemaRead))]
#[cfg_attr(feature = "wincode", wincode(assert_zero_copy))]
#[cfg_attr(test, derive(Debug, PartialEq))]
pub struct CommitActionData {
    pub commit: Hash,
}

#[cfg(all(feature = "alloc", feature = "wincode"))]
fn encode_instruction<
    E: SchemaWrite<DefaultConfig, Src = E>,
    D: SchemaWrite<DefaultConfig, Src = D>,
>(
    discriminant: E,
    data: &D,
) -> Vec<u8> {
    let mut instruction_data =
        Vec::with_capacity(1usize.checked_add(core::mem::size_of::<D>()).unwrap());
    wincode::serialize_into(&mut instruction_data, &discriminant).unwrap();
    wincode::serialize_into(&mut instruction_data, data).unwrap();
    instruction_data
}

#[cfg(all(feature = "alloc", feature = "wincode"))]
pub fn create(
    program_id: &Address,
    wallet: &Address,
    root: Hash,
    lock_nonce: LockNonce,
    lock: Hash,
) -> Instruction {
    Instruction {
        program_id: *program_id,
        data: encode_instruction(
            RegistryInstruction::Create,
            &CreateData {
                root,
                lock_nonce,
                lock,
            },
        ),
        accounts: alloc::vec![
            AccountMeta::new_readonly(*wallet, true),
            AccountMeta::new(find_registry_address(program_id, wallet).0, false),
            AccountMeta::new_readonly(SYSTEM_PROGRAM_ID, false),
        ],
    }
}

#[cfg(all(feature = "alloc", feature = "wincode"))]
pub fn create_with_deposit(
    program_id: &Address,
    payer: &Address,
    wallet: &Address,
    deposit: u64,
    root: Hash,
    lock_nonce: LockNonce,
    lock: Hash,
) -> [Instruction; 2] {
    let registry = find_registry_address(program_id, wallet).0;
    [
        solana_system_interface::instruction::transfer(payer, &registry, deposit),
        create(program_id, wallet, root, lock_nonce, lock),
    ]
}

#[cfg(all(feature = "alloc", feature = "wincode"))]
pub fn update(
    program_id: &Address,
    wallet: &Address,
    new_root: Hash,
    unlock: Hash,
    next_lock_nonce: LockNonce,
    next_lock: Hash,
) -> Instruction {
    Instruction {
        program_id: *program_id,
        data: encode_instruction(
            RegistryInstruction::Update,
            &UpdateData {
                new_root,
                unlock,
                next_lock_nonce,
                next_lock,
            },
        ),
        accounts: alloc::vec![
            AccountMeta::new_readonly(*wallet, true),
            AccountMeta::new(find_registry_address(program_id, wallet).0, false),
        ],
    }
}

#[cfg(all(feature = "alloc", feature = "wincode"))]
pub fn close(
    program_id: &Address,
    wallet: &Address,
    destination: &Address,
    unlock: Hash,
) -> Instruction {
    Instruction {
        program_id: *program_id,
        data: encode_instruction(RegistryInstruction::Close, &CloseData { unlock }),
        accounts: alloc::vec![
            AccountMeta::new_readonly(*wallet, true),
            AccountMeta::new(find_registry_address(program_id, wallet).0, false),
            AccountMeta::new(*destination, false),
        ],
    }
}

#[cfg(all(feature = "alloc", feature = "wincode"))]
pub fn create_v2(
    program_id: &Address,
    wallet: &Address,
    root: Hash,
    lock_nonce: LockNonce,
    lock: Hash,
    timelock_slots: u64,
) -> Instruction {
    Instruction {
        program_id: *program_id,
        data: encode_instruction(
            RegistryInstruction::CreateV2,
            &CreateV2Data {
                root,
                lock_nonce,
                lock,
                timelock_slots: timelock_slots.to_le_bytes(),
            },
        ),
        accounts: alloc::vec![
            AccountMeta::new_readonly(*wallet, true),
            AccountMeta::new(find_registry_address(program_id, wallet).0, false),
            AccountMeta::new_readonly(SYSTEM_PROGRAM_ID, false),
        ],
    }
}

#[cfg(all(feature = "alloc", feature = "wincode"))]
pub fn commit_action(program_id: &Address, wallet: &Address, commit: Hash) -> Instruction {
    Instruction {
        program_id: *program_id,
        data: encode_instruction(
            RegistryInstruction::CommitAction,
            &CommitActionData { commit },
        ),
        accounts: alloc::vec![
            AccountMeta::new_readonly(*wallet, true),
            AccountMeta::new(find_registry_address(program_id, wallet).0, false),
        ],
    }
}

#[cfg(all(feature = "alloc", feature = "wincode"))]
pub fn reveal_update(
    program_id: &Address,
    wallet: &Address,
    new_root: Hash,
    unlock: Hash,
    next_lock_nonce: LockNonce,
    next_lock: Hash,
) -> Instruction {
    Instruction {
        program_id: *program_id,
        data: encode_instruction(
            RegistryInstruction::RevealUpdate,
            &UpdateData {
                new_root,
                unlock,
                next_lock_nonce,
                next_lock,
            },
        ),
        accounts: alloc::vec![
            AccountMeta::new_readonly(*wallet, true),
            AccountMeta::new(find_registry_address(program_id, wallet).0, false),
        ],
    }
}

#[cfg(all(feature = "alloc", feature = "wincode"))]
pub fn reveal_close(
    program_id: &Address,
    wallet: &Address,
    destination: &Address,
    unlock: Hash,
) -> Instruction {
    Instruction {
        program_id: *program_id,
        data: encode_instruction(RegistryInstruction::RevealClose, &CloseData { unlock }),
        accounts: alloc::vec![
            AccountMeta::new_readonly(*wallet, true),
            AccountMeta::new(find_registry_address(program_id, wallet).0, false),
            AccountMeta::new(*destination, false),
        ],
    }
}

#[cfg(all(feature = "alloc", feature = "wincode"))]
pub fn cancel_commit(program_id: &Address, wallet: &Address) -> Instruction {
    Instruction {
        program_id: *program_id,
        data: alloc::vec![RegistryInstruction::CancelCommit as u8],
        accounts: alloc::vec![
            AccountMeta::new_readonly(*wallet, true),
            AccountMeta::new(find_registry_address(program_id, wallet).0, false),
        ],
    }
}

#[cfg(test)]
mod tests {
    use {super::*, wincode::ZeroCopy};

    fn h(b: u8) -> Hash {
        Hash::new_from_array([b; 32])
    }

    #[test]
    fn roundtrip() {
        for (i, ix) in [
            RegistryInstruction::Create,
            RegistryInstruction::Update,
            RegistryInstruction::Close,
            RegistryInstruction::CreateV2,
            RegistryInstruction::CommitAction,
            RegistryInstruction::RevealUpdate,
            RegistryInstruction::RevealClose,
            RegistryInstruction::CancelCommit,
        ]
        .into_iter()
        .enumerate()
        {
            assert_eq!(i as u8, ix as u8);
        }
    }

    #[test]
    fn layout() {
        let create = CreateData {
            root: h(9),
            lock_nonce: [1; 16],
            lock: h(2),
        };
        assert_eq!(
            wincode::serialized_size(&create).unwrap(),
            core::mem::size_of::<CreateData>() as u64
        );
        let data = wincode::serialize(&create).unwrap();
        assert_eq!((data[0], data[32], data[48]), (9, 1, 2));
        let deserialized = CreateData::from_bytes(&data).unwrap();
        assert_eq!(&create, deserialized);

        let create_v2_data = CreateV2Data {
            root: h(9),
            lock_nonce: [1; 16],
            lock: h(2),
            timelock_slots: 150u64.to_le_bytes(),
        };
        assert_eq!(core::mem::size_of::<CreateV2Data>(), 88);
        let data_v2 = wincode::serialize(&create_v2_data).unwrap();
        assert_eq!(CreateV2Data::from_bytes(&data_v2).unwrap(), &create_v2_data);

        let commit_data = CommitActionData { commit: h(7) };
        let commit_bytes = wincode::serialize(&commit_data).unwrap();
        assert_eq!(CommitActionData::from_bytes(&commit_bytes).unwrap(), &commit_data);

        let update = UpdateData {
            new_root: h(8),
            unlock: h(3),
            next_lock_nonce: [4; 16],
            next_lock: h(5),
        };
        let data = wincode::serialize(&update).unwrap();
        assert_eq!(UpdateData::from_bytes(&data).unwrap(), &update);

        let close = CloseData { unlock: h(6) };
        let data = wincode::serialize(&close).unwrap();
        assert_eq!(CloseData::from_bytes(&data).unwrap(), &close);
    }

    #[test]
    fn create_with_deposit_funds_the_registry_first() {
        let (program_id, payer, wallet) = (
            Address::new_unique(),
            Address::new_unique(),
            Address::new_unique(),
        );
        let [transfer, create_ix] =
            create_with_deposit(&program_id, &payer, &wallet, 42, h(1), [2; 16], h(3));
        let registry = find_registry_address(&program_id, &wallet).0;
        assert_eq!(
            transfer,
            solana_system_interface::instruction::transfer(&payer, &registry, 42)
        );
        assert_eq!(create_ix, create(&program_id, &wallet, h(1), [2; 16], h(3)));
    }
}
