#![cfg_attr(any(target_os = "solana", target_arch = "bpf"), no_std)]

//! PQ key registry program (v1 + v2 commit-reveal and timelock).

use {
    pinocchio::{
        cpi::{Seed, Signer},
        error::ProgramError,
        program_entrypoint,
        sysvars::{clock::Clock, rent::Rent, Sysvar},
        AccountView, Address, ProgramResult,
    },
    pinocchio_system::instructions::CreateAccountAllowPrefund,
    solana_hash::Hash,
    solana_pq_key_registry_interface::{
        error::RegistryError,
        instruction::{
            CloseData, CommitActionData, CreateData, CreateV2Data, RegistryInstruction, UpdateData,
        },
        lock::{
            close_binding, commit_hash, lock_of, update_binding, LockNonce, ZERO_COMMIT, ZERO_LOCK,
        },
        merkle::ZERO_ROOT,
        state::{
            Registry, RegistryV2, ACCOUNT_LEN, ACCOUNT_LEN_V2, ACCOUNT_VERSION, ACCOUNT_VERSION_V2,
        },
        REGISTRY_SEED,
    },
    wincode::ZeroCopy,
};

#[cfg(any(target_os = "solana", target_arch = "bpf"))]
pinocchio::no_allocator!();
#[cfg(any(target_os = "solana", target_arch = "bpf"))]
pinocchio::nostd_panic_handler!();
program_entrypoint!(process_instruction);

pub fn process_instruction(
    program_id: &Address,
    accounts: &mut [AccountView],
    instruction_data: &[u8],
) -> ProgramResult {
    if stack_height() != TRANSACTION_LEVEL_STACK_HEIGHT {
        return Err(err(RegistryError::NotTopLevel));
    }
    let (discriminant, rest) = instruction_data
        .split_first()
        .ok_or(ProgramError::InvalidInstructionData)?;
    let instruction_discriminant =
        wincode::deserialize(&[*discriminant]).map_err(|_| ProgramError::InvalidInstructionData)?;
    match instruction_discriminant {
        RegistryInstruction::Create => {
            let CreateData {
                root,
                lock_nonce,
                lock,
            } = CreateData::from_bytes(rest).map_err(|_| ProgramError::InvalidInstructionData)?;
            process_create(program_id, accounts, root, lock_nonce, lock)
        }
        RegistryInstruction::Update => {
            let UpdateData {
                new_root,
                unlock,
                next_lock_nonce,
                next_lock,
            } = UpdateData::from_bytes(rest).map_err(|_| ProgramError::InvalidInstructionData)?;
            process_update(
                program_id,
                accounts,
                new_root,
                unlock,
                next_lock_nonce,
                next_lock,
            )
        }
        RegistryInstruction::Close => {
            let CloseData { unlock } =
                CloseData::from_bytes(rest).map_err(|_| ProgramError::InvalidInstructionData)?;
            process_close(program_id, accounts, unlock)
        }
        RegistryInstruction::CreateV2 => {
            let CreateV2Data {
                root,
                lock_nonce,
                lock,
                timelock_slots,
            } = CreateV2Data::from_bytes(rest).map_err(|_| ProgramError::InvalidInstructionData)?;
            process_create_v2(program_id, accounts, root, lock_nonce, lock, timelock_slots)
        }
        RegistryInstruction::CommitAction => {
            let CommitActionData { commit } = CommitActionData::from_bytes(rest)
                .map_err(|_| ProgramError::InvalidInstructionData)?;
            process_commit_action(program_id, accounts, commit)
        }
        RegistryInstruction::RevealUpdate => {
            let UpdateData {
                new_root,
                unlock,
                next_lock_nonce,
                next_lock,
            } = UpdateData::from_bytes(rest).map_err(|_| ProgramError::InvalidInstructionData)?;
            process_reveal_update(
                program_id,
                accounts,
                new_root,
                unlock,
                next_lock_nonce,
                next_lock,
            )
        }
        RegistryInstruction::RevealClose => {
            let CloseData { unlock } =
                CloseData::from_bytes(rest).map_err(|_| ProgramError::InvalidInstructionData)?;
            process_reveal_close(program_id, accounts, unlock)
        }
        RegistryInstruction::CancelCommit => process_cancel_commit(program_id, accounts),
    }
}

fn err(e: RegistryError) -> ProgramError {
    ProgramError::Custom(e.into())
}

const TRANSACTION_LEVEL_STACK_HEIGHT: u64 = 1;

#[cfg(any(target_os = "solana", target_arch = "bpf"))]
fn stack_height() -> u64 {
    unsafe { pinocchio::syscalls::sol_get_stack_height() }
}

#[cfg(not(any(target_os = "solana", target_arch = "bpf")))]
fn stack_height() -> u64 {
    0
}

fn check_registry_account(
    program_id: &Address,
    wallet: &AccountView,
    registry: &AccountView,
) -> Result<(), ProgramError> {
    if !wallet.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if !registry.is_writable() {
        return Err(ProgramError::InvalidArgument);
    }
    if !registry.owned_by(program_id) {
        return Err(if registry.owned_by(&pinocchio_system::ID) {
            err(RegistryError::Uninitialized)
        } else {
            ProgramError::IllegalOwner
        });
    }
    Ok(())
}

fn load<'r>(
    registry_address: &Address,
    registry_data: &'r mut [u8],
    program_id: &Address,
    wallet: &AccountView,
    unlock: &Hash,
) -> Result<&'r mut Registry, ProgramError> {
    let reg =
        Registry::from_bytes_mut(registry_data).map_err(|_| ProgramError::InvalidAccountData)?;
    if reg.account_version != ACCOUNT_VERSION {
        return Err(ProgramError::InvalidAccountData);
    }
    if reg.wallet != wallet.address().to_bytes() {
        return Err(err(RegistryError::WalletMismatch));
    }
    let expected = Address::derive_address(
        &[REGISTRY_SEED, wallet.address().as_ref()],
        Some(reg.bump),
        program_id,
    );
    if *registry_address != expected {
        return Err(err(RegistryError::InvalidRegistryAddress));
    }
    if lock_of(unlock.as_bytes()) != reg.lock {
        return Err(err(RegistryError::WrongUnlock));
    }
    Ok(reg)
}

fn load_v2<'r>(
    registry_address: &Address,
    registry_data: &'r mut [u8],
    program_id: &Address,
    wallet: &AccountView,
) -> Result<&'r mut RegistryV2, ProgramError> {
    let reg =
        RegistryV2::from_bytes_mut(registry_data).map_err(|_| ProgramError::InvalidAccountData)?;
    if reg.account_version != ACCOUNT_VERSION_V2 {
        return Err(ProgramError::InvalidAccountData);
    }
    if reg.wallet != wallet.address().to_bytes() {
        return Err(err(RegistryError::WalletMismatch));
    }
    let expected = Address::derive_address(
        &[REGISTRY_SEED, wallet.address().as_ref()],
        Some(reg.bump),
        program_id,
    );
    if *registry_address != expected {
        return Err(err(RegistryError::InvalidRegistryAddress));
    }
    Ok(reg)
}

fn process_create(
    program_id: &Address,
    accounts: &mut [AccountView],
    root: &Hash,
    lock_nonce: &LockNonce,
    lock: &Hash,
) -> ProgramResult {
    let [wallet, registry, system_program, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !wallet.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if !registry.is_writable() {
        return Err(ProgramError::InvalidArgument);
    }
    if *root == ZERO_ROOT {
        return Err(err(RegistryError::ZeroRoot));
    }
    if *lock == ZERO_LOCK {
        return Err(err(RegistryError::ZeroLock));
    }
    if system_program.address() != &pinocchio_system::ID {
        return Err(ProgramError::IncorrectProgramId);
    }
    let (expected, bump) =
        Address::derive_program_address(&[REGISTRY_SEED, wallet.address().as_ref()], program_id)
            .ok_or(ProgramError::InvalidSeeds)?;
    if *registry.address() != expected {
        return Err(err(RegistryError::InvalidRegistryAddress));
    }
    if !registry.owned_by(&pinocchio_system::ID) || !registry.is_data_empty() {
        return Err(err(RegistryError::AlreadyInitialized));
    }

    let bump_seed = [bump];
    let seeds = [
        Seed::from(REGISTRY_SEED),
        Seed::from(wallet.address().as_ref()),
        Seed::from(&bump_seed),
    ];
    let signer = Signer::from(&seeds);
    if registry.lamports() < Rent::get()?.try_minimum_balance(ACCOUNT_LEN)? {
        return Err(ProgramError::AccountNotRentExempt);
    }
    CreateAccountAllowPrefund {
        to: registry,
        space: ACCOUNT_LEN as u64,
        owner: program_id,
        funding: None,
    }
    .invoke_signed(&[signer])?;

    let mut registry_data = registry.try_borrow_mut()?;
    let reg = Registry::from_bytes_mut(&mut registry_data)
        .map_err(|_| ProgramError::InvalidAccountData)?;
    reg.account_version = ACCOUNT_VERSION;
    reg.bump = bump;
    reg.wallet = wallet.address().to_bytes();
    reg.root = *root;
    reg.lock_nonce = *lock_nonce;
    reg.lock = *lock;
    Ok(())
}

fn process_create_v2(
    program_id: &Address,
    accounts: &mut [AccountView],
    root: &Hash,
    lock_nonce: &LockNonce,
    lock: &Hash,
    timelock_slots: &[u8; 8],
) -> ProgramResult {
    let [wallet, registry, system_program, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !wallet.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if !registry.is_writable() {
        return Err(ProgramError::InvalidArgument);
    }
    if *root == ZERO_ROOT {
        return Err(err(RegistryError::ZeroRoot));
    }
    if *lock == ZERO_LOCK {
        return Err(err(RegistryError::ZeroLock));
    }
    if system_program.address() != &pinocchio_system::ID {
        return Err(ProgramError::IncorrectProgramId);
    }
    let (expected, bump) =
        Address::derive_program_address(&[REGISTRY_SEED, wallet.address().as_ref()], program_id)
            .ok_or(ProgramError::InvalidSeeds)?;
    if *registry.address() != expected {
        return Err(err(RegistryError::InvalidRegistryAddress));
    }
    if !registry.owned_by(&pinocchio_system::ID) || !registry.is_data_empty() {
        return Err(err(RegistryError::AlreadyInitialized));
    }

    let bump_seed = [bump];
    let seeds = [
        Seed::from(REGISTRY_SEED),
        Seed::from(wallet.address().as_ref()),
        Seed::from(&bump_seed),
    ];
    let signer = Signer::from(&seeds);
    if registry.lamports() < Rent::get()?.try_minimum_balance(ACCOUNT_LEN_V2)? {
        return Err(ProgramError::AccountNotRentExempt);
    }
    CreateAccountAllowPrefund {
        to: registry,
        space: ACCOUNT_LEN_V2 as u64,
        owner: program_id,
        funding: None,
    }
    .invoke_signed(&[signer])?;

    let mut registry_data = registry.try_borrow_mut()?;
    let reg = RegistryV2::from_bytes_mut(&mut registry_data)
        .map_err(|_| ProgramError::InvalidAccountData)?;
    reg.account_version = ACCOUNT_VERSION_V2;
    reg.bump = bump;
    reg.wallet = wallet.address().to_bytes();
    reg.root = *root;
    reg.lock_nonce = *lock_nonce;
    reg.lock = *lock;
    reg.timelock_slots = *timelock_slots;
    reg.pending_commit = ZERO_COMMIT;
    reg.pending_commit_slot = 0u64.to_le_bytes();
    Ok(())
}

fn process_commit_action(
    program_id: &Address,
    accounts: &mut [AccountView],
    commit: &Hash,
) -> ProgramResult {
    let [wallet, registry, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    check_registry_account(program_id, wallet, registry)?;
    if *commit == ZERO_COMMIT {
        return Err(err(RegistryError::ZeroCommit));
    }
    let current_slot = Clock::get()?.slot;
    let registry_address = *registry.address();
    let mut registry_data = registry.try_borrow_mut()?;
    let reg = load_v2(&registry_address, &mut registry_data, program_id, wallet)?;
    reg.pending_commit = *commit;
    reg.pending_commit_slot = current_slot.to_le_bytes();
    Ok(())
}

fn process_reveal_update(
    program_id: &Address,
    accounts: &mut [AccountView],
    new_root: &Hash,
    unlock: &Hash,
    next_lock_nonce: &LockNonce,
    next_lock: &Hash,
) -> ProgramResult {
    let [wallet, registry, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    check_registry_account(program_id, wallet, registry)?;
    let current_slot = Clock::get()?.slot;
    let registry_address = *registry.address();
    let mut registry_data = registry.try_borrow_mut()?;
    let reg = load_v2(&registry_address, &mut registry_data, program_id, wallet)?;
    if !reg.has_pending_commit() {
        return Err(err(RegistryError::NoPendingCommit));
    }
    if !reg.is_timelock_elapsed(current_slot) {
        return Err(err(RegistryError::TimelockNotElapsed));
    }
    if lock_of(unlock.as_bytes()) != reg.lock {
        return Err(err(RegistryError::WrongUnlock));
    }
    let binding = update_binding(&reg.wallet, new_root, next_lock_nonce, next_lock);
    if commit_hash(unlock.as_bytes(), &binding) != reg.pending_commit {
        return Err(err(RegistryError::CommitMismatch));
    }
    if *new_root == ZERO_ROOT {
        return Err(err(RegistryError::ZeroRoot));
    }
    if *next_lock == ZERO_LOCK {
        return Err(err(RegistryError::ZeroLock));
    }
    if *next_lock == reg.lock {
        return Err(err(RegistryError::LockReused));
    }
    reg.root = *new_root;
    reg.lock_nonce = *next_lock_nonce;
    reg.lock = *next_lock;
    reg.pending_commit = ZERO_COMMIT;
    reg.pending_commit_slot = 0u64.to_le_bytes();
    Ok(())
}

fn process_reveal_close(
    program_id: &Address,
    accounts: &mut [AccountView],
    unlock: &Hash,
) -> ProgramResult {
    let [wallet, registry, destination, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    check_registry_account(program_id, wallet, registry)?;
    if !destination.is_writable() {
        return Err(ProgramError::InvalidArgument);
    }
    if destination.address() == registry.address() {
        return Err(err(RegistryError::InvalidDestination));
    }
    let current_slot = Clock::get()?.slot;
    {
        let registry_address = *registry.address();
        let mut registry_data = registry.try_borrow_mut()?;
        let reg = load_v2(&registry_address, &mut registry_data, program_id, wallet)?;
        if !reg.has_pending_commit() {
            return Err(err(RegistryError::NoPendingCommit));
        }
        if !reg.is_timelock_elapsed(current_slot) {
            return Err(err(RegistryError::TimelockNotElapsed));
        }
        if lock_of(unlock.as_bytes()) != reg.lock {
            return Err(err(RegistryError::WrongUnlock));
        }
        let binding = close_binding(&reg.wallet, &destination.address().to_bytes());
        if commit_hash(unlock.as_bytes(), &binding) != reg.pending_commit {
            return Err(err(RegistryError::CommitMismatch));
        }
    }
    let lamports = registry.lamports();
    let total = destination
        .lamports()
        .checked_add(lamports)
        .ok_or(ProgramError::ArithmeticOverflow)?;
    destination.set_lamports(total);
    registry.close()
}

fn process_cancel_commit(program_id: &Address, accounts: &mut [AccountView]) -> ProgramResult {
    let [wallet, registry, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    check_registry_account(program_id, wallet, registry)?;
    let registry_address = *registry.address();
    let mut registry_data = registry.try_borrow_mut()?;
    let reg = load_v2(&registry_address, &mut registry_data, program_id, wallet)?;
    reg.pending_commit = ZERO_COMMIT;
    reg.pending_commit_slot = 0u64.to_le_bytes();
    Ok(())
}

fn process_update(
    program_id: &Address,
    accounts: &mut [AccountView],
    new_root: &Hash,
    unlock: &Hash,
    next_lock_nonce: &LockNonce,
    next_lock: &Hash,
) -> ProgramResult {
    let [wallet, registry, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    check_registry_account(program_id, wallet, registry)?;
    let registry_address = *registry.address();
    let mut registry_data = registry.try_borrow_mut()?;
    let reg = load(
        &registry_address,
        &mut registry_data,
        program_id,
        wallet,
        unlock,
    )?;
    if *new_root == ZERO_ROOT {
        return Err(err(RegistryError::ZeroRoot));
    }
    if *next_lock == ZERO_LOCK {
        return Err(err(RegistryError::ZeroLock));
    }
    if *next_lock == reg.lock {
        return Err(err(RegistryError::LockReused));
    }
    reg.root = *new_root;
    reg.lock_nonce = *next_lock_nonce;
    reg.lock = *next_lock;
    Ok(())
}

fn process_close(
    program_id: &Address,
    accounts: &mut [AccountView],
    unlock: &Hash,
) -> ProgramResult {
    let [wallet, registry, destination, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    check_registry_account(program_id, wallet, registry)?;
    {
        let registry_address = *registry.address();
        let mut registry_data = registry.try_borrow_mut()?;
        load(
            &registry_address,
            &mut registry_data,
            program_id,
            wallet,
            unlock,
        )?;
    }
    if !destination.is_writable() {
        return Err(ProgramError::InvalidArgument);
    }
    if destination.address() == registry.address() {
        return Err(err(RegistryError::InvalidDestination));
    }
    let lamports = registry.lamports();
    let total = destination
        .lamports()
        .checked_add(lamports)
        .ok_or(ProgramError::ArithmeticOverflow)?;
    destination.set_lamports(total);
    registry.close()
}
