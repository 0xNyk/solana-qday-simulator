//! `Create`: the lifecycle, the deposit, and bad input.

mod common;

use {
    common::*,
    mollusk_svm::{
        program::keyed_account_for_system_program,
        result::{types::TransactionProgramResult, ProgramResult},
    },
    solana_account::Account,
    solana_address::Address,
    solana_pq_key_registry_interface::{
        error::RegistryError,
        instruction,
        lock::lock_of,
        state::{Registry, ACCOUNT_LEN, ACCOUNT_VERSION},
    },
    solana_program_error::ProgramError,
    wincode::ZeroCopy,
};

#[test]
fn create_update_close() {
    let env = setup();

    // Create.
    let acct = env.registered(h(7));
    assert_eq!(acct.owner, env.program_id);
    assert_eq!(acct.lamports, env.rent());
    assert_eq!(
        Registry::from_bytes(&acct.data).unwrap(),
        &Registry {
            account_version: ACCOUNT_VERSION,
            bump: env.bump,
            wallet: env.wallet.to_bytes(),
            root: h(7),
            lock_nonce: NONCE_0,
            lock: lock_of(UNLOCK_0.as_bytes()),
        }
    );

    // Update: opens the first lock and sets the next.
    let r = env.mollusk.process_instruction(
        &env.update_ix(env.wallet, h(8), UNLOCK_0),
        &[(env.wallet, system_account(SOL)), (env.registry, acct)],
    );
    assert_eq!(r.program_result, ProgramResult::Success);
    let acct = r.get_account(&env.registry).unwrap().clone();
    let reg = Registry::from_bytes(&acct.data).unwrap();
    assert_eq!(
        (reg.root, reg.lock_nonce, reg.lock),
        (h(8), NONCE_1, lock_of(UNLOCK_1.as_bytes()))
    );

    // The revealed unlock no longer opens anything.
    let dest = Address::new_unique();
    let r = env.mollusk.process_instruction(
        &env.close_ix(env.wallet, dest, UNLOCK_0),
        &[
            (env.wallet, system_account(SOL)),
            (env.registry, acct.clone()),
            (dest, system_account(5)),
        ],
    );
    assert_eq!(r.program_result, custom(RegistryError::WrongUnlock));

    // Close.
    let r = env.mollusk.process_instruction(
        &env.close_ix(env.wallet, dest, UNLOCK_1),
        &[
            (env.wallet, system_account(SOL)),
            (env.registry, acct),
            (dest, system_account(5)),
        ],
    );
    assert_eq!(r.program_result, ProgramResult::Success);
    assert_eq!(r.get_account(&dest).unwrap().lamports, 5 + env.rent());
    let closed = r.get_account(&env.registry).unwrap();
    assert_eq!(closed.lamports, 0);
    assert!(closed.data.is_empty());
    assert_eq!(closed.owner, solana_system_interface::program::id());
}

#[test]
fn create_needs_the_deposit_at_the_registry() {
    let env = setup();
    // Not funded, or funded below the rent-exempt minimum.
    for lamports in [0, env.rent() - 1] {
        assert_eq!(
            env.create(system_account(lamports), h(7)).0,
            ProgramResult::Failure(ProgramError::AccountNotRentExempt)
        );
    }
    // More than the minimum: everything stays in the registry.
    let (r, acct) = env.create(system_account(env.rent() + 1), h(7));
    assert_eq!(r, ProgramResult::Success);
    assert_eq!(acct.owner, env.program_id);
    assert_eq!(acct.lamports, env.rent() + 1);
    assert_eq!(Registry::from_bytes(&acct.data).unwrap().root, h(7));
}

#[test]
fn create_rejects_bad_input() {
    let env = setup();
    assert_eq!(
        env.create(env.funded(), h(0)).0,
        custom(RegistryError::ZeroRoot)
    );
    assert_eq!(
        env.create(env.registered(h(7)), h(9)).0,
        custom(RegistryError::AlreadyInitialized)
    );

    // The zero lock.
    let r = env.mollusk.process_instruction(
        &instruction::create(&env.program_id, &env.wallet, h(7), NONCE_0, h(0)),
        &[
            (env.wallet, system_account(SOL)),
            (env.registry, env.funded()),
            keyed_account_for_system_program(),
        ],
    );
    assert_eq!(r.program_result, custom(RegistryError::ZeroLock));

    // The registry of another wallet.
    let other = Address::new_unique();
    let mut ix = env.create_ix(other, h(7));
    ix.accounts[1].pubkey = env.registry;
    let r = env.mollusk.process_instruction(
        &ix,
        &[
            (other, system_account(SOL)),
            (env.registry, env.funded()),
            keyed_account_for_system_program(),
        ],
    );
    assert_eq!(
        r.program_result,
        custom(RegistryError::InvalidRegistryAddress)
    );

    // The wallet did not sign.
    let mut ix = env.create_ix(env.wallet, h(7));
    ix.accounts[0].is_signer = false;
    let r = env.mollusk.process_instruction(
        &ix,
        &[
            (env.wallet, system_account(SOL)),
            (env.registry, env.funded()),
            keyed_account_for_system_program(),
        ],
    );
    assert_eq!(
        r.program_result,
        ProgramResult::Failure(ProgramError::MissingRequiredSignature)
    );

    // The registry is not writable.
    let mut ix = env.create_ix(env.wallet, h(7));
    ix.accounts[1].is_writable = false;
    let r = env.mollusk.process_instruction(
        &ix,
        &[
            (env.wallet, system_account(SOL)),
            (env.registry, env.funded()),
            keyed_account_for_system_program(),
        ],
    );
    assert_eq!(
        r.program_result,
        ProgramResult::Failure(ProgramError::InvalidArgument)
    );

    // Another account in place of the System Program.
    let not_system = Address::new_unique();
    let mut ix = env.create_ix(env.wallet, h(7));
    ix.accounts[2].pubkey = not_system;
    let r = env.mollusk.process_instruction(
        &ix,
        &[
            (env.wallet, system_account(SOL)),
            (env.registry, env.funded()),
            (not_system, system_account(0)),
        ],
    );
    assert_eq!(
        r.program_result,
        ProgramResult::Failure(ProgramError::IncorrectProgramId)
    );
}

#[test]
fn create_needs_an_empty_system_account() {
    let env = setup();
    let funded_with_data = Account {
        data: vec![0; ACCOUNT_LEN],
        ..env.funded()
    };
    let owned_by_another_program = Account {
        owner: Address::new_unique(),
        ..env.funded()
    };
    for acct in [funded_with_data, owned_by_another_program] {
        let (r, after) = env.create(acct.clone(), h(7));
        assert_eq!(r, custom(RegistryError::AlreadyInitialized));
        assert_eq!(after, acct);
    }
}

#[test]
fn update_with_the_same_root_rotates_the_lock() {
    let env = setup();
    let acct = env.registered(h(7));
    let r = env.mollusk.process_instruction(
        &env.update_ix(env.wallet, h(7), UNLOCK_0),
        &[(env.wallet, system_account(SOL)), (env.registry, acct)],
    );
    assert_eq!(r.program_result, ProgramResult::Success);
    let reg = Registry::from_bytes(&r.get_account(&env.registry).unwrap().data).unwrap();
    assert_eq!(
        (reg.root, reg.lock_nonce, reg.lock),
        (h(7), NONCE_1, lock_of(UNLOCK_1.as_bytes()))
    );
}

#[test]
fn close_to_the_wallet() {
    let env = setup();
    let acct = env.registered(h(7));
    let r = env.mollusk.process_instruction(
        &env.close_ix(env.wallet, env.wallet, UNLOCK_0),
        &[(env.wallet, system_account(SOL)), (env.registry, acct)],
    );
    assert_eq!(r.program_result, ProgramResult::Success);
    assert_eq!(
        r.get_account(&env.wallet).unwrap().lamports,
        SOL + env.rent()
    );
    assert_eq!(r.get_account(&env.registry).unwrap().lamports, 0);
}

#[test]
fn close_refuses_to_overflow_the_destination() {
    let env = setup();
    let acct = env.registered(h(7));
    let dest = Address::new_unique();
    let r = env.mollusk.process_instruction(
        &env.close_ix(env.wallet, dest, UNLOCK_0),
        &[
            (env.wallet, system_account(SOL)),
            (env.registry, acct),
            (dest, system_account(u64::MAX)),
        ],
    );
    assert_eq!(
        r.program_result,
        ProgramResult::Failure(ProgramError::ArithmeticOverflow)
    );
}

#[test]
fn create_with_deposit_funds_and_registers() {
    let env = setup();
    let payer = Address::new_unique();
    let rent = env.rent();
    let register = |prefund: u64, deposit: u64| {
        let ixs = instruction::create_with_deposit(
            &env.program_id,
            &payer,
            &env.wallet,
            deposit,
            h(7),
            NONCE_0,
            lock_of(UNLOCK_0.as_bytes()),
        );
        env.transaction(
            &ixs,
            &[
                (payer, system_account(SOL)),
                (env.wallet, system_account(SOL)),
                (env.registry, system_account(prefund)),
                keyed_account_for_system_program(),
            ],
        )
    };

    // The registry does not exist yet; the deposit is the whole minimum. Then
    // the registry already holds part of it, as anyone can send lamports to
    // the PDA, or all of it.
    for prefund in [0, 1, rent / 2, rent] {
        let deposit = rent - prefund;
        let r = register(prefund, deposit);
        assert_eq!(r.program_result, TransactionProgramResult::Success);
        let acct = r.get_account(&env.registry).unwrap();
        assert_eq!(acct.owner, env.program_id);
        assert_eq!(acct.lamports, rent);
        assert_eq!(Registry::from_bytes(&acct.data).unwrap().root, h(7));
        assert_eq!(r.get_account(&payer).unwrap().lamports, SOL - deposit);
    }

    // A deposit one lamport short fails the transaction at `Create`.
    let prefund = rent / 2;
    let r = register(prefund, rent - prefund - 1);
    assert_eq!(
        r.program_result,
        TransactionProgramResult::Failure(1, ProgramError::AccountNotRentExempt)
    );
    let acct = r.get_account(&env.registry).unwrap();
    assert_eq!(acct.owner, solana_system_interface::program::id());
    assert_eq!(acct.lamports, prefund);
}

#[test]
fn close_and_create_again_in_one_transaction() {
    let env = setup();
    let acct = env.registered(h(7));
    let rent = env.rent();
    // Close to the wallet, which pays the deposit of the new registration
    // from the refund.
    let [deposit, create] = instruction::create_with_deposit(
        &env.program_id,
        &env.wallet,
        &env.wallet,
        rent,
        h(9),
        NONCE_1,
        lock_of(UNLOCK_1.as_bytes()),
    );
    let r = env.transaction(
        &[
            env.close_ix(env.wallet, env.wallet, UNLOCK_0),
            deposit,
            create,
        ],
        &[
            (env.wallet, system_account(SOL)),
            (env.registry, acct),
            keyed_account_for_system_program(),
        ],
    );
    assert_eq!(r.program_result, TransactionProgramResult::Success);
    let acct = r.get_account(&env.registry).unwrap();
    assert_eq!(acct.owner, env.program_id);
    assert_eq!(acct.lamports, rent);
    assert_eq!(
        Registry::from_bytes(&acct.data).unwrap(),
        &Registry {
            account_version: ACCOUNT_VERSION,
            bump: env.bump,
            wallet: env.wallet.to_bytes(),
            root: h(9),
            lock_nonce: NONCE_1,
            lock: lock_of(UNLOCK_1.as_bytes()),
        }
    );
    assert_eq!(r.get_account(&env.wallet).unwrap().lamports, SOL);
}
