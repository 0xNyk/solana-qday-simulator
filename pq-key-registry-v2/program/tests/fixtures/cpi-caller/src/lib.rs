#![cfg_attr(any(target_os = "solana", target_arch = "bpf"), no_std)]

//! Test fixture: a program that forwards an instruction through CPI.
//!
//! Accounts: two or three accounts for the target program, then the target
//! program itself. Invokes it with this instruction's data and those
//! accounts, keeping their signer and writable flags. The registry program tests use it to send
//! registry instructions through CPI with the wallet's signature, as any
//! program a wallet signs a transaction for could.

use pinocchio::{
    cpi::invoke,
    error::ProgramError,
    instruction::{InstructionAccount, InstructionView},
    program_entrypoint, AccountView, Address, ProgramResult,
};

#[cfg(any(target_os = "solana", target_arch = "bpf"))]
pinocchio::no_allocator!();
#[cfg(any(target_os = "solana", target_arch = "bpf"))]
pinocchio::nostd_panic_handler!();
program_entrypoint!(process_instruction);

pub fn process_instruction(
    _program_id: &Address,
    accounts: &mut [AccountView],
    instruction_data: &[u8],
) -> ProgramResult {
    match accounts {
        [a, b, callee] => forward(callee, [&*a, &*b], instruction_data),
        [a, b, c, callee] => forward(callee, [&*a, &*b, &*c], instruction_data),
        _ => Err(ProgramError::NotEnoughAccountKeys),
    }
}

fn forward<const N: usize>(
    callee: &AccountView,
    accounts: [&AccountView; N],
    data: &[u8],
) -> ProgramResult {
    let metas = accounts
        .map(|acct| InstructionAccount::new(acct.address(), acct.is_writable(), acct.is_signer()));
    invoke(
        &InstructionView {
            program_id: callee.address(),
            data,
            accounts: &metas,
        },
        &accounts,
    )
}
