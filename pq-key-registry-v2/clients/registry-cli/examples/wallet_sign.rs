//! DEMO ONLY: stands in for a hardware wallet, to try `--wallet-address`
//! without one. Prints the ed25519 signature, in base58, of the base64
//! message that `register`, `update` or `close` printed with `--sign-only`,
//! for `--signer`.
//! An example, so it is never part of the released tool.
//!
//! Usage: cargo run --release -p solana-pq-key-registry --example wallet_sign -- KEYPAIR_FILE MESSAGE_BASE64

use {
    solana_keypair::read_keypair_file, solana_pq_key_registry_keys::keyfile::decode_base64,
    solana_signer::Signer, std::process::ExitCode,
};

fn run() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    let (Some(keypair), Some(message), None) = (args.next(), args.next(), args.next()) else {
        return Err("usage: wallet_sign KEYPAIR_FILE MESSAGE_BASE64".into());
    };
    let message = decode_base64(&message).ok_or("the message is not base64")?;
    let keypair = read_keypair_file(&keypair).map_err(|e| format!("{keypair}: {e}"))?;
    println!("{}", keypair.sign_message(&message));
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
