//! The update lock: derived from the wallet seed or a passphrase.

use {
    crate::{session::Session, verbose::veprintln},
    clap::Args,
    solana_address::Address,
    solana_hash::Hash,
    solana_pq_key_registry_cli_common::secret::{read_line_secret, PassphraseArg},
    solana_pq_key_registry_interface::{
        lock::{lock_of, LockNonce},
        state::Registry,
    },
    solana_pq_key_registry_keys::derive::{new_lock_nonce, LockSecret, WalletSeed},
    zeroize::Zeroizing,
};

/// Where the update lock comes from: the wallet seed by default, or a
/// passphrase (like an ssh key's), which a wallet without a readable seed
/// needs. A lock is never taken as given (see docs/PROTOCOL.md).
#[derive(Args)]
#[command(next_help_heading = "Lock")]
pub(crate) struct LockArgs {
    /// Derive the lock from a passphrase: `ASK` asks for it on the terminal,
    /// anything else is a file whose first line is read (only you can read
    /// it). It must have real entropy (see docs/PROTOCOL.md, "Passphrase
    /// lock"): the lock is public, so it can be guessed against offline.
    #[arg(long, value_name = "ASK|FILE")]
    pub(crate) lock_passphrase: Option<PassphraseArg>,
}

/// What `update` adds to [`LockArgs`]: a new passphrase for the next lock.
#[derive(Args)]
#[command(next_help_heading = "Lock")]
pub(crate) struct NewLockArgs {
    /// Set the lock of a new passphrase, in place of the current lock: `ASK`
    /// asks for it twice on the terminal, anything else is a file to read.
    /// The current lock is still opened as usual, so this also moves a
    /// seed-derived lock to a passphrase.
    #[arg(long, value_name = "ASK|FILE")]
    pub(crate) new_lock_passphrase: Option<PassphraseArg>,
}

impl NewLockArgs {
    /// The lock secret of the new passphrase, if one is given: the one
    /// `update` sets in place of the current one. Always asked for twice.
    pub(crate) fn secret(&self, wallet: &Address) -> Result<Option<LockSecret>, String> {
        PassphraseSource {
            given: &self.new_lock_passphrase,
            label: "New lock passphrase: ",
            confirm: true,
        }
        .secret(wallet)
    }
}

impl LockArgs {
    /// The lock secret of the passphrase given by `--lock-passphrase`,
    /// if any. `confirm` asks for it twice, for a lock
    /// set from scratch (`register`).
    pub(crate) fn secret(
        &self,
        wallet: &Address,
        confirm: bool,
    ) -> Result<Option<LockSecret>, String> {
        PassphraseSource {
            given: &self.lock_passphrase,
            label: "Lock passphrase: ",
            confirm,
        }
        .secret(wallet)
    }

    /// Opens `reg`'s lock for `update` or `close`: asks for the passphrase if
    /// one is used, and derives and checks the unlock. The passphrase is
    /// asked for once, so a typo cannot lock the wallet out: the current lock
    /// is checked against it. `update` may reuse the secret for its next lock.
    pub(crate) fn open(&self, s: &Session, reg: &Registry) -> Result<OpenedLock, String> {
        let secret = self.secret(&s.wallet, false)?;
        let unlock = SeedOrPassphrase::new(s.seed.as_ref(), secret.as_ref())?.current(reg)?;
        Ok(OpenedLock { unlock, secret })
    }
}

/// What a lock is derived from: the secret of the passphrase if one is used,
/// else the wallet seed.
#[derive(Clone, Copy)]
pub(crate) enum SeedOrPassphrase<'a> {
    Seed(&'a WalletSeed),
    Passphrase(&'a LockSecret),
}

impl<'a> SeedOrPassphrase<'a> {
    /// The passphrase wins over the seed; with neither, there is no lock.
    pub(crate) fn new(
        seed: Option<&'a WalletSeed>,
        secret: Option<&'a LockSecret>,
    ) -> Result<Self, String> {
        match (secret, seed) {
            (Some(s), _) => Ok(Self::Passphrase(s)),
            (None, Some(s)) => Ok(Self::Seed(s)),
            (None, None) => Err(NO_LOCK_SOURCE.into()),
        }
    }

    /// A lock to set, with `nonce` if given (to rebuild a transaction that
    /// `--sign-only` printed), else a fresh random one.
    pub(crate) fn next(self, nonce: Option<LockNonce>) -> (LockNonce, Hash) {
        let nonce = nonce.unwrap_or_else(new_lock_nonce);
        let lock = match self {
            Self::Seed(s) => s.lock(&nonce),
            Self::Passphrase(s) => s.lock(&nonce),
        };
        (nonce, lock)
    }

    /// The unlock of `reg`'s lock, checked against it before anything is
    /// sent. A secret, so it stays zeroizing bytes until it is sent.
    pub(crate) fn current(self, reg: &Registry) -> Result<Zeroizing<[u8; 32]>, String> {
        let unlock = match self {
            Self::Seed(s) => s.unlock(&reg.lock_nonce),
            Self::Passphrase(s) => s.unlock(&reg.lock_nonce),
        };
        if lock_of(&unlock) != reg.lock {
            return Err(
                "the registered update lock does not open with this passphrase or \
                        wallet seed (a lock set with a passphrase needs it, with \
                        --lock-passphrase ASK or FILE)"
                    .into(),
            );
        }
        Ok(unlock)
    }
}

/// A registered lock, opened.
pub(crate) struct OpenedLock {
    pub(crate) unlock: Zeroizing<[u8; 32]>,
    /// The lock secret of the passphrase, if one is used.
    pub(crate) secret: Option<LockSecret>,
}

/// Where a lock passphrase comes from: the first line of a file, the
/// terminal, or nowhere, as the flag says.
pub(crate) struct PassphraseSource<'a> {
    pub(crate) given: &'a Option<PassphraseArg>,
    /// The question asked on the terminal.
    pub(crate) label: &'static str,
    /// Ask twice, for a lock that is being set from scratch.
    pub(crate) confirm: bool,
}

impl PassphraseSource<'_> {
    /// The lock secret of the passphrase, or `None` if there is no source.
    pub(crate) fn secret(&self, wallet: &Address) -> Result<Option<LockSecret>, String> {
        let passphrase = match self.given {
            None => return Ok(None),
            Some(arg) => read_line_secret(arg, self.label, self.confirm)?,
        };
        if passphrase.is_empty() {
            return Err("the passphrase is empty".into());
        }
        veprintln!("deriving the lock secret (Argon2id)...");
        LockSecret::from_passphrase(&passphrase, &wallet.to_bytes()).map(Some)
    }
}

pub(crate) const NO_LOCK_SOURCE: &str = "this wallet has no seed to derive the update lock from: \
    give --lock-passphrase ASK or FILE";

#[cfg(test)]
mod tests {
    use {super::*, crate::Cli, clap::Parser, std::fs};

    fn lock_args() -> LockArgs {
        LockArgs {
            lock_passphrase: None,
        }
    }

    fn registry(wallet: [u8; 32], lock_nonce: LockNonce, lock: Hash) -> Registry {
        Registry {
            account_version: 1,
            bump: 0,
            wallet,
            root: Hash::new_from_array([1; 32]),
            lock_nonce,
            lock,
        }
    }

    #[test]
    fn a_seed_lock_is_derived_fresh_and_its_unlock_is_checked() {
        let seed = WalletSeed::new([7; 32]);
        let source = SeedOrPassphrase::new(Some(&seed), None).unwrap();
        let (n1, l1) = source.next(None);
        assert_eq!(l1, seed.lock(&n1));
        assert_ne!(n1, source.next(None).0);

        // The unlock is derived from the nonce on chain and checked against
        // the registered lock.
        let reg = registry(seed.address(), n1, l1);
        assert_eq!(*source.current(&reg).unwrap(), *seed.unlock(&n1));
        let other = registry(seed.address(), [5; 16], l1);
        assert!(source.current(&other).is_err());
    }

    #[test]
    fn a_wallet_without_a_seed_locks_with_a_passphrase() {
        let wallet = [4u8; 32];
        let secret = LockSecret::from_passphrase_with("correct horse", &wallet, 64, 1, 1).unwrap();
        // Setting and opening use the passphrase's secret, and the nonce on
        // chain is all that is needed to open the lock again.
        let source = SeedOrPassphrase::new(None, Some(&secret)).unwrap();
        let (nonce, lock) = source.next(None);
        let reg = registry(wallet, nonce, lock);
        assert!(source.current(&reg).is_ok());
        let other = LockSecret::from_passphrase_with("wrong horse", &wallet, 64, 1, 1).unwrap();
        assert!(SeedOrPassphrase::new(None, Some(&other))
            .unwrap()
            .current(&reg)
            .is_err());
        // Neither a seed nor a passphrase: refused.
        assert!(SeedOrPassphrase::new(None, None).is_err());
    }

    #[test]
    fn passphrase_file_gives_the_first_line() {
        let dir = std::env::temp_dir().join(format!("pq-reg-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("pass");
        fs::write(&file, "correct horse\nsecond line\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let args = LockArgs {
                lock_passphrase: Some(PassphraseArg::File(file.clone())),
            };
            let wallet = Address::new_from_array([4; 32]);
            fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(args.secret(&wallet, true).is_err());
            fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let args = LockArgs {
            lock_passphrase: Some(PassphraseArg::File(file.clone())),
        };
        let wallet = Address::new_from_array([4; 32]);
        let got = args.secret(&wallet, true).unwrap().unwrap();
        let want = LockSecret::from_passphrase("correct horse", &wallet.to_bytes()).unwrap();
        assert_eq!(got.lock(&[0; 16]), want.lock(&[0; 16]));
        fs::write(&file, "\n").unwrap();
        assert!(args.secret(&wallet, true).is_err());
        assert!(lock_args().secret(&wallet, true).unwrap().is_none());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn ask_is_the_terminal_and_anything_else_a_file() {
        assert_eq!("ASK".parse(), Ok(PassphraseArg::Ask));
        assert_eq!("./ASK".parse(), Ok(PassphraseArg::File("./ASK".into())));
        assert_eq!("ask".parse(), Ok(PassphraseArg::File("ask".into())));
        assert!("".parse::<PassphraseArg>().is_err());
    }

    #[test]
    fn a_new_passphrase_replaces_the_current_one_in_update() {
        let wallet = [4u8; 32];
        let make = |pw| LockSecret::from_passphrase_with(pw, &wallet, 64, 1, 1).unwrap();
        let (old, new) = (make("old horse"), make("new horse"));
        let (old, new) = (
            SeedOrPassphrase::new(None, Some(&old)).unwrap(),
            SeedOrPassphrase::new(None, Some(&new)).unwrap(),
        );
        let (n0, l0) = old.next(None);
        let reg = registry(wallet, n0, l0);
        // Opened with the old passphrase, the next lock is of the new one.
        assert!(old.current(&reg).is_ok());
        let (n1, l1) = new.next(None);
        let next = registry(wallet, n1, l1);
        assert!(new.current(&next).is_ok());
        assert!(old.current(&next).is_err());
    }

    #[test]
    fn new_passphrase_flags_only_fit_update() {
        let a = "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk";
        let ok = |cmd: &str, extra: &[&str]| {
            Cli::try_parse_from(["x", cmd, "--wallet-address", a].iter().chain(extra)).is_ok()
        };
        assert!(ok("update", &["--new-lock-passphrase", "ASK"]));
        assert!(ok("update", &["--new-lock-passphrase=f"]));
        assert!(ok("register", &["--lock-passphrase", "f"]));
        assert!(ok("register", &["--lock-passphrase=ASK"]));
        // The flag needs a value: a bare flag no longer means "ask".
        assert!(!ok("register", &["--lock-passphrase"]));
        assert!(!ok("update", &["--new-lock-passphrase"]));
        // The old file flags are gone.
        assert!(!ok("register", &["--passphrase-file", "f"]));
        // `register` and `close` have no lock to replace.
        for cmd in ["register", "close"] {
            assert!(!ok(cmd, &["--new-lock-passphrase", "ASK"]), "{cmd}");
            assert!(!ok(cmd, &["--new-lock-passphrase=f"]), "{cmd}");
        }
        // The imported lock flags are gone.
        assert!(!ok("update", &["--lock-nonce", "a", "--lock", "b"]));
        assert!(!ok("update", &["--unlock", "a"]));
    }
}
