//! Reading a secret that must not be a command-line argument: from the
//! terminal, or from a file only its owner can read.

use {
    std::{fs, path::PathBuf},
    zeroize::Zeroizing,
};

/// The value of a passphrase flag: the word `ASK` for the terminal, else the
/// path of a file. A file named `ASK` is written `./ASK`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PassphraseArg {
    Ask,
    File(PathBuf),
}

impl std::str::FromStr for PassphraseArg {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "" => Err("expected ASK or a file path".into()),
            "ASK" => Ok(Self::Ask),
            path => Ok(Self::File(path.into())),
        }
    }
}

/// The one-line secret `arg` names: the first line of a private file, or what
/// the terminal returns (twice, if `confirm`).
pub fn read_line_secret(
    arg: &PassphraseArg,
    label: &str,
    confirm: bool,
) -> Result<Zeroizing<String>, String> {
    match arg {
        PassphraseArg::File(path) => {
            let text = read_private_file(path)?;
            if text.lines().skip(1).any(|l| !l.trim().is_empty()) {
                eprintln!(
                    "warning: {} has more than one line; only the first is used",
                    path.display()
                );
            }
            Ok(Zeroizing::new(
                text.lines().next().unwrap_or("").to_string(),
            ))
        }
        PassphraseArg::Ask => {
            let ask = |what: &str| rpassword::prompt_password(what).map(Zeroizing::new);
            let first = ask(label).map_err(|e| e.to_string())?;
            if confirm && *first != *ask("Repeat it: ").map_err(|e| e.to_string())? {
                return Err("the entries differ".into());
            }
            Ok(first)
        }
    }
}

/// The text of a file only its owner can read.
pub fn read_private_file(path: &std::path::Path) -> Result<Zeroizing<String>, String> {
    check_private(path)?;
    fs::read_to_string(path)
        .map(Zeroizing::new)
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// Refuses a passphrase file that other users can read, as ssh does for a
/// private key.
#[cfg(unix)]
pub fn check_private(path: &std::path::Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let mode = fs::metadata(path)
        .map_err(|e| format!("{}: {e}", path.display()))?
        .permissions()
        .mode();
    if mode & 0o077 != 0 {
        return Err(format!(
            "{}: permissions {:03o} are too open; run `chmod 600` on it",
            path.display(),
            mode & 0o777
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
pub fn check_private(_: &std::path::Path) -> Result<(), String> {
    Ok(())
}
