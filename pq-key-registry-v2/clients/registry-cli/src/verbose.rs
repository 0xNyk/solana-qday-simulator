//! `--verbose`: progress and context lines are printed only then.

use std::sync::atomic::{AtomicBool, Ordering};

static VERBOSE: AtomicBool = AtomicBool::new(false);

/// Turns progress output on or off, for `--verbose`.
pub(crate) fn set(on: bool) {
    VERBOSE.store(on, Ordering::Relaxed);
}

pub(crate) fn is_verbose() -> bool {
    VERBOSE.load(Ordering::Relaxed)
}

/// `println!` that prints only with `--verbose`.
macro_rules! vprintln {
    ($($arg:tt)*) => {
        if $crate::verbose::is_verbose() {
            println!($($arg)*);
        }
    };
}
pub(crate) use vprintln;

/// `eprintln!` that prints only with `--verbose`.
macro_rules! veprintln {
    ($($arg:tt)*) => {
        if $crate::verbose::is_verbose() {
            eprintln!($($arg)*);
        }
    };
}
pub(crate) use veprintln;
