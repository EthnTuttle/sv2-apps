//! Global configuration for Job Declarator (JD) operating mode.
//!
//! This module defines different operating modes for the Job Declarator
//! and provides atomic accessors for setting and retrieving the current mode.
//!
//! Modes are stored in a global [`AtomicU8`] to allow safe concurrent access
//! across threads.
//!
//! **DEPRECATED**: This module is deprecated in favor of `jdc_state::JdcState`.
//! The new state machine provides three states: MiningProtocolOnly,
//! TemplateProvider, and JobDeclaration.
//! This module is kept for backward compatibility with template handling logic
//! (FullTemplate vs CoinbaseOnly behavior).

use std::sync::atomic::{AtomicU8, Ordering};

/// Operating modes for the Job Declarator.
///
/// **DEPRECATED**: Use `jdc_state::JdcState` instead.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[deprecated(since = "0.1.0", note = "Use jdc_state::JdcState instead")]
pub enum JdMode {
    /// Runs in Coinbase only mode.
    CoinbaseOnly = 0,
    /// Runs in Full template mode,
    FullTemplate = 1,
    /// Runs in solo mining mode,
    SoloMining = 2,
}

impl From<u8> for JdMode {
    fn from(val: u8) -> Self {
        match val {
            0 => JdMode::CoinbaseOnly,
            1 => JdMode::FullTemplate,
            2 => JdMode::SoloMining,
            _ => JdMode::SoloMining,
        }
    }
}

impl From<u32> for JdMode {
    fn from(val: u32) -> Self {
        match val {
            0 => JdMode::CoinbaseOnly,
            1 => JdMode::FullTemplate,
            2 => JdMode::SoloMining,
            _ => JdMode::SoloMining,
        }
    }
}

impl From<JdMode> for u8 {
    fn from(mode: JdMode) -> Self {
        mode as u8
    }
}

/// Global atomic variable storing the current JD mode.
pub static JD_MODE: AtomicU8 = AtomicU8::new(JdMode::SoloMining as u8);

/// Updates the global JD mode.
pub fn set_jd_mode(mode: JdMode) {
    JD_MODE.store(mode as u8, Ordering::SeqCst);
}

/// Returns the current global JD mode.
pub fn get_jd_mode() -> JdMode {
    JD_MODE.load(Ordering::SeqCst).into()
}
