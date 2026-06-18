//! Global configuration for Job Declarator (JD) operating mode.
//!
//! This module defines different operating modes for the Job Declarator
//! and provides atomic accessors for setting and retrieving the current mode.
//!
//! Mode state is stored in `JDMode::inner` (`Arc<AtomicU8>`) to allow safe concurrent access
//! across threads. A global `JdMode` enum with atomic accessors is also provided for
//! cross-module queries.
use std::sync::{
    atomic::{AtomicU8, Ordering},
    Arc,
};

use crate::config::ConfigJDCMode;

/// Operating modes for the Job Declarator (global enum for cross-module queries).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JdMode {
    /// Runs in Coinbase only mode.
    CoinbaseOnly = 0,
    /// Runs in Full template mode.
    FullTemplate = 1,
    /// Runs in solo mining mode.
    SoloMining = 2,
    /// Runs in pool mining mode (no JDS, pool handles job declaration).
    PoolMining = 3,
}

impl From<u8> for JdMode {
    fn from(val: u8) -> Self {
        match val {
            0 => JdMode::CoinbaseOnly,
            1 => JdMode::FullTemplate,
            2 => JdMode::SoloMining,
            3 => JdMode::PoolMining,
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
            3 => JdMode::PoolMining,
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

#[derive(Clone, Debug)]
pub struct JDMode {
    inner: Arc<AtomicU8>,
    // Currently, how JDC works is the mode in config
    // only gets activated once an upstream connection
    // is made.
    config_mode: ConfigJDCMode,
}

impl JDMode {
    pub fn new(config_mode: ConfigJDCMode) -> JDMode {
        JDMode {
            inner: Arc::new(AtomicU8::new(ConfigJDCMode::SoloMining as u8)),
            config_mode,
        }
    }

    /// This activates mode based on config file once
    /// upstream connection is made.
    pub fn activate(&self) {
        match self.config_mode {
            ConfigJDCMode::CoinbaseOnly => self.set_coinbase_only(),
            ConfigJDCMode::FullTemplate => self.set_full_template(),
            ConfigJDCMode::SoloMining => self.set_solo_mining(),
            ConfigJDCMode::PoolMining => self.set_pool_mining(),
        }
    }

    pub fn set_solo_mining(&self) {
        self.inner
            .store(ConfigJDCMode::SoloMining as u8, Ordering::Relaxed);
        set_jd_mode(JdMode::SoloMining);
    }

    fn set_full_template(&self) {
        self.inner
            .store(ConfigJDCMode::FullTemplate as u8, Ordering::Relaxed);
        set_jd_mode(JdMode::FullTemplate);
    }

    fn set_coinbase_only(&self) {
        self.inner
            .store(ConfigJDCMode::CoinbaseOnly as u8, Ordering::Relaxed);
        set_jd_mode(JdMode::CoinbaseOnly);
    }

    pub fn set_pool_mining(&self) {
        self.inner
            .store(ConfigJDCMode::PoolMining as u8, Ordering::Relaxed);
        set_jd_mode(JdMode::PoolMining);
    }

    pub fn is_solo_mining(&self) -> bool {
        let mode = self.inner.load(Ordering::Relaxed);
        mode == ConfigJDCMode::SoloMining as u8
    }

    pub fn is_full_template(&self) -> bool {
        let mode = self.inner.load(Ordering::Relaxed);
        mode == ConfigJDCMode::FullTemplate as u8
    }

    pub fn is_coinbase_only(&self) -> bool {
        let mode = self.inner.load(Ordering::Relaxed);
        mode == ConfigJDCMode::CoinbaseOnly as u8
    }

    pub fn is_pool_mining(&self) -> bool {
        let mode = self.inner.load(Ordering::Relaxed);
        mode == ConfigJDCMode::PoolMining as u8
    }

    pub fn is_config_full_template(&self) -> bool {
        self.config_mode == ConfigJDCMode::FullTemplate
    }

    pub fn is_config_coinbase_only(&self) -> bool {
        self.config_mode == ConfigJDCMode::CoinbaseOnly
    }

    pub fn is_config_pool_mining(&self) -> bool {
        self.config_mode == ConfigJDCMode::PoolMining
    }

    pub fn is_config_solo_mining(&self) -> bool {
        self.config_mode == ConfigJDCMode::SoloMining
    }
}
