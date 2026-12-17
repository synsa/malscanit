//! Signature-based scanner for PHP malware. See README.md.

pub mod flow;
pub mod matcher;
pub mod official;
pub mod php_structure;
pub mod place;
pub mod platform;
#[cfg(unix)]
pub mod quarantine;
pub mod report;
pub mod rules;
pub mod scanner;
pub mod severity;
pub mod site;
pub mod whitelist;

pub type Error = Box<dyn std::error::Error + Send + Sync>;
pub type Result<T> = std::result::Result<T, Error>;
