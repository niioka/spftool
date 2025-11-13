use async_trait::async_trait;
use std::fmt::Debug;
use thiserror::Error;

#[derive(Error, Debug)]
pub enum LookupError {
    #[error("SPF record not found: {domain}")]
    NotFound { domain: String },
    #[error("found multiple SPF records")]
    Duplicate(Vec<String>),
    #[error("internal error occurred: {0}")]
    Other(String),
}

#[async_trait]
pub trait DNSResolve {
    async fn find_spf_record(&self, domain: &str) -> Result<String, LookupError>;
    async fn exists(&self, domain: &str) -> Result<bool, LookupError>;
}
