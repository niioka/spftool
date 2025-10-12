use hickory_resolver::{Resolver, proto::rr::RecordType};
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

pub trait DNSResolve {
    async fn find_spf_record(&self, domain: &str) -> Result<String, LookupError>;
}

pub struct HickoryDNSResolver {}

impl DNSResolve for HickoryDNSResolver {
    /// Do not support RR Type=SPF(99).
    async fn find_spf_record(&self, domain: &str) -> Result<String, LookupError> {
        let txt_records = lookup_txt_records(domain).await?;
        let spf_records: Vec<String> = txt_records
            .into_iter()
            .filter(|rec| {
                let lower = rec.to_ascii_lowercase();
                lower == "v=spf1" || lower.starts_with("v=spf1 ")
            })
            .collect();
        match spf_records.len() {
            0 => Err(LookupError::NotFound {
                domain: domain.to_owned(),
            }),
            1 => Ok(spf_records.into_iter().next().unwrap()),
            _ => Err(LookupError::Duplicate(spf_records)),
        }
    }
}

async fn lookup_txt_records(domain: &str) -> Result<Vec<String>, LookupError> {
    let builder = match Resolver::builder_tokio() {
        Err(err) => return Err(LookupError::Other(err.to_string())),
        Ok(b) => b,
    };
    let resolver = builder.build();
    let answer = match resolver.lookup(domain, RecordType::TXT).await {
        Err(err) => return Err(LookupError::Other(err.to_string())),
        Ok(answer) => answer,
    };
    let records: Vec<String> = answer
        .iter()
        .flat_map(|data| data.as_txt())
        .map(|txt| {
            txt.txt_data()
                .iter()
                .flat_map(|chunk| String::from_utf8(chunk.to_vec()))
                .collect::<String>()
        })
        .collect();
    Ok(records)
}
