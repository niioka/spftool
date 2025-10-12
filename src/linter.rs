use crate::dns::DNSResolve;
use crate::parsing::{Mechanism, SpfRecord, parse_spf_record};
use std::collections::VecDeque;
use std::pin::Pin;
use std::process::Output;

#[derive(Debug, PartialEq)]
struct LintError(String);

impl std::fmt::Display for LintError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for LintError {}

pub async fn lint_domain(resolver: &impl DNSResolve, domain: &str) -> anyhow::Result<()> {
    let mut ref_count = 0;
    let mut stack = VecDeque::from([domain.to_string()]);
    while let Some(domain) = stack.pop_back() {
        ref_count += 1;
        println!("Lookup({ref_count}): {domain}");
        let spf_rdata = resolver.find_spf_record(&domain).await?;
        println!("SPF record found: {}", spf_rdata);
        let spf_record = parse_spf_record(&spf_rdata)?;
        for dir in &spf_record.directives {
            match &dir.mechanism {
                Mechanism::Include { domain } => {
                    if domain.has_macro() {
                        ref_count += 1;
                    } else {
                        stack.push_back(domain.plain());
                    }
                }
                _ => {}
            }
        }
    }
    println!("Total lookup count: {}", ref_count);
    Ok(())
}
