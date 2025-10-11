mod dns;
mod model;
mod parsing;

use crate::dns::find_spf_record;
use crate::parsing::parse_spf_record;
use anyhow::Context;
use clap::Parser;

#[derive(Parser, Debug)]
#[command(author, version, about)]
struct Args {
    domain: String,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    validate_domain(&args.domain).context("invalid domain")?;
    let spf_rdata = find_spf_record(&args.domain).await?;
    println!("{}", spf_rdata);
    let spf_record = parse_spf_record(&spf_rdata)?;
    Ok(())
}

fn validate_domain(domain: &String) -> anyhow::Result<()> {
    let labels: Vec<&str> = domain.split(".").collect();
    for label in labels {
        if label.len() > 63 {
            return Err(anyhow::anyhow!("Invalid domain: {domain}"));
        }
    }
    Ok(())
}
