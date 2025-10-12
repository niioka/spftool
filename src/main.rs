mod dns;
mod linter;
mod model;
mod parsing;

use crate::dns::{DNSResolve, HickoryDNSResolver};
use crate::linter::lint_domain;
use anyhow::Context;
use clap::{Parser, Subcommand};

#[derive(Parser, Debug)]
#[command(author, version, about)]
struct Cli {
    #[clap(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    Show { domain: String },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Cli::parse();
    match args.command {
        Commands::Show { domain } => {
            validate_domain(&domain).context(format!("invalid domain: {domain}"))?;
            let dns_resolver = HickoryDNSResolver {};
            lint_domain(&dns_resolver, &domain).await?;
        }
    }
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
