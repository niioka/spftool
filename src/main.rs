mod check;
mod dns;
mod models;
mod parsing;
mod show;

use crate::dns::{DNSResolve, HickoryDNSResolver};
use crate::show::show_domain;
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
    Show {
        domain: String,
    },
    Check {
        envelope_from: String,
        source_ip: String,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Cli::parse();
    match args.command {
        Commands::Show { domain } => {
            validate_domain(&domain).context(format!("invalid domain: {domain}"))?;
            let dns_resolver = HickoryDNSResolver {};
            show_domain(&dns_resolver, &domain).await?;
        }
        Commands::Check {
            envelope_from,
            source_ip,
        } => {}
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
