mod commands;
mod dns;
mod ipaddr;
mod models;
mod parsing;

use crate::commands::{SimulatePayload, check_host, simulate};
use crate::dns::HickoryDNSResolver;
use anyhow::Context;
use clap::{Parser, Subcommand};
use commands::CheckPayload;
use commands::show_domain;
use std::net::IpAddr;
use std::sync::Arc;

#[derive(Parser, Debug)]
#[command(author, version, about)]
struct Cli {
    #[clap(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    Show {
        /// Print debug logs
        #[arg(long)]
        debug: bool,
        /// Domain to show SPF record
        domain: String,
    },
    Check {
        /// HELO/EHLO domain or MAIL FROM address
        sender: String,
        /// Sender IP address
        ip: String,
        /// Domain to query SPF record for. default: <SENDER>
        #[arg(short, long)]
        domain: Option<String>,
        #[arg(long)]
        debug: bool,
    },
    Simulate {
        /// HELO/EHLO domain or MAIL FROM address
        record: String,
        /// Sender IP address
        ip: String,
        #[arg(long)]
        debug: bool,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Cli::parse();
    let resolver = Arc::new(HickoryDNSResolver {});
    match args.command {
        Commands::Show { domain, debug } => {
            validate_domain(&domain).context(format!("invalid domain: {domain}"))?;
            show_domain(resolver, &domain, debug).await?;
        }
        Commands::Check {
            sender,
            ip,
            domain,
            debug,
        } => {
            let ip = ip
                .parse::<IpAddr>()
                .map_err(|_| anyhow::anyhow!("`ip` must be a IP v4/v6 address (ip={})", ip))?;
            let payload = CheckPayload {
                resolver,
                sender: sender.to_string(),
                ip,
                domain: domain.unwrap_or(sender.to_string()),
                debug,
            };
            check_host(&payload).await?;
        }
        Commands::Simulate { record, ip, debug } => {
            let ip = ip
                .parse::<IpAddr>()
                .map_err(|_| anyhow::anyhow!("`ip` must be a IP v4/v6 address (ip={})", ip))?;
            let payload = SimulatePayload {
                resolver,
                record,
                ip,
                debug,
            };
            simulate(&payload).await?;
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
