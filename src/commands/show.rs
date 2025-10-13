#![allow(dead_code)]

use crate::commands::state::State;
use crate::dns::DNSResolve;
use crate::models::{Mechanism, Qualifier};
use crate::parsing::{SpfRecord, parse_spf_record};

#[derive(Debug, PartialEq)]
struct LintError(String);

impl std::fmt::Display for LintError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for LintError {}

struct Step {
    level: i32,
    text: String,
}

pub async fn show_domain(resolver: &impl DNSResolve, domain: &str) -> anyhow::Result<()> {
    let mut state = State::new();
    let mut steps: Vec<Step> = Vec::new();

    lookup(&mut state, resolver, 0, domain).await?;

    while let Some(frame) = state.pop() {
        for (idx, dir) in frame.record.directives.iter().enumerate() {
            if idx < frame.idx {
                continue;
            }
            let result = match dir.qualifier {
                Qualifier::Pass => "Pass",
                Qualifier::Fail => "Fail",
                Qualifier::Neutral => "Neutral",
                Qualifier::Softfail => "Softfail",
            };
            match &dir.mechanism {
                Mechanism::All => {
                    steps.push(Step {
                        level: frame.level,
                        text: format!("Otherwise, it's a {result}."),
                    });
                }
                Mechanism::Ip4 { addr, cidr } => {
                    let mut range = addr.to_string();
                    if let Some(cidr) = cidr {
                        range += &format!("/{cidr}");
                    }
                    let step =
                        format!("{result} if the sender IPv4 address is in the range {range}.");
                    steps.push(Step {
                        level: frame.level,
                        text: step,
                    });
                }
                Mechanism::Ip6 { addr, cidr } => {
                    let mut range = addr.to_string();
                    if let Some(cidr) = cidr {
                        range += &format!("/{cidr}");
                    }
                    let step =
                        format!("{result} if the sender IPv6 address is in the range {range}.");
                    steps.push(Step {
                        level: frame.level,
                        text: step,
                    });
                }
                Mechanism::Include { domain } => {
                    if domain.has_macro() {
                        state.ref_count += 1;
                    } else {
                        let step = format!("{result} if \"{}\" is Pass.", domain.txt());
                        steps.push(Step {
                            level: frame.level,
                            text: step,
                        });
                        state.save(frame.clone(), idx + 1);
                        lookup(&mut state, resolver, frame.level + 1, &domain.txt()).await?;
                        break;
                    }
                }
                _ => {}
            }
        }
    }
    println!("Total lookup count: {}", state.ref_count);
    print_steps(domain, &steps);
    Ok(())
}

async fn lookup(
    state: &mut State,
    resolver: &impl DNSResolve,
    level: i32,
    domain: &str,
) -> anyhow::Result<SpfRecord> {
    state.ref_count += 1;
    println!("Lookup({}): {domain}", state.ref_count);
    let spf_rdata = resolver.find_spf_record(&domain).await?;
    println!("SPF record found: {}", spf_rdata);
    let spf_record = parse_spf_record(&spf_rdata)?;
    state.push(level, spf_record.clone(), 0);
    Ok(SpfRecord::from(spf_record))
}

fn print_steps(domain: &str, steps: &Vec<Step>) {
    println!("\nSPF Evaluation Steps ({domain})");
    for (_, step) in steps.iter().enumerate() {
        for _ in 0..step.level {
            print!("  ");
        }
        println!("- {}", step.text);
    }
}
