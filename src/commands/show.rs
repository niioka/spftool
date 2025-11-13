#![allow(dead_code)]

use super::base::DNSResolve;
use crate::commands::state::{Frame, NextAction, State};
use crate::models::{Directive, Mechanism, Qualifier};
use std::sync::Arc;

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

pub async fn show_domain(
    resolver: Arc<dyn DNSResolve>,
    domain: &str,
    debug: bool,
) -> anyhow::Result<()> {
    let mut state = State::new(resolver).with_debug(debug);
    let mut steps: Vec<Step> = Vec::new();

    let record = state.lookup(domain).await?;
    state.init(record);

    while let Some(frame) = state.pop() {
        for (idx, dir) in frame.continue_directives() {
            let frame = frame.clone().with_index(idx);
            if debug {
                println!("SHOW[{}.{}] {}", frame.level, idx, dir.txt());
            }
            if let NextAction::Include(domain) =
                handle_directive(&mut state, &frame, dir, &mut steps).await?
            {
                let record = state.lookup(&domain).await?;
                state.include(&frame, record);
                break;
            }
        }
    }

    println!("Total lookup count: {}", state.ref_count);
    print_steps(domain, &steps);
    Ok(())
}

async fn handle_directive(
    state: &mut State,
    frame: &Frame,
    dir: &Directive,
    steps: &mut Vec<Step>,
) -> anyhow::Result<NextAction> {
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
                text: format!(
                    "{}. Otherwise, it's a {result}.",
                    frame.idx.unwrap_or(0) + 1
                ),
            });
        }
        Mechanism::Ip4(subnet) => {
            let mut message = String::new();
            message += format!("{}. {result} if a sender IPv4 address is ", frame.idx.unwrap_or(0) + 1).as_str();
            if subnet.is_one() {
                message += format!("{}.", subnet.display_string()).as_str();
            } else {
                message += format!("in the range {}.", subnet.display_string()).as_str();
            }
            steps.push(Step {
                level: frame.level,
                text: message.to_string(),
            });
        }
        Mechanism::Ip6(subnet) => {
            let step = format!(
                "{}. {result} if a sender IPv6 address is in the range {}.",
                frame.idx.unwrap_or(0) + 1,
                subnet.to_string()
            );
            steps.push(Step {
                level: frame.level,
                text: step,
            });
        }
        Mechanism::Include { domain } => {
            if domain.has_macro() {
                let step = format!(
                    "{}. {result} if \"{}\" steps is Pass.",
                    frame.idx.unwrap_or(0) + 1,
                    domain.txt()
                );
                steps.push(Step {
                    level: frame.level,
                    text: step,
                });
                state.ref_count += 1;
            } else {
                let step = format!(
                    "{}. {result} if \"{}\" steps is Pass.\n   [{} steps]",
                    frame.idx.unwrap_or(0) + 1,
                    domain.txt(),
                    domain.txt()
                );
                steps.push(Step {
                    level: frame.level,
                    text: step,
                });
                return Ok(NextAction::Include(domain.txt().to_string()));
            }
        }
        Mechanism::Exists(domain) => {
            let message = format!("{}. {result} if \"{}\" exists.", frame.idx.unwrap_or(0) + 1, domain.txt());
            steps.push(Step {
                level: frame.level,
                text: message,
            });
        }
        _ => {}
    }
    Ok(NextAction::Continue)
}

fn print_steps(domain: &str, steps: &[Step]) {
    println!("\nSPF EVALUATION STEPS ({domain})");
    for (_, step) in steps.iter().enumerate() {
        step.text.split("\n").for_each(|line| {
            for _ in 0..step.level {
                print!("    ");
            }
            println!("{}", line);
        });
    }
}
