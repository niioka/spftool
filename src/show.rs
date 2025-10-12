#![allow(dead_code)]

use crate::dns::DNSResolve;
use crate::models::Mechanism;
use crate::parsing::{Qualifier, SpfRecord, parse_spf_record};
use std::collections::VecDeque;

#[derive(Debug, PartialEq)]
struct LintError(String);

impl std::fmt::Display for LintError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for LintError {}

struct State {
    debug: bool,
    ref_count: i32,
    stack: VecDeque<Frame>,
}

impl State {
    fn new() -> State {
        State {
            stack: VecDeque::new(),
            ref_count: 0,
            debug: false,
        }
    }

    fn debug(mut self) -> State {
        self.debug = true;
        self
    }

    fn push(&mut self, level: i32, record: SpfRecord, idx: usize) {
        let frame = Frame { level, record, idx };
        self.stack.push_back(frame.clone());
        println!("push: {frame}");

        self.print_stack();
    }

    fn save(&mut self, frame: Frame, idx: usize) {
        let frame = Frame { idx, ..frame };
        self.stack.push_back(frame.clone());
        println!("push: {frame}");
        self.print_stack();
    }

    fn pop(&mut self) -> Option<Frame> {
        let frame = self.stack.pop_back();
        if self.debug {
            println!("pop: {:?}", frame.clone().and_then(|f| Some(f.to_string())));
        }
        frame
    }

    fn print_stack(&self) {
        if self.debug {
            for (idx, frame) in self.stack.iter().enumerate() {
                println!("STACK[{idx}]: {}", frame);
            }
        }
    }
}

#[derive(Debug, PartialEq, Clone)]
struct Frame {
    level: i32,
    record: SpfRecord,
    idx: usize,
}

impl std::fmt::Display for Frame {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} \"{}\" {}", self.level, self.record.txt(), self.idx)
    }
}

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
