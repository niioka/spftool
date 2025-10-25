use super::base::DNSResolve;
use crate::commands::state::State;
use crate::ipaddr::{Ipv4Subnet, Ipv6Subnet};
use crate::models::{Directive, Mechanism, Qualifier};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

pub struct CheckPayload {
    pub resolver: Arc<dyn DNSResolve>,
    pub sender: String,
    pub ip: IpAddr,
    pub domain: String,
    pub debug: bool,
}

impl std::fmt::Debug for CheckPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CheckPayload")
            .field("sender", &self.sender)
            .field("ip", &self.ip)
            .field("domain", &self.domain)
            .field("debug", &self.debug)
            .finish()
    }
}

impl PartialEq for CheckPayload {
    fn eq(&self, other: &Self) -> bool {
        self.sender == other.sender
            && self.ip == other.ip
            && self.domain == other.domain
            && self.debug == other.debug
    }
}

pub async fn check_host(payload: &CheckPayload) -> anyhow::Result<()> {
    let mut state = State::new(payload.resolver.clone()).with_debug(payload.debug);

    let record = state.lookup(&payload.domain).await?;
    state.init(record);

    check_host_with_state(&mut state, payload).await
}

pub async fn check_host_with_state(
    state: &mut State,
    payload: &CheckPayload,
) -> anyhow::Result<()> {
    while let Some(frame) = state.pop() {
        for (idx, dir) in frame.continue_directives() {
            let frame = frame.clone().with_index(idx);
            if payload.debug {
                println!("EVALUATE[{}.{}] {}", frame.level, idx, dir.txt());
            }
            match evaluate_directive(state, payload, dir) {
                Action::Determine(qualifier) => {
                    state.last_result = Some(qualifier);
                    if state.empty() {
                        print_result(&qualifier);
                        return Ok(());
                    }
                    break;
                }
                Action::Continue => (),
                Action::Include(domain) => {
                    let record = state.lookup(&domain).await?;
                    state.include(&frame, record);
                    break;
                }
                Action::TempErr(message) => {
                    println!("Result: temperr");
                    println!("Message: {}", message);
                    return Ok(());
                }
                Action::PermErr(message) => {
                    print_permerr(&message);
                    return Ok(());
                }
            }
        }
    }

    Ok(())
}

enum Action {
    Continue,
    Include(String),
    Determine(Qualifier),
    TempErr(String),
    PermErr(String),
}

fn evaluate_directive(state: &mut State, payload: &CheckPayload, dir: &Directive) -> Action {
    match &dir.mechanism {
        Mechanism::All => Action::Determine(dir.qualifier),
        Mechanism::Ip4(subnet) => {
            if !evaluate_ip4_mechanism(subnet, payload) {
                return Action::Continue;
            }
            back_frames(state, &dir.qualifier)
        }
        Mechanism::Ip6(subnet) => {
            if !evaluate_ip6_mechanism(subnet, payload) {
                return Action::Continue;
            }
            back_frames(state, &dir.qualifier)
        }
        Mechanism::Include { domain } => Action::Include(domain.txt().to_string()),
        _ => Action::PermErr(format!("unimplemented directive: {}", dir.txt()).into()),
    }
}

fn evaluate_ip4_mechanism(subnet: &Ipv4Subnet, payload: &CheckPayload) -> bool {
    match payload.ip {
        IpAddr::V4(ip) => subnet.contains(&ip),
        _ => false,
    }
}

fn evaluate_ip6_mechanism(subnet: &Ipv6Subnet, payload: &CheckPayload) -> bool {
    match payload.ip {
        IpAddr::V6(ip) => subnet.contains(&ip),
        _ => false,
    }
}

fn back_frames(state: &mut State, qualifier: &Qualifier) -> Action {
    // determine if root
    let frame = match state.pop() {
        Some(frame) => frame,
        None => return Action::Determine(*qualifier),
    };

    let curr = match frame.curr() {
        Some(d) => d,
        None => return Action::Determine(*qualifier),
    };

    match &curr.mechanism {
        Mechanism::Include { domain } => match qualifier {
            Qualifier::Pass => {
                if state.has_parent_include() {
                    if matches!(curr.qualifier, Qualifier::Pass) {}
                    return back_frames(state, &curr.qualifier);
                }
                Action::Determine(*qualifier)
            }
            _ => {
                state.push(&frame);
                Action::Continue
            }
        },
        _ => Action::Determine(*qualifier),
    }
}

fn print_result(result: &Qualifier) {
    match result {
        Qualifier::Pass => println!("Result: pass"),
        Qualifier::Fail => println!("Result: fail"),
        Qualifier::Softfail => println!("Result: softail"),
        Qualifier::Neutral => println!("Result: neutral"),
    }
}

pub fn print_permerr(reason: &str) {
    println!("Result: permerr");
    println!("Reason: {}", reason);
}
