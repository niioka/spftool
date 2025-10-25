use super::base::DNSResolve;
use crate::commands::state::State;
use crate::models::{Directive, Mechanism, Qualifier};
use std::sync::Arc;

pub struct CheckPayload {
    pub resolver: Arc<dyn DNSResolve>,
    pub sender: String,
    pub ip: String,
    pub domain: String,
}

pub async fn check_host(payload: &CheckPayload) -> anyhow::Result<()> {
    let mut state = State::new(payload.resolver.clone());

    let record = state.lookup(&payload.domain).await?;
    state.init(record);

    while let Some(frame) = state.pop() {
        for (idx, dir) in frame.directives() {
            match evaluate_directive(&mut state, dir) {
                Action::Determine(qualifier) => {
                    match qualifier {
                        Qualifier::Pass => println!("Result: pass"),
                        Qualifier::Fail => println!("Result: fail"),
                        Qualifier::Softfail => println!("Result: softail"),
                        Qualifier::Neutral => println!("Result: neutral"),
                    }
                    return Ok(());
                }
                Action::Continue => (),
                Action::Include(domain) => {
                    let record = state.lookup(&domain).await?;
                    state.include(&frame, record);
                    continue;
                }
                Action::TempErr(message) => {
                    println!("Result: temperr");
                    println!("Message: {}", message);
                    return Ok(());
                }
                Action::PermErr(message) => {
                    println!("Result: permerr");
                    println!("Message: {}", message);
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

fn evaluate_directive(state: &mut State, dir: &Directive) -> Action {
    match &dir.mechanism {
        Mechanism::All => Action::Determine(dir.qualifier),
        Mechanism::Ip4 { addr, cidr } => Action::Determine(dir.qualifier),
        Mechanism::Include { domain } => Action::Include(domain.txt().to_string()),
        _ => Action::PermErr("unimplemented directive".into()),
    }
}
