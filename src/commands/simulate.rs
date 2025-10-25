use crate::commands::check::{check_host_with_state, print_permerr};
use crate::commands::state::State;
use crate::commands::{CheckPayload, DNSResolve};
use crate::parsing::parse_spf_record;
use std::net::IpAddr;
use std::sync::Arc;

#[derive(Clone)]
pub struct SimulatePayload {
    pub resolver: Arc<dyn DNSResolve>,
    pub record: String,
    pub ip: IpAddr,
    pub debug: bool,
}

impl std::fmt::Display for SimulatePayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SimulatePayload")
            .field("record", &self.record)
            .field("ip", &self.ip)
            .field("debug", &self.debug)
            .finish()
    }
}
pub async fn simulate(payload: &SimulatePayload) -> anyhow::Result<()> {
    let mut state = State::new(payload.resolver.clone()).with_debug(payload.debug);

    let spf_record = match parse_spf_record(&payload.record) {
        Ok(spf_record) => spf_record,
        Err(err) => {
            print_permerr(&err.0);
            return Ok(());
        }
    };

    state.init(spf_record);

    let sender = "spf.example";
    check_host_with_state(
        &mut state,
        &CheckPayload {
            resolver: payload.resolver.clone(),
            sender: sender.to_string(),
            ip: payload.ip,
            domain: sender.to_string(),
            debug: payload.debug,
        },
    )
    .await
}
