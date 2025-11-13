mod base;
mod check;
mod show;
mod simulate;
mod state;
mod macrocontext;

pub use base::{DNSResolve, LookupError};
pub use check::{CheckPayload, check_host};
pub use show::show_domain;
pub use simulate::{SimulatePayload, simulate};
