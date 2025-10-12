mod directive;
mod domain;
mod error;
mod models;
mod modifier;
mod record;

pub use directive::{Directive, Mechanism, Qualifier};
pub use domain::{Domain, Label, LabelFragment};
pub use models::{ExpModifier, RedirectModifier, UnknownModifier};
pub use record::{SpfRecord, parse_spf_record};
