mod directive;
mod domain;
mod error;
mod models;
mod modifier;
mod record;

pub use domain::{Domain, Label, LabelFragment};
pub use models::{Directive, ExpModifier, Mechanism, Qualifier, RedirectModifier, UnknownModifier};
pub use record::{SpfRecord, parse_spf_record};
