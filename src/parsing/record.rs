use std::borrow::Cow;
use super::directive::{Directive, parse_directive};
use super::error::{Error, SyntaxError};
use super::models::{ExpModifier, RedirectModifier};
use super::modifier::{Modifier, parse_modifier};
use regex::Regex;
use std::sync::LazyLock;

static RE_SPACES: LazyLock<Regex> = LazyLock::new(|| Regex::new(" +").unwrap());

#[derive(Debug, PartialEq, Default, Clone)]
pub struct SpfRecord {
    pub directives: Vec<Directive>,
    pub redirect_modifier: Option<RedirectModifier>,
    pub exp_modifier: Option<ExpModifier>,
}

impl SpfRecord {
    pub fn txt(&self) -> Cow<'_, str> {
        let mut s = "v=spf1".to_string();
        for d in &self.directives {
            s.push_str(" ");
            s.push_str(&d.txt());
        }
        Cow::Owned(s)
    }
}

pub fn parse_spf_record(spf_record: &String) -> Result<SpfRecord, SyntaxError> {
    let items: Vec<&str> = RE_SPACES.split(&spf_record).collect();
    let mut it = items.iter();
    match it.next() {
        None => return Err(SyntaxError("v=spf1 does not exist".to_string())),
        Some(&v) => {
            let lower = v.to_lowercase();
            if lower != "v=spf1" {
                return Err(SyntaxError("v=spf1 does not exist".to_string()));
            }
        }
    }
    let mut result = SpfRecord::default();
    while let Some(item) = it.next() {
        if let Some(modifier) = parse_modifier(item) {
            match modifier {
                Modifier::Redirect(redirect) => {
                    result.redirect_modifier = Some(redirect);
                }
                Modifier::Exp(exp) => {
                    result.exp_modifier = Some(exp);
                }
                _ => {}
            }
            continue;
        }
        let directive = parse_directive(item)?;
        result.directives.push(directive);
    }
    Ok(result)
}
