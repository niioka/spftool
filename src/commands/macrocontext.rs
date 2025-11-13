use std::fmt::Formatter;
use std::net::IpAddr;
use crate::models::{Domain, LabelFragment, MacroExpand, MacroLetter};

#[derive(Debug)]
pub struct MacroError(String);

impl std::fmt::Display for MacroError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

pub struct MacroContext {
    i: String,
    s: String,
    d: String,
}

impl MacroContext {
    pub fn new(ip: &IpAddr, sender: &str, domain: &str) -> MacroContext {
        MacroContext {
            i: ip.to_string(),
            s: sender.to_string(),
            d: domain.to_string(),
        }
    }

    pub fn expand(&self, domain: &Domain) -> Result<String, MacroError> {
        let mut labels: Vec<String> = Vec::new();
        for label in &domain.0 {
            let mut expanded = String::new();
            for frag in &label.0 {
                expanded += self.expand_fragment(frag)?.as_str();
            }
            labels.push(expanded);
        }
        Ok(labels.join("."))
    }

    fn expand_fragment(&self, frag: &LabelFragment) -> Result<String, MacroError> {
        match frag {
            LabelFragment::Literal(s) => Ok(s.clone()),
            LabelFragment::Macro(m) => {
                let mut s = String::new();
                s += match m.letter {
                    MacroLetter::I => self.i.as_str(),
                    _ => return Err(MacroError(format!("Unsupported macro letter ({})", m.letter.char()).to_string())),
                };
                Ok(s)
            },
        }
    }
}