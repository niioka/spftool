use std::borrow::Cow;
use super::domain::parse_domain;
use crate::parsing::Domain;
use crate::parsing::error::{Error, SyntaxError};
use regex::Regex;
use std::net::IpAddr;
use std::sync::LazyLock;

static RE_IP4: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)ip4:([^/]+)(?:/(\d+))?").unwrap());
static RE_IP6: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)ip6:([^/]+)(?:/(\d+))").unwrap());
static RE_INCLUDE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)^include:(.*)").unwrap());

#[derive(Debug, PartialEq, Clone)]
#[allow(dead_code)]
pub enum Mechanism {
    All,
    Mx,
    Ip4 { addr: String, cidr: Option<i32> },
    Ip6 { addr: String, cidr: Option<i32> },
    Include { domain: Domain },
}

impl Mechanism {
    fn txt(&self) -> Cow<'_, str> {
        match self {
            Mechanism::All => Cow::Borrowed("all"),
            Mechanism::Mx => Cow::Borrowed("mx"),
            Mechanism::Ip4 { addr, cidr } => {
                let mut s = "ip4:".to_string();
                s += addr;
                if let Some(cidr) = cidr {
                    s += &format!("/{cidr}");
                }
                Cow::Owned(s)
            },
            Mechanism::Ip6 { addr, cidr } => {
                let mut s = "ip6:".to_string();
                s += addr;
                if let Some(cidr) = cidr {
                    s += &format!("/{cidr}");
                }
                Cow::Owned(s)
            },
            Mechanism::Include { domain } => Cow::Owned(format!("include:{}", domain.txt())),
            _ => Cow::Borrowed("???"),
        }
    }
}

#[derive(Debug, PartialEq, Clone)]
pub enum Qualifier {
    Pass,
    Fail,
    Softfail,
    Neutral,
}

impl Qualifier {
    fn txt(&self) -> Cow<str> {
        match self {
            Qualifier::Pass => Cow::Borrowed("+"),
            Qualifier::Fail => Cow::Borrowed("-"),
            Qualifier::Softfail => Cow::Borrowed("~"),
            Qualifier::Neutral => Cow::Borrowed("?"),
        }
    }
}

#[derive(Debug, PartialEq, Clone)]
pub struct Directive {
    pub qualifier: Qualifier,
    pub mechanism: Mechanism,
}

impl Directive {
    pub fn txt(&self) -> Cow<'_, str> {
        let mut s = String::new();
        s += &self.qualifier.txt();
        s += &self.mechanism.txt();
        Cow::Owned(s)
    }
}

pub fn parse_directive(term: &str) -> Result<Directive, SyntaxError> {
    let mut pos = 0;
    let qualifier = match parse_qualifier(term) {
        Some(qualifier) => {
            pos += 1;
            qualifier
        }
        None => Qualifier::Pass,
    };
    let s = term.get(pos..).unwrap_or("");
    let mechanism = parse_mechanism(s)?;
    Ok(Directive {
        qualifier,
        mechanism,
    })
}

fn parse_qualifier(term: &str) -> Option<Qualifier> {
    assert!(!term.is_empty(), "`term` should not be empty.");
    let c = term.chars().next().unwrap();
    match c {
        '?' => Some(Qualifier::Neutral),
        '+' => Some(Qualifier::Pass),
        '-' => Some(Qualifier::Fail),
        '~' => Some(Qualifier::Softfail),
        _ => None,
    }
}

fn parse_mechanism(s: &str) -> Result<Mechanism, SyntaxError> {
    if s.eq_ignore_ascii_case("all") {
        return Ok(Mechanism::All);
    }
    if let Some(caps) = RE_IP4.captures(s) {
        let addr = caps.get(1).map_or("", |v| v.as_str());
        let cidr = caps.get(2).map(|v| v.as_str());
        parse_ip4_mechanism(addr, cidr)
    } else if let Some(caps) = RE_IP6.captures(s) {
        let addr = caps.get(1).map_or("", |v| v.as_str());
        let cidr = caps.get(2).map(|v| v.as_str());
        parse_ip6_mechanism(addr, cidr)
    } else if let Some(caps) = RE_INCLUDE.captures(s) {
        let domain = caps.get(1).map_or("", |v| v.as_str());
        let domain = parse_domain(domain)?;
        Ok(Mechanism::Include { domain })
    } else {
        Err(SyntaxError(
            format!("Unhandlable mechanism ({s})").to_string(),
        ))
    }
}

fn parse_ip4_mechanism(addr: &str, cidr: Option<&str>) -> Result<Mechanism, SyntaxError> {
    match addr.parse::<IpAddr>() {
        Ok(addr) => {
            if !addr.is_ipv4() {
                return Err(SyntaxError(format!("invalid ip4 addr({addr})")));
            }
        }
        Err(_) => return Err(SyntaxError("invalid ip4 address".to_string())),
    }
    let cidr = match cidr {
        Some(cidr) => match cidr.parse::<i32>() {
            Ok(v) if v <= 32 => Some(v),
            Ok(_) => return Err(SyntaxError(format!("ip4 cidr must be <= 32 ({cidr})"))),
            _ => return Err(SyntaxError(format!("ip4 cidr ({cidr})"))),
        },
        None => None,
    };
    Ok(Mechanism::Ip4 {
        addr: addr.to_string(),
        cidr,
    })
}

fn parse_ip6_mechanism(addr: &str, cidr: Option<&str>) -> Result<Mechanism, SyntaxError> {
    match addr.parse::<IpAddr>() {
        Ok(addr) => {
            if !addr.is_ipv6() {
                return Err(SyntaxError(format!("invalid ip6 address({addr})")));
            }
        }
        Err(_) => return Err(SyntaxError("invalid ip6 address".to_string())),
    }
    let cidr = match cidr {
        Some(cidr) => match cidr.parse::<i32>() {
            Ok(v) if v <= 128 => Some(v),
            Ok(_) => return Err(SyntaxError(format!("cidr must be <= 128 ({cidr})"))),
            _ => return Err(SyntaxError(format!("invalid cidr ({cidr})"))),
        },
        None => None,
    };
    Ok(Mechanism::Ip6 {
        addr: addr.to_string(),
        cidr,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parsing::{Label, LabelFragment};

    #[test]
    fn test_parse_directive() {
        assert_eq!(
            parse_directive("all"),
            Ok(Directive {
                qualifier: Qualifier::Pass,
                mechanism: Mechanism::All
            })
        );
        assert_eq!(
            parse_directive("ip4:192.168.0.1"),
            Ok(Directive {
                qualifier: Qualifier::Pass,
                mechanism: Mechanism::Ip4 {
                    addr: "192.168.0.1".to_string(),
                    cidr: None
                }
            })
        );
        assert_eq!(
            parse_directive("include:_spf.example.com"),
            Ok(Directive {
                qualifier: Qualifier::Pass,
                mechanism: Mechanism::Include {
                    domain: Domain::with_literals(&["_spf", "example", "com"]),
                }
            })
        );
    }

    #[test]
    fn test_parse_mechanism() {
        assert_eq!(
            parse_mechanism("ip4:11.22.33.44"),
            Ok(Mechanism::Ip4 {
                addr: "11.22.33.44".to_string(),
                cidr: None
            })
        );
    }
}
