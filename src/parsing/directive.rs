use crate::parsing::error::Error;
use crate::parsing::models::{Directive, Mechanism, Qualifier};
use regex::Regex;
use std::net::IpAddr;
use std::sync::LazyLock;

static RE_IPV4: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)ip4:([^/]+)(?:/(\d+))?").unwrap());
static RE_INCLUDE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)^include:").unwrap());

pub fn parse_directive(term: &str) -> Result<Directive, Error> {
    let mut pos = 0;
    let qualifier = match parse_qualifier(term) {
        Some(qualifier) => {
            pos += 1;
            qualifier
        }
        None => Qualifier::Neutral,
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

fn parse_mechanism(s: &str) -> Result<Mechanism, Error> {
    if s.eq_ignore_ascii_case("all") {
        return Ok(Mechanism::All);
    }
    if let Some(caps) = RE_IPV4.captures(s) {
        let addr = caps.get(1).map_or("", |v| v.as_str());
        let cidr = caps.get(2).map(|v| v.as_str());
        return parse_ip4_mechanism(addr, cidr);
    }
    if let Some(m) = RE_INCLUDE.find(s) {}
    Err(Error::PermErr(
        format!("Unhandlable mechanism ({s})").to_string(),
    ))
}

fn parse_ip4_mechanism(addr: &str, cidr: Option<&str>) -> Result<Mechanism, Error> {
    match addr.parse::<IpAddr>() {
        Ok(addr) => {
            if !addr.is_ipv4() {
                return Err(Error::TempErr(format!("invalid ip addr {addr}")));
            }
        }
        Err(_) => return Err(Error::PermErr("invalid ip4 address".to_string())),
    }
    let cidr = match cidr {
        Some(cidr) => match cidr.parse::<i32>() {
            Ok(v) if v <= 32 => Some(v),
            Ok(_) => return Err(Error::PermErr(format!("ip4 cidr must be <= 32 ({cidr})"))),
            _ => return Err(Error::PermErr(format!("ip4 cidr ({cidr})"))),
        },
        None => None,
    };
    Ok(Mechanism::Ip4 {
        addr: addr.to_string(),
        cidr,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert_eq!(
            parse_mechanism("include:hoge.test"),
            Ok(Mechanism::Include {
                domain: "".to_string()
            })
        )
    }
}
