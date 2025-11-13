use super::domain::parse_domain;
use crate::ipaddr::{Ipv4Subnet, Ipv6Subnet};
use crate::models::{Directive, Mechanism, Qualifier};
use crate::parsing::error::SyntaxError;
use regex::Regex;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::LazyLock;

static RE_IP4: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)ip4:([^/]+)(?:/(\d+))?").unwrap());
static RE_IP6: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)ip6:([^/]+)(?:/(\d+))?").unwrap());
static RE_INCLUDE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)^include:(.*)").unwrap());
static RE_EXISTS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)^exists:(.*)").unwrap());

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
    } else if let Some(caps) = RE_EXISTS.captures(s) {
        let domain = caps.get(1).map_or("", |v| v.as_str());
        let domain = parse_domain(domain)?;
        Ok(Mechanism::Exists(domain))
    } else {
        Err(SyntaxError(
            format!("Unhandlable mechanism ({s})").to_string(),
        ))
    }
}

fn parse_ip4_mechanism(addr: &str, cidr: Option<&str>) -> Result<Mechanism, SyntaxError> {
    let ip_addr = addr
        .parse::<Ipv4Addr>()
        .map_err(|_| SyntaxError("invalid ip4 address".to_string()))?;
    let cidr = match cidr {
        Some(cidr) => {
            let v = cidr
                .parse::<u8>()
                .map_err(|_| SyntaxError(format!("ip4 cidr ({cidr})")))?;
            if v <= 32 {
                Some(v)
            } else {
                return Err(SyntaxError(format!("ip4 cidr must be <= 32 ({cidr})")));
            }
        }
        None => None,
    };
    Ok(Mechanism::Ip4(
        Ipv4Subnet::new(ip_addr, cidr.unwrap_or(32)).map_err(|e| SyntaxError(format!("{}", e)))?,
    ))
}

fn parse_ip6_mechanism(addr: &str, cidr: Option<&str>) -> Result<Mechanism, SyntaxError> {
    let addr = addr
        .parse::<Ipv6Addr>()
        .map_err(|_| SyntaxError(format!("invalid ip6 address ({addr})").to_string()))?;
    let cidr = match cidr {
        Some(cidr) => match cidr.parse::<u8>() {
            Ok(v) if v <= 128 => v,
            Ok(_) => return Err(SyntaxError(format!("cidr must be <= 128 ({cidr})"))),
            _ => return Err(SyntaxError(format!("invalid cidr ({cidr})"))),
        },
        None => 128,
    };
    Ok(Mechanism::Ip6(
        Ipv6Subnet::new(addr, cidr).map_err(|e| SyntaxError(format!("{}", e)))?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::Domain;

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
                mechanism: Mechanism::Ip4("192.168.0.1/32".parse().unwrap()),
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
            Ok(Mechanism::Ip4("11.22.33.44".parse().unwrap()))
        );
    }
}
