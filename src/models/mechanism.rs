use super::Domain;
use crate::ipaddr::{Ipv4Subnet, Ipv6Subnet};
use std::borrow::Cow;

#[derive(Debug, PartialEq, Clone)]
#[allow(dead_code)]
pub enum Mechanism {
    All,
    Mx,
    Ip4(Ipv4Subnet),
    Ip6(Ipv6Subnet),
    Include { domain: Domain },
    Exists(Domain)
}

impl Mechanism {
    pub fn txt(&self) -> Cow<'_, str> {
        match self {
            Mechanism::All => Cow::Borrowed("all"),
            Mechanism::Mx => Cow::Borrowed("mx"),
            Mechanism::Ip4(subnet) => Cow::Owned(subnet.to_string()),
            Mechanism::Ip6(subnet) => Cow::Owned(subnet.to_string()),
            Mechanism::Include { domain } => Cow::Owned(format!("include:{}", domain.txt())),
            Mechanism::Exists(domain) => Cow::Owned(format!("exists:{}", domain.txt())),
        }
    }
}
