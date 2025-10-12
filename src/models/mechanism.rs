use super::Domain;
use std::borrow::Cow;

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
    pub fn txt(&self) -> Cow<'_, str> {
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
            }
            Mechanism::Ip6 { addr, cidr } => {
                let mut s = "ip6:".to_string();
                s += addr;
                if let Some(cidr) = cidr {
                    s += &format!("/{cidr}");
                }
                Cow::Owned(s)
            }
            Mechanism::Include { domain } => Cow::Owned(format!("include:{}", domain.txt())),
            _ => Cow::Borrowed("???"),
        }
    }
}
