use super::SubnetError;
use std::net::Ipv6Addr;
use std::str::FromStr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipv6Subnet {
    network: Ipv6Addr,
    prefix: u8, // 0 - 128
}

impl Ipv6Subnet {
    pub fn new(network: Ipv6Addr, prefix: u8) -> Result<Self, SubnetError> {
        if prefix > 128 {
            return Err(SubnetError("`prefix` must be <= 128".to_string()));
        }
        Ok(Ipv6Subnet { network, prefix })
    }

    pub fn contains(&self, target: &Ipv6Addr) -> bool {
        let target_u128 = u128::from(*target);
        let network_u128 = u128::from(self.network);
        let mask = if self.prefix == 0 {
            0
        } else {
            u128::MAX << (128 - self.prefix)
        };
        (network_u128 & mask) == (target_u128 & mask)
    }
}

impl std::fmt::Display for Ipv6Subnet {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix)
    }
}

impl FromStr for Ipv6Subnet {
    type Err = SubnetError;
    fn from_str(s: &str) -> Result<Self, SubnetError> {
        let values = s.split('/').collect::<Vec<&str>>();
        match values.len() {
            1 => {
                let network: Ipv6Addr = values[0]
                    .parse()
                    .map_err(|e| SubnetError(format!("invalid IP address ({})", s).to_string()))?;
                Ipv6Subnet::new(network, 128)
            }
            2 => {
                let network: Ipv6Addr = values[0]
                    .parse()
                    .map_err(|_| SubnetError(format!("invalid IP address ({})", s).to_string()))?;
                let prefix: u8 = values[1]
                    .parse()
                    .map_err(|_| SubnetError(format!("invalid IP address ({})", s).to_string()))?;
                Ipv6Subnet::new(network, prefix)
            }
            _ => Err(SubnetError("inv".to_string())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse() {
        assert_eq!(
            "2001:4860:4000::/36".parse::<Ipv6Subnet>().unwrap(),
            Ipv6Subnet::new("2001:4860:4000::".parse().unwrap(), 36).unwrap()
        );
    }

    #[test]
    fn test_contains() {
        let subnet1 = "2001:4860:4000::/36".parse::<Ipv6Subnet>().unwrap();
        assert_eq!(subnet1.contains(&"2001:4860:4000::".parse().unwrap()), true);
        assert_eq!(
            subnet1.contains(&"2001:4860:4000::1".parse().unwrap()),
            true,
        );
        assert_eq!(
            subnet1.contains(&"2001:4860:4fff:ffff:ffff:ffff:ffff:ffff".parse().unwrap()),
            true,
        );
        assert_eq!(
            subnet1.contains(&"2001:4860:3999:ffff:ffff:ffff:ffff:ffff".parse().unwrap()),
            false
        );
        assert_eq!(
            subnet1.contains(&"2001:4860:5000::".parse().unwrap()),
            false,
        );
    }
}
