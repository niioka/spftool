use super::SubnetError;
use std::net::Ipv4Addr;
use std::str::FromStr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipv4Subnet {
    network: Ipv4Addr,
    prefix: u8, // 0 - 32
}

impl Ipv4Subnet {
    pub fn new(network: Ipv4Addr, prefix: u8) -> Result<Self, SubnetError> {
        if prefix > 32 {
            return Err(SubnetError("`prefix` must be <= 32".to_string()));
        }
        Ok(Ipv4Subnet { network, prefix })
    }

    pub fn one(ip: Ipv4Addr) -> Self {
        Ipv4Subnet {
            network: ip,
            prefix: 32,
        }
    }

    pub fn contains(&self, target: &Ipv4Addr) -> bool {
        let target_u32 = u32::from(*target);
        let network_u32 = u32::from(self.network);
        let mask = if self.prefix == 0 {
            0
        } else {
            u32::MAX << (32 - self.prefix)
        };
        (network_u32 & mask) == (target_u32 & mask)
    }

    pub fn display_string(&self) -> String {
        if self.is_one() {
            self.network.to_string()
        } else {
            self.to_string()
        }
    }

    pub fn is_one(&self) -> bool {
        self.prefix == 32
    }
}

impl std::fmt::Display for Ipv4Subnet {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix)
    }
}

impl FromStr for Ipv4Subnet {
    type Err = SubnetError;
    fn from_str(addr: &str) -> Result<Self, SubnetError> {
        let values = addr.split('/').collect::<Vec<&str>>();
        match values.len() {
            1 => {
                let network = values[0]
                    .parse()
                    .map_err(|_| SubnetError(format!("invalid ip address ({})", addr)))?;
                Ipv4Subnet::new(network, 32)
            }
            2 => {
                let network = values[0]
                    .parse()
                    .map_err(|_| SubnetError(format!("invalid ip address ({})", addr)))?;
                let prefix = values[1]
                    .parse()
                    .map_err(|_| SubnetError(format!("invalid ip address ({})", addr)))?;
                Ipv4Subnet::new(network, prefix)
            }
            _ => Err(SubnetError(format!("invalid ip address ({})", addr))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse() {
        assert_eq!(
            "10.0.0.0/8".parse::<Ipv4Subnet>().unwrap(),
            Ipv4Subnet::new("10.0.0.0".parse().unwrap(), 8).unwrap()
        );
        assert_eq!(
            "192.168.0.0/24".parse::<Ipv4Subnet>().unwrap(),
            Ipv4Subnet::new("192.168.0.0".parse().unwrap(), 24).unwrap()
        );
        assert_eq!(
            "192.168.0.1".parse::<Ipv4Subnet>().unwrap(),
            Ipv4Subnet::new("192.168.0.1".parse().unwrap(), 32).unwrap()
        );
        assert_eq!(
            "192.168.0.1/32".parse::<Ipv4Subnet>().unwrap(),
            Ipv4Subnet::new("192.168.0.1".parse().unwrap(), 32).unwrap()
        );
    }

    #[test]
    fn test_contains() {
        let subnet = Ipv4Subnet::new("192.168.0.0".parse().unwrap(), 24).unwrap();
        assert_eq!(subnet.contains(&"192.168.0.1".parse().unwrap()), true);
        assert_eq!(subnet.contains(&"192.168.0.2".parse().unwrap()), true);
        assert_eq!(subnet.contains(&"192.168.0.255".parse().unwrap()), true);
        assert_eq!(subnet.contains(&"192.167.0.255".parse().unwrap()), false);
        assert_eq!(subnet.contains(&"192.168.1.1".parse().unwrap()), false);
    }
}
