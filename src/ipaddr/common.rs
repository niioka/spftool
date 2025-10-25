#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubnetError(pub String);
impl std::fmt::Display for SubnetError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for SubnetError {}
