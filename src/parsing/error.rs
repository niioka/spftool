use core::fmt;

#[derive(Debug, PartialEq)]
pub enum Error {
    TempErr(String),
    PermErr(String),
}

impl Error {
    fn concat(&self, message: &str) -> Self {
        match self {
            Self::TempErr(msg) => Self::TempErr(format!("{message}{msg}").to_string()),
            Self::PermErr(msg) => Self::PermErr(format!("{message}{msg}").to_string()),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Error::TempErr(message) => write!(f, "TempErr: {message}"),
            Error::PermErr(message) => write!(f, "PermErr: {message}"),
        }
    }
}

impl std::error::Error for Error {}

#[derive(Debug, PartialEq)]
pub struct SyntaxError(pub String);

impl fmt::Display for SyntaxError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for SyntaxError {}
