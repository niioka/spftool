use crate::models::Mechanism;
use std::borrow::Cow;

#[derive(Debug, Copy, PartialEq, Clone)]
pub enum Qualifier {
    Pass,
    Fail,
    Softfail,
    Neutral,
}

impl Qualifier {
    pub fn txt(&self) -> Cow<'_, str> {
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
