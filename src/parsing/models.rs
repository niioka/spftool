#[derive(Clone, Debug, PartialEq)]
pub struct RedirectModifier {
    pub domain: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ExpModifier {
    pub domain: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct UnknownModifier {
    pub name: String,
    pub value: String,
}

#[derive(Debug, PartialEq)]
pub enum Mechanism {
    All,
    Mx,
    Ip4 { addr: String, cidr: Option<i32> },
    Ip6 { addr: String, cidr: Option<i32> },
    Include { domain: String },
}

#[derive(Debug, PartialEq)]
pub enum Qualifier {
    Pass,
    Fail,
    Softfail,
    Neutral,
}

#[derive(Debug, PartialEq)]
pub struct Directive {
    pub qualifier: Qualifier,
    pub mechanism: Mechanism,
}
