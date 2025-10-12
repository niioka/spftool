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
