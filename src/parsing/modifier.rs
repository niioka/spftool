use crate::parsing::{ExpModifier, RedirectModifier, UnknownModifier};
use regex::Regex;
use std::sync::LazyLock;

static RE_MODIFIER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"([a-z][a-z0-9_.\-]*)=(.*)").unwrap());

#[derive(Debug, PartialEq)]
pub enum Modifier {
    Redirect(RedirectModifier),
    Exp(ExpModifier),
    Unknown(UnknownModifier),
}

impl From<RedirectModifier> for Modifier {
    fn from(value: RedirectModifier) -> Self {
        Modifier::Redirect(value)
    }
}

impl From<ExpModifier> for Modifier {
    fn from(value: ExpModifier) -> Self {
        Modifier::Exp(value)
    }
}

impl From<UnknownModifier> for Modifier {
    fn from(value: UnknownModifier) -> Self {
        Modifier::Unknown(value)
    }
}

pub fn parse_modifier(text: &str) -> Option<Modifier> {
    let Some(caps) = RE_MODIFIER.captures(text) else {
        return None;
    };
    let key: &str = &caps[1].to_lowercase();
    let domain = &caps[2];
    match key {
        "redirect" => Some(
            RedirectModifier {
                domain: domain.to_string(),
            }
            .into(),
        ),
        "exp" => Some(
            ExpModifier {
                domain: domain.to_string(),
            }
            .into(),
        ),
        _ => Some(
            UnknownModifier {
                name: key.to_string(),
                value: domain.to_string(),
            }
            .into(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_modifier() {
        let modifier = parse_modifier("redirect=example.com");
        assert_eq!(
            modifier,
            Some(
                RedirectModifier {
                    domain: "example.com".to_string()
                }
                .into()
            )
        );
        let modifier = parse_modifier("exp=message.example.com");
        assert_eq!(
            modifier,
            Some(
                ExpModifier {
                    domain: "message.example.com".to_string()
                }
                .into()
            )
        );
        let modifier = parse_modifier("hoge=piyo");
        assert_eq!(
            modifier,
            Some(
                UnknownModifier {
                    name: "hoge".to_string(),
                    value: "piyo".to_string()
                }
                .into()
            )
        );
        let modifier = parse_modifier("abc");
        assert_eq!(modifier, None)
    }
}
