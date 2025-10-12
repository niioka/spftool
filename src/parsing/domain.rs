use std::borrow::Cow;
use super::error::SyntaxError;
use regex::{Match, Regex};
use std::collections::HashSet;
use std::fmt::Debug;
use std::sync::LazyLock;
static RE_MACRO_LITERAL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-zA-Z0-9\-_]+").unwrap());
static RE_TOPLABEL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-zA-Z][a-zA-Z0-9\-_]+").unwrap());

static RE_NUMBER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\d+").unwrap());

static RE_DELIMITERS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[.\-+,/_=]+").unwrap());

#[derive(Debug, PartialEq, Clone)]
enum MacroLetter {
    /// <sender>
    S,
    /// local-part of <sender>
    L,
    /// domain of <sender>
    O,
    /// <domain>
    D,
    /// <ip>
    I,
    /// the validated domain name of <ip> (do not use)
    P,
    /// the string "in-addr" if <ip> is ipv4, or "ip6" if <ip> is ipv6
    V,
    /// HELO/EHLO domain
    H,
    /// SMTP client IP (easily readable format)
    C,
    /// domain name of host performing the check
    R,
    /// current timestamp
    T,
}

impl MacroLetter {
    fn char(&self) -> char {
        match self {
            MacroLetter::S => 's',
            MacroLetter::L => 'l',
            MacroLetter::O => 'o',
            MacroLetter::D => 'd',
            MacroLetter::I => 'i',
            MacroLetter::P => 'p',
            MacroLetter::V => 'v',
            MacroLetter::H => 'h',
            MacroLetter::C => 'c',
            MacroLetter::R => 'r',
            MacroLetter::T => 't',
        }
    }
}

#[derive(Debug, PartialEq, Clone)]
pub struct MacroExpand {
    letter: MacroLetter,
    count: Option<usize>,
    reverse: bool,
    delimiters: Vec<char>,
}

impl MacroExpand {
    pub fn txt(&self) -> Cow<str> {
        let mut s = String::new();
        s.push(self.letter.char());
        if let Some(count) = self.count {
            s.push_str(count.to_string().as_str());
        }
        if self.reverse {
            s.push('r');
        }
        s.push_str(&self.delimiters.iter().collect::<String>());
        Cow::Owned(s)
    }
}

impl std::fmt::Display for MacroExpand {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        let mut s = String::new();
        s.push(self.letter.char());
        if let Some(count) = self.count {
            s += &count.to_string();
        }
        if self.reverse {
            s.push('r');
        }
        self.delimiters.iter().for_each(|&c| s.push(c));
        write!(f, "%{{{s}}}")
    }
}

#[derive(Debug, PartialEq, Clone)]
pub enum LabelFragment {
    Literal(String),
    Macro(MacroExpand),
}

impl LabelFragment {
    fn txt(&self) -> Cow<str> {
        match self {
            LabelFragment::Literal(s) => Cow::Borrowed(s),
            LabelFragment::Macro(m) => m.txt(),
        }
    }
}

impl std::fmt::Display for LabelFragment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LabelFragment::Literal(s) => write!(f, "{s}"),
            LabelFragment::Macro(m) => write!(f, "%{{{m}}}"),
        }
    }
}

#[derive(Debug, PartialEq, Clone)]
pub struct Label(pub Vec<LabelFragment>);

impl Label {
    pub fn literal(s: &str) -> Self {
        Label(vec![LabelFragment::Literal(s.to_string())])
    }

    pub fn is_macro(&self) -> bool {
        self.0.iter().any(|f| matches!(f, &LabelFragment::Macro(_)))
    }

    pub fn txt(&self) -> Cow<str> {
        let mut s = String::new();
        for f in &self.0 {
            s.push_str(&f.txt());
        }
        Cow::Owned(s)
    }
}

impl std::fmt::Display for Label {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = self
            .0
            .iter()
            .map(|elm| elm.to_string())
            .collect::<Vec<_>>()
            .join("");
        f.write_str(&s)
    }
}

#[derive(Debug, PartialEq, Clone)]
pub struct Domain(pub Vec<Label>);

impl Domain {
    pub fn with_literals(literals: &[&str]) -> Self {
        let labels: Vec<Label> = literals.iter().map(|l| Label::literal(l)).collect();
        Self(labels)
    }

    pub fn has_macro(&self) -> bool {
        self.0.iter().any(|label| label.is_macro())
    }

    pub fn txt(&self) -> Cow<str> {
        Cow::Owned(self.0
            .iter()
            .map(|label| label.txt())
            .collect::<Vec<_>>()
            .join("."))
    }
}

/// ## Syntax
///
/// ```
/// domain-spec      <- subdomain toplabel ["."]?
/// subdomain        <- (label ".")*
/// label            <- (label-literal / macro-expand)+
/// label-literal    <- /[A-Za-z0-9_\-]+/
/// toplabel         <- /[A-Za-z][A-Za-z0-9_\-]+/
/// macro-expand     <- ("%{" macro-letter transformers delimiters* "%}")
///                     / "%%" / "%_" / "%-"
/// macro-letter     <- "s" / "l" / "o" / "d" / "i" / "p" / "h"
///                     / "c" / "r" / "t" / "v"
/// transformers     <- /[0-9]*r?/
/// delimiter        <- "." / "-" / "+" / "," / "/" / "_" / "="
pub fn parse_domain(s: &str) -> Result<Domain, SyntaxError> {
    let mut mat = Input::new(s);
    let mut labels: Vec<Label> = Vec::new();
    loop {
        let label = mat.try_result(|m| {
            let label = parse_label(m)?;
            if let None = m.match_str(".") {
                return Err(SyntaxError(format!(
                    "Expected a dot after the label({label})."
                )));
            }
            Ok(label)
        });
        match label {
            Some(label) => labels.push(label),
            None => break,
        }
    }
    let toplabel = match mat.match_regex(&RE_TOPLABEL) {
        Some(m) => Label(vec![LabelFragment::Literal(m.as_str().to_string())]),
        None => {
            return Err(SyntaxError(
                format!("Expected toplabel: {:?}", mat).to_string(),
            ));
        }
    };
    labels.push(toplabel);
    Ok(Domain(labels))
}

#[derive(Debug, PartialEq)]
struct Input {
    pos: usize,
    buf: String,
}

impl Input {
    fn new(s: &str) -> Self {
        Input {
            pos: 0,
            buf: s.to_string().to_lowercase(),
        }
    }

    fn try_option<F, R>(&mut self, parse: F) -> Option<R>
    where
        F: Fn(&mut Self) -> Option<R>,
    {
        let save = self.pos;
        match parse(self) {
            Some(r) => Some(r),
            None => {
                self.pos = save;
                None
            }
        }
    }

    fn try_result<F, R>(&mut self, parse: F) -> Option<R>
    where
        F: Fn(&mut Self) -> Result<R, SyntaxError>,
    {
        let save = self.pos;
        match parse(self) {
            Ok(r) => Some(r),
            Err(err) => {
                self.pos = save;
                None
            }
        }
    }

    fn take_char(&mut self) -> Option<char> {
        let c = self.buf.chars().nth(self.pos)?;
        self.pos += 1;
        Some(c)
    }

    fn match_str(&mut self, s: &str) -> Option<String> {
        let curr = &self.buf[self.pos..];
        if curr.starts_with(s) {
            self.pos += s.len();
            return Some(curr[..s.len()].to_string());
        }
        None
    }

    fn match_any_str(&mut self, ss: &Vec<&str>) -> Option<String> {
        ss.iter().find_map(|s| self.match_str(s))
    }

    fn match_regex(&mut self, re: &Regex) -> Option<Match<'_>> {
        let curr = if self.pos >= self.buf.len() {
            ""
        } else {
            &self.buf[self.pos..]
        };
        match re.find(curr) {
            Some(m) => {
                self.pos += m.end();
                Some(m)
            }
            None => None,
        }
    }
}

fn parse_label(mat: &mut Input) -> Result<Label, SyntaxError> {
    let mut elms: Vec<LabelFragment> = Vec::new();
    let frag = parse_fragment(mat)?;
    elms.push(frag);
    while let Ok(frag) = parse_fragment(mat) {
        elms.push(frag);
    }
    Ok(Label(elms))
}

fn parse_fragment(mat: &mut Input) -> Result<LabelFragment, SyntaxError> {
    if let Some(m) = mat.match_regex(&RE_MACRO_LITERAL) {
        Ok(LabelFragment::Literal(m.as_str().to_string()))
    } else if let Some(m) = mat.match_str("%{") {
        // Macro
        let letter = match mat.take_char() {
            Some('s') => MacroLetter::S,
            Some('l') => MacroLetter::L,
            Some('o') => MacroLetter::O,
            Some('d') => MacroLetter::D,
            Some('i') => MacroLetter::I,
            Some('p') => MacroLetter::P,
            Some('v') => MacroLetter::V,
            Some('h') => MacroLetter::H,
            Some('c') => MacroLetter::C,
            Some('r') => MacroLetter::R,
            Some('t') => MacroLetter::T,
            _ => return Err(SyntaxError("expected macro letter".to_string())),
        };
        let count = mat
            .match_regex(&RE_NUMBER)
            .and_then(|m| m.as_str().parse::<usize>().ok());
        let reverse = mat.match_str("r").is_some();
        let delimiters = mat
            .match_regex(&RE_DELIMITERS)
            .and_then(|m| {
                let mut visited = HashSet::new();
                let result: Vec<char> = m.as_str().chars().filter(|&c| visited.insert(c)).collect();
                Some(result)
            })
            .unwrap_or(Vec::new());
        if mat.match_str("}").is_none() {
            return Err(SyntaxError("expected }".to_string()));
        }
        Ok(LabelFragment::Macro(MacroExpand {
            letter,
            count,
            reverse,
            delimiters,
        }))
    } else if let Some(_) = mat.match_str("%%") {
        Ok(LabelFragment::Literal("%".to_string()))
    } else if let Some(_) = mat.match_str("%_") {
        Ok(LabelFragment::Literal(" ".to_string()))
    } else if let Some(_) = mat.match_str("%-") {
        Ok(LabelFragment::Literal("%20".to_string()))
    } else {
        Err(SyntaxError("expected macro or literal".to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_domain() {
        assert_eq!(
            parse_domain("example.com"),
            Ok(Domain::with_literals(&["example", "com"]))
        );
        assert_eq!(
            parse_domain("%{i}.spf.example.com"),
            Ok(Domain(vec![
                Label(vec![LabelFragment::Macro(MacroExpand {
                    letter: MacroLetter::I,
                    count: None,
                    reverse: false,
                    delimiters: vec![]
                })]),
                Label::literal("spf"),
                Label::literal("example"),
                Label::literal("com"),
            ]))
        );
        assert_eq!(
            parse_domain("%%.test"),
            Ok(Domain::with_literals(&["%", "test"]))
        );
    }
}
