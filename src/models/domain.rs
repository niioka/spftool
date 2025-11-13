use std::borrow::Cow;

#[derive(Debug, PartialEq, Clone)]
pub enum MacroLetter {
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
    pub fn char(&self) -> char {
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
    pub letter: MacroLetter,
    pub count: Option<usize>,
    pub reverse: bool,
    pub delimiters: Vec<char>,
}

impl MacroExpand {
    pub fn txt(&self) -> Cow<'_, str> {
        let mut s = String::new();
        s += "%{";
        s.push(self.letter.char());
        if let Some(count) = self.count {
            s.push_str(count.to_string().as_str());
        }
        if self.reverse {
            s.push('r');
        }
        s.push_str(&self.delimiters.iter().collect::<String>());
        s += "}";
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
    fn txt(&self) -> Cow<'_, str> {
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
    pub fn new(fragments: &[LabelFragment]) -> Self {
        Label(fragments.to_vec())
    }

    pub fn literal(s: &str) -> Self {
        Label(vec![LabelFragment::Literal(s.to_string())])
    }

    pub fn is_macro(&self) -> bool {
        self.0.iter().any(|f| matches!(f, &LabelFragment::Macro(_)))
    }

    pub fn txt(&self) -> Cow<'_, str> {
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
    pub fn new(domain: &[Label]) -> Self {
        Domain(domain.to_vec())
    }

    pub fn with_literals(literals: &[&str]) -> Self {
        let labels: Vec<Label> = literals.iter().map(|l| Label::literal(l)).collect();
        Self(labels)
    }

    pub fn has_macro(&self) -> bool {
        self.0.iter().any(|label| label.is_macro())
    }

    pub fn txt(&self) -> Cow<'_, str> {
        Cow::Owned(
            self.0
                .iter()
                .map(|label| label.txt())
                .collect::<Vec<_>>()
                .join("."),
        )
    }
}
