use crate::commands::DNSResolve;
use crate::models::{Directive, Mechanism, Qualifier};
use crate::parsing::{SpfRecord, parse_spf_record};
use std::collections::VecDeque;
use std::sync::Arc;

pub struct State {
    debug: bool,
    pub ref_count: i32,
    stack: VecDeque<Frame>,
    pub last_result: Option<Qualifier>,
    resolver: Arc<dyn DNSResolve>,
}

impl State {
    pub fn new(resolver: Arc<dyn DNSResolve>) -> State {
        State {
            stack: VecDeque::new(),
            ref_count: 0,
            last_result: None,
            resolver,
            debug: false,
        }
    }

    pub fn with_debug(mut self, debug: bool) -> State {
        self.debug = debug;
        self
    }

    pub fn empty(&self) -> bool {
        self.stack.is_empty()
    }

    pub fn has_parent_include(&self) -> bool {
        let top = match self.stack.back() {
            Some(frame) => frame,
            None => return false,
        };

        let curr = match top.curr() {
            Some(d) => d,
            None => return false,
        };
        matches!(curr.mechanism, Mechanism::Include { domain: _ })
    }

    pub fn init(&mut self, record: SpfRecord) {
        let frame = Frame {
            level: 0,
            record,
            idx: None,
        };
        self.stack.push_back(frame.clone());
        if self.debug {
            println!("push: {frame}");
            self.print_stack();
        }
    }

    pub fn push(&mut self, frame: &Frame) {
        self.stack.push_back(frame.clone());
    }

    pub fn include(&mut self, curr: &Frame, record: SpfRecord) {
        self.stack.push_back(curr.clone());
        self.stack.push_back(Frame {
            level: curr.level + 1,
            record,
            idx: None,
        });
        if self.debug {
            println!("push: {curr}");
            self.print_stack();
        }
    }

    pub fn pop(&mut self) -> Option<Frame> {
        let frame = self.stack.pop_back();
        if self.debug {
            println!("pop: {:?}", frame.clone().map(|f| f.to_string()));
        }
        frame
    }

    fn print_stack(&self) {
        if self.debug {
            for (idx, frame) in self.stack.iter().enumerate() {
                println!("STACK[{idx}]: {}", frame);
            }
        }
    }

    pub async fn lookup(&mut self, domain: &str) -> anyhow::Result<SpfRecord> {
        self.ref_count += 1;
        println!("Lookup({}): {domain}", self.ref_count);
        let spf_rdata = self.resolver.find_spf_record(domain).await?;
        println!("SPF record found: {}", spf_rdata);
        let spf_record = parse_spf_record(&spf_rdata)?;
        Ok(spf_record)
    }
}

#[derive(Debug, PartialEq, Clone)]
pub struct Frame {
    pub level: i32,
    pub record: SpfRecord,
    pub idx: Option<usize>,
}

impl Frame {
    pub fn with_index(mut self, idx: usize) -> Self {
        self.idx = Some(idx);
        self
    }

    pub fn curr(&self) -> Option<&Directive> {
        match self.idx {
            Some(idx) => self.record.directives.get(idx),
            None => None,
        }
    }

    pub fn continue_directives(&self) -> impl Iterator<Item = (usize, &Directive)> {
        let start = match self.idx {
            Some(idx) => idx + 1,
            None => 0,
        };
        self.record.directives.iter().enumerate().skip(start)
    }
}

impl std::fmt::Display for Frame {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} \"{}\" {:?}", self.level, self.record.txt(), self.idx)
    }
}

pub enum NextAction {
    Continue,
    Include(String),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::LookupError;
    use async_trait::async_trait;

    struct ResolverStub {}

    #[async_trait]
    impl DNSResolve for ResolverStub {
        async fn find_spf_record(&self, domain: &str) -> Result<String, LookupError> {
            Err(LookupError::Other("not implemented".to_string()))
        }

        async fn exists(&self, domain: &str) -> Result<bool, LookupError> {
            Ok(true)
        }
    }

    #[test]
    fn test_include() {
        let resolver = Arc::new(ResolverStub {});
        let mut state = State::new(resolver.clone());
        state.include(
            &Frame {
                level: 0,
                record: Default::default(),
                idx: Some(2),
            },
            Default::default(),
        );
        assert_eq!(
            state.pop(),
            Some(Frame {
                level: 1,
                record: Default::default(),
                idx: Some(0)
            })
        );
        assert_eq!(
            state.pop(),
            Some(Frame {
                level: 0,
                record: Default::default(),
                idx: Some(2)
            })
        );
    }
}
