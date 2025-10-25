use crate::commands::DNSResolve;
use crate::models::Directive;
use crate::parsing::{SpfRecord, parse_spf_record};
use std::collections::VecDeque;
use std::sync::Arc;

pub struct State {
    debug: bool,
    pub ref_count: i32,
    stack: VecDeque<Frame>,
    resolver: Arc<dyn DNSResolve>,
}

impl State {
    pub fn new(resolver: Arc<dyn DNSResolve>) -> State {
        State {
            stack: VecDeque::new(),
            ref_count: 0,
            resolver,
            debug: false,
        }
    }

    pub fn debug(mut self) -> State {
        self.debug = true;
        self
    }

    pub fn init(&mut self, record: SpfRecord) {
        let frame = Frame {
            level: 0,
            record,
            idx: 0,
        };
        self.stack.push_back(frame.clone());
        if self.debug {
            println!("push: {frame}");
            self.print_stack();
        }
    }

    pub fn include(&mut self, curr: &Frame, record: SpfRecord) {
        self.stack.push_back(curr.clone());
        self.stack.push_back(Frame {
            level: curr.level + 1,
            record,
            idx: 0,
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
    pub idx: usize,
}

impl Frame {
    pub fn with_index(self, idx: usize) -> Frame {
        Frame { idx, ..self }
    }

    pub fn directives(&self) -> impl Iterator<Item = (usize, &Directive)> {
        self.record.directives.iter().enumerate().skip(self.idx)
    }
}

impl std::fmt::Display for Frame {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} \"{}\" {}", self.level, self.record.txt(), self.idx)
    }
}

pub enum NextAction {
    Continue,
    Include(String),
}
