use crate::parsing::SpfRecord;
use std::collections::VecDeque;

pub struct State {
    debug: bool,
    pub ref_count: i32,
    stack: VecDeque<Frame>,
}

impl State {
    pub fn new() -> State {
        State {
            stack: VecDeque::new(),
            ref_count: 0,
            debug: false,
        }
    }

    pub fn debug(mut self) -> State {
        self.debug = true;
        self
    }

    pub fn push(&mut self, level: i32, record: SpfRecord, idx: usize) {
        let frame = Frame { level, record, idx };
        self.stack.push_back(frame.clone());
        if self.debug {
            println!("push: {frame}");
            self.print_stack();
        }
    }

    pub fn save(&mut self, frame: Frame, idx: usize) {
        let frame = Frame { idx, ..frame };
        self.stack.push_back(frame.clone());
        if self.debug {
            println!("push: {frame}");
            self.print_stack();
        }
    }

    pub fn pop(&mut self) -> Option<Frame> {
        let frame = self.stack.pop_back();
        if self.debug {
            println!("pop: {:?}", frame.clone().and_then(|f| Some(f.to_string())));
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
}

#[derive(Debug, PartialEq, Clone)]
pub struct Frame {
    pub level: i32,
    pub record: SpfRecord,
    pub idx: usize,
}

impl std::fmt::Display for Frame {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} \"{}\" {}", self.level, self.record.txt(), self.idx)
    }
}
