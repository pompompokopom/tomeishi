// src/engine/rx_parse.rs
//! 後戻り式の照合器のための、正規表現の読み取り。

pub(super) enum Node {
    Char(char),
    Any(bool),
    Set(Vec<Item>, bool),
    Start(bool),
    End(bool),
    Edge(bool),
    Group(Box<Node>, Option<usize>),
    Cat(Vec<Node>),
    Alt(Vec<Node>),
    Rep(Box<Node>, usize, usize, bool),
    Look(Box<Node>, bool, bool),
    Same(usize),
}

pub(super) enum Item {
    Range(char, char),
    Class(char),
}

pub(super) struct Reader {
    pub(super) s: Vec<char>,
    pub(super) i: usize,
    pub(super) groups: usize,
    pub(super) fold: bool,
    pub(super) lines: bool,
    pub(super) dot: bool,
}

pub(super) fn word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

pub(super) fn low(c: char) -> char {
    if c.is_ascii() {
        c.to_ascii_lowercase()
    } else {
        c.to_lowercase().next().unwrap_or(c)
    }
}

pub(super) fn in_class(class: char, c: char) -> bool {
    match class {
        'w' => word(c),
        'W' => !word(c),
        'd' => c.is_numeric(),
        'D' => !c.is_numeric(),
        's' => c.is_whitespace(),
        _ => !c.is_whitespace(),
    }
}

impl Reader {
    pub(super) fn peek(&self) -> Option<char> {
        self.s.get(self.i).copied()
    }

    pub(super) fn eat(&mut self, text: &str) -> bool {
        let want: Vec<char> = text.chars().collect();
        let found = self.s[self.i..].starts_with(&want);
        self.i += if found { want.len() } else { 0 };
        found
    }

    pub(super) fn alternatives(&mut self) -> Option<Node> {
        let mut options = vec![self.sequence()?];
        while self.eat("|") {
            options.push(self.sequence()?);
        }
        Some(if options.len() == 1 { options.remove(0) } else { Node::Alt(options) })
    }

    pub(super) fn sequence(&mut self) -> Option<Node> {
        let mut items = Vec::new();
        while self.peek().is_some_and(|c| c != '|' && c != ')') {
            let atom = self.atom()?;
            items.push(self.repeated(atom)?);
        }
        Some(Node::Cat(items))
    }

    pub(super) fn repeated(&mut self, atom: Node) -> Option<Node> {
        let (min, max) = match self.peek() {
            Some('*') => (0, usize::MAX),
            Some('+') => (1, usize::MAX),
            Some('?') => (0, 1),
            Some('{') => {
                let end = self.s[self.i..].iter().position(|c| *c == '}')? + self.i;
                let body: String = self.s[self.i + 1..end].iter().collect();
                self.i = end;
                let (a, b) = body.split_once(',').unwrap_or((&body, &body));
                (a.parse().ok()?, if b.is_empty() { usize::MAX } else { b.parse().ok()? })
            }
            _ => return Some(atom),
        };
        self.i += 1;
        let greedy = !self.eat("?");
        Some(Node::Rep(Box::new(atom), min, max, greedy))
    }

    pub(super) fn atom(&mut self) -> Option<Node> {
        for (mark, ahead, wanted) in [("(?=", true, true), ("(?!", true, false), ("(?<=", false, true), ("(?<!", false, false)] {
            if self.eat(mark) {
                let inner = self.closed()?;
                return Some(Node::Look(Box::new(inner), ahead, wanted));
            }
        }
        if self.eat("(?:") {
            return self.closed().map(|n| Node::Group(Box::new(n), None));
        }
        let c = self.peek()?;
        self.i += 1;
        match c {
            '(' => {
                self.groups += 1;
                let index = self.groups;
                self.closed().map(|n| Node::Group(Box::new(n), Some(index)))
            }
            '[' => self.set(),
            '.' => Some(Node::Any(self.dot)),
            '^' => Some(Node::Start(self.lines)),
            '$' => Some(Node::End(self.lines)),
            '\\' => self.escape(),
            other => Some(Node::Char(other)),
        }
    }

    pub(super) fn closed(&mut self) -> Option<Node> {
        let inner = self.alternatives()?;
        self.eat(")").then_some(inner)
    }

    pub(super) fn escape(&mut self) -> Option<Node> {
        let c = self.peek()?;
        self.i += 1;
        Some(match c {
            'w' | 'W' | 'd' | 'D' | 's' | 'S' => Node::Set(vec![Item::Class(c)], false),
            'b' | 'B' => Node::Edge(c == 'b'),
            'A' => Node::Start(false),
            'z' => Node::End(false),
            '1'..='9' => Node::Same(c as usize - '0' as usize),
            _ => Node::Char(self.literal(c)?),
        })
    }

    pub(super) fn literal(&mut self, c: char) -> Option<char> {
        Some(match c {
            'n' => '\n',
            't' => '\t',
            'r' => '\r',
            'x' => {
                let code: String = self.s.get(self.i..self.i + 2)?.iter().collect();
                self.i += 2;
                char::from_u32(u32::from_str_radix(&code, 16).ok()?)?
            }
            other => other,
        })
    }

    pub(super) fn set(&mut self) -> Option<Node> {
        let negative = self.eat("^");
        let mut items = Vec::new();
        while self.peek()? != ']' || items.is_empty() {
            let first = self.peek()?;
            self.i += 1;
            let from = if first == '\\' {
                let c = self.peek()?;
                self.i += 1;
                if "wWdDsS".contains(c) {
                    items.push(Item::Class(c));
                    continue;
                }
                self.literal(c)?
            } else {
                first
            };
            let ranged = self.peek()? == '-' && self.s.get(self.i + 1).is_some_and(|c| *c != ']');
            if !ranged {
                items.push(Item::Range(from, from));
                continue;
            }
            self.i += 1;
            let mut to = self.peek()?;
            self.i += 1;
            if to == '\\' {
                let c = self.peek()?;
                self.i += 1;
                to = self.literal(c)?;
            }
            items.push(Item::Range(from, to));
        }
        self.i += 1;
        Some(Node::Set(items, negative))
    }
}
