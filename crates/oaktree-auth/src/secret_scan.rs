use crate::AuthEngine;
use crate::token::{CapabilityToken, TOKEN_PREFIX};
use memchr::memmem;
use std::ops::RangeInclusive;

const LONGEST: usize = 255;
const SHORTEST_KEY_LINE: usize = 32;
const KEY_START: &[u8] = b"-----BEGIN ";
const KEY_TITLE: &[u8] = b"PRIVATE KEY-----";
const LOOK_AHEAD: usize = 4096;
const REACH: usize = 64 << 10;
const LOOKED_AT_ONCE: usize = 4 << 20;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoundSecret {
    pub line: usize,
    pub kind: &'static str,
    pub live_token_id: Option<String>,
}

struct Shape {
    kind: &'static str,
    start: &'static str,
    length: RangeInclusive<usize>,
    fits: fn(u8) -> bool,
}

const fn shape(
    kind: &'static str,
    start: &'static str,
    length: RangeInclusive<usize>,
    fits: fn(u8) -> bool,
) -> Shape {
    Shape { kind, start, length, fits }
}

fn is_plain(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
}

fn is_capital(byte: u8) -> bool {
    byte.is_ascii_uppercase() || byte.is_ascii_digit()
}

fn is_joined(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')
}

const CLOUD: &str = "a cloud access key";
const PAYMENT: &str = "a payment key";
const ACCESS: &str = "an access token";

const SHAPES: [Shape; 18] = [
    shape(CLOUD, "AKIA", 20..=20, is_capital),
    shape(CLOUD, "ASIA", 20..=20, is_capital),
    shape(CLOUD, "AIza", 39..=39, is_joined),
    shape(PAYMENT, "sk_live_", 32..=LONGEST, is_joined),
    shape(PAYMENT, "rk_live_", 32..=LONGEST, is_joined),
    shape(ACCESS, "ghp_", 40..=LONGEST, is_joined),
    shape(ACCESS, "gho_", 40..=LONGEST, is_joined),
    shape(ACCESS, "ghu_", 40..=LONGEST, is_joined),
    shape(ACCESS, "ghs_", 40..=LONGEST, is_joined),
    shape(ACCESS, "ghr_", 40..=LONGEST, is_joined),
    shape(ACCESS, "github_pat_", 40..=LONGEST, is_joined),
    shape(ACCESS, "glpat-", 26..=LONGEST, is_joined),
    shape(ACCESS, "npm_", 40..=40, is_joined),
    shape(ACCESS, "sk-ant-", 40..=LONGEST, is_joined),
    shape(ACCESS, "xoxb-", 30..=LONGEST, is_joined),
    shape(ACCESS, "xoxp-", 30..=LONGEST, is_joined),
    shape(ACCESS, "xoxa-", 30..=LONGEST, is_joined),
    shape(ACCESS, "xoxs-", 30..=LONGEST, is_joined),
];

fn starts_a_word(bytes: &[u8], at: usize) -> bool {
    at.checked_sub(1).is_none_or(|before| !is_joined(bytes[before]))
}

fn run(bytes: &[u8], fits: fn(u8) -> bool) -> &[u8] {
    let length = bytes.iter().take_while(|byte| fits(**byte)).count();
    &bytes[..length]
}

fn has_shape(rest: &[u8], shape: &Shape) -> bool {
    let word = run(rest, shape.fits);
    let is_whole = rest.get(word.len()).is_none_or(|next| !is_plain(*next));
    is_whole && shape.length.contains(&word.len()) && !word.ends_with(b"EXAMPLE")
}

fn holds_a_key(rest: &[u8]) -> bool {
    let near = &rest[..rest.len().min(LOOK_AHEAD)];
    let Some(title) = memmem::find(&near[..near.len().min(64)], KEY_TITLE) else {
        return false;
    };
    let text = String::from_utf8_lossy(&near[title + KEY_TITLE.len()..]);
    let text = text.replace("\\n", "\n").replace("\\r", "");
    let is_wrapping = |ch: char| ch.is_whitespace() || matches!(ch, '"' | '\'' | '+' | ',' | ';' | '\\');
    let mut lines = text.lines().map(|line| line.trim_matches(is_wrapping));
    lines
        .find(|line| !line.is_empty() && !line.contains(':'))
        .is_some_and(|line| run(line.as_bytes(), |b| is_plain(b) || b"+/=".contains(&b)).len() >= SHORTEST_KEY_LINE)
}

fn own_token(auth: &AuthEngine, rest: &[u8]) -> Option<Option<String>> {
    let word = run(rest, |byte| is_joined(byte) || byte == b'.');
    let word = std::str::from_utf8(word).ok()?;
    let token = CapabilityToken::decode_unverified(word.trim_end_matches('.')).ok()?;
    Some(token.verify_signature(auth.keys()).is_ok().then_some(token.claims.token_id))
}

pub struct SecretSearch<'a> {
    auth: &'a AuthEngine,
    held: Vec<u8>,
    seen_before: usize,
    lines_before: usize,
    found: Vec<FoundSecret>,
}

impl<'a> SecretSearch<'a> {
    pub fn new(auth: &'a AuthEngine) -> Self {
        Self {
            auth,
            held: Vec::new(),
            seen_before: 0,
            lines_before: 0,
            found: Vec::new(),
        }
    }

    pub fn look(&mut self, part: &[u8]) {
        self.held.extend_from_slice(part);
        if self.held.len() >= LOOKED_AT_ONCE {
            self.settle(self.held.len() - REACH);
            let used = self.held.len() - REACH - 1;
            self.lines_before += memchr::memchr_iter(b'\n', &self.held[..used]).count();
            self.held.drain(..used);
            self.seen_before = 1;
        }
    }

    pub fn finish(mut self) -> Vec<FoundSecret> {
        self.settle(self.held.len());
        self.found
    }

    fn settle(&mut self, end: usize) {
        let bytes = &self.held;
        let mut found = Vec::new();
        for at in memmem::find_iter(bytes, TOKEN_PREFIX) {
            if let Some(live) = own_token(self.auth, &bytes[at..]) {
                found.push((at, "an Oak token", live));
            }
        }
        for at in memmem::find_iter(bytes, KEY_START) {
            if holds_a_key(&bytes[at..]) {
                found.push((at, "a private key", None));
            }
        }
        for shape in &SHAPES {
            for at in memmem::find_iter(bytes, shape.start) {
                if starts_a_word(bytes, at) && has_shape(&bytes[at..], shape) {
                    found.push((at, shape.kind, None));
                }
            }
        }
        found.retain(|(at, ..)| (self.seen_before..end).contains(at));
        found.sort_by_key(|(at, ..)| *at);
        self.found.extend(found.into_iter().map(|(at, kind, live_token_id)| FoundSecret {
            line: 1 + self.lines_before + memchr::memchr_iter(b'\n', &bytes[..at]).count(),
            kind,
            live_token_id,
        }));
    }
}
