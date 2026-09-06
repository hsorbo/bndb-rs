//! The comments a database holds, and the escaping that hides them.

use anyhow::Result;
use serde_json::Value as Json;

use crate::{parse_json, Bndb};

#[derive(Debug, Clone)]
pub struct Comment {
    pub addr: u64,
    pub function: Option<u64>,
    pub kind: Kind,
    pub text: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    View,
    Function,
    Instruction,
}

impl Kind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Kind::View => "view",
            Kind::Function => "function",
            Kind::Instruction => "instruction",
        }
    }
}

pub fn unescape(s: &str) -> String {
    let raw = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if raw[i] != b'\\' || i + 1 >= raw.len() {
            out.push(raw[i]);
            i += 1;
            continue;
        }
        let (byte, width) = match raw[i + 1] {
            b'n' => (b'\n', 2),
            b'r' => (b'\r', 2),
            b't' => (b'\t', 2),
            b'0' => (0, 2),
            c @ (b'\'' | b'"' | b'\\') => (c, 2),
            b'x' => match hex2(raw.get(i + 2..i + 4)) {
                Some(b) => (b, 4),
                None => (b'\\', 1),
            },
            _ => (b'\\', 1),
        };
        out.push(byte);
        i += width;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex2(bytes: Option<&[u8]>) -> Option<u8> {
    let b = bytes?;
    let digit = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    Some(digit(b[0])? << 4 | digit(b[1])?)
}

impl Bndb {
    pub fn comments(&self, snapshot: i64, view: &str) -> Result<Vec<Comment>> {
        let base = self.image_base(snapshot, view)?;
        let mut out = Vec::new();

        let listed: Option<Vec<Json>> = self.json_field(snapshot, &format!("{view}/comments"))?;
        for c in listed.unwrap_or_default() {
            let (Some(addr), Some(text)) =
                (c.get("addr").and_then(Json::as_u64), c.get("text").and_then(Json::as_str))
            else {
                continue;
            };
            out.push(Comment {
                addr: addr + base,
                function: None,
                kind: Kind::View,
                text: unescape(text),
            });
        }

        let prefix = format!("{view}/func_");
        for (name, raw) in self.fields(snapshot, &prefix)? {
            let Some(rest) = name.strip_prefix(&prefix).and_then(|r| r.strip_suffix("/data"))
            else {
                continue;
            };
            let Some((_platform, addr)) = rest.rsplit_once('_') else { continue };
            let Ok(addr) = u64::from_str_radix(addr, 16) else { continue };
            let entry = addr + base;
            let data: Json = parse_json(&raw)?;

            if let Some(text) = data.get("comment").and_then(Json::as_str) {
                if !text.is_empty() {
                    out.push(Comment {
                        addr: entry,
                        function: Some(entry),
                        kind: Kind::Function,
                        text: unescape(text),
                    });
                }
            }
            for c in data.get("comments").and_then(Json::as_array).into_iter().flatten() {
                let (Some(at), Some(text)) =
                    (c.get("addr").and_then(Json::as_u64), c.get("text").and_then(Json::as_str))
                else {
                    continue;
                };
                out.push(Comment {
                    addr: at + base,
                    function: Some(entry),
                    kind: Kind::Instruction,
                    text: unescape(text),
                });
            }
        }

        out.sort_by_key(|c| (c.addr, c.kind as u8));
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::unescape;

    #[test]
    fn c_escapes() {
        assert_eq!(unescape(r"one\ntwo"), "one\ntwo");
        assert_eq!(unescape(r#"ID\'d and \"quoted\""#), "ID'd and \"quoted\"");
        assert_eq!(unescape(r"a\\b"), r"a\b");
    }

    #[test]
    fn hex_escapes_are_utf8_bytes() {
        assert_eq!(unescape(r"BinDiff\xe2\x86\x92v72"), "BinDiff→v72");
    }

    #[test]
    fn unknown_escape_survives() {
        assert_eq!(unescape(r"C:\dir"), r"C:\dir");
        assert_eq!(unescape(r"trailing\x4"), r"trailing\x4");
    }
}
