//! A JSON value that keeps its keys in the order they were inserted.

use serde_json::Value;

#[derive(Debug, Clone, PartialEq)]
pub enum J {
    Null,
    Bool(bool),
    Num(serde_json::Number),
    Str(String),
    Arr(Vec<J>),
    Obj(Vec<(String, J)>),
}

impl J {
    pub fn obj() -> Self {
        J::Obj(Vec::new())
    }

    pub fn with(mut self, key: &str, value: impl Into<J>) -> Self {
        self.push(key, value);
        self
    }

    pub fn push(&mut self, key: &str, value: impl Into<J>) {
        match self {
            J::Obj(entries) => entries.push((key.to_string(), value.into())),
            _ => panic!("push on a non-object"),
        }
    }

    pub fn get(&self, key: &str) -> Option<&J> {
        match self {
            J::Obj(entries) => entries.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn line(&self) -> String {
        let mut out = String::new();
        self.write(&mut out);
        out
    }

    fn write(&self, out: &mut String) {
        match self {
            J::Null => out.push_str("null"),
            J::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            J::Num(n) => out.push_str(&n.to_string()),
            J::Str(s) => out.push_str(&serde_json::to_string(s).expect("a string serialises")),
            J::Arr(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.write(out);
                }
                out.push(']');
            }
            J::Obj(entries) => {
                out.push('{');
                for (i, (k, v)) in entries.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push_str(&serde_json::to_string(k).expect("a string serialises"));
                    out.push(':');
                    v.write(out);
                }
                out.push('}');
            }
        }
    }

    pub fn verbatim(v: &Value) -> J {
        match v {
            Value::Null => J::Null,
            Value::Bool(b) => J::Bool(*b),
            Value::Number(n) => J::Num(n.clone()),
            Value::String(s) => J::Str(s.clone()),
            Value::Array(a) => J::Arr(a.iter().map(J::verbatim).collect()),
            Value::Object(o) => {
                J::Obj(o.iter().map(|(k, v)| (k.clone(), J::verbatim(v))).collect())
            }
        }
    }
}

impl From<&str> for J {
    fn from(s: &str) -> Self {
        J::Str(s.to_string())
    }
}
impl From<String> for J {
    fn from(s: String) -> Self {
        J::Str(s)
    }
}
impl From<&String> for J {
    fn from(s: &String) -> Self {
        J::Str(s.clone())
    }
}
impl From<bool> for J {
    fn from(b: bool) -> Self {
        J::Bool(b)
    }
}
impl From<u64> for J {
    fn from(n: u64) -> Self {
        J::Num(n.into())
    }
}
impl From<i64> for J {
    fn from(n: i64) -> Self {
        J::Num(n.into())
    }
}
impl From<Vec<J>> for J {
    fn from(v: Vec<J>) -> Self {
        J::Arr(v)
    }
}

pub fn lines_file(records: &[J]) -> String {
    if records.is_empty() {
        return "[]\n".into();
    }
    let mut out = String::from("[\n");
    for (i, r) in records.iter().enumerate() {
        out.push_str(&r.line());
        out.push_str(if i + 1 < records.len() { ",\n" } else { "\n" });
    }
    out.push_str("]\n");
    out
}

pub fn object_file(entries: &[(String, J)]) -> String {
    let mut out = String::from("{\n");
    for (i, (k, v)) in entries.iter().enumerate() {
        out.push_str(&format!("  {}: ", serde_json::to_string(k).expect("a key serialises")));
        match v {
            J::Arr(items) if !items.is_empty() => {
                out.push_str("[\n");
                for (n, item) in items.iter().enumerate() {
                    out.push_str("    ");
                    out.push_str(&item.line());
                    out.push_str(if n + 1 < items.len() { ",\n" } else { "\n" });
                }
                out.push_str("  ]");
            }
            other => out.push_str(&other.line()),
        }
        out.push_str(if i + 1 < entries.len() { ",\n" } else { "\n" });
    }
    out.push_str("}\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_stay_in_insertion_order() {
        let r = J::obj().with("addr", "0x10").with("name", "b").with("a", 1u64);
        assert_eq!(r.line(), r#"{"addr":"0x10","name":"b","a":1}"#);
    }

    #[test]
    fn one_record_per_line() {
        let f = lines_file(&[J::obj().with("a", 1u64), J::obj().with("a", 2u64)]);
        assert_eq!(f, "[\n{\"a\":1},\n{\"a\":2}\n]\n");
        assert_eq!(lines_file(&[]), "[]\n");
        let parsed: Value = serde_json::from_str(&f).unwrap();
        assert_eq!(parsed.as_array().unwrap().len(), 2);
    }

    #[test]
    fn object_file_is_valid_json() {
        let f = object_file(&[
            ("format".into(), J::from(1u64)),
            ("list".into(), J::Arr(vec![J::from("x"), J::from("y")])),
            ("empty".into(), J::Arr(vec![])),
        ]);
        let parsed: Value = serde_json::from_str(&f).unwrap();
        assert_eq!(parsed["list"][1], "y");
        assert!(f.contains("\n    \"x\",\n"));
    }

    #[test]
    fn strings_are_escaped() {
        assert_eq!(J::from("a\"b\nc").line(), r#""a\"b\nc""#);
    }
}
