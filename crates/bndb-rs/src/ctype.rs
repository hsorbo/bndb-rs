//! Rendering a stored type tree back into the C-ish string Binary Ninja shows.

use serde_json::Value;
use std::collections::HashMap;

use crate::Type;

pub struct TypePrinter {
    by_id: HashMap<String, Value>,
}

impl TypePrinter {
    pub fn new(types: &[Type]) -> Self {
        let mut by_id = HashMap::new();
        for t in types {
            by_id.entry(t.id.clone()).or_insert_with(|| t.definition.clone());
        }
        Self { by_id }
    }

    pub fn render(&self, t: &Value) -> String {
        self.decl(t, "")
    }

    pub fn decl(&self, t: &Value, name: &str) -> String {
        let (before, after) = self.parts(t);
        if name.is_empty() {
            format!("{before}{after}")
        } else {
            format!("{before} {name}{after}")
        }
    }

    pub fn decl_split(&self, t: &Value, middle: &str) -> String {
        let (before, after) = self.parts(t);
        format!("{before}{middle}{after}")
    }

    pub fn references_named_type(&self, t: &Value) -> bool {
        match kind(t) {
            "name" => true,
            "ptr" => t.get("ref").is_some_and(|r| self.references_named_type(r)),
            "array" => t.get("element").is_some_and(|e| self.references_named_type(e)),
            "func" => {
                t.get("result").is_some_and(|r| self.references_named_type(r))
                    || t.get("params").and_then(Value::as_array).is_some_and(|ps| {
                        ps.iter()
                            .any(|p| p.get("type").is_some_and(|ty| self.references_named_type(ty)))
                    })
            }
            "struct" | "enum" => t.get("registered_name").is_some(),
            _ => false,
        }
    }

    pub fn width(&self, t: &Value) -> u64 {
        match kind(t) {
            "array" => {
                let count = t.get("count").and_then(Value::as_u64).unwrap_or(0);
                match t.get("element") {
                    Some(e) => count * self.width(e),
                    None => 0,
                }
            }
            "bool" => 1,
            "void" => 0,
            "struct" => t
                .get("struct")
                .and_then(|s| s.get("width"))
                .and_then(Value::as_u64)
                .unwrap_or(0),
            "name" => match t.get("width").and_then(Value::as_u64) {
                Some(w) if w != 0 => w,
                _ => match self.resolve(t) {
                    Some(def) => self.width(def),
                    None => 0,
                },
            },
            _ => t.get("width").and_then(Value::as_u64).unwrap_or(0),
        }
    }

    fn resolve(&self, t: &Value) -> Option<&Value> {
        let id = t.get("name")?.get("id")?.as_str()?;
        self.by_id.get(id)
    }

    fn parts(&self, t: &Value) -> (String, String) {
        let q = quals(t);
        match kind(t) {
            "void" => (format!("void{q}"), String::new()),
            "bool" => (format!("bool{q}"), String::new()),
            "int" => {
                let width = t.get("width").and_then(Value::as_u64).unwrap_or(4);
                let signed = t.get("sign").and_then(Value::as_bool).unwrap_or(true);
                (format!("{}{q}", int_name(width, signed)), String::new())
            }
            "float" => {
                let width = t.get("width").and_then(Value::as_u64).unwrap_or(4);
                (format!("{}{q}", float_name(width)), String::new())
            }
            "wchar" | "wide_char" => {
                let width = t.get("width").and_then(Value::as_u64).unwrap_or(2);
                (format!("wchar{}{q}", width * 8), String::new())
            }
            "ptr" => {
                let (before, after) = match t.get("ref") {
                    Some(r) => self.parts(r),
                    None => ("void".into(), String::new()),
                };
                if after.starts_with('(') || after.starts_with('[') {
                    (format!("{before} (*{}", q.trim_start()), format!("){after}"))
                } else {
                    (format!("{before}*{q}"), after)
                }
            }
            "array" => {
                let count = t.get("count").and_then(Value::as_u64).unwrap_or(0);
                let (before, after) = match t.get("element") {
                    Some(e) => self.parts(e),
                    None => ("void".into(), String::new()),
                };
                (before, format!("[{count:#x}]{after}"))
            }
            "name" => {
                let n = t.get("name");
                let keyword = n.and_then(|n| n.get("type")).and_then(Value::as_str).unwrap_or("");
                (format!("{}{}{q}", type_keyword(keyword), qualified(n)), String::new())
            }
            k @ ("struct" | "enum") => {
                if let Some(rn) = t.get("registered_name") {
                    let keyword =
                        rn.get("type").and_then(Value::as_str).unwrap_or(k);
                    return (
                        format!("{}{}{q}", type_keyword(keyword), qualified(Some(rn))),
                        String::new(),
                    );
                }
                if k == "enum" {
                    (format!("enum{q}"), format!(" {}", self.enum_body(t.get("enum"))))
                } else {
                    let s = t.get("struct");
                    let keyword = match s.and_then(|s| s.get("type")).and_then(Value::as_u64) {
                        Some(2) => "union",
                        Some(3) => "class",
                        _ => "struct",
                    };
                    (format!("{keyword}{q}"), format!(" {}", self.struct_body(s)))
                }
            }
            "func" => {
                let (before, after) = match t.get("result") {
                    Some(r) => self.parts(r),
                    None => ("void".into(), String::new()),
                };
                (before, format!("({}){after}", self.func_params(t)))
            }
            other => (format!("{other}{q}"), String::new()),
        }
    }

    fn func_params(&self, t: &Value) -> String {
        let mut out: Vec<String> = Vec::new();
        if let Some(params) = t.get("params").and_then(Value::as_array) {
            for p in params {
                let name = p.get("name").and_then(Value::as_str).unwrap_or("");
                match p.get("type") {
                    Some(ty) => out.push(self.decl(ty, name)),
                    None => out.push(name.to_string()),
                }
            }
        }
        if t.get("vararg").and_then(Value::as_bool).unwrap_or(false) {
            out.push("...".into());
        }
        out.join(", ")
    }

    fn struct_body(&self, s: Option<&Value>) -> String {
        let Some(members) = s.and_then(|s| s.get("members")).and_then(Value::as_array) else {
            return "{ }".into();
        };
        if members.is_empty() {
            return "{ }".into();
        }
        let mut body = String::from("{ ");
        let mut offset = 0u64;
        for m in members {
            let at = m.get("offset").and_then(Value::as_u64).unwrap_or(0);
            if at > offset {
                body.push_str(&format!("__padding char _{offset:x}[{:#x}];", at - offset));
                offset = at;
            }
            let Some(ty) = m.get("type") else { continue };
            let name = m.get("name").and_then(Value::as_str).unwrap_or("");
            body.push_str(&self.decl(ty, name));
            match m.get("bitWidth").and_then(Value::as_u64) {
                Some(bits) if bits != 0 => body.push_str(&format!(" : {bits:#x}")),
                _ => {}
            }
            body.push_str("; ");
            offset = at + self.width(ty);
        }
        body.push('}');
        body
    }

    fn enum_body(&self, e: Option<&Value>) -> String {
        let Some(members) = e.and_then(|e| e.get("members")).and_then(Value::as_array) else {
            return "{ }".into();
        };
        let items: Vec<String> = members
            .iter()
            .map(|m| {
                let name = m.get("name").and_then(Value::as_str).unwrap_or("");
                let value = m.get("value").and_then(Value::as_u64).unwrap_or(0);
                format!("{name} = {value:#x}")
            })
            .collect();
        format!("{{ {} }}", items.join(", "))
    }
}

fn kind(t: &Value) -> &str {
    t.get("type").and_then(Value::as_str).unwrap_or("?")
}

fn quals(t: &Value) -> String {
    let mut s = String::new();
    if t.get("const").and_then(Value::as_bool).unwrap_or(false) {
        s.push_str(" const");
    }
    if t.get("volatile").and_then(Value::as_bool).unwrap_or(false) {
        s.push_str(" volatile");
    }
    s
}

fn type_keyword(kind: &str) -> &'static str {
    match kind {
        "struct" => "struct ",
        "union" => "union ",
        "enum" => "enum ",
        "class" => "class ",
        _ => "",
    }
}

fn qualified(n: Option<&Value>) -> String {
    n.and_then(|n| n.get("name"))
        .and_then(Value::as_array)
        .map(|parts| {
            parts
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join("::")
        })
        .unwrap_or_default()
}

fn int_name(width: u64, signed: bool) -> String {
    match (width, signed) {
        (1, true) => "char".into(),
        (w, true) => format!("int{}_t", w * 8),
        (w, false) => format!("uint{}_t", w * 8),
    }
}

fn float_name(width: u64) -> String {
    match width {
        2 => "float16".into(),
        4 => "float".into(),
        8 => "double".into(),
        10 => "long double".into(),
        w => format!("float{}", w * 8),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn printer() -> TypePrinter {
        TypePrinter::new(&[])
    }

    fn int(width: u64, signed: bool) -> Value {
        json!({"type": "int", "width": width, "sign": signed})
    }

    #[test]
    fn integers_follow_binary_ninjas_names() {
        let p = printer();
        assert_eq!(p.render(&int(1, true)), "char");
        assert_eq!(p.render(&int(1, false)), "uint8_t");
        assert_eq!(p.render(&int(4, true)), "int32_t");
        assert_eq!(p.render(&int(16, true)), "int128_t");
    }

    #[test]
    fn qualifiers_trail_the_base_type() {
        let p = printer();
        let t = json!({"type": "int", "width": 4, "sign": true, "volatile": true});
        assert_eq!(p.render(&t), "int32_t volatile");
    }

    #[test]
    fn array_of_const_pointers() {
        let p = printer();
        let t = json!({
            "type": "array", "count": 12,
            "element": {"type": "ptr", "width": 4,
                        "ref": {"type": "int", "width": 2, "sign": false, "const": true}},
        });
        assert_eq!(p.render(&t), "uint16_t const*[0xc]");
    }

    #[test]
    fn pointer_to_function_binds_tighter_than_the_parameter_list() {
        let p = printer();
        let f = json!({
            "type": "func", "result": int(4, true),
            "params": [{"name": "", "type": {"type": "ptr", "width": 4,
                                             "ref": {"type": "void"}}}],
        });
        let t = json!({"type": "ptr", "width": 4, "ref": f});
        assert_eq!(p.render(&t), "int32_t (*)(void*)");
        assert_eq!(p.decl(&t, "cmp"), "int32_t (* cmp)(void*)");
    }

    #[test]
    fn array_of_function_pointers() {
        let p = printer();
        let f = json!({"type": "func", "result": {"type": "void"}, "params": []});
        let t = json!({
            "type": "array", "count": 0x43,
            "element": {"type": "ptr", "width": 4, "ref": f},
        });
        assert_eq!(p.render(&t), "void (*[0x43])()");
    }

    #[test]
    fn registered_name_wins_over_an_inline_body() {
        let p = printer();
        let t = json!({
            "type": "enum",
            "registered_name": {"type": "enum", "id": "x", "name": ["_battery_type_t"]},
            "enum": {"members": [{"name": "S_AUTO", "value": 0}]},
        });
        assert_eq!(p.render(&t), "enum _battery_type_t");
    }

    #[test]
    fn anonymous_struct_prints_its_body_after_the_name() {
        let p = printer();
        let t = json!({
            "type": "struct",
            "struct": {"width": 4, "members": [
                {"name": "PG", "type": int(1, false), "offset": 0, "bitWidth": 1},
                {"name": "RMVF", "type": int(1, false), "offset": 2, "bitWidth": 1},
            ]},
        });
        assert_eq!(
            p.render(&t),
            "struct { uint8_t PG : 0x1; __padding char _1[0x1];uint8_t RMVF : 0x1; }"
        );
    }

    #[test]
    fn width_resolves_through_the_registry() {
        let types = vec![Type {
            id: "abc".into(),
            name: vec!["_Cfg".into()],
            definition: json!({"type": "struct", "struct": {"width": 28, "members": []}}),
            auto: false,
        }];
        let p = TypePrinter::new(&types);
        let t = json!({"type": "name", "name": {"type": "struct", "id": "abc", "name": ["_Cfg"]}});
        assert_eq!(p.render(&t), "struct _Cfg");
        assert_eq!(p.width(&t), 28);
    }

    #[test]
    fn array_width_multiplies_out() {
        let p = printer();
        let t = json!({"type": "array", "count": 3, "element": {"type": "float", "width": 8}});
        assert_eq!(p.render(&t), "double[0x3]");
        assert_eq!(p.width(&t), 24);
    }
}
