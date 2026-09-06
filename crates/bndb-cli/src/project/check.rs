//! Reading an export back and comparing it with this crate's own readers.

use anyhow::{Context, Result};
use bndb_rs::Bndb;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;

use super::types::builtin_width;

pub fn read(dir: &Path, name: &str) -> Result<Value> {
    let path = dir.join(name);
    if !path.exists() {
        return Ok(Value::Array(Vec::new()));
    }
    let bytes = std::fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
    bndb_rs::parse_json(&bytes).with_context(|| format!("parsing {}", path.display()))
}

fn hex(v: &Value) -> u64 {
    v.as_str()
        .and_then(|s| s.strip_prefix("0x"))
        .and_then(|s| u64::from_str_radix(s, 16).ok())
        .unwrap_or(u64::MAX)
}

fn is_builtin(s: &str) -> bool {
    s == "void" || builtin_width(s).is_some()
}

pub struct Vocab {
    by_name: HashMap<String, Vec<Value>>,
    pointer_width: Option<u64>,
}

impl Vocab {
    pub fn load(dir: &Path) -> Result<Self> {
        let mut by_name: HashMap<String, Vec<Value>> = HashMap::new();
        for file in ["types.json", "svd-types.json"] {
            for t in read(dir, file)?.as_array().into_iter().flatten() {
                let name = t.get("name").and_then(Value::as_str).unwrap_or("").to_string();
                by_name.entry(name).or_default().push(t.clone());
            }
        }
        let project = read(dir, "project.json")?;
        Ok(Self { by_name, pointer_width: project.get("pointer_width").and_then(Value::as_u64) })
    }

    pub fn lookup(&self, name: &str, id: Option<&str>) -> Option<&Value> {
        let defs = self.by_name.get(name)?;
        match id {
            Some(id) => defs.iter().find(|d| d.get("id").and_then(Value::as_str) == Some(id)),
            None => defs.first(),
        }
    }

    fn target(&self, t: &Value) -> Option<&Value> {
        match t {
            Value::String(s) => self.lookup(s, None),
            Value::Object(o) if !o.contains_key("forward") => {
                let name = o.get("name")?.as_str()?;
                self.lookup(name, o.get("id").and_then(Value::as_str))
            }
            _ => None,
        }
    }

    pub fn width(&self, t: &Value) -> u64 {
        if let Some(def) = self.target(t) {
            return self.def_width(def);
        }
        match t {
            Value::String(s) => builtin_width(s).unwrap_or(0),
            Value::Object(o) => {
                if o.contains_key("forward") {
                    return o.get("width").and_then(Value::as_u64).unwrap_or(0);
                }
                if let Some(b) = o.get("builtin").or_else(|| o.get("name")).and_then(Value::as_str) {
                    return builtin_width(b).unwrap_or(0);
                }
                if o.contains_key("ptr") {
                    return o.get("width").and_then(Value::as_u64).or(self.pointer_width).unwrap_or(0);
                }
                if let Some(e) = o.get("array") {
                    return o.get("count").and_then(Value::as_u64).unwrap_or(0) * self.width(e);
                }
                self.def_width(t)
            }
            _ => 0,
        }
    }

    pub fn def_width(&self, def: &Value) -> u64 {
        match def.get("kind").and_then(Value::as_str) {
            Some("struct" | "union" | "class") => def.get("size").and_then(Value::as_u64).unwrap_or(0),
            Some("enum") => def.get("width").and_then(Value::as_u64).unwrap_or(0),
            Some("typedef") => self.width(def.get("type").unwrap_or(&Value::Null)),
            _ => 0,
        }
    }

    pub fn render_all(&self, t: &Value) -> Vec<String> {
        self.parts(t).into_iter().map(|(b, a)| format!("{b}{a}")).collect()
    }

    fn decl(&self, t: &Value, name: &str) -> Vec<String> {
        self.parts(t)
            .into_iter()
            .map(|(b, a)| if name.is_empty() { format!("{b}{a}") } else { format!("{b} {name}{a}") })
            .collect()
    }

    fn named(&self, name: &str, id: Option<&str>, forward: Option<&str>) -> String {
        let keyword = match forward {
            Some(class) => class,
            None => self.lookup(name, id).and_then(|d| d.get("kind")).and_then(Value::as_str).unwrap_or(""),
        };
        match keyword {
            "struct" | "union" | "enum" | "class" => format!("{keyword} {name}"),
            _ => name.to_string(),
        }
    }

    fn parts(&self, t: &Value) -> Vec<(String, String)> {
        let mut q = String::new();
        if t.get("const").and_then(Value::as_bool).unwrap_or(false) {
            q.push_str(" const");
        }
        if t.get("volatile").and_then(Value::as_bool).unwrap_or(false) {
            q.push_str(" volatile");
        }
        let base = |name: &str, id: Option<&str>, forward: Option<&str>| -> String {
            if forward.is_none() && self.lookup(name, id).is_none() && is_builtin(name) {
                bn_builtin(name)
            } else {
                self.named(name, id, forward)
            }
        };
        let one = |b: String| vec![(b, String::new())];
        let mut out = match t {
            Value::String(s) => one(base(s, None, None)),
            Value::Object(o) => {
                if let Some(b) = o.get("builtin").and_then(Value::as_str) {
                    one(format!("{}{q}", bn_builtin(b)))
                } else if let Some(n) = o.get("name").and_then(Value::as_str) {
                    let b = base(n, o.get("id").and_then(Value::as_str), o.get("forward").and_then(Value::as_str));
                    one(format!("{b}{q}"))
                } else if let Some(r) = o.get("ptr") {
                    self.parts(r)
                        .into_iter()
                        .map(|(before, after)| {
                            if after.starts_with('(') || after.starts_with('[') {
                                (format!("{before} (*{}", q.trim_start()), format!("){after}"))
                            } else {
                                (format!("{before}*{q}"), after)
                            }
                        })
                        .collect()
                } else if let Some(e) = o.get("array") {
                    let count = o.get("count").and_then(Value::as_u64).unwrap_or(0);
                    self.parts(e).into_iter().map(|(b, a)| (b, format!("[{count:#x}]{a}"))).collect()
                } else {
                    let kind = o.get("kind").and_then(Value::as_str);
                    match (kind, o.get("registered_as").and_then(Value::as_str)) {
                        (Some(k @ ("enum" | "struct" | "union" | "class")), Some(n)) => {
                            let k = match o.get("registered_class").and_then(Value::as_str).unwrap_or(k) {
                                "class" => "struct",
                                "typedef" => "",
                                k => k,
                            };
                            one(if k.is_empty() { format!("{n}{q}") } else { format!("{k} {n}{q}") })
                        }
                        (Some("enum"), None) => vec![(format!("enum{q}"), format!(" {}", self.enum_body(t)))],
                        (Some(k @ ("struct" | "union" | "class")), None) => {
                            let k = if k == "class" { "struct" } else { k };
                            vec![(format!("{k}{q}"), format!(" {}", self.struct_body(t)))]
                        }
                        (Some("func"), _) => {
                            let params = self.params(t);
                            let mut out = Vec::new();
                            for (before, after) in self.parts(o.get("ret").unwrap_or(&Value::Null)) {
                                for p in &params {
                                    out.push((before.clone(), format!("({p}){after}")));
                                }
                            }
                            out
                        }
                        _ => one(format!("?{q}")),
                    }
                }
            }
            _ => one("?".into()),
        };
        if forward_free(t) {
            if let Some(def) = self.target(t).filter(|d| d["kind"] == "typedef") {
                let inner = def.get("type").unwrap_or(&Value::Null);
                if inner.get("kind").is_none() {
                    out.extend(self.parts(inner).into_iter().map(|(b, a)| (format!("{b}{q}"), a)));
                }
            }
        }
        out.dedup();
        out.truncate(LIMIT);
        out
    }

    fn params(&self, f: &Value) -> Vec<String> {
        let mut lists = vec![String::new()];
        let params: Vec<&Value> = f.get("params").and_then(Value::as_array).into_iter().flatten().collect();
        let vararg = f.get("vararg").and_then(Value::as_bool).unwrap_or(false);
        for (i, p) in params.iter().enumerate() {
            let decls = self.decl(p.get("type").unwrap_or(&Value::Null), p.get("name").and_then(Value::as_str).unwrap_or(""));
            let sep = if i == 0 { "" } else { ", " };
            lists = lists
                .iter()
                .flat_map(|l| decls.iter().map(move |d| format!("{l}{sep}{d}")))
                .take(LIMIT)
                .collect();
        }
        if vararg {
            let sep = if params.is_empty() { "" } else { ", " };
            lists.iter_mut().for_each(|l| l.push_str(&format!("{sep}...")));
        }
        lists
    }

    fn struct_body(&self, t: &Value) -> String {
        let members = t.get("members").and_then(Value::as_array).cloned().unwrap_or_default();
        if members.is_empty() {
            return "{ }".into();
        }
        let mut body = String::from("{ ");
        let mut offset = 0u64;
        for m in &members {
            let at = m.get("off").and_then(Value::as_u64).unwrap_or(0);
            if at > offset {
                body.push_str(&format!("__padding char _{offset:x}[{:#x}];", at - offset));
            }
            let ty = m.get("type").unwrap_or(&Value::Null);
            body.push_str(&self.decl(ty, m.get("name").and_then(Value::as_str).unwrap_or(""))[0]);
            if let Some(bits) = m.get("bit_width").and_then(Value::as_u64) {
                body.push_str(&format!(" : {bits:#x}"));
            }
            body.push_str("; ");
            offset = at + self.width(ty);
        }
        body.push('}');
        body
    }

    fn enum_body(&self, t: &Value) -> String {
        let items: Vec<String> = t
            .get("members")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .map(|m| {
                format!(
                    "{} = {:#x}",
                    m.get("name").and_then(Value::as_str).unwrap_or(""),
                    m.get("value").and_then(Value::as_u64).unwrap_or(0)
                )
            })
            .collect();
        format!("{{ {} }}", items.join(", "))
    }
}

fn forward_free(t: &Value) -> bool {
    t.get("forward").is_none()
}

fn bn_builtin(s: &str) -> String {
    match s {
        "int8_t" => "char".into(),
        "float80" => "long double".into(),
        other => other.to_string(),
    }
}

const LIMIT: usize = 256;

fn render_proto(v: &Vocab, p: &Value) -> Vec<String> {
    let mut suffix = String::new();
    if p.get("noreturn").and_then(Value::as_bool).unwrap_or(false) {
        suffix.push_str(" __noreturn");
    }
    if p.get("pure").and_then(Value::as_bool).unwrap_or(false) {
        suffix.push_str(" __pure");
    }
    let params = v.params(p);
    let mut out = Vec::new();
    for (before, after) in v.parts(p.get("ret").unwrap_or(&Value::Null)) {
        for ps in &params {
            out.push(format!("{before}({ps}){after}{suffix}"));
        }
    }
    out.truncate(LIMIT);
    out
}

fn strip_locations(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(i) = rest.find(" @ ") {
        out.push_str(&rest[..i]);
        let tail = &rest[i + 3..];
        let end = tail.find([',', ')']).unwrap_or(tail.len());
        rest = &tail[end..];
    }
    out.push_str(rest);
    out
}

pub struct Tally {
    pub what: &'static str,
    pub agree: usize,
    pub differ: Vec<String>,
}

impl Tally {
    fn new(what: &'static str) -> Self {
        Self { what, agree: 0, differ: Vec::new() }
    }

    fn lines(&self) -> Vec<String> {
        let mut out = vec![format!(
            "check {:<40} {:>6} agree {:>5} differ",
            self.what,
            self.agree,
            self.differ.len()
        )];
        out.extend(self.differ.iter().take(5).map(|d| format!("    {d}")));
        out
    }

    fn compare<K: Ord + std::fmt::Debug, V: PartialEq + std::fmt::Debug>(
        &mut self,
        library: &BTreeMap<K, V>,
        exported: &BTreeMap<K, V>,
    ) {
        self.compare_by(library, exported, |a, b| a == b)
    }

    fn compare_by<K: Ord + std::fmt::Debug, V: std::fmt::Debug, W: std::fmt::Debug>(
        &mut self,
        library: &BTreeMap<K, V>,
        exported: &BTreeMap<K, W>,
        agrees: impl Fn(&V, &W) -> bool,
    ) {
        for (k, v) in library {
            match exported.get(k) {
                Some(e) if agrees(v, e) => self.agree += 1,
                Some(e) => self.differ.push(format!("{k:?}: library {v:?}, export {e:?}")),
                None => self.differ.push(format!("{k:?}: library {v:?}, missing from the export")),
            }
        }
        for (k, e) in exported {
            if !library.contains_key(k) {
                self.differ.push(format!("{k:?}: export {e:?}, not in the library's reading"));
            }
        }
    }
}

pub fn check(db: &Bndb, snapshot: i64, view: &str, dir: &Path) -> Result<(Vec<String>, usize)> {
    let vocab = Vocab::load(dir)?;
    let symbols = read(dir, "symbols.json")?.as_array().cloned().unwrap_or_default();
    let mut tallies = Vec::new();

    let mut lib: BTreeMap<(u64, String, String), usize> = BTreeMap::new();
    for s in db.symbols(snapshot, view)?.into_iter().filter(|s| !s.auto) {
        *lib.entry((s.addr, s.kind.clone(), s.full.clone())).or_default() += 1;
    }
    let mut exp: BTreeMap<(u64, String, String), usize> = BTreeMap::new();
    for r in &symbols {
        let Some(name) = r.get("name").and_then(Value::as_str) else { continue };
        let kind = match (r.get("symbol").and_then(Value::as_str), r["kind"].as_str()) {
            (Some(k), _) => k.to_string(),
            (None, Some("function")) => "func".to_string(),
            (None, Some(k)) => k.to_string(),
            _ => String::new(),
        };
        *exp.entry((hex(&r["addr"]), kind, name.to_string())).or_default() += 1;
    }
    let mut t = Tally::new("user symbols");
    t.compare(&lib, &exp);
    tallies.push(t);

    let mut lib: BTreeMap<(u64, String, u64, String), usize> = BTreeMap::new();
    for c in db.comments(snapshot, view)? {
        let owner = match c.kind {
            bndb_rs::comments::Kind::Instruction => c.function.unwrap_or(0),
            _ => 0,
        };
        *lib.entry((c.addr, c.kind.as_str().to_string(), owner, c.text)).or_default() += 1;
    }
    let mut exp: BTreeMap<(u64, String, u64, String), usize> = BTreeMap::new();
    for c in read(dir, "comments.json")?.as_array().into_iter().flatten() {
        let key = (
            hex(&c["addr"]),
            c["kind"].as_str().unwrap_or("").to_string(),
            c.get("function").map(hex).unwrap_or(0),
            c["text"].as_str().unwrap_or("").to_string(),
        );
        *exp.entry(key).or_default() += 1;
    }
    let mut t = Tally::new("comments (view, function, instruction)");
    t.compare(&lib, &exp);
    tallies.push(t);

    let lib_types = db.types(snapshot, view)?;
    let printer = db.type_printer(snapshot, view)?;
    let lib: BTreeMap<String, u64> = lib_types
        .iter()
        .filter(|t| !t.auto)
        .map(|t| (t.name(), t.width().unwrap_or_else(|| printer.width(&t.definition))))
        .collect();
    let mut exp: BTreeMap<String, u64> = BTreeMap::new();
    let mut auto_written = 0;
    for file in ["types.json", "svd-types.json"] {
        for d in read(dir, file)?.as_array().into_iter().flatten() {
            if d.get("auto").and_then(Value::as_bool).unwrap_or(false) {
                auto_written += 1;
                continue;
            }
            exp.insert(d["name"].as_str().unwrap_or("").to_string(), vocab.def_width(d));
        }
    }
    let mut t = Tally::new("user types (name, size)");
    t.compare(&lib, &exp);
    tallies.push(t);

    let live = db.data_var_map(snapshot, view)?;
    let lib: BTreeMap<u64, (u64, String)> = live
        .all()
        .iter()
        .filter(|v| !v.auto)
        .map(|v| (v.addr, (v.width, printer.render(&v.ty))))
        .collect();
    let exp: BTreeMap<u64, (u64, Vec<String>)> = symbols
        .iter()
        .filter(|r| r["kind"] == "data")
        .filter_map(|r| {
            let ty = r.get("type")?;
            Some((hex(&r["addr"]), (vocab.width(ty), vocab.render_all(ty))))
        })
        .collect();
    let mut t = Tally::new("live user data variables (width, type)");
    t.compare_by(&lib, &exp, |(w, s), (ew, es)| w == ew && es.contains(s));
    tallies.push(t);

    let user_names: HashMap<u64, String> = bndb_rs::resolve_names(
        db.symbols(snapshot, view)?.into_iter().filter(|s| !s.auto && s.kind != "data"),
    );
    let default_platform = read(dir, "project.json")?
        .get("platform")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let platform_of = |r: &Value| -> String {
        r.get("platform").and_then(Value::as_str).unwrap_or(&default_platform).to_string()
    };
    let lib: BTreeMap<(u64, String), ()> =
        db.functions(snapshot, view)?.iter().map(|f| ((f.addr, f.platform.clone()), ())).collect();
    let exp: BTreeMap<(u64, String), ()> = symbols
        .iter()
        .filter(|r| r["kind"] == "function")
        .map(|r| ((hex(&r["addr"]), platform_of(r)), ()))
        .collect();
    let mut t = Tally::new("functions (address, platform)");
    t.compare(&lib, &exp);
    tallies.push(t);
    let lib: BTreeMap<u64, Option<String>> =
        db.functions(snapshot, view)?.iter().map(|f| (f.addr, user_names.get(&f.addr).cloned())).collect();
    let mut exp: BTreeMap<u64, Option<String>> = BTreeMap::new();
    for r in symbols.iter().filter(|r| r["kind"] == "function") {
        let name = r.get("name").and_then(Value::as_str).map(str::to_string);
        let e = exp.entry(hex(&r["addr"])).or_default();
        if e.is_none() {
            *e = name;
        }
    }
    let mut t = Tally::new("function names (address, user name)");
    t.compare(&lib, &exp);
    tallies.push(t);

    let base = db.image_base(snapshot, view)?;
    let regs = db.registers(snapshot, view)?;
    let prefix = format!("{view}/func_");
    let mut lib: BTreeMap<(u64, String), (String, bool)> = BTreeMap::new();
    for (name, raw) in db.fields(snapshot, &prefix)? {
        let Some(rest) = name.strip_prefix(&prefix).and_then(|r| r.strip_suffix("/analysis")) else { continue };
        let Some((platform, a)) = rest.rsplit_once('_') else { continue };
        let Ok(a) = u64::from_str_radix(a, 16) else { continue };
        let analysis: Value = bndb_rs::parse_json(&raw)?;
        if let Some(p) = bndb_rs::functype::describe(&printer, &regs, &analysis, platform) {
            lib.insert((a + base, platform.to_string()), (strip_locations(&p.text), p.annotated));
        }
    }
    let exp: BTreeMap<(u64, String), (Vec<String>, bool)> = symbols
        .iter()
        .filter(|r| r["kind"] == "function")
        .filter_map(|r| {
            let p = r.get("proto")?;
            let annotated = r.get("annotated").and_then(Value::as_bool).unwrap_or(false);
            Some(((hex(&r["addr"]), platform_of(r)), (render_proto(&vocab, p), annotated)))
        })
        .collect();
    let mut t = Tally::new("prototypes (rendered, annotated)");
    t.compare_by(&lib, &exp, |(s, a), (es, ea)| a == ea && es.contains(s));
    tallies.push(t);

    let mut refs = Vec::new();
    for file in ["types.json", "svd-types.json", "symbols.json", "functions.json"] {
        collect_refs(&read(dir, file)?, &mut refs);
    }
    let mut t = Tally::new("type references resolve");
    let mut dangling = BTreeSet::new();
    for (name, id) in &refs {
        if vocab.lookup(name, id.as_deref()).is_some() || (id.is_none() && is_builtin(name)) {
            t.agree += 1;
        } else if dangling.insert(name.clone()) {
            t.differ.push(format!("{name:?} is neither defined nor a builtin"));
        }
    }
    tallies.push(t);

    let differ = tallies.iter().map(|t| t.differ.len()).sum();
    let mut out: Vec<String> = tallies.iter().flat_map(Tally::lines).collect();
    out.push(format!("check: {auto_written} auto types written because user state refers to them"));
    Ok((out, differ))
}

fn collect_refs(v: &Value, out: &mut Vec<(String, Option<String>)>) {
    match v {
        Value::Object(o) => {
            let is_ref = matches!(o.get("name"), Some(Value::String(_)))
                && !["kind", "off", "type", "addr", "forward", "reg", "stack", "temp", "value"]
                    .iter()
                    .any(|k| o.contains_key(*k));
            if is_ref {
                out.push((
                    o["name"].as_str().unwrap_or("").to_string(),
                    o.get("id").and_then(Value::as_str).map(str::to_string),
                ));
            }
            for (k, x) in o {
                match (k.as_str(), x) {
                    ("type" | "ret" | "ptr" | "array" | "into" | "enum", Value::String(s)) => {
                        out.push((s.clone(), None))
                    }
                    _ => collect_refs(x, out),
                }
            }
        }
        Value::Array(a) => a.iter().for_each(|x| collect_refs(x, out)),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn vocab() -> Vocab {
        let mut by_name = HashMap::new();
        by_name.insert(
            "cfg_t".to_string(),
            vec![json!({"name": "cfg_t", "kind": "struct", "size": 28, "members": []})],
        );
        by_name.insert(
            "mode_t".to_string(),
            vec![json!({"name": "mode_t", "kind": "typedef", "type": "uint16_t"})],
        );
        Vocab { by_name, pointer_width: Some(4) }
    }

    #[test]
    fn renders_like_the_library_printer() {
        let v = vocab();
        assert_eq!(v.render_all(&json!("int8_t")), ["char"]);
        assert_eq!(v.render_all(&json!({"ptr": "cfg_t"})), ["struct cfg_t*"]);
        assert_eq!(
            v.render_all(&json!({"array": {"ptr": {"name": "uint16_t", "const": true}}, "count": 12})),
            ["uint16_t const*[0xc]"]
        );
        assert_eq!(v.render_all(&json!("mode_t")), ["mode_t", "uint16_t"]);
        let f = json!({"ptr": {"kind": "func", "ret": "int32_t", "params": [{"type": {"ptr": "void"}}]}});
        assert_eq!(v.render_all(&f), ["int32_t (*)(void*)"]);
        let p = json!({"ret": "mode_t", "params": [{"name": "a", "type": "mode_t"}]});
        assert_eq!(render_proto(&v, &p), ["mode_t(mode_t a)", "mode_t(uint16_t a)", "uint16_t(mode_t a)", "uint16_t(uint16_t a)"]);
    }

    #[test]
    fn widths_resolve_through_types() {
        let v = vocab();
        assert_eq!(v.width(&json!("cfg_t")), 28);
        assert_eq!(v.width(&json!("mode_t")), 2);
        assert_eq!(v.width(&json!({"array": "cfg_t", "count": 2})), 56);
        assert_eq!(v.width(&json!({"ptr": "void"})), 4);
    }

    #[test]
    fn locations_are_stripped() {
        assert_eq!(strip_locations("void(float x @ r0, int32_t y @ r4)"), "void(float x, int32_t y)");
    }

    #[test]
    fn references_are_found() {
        let mut refs = Vec::new();
        collect_refs(
            &json!([{"addr": "0x1", "kind": "data", "name": "g", "type": {"ptr": {"name": "cfg_t", "const": true}}},
                    {"name": "s", "kind": "struct", "members": [{"off": 0, "name": "m", "type": "mode_t"}]},
                    {"reg": "r0", "name": "x", "type": "uint8_t"}]),
            &mut refs,
        );
        let names: Vec<&str> = refs.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, vec!["cfg_t", "mode_t", "uint8_t"]);
    }
}
