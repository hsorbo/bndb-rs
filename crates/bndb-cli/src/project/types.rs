//! Stored type trees, converted into the project's type vocabulary.

use serde_json::Value;
use std::collections::{BTreeSet, HashMap, HashSet};

use super::j::J;

#[derive(Default, Debug)]
pub struct Sink {
    pub refs: BTreeSet<String>,
    pub issues: Vec<(String, Value)>,
    pub forward: BTreeSet<String>,
    pub unregistered: BTreeSet<String>,
}

impl Sink {
    pub fn issue(&mut self, what: impl Into<String>, node: &Value) {
        self.issues.push((what.into(), node.clone()));
    }
}

pub struct TypeCtx {
    names: HashMap<String, String>,
    by_name: HashMap<String, Vec<String>>,
    collisions: HashSet<String>,
    taken_builtins: HashSet<String>,
    pub pointer_width: Option<u64>,
    pub arch: Option<String>,
    pub regs: Regs,
}

type RegNames = HashMap<i64, String>;

#[derive(Default, Clone)]
pub struct Regs {
    by_arch: HashMap<String, (RegNames, RegNames)>,
}

impl Regs {
    pub fn parse(v: Option<&Value>) -> Self {
        let mut by_arch = HashMap::new();
        for (arch, tables) in v.and_then(Value::as_object).into_iter().flatten() {
            let table = |key: &str| -> HashMap<i64, String> {
                tables
                    .get(key)
                    .and_then(Value::as_object)
                    .into_iter()
                    .flatten()
                    .filter_map(|(name, id)| Some((id.as_i64()?, name.clone())))
                    .collect()
            };
            by_arch.insert(arch.clone(), (table("reg"), table("stack")));
        }
        Self { by_arch }
    }

    pub fn reg(&self, arch: &str, id: i64) -> Option<&str> {
        self.by_arch.get(arch)?.0.get(&id).map(String::as_str)
    }

    pub fn stack(&self, arch: &str, id: i64) -> Option<&str> {
        self.by_arch.get(arch)?.1.get(&id).map(String::as_str)
    }
}

impl TypeCtx {
    pub fn new(
        all: &[(String, String)],
        exported: &BTreeSet<String>,
        pointer_width: Option<u64>,
        arch: Option<String>,
    ) -> Self {
        let mut names = HashMap::new();
        let mut by_name: HashMap<String, Vec<String>> = HashMap::new();
        for (id, name) in all {
            if names.insert(id.clone(), name.clone()).is_none() {
                by_name.entry(name.clone()).or_default().push(id.clone());
            }
        }
        let mut per_name: HashMap<&str, BTreeSet<&str>> = HashMap::new();
        for id in exported {
            if let Some(n) = names.get(id) {
                per_name.entry(n).or_default().insert(id);
            }
        }
        let collisions =
            per_name.iter().filter(|(_, ids)| ids.len() > 1).map(|(n, _)| n.to_string()).collect();
        let taken_builtins = exported
            .iter()
            .filter_map(|id| names.get(id))
            .filter(|n| is_builtin(n))
            .cloned()
            .collect();
        Self { names, by_name, collisions, taken_builtins, pointer_width, arch, regs: Regs::default() }
    }

    pub fn with_regs(mut self, regs: Regs) -> Self {
        self.regs = regs;
        self
    }

    pub fn reg_stack_adjust(&self, t: &Value, arch: &str, sink: &mut Sink) -> Option<J> {
        if zero_reg_stack_adjust(t) {
            return None;
        }
        let mut out = J::obj();
        for e in t.get("reg_stack_adjust").and_then(Value::as_array).into_iter().flatten() {
            let id = e.get("reg_stack").and_then(Value::as_i64).unwrap_or(-1);
            let adjust = e.get("adjust").and_then(Value::as_i64).unwrap_or(0);
            match self.regs.stack(arch, id) {
                Some(name) => out.push(name, adjust),
                None => sink.issue("register stack with no name in the translation table", t),
            }
        }
        Some(out)
    }

    pub fn name_of(&self, id: &str) -> Option<&str> {
        self.names.get(id).map(String::as_str)
    }

    pub fn collisions(&self) -> Vec<String> {
        let mut v: Vec<String> = self.collisions.iter().cloned().collect();
        v.sort();
        v
    }

    pub fn taken_builtins(&self) -> Vec<String> {
        let mut v: Vec<String> = self.taken_builtins.iter().cloned().collect();
        v.sort();
        v
    }

    pub fn type_ref(&self, t: &Value, sink: &mut Sink) -> J {
        let registered = t.get("registered_name").filter(|rn| {
            rn.get("id").and_then(Value::as_str).is_some_and(|id| self.names.contains_key(id))
        });
        if let Some(rn) = registered {
            let r = self.named(rn, sink);
            return qualify(r, t);
        }
        let kind = t.get("type").and_then(Value::as_str).unwrap_or("");
        let out = match kind {
            "void" => {
                check_keys(t, &[], sink, "void");
                self.builtin("void")
            }
            "bool" => {
                check_keys(t, &["width"], sink, "bool");
                if let Some(w) = t.get("width").and_then(Value::as_u64) {
                    if w != 1 {
                        sink.issue(format!("bool of width {w}"), t);
                    }
                }
                self.builtin("bool")
            }
            "int" => {
                check_keys(t, &["width", "sign", "display_type"], sink, "int");
                let width = t.get("width").and_then(Value::as_u64).unwrap_or(0);
                let signed = t.get("sign").and_then(Value::as_bool).unwrap_or(true);
                let name = int_name(width, signed);
                with_display(self.builtin(&name), t)
            }
            "float" => {
                check_keys(t, &["width"], sink, "float");
                let width = t.get("width").and_then(Value::as_u64).unwrap_or(0);
                self.builtin(&float_name(width))
            }
            "wchar" | "wide_char" => {
                check_keys(t, &["width"], sink, "wchar");
                let width = t.get("width").and_then(Value::as_u64).unwrap_or(0);
                self.builtin(&format!("wchar{}", width * 8))
            }
            "ptr" => {
                check_keys(
                    t,
                    &[
                        "ref", "width", "reftype", "pointer_base_type", "pointer_base_offset",
                        "offset", "offset_hidden", "named_struct",
                    ],
                    sink,
                    "ptr",
                );
                for key in ["pointer_base_type", "pointer_base_offset"] {
                    if t.get(key).and_then(Value::as_u64).unwrap_or(0) != 0 {
                        sink.issue(format!("ptr with {key} set: a based pointer"), t);
                    }
                }
                let target = match t.get("ref") {
                    Some(r) => self.type_ref(r, sink),
                    None => {
                        sink.issue("ptr without a target", t);
                        J::Null
                    }
                };
                let mut out = J::obj().with("ptr", target);
                let width = t.get("width").and_then(Value::as_u64);
                if width != self.pointer_width || width.is_none() {
                    out.push("width", width.map(J::from).unwrap_or(J::Null));
                }
                match t.get("reftype").and_then(Value::as_u64).unwrap_or(0) {
                    0 => {}
                    1 => out.push("reference", "lvalue"),
                    2 => out.push("reference", "rvalue"),
                    n => sink.issue(format!("ptr with reference type {n}"), t),
                }
                if let Some(off) = t.get("offset").and_then(Value::as_i64) {
                    if off != 0 {
                        out.push("offset", off);
                    }
                }
                if t.get("offset_hidden").and_then(Value::as_bool).unwrap_or(false) {
                    out.push("offset_hidden", true);
                }
                if let Some(ns) = t.get("named_struct") {
                    out.push("into", self.named(ns, sink));
                }
                out
            }
            "array" => {
                check_keys(t, &["element", "count", "display_type"], sink, "array");
                if let Some(d) = t.get("display_type").and_then(Value::as_str) {
                    if d != "default" {
                        sink.issue(format!("array with display_type {d}"), t);
                    }
                }
                let element = match t.get("element") {
                    Some(e) => self.type_ref(e, sink),
                    None => {
                        sink.issue("array without an element type", t);
                        J::Null
                    }
                };
                let count = t.get("count").and_then(Value::as_u64).unwrap_or(0);
                J::obj().with("array", element).with("count", count)
            }
            "name" => {
                check_keys(t, &["name", "width", "align", "registered_name"], sink, "name");
                match t.get("name") {
                    Some(n) => {
                        let r = self.named(n, sink);
                        let forward = self.resolve(n).is_none();
                        match (forward, t.get("width").and_then(Value::as_u64)) {
                            (true, Some(w)) if w != 0 => to_object(r).with("width", w),
                            _ => r,
                        }
                    }
                    None => {
                        sink.issue("named reference without a name", t);
                        J::Null
                    }
                }
            }
            "struct" | "enum" => self.body(t, sink),
            "func" => self.func(t, sink),
            other => {
                sink.issue(format!("type node of kind {other:?}"), t);
                J::obj().with("unknown", J::verbatim(t))
            }
        };
        let out = match t.get("registered_name") {
            Some(rn) => {
                let name = qualified_name(rn);
                let class = rn.get("type").and_then(Value::as_str).unwrap_or("");
                sink.unregistered.insert(format!("{class} {name}"));
                let natural = match &out {
                    J::Obj(_) => match out.get("kind") {
                        Some(J::Str(k)) => k.clone(),
                        _ => "typedef".to_string(),
                    },
                    _ => "typedef".to_string(),
                };
                let mut o = to_object(out).with("registered_as", name);
                if class != natural {
                    o.push("registered_class", class);
                }
                o
            }
            None => out,
        };
        qualify(out, t)
    }

    fn named(&self, n: &Value, sink: &mut Sink) -> J {
        let stored = qualified_name(n);
        let class = n.get("type").and_then(Value::as_str).unwrap_or("");
        match self.resolve(n) {
            Some(id) => {
                sink.refs.insert(id.to_string());
                let name = self.names[id].clone();
                if self.collisions.contains(&name) {
                    J::obj().with("name", name).with("id", id)
                } else {
                    J::Str(name)
                }
            }
            None => {
                sink.forward.insert(format!("{class} {stored}"));
                J::obj().with("name", stored).with("forward", class)
            }
        }
    }

    fn resolve<'a>(&'a self, n: &'a Value) -> Option<&'a str> {
        match n.get("id").and_then(Value::as_str) {
            Some(id) if self.names.contains_key(id) => Some(id),
            _ => match self.by_name.get(&qualified_name(n)).map(Vec::as_slice) {
                Some([only]) => Some(only.as_str()),
                _ => None,
            },
        }
    }

    fn builtin(&self, name: &str) -> J {
        if self.taken_builtins.contains(name) {
            J::obj().with("builtin", name)
        } else {
            J::Str(name.to_string())
        }
    }

    fn body(&self, t: &Value, sink: &mut Sink) -> J {
        let mut out = J::obj();
        self.body_into(t, &mut out, sink);
        out
    }

    pub fn body_into(&self, t: &Value, out: &mut J, sink: &mut Sink) {
        match t.get("type").and_then(Value::as_str) {
            Some("enum") => {
                check_keys(t, &["enum", "width", "sign", "registered_name"], sink, "enum");
                out.push("kind", "enum");
                if let Some(w) = t.get("width").and_then(Value::as_u64) {
                    out.push("width", w);
                }
                if let Some(s) = t.get("sign").and_then(Value::as_bool) {
                    out.push("signed", s);
                }
                let e = t.get("enum").cloned().unwrap_or(Value::Null);
                check_keys_exact(&e, &["members"], sink, "enum body");
                let mut members = Vec::new();
                for m in e.get("members").and_then(Value::as_array).into_iter().flatten() {
                    check_keys_exact(m, &["name", "value", "default"], sink, "enum member");
                    members.push(
                        J::obj()
                            .with("name", m.get("name").and_then(Value::as_str).unwrap_or(""))
                            .with(
                                "value",
                                m.get("value").map(J::verbatim).unwrap_or(J::Null),
                            ),
                    );
                }
                out.push("members", J::Arr(members));
            }
            _ => {
                check_keys(t, &["struct", "registered_name"], sink, "struct");
                let s = t.get("struct").cloned().unwrap_or(Value::Null);
                check_keys_exact(
                    &s,
                    &["align", "bases", "data_var_refs", "members", "pack", "ptr_offset", "type", "width"],
                    sink,
                    "struct body",
                );
                let kind = match s.get("type").and_then(Value::as_u64) {
                    Some(0) => "class",
                    Some(1) => "struct",
                    Some(2) => "union",
                    other => {
                        sink.issue(format!("structure variant {other:?}"), &s);
                        "struct"
                    }
                };
                out.push("kind", kind);
                out.push("size", s.get("width").and_then(Value::as_u64).unwrap_or(0));
                if let Some(a) = s.get("align").and_then(Value::as_u64) {
                    if a != 1 {
                        out.push("align", a);
                    }
                }
                if s.get("pack").and_then(Value::as_bool).unwrap_or(false) {
                    out.push("packed", true);
                }
                if s.get("data_var_refs").and_then(Value::as_bool).unwrap_or(false) {
                    out.push("propagate_data_var_refs", true);
                }
                if let Some(off) = s.get("ptr_offset").and_then(Value::as_i64) {
                    if off != 0 {
                        out.push("pointer_offset", off);
                    }
                }
                let mut bases = Vec::new();
                for b in s.get("bases").and_then(Value::as_array).into_iter().flatten() {
                    check_keys_exact(b, &["offset", "type", "width"], sink, "base class");
                    let mut base = J::obj()
                        .with("off", b.get("offset").and_then(Value::as_u64).unwrap_or(0))
                        .with("type", self.named(b.get("type").unwrap_or(&Value::Null), sink));
                    if let Some(w) = b.get("width").and_then(Value::as_u64) {
                        if w != 0 {
                            base.push("width", w);
                        }
                    }
                    bases.push(base);
                }
                if !bases.is_empty() {
                    out.push("bases", J::Arr(bases));
                }
                let mut members = Vec::new();
                for m in s.get("members").and_then(Value::as_array).into_iter().flatten() {
                    members.push(self.member(m, sink));
                }
                out.push("members", J::Arr(members));
            }
        }
    }

    fn member(&self, m: &Value, sink: &mut Sink) -> J {
        check_keys_exact(
            m,
            &["access", "bitPosition", "bitWidth", "name", "offset", "scope", "type", "type_confidence"],
            sink,
            "struct member",
        );
        let access = m.get("access").and_then(Value::as_u64).unwrap_or(0);
        if access != 0 && access != 3 {
            sink.issue(format!("struct member with access {access}"), m);
        }
        if m.get("scope").and_then(Value::as_u64).unwrap_or(0) != 0 {
            sink.issue("struct member with a scope", m);
        }
        let mut out = J::obj()
            .with("off", m.get("offset").and_then(Value::as_u64).unwrap_or(0))
            .with("name", m.get("name").and_then(Value::as_str).unwrap_or(""));
        let ty = match m.get("type") {
            Some(t) => self.type_ref(t, sink),
            None => J::Null,
        };
        out.push("type", ty);
        let bit_width = m.get("bitWidth").and_then(Value::as_u64).unwrap_or(0);
        let bit_pos = m.get("bitPosition").and_then(Value::as_u64).unwrap_or(0);
        if bit_width != 0 || bit_pos != 0 {
            out.push("bit_pos", bit_pos);
        }
        if bit_width != 0 {
            out.push("bit_width", bit_width);
        }
        out
    }

    fn func(&self, t: &Value, sink: &mut Sink) -> J {
        check_keys(
            t,
            &[
                "arch", "convention", "params", "pure", "reg_stack_adjust", "result",
                "result_type_display", "return_value_default_location", "returns",
                "stack_adjust", "syscall", "vararg", "return_regs", "return_value_location",
            ],
            sink,
            "func",
        );
        let mut out = J::obj().with("kind", "func");
        let ret = match t.get("result") {
            Some(r) => self.type_ref(r, sink),
            None => J::Str("void".into()),
        };
        out.push("ret", ret);
        let mut params = Vec::new();
        for p in t.get("params").and_then(Value::as_array).into_iter().flatten() {
            check_keys_exact(
                p,
                &["name", "type", "type_confidence", "location", "default_location", "location_source"],
                sink,
                "func param",
            );
            let mut param = J::obj();
            if let Some(n) = p.get("name").and_then(Value::as_str) {
                if !n.is_empty() {
                    param.push("name", n);
                }
            }
            param.push("type", p.get("type").map(|ty| self.type_ref(ty, sink)).unwrap_or(J::Null));
            if let Some(src) = p.get("location_source").and_then(Value::as_str) {
                if src != "default" {
                    sink.issue(format!("function type parameter with location_source {src}"), p);
                }
            }
            if p.get("default_location").and_then(Value::as_bool) == Some(false) {
                sink.issue("function type parameter at a non-default location", p);
            }
            params.push(param);
        }
        out.push("params", J::Arr(params));
        if t.get("vararg").and_then(Value::as_bool).unwrap_or(false) {
            out.push("vararg", true);
        }
        if !t.get("returns").and_then(Value::as_bool).unwrap_or(true) {
            out.push("noreturn", true);
        }
        if t.get("pure").and_then(Value::as_bool).unwrap_or(false) {
            out.push("pure", true);
        }
        if let Some(cc) = t.get("convention").and_then(Value::as_str) {
            out.push("cc", cc);
        }
        if let Some(arch) = t.get("arch").and_then(Value::as_str) {
            if Some(arch) != self.arch.as_deref() {
                out.push("arch", arch);
            }
        }
        if let Some(n) = t.get("stack_adjust").and_then(Value::as_i64) {
            if n != 0 {
                out.push("stack_adjust", n);
            }
        }
        let arch = t.get("arch").and_then(Value::as_str).or(self.arch.as_deref()).unwrap_or("");
        if let Some(adj) = self.reg_stack_adjust(t, arch, sink) {
            out.push("reg_stack_adjust", adj);
        }
        let mut ret_regs = Vec::new();
        for r in t.get("return_regs").and_then(Value::as_array).into_iter().flatten() {
            let id = r.as_i64().unwrap_or(-1);
            match self.regs.reg(arch, id) {
                Some(name) => ret_regs.push(J::from(name)),
                None => sink.issue("return register with no name in the translation table", t),
            }
        }
        if !ret_regs.is_empty() {
            out.push("ret_regs", J::Arr(ret_regs));
        }
        if t.get("syscall").and_then(Value::as_bool).unwrap_or(false) {
            sink.issue("function type marked as a syscall", t);
        }
        if t.get("return_value_default_location").and_then(Value::as_bool) == Some(false) {
            sink.issue("function type returning at a non-default location", t);
        }
        out
    }

    pub fn definition(&self, id: &str, name: &str, def: &Value, auto: bool, sink: &mut Sink) -> J {
        let mut out = J::obj().with("name", name);
        if self.collisions.contains(name) {
            out.push("id", id);
        }
        let rn = def.get("registered_name");
        if let Some(rn) = rn {
            if rn.get("id").and_then(Value::as_str) != Some(id) {
                sink.issue(format!(
                    "type {name}: its body is registered under another id ({})",
                    rn.get("id").and_then(Value::as_str).unwrap_or("none")
                ), def);
            }
        }
        let class = rn.and_then(|r| r.get("type")).and_then(Value::as_str);
        let kind = def.get("type").and_then(Value::as_str).unwrap_or("");
        let has_body = (kind == "struct" && def.get("struct").is_some())
            || (kind == "enum" && def.get("enum").is_some());
        if has_body && class != Some("typedef") {
            self.body_into(def, &mut out, sink);
            let written = out.get("kind").and_then(|k| match k {
                J::Str(s) => Some(s.clone()),
                _ => None,
            });
            if let (Some(class), Some(written)) = (class, written) {
                if class != written {
                    sink.issue(format!(
                        "type {name}: registered as {class} but its body is a {written}"
                    ), def);
                }
            }
            qualifiers_on_definition(def, sink, name);
        } else {
            let mut body = def.clone();
            if let Some(o) = body.as_object_mut() {
                o.remove("registered_name");
            }
            out.push("kind", "typedef");
            out.push("type", self.type_ref(&body, sink));
        }
        if auto {
            out.push("auto", true);
        }
        out
    }
}

pub fn zero_reg_stack_adjust(t: &Value) -> bool {
    t.get("reg_stack_adjust")
        .and_then(Value::as_array)
        .is_none_or(|a| a.iter().all(|e| e.get("adjust").and_then(Value::as_i64) == Some(0)))
}

pub fn referenced_ids(t: &Value, out: &mut BTreeSet<String>) {
    match t {
        Value::Object(o) => {
            for key in ["name", "registered_name", "named_struct", "type"] {
                let Some(n) = o.get(key).filter(|n| n.is_object()) else { continue };
                match n.get("id").and_then(Value::as_str) {
                    Some(id) if !id.is_empty() && key == "registered_name" => {
                        out.insert(id.to_string());
                    }
                    Some(id) if !id.is_empty() => {
                        out.insert(format!("{id}\u{1f}{}", qualified_name(n)));
                    }
                    Some(_) => {
                        out.insert(format!("name:{}", qualified_name(n)));
                    }
                    None => {}
                }
            }
            for v in o.values() {
                referenced_ids(v, out);
            }
        }
        Value::Array(a) => a.iter().for_each(|v| referenced_ids(v, out)),
        _ => {}
    }
}

fn is_common_key(k: &str) -> bool {
    matches!(k, "type" | "const" | "volatile") || k.ends_with("_confidence")
}

fn check_keys(t: &Value, known: &[&str], sink: &mut Sink, what: &str) {
    if let Some(o) = t.as_object() {
        for k in o.keys() {
            if !is_common_key(k) && !known.contains(&k.as_str()) {
                sink.issue(format!("{what} node with key {k:?}"), t);
            }
        }
    }
}

fn check_keys_exact(t: &Value, known: &[&str], sink: &mut Sink, what: &str) {
    if let Some(o) = t.as_object() {
        for k in o.keys() {
            if !known.contains(&k.as_str()) && !k.ends_with("_confidence") {
                sink.issue(format!("{what} with key {k:?}"), t);
            }
        }
    }
}

fn qualifiers_on_definition(def: &Value, sink: &mut Sink, name: &str) {
    for q in ["const", "volatile"] {
        if def.get(q).and_then(Value::as_bool).unwrap_or(false) {
            sink.issue(format!("type {name}: the definition itself is {q}"), def);
        }
    }
}

fn to_object(r: J) -> J {
    match r {
        J::Str(s) => J::obj().with("name", s),
        other => other,
    }
}

fn qualify(r: J, t: &Value) -> J {
    let c = t.get("const").and_then(Value::as_bool).unwrap_or(false);
    let v = t.get("volatile").and_then(Value::as_bool).unwrap_or(false);
    if !c && !v {
        return r;
    }
    let mut out = to_object(r);
    if c {
        out.push("const", true);
    }
    if v {
        out.push("volatile", true);
    }
    out
}

fn with_display(r: J, t: &Value) -> J {
    match t.get("display_type").and_then(Value::as_str) {
        Some(d) if d != "default" => to_object(r).with("display", d),
        _ => r,
    }
}

fn qualified_name(n: &Value) -> String {
    n.get("name")
        .and_then(Value::as_array)
        .map(|p| p.iter().filter_map(Value::as_str).collect::<Vec<_>>().join("::"))
        .unwrap_or_default()
}

pub fn int_name(width: u64, signed: bool) -> String {
    format!("{}int{}_t", if signed { "" } else { "u" }, width * 8)
}

pub fn float_name(width: u64) -> String {
    match width {
        2 => "float16".into(),
        4 => "float".into(),
        8 => "double".into(),
        w => format!("float{}", w * 8),
    }
}

pub fn is_builtin(name: &str) -> bool {
    builtin_width(name).is_some() || name == "void"
}

pub fn builtin_width(name: &str) -> Option<u64> {
    match name {
        "bool" => return Some(1),
        "float16" => return Some(2),
        "float" => return Some(4),
        "double" => return Some(8),
        _ => {}
    }
    let bits = name
        .strip_prefix("uint")
        .or_else(|| name.strip_prefix("int"))
        .and_then(|r| r.strip_suffix("_t"))
        .or_else(|| name.strip_prefix("float"))
        .or_else(|| name.strip_prefix("wchar"))?;
    let bits: u64 = bits.parse().ok()?;
    (bits.is_multiple_of(8) && bits > 0).then_some(bits / 8)
}

pub fn pointer_width(arch: &str) -> Option<u64> {
    match arch {
        "thumb2" | "armv7" | "thumb2eb" | "armv7eb" | "x86" | "ppc" | "mips32" | "mipsel32" => {
            Some(4)
        }
        "x86_64" | "aarch64" | "ppc64" | "mips64" => Some(8),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn ctx(types: &[(&str, &str)]) -> TypeCtx {
        let all: Vec<(String, String)> =
            types.iter().map(|(i, n)| (i.to_string(), n.to_string())).collect();
        let exported = all.iter().map(|(i, _)| i.clone()).collect();
        TypeCtx::new(&all, &exported, Some(4), Some("thumb2".into()))
    }

    fn conv(c: &TypeCtx, t: Value) -> (String, Sink) {
        let mut sink = Sink::default();
        let r = c.type_ref(&t, &mut sink);
        (r.line(), sink)
    }

    fn int(width: u64, sign: bool) -> Value {
        json!({"type": "int", "width": width, "sign": sign, "const": false,
               "const_confidence": 255, "volatile": false, "volatile_confidence": 255,
               "sign_confidence": 255, "display_type": "default"})
    }

    #[test]
    fn builtins_are_strings_and_confidences_vanish() {
        let c = ctx(&[]);
        assert_eq!(conv(&c, int(4, false)).0, r#""uint32_t""#);
        assert_eq!(conv(&c, int(1, true)).0, r#""int8_t""#);
        assert_eq!(conv(&c, json!({"type": "float", "width": 8})).0, r#""double""#);
        assert!(conv(&c, int(2, true)).1.issues.is_empty());
    }

    #[test]
    fn qualifiers_only_where_set() {
        let c = ctx(&[]);
        let mut t = int(4, false);
        t["volatile"] = json!(true);
        assert_eq!(conv(&c, t).0, r#"{"name":"uint32_t","volatile":true}"#);
    }

    #[test]
    fn named_references_use_the_name_and_record_the_id() {
        let c = ctx(&[("u1", "device_entry_t")]);
        let t = json!({"type": "ptr", "width": 4, "reftype": 0, "pointer_base_type": 0,
                       "pointer_base_offset": 0,
                       "ref": {"type": "name", "width": 36, "align": 4,
                               "name": {"id": "u1", "name": ["device_entry_t"], "type": "struct"}}});
        let (line, sink) = conv(&c, t);
        assert_eq!(line, r#"{"ptr":"device_entry_t"}"#);
        assert!(sink.refs.contains("u1"));
    }

    #[test]
    fn a_pointer_of_another_width_says_so() {
        let c = ctx(&[]);
        let t = json!({"type": "ptr", "width": 8, "ref": {"type": "void"}});
        assert_eq!(conv(&c, t).0, r#"{"ptr":"void","width":8}"#);
    }

    #[test]
    fn unregistered_reference_is_a_forward_declaration() {
        let c = ctx(&[]);
        let t = json!({"type": "name", "width": 0,
                       "name": {"id": "gone", "name": ["opaque"], "type": "struct"}});
        let (line, sink) = conv(&c, t);
        assert_eq!(line, r#"{"name":"opaque","forward":"struct"}"#);
        assert!(sink.forward.contains("struct opaque"));
    }

    #[test]
    fn colliding_names_carry_the_id() {
        let all = vec![("a".to_string(), "dup".to_string()), ("b".to_string(), "dup".to_string())];
        let exported = ["a".to_string(), "b".to_string()].into_iter().collect();
        let c = TypeCtx::new(&all, &exported, Some(4), None);
        let t = json!({"type": "name", "name": {"id": "b", "name": ["dup"], "type": "struct"}});
        assert_eq!(conv(&c, t).0, r#"{"name":"dup","id":"b"}"#);
    }

    #[test]
    fn a_builtin_whose_spelling_is_taken_is_marked() {
        let c = ctx(&[("t", "uint32_t")]);
        assert_eq!(conv(&c, int(4, false)).0, r#"{"builtin":"uint32_t"}"#);
    }

    #[test]
    fn struct_definition_with_offsets_and_bitfields() {
        let c = ctx(&[("s", "reg_t")]);
        let def = json!({
            "type": "struct",
            "registered_name": {"id": "s", "name": ["reg_t"], "type": "struct"},
            "struct": {"align": 4, "bases": [], "data_var_refs": false, "pack": false,
                       "ptr_offset": 0, "type": 1, "width": 8, "members": [
                {"access": 3, "scope": 0, "bitPosition": 0, "bitWidth": 0, "name": "a",
                 "offset": 0, "type": int(4, false), "type_confidence": 255},
                {"access": 3, "scope": 0, "bitPosition": 3, "bitWidth": 5, "name": "b",
                 "offset": 4, "type": int(4, false), "type_confidence": 255}]}});
        let mut sink = Sink::default();
        let r = c.definition("s", "reg_t", &def, false, &mut sink);
        assert_eq!(
            r.line(),
            r#"{"name":"reg_t","kind":"struct","size":8,"align":4,"members":[{"off":0,"name":"a","type":"uint32_t"},{"off":4,"name":"b","type":"uint32_t","bit_pos":3,"bit_width":5}]}"#
        );
        assert!(sink.issues.is_empty(), "{:?}", sink.issues);
    }

    #[test]
    fn union_and_anonymous_member() {
        let c = ctx(&[]);
        let t = json!({"type": "struct", "struct": {"align": 1, "bases": [],
            "data_var_refs": false, "pack": true, "ptr_offset": 0, "type": 2, "width": 4,
            "members": [{"access": 0, "scope": 0, "bitPosition": 0, "bitWidth": 0, "name": "raw",
                         "offset": 0, "type": int(4, false), "type_confidence": 255}]}});
        assert_eq!(
            conv(&c, t).0,
            r#"{"kind":"union","size":4,"packed":true,"members":[{"off":0,"name":"raw","type":"uint32_t"}]}"#
        );
    }

    #[test]
    fn typedef_of_a_named_type() {
        let c = ctx(&[("t", "OemType"), ("e", "_Rebreather")]);
        let def = json!({"type": "name", "width": 4, "align": 4,
            "name": {"id": "e", "name": ["_Rebreather"], "type": "enum"},
            "registered_name": {"id": "t", "name": ["OemType"], "type": "typedef"}});
        let mut sink = Sink::default();
        let r = c.definition("t", "OemType", &def, false, &mut sink);
        assert_eq!(r.line(), r#"{"name":"OemType","kind":"typedef","type":"_Rebreather"}"#);
    }

    #[test]
    fn enum_definition() {
        let c = ctx(&[("e", "mode_t")]);
        let def = json!({"type": "enum", "width": 1,
            "registered_name": {"id": "e", "name": ["mode_t"], "type": "enum"},
            "enum": {"members": [{"name": "OFF", "value": 0, "default": true},
                                 {"name": "ON", "value": 5, "default": false}]}});
        let mut sink = Sink::default();
        let r = c.definition("e", "mode_t", &def, false, &mut sink);
        assert_eq!(
            r.line(),
            r#"{"name":"mode_t","kind":"enum","width":1,"members":[{"name":"OFF","value":0},{"name":"ON","value":5}]}"#
        );
    }

    #[test]
    fn function_pointer() {
        let c = ctx(&[]);
        let t = json!({"type": "ptr", "width": 4, "ref": {"type": "func", "arch": "thumb2",
            "convention": "cdecl", "pure": false, "returns": true, "vararg": false,
            "stack_adjust": 0, "syscall": false, "reg_stack_adjust": [],
            "result_type_display": true, "return_value_default_location": true,
            "result": {"type": "void"},
            "params": [{"name": "ctx", "type": {"type": "ptr", "width": 4, "ref": {"type": "void"}},
                        "type_confidence": 255}]}});
        assert_eq!(
            conv(&c, t).0,
            r#"{"ptr":{"kind":"func","ret":"void","params":[{"name":"ctx","type":{"ptr":"void"}}],"cc":"cdecl"}}"#
        );
    }

    #[test]
    fn unknown_shapes_are_reported_not_guessed() {
        let c = ctx(&[]);
        let (_, sink) = conv(&c, json!({"type": "int", "width": 4, "sign": true, "alt_name": "x"}));
        assert_eq!(sink.issues.len(), 1);
        let (_, sink) = conv(&c, json!({"type": "ptr", "width": 4, "pointer_base_type": 1,
                                         "ref": {"type": "void"}}));
        assert_eq!(sink.issues.len(), 1);
        let (line, sink) = conv(&c, json!({"type": "ptr", "width": 4, "reftype": 1,
                                            "ref": {"type": "void"}}));
        assert_eq!(line, r#"{"ptr":"void","reference":"lvalue"}"#);
        assert!(sink.issues.is_empty());
        let (_, sink) = conv(&c, json!({"type": "mystery"}));
        assert_eq!(sink.issues.len(), 1);
    }
}
