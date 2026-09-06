//! `types.h` from a project folder's types.json and svd-types.json.

use anyhow::Result;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;
use std::path::Path;

use super::check::{read, Vocab};
use super::types::builtin_width;

pub struct Header {
    pub text: String,
    pub notes: Vec<String>,
    pub target: Option<String>,
}

struct Def {
    name: String,
    rec: Value,
    svd: bool,
    c: String,
}

impl Def {
    fn kind(&self) -> &str {
        self.rec.get("kind").and_then(Value::as_str).unwrap_or("")
    }
    fn is_tag(&self) -> bool {
        matches!(self.kind(), "struct" | "union" | "class" | "enum")
    }
}

struct Abi {
    pointer_width: u64,
    align8: u64,
}

struct Gen {
    defs: Vec<Def>,
    by_name: HashMap<String, Vec<usize>>,
    vocab: Vocab,
    abi: Abi,
    taken: BTreeSet<String>,
    ordinary: BTreeSet<String>,
    forward: BTreeMap<String, String>,
    notes: BTreeMap<String, Vec<String>>,
}

const C_KEYWORDS: &[&str] = &[
    "auto", "break", "case", "char", "const", "continue", "default", "do", "double", "else", "enum",
    "extern", "float", "for", "goto", "if", "inline", "int", "long", "register", "restrict",
    "return", "short", "signed", "sizeof", "static", "struct", "switch", "typedef", "union",
    "unsigned", "void", "volatile", "while", "alignas", "alignof", "bool", "constexpr", "false",
    "nullptr", "static_assert", "thread_local", "true", "typeof", "typeof_unqual", "_Alignas",
    "_Alignof", "_Atomic", "_BitInt", "_Bool", "_Complex", "_Generic", "_Imaginary", "_Noreturn",
    "_Static_assert", "_Thread_local",
];

fn ident(name: &str) -> String {
    let mut s: String =
        name.chars().map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '_' }).collect();
    if s.is_empty() || s.starts_with(|c: char| c.is_ascii_digit()) {
        s.insert(0, '_');
    }
    if C_KEYWORDS.contains(&s.as_str()) {
        s.push('_');
    }
    s
}

fn flag(v: &Value, key: &str) -> bool {
    v.get(key).and_then(Value::as_bool).unwrap_or(false)
}

fn join(base: &str, d: &str) -> String {
    if d.is_empty() {
        base.to_string()
    } else {
        format!("{base} {d}")
    }
}

fn quals(t: &Value) -> String {
    let mut q = String::new();
    if flag(t, "const") {
        q.push_str(" const");
    }
    if flag(t, "volatile") {
        q.push_str(" volatile");
    }
    q
}

fn bit_padding(from: u64, to: u64) -> Vec<String> {
    let mut out = Vec::new();
    let mut b = from;
    while b < to {
        let n = (to - b).min(32);
        out.push(format!("__UINT32_TYPE__ : {n};"));
        b += n;
    }
    out
}

impl Gen {
    fn note(&mut self, what: &str, example: impl Into<String>) {
        self.notes.entry(what.to_string()).or_default().push(example.into());
    }

    fn resolve(&self, t: &Value) -> Option<usize> {
        let (name, id) = match t {
            Value::String(s) => (s.as_str(), None),
            Value::Object(o) if !o.contains_key("forward") && !o.contains_key("kind") => {
                (o.get("name")?.as_str()?, o.get("id").and_then(Value::as_str))
            }
            _ => return None,
        };
        let ids = self.by_name.get(name)?;
        match id {
            Some(id) => ids.iter().copied().find(|&i| self.defs[i].rec.get("id").and_then(Value::as_str) == Some(id)),
            None => ids.first().copied(),
        }
    }

    fn spell_def(&self, i: usize) -> String {
        let d = &self.defs[i];
        match d.kind() {
            "struct" | "class" => format!("struct {}", d.c),
            "union" => format!("union {}", d.c),
            "enum" => format!("enum {}", d.c),
            _ => d.c.clone(),
        }
    }

    fn spell_builtin(&self, name: &str, macro_only: bool) -> Option<String> {
        let int = |signed: bool, bits: u64| -> Option<String> {
            match bits {
                8 | 16 | 32 | 64 => {
                    let plain = format!("{}int{bits}_t", if signed { "" } else { "u" });
                    if macro_only || self.taken.contains(&plain) {
                        Some(format!("__{}INT{bits}_TYPE__", if signed { "" } else { "U" }))
                    } else {
                        Some(plain)
                    }
                }
                128 if self.abi.pointer_width == 8 => {
                    Some(if signed { "__int128".into() } else { "unsigned __int128".into() })
                }
                _ => None,
            }
        };
        match name {
            "void" => Some("void".into()),
            "bool" => Some("_Bool".into()),
            "float" => Some("float".into()),
            "double" => Some("double".into()),
            "float16" => Some("_Float16".into()),
            "wchar16" => int(false, 16),
            "wchar32" => int(false, 32),
            _ => {
                let (signed, rest) = match name.strip_prefix("uint") {
                    Some(r) => (false, r),
                    None => (true, name.strip_prefix("int")?),
                };
                int(signed, rest.strip_suffix("_t")?.parse().ok()?)
            }
        }
    }

    fn byte(&self) -> String {
        self.spell_builtin("uint8_t", false).unwrap_or_default()
    }

    fn decl(&mut self, t: &Value, d: &str, at: &str, complete: bool) -> String {
        if let Some(i) = self.resolve(t) {
            return join(&format!("{}{}", self.spell_def(i), quals(t)), d);
        }
        let q = quals(t);
        match t {
            Value::String(s) => self.builtin_decl(s, "", d, at, false),
            Value::Object(o) => {
                if let Some(b) = o.get("builtin").and_then(Value::as_str) {
                    return self.builtin_decl(b, &q, d, at, true);
                }
                if let Some(n) = o.get("name").and_then(Value::as_str) {
                    if let Some(class) = o.get("forward").and_then(Value::as_str) {
                        let width = o.get("width").and_then(Value::as_u64);
                        return self.forward_decl(n, class, width, &q, d, at, complete);
                    }
                    if self.by_name.contains_key(n) {
                        self.note("references whose uuid matches no definition, written as no bytes", format!("{n} in {at}"));
                        return join(&format!("{}{q}", self.byte()), &format!("{d}[0]"));
                    }
                    return self.builtin_decl(n, &q, d, at, false);
                }
                if let Some(target) = o.get("ptr") {
                    if o.contains_key("reference") {
                        self.note("C++ references, written as pointers", at.to_string());
                    }
                    if o.contains_key("offset") || o.contains_key("into") || o.contains_key("offset_hidden") {
                        self.note("pointers into a structure at an offset, written as plain pointers", at.to_string());
                    }
                    if let Some(w) = o.get("width").and_then(Value::as_u64) {
                        if w != self.abi.pointer_width {
                            self.note("pointers of a width other than the platform's, written as integers of that width", at.to_string());
                            let base = self.spell_builtin(&format!("uint{}_t", w * 8), false).unwrap_or_else(|| "void".into());
                            return join(&format!("{base}{q}"), d);
                        }
                    }
                    let mut inner = String::from("*");
                    if !q.is_empty() {
                        inner.push_str(q.trim_start());
                        if !d.is_empty() {
                            inner.push(' ');
                        }
                    }
                    inner.push_str(d);
                    let needs_parens = target.get("array").is_some()
                        || target.get("kind").and_then(Value::as_str) == Some("func");
                    let inner = if needs_parens { format!("({inner})") } else { inner };
                    return self.decl(target, &inner, at, false);
                }
                if let Some(e) = o.get("array") {
                    let count = o.get("count").and_then(Value::as_u64).unwrap_or(0);
                    return self.decl(e, &format!("{d}[{count}]"), at, true);
                }
                match o.get("kind").and_then(Value::as_str) {
                    Some("func") => {
                        let params = self.params(t, at);
                        let ret = o.get("ret").cloned().unwrap_or(Value::String("void".into()));
                        self.decl(&ret, &format!("{d}({params})"), at, false)
                    }
                    Some("enum") => {
                        let body = self.enum_body(t, at);
                        join(&format!("{body}{q}"), d)
                    }
                    Some(_) => {
                        let body = self.struct_body(t, at);
                        join(&format!("{body}{q}"), d)
                    }
                    None => {
                        self.note("type shapes the header does not know, written as void", at.to_string());
                        join("void", d)
                    }
                }
            }
            _ => join("void", d),
        }
    }

    fn builtin_decl(&mut self, name: &str, q: &str, d: &str, at: &str, macro_only: bool) -> String {
        match self.spell_builtin(name, macro_only) {
            Some(b) => join(&format!("{b}{q}"), d),
            None => {
                let w = builtin_width(name).unwrap_or(0);
                self.note(&format!("{name}: C has no such type, written as {w} bytes"), at.to_string());
                join(&format!("{}{q}", self.byte()), &format!("{d}[{w}]"))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn forward_decl(&mut self, n: &str, class: &str, width: Option<u64>, q: &str, d: &str, at: &str, complete: bool) -> String {
        let c = ident(n);
        let spelled = match class {
            "struct" | "class" => format!("struct {c}"),
            "union" => format!("union {c}"),
            "enum" => format!("enum {c}"),
            _ => c.clone(),
        };
        self.forward.insert(spelled.clone(), class.to_string());
        if complete {
            match width {
                Some(w) => {
                    self.note("undefined types used by value, written as bytes of their recorded width", format!("{n} in {at}"));
                    return join(&format!("{}{q}", self.byte()), &format!("{d}[{w}]"));
                }
                None => self.note("undefined types used by value with no width: the header cannot compile", format!("{n} in {at}")),
            }
        }
        join(&format!("{spelled}{q}"), d)
    }

    fn params(&mut self, f: &Value, at: &str) -> String {
        for key in ["cc", "stack_adjust", "reg_stack_adjust", "ret_regs", "arch"] {
            if f.get(key).is_some() {
                self.note(&format!("function types with {key}, which C does not express"), at.to_string());
            }
        }
        for key in ["noreturn", "pure"] {
            if flag(f, key) {
                self.note(&format!("function types marked {key}, which a C function type cannot carry"), at.to_string());
            }
        }
        let mut ps: Vec<String> = Vec::new();
        for p in f.get("params").and_then(Value::as_array).cloned().unwrap_or_default() {
            let name = p.get("name").and_then(Value::as_str).map(ident).unwrap_or_default();
            ps.push(self.decl(p.get("type").unwrap_or(&Value::Null), &name, at, false));
        }
        if flag(f, "vararg") {
            ps.push("...".into());
        }
        if ps.is_empty() {
            "void".into()
        } else {
            ps.join(", ")
        }
    }

    fn align(&self, t: &Value) -> u64 {
        if let Some(i) = self.resolve(t) {
            let rec = &self.defs[i].rec;
            return match self.defs[i].kind() {
                "enum" => rec.get("width").and_then(Value::as_u64).unwrap_or(4),
                "typedef" => self.align(rec.get("type").unwrap_or(&Value::Null)),
                _ => rec.get("align").and_then(Value::as_u64).unwrap_or(1),
            };
        }
        match t {
            Value::String(s) => self.builtin_align(s),
            Value::Object(o) => {
                if o.contains_key("forward") {
                    return 1;
                }
                if let Some(b) = o.get("builtin").or_else(|| o.get("name")).and_then(Value::as_str) {
                    return self.builtin_align(b);
                }
                if o.contains_key("ptr") {
                    return o.get("width").and_then(Value::as_u64).unwrap_or(self.abi.pointer_width);
                }
                if let Some(e) = o.get("array") {
                    return self.align(e);
                }
                match o.get("kind").and_then(Value::as_str) {
                    Some("enum") => o.get("width").and_then(Value::as_u64).unwrap_or(4),
                    Some("struct" | "union" | "class") => o.get("align").and_then(Value::as_u64).unwrap_or(1),
                    _ => 1,
                }
            }
            _ => 1,
        }
    }

    fn builtin_align(&self, name: &str) -> u64 {
        if self.spell_builtin(name, false).is_none() {
            return 1;
        }
        match builtin_width(name).unwrap_or(1) {
            8 => self.abi.align8,
            w => w.min(16),
        }
    }

    fn layout(&mut self, rec: &Value, at: &str) -> (Vec<String>, bool, Vec<(String, u64)>) {
        let union = rec.get("kind").and_then(Value::as_str) == Some("union");
        let size = rec.get("size").and_then(Value::as_u64).unwrap_or(0);
        let align = rec.get("align").and_then(Value::as_u64).unwrap_or(1);
        let mut members: Vec<Value> = Vec::new();
        let own: Vec<Value> = rec.get("members").and_then(Value::as_array).cloned().unwrap_or_default();
        let mut base_comments = Vec::new();
        for (i, b) in rec.get("bases").and_then(Value::as_array).cloned().unwrap_or_default().iter().enumerate() {
            let mut ty = b.get("type").cloned().unwrap_or(Value::Null);
            if let (Some(o), Some(w)) = (ty.as_object_mut(), b.get("width")) {
                if o.contains_key("forward") && !o.contains_key("width") {
                    o.insert("width".into(), w.clone());
                }
            }
            let off = b.get("off").and_then(Value::as_u64).unwrap_or(0);
            let width = b.get("width").and_then(Value::as_u64).unwrap_or_else(|| self.vocab.width(&ty));
            let overlaps = own.iter().any(|m| m.get("off").and_then(Value::as_u64).is_some_and(|o| o >= off && o < off + width.max(1)));
            let base_name = ty.get("name").and_then(Value::as_str).or(ty.as_str()).unwrap_or("?").to_string();
            if overlaps || width == 0 {
                self.note("C++ base classes the members already cover, written as comments", at.to_string());
                base_comments.push(format!("/* base {} at {off} */", base_name.replace("*/", "* /")));
                continue;
            }
            self.note("C++ base classes, written as leading members __base<n>", at.to_string());
            members.push(serde_json::json!({"off": off, "name": format!("__base{i}"), "type": ty}));
        }
        members.extend(own);
        if !union {
            let at_bit = |m: &Value| {
                m.get("off").and_then(Value::as_u64).unwrap_or(0) * 8 + m.get("bit_pos").and_then(Value::as_u64).unwrap_or(0)
            };
            members.sort_by_key(at_bit);
        }
        if flag(rec, "propagate_data_var_refs") || rec.get("pointer_offset").is_some() {
            self.note("struct properties with no C meaning (propagate_data_var_refs, pointer_offset), not written", at.to_string());
        }
        let byte = self.byte();
        let pad_bytes = |lines: &mut Vec<String>, from: u64, to: u64| {
            if to > from {
                lines.push(format!("{byte} __pad_{from:x}[{}];", to - from));
            }
        };

        let mut lines = base_comments;
        let mut asserts = Vec::new();
        let mut natural = true;
        let mut used: BTreeSet<String> = BTreeSet::new();
        let mut bit = 0u64;
        let mut max_align = 1;
        for m in &members {
            let off = m.get("off").and_then(Value::as_u64).unwrap_or(0);
            let ty = m.get("type").cloned().unwrap_or(Value::Null);
            let raw = m.get("name").and_then(Value::as_str).unwrap_or("");
            let mut name = if raw.is_empty() { format!("_field_{off:x}") } else { ident(raw) };
            if !raw.is_empty() && name != raw {
                self.note("member names that are not C identifiers, renamed", format!("{raw} in {at}"));
            }
            while !used.insert(name.clone()) {
                self.note("member names used twice in one type, renamed", format!("{raw} in {at}"));
                name.push('_');
            }
            let width = self.vocab.width(&ty);
            let a = self.align(&ty);
            max_align = max_align.max(a);
            let bits = m.get("bit_width").and_then(Value::as_u64);
            if m.get("bit_pos").is_some() && bits.is_none() {
                self.note("bit positions without a bit width, written as whole members", format!("{name} in {at}"));
            }
            if let Some(bw) = bits {
                let pos = off * 8 + m.get("bit_pos").and_then(Value::as_u64).unwrap_or(0);
                natural = false;
                let ty = match ty.as_str() {
                    Some(b) if self.resolve(&ty).is_none() && self.spell_builtin(b, false).is_none() => {
                        self.note("bit fields of an integer type C does not have, declared with a 64-bit one", format!("{name} in {at}"));
                        Value::String(if b.starts_with('u') { "uint64_t" } else { "int64_t" }.into())
                    }
                    _ => ty,
                };
                let field = self.decl(&ty, &format!("{name} : {bw}"), at, true);
                if union {
                    let mut inner = bit_padding(0, pos);
                    inner.push(format!("{field};"));
                    lines.push(format!("struct __attribute__((packed)) {{ {} }};", inner.join(" ")));
                } else if pos < bit {
                    self.note("bit fields overlapping what precedes them, left out", format!("{name} in {at}"));
                } else {
                    lines.extend(bit_padding(bit, pos));
                    lines.push(format!("{field};"));
                    bit = pos + bw;
                }
                continue;
            }
            let field = self.decl(&ty, &name, at, true);
            if union {
                if off != 0 {
                    self.note("union members at a non-zero offset, placed after unnamed padding", format!("{name} in {at}"));
                    let mut inner = bit_padding(0, off * 8);
                    inner.push(format!("{field};"));
                    lines.push(format!("struct __attribute__((packed)) {{ {} }};", inner.join(" ")));
                    natural = false;
                } else {
                    lines.push(format!("{field};"));
                }
                asserts.push((name, off));
                continue;
            }
            if off * 8 < bit {
                self.note("members overlapping the one before, left out (C struct members cannot overlap)", format!("{name} in {at}"));
                continue;
            }
            if !bit.is_multiple_of(8) {
                let to = bit.div_ceil(8) * 8;
                lines.extend(bit_padding(bit, to));
                bit = to;
            }
            pad_bytes(&mut lines, bit / 8, off);
            if off % a != 0 {
                natural = false;
            }
            lines.push(format!("{field};"));
            asserts.push((name, off));
            bit = (off + width) * 8;
        }
        if union {
            let widest = members.iter().map(|m| self.vocab.width(m.get("type").unwrap_or(&Value::Null))).max().unwrap_or(0);
            if widest < size {
                lines.push(format!("{byte} __size[{size}];"));
            }
        } else {
            if !bit.is_multiple_of(8) {
                let to = bit.div_ceil(8) * 8;
                lines.extend(bit_padding(bit, to));
                bit = to;
            }
            if bit > size * 8 {
                self.note("members reaching past the type's size", at.to_string());
            }
            pad_bytes(&mut lines, bit / 8, size);
        }
        if !size.is_multiple_of(max_align) || max_align != align {
            natural = false;
        }
        (lines, flag(rec, "packed") || !natural, asserts)
    }

    fn struct_attrs(&mut self, rec: &Value, packed: bool, at: &str) -> String {
        let align = rec.get("align").and_then(Value::as_u64).unwrap_or(1);
        let size = rec.get("size").and_then(Value::as_u64).unwrap_or(0);
        if !packed {
            return String::new();
        }
        if align > 1 && !size.is_multiple_of(align) {
            self.note("types whose size is not a multiple of their alignment, written packed without the alignment", at.to_string());
            return " __attribute__((packed))".into();
        }
        if align > 1 {
            format!(" __attribute__((packed, aligned({align})))")
        } else {
            " __attribute__((packed))".into()
        }
    }

    fn struct_body(&mut self, t: &Value, at: &str) -> String {
        let kind = if t.get("kind").and_then(Value::as_str) == Some("union") { "union" } else { "struct" };
        let (lines, packed, _) = self.layout(t, at);
        let attrs = self.struct_attrs(t, packed, at);
        format!("{kind}{attrs} {{ {} }}", lines.join(" "))
    }

    fn enum_parts(&mut self, t: &Value, at: &str) -> (String, Vec<String>) {
        let width = t.get("width").and_then(Value::as_u64).unwrap_or(4);
        let signed = flag(t, "signed");
        let under = match self.spell_builtin(&format!("{}int{}_t", if signed { "" } else { "u" }, width * 8), false) {
            Some(u) => u,
            None => {
                self.note("enums of a width C has no integer for, written as 4 bytes", at.to_string());
                self.spell_builtin("uint32_t", false).unwrap_or_default()
            }
        };
        let bits = (width * 8).clamp(8, 64);
        let mut items = Vec::new();
        for m in t.get("members").and_then(Value::as_array).cloned().unwrap_or_default() {
            let raw = m.get("name").and_then(Value::as_str).unwrap_or("").to_string();
            let value = match m.get("value") {
                Some(v) => v.as_u64().or_else(|| v.as_i64().map(|i| i as u64)).unwrap_or(0),
                None => 0,
            };
            let fits = bits == 64 || value >> bits == 0 || (value as i64) >> (bits - 1) == -1;
            if !fits {
                self.note("enum values wider than the enum, left out", format!("{raw} in {at}"));
                continue;
            }
            let v = if signed {
                let shift = 64 - bits;
                format!("{}", ((value << shift) as i64) >> shift)
            } else if bits == 64 {
                format!("{value:#x}")
            } else {
                format!("{:#x}", value & ((1u64 << bits) - 1))
            };
            let mut name = ident(&raw);
            if name != raw {
                self.note("enumerator names that are not C identifiers, renamed", format!("{raw} in {at}"));
            }
            let first = name.clone();
            while self.ordinary.contains(&name) {
                name.push('_');
            }
            if name != first {
                self.note("enumerators whose name is taken (C has one namespace for them), renamed", format!("{raw} in {at}"));
            }
            self.ordinary.insert(name.clone());
            items.push(format!("{name} = {v}"));
        }
        (under, items)
    }

    fn enum_body(&mut self, t: &Value, at: &str) -> String {
        let (under, items) = self.enum_parts(t, at);
        format!("enum : {under} {{ {} }}", items.join(", "))
    }
}

fn deps(g: &Gen, t: &Value, complete: bool, out: &mut BTreeSet<usize>) {
    if let Some(i) = g.resolve(t) {
        match g.defs[i].kind() {
            "typedef" => {
                out.insert(i);
                if complete {
                    deps(g, g.defs[i].rec.get("type").unwrap_or(&Value::Null), true, out);
                }
            }
            "struct" | "union" | "class" if complete => {
                out.insert(i);
            }
            _ => {}
        }
        return;
    }
    let Value::Object(o) = t else { return };
    if let Some(p) = o.get("ptr") {
        return deps(g, p, false, out);
    }
    if let Some(e) = o.get("array") {
        return deps(g, e, true, out);
    }
    match o.get("kind").and_then(Value::as_str) {
        Some("func") => {
            if let Some(r) = o.get("ret") {
                deps(g, r, false, out);
            }
            for p in o.get("params").and_then(Value::as_array).into_iter().flatten() {
                deps(g, p.get("type").unwrap_or(&Value::Null), false, out);
            }
        }
        Some(_) => body_deps(g, t, out),
        None => {}
    }
}

fn body_deps(g: &Gen, rec: &Value, out: &mut BTreeSet<usize>) {
    for key in ["members", "bases"] {
        for m in rec.get(key).and_then(Value::as_array).into_iter().flatten() {
            deps(g, m.get("type").unwrap_or(&Value::Null), true, out);
        }
    }
}

fn target_of(project: &Value, symbols: &Value) -> (Option<String>, Abi) {
    let pw = project.get("pointer_width").and_then(Value::as_u64).unwrap_or(4);
    let view = project.get("view").and_then(Value::as_str).unwrap_or("");
    let mut platform = project.get("platform").and_then(Value::as_str).unwrap_or("").to_string();
    let mut arch = project.get("arch").and_then(Value::as_str).unwrap_or("").to_string();
    if platform.is_empty() {
        let mut count: BTreeMap<&str, usize> = BTreeMap::new();
        for r in symbols.as_array().into_iter().flatten().filter(|r| r["kind"] == "function") {
            if let Some(p) = r.get("platform").and_then(Value::as_str) {
                *count.entry(p).or_default() += 1;
            }
        }
        if let Some((p, _)) = count.into_iter().max_by_key(|&(p, n)| (n, std::cmp::Reverse(p))) {
            platform = p.to_string();
        }
    }
    if arch.is_empty() {
        arch = platform.rsplit('-').next().unwrap_or("").to_string();
    }
    let target = match (arch.as_str(), view) {
        ("thumb2" | "armv7", _) => Some("arm-none-eabi"),
        ("x86", "PE") => Some("i686-pc-windows-msvc"),
        ("x86", "Mach-O") => Some("i386-apple-macos"),
        ("x86", _) => Some("i386-unknown-linux-gnu"),
        ("x86_64", "PE") => Some("x86_64-pc-windows-msvc"),
        ("x86_64", "Mach-O") => Some("x86_64-apple-macos"),
        ("x86_64", _) => Some("x86_64-unknown-linux-gnu"),
        ("aarch64", "Mach-O") => Some("arm64-apple-macos"),
        ("aarch64", _) => Some("aarch64-unknown-linux-gnu"),
        _ => None,
    };
    let align8 = if arch == "x86" && !platform.starts_with("windows") { 4 } else { 8 };
    (target.map(str::to_string), Abi { pointer_width: pw, align8 })
}

pub fn generate(dir: &Path) -> Result<Header> {
    let project = read(dir, "project.json")?;
    let (target, abi) = target_of(&project, &read(dir, "symbols.json")?);
    let mut defs = Vec::new();
    for (file, svd) in [("types.json", false), ("svd-types.json", true)] {
        for rec in read(dir, file)?.as_array().cloned().unwrap_or_default() {
            let name = rec.get("name").and_then(Value::as_str).unwrap_or("").to_string();
            defs.push(Def { name, rec, svd, c: String::new() });
        }
    }
    let mut by_name: HashMap<String, Vec<usize>> = HashMap::new();
    for (i, d) in defs.iter().enumerate() {
        by_name.entry(d.name.clone()).or_default().push(i);
    }
    let mut g = Gen {
        defs,
        by_name,
        vocab: Vocab::load(dir)?,
        abi,
        taken: BTreeSet::new(),
        ordinary: BTreeSet::new(),
        forward: BTreeMap::new(),
        notes: BTreeMap::new(),
    };

    let mut tags: BTreeSet<String> = BTreeSet::new();
    for i in 0..g.defs.len() {
        let name = g.defs[i].name.clone();
        let mut c = ident(&name);
        if g.by_name[&name].len() > 1 {
            let id: String = g.defs[i].rec.get("id").and_then(Value::as_str).unwrap_or("").chars().take(8).collect();
            c = format!("{c}__{}", ident(&id));
        }
        let space = if g.defs[i].is_tag() { &mut tags } else { &mut g.ordinary };
        while !space.insert(c.clone()) {
            c.push('_');
        }
        if c != name {
            g.note("type names that are not C identifiers or are carried by several types, renamed", name);
        }
        g.defs[i].c = c;
    }
    for d in &g.defs {
        if !d.is_tag() && builtin_width(&d.c).is_some() {
            g.taken.insert(d.c.clone());
        }
    }
    for (signed, bits) in [(true, 8), (true, 16), (true, 32), (true, 64), (false, 8), (false, 16), (false, 32), (false, 64)] {
        g.ordinary.insert(format!("{}int{bits}_t", if signed { "" } else { "u" }));
    }

    let order: Vec<usize> = {
        let mut v: Vec<usize> = (0..g.defs.len()).collect();
        v.sort_by(|&a, &b| (g.defs[a].svd, &g.defs[a].name, &g.defs[a].c).cmp(&(g.defs[b].svd, &g.defs[b].name, &g.defs[b].c)));
        v
    };

    let mut body = String::new();
    let mut asserts = String::new();
    for &i in &order {
        if g.defs[i].kind() == "enum" {
            let (rec, at, c) = (g.defs[i].rec.clone(), g.defs[i].name.clone(), g.defs[i].c.clone());
            let (under, items) = g.enum_parts(&rec, &at);
            let _ = writeln!(body, "enum {c} : {under} {{\n    {}\n}};", items.join(",\n    "));
            let w = rec.get("width").and_then(Value::as_u64).unwrap_or(4);
            let _ = writeln!(asserts, "_Static_assert(sizeof(enum {c}) == {w}, \"{c}\");");
        }
    }

    let need: Vec<BTreeSet<usize>> = (0..g.defs.len())
        .map(|i| {
            let mut out = BTreeSet::new();
            let rec = &g.defs[i].rec;
            match g.defs[i].kind() {
                "typedef" => deps(&g, rec.get("type").unwrap_or(&Value::Null), false, &mut out),
                "enum" => {}
                _ => body_deps(&g, rec, &mut out),
            }
            out.remove(&i);
            out
        })
        .collect();
    fn visit(i: usize, need: &[BTreeSet<usize>], state: &mut [u8], out: &mut Vec<usize>, cycles: &mut Vec<usize>) {
        match state[i] {
            2 => return,
            1 => return cycles.push(i),
            _ => {}
        }
        state[i] = 1;
        for &j in &need[i] {
            visit(j, need, state, out, cycles);
        }
        state[i] = 2;
        out.push(i);
    }
    let mut state = vec![0u8; g.defs.len()];
    let mut emitted = Vec::new();
    let mut cycles = Vec::new();
    for &i in &order {
        if g.defs[i].kind() != "enum" {
            visit(i, &need, &mut state, &mut emitted, &mut cycles);
        }
    }
    for i in cycles {
        let n = g.defs[i].name.clone();
        g.note("types that need themselves complete: C cannot order them", n);
    }

    for i in emitted {
        let (rec, at, c) = (g.defs[i].rec.clone(), g.defs[i].name.clone(), g.defs[i].c.clone());
        let svd = if g.defs[i].svd { " /* svd */" } else { "" };
        match g.defs[i].kind() {
            "typedef" => {
                let t = rec.get("type").cloned().unwrap_or(Value::Null);
                let d = g.decl(&t, &c, &at, false);
                let _ = writeln!(body, "typedef {d};{svd}");
                let w = g.vocab.def_width(&rec);
                let sized = t.get("kind").and_then(Value::as_str) != Some("func") && t != "void";
                if w > 0 && sized {
                    let _ = writeln!(asserts, "_Static_assert(sizeof({c}) == {w}, \"{c}\");");
                }
            }
            "struct" | "union" | "class" => {
                let kind = if g.defs[i].kind() == "union" { "union" } else { "struct" };
                let (lines, packed, members) = g.layout(&rec, &at);
                let attrs = g.struct_attrs(&rec, packed, &at);
                let _ = writeln!(body, "{kind}{attrs} {c} {{{svd}");
                for l in lines {
                    let _ = writeln!(body, "    {l}");
                }
                let _ = writeln!(body, "}};");
                let size = rec.get("size").and_then(Value::as_u64).unwrap_or(0);
                let _ = writeln!(asserts, "_Static_assert(sizeof({kind} {c}) == {size}, \"{c}\");");
                for (m, off) in members {
                    let _ = writeln!(asserts, "_Static_assert(__builtin_offsetof({kind} {c}, {m}) == {off}, \"{c}.{m}\");");
                }
            }
            other => g.note(&format!("definitions of kind {other:?}, left out"), at),
        }
    }

    let mut fwd = String::new();
    for &i in &order {
        match g.defs[i].kind() {
            "struct" | "class" => {
                let _ = writeln!(fwd, "struct {};", g.defs[i].c);
            }
            "union" => {
                let _ = writeln!(fwd, "union {};", g.defs[i].c);
            }
            _ => {}
        }
    }
    for (spelled, class) in g.forward.clone() {
        match class.as_str() {
            "struct" | "class" | "union" => {
                let _ = writeln!(fwd, "{spelled};");
            }
            "enum" => g.note("undefined enums, used incomplete (clang accepts it as an extension)", spelled),
            _ => {
                let _ = writeln!(fwd, "typedef struct {spelled}__undefined {spelled};");
                g.note("undefined typedefs, declared as incomplete structs so pointers to them compile", spelled);
            }
        }
    }

    let mut text = String::new();
    let _ = writeln!(text, "/* Generated by `bndb types-h` from types.json and svd-types.json. Do not edit. */");
    if let Some(t) = &target {
        let _ = writeln!(text, "/* Layout for {t}: clang --target={t} -ffreestanding -fsyntax-only -std=c23 types.h */");
    }
    let _ = writeln!(text, "#pragma once\n");
    for (signed, bits) in [(true, 8), (true, 16), (true, 32), (true, 64), (false, 8), (false, 16), (false, 32), (false, 64)] {
        let plain = format!("{}int{bits}_t", if signed { "" } else { "u" });
        if !g.taken.contains(&plain) {
            let _ = writeln!(text, "typedef __{}INT{bits}_TYPE__ {plain};", if signed { "" } else { "U" });
        }
    }
    text.push('\n');
    text.push_str(&fwd);
    text.push('\n');
    text.push_str(&body);
    text.push('\n');
    text.push_str(&asserts);

    let notes = g
        .notes
        .iter()
        .map(|(what, ex)| {
            let uniq: Vec<&str> = ex.iter().map(String::as_str).collect::<BTreeSet<_>>().into_iter().take(4).collect();
            format!("types.h: {} x {what} (e.g. {})", ex.len(), uniq.join(", "))
        })
        .collect();
    Ok(Header { text, notes, target })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gen_for(types: Value) -> Header {
        let dir = std::env::temp_dir().join(format!("bndb-header-test-{}-{}", std::process::id(), types.to_string().len()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("types.json"), types.to_string()).unwrap();
        std::fs::write(dir.join("project.json"), r#"{"pointer_width": 4, "arch": "thumb2", "view": "Mapped"}"#).unwrap();
        let h = generate(&dir).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        h
    }

    #[test]
    fn struct_with_padding_and_asserts() {
        let h = gen_for(serde_json::json!([
            {"name": "node_t", "kind": "struct", "size": 12, "align": 4, "members": [
                {"off": 0, "name": "next", "type": {"ptr": "node_t"}},
                {"off": 8, "name": "flags", "type": "uint16_t"}]},
        ]));
        assert!(h.text.contains("struct node_t {\n    struct node_t *next;\n    uint8_t __pad_4[4];\n    uint16_t flags;\n    uint8_t __pad_a[2];\n};"), "{}", h.text);
        assert!(h.text.contains("_Static_assert(__builtin_offsetof(struct node_t, flags) == 8"));
    }

    #[test]
    fn misaligned_member_packs_the_struct() {
        let h = gen_for(serde_json::json!([
            {"name": "msg_t", "kind": "struct", "size": 6, "members": [
                {"off": 0, "name": "kind", "type": "uint16_t"},
                {"off": 2, "name": "len", "type": "uint32_t"}]},
        ]));
        assert!(h.text.contains("struct __attribute__((packed)) msg_t {"), "{}", h.text);
    }

    #[test]
    fn typedef_follows_what_it_needs_and_enums_have_a_width() {
        let h = gen_for(serde_json::json!([
            {"name": "a_t", "kind": "typedef", "type": {"array": "b_t", "count": 2}},
            {"name": "b_t", "kind": "typedef", "type": "mode_e"},
            {"name": "mode_e", "kind": "enum", "width": 1, "signed": true, "members": [{"name": "M_NEG", "value": 255}]},
        ]));
        let a = h.text.find("typedef b_t a_t[2];").unwrap();
        let b = h.text.find("typedef enum mode_e b_t;").unwrap();
        assert!(b < a);
        assert!(h.text.contains("enum mode_e : int8_t {\n    M_NEG = -1\n};"), "{}", h.text);
    }

    #[test]
    fn bit_fields_are_placed_by_bit_whatever_their_order() {
        let h = gen_for(serde_json::json!([
            {"name": "ctrl_t", "kind": "struct", "size": 1, "members": [
                {"off": 0, "name": "hi", "type": "uint8_t", "bit_pos": 6, "bit_width": 2},
                {"off": 0, "name": "lo", "type": "uint8_t", "bit_pos": 0, "bit_width": 3}]},
        ]));
        assert!(
            h.text.contains("uint8_t lo : 3;\n    __UINT32_TYPE__ : 3;\n    uint8_t hi : 2;"),
            "{}",
            h.text
        );
    }

    #[test]
    fn what_c_cannot_say_is_noted() {
        let h = gen_for(serde_json::json!([
            {"name": "x t", "kind": "struct", "size": 3, "members": [{"off": 0, "name": "v", "type": "uint24_t"}]},
        ]));
        assert!(h.text.contains("struct x_t {"));
        assert!(h.text.contains("uint8_t v[3];"));
        assert!(h.notes.iter().any(|n| n.contains("uint24_t: C has no such type")));
        assert!(h.notes.iter().any(|n| n.contains("renamed")));
    }
}
