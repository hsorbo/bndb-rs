//! `bndb export`: one snapshot of a database as a folder of plain text files.

pub mod check;
pub mod header;
pub mod history;
pub mod j;
pub mod types;

use anyhow::{anyhow, Context, Result};
use bndb_rs::{comments::unescape, functype, parse_json, Bndb};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::sha256;
use j::{lines_file, object_file, J};
use types::{referenced_ids, Regs, Sink, TypeCtx};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rule {
    Export(&'static str),
    Derived(&'static str),
    Ui(&'static str),
    Vacant(&'static str),
}

pub const VIEW_FIELDS: &[(&str, Rule)] = &[
    ("symbols", Rule::Export("symbols.json: user symbols")),
    ("functions", Rule::Export("symbols.json: one record per function, with its prototype")),
    ("data_vars", Rule::Export("symbols.json: user data variables")),
    ("types_by_id", Rule::Export("types.json, svd-types.json: user types")),
    ("auto_types_by_id", Rule::Export(
        "types.json, svd-types.json: only the auto types user state refers to, marked auto",
    )),
    ("comments", Rule::Export("comments.json")),
    ("memory_map", Rule::Export("project.json memory_map, memory/*.bin")),
    ("segments", Rule::Export("project.json segments: user-defined ones")),
    ("sections", Rule::Export("project.json sections: user-defined ones")),
    ("blacklist_func_starts", Rule::Export(
        "project.json function_blacklist: starts a user removed a function from",
    )),
    ("blacklist_data_var_starts", Rule::Export(
        "project.json data_var_blacklist: starts a user removed a data variable from",
    )),
    ("workflow_machine", Rule::Export("settings.json: workflow activity overrides")),
    ("auto_symbols", Rule::Derived("names the loader or analysis made")),
    ("auto_data_vars", Rule::Derived("types analysis inferred at addresses")),
    ("auto_data_tags", Rule::Derived("tags analysis attached to addresses")),
    ("tags", Rule::Derived(
        "tag objects; user state reaches them only through data_tags and a function's \
         address_tags/function_tags, which are checked on their own",
    )),
    ("tag_types", Rule::Derived("tag type catalogue: the built-in set and the ones analysis adds")),
    ("ArchitectureEnumTranslation", Rule::Derived(
        "register numbering of the build that saved; registers are written by name",
    )),
    ("associated_type_ids", Rule::Derived("name/uuid bookkeeping; types are referenced by name")),
    ("analysis_state", Rule::Derived("analysis progress")),
    ("has_initial_analysis", Rule::Derived("analysis progress")),
    ("initialized_platforms", Rule::Derived("platforms analysis set up")),
    ("platform_types", Rule::Derived("platforms whose types were loaded")),
    ("syscall_library_map", Rule::Derived("platform syscall tables")),
    ("type_container_id", Rule::Derived("uuid of the view's type container")),
    ("debug_info", Rule::Derived("debug information parsed from the file or a sidecar")),
    ("global_ptr_value", Rule::Derived("global pointer value analysis settled on")),
    ("global_ptr_value_confidence", Rule::Derived("confidence of the above")),
    ("default_global_ptr_values", Rule::Derived("global pointer values analysis found")),
    ("global_ptr_values", Rule::Vacant(
        "global pointer values set over the defaults (equal to default_global_ptr_values)",
    )),
    ("function_analysis_update_disabled", Rule::Vacant("user switch: stop updating functions")),
    ("data_tags", Rule::Export("tags.json, kind data")),
    ("user_data_refs", Rule::Vacant("user-added data cross references")),
    ("external_libraries", Rule::Derived(
        "libraries the loader recorded from the import table (a user-made one cannot be told apart)",
    )),
    ("external_locations", Rule::Derived(
        "import-to-library links the loader recorded (a user-made one cannot be told apart)",
    )),
    ("platform_type_mapping", Rule::Derived("type remapping the platform sets up (va_list)")),
    ("type_archive_mapping", Rule::Vacant("attached type archives")),
    ("type_lib_mapping", Rule::Derived(
        "type libraries the platform loaded and the objects matched in them; the libraries are \
         named in a note",
    )),
    ("root_component", Rule::Vacant("user components (folders of functions and data)")),
    ("value_store", Rule::Export("metadata.json: view metadata (debugger breakpoints and settings, script-stored keys)")),
];

pub const FUNCTION_KEYS: &[(&str, Rule)] = &[
    ("comment", Rule::Export("comments.json, kind function")),
    ("comments", Rule::Export("comments.json, kind instruction")),
    ("vars", Rule::Export("functions.json vars: user variable names and types")),
    ("integer_display_types", Rule::Export("functions.json display")),
    ("integer_display_type_enum_types", Rule::Export("functions.json display: the enum used")),
    ("function_settings", Rule::Export("functions.json settings")),
    ("analysis_skip", Rule::Export("functions.json analysis_skip, where not \"default\"")),
    ("inline_during_analysis", Rule::Export("functions.json inline, where set")),
    ("inline_during_analysis_enum", Rule::Export("functions.json inline, where set")),
    ("type_info", Rule::Derived(
        "the user/analysis override of the prototype; symbols.json carries the prototype \
         analysis settled on, which has absorbed it",
    )),
    ("pure", Rule::Derived("part of the prototype in symbols.json")),
    ("returns", Rule::Derived("part of the prototype in symbols.json (noreturn)")),
    ("analysis_skip_reason", Rule::Derived("why analysis skipped the function")),
    ("total_time", Rule::Derived("analysis time (older builds)")),
    ("global_ptr_value", Rule::Derived("global pointer value analysis found (older builds)")),
    ("reg_values_at_exit", Rule::Derived("register values analysis found at exit")),
    ("eliminated_reg_params", Rule::Derived("parameters analysis eliminated")),
    ("uses_incoming_global_ptr", Rule::Derived("analysis result")),
    ("imported_type", Rule::Derived("a type applied from a type library or signature match")),
    ("imported_type_variables", Rule::Derived("variables of the imported type")),
    ("value_store", Rule::Derived("function metadata: the WARP guid analysis computed")),
    ("address_tags", Rule::Export("tags.json, kind address")),
    ("function_tags", Rule::Export("tags.json, kind function")),
    ("basic_block_highlight", Rule::Vacant("block highlight colours")),
    ("instr_highlight", Rule::Vacant("instruction highlight colours")),
    ("call_reg_stack_adjust", Rule::Vacant("user register stack adjustment at call sites")),
    ("call_stack_adjust", Rule::Vacant("user stack adjustment at call sites")),
    ("call_type_adjust", Rule::Vacant("user call type overrides at call sites")),
    ("early_return", Rule::Vacant("user early-return marks")),
    ("expr_folding", Rule::Vacant("user expression folding choices")),
    ("forced_variable_versions", Rule::Vacant("user forced SSA variable versions")),
    ("global_ptr_values", Rule::Vacant("user global pointer values")),
    ("goto_labels", Rule::Vacant("user goto label names")),
    ("indirect_branches", Rule::Vacant("user indirect branch targets")),
    ("inverted_conditions", Rule::Vacant("user inverted conditions")),
    ("merged_vars", Rule::Vacant("user merged variables")),
    ("split_vars", Rule::Vacant("user split variables")),
    ("switch_recovery", Rule::Vacant("user switch recovery choices")),
    ("user_refs", Rule::Vacant("user code cross references")),
    ("user_type_refs", Rule::Vacant("user type cross references")),
    ("user_type_field_refs_v2", Rule::Vacant("user type field cross references")),
    ("user_variable_values", Rule::Vacant("user-asserted variable values")),
    ("var_dead_store", Rule::Vacant("user dead store choices")),
    ("var_field_resolution_info", Rule::Vacant("user field resolution choices")),
    ("workflow_machine", Rule::Vacant("per-function workflow activity overrides")),
];

pub const GLOBALS: &[(&str, Rule)] = &[
    ("filename", Rule::Export("project.json binary.path")),
    ("version", Rule::Export("project.json database.format")),
    ("original_version", Rule::Export("project.json database.original_format, where it differs")),
    ("current", Rule::Derived("which snapshot was saved last; the export names the snapshot it read")),
    ("ui.navigation", Rule::Ui("navigation history of the UI")),
];

fn rule_of(table: &[(&str, Rule)], name: &str) -> Option<Rule> {
    table.iter().find(|(n, _)| *n == name).map(|(_, r)| *r)
}

#[derive(Debug, Clone)]
pub struct Row {
    pub rule: Option<Rule>,
    pub seen: usize,
    pub nonempty: usize,
    pub note: String,
}

#[derive(Default, Debug)]
pub struct Coverage {
    pub rows: BTreeMap<(String, String), Row>,
    pub unknown: Vec<J>,
    pub notes: Vec<String>,
}

impl Coverage {
    fn see(&mut self, scope: &str, name: &str, rule: Option<Rule>, nonempty: bool) {
        let row = self.rows.entry((scope.into(), name.into())).or_insert(Row {
            rule,
            seen: 0,
            nonempty: 0,
            note: String::new(),
        });
        row.seen += 1;
        if nonempty {
            row.nonempty += 1;
        }
    }

    fn unknown(&mut self, scope: &str, name: &str, at: &str, value: &Value) {
        self.see(scope, name, None, true);
        self.unknown.push(
            J::obj()
                .with("scope", scope)
                .with("name", name)
                .with("at", at)
                .with("value", J::verbatim(value)),
        );
    }

    fn issue(&mut self, what: &str, at: &str) {
        self.see("issue", what, None, true);
        self.unknown.push(J::obj().with("scope", "issue").with("name", what).with("at", at));
    }

    pub fn unknown_count(&self) -> usize {
        self.rows.values().filter(|r| r.rule.is_none()).map(|r| r.nonempty).sum()
    }

    pub fn report(&self) -> Vec<String> {
        let mut lines = Vec::new();
        let state = |r: &Row| match r.rule {
            Some(Rule::Export(_)) => "exported",
            Some(Rule::Derived(_)) => "derived",
            Some(Rule::Ui(_)) => "ui",
            Some(Rule::Vacant(_)) => "empty",
            None => "UNKNOWN",
        };
        for ((scope, name), r) in &self.rows {
            let what = match r.rule {
                Some(Rule::Export(s) | Rule::Derived(s) | Rule::Ui(s) | Rule::Vacant(s)) => s,
                None => "",
            };
            lines.push(format!(
                "{:<8}  {:<17}  {:<36}  {:>6} seen {:>6} with content  {}{}",
                state(r),
                scope,
                name,
                r.seen,
                r.nonempty,
                what,
                r.note
            ));
        }
        for n in &self.notes {
            lines.push(format!("note: {n}"));
        }
        lines.push(format!("unknown items with content: {}", self.unknown_count()));
        lines
    }
}

pub struct Export {
    pub files: BTreeMap<String, Vec<u8>>,
    pub coverage: Coverage,
    pub functions: usize,
}

pub fn vacant(v: &Value) -> bool {
    match v {
        Value::Null => true,
        Value::Bool(b) => !b,
        Value::Number(n) => n.as_f64() == Some(0.0),
        Value::String(s) => s.is_empty(),
        Value::Array(a) => a.iter().all(vacant),
        Value::Object(o) => o.values().all(vacant),
    }
}

fn field_vacant(name: &str, v: &Value, fields: &HashMap<String, Value>, view: &str) -> bool {
    match name {
        "root_component" => ["components", "dataVariables", "functions"]
            .iter()
            .all(|k| v.get(*k).is_none_or(vacant)),
        "value_store" => typed_vacant(v),
        "global_ptr_values" => {
            Some(v) == fields.get(&format!("{view}/default_global_ptr_values")) || vacant(v)
        }
        "memory_map" => v
            .get("memory_regions")
            .and_then(Value::as_array)
            .is_none_or(|rs| rs.iter().all(|r| r.get("region").and_then(|g| g.get("segment")).is_some())),
        _ => vacant(v),
    }
}

fn typed_vacant(v: &Value) -> bool {
    match v {
        Value::Object(o) => o.iter().all(|(k, v)| k == "type" || typed_vacant(v)),
        Value::Array(a) => a.iter().all(typed_vacant),
        other => vacant(other),
    }
}

pub fn unescape_bytes(s: &str) -> Result<Vec<u8>> {
    let raw = s.as_bytes();
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if raw[i] != b'\\' {
            out.push(raw[i]);
            i += 1;
            continue;
        }
        let next = *raw.get(i + 1).ok_or_else(|| anyhow!("databuffer ends in a backslash"))?;
        let (byte, width) = match next {
            b'n' => (b'\n', 2),
            b'r' => (b'\r', 2),
            b't' => (b'\t', 2),
            b'0' => (0, 2),
            c @ (b'\'' | b'"' | b'\\') => (c, 2),
            b'x' => {
                let hex = raw.get(i + 2..i + 4).ok_or_else(|| anyhow!("truncated \\x escape"))?;
                let hex = std::str::from_utf8(hex)?;
                (u8::from_str_radix(hex, 16).map_err(|_| anyhow!("bad \\x escape {hex}"))?, 4)
            }
            other => return Err(anyhow!("unknown escape \\{}", other as char)),
        };
        out.push(byte);
        i += width;
    }
    Ok(out)
}

#[derive(Clone, Copy)]
pub struct Addr {
    digits: usize,
}

impl Addr {
    pub fn fmt(&self, a: u64) -> String {
        format!("0x{a:0width$x}", width = self.digits)
    }
}

struct FuncIn {
    addr: u64,
    platform: String,
    arch: String,
    auto: bool,
    data: Option<Value>,
    proto: Option<(Value, Vec<Option<Value>>)>,
    described: Option<functype::Prototype>,
}

impl Regs {
    fn var(&self, arch: &str, v: &Value, cov: &mut Coverage, at: &str) -> J {
        let kind = v.get("type").and_then(Value::as_str).unwrap_or("");
        let index = v.get("index").and_then(Value::as_i64).unwrap_or(0);
        let storage = v.get("storage").and_then(Value::as_i64).unwrap_or(0);
        let mut out = match kind {
            "reg" if storage & 0x8000_0000 != 0 && storage <= 0xffff_ffff => {
                J::obj().with("temp", storage & 0x7fff_ffff)
            }
            "reg" => match self.reg(arch, storage) {
                Some(name) => J::obj().with("reg", name),
                None => {
                    cov.issue("register number with no name in the translation table", at);
                    J::obj().with("reg_number", storage)
                }
            },
            "stack" => J::obj().with("stack", storage),
            "flag" => J::obj().with("flag", storage),
            other => {
                cov.issue(&format!("variable of source type {other:?}"), at);
                J::obj().with("unknown", J::verbatim(v))
            }
        };
        if let Some(o) = v.as_object() {
            if o.keys().any(|k| !matches!(k.as_str(), "type" | "index" | "storage")) {
                cov.issue("variable identity with extra keys", at);
            }
        }
        if index != 0 {
            out.push("index", index);
        }
        out
    }
}

type FuncFields<'a> = (Option<&'a Vec<u8>>, Option<&'a Vec<u8>>);

type TagKey = (u64, String, u64, String, String);

pub fn export(db: &Bndb, snapshot: i64, view: &str) -> Result<Export> {
    let raw: HashMap<String, Vec<u8>> = db.fields(snapshot, "")?.into_iter().collect();
    export_fields(db, snapshot, view, &raw, &Memo::default())
}

type CacheFacts = (Option<i64>, Option<String>);

#[derive(Default)]
pub struct Memo {
    build: std::cell::OnceCell<std::result::Result<Option<CacheFacts>, String>>,
    binary: std::cell::RefCell<HashMap<i64, Option<(u64, String)>>>,
    first_pieces: std::cell::OnceCell<Option<Vec<(u64, i64)>>>,
}

pub fn export_fields(
    db: &Bndb,
    snapshot: i64,
    view: &str,
    raw: &HashMap<String, Vec<u8>>,
    memo: &Memo,
) -> Result<Export> {
    let mut cov = Coverage::default();
    let func_prefix = format!("{view}/func_");

    let mut fields: HashMap<String, Value> = HashMap::new();
    for (name, bytes) in raw {
        if name.contains("/func_") {
            continue;
        }
        let v: Value = parse_json(bytes).with_context(|| format!("parsing field {name}"))?;
        fields.insert(name.clone(), v);
    }
    let field = |name: &str| fields.get(&format!("{view}/{name}"));

    let settings = fields.get("Raw/bvt_settings").cloned().unwrap_or(Value::Null);
    let view_settings = settings.get(view).cloned().unwrap_or(Value::Null);
    let base = view_settings.get("loader.imageBase").and_then(Value::as_u64).unwrap_or(0);
    if base != db.image_base(snapshot, view)? {
        return Err(anyhow!("image base disagrees with the library's reading"));
    }
    let default_platform =
        view_settings.get("loader.platform").and_then(Value::as_str).map(str::to_string);

    let listed: Vec<Value> = field("functions")
        .and_then(Value::as_array)
        .cloned()
        .ok_or_else(|| anyhow!("{view}/functions is missing; this build is not handled"))?;
    let mut arch_of_default: BTreeSet<String> = BTreeSet::new();
    for f in &listed {
        if f.get("platform").and_then(Value::as_str) == default_platform.as_deref() {
            if let Some(a) = f.get("arch").and_then(Value::as_str) {
                arch_of_default.insert(a.to_string());
            }
        }
    }
    let arch = match arch_of_default.len() {
        1 => arch_of_default.into_iter().next(),
        0 => None,
        _ => {
            cov.notes.push(format!(
                "functions of the default platform have several architectures: {arch_of_default:?}"
            ));
            None
        }
    };
    let mut pw = arch.as_deref().and_then(types::pointer_width);
    if default_platform.is_none() {
        cov.notes.push(
            "the database records no default platform for the view (no loader.platform setting); every function record carries its platform".into(),
        );
    }
    if pw.is_none() {
        let widths: BTreeSet<Option<u64>> = listed
            .iter()
            .map(|f| f.get("arch").and_then(Value::as_str).and_then(types::pointer_width))
            .collect();
        if let [Some(w)] = widths.into_iter().collect::<Vec<_>>()[..] {
            pw = Some(w);
            cov.notes.push(format!("pointer_width {w} is the one every function's architecture has"));
        }
    }
    let addr = Addr { digits: if pw == Some(8) { 16 } else { 8 } };
    let regs = Regs::parse(field("ArchitectureEnumTranslation"));

    let mut all_types: Vec<bndb_rs::Type> = Vec::new();
    for (name, auto) in ["types_by_id", "auto_types_by_id"].into_iter().zip([false, true]) {
        if let Some(b) = raw.get(&format!("{view}/{name}")) {
            let types: Vec<bndb_rs::Type> = parse_json(b).with_context(|| format!("parsing {view}/{name}"))?;
            all_types.extend(types.into_iter().map(|mut t| {
                t.auto = auto;
                t
            }));
        }
    }
    let printer = bndb_rs::ctype::TypePrinter::new(&all_types);
    let lib_regs = functype::Registers::parse(field("ArchitectureEnumTranslation").unwrap_or(&Value::Null));

    let mut funcs: Vec<FuncIn> = Vec::new();
    let mut func_fields: BTreeMap<(u64, String), FuncFields> = BTreeMap::new();
    for (name, bytes) in raw {
        let Some(rest) = name.strip_prefix(&func_prefix) else {
            if name.contains("/func_") {
                cov.see("field", &generic_name(name), None, true);
                cov.unknown.push(J::obj().with("scope", "field").with("name", name.as_str()));
            }
            continue;
        };
        let (key, which) = match rest.rsplit_once('/') {
            Some(x) => x,
            None => {
                cov.see("field", &generic_name(name), None, true);
                continue;
            }
        };
        let Some((platform, hex)) = key.rsplit_once('_') else { continue };
        let Ok(rel) = u64::from_str_radix(hex, 16) else {
            cov.see("field", &generic_name(name), None, true);
            continue;
        };
        let e = func_fields.entry((rel + base, platform.to_string())).or_insert((None, None));
        match which {
            "data" => e.0 = Some(bytes),
            "analysis" => e.1 = Some(bytes),
            _ => {
                cov.see("field", &format!("{view}/func_*/{which}"), None, true);
                cov.unknown.push(J::obj().with("scope", "field").with("name", name.as_str()));
            }
        }
    }
    let listed_at: HashMap<(u64, String), &Value> = listed
        .iter()
        .filter_map(|f| Some(((f.get("addr")?.as_u64()? + base, f.get("platform")?.as_str()?.to_string()), f)))
        .collect();
    for ((at, platform), (data, analysis)) in &func_fields {
        let at = *at;
        let entry = listed_at.get(&(at, platform.clone()));
        let data: Option<Value> = data
            .map(|b| parse_json(b))
            .transpose()
            .with_context(|| format!("parsing data of function {at:#x}"))?;
        let mut proto = None;
        let mut described = None;
        if let Some(b) = analysis {
            let a: Value = parse_json(b).with_context(|| format!("parsing analysis of {at:#x}"))?;
            described = functype::describe(&printer, &lib_regs, &a, platform);
            if let Some(info) = a.get("type_info") {
                let vars = param_vars(info)
                    .into_iter()
                    .map(|key| match_var(&a, key).cloned())
                    .collect();
                proto = Some((info.clone(), vars));
            }
            cov.see("function analysis", "func_*/analysis", Some(Rule::Derived(
                "analysis output; type_info and auto_vars are read for the prototype in symbols.json",
            )), true);
        }
        let f_arch = entry
            .and_then(|e| e.get("arch"))
            .and_then(Value::as_str)
            .or_else(|| proto.as_ref().and_then(|(i, _)| i.get("arch")).and_then(Value::as_str))
            .unwrap_or(platform)
            .to_string();
        funcs.push(FuncIn {
            addr: at,
            platform: platform.clone(),
            arch: f_arch,
            auto: entry.and_then(|e| e.get("auto")).and_then(Value::as_bool).unwrap_or(true),
            data,
            proto,
            described,
        });
    }
    for key in listed_at.keys() {
        if !func_fields.contains_key(key) {
            cov.issue("function listed without fields", &format!("{} {}", addr.fmt(key.0), key.1));
        }
    }

    let user_types: Vec<&bndb_rs::Type> = all_types.iter().filter(|t| !t.auto).collect();
    let type_by_id: HashMap<&str, &bndb_rs::Type> = {
        let mut m = HashMap::new();
        for t in &all_types {
            m.entry(t.id.as_str()).or_insert(t);
        }
        m
    };
    let mut wanted: BTreeSet<String> = user_types.iter().map(|t| t.id.clone()).collect();
    let mut seeds: BTreeSet<String> = BTreeSet::new();
    for t in &user_types {
        referenced_ids(&t.definition, &mut seeds);
    }
    let user_vars: Vec<Value> = field("data_vars").and_then(Value::as_array).cloned().unwrap_or_default();
    for v in &user_vars {
        referenced_ids(v.get("type").unwrap_or(&Value::Null), &mut seeds);
    }
    for f in &funcs {
        if let Some(d) = &f.data {
            for v in d.get("vars").and_then(|v| v.get("list")).and_then(Value::as_array).into_iter().flatten() {
                referenced_ids(v.get("type").unwrap_or(&Value::Null), &mut seeds);
            }
            for e in d.get("integer_display_type_enum_types").and_then(Value::as_array).into_iter().flatten() {
                if let Some(id) = e.get("typeID").and_then(Value::as_str) {
                    seeds.insert(id.to_string());
                }
            }
        }
        if let Some((info, vars)) = &f.proto {
            referenced_ids(info.get("return_type").unwrap_or(&Value::Null), &mut seeds);
            for v in vars.iter().flatten() {
                referenced_ids(v.get("type").unwrap_or(&Value::Null), &mut seeds);
            }
        }
    }
    let mut ids_by_name: HashMap<String, Vec<&str>> = HashMap::new();
    for t in &all_types {
        ids_by_name.entry(t.name()).or_default().push(&t.id);
    }
    let mut queue: Vec<String> = seeds.into_iter().collect();
    while let Some(id) = queue.pop() {
        let by_name = |n: &str| match ids_by_name.get(n).map(Vec::as_slice) {
            Some([only]) => Some(only.to_string()),
            _ => None,
        };
        let id = match (id.strip_prefix("name:"), id.split_once('\u{1f}')) {
            (Some(n), _) => match by_name(n) {
                Some(id) => id,
                None => continue,
            },
            (None, Some((i, n))) if !type_by_id.contains_key(i) => match by_name(n) {
                Some(id) => id,
                None => continue,
            },
            (None, Some((i, _))) => i.to_string(),
            (None, None) => id,
        };
        if let Some(t) = type_by_id.get(id.as_str()) {
            if wanted.insert(id.clone()) {
                let mut more = BTreeSet::new();
                referenced_ids(&t.definition, &mut more);
                queue.extend(more.into_iter().filter(|m| !wanted.contains(m.split('\u{1f}').next().unwrap_or(m))));
            }
        }
    }
    let names: Vec<(String, String)> = all_types.iter().map(|t| (t.id.clone(), t.name())).collect();
    let ctx = TypeCtx::new(&names, &wanted, pw, arch.clone()).with_regs(regs.clone());
    for n in ctx.collisions() {
        cov.notes.push(format!("type name {n:?} is carried by more than one type; references to it carry the uuid"));
    }
    for n in ctx.taken_builtins() {
        cov.notes.push(format!("a named type is called {n:?}, which is also a builtin; the builtin is written {{\"builtin\": {n:?}}}"));
    }

    let mut type_records: Vec<(bool, String, String, J)> = Vec::new();
    let mut forward: BTreeSet<String> = BTreeSet::new();
    for id in &wanted {
        let Some(t) = type_by_id.get(id.as_str()) else { continue };
        let mut sink = Sink::default();
        let rec = ctx.definition(id, &t.name(), &t.definition, t.auto, &mut sink);
        drain(&mut cov, sink, &format!("type {}", t.name()), &mut forward);
        type_records.push((id.starts_with("SVD:"), t.name(), id.clone(), rec));
    }
    type_records.sort_by(|a, b| (&a.1, &a.2).cmp(&(&b.1, &b.2)));
    let user_type_count = user_types.len();
    let auto_type_count = wanted.len() - user_type_count;

    let sections: Vec<Value> = field("sections").and_then(Value::as_array).cloned().unwrap_or_default();
    let mut peripherals: Vec<(u64, u64, String)> = sections
        .iter()
        .filter(|s| s.get("type").and_then(Value::as_str) == Some("peripheral"))
        .filter_map(|s| {
            let start = s.get("start")?.as_u64()? + base;
            Some((start, start + s.get("length")?.as_u64()?, s.get("name")?.as_str()?.to_string()))
        })
        .collect();
    peripherals.sort();
    let peripherals = Peripherals(peripherals);
    let peripheral_at = |a: u64| peripherals.at(a);

    let user_syms: Vec<Value> = field("symbols").and_then(Value::as_array).cloned().unwrap_or_default();
    let mut syms_at: BTreeMap<u64, Vec<&Value>> = BTreeMap::new();
    for s in &user_syms {
        let Some(a) = s.get("addr").and_then(Value::as_u64) else {
            cov.issue("user symbol without an address", "symbols");
            continue;
        };
        syms_at.entry(a + base).or_default().push(s);
    }
    let mut vars_at: BTreeMap<u64, Vec<&Value>> = BTreeMap::new();
    for v in &user_vars {
        let Some(a) = v.get("address").and_then(Value::as_u64) else {
            cov.issue("user data variable without an address", "data_vars");
            continue;
        };
        vars_at.entry(a + base).or_default().push(v);
    }
    let mut funcs_at: BTreeMap<u64, Vec<&FuncIn>> = BTreeMap::new();
    for f in &funcs {
        funcs_at.entry(f.addr).or_default().push(f);
    }
    let mut addrs: BTreeSet<u64> = BTreeSet::new();
    addrs.extend(funcs_at.keys());
    addrs.extend(syms_at.keys());
    addrs.extend(vars_at.keys());

    let mut symbol_records: Vec<J> = Vec::new();
    let mut sym_issues: Vec<(String, String)> = Vec::new();
    for &a in &addrs {
        let mut syms: Vec<&Value> = syms_at.get(&a).cloned().unwrap_or_default();
        let at = addr.fmt(a);
        for f in funcs_at.get(&a).into_iter().flatten() {
            let mut rec = J::obj().with("addr", at.as_str()).with("kind", "function");
            let code: Vec<usize> = syms
                .iter()
                .enumerate()
                .filter(|(_, s)| s.get("type").and_then(Value::as_str) != Some("data"))
                .map(|(i, _)| i)
                .collect();
            if code.len() > 1 {
                sym_issues.push(("several user code symbols at one address".into(), at.clone()));
            }
            if let Some(&i) = code.first() {
                let s = syms.remove(i);
                symbol_fields(&mut rec, s, "func");
            }
            if default_platform.as_deref() != Some(f.platform.as_str()) {
                rec.push("platform", f.platform.as_str());
            }
            if Some(f.arch.as_str()) != arch.as_deref()
                && default_platform.as_deref() == Some(f.platform.as_str())
            {
                rec.push("arch", f.arch.as_str());
            }
            if !f.auto {
                rec.push("user", true);
            }
            if let Some((info, vars)) = &f.proto {
                let mut sink = Sink::default();
                let p = function_prototype(&ctx, &regs, &f.arch, info, vars, &mut sink, &mut cov, &at);
                drain(&mut cov, sink, &format!("prototype {at}"), &mut forward);
                rec.push("proto", p);
            }
            if f.described.as_ref().is_some_and(|d| d.annotated) {
                rec.push("annotated", true);
            }
            if let Some(p) = peripheral_at(a) {
                rec.push("peripheral", p);
            }
            symbol_records.push(rec);
        }
        let vars: Vec<&Value> = vars_at.get(&a).cloned().unwrap_or_default();
        if vars.len() > 1 {
            sym_issues.push(("several user data variables at one address".into(), at.clone()));
        }
        syms.sort_by_key(|s| s.get("type").and_then(Value::as_str) != Some("data"));
        let mut used_var = false;
        for s in syms {
            let kind = s.get("type").and_then(Value::as_str).unwrap_or("?").to_string();
            let mut rec = J::obj().with("addr", at.as_str()).with("kind", kind.as_str());
            symbol_fields(&mut rec, s, &kind);
            if kind == "data" && !used_var {
                if let Some(v) = vars.first() {
                    data_var_fields(&ctx, &mut rec, v, &mut cov, &at, &mut forward);
                    used_var = true;
                }
            }
            if let Some(p) = peripheral_at(a) {
                rec.push("peripheral", p);
            }
            symbol_records.push(rec);
        }
        if !used_var {
            if let Some(v) = vars.first() {
                let mut rec = J::obj().with("addr", at.as_str()).with("kind", "data");
                data_var_fields(&ctx, &mut rec, v, &mut cov, &at, &mut forward);
                if let Some(p) = peripheral_at(a) {
                    rec.push("peripheral", p);
                }
                symbol_records.push(rec);
            }
        }
        if vars.len() > 1 {
            for v in &vars[1..] {
                cov.unknown("issue", "several user data variables at one address", &at, v);
            }
        }
    }
    for (what, at) in sym_issues {
        cov.issue(&what, &at);
    }

    let mut comment_records: Vec<(u64, u8, u64, J)> = Vec::new();
    for c in field("comments").and_then(Value::as_array).into_iter().flatten() {
        let (Some(a), Some(text)) =
            (c.get("addr").and_then(Value::as_u64), c.get("text").and_then(Value::as_str))
        else {
            cov.unknown("issue", "view comment without address or text", "comments", c);
            continue;
        };
        let a = a + base;
        let mut rec = J::obj().with("addr", addr.fmt(a)).with("kind", "view").with("text", unescape(text));
        if let Some(p) = peripheral_at(a) {
            rec.push("peripheral", p);
        }
        comment_records.push((a, 0, 0, rec));
    }

    let tag_types = TagTypes::parse(field("tag_types"));
    let mut tags = Tags::default();
    for t in field("data_tags").and_then(Value::as_array).into_iter().flatten() {
        let a = t.get("addr").and_then(Value::as_u64).unwrap_or(0) + base;
        check_object_keys(t, &["addr", "tags"], &mut cov, "data tag");
        for tag in t.get("tags").and_then(Value::as_array).into_iter().flatten() {
            tags.add(&tag_types, a, "data", None, tag, addr, &mut cov);
        }
    }

    let mut function_records: Vec<J> = Vec::new();
    for f in &funcs {
        let at = addr.fmt(f.addr);
        let Some(d) = &f.data else { continue };
        let Some(obj) = d.as_object() else {
            cov.unknown("function data", "(not an object)", &at, d);
            continue;
        };
        let mut rec = J::obj().with("addr", at.as_str());
        let other_platform = (default_platform.as_deref() != Some(f.platform.as_str())).then_some(f.platform.as_str());
        if let Some(p) = other_platform {
            rec.push("platform", p);
        }
        let mut has = false;
        for (key, v) in obj {
            if key.ends_with("_confidence") {
                continue;
            }
            let rule = rule_of(FUNCTION_KEYS, key);
            let nonempty = match key.as_str() {
                "analysis_skip" => v.as_str() != Some("default"),
                "vars" => v.get("list").is_some_and(|l| !vacant(l)) || v.get("ignore_disjoint_uses").is_some_and(|l| !vacant(l)),
                "workflow_machine" => !typed_vacant(v),
                _ => !vacant(v),
            };
            match rule {
                None => {
                    if nonempty {
                        cov.unknown("function data", key, &at, v);
                    } else {
                        cov.see("function data", key, None, false);
                    }
                    continue;
                }
                Some(Rule::Vacant(_)) if nonempty => {
                    cov.unknown("function data", key, &at, v);
                    continue;
                }
                Some(r) => cov.see("function data", key, Some(r), nonempty),
            }
            if !nonempty {
                continue;
            }
            match key.as_str() {
                "comment" => {
                    let text = v.as_str().unwrap_or("");
                    let mut c = J::obj().with("addr", at.as_str()).with("kind", "function");
                    if let Some(p) = other_platform {
                        c.push("platform", p);
                    }
                    c.push("text", unescape(text));
                    if let Some(p) = peripheral_at(f.addr) {
                        c.push("peripheral", p);
                    }
                    comment_records.push((f.addr, 1, f.addr, c));
                }
                "comments" => {
                    for c in v.as_array().into_iter().flatten() {
                        let (Some(ca), Some(text)) =
                            (c.get("addr").and_then(Value::as_u64), c.get("text").and_then(Value::as_str))
                        else {
                            cov.unknown("issue", "function comment without address or text", &at, c);
                            continue;
                        };
                        let ca = ca + base;
                        let mut rec = J::obj()
                            .with("addr", addr.fmt(ca))
                            .with("kind", "instruction")
                            .with("function", at.as_str());
                        if let Some(p) = other_platform {
                            rec.push("platform", p);
                        }
                        rec.push("text", unescape(text));
                        if let Some(p) = peripheral_at(ca) {
                            rec.push("peripheral", p);
                        }
                        comment_records.push((ca, 2, f.addr, rec));
                    }
                }
                "address_tags" => {
                    for t in v.as_array().into_iter().flatten() {
                        check_object_keys(t, &["addr", "arch", "tags"], &mut cov, "address tag");
                        let ta = t.get("addr").and_then(Value::as_u64).unwrap_or(0) + base;
                        for tag in t.get("tags").and_then(Value::as_array).into_iter().flatten() {
                            tags.add(&tag_types, ta, "address", Some(f.addr), tag, addr, &mut cov);
                        }
                    }
                }
                "function_tags" => {
                    for tag in v.as_array().into_iter().flatten() {
                        tags.add(&tag_types, f.addr, "function", Some(f.addr), tag, addr, &mut cov);
                    }
                }
                "vars" => {
                    if v.get("ignore_disjoint_uses").is_some_and(|l| !vacant(l)) {
                        cov.unknown("function data", "vars.ignore_disjoint_uses", &at, &v["ignore_disjoint_uses"]);
                    }
                    if let Some(o) = v.as_object() {
                        for k in o.keys() {
                            if k != "list" && k != "ignore_disjoint_uses" {
                                cov.unknown("function data", &format!("vars.{k}"), &at, &o[k]);
                            }
                        }
                    }
                    let mut list = Vec::new();
                    for var in v.get("list").and_then(Value::as_array).into_iter().flatten() {
                        list.push(user_var(&ctx, &regs, &f.arch, var, &mut cov, &at, &mut forward));
                    }
                    if !list.is_empty() {
                        rec.push("vars", J::Arr(list));
                        has = true;
                    }
                }
                "integer_display_types" => {
                    let enums = d.get("integer_display_type_enum_types").and_then(Value::as_array);
                    let mut hints = Vec::new();
                    for h in v.as_array().into_iter().flatten() {
                        hints.push(display_hint(&ctx, h, enums, f, base, addr, &mut cov, &at));
                    }
                    rec.push("display", J::Arr(hints));
                    has = true;
                }
                "integer_display_type_enum_types" => {
                    let hints = d.get("integer_display_types").and_then(Value::as_array);
                    for e in v.as_array().into_iter().flatten() {
                        let matched = hints.is_some_and(|hs| hs.iter().any(|h| same_hint(h, e)));
                        if !matched {
                            cov.unknown("issue", "display enum with no display hint", &at, e);
                        }
                    }
                }
                "function_settings" => {
                    rec.push("settings", J::verbatim(v));
                    has = true;
                }
                "analysis_skip" => {
                    rec.push("analysis_skip", J::verbatim(v));
                    has = true;
                }
                "inline_during_analysis" | "inline_during_analysis_enum" => {
                    rec.push(key, J::verbatim(v));
                    has = true;
                }
                _ => {}
            }
        }
        if has {
            function_records.push(rec);
        }
    }
    comment_records.sort_by_key(|c| (c.0, c.1, c.2));

    let mut names: Vec<&String> = fields.keys().collect();
    names.sort();
    for name in names {
        let v = &fields[name];
        let Some((fview, fname)) = name.split_once('/') else {
            match name.as_str() {
                "views" => cov.see("field", "views", Some(Rule::Derived("view list with function counts")), true),
                _ => cov.unknown("field", name, name, v),
            }
            continue;
        };
        let generic = format!("{}/{fname}", if fview == view { "<view>" } else { fview });
        if fview == "Raw" && fname == "bvt_settings" {
            cov.see("field", &generic, Some(Rule::Export("project.json loader, settings.json")), true);
            continue;
        }
        if fview == "Raw" && fname == "bvt_schema" {
            cov.see("field", &generic, Some(Rule::Derived("settings schema of the build that saved")), true);
            continue;
        }
        let Some(rule) = rule_of(VIEW_FIELDS, fname) else {
            if vacant(v) {
                cov.see("field", &generic, None, false);
            } else {
                cov.unknown("field", &generic, name, v);
            }
            continue;
        };
        let rule = match (fview == view, rule) {
            (true, r) => r,
            (false, Rule::Export(_)) if fname == "auto_types_by_id" => {
                Rule::Derived("types analysis or the loader made in that view")
            }
            (false, Rule::Export(_)) if fname == "memory_map" => {
                Rule::Vacant("regions beyond the loader's file-backed ones")
            }
            (false, Rule::Export(_)) if fname != "workflow_machine" => {
                Rule::Vacant("user state in a view other than the analysed one")
            }
            (false, r) => r,
        };
        let empty = field_vacant(fname, v, &fields, fview);
        match rule {
            Rule::Vacant(_) if !empty => cov.unknown("field", &generic, name, v),
            r => cov.see("field", &generic, Some(r), !empty),
        }
    }

    let mut database = J::obj();
    for g in ["version", "original_version", "filename", "current", "ui.navigation"] {
        if db.global(g)?.is_some() {
            cov.see("global", g, rule_of(GLOBALS, g), true);
        }
    }
    let gtext = |g: &str| -> Result<Option<String>> {
        Ok(db.global(g)?.map(|b| String::from_utf8_lossy(&b).trim().to_string()))
    };
    let format = gtext("version")?;
    if let Some(v) = &format {
        database.push("format", v.as_str());
    }
    if let Some(o) = gtext("original_version")? {
        if Some(&o) != format.as_ref() {
            database.push("original_format", o);
        }
    }
    let build = memo.build.get_or_init(|| match db.analysis_cache() {
        Ok(c) => Ok(c.map(|c| (c.snapshot(), c.version()))),
        Err(e) => Err(e.to_string()),
    });
    match build {
        Ok(Some((Some(s), Some(v)))) if *s == snapshot => database.push("build", v.as_str()),
        Ok(_) => {}
        Err(e) => cov.notes.push(format!("analysis cache unreadable, so the build is not known: {e}")),
    }

    let path: Option<String> = gtext("filename")?.map(|f| {
        serde_json::from_str::<String>(&f).unwrap_or(f)
    });
    let mut binary = J::obj();
    if let Some(p) = path {
        binary.push("path", p);
    }
    let contents = db.contents_of(snapshot)?;
    let known = contents.as_ref().and_then(|c| memo.binary.borrow().get(&c.id).cloned());
    let file = match known {
        Some(f) => f,
        None => {
            let f = db.file_at(snapshot)?.map(|bytes| (bytes.len() as u64, sha256::hex(&bytes)));
            if let Some(c) = &contents {
                memo.binary.borrow_mut().insert(c.id, f.clone());
            }
            f
        }
    };
    match file {
        Some((size, sha)) => {
            binary.push("size", size);
            binary.push("sha256", sha);
        }
        None => cov.notes.push("the snapshot points at no stored file contents".into()),
    }
    let first = memo.first_pieces.get_or_init(|| {
        let first = db.snapshots().ok()?.first().map(|s| s.id)?;
        db.contents_of(first).ok()?.map(|c| c.pieces)
    });
    if let Some(first) = first {
        if Some(first) != contents.as_ref().map(|c| &c.pieces) {
            cov.see("table", "file_contents", None, true);
            cov.unknown.push(
                J::obj()
                    .with("scope", "table")
                    .with("name", "file_contents")
                    .with("at", "the file differs from the first snapshot's: patched bytes are not exported"),
            );
        }
    }

    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut regions = Vec::new();
    for r in field("memory_map")
        .and_then(|m| m.get("memory_regions"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        regions.push(memory_region(r, base, addr, &peripherals, &mut files, &mut cov)?);
    }
    if let Some(m) = field("memory_map").and_then(Value::as_object) {
        for k in m.keys().filter(|k| *k != "memory_regions") {
            cov.unknown("field", &format!("<view>/memory_map.{k}"), "memory_map", &m[k]);
        }
    }
    let mut segment_records = Vec::new();
    let mut auto_segments = 0;
    for s in field("segments").and_then(Value::as_array).into_iter().flatten() {
        if s.get("auto_defined").and_then(Value::as_bool).unwrap_or(false) {
            auto_segments += 1;
            continue;
        }
        segment_records.push(segment(s, base, addr, &peripherals, &mut cov));
    }
    let mut section_records = Vec::new();
    let mut auto_sections = 0;
    for s in &sections {
        if s.get("auto_defined").and_then(Value::as_bool).unwrap_or(false) {
            auto_sections += 1;
            continue;
        }
        section_records.push(section(s, base, addr, &mut cov));
    }
    if auto_segments + auto_sections > 0 {
        cov.notes.push(format!(
            "{auto_segments} loader-defined segments and {auto_sections} loader-defined sections are not exported: loading the binary makes them again"
        ));
    }
    let mut func_blacklist = Vec::new();
    for b in field("blacklist_func_starts").and_then(Value::as_array).into_iter().flatten() {
        let Some(start) = b.get("start").and_then(Value::as_u64) else {
            cov.unknown("issue", "function blacklist entry without a start", "blacklist_func_starts", b);
            continue;
        };
        let mut rec = J::obj().with("addr", addr.fmt(start + base));
        if let Some(p) = b.get("platform").and_then(Value::as_str) {
            if Some(p) != default_platform.as_deref() {
                rec.push("platform", p);
            }
        }
        if let Some(a) = b.get("arch").and_then(Value::as_str) {
            if Some(a) != arch.as_deref() {
                rec.push("arch", a);
            }
        }
        check_object_keys(b, &["start", "platform", "arch"], &mut cov, "function blacklist entry");
        func_blacklist.push((start, rec));
    }
    func_blacklist.sort_by_key(|(s, _)| *s);
    let mut var_blacklist: Vec<u64> = Vec::new();
    for b in field("blacklist_data_var_starts").and_then(Value::as_array).into_iter().flatten() {
        match b.as_u64() {
            Some(a) => var_blacklist.push(a),
            None => cov.unknown("issue", "data variable blacklist entry not a number", "blacklist_data_var_starts", b),
        }
    }
    var_blacklist.sort();

    let mut entry_points = Vec::new();
    if let Some(off) = view_settings.get("loader.entryPointOffset").and_then(Value::as_u64) {
        entry_points.push(J::from(addr.fmt(base + off)));
    }
    let mut loader = J::obj();
    if let Some(o) = view_settings.as_object() {
        for (k, v) in o.iter().filter(|(k, _)| k.starts_with("loader.")) {
            loader.push(k, J::verbatim(v));
        }
    }

    let mut setting_records: Vec<J> = Vec::new();
    if let Some(o) = settings.as_object() {
        for (scope, values) in o {
            for (k, v) in values.as_object().into_iter().flatten() {
                if scope == view && k.starts_with("loader.") {
                    continue;
                }
                setting_records.push(J::obj().with("scope", scope.as_str()).with("key", k.as_str()).with("value", J::verbatim(v)));
            }
            if !values.is_object() {
                cov.unknown("field", "Raw/bvt_settings (non-object scope)", scope, values);
            }
        }
    }
    let mut wf: Vec<(&String, &Value)> = fields.iter().filter(|(n, _)| n.ends_with("/workflow_machine")).collect();
    wf.sort_by_key(|(n, _)| n.as_str());
    for (name, v) in wf {
        let scope = format!("{}/workflow", name.split('/').next().unwrap_or(""));
        for (k, val) in v.get("override_state").and_then(Value::as_object).into_iter().flatten() {
            setting_records.push(J::obj().with("scope", scope.as_str()).with("key", k.as_str()).with("value", J::verbatim(val)));
        }
        check_object_keys(v, &["override_state"], &mut cov, "workflow_machine");
    }

    let mut project: Vec<(String, J)> = vec![
        ("format".into(), J::from("bndb-project 1")),
        ("binary".into(), binary),
        ("database".into(), database),
        ("view".into(), J::from(view)),
    ];
    if let Some(p) = &default_platform {
        project.push(("platform".into(), J::from(p.as_str())));
    }
    if let Some(a) = &arch {
        project.push(("arch".into(), J::from(a.as_str())));
    }
    if let Some(w) = pw {
        project.push(("pointer_width".into(), J::from(w)));
    }
    project.extend([
        ("image_base".into(), J::from(addr.fmt(base))),
        ("entry_points".into(), J::Arr(entry_points)),
        ("loader".into(), loader),
        ("memory_map".into(), J::Arr(regions)),
        ("segments".into(), J::Arr(segment_records)),
        ("sections".into(), J::Arr(section_records)),
        ("function_blacklist".into(), J::Arr(func_blacklist.into_iter().map(|(_, r)| r).collect())),
        ("data_var_blacklist".into(), J::Arr(var_blacklist.iter().map(|a| J::from(addr.fmt(*a))).collect())),
    ]);

    let (svd, hand): (Vec<_>, Vec<_>) = type_records.into_iter().partition(|r| r.0);
    files.insert("project.json".into(), object_file(&project).into_bytes());
    files.insert("settings.json".into(), lines_file(&setting_records).into_bytes());
    files.insert("types.json".into(), lines_file(&hand.into_iter().map(|r| r.3).collect::<Vec<_>>()).into_bytes());
    if !svd.is_empty() {
        files.insert("svd-types.json".into(), lines_file(&svd.into_iter().map(|r| r.3).collect::<Vec<_>>()).into_bytes());
    }
    files.insert("symbols.json".into(), lines_file(&symbol_records).into_bytes());
    files.insert("comments.json".into(), lines_file(&comment_records.into_iter().map(|c| c.3).collect::<Vec<_>>()).into_bytes());
    files.insert("functions.json".into(), lines_file(&function_records).into_bytes());
    let tag_records = tags.records(&tag_types);
    if !tag_records.is_empty() {
        files.insert("tags.json".into(), lines_file(&tag_records).into_bytes());
    }
    if let Some(store) = field("value_store") {
        if !typed_vacant(store) {
            files.insert("metadata.json".into(), lines_file(&metadata_records(store, &mut cov)).into_bytes());
        }
    }
    if let Some(m) = field("type_lib_mapping") {
        let libs: Vec<String> = m
            .get("loaded_libraries")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .map(|l| l.get("name").and_then(Value::as_str).map_or_else(|| l.to_string(), str::to_string))
            .collect();
        if !libs.is_empty() {
            cov.notes.push(format!("type libraries loaded (not exported): {}", libs.join(", ")));
        }
    }
    if !cov.unknown.is_empty() {
        files.insert("unknown.json".into(), lines_file(&cov.unknown).into_bytes());
    }

    cov.notes.push(format!(
        "types written: {user_type_count} user, {auto_type_count} auto ones user state refers to"
    ));
    let (stale, forward): (Vec<String>, Vec<String>) =
        forward.into_iter().partition(|n| n.starts_with("registered_as "));
    if !forward.is_empty() {
        cov.notes.push(format!(
            "{} references to types the view does not define (forward declarations): {}",
            forward.len(),
            forward.iter().take(8).cloned().collect::<Vec<_>>().join(", ")
        ));
    }
    if !stale.is_empty() {
        cov.notes.push(format!(
            "{} registered names the view does not register (platform or type-library types, or copies of deleted or redefined types), written as stored with registered_as: {}",
            stale.len(),
            stale.iter().take(8).map(|n| &n["registered_as ".len()..]).collect::<Vec<_>>().join(", ")
        ));
    }
    let svd_types = wanted.iter().filter(|i| i.starts_with("SVD:")).count();
    if svd_types + peripherals.0.len() > 0 {
        cov.notes.push(format!(
            "SVD group: {svd_types} types with SVD: ids (svd-types.json), {} peripheral sections; records inside them carry \"peripheral\"",
            peripherals.0.len()
        ));
    }
    Ok(Export { files, coverage: cov, functions: funcs.len() })
}

struct TagTypes(HashMap<String, Value>);

impl TagTypes {
    fn parse(v: Option<&Value>) -> Self {
        let mut m = HashMap::new();
        for t in v.and_then(Value::as_array).into_iter().flatten() {
            if let Some(id) = t.get("id").and_then(Value::as_str) {
                m.insert(id.to_string(), t.clone());
            }
        }
        Self(m)
    }
}

#[derive(Default)]
struct Tags {
    records: Vec<(TagKey, J)>,
    used: BTreeSet<String>,
}

impl Tags {
    #[allow(clippy::too_many_arguments)]
    fn add(
        &mut self,
        types: &TagTypes,
        at: u64,
        kind: &str,
        function: Option<u64>,
        tag: &Value,
        addr: Addr,
        cov: &mut Coverage,
    ) {
        check_object_keys(tag, &["data", "id", "type"], cov, "tag");
        let type_id = tag.get("type").and_then(Value::as_str).unwrap_or("");
        let Some(name) = types.0.get(type_id).and_then(|t| t.get("name")).and_then(Value::as_str) else {
            cov.unknown("issue", "tag of a type the view does not have", &addr.fmt(at), tag);
            return;
        };
        self.used.insert(type_id.to_string());
        let data = tag.get("data").and_then(Value::as_str).unwrap_or("").to_string();
        let mut rec = J::obj().with("addr", addr.fmt(at)).with("kind", kind);
        if let Some(f) = function.filter(|f| *f != at || kind == "address") {
            rec.push("function", addr.fmt(f));
        }
        rec.push("tag", name);
        rec.push("data", data.as_str());
        self.records.push(((at, kind.to_string(), function.unwrap_or(0), name.to_string(), data), rec));
    }

    fn records(mut self, types: &TagTypes) -> Vec<J> {
        let mut out: Vec<(String, J)> = Vec::new();
        for id in &self.used {
            let t = &types.0[id];
            let name = t.get("name").and_then(Value::as_str).unwrap_or("");
            let mut rec = J::obj().with("kind", "type").with("name", name);
            if let Some(icon) = t.get("icon").and_then(Value::as_str) {
                rec.push("icon", icon);
            }
            match t.get("type").and_then(Value::as_u64) {
                Some(1) => rec.push("class", "notification"),
                Some(2) => rec.push("class", "bookmarks"),
                _ => {}
            }
            if t.get("visible").and_then(Value::as_bool) == Some(false) {
                rec.push("visible", false);
            }
            out.push((name.to_string(), rec));
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        self.records.sort_by(|a, b| a.0.cmp(&b.0));
        out.into_iter().map(|(_, r)| r).chain(self.records.into_iter().map(|(_, r)| r)).collect()
    }
}

fn metadata_records(store: &Value, cov: &mut Coverage) -> Vec<J> {
    check_object_keys(store, &["type", "value"], cov, "value_store");
    let mut out = Vec::new();
    for (k, v) in store.get("value").and_then(Value::as_object).into_iter().flatten() {
        if typed_vacant(v) {
            continue;
        }
        out.push(J::obj().with("key", k.as_str()).with("value", J::verbatim(v)));
    }
    out
}

fn generic_name(name: &str) -> String {
    match name.split_once("/func_") {
        Some((v, rest)) => format!("{v}/func_*/{}", rest.rsplit_once('/').map_or("", |r| r.1)),
        None => name.to_string(),
    }
}

fn drain(cov: &mut Coverage, sink: Sink, at: &str, forward: &mut BTreeSet<String>) {
    for (what, node) in sink.issues {
        cov.unknown("issue", &what, at, &node);
    }
    forward.extend(sink.forward);
    forward.extend(sink.unregistered.into_iter().map(|n| format!("registered_as {n}")));
}

fn check_object_keys(v: &Value, known: &[&str], cov: &mut Coverage, what: &str) {
    if let Some(o) = v.as_object() {
        for k in o.keys() {
            if !known.contains(&k.as_str()) {
                cov.unknown("issue", &format!("{what} with key {k:?}"), what, &o[k]);
            }
        }
    }
}

fn symbol_fields(rec: &mut J, s: &Value, natural_kind: &str) {
    let full = s.get("full").and_then(Value::as_str).unwrap_or("");
    rec.push("name", full);
    let kind = s.get("type").and_then(Value::as_str).unwrap_or("");
    if kind != natural_kind {
        rec.push("symbol", kind);
    }
    for k in ["raw", "short"] {
        if let Some(v) = s.get(k).and_then(Value::as_str) {
            if v != full {
                rec.push(k, v);
            }
        }
    }
    if let Some(b) = s.get("binding").and_then(Value::as_str) {
        if b != "none" {
            rec.push("binding", b);
        }
    }
    if let Some(ns) = s.get("namespace").and_then(Value::as_array) {
        let default = ns.len() == 1 && ns[0] == "BNINTERNALNAMESPACE";
        if !default {
            rec.push("namespace", J::Arr(ns.iter().map(J::verbatim).collect()));
        }
    }
    if let Some(o) = s.get("ordinal").and_then(Value::as_u64) {
        if o != 0 {
            rec.push("ordinal", o);
        }
    }
}

fn data_var_fields(
    ctx: &TypeCtx,
    rec: &mut J,
    v: &Value,
    cov: &mut Coverage,
    at: &str,
    forward: &mut BTreeSet<String>,
) {
    check_object_keys(v, &["address", "auto", "confidence", "type"], cov, "user data variable");
    let mut sink = Sink::default();
    let t = ctx.type_ref(v.get("type").unwrap_or(&Value::Null), &mut sink);
    drain(cov, sink, &format!("data variable {at}"), forward);
    rec.push("type", t);
    if let Some(c) = v.get("confidence").and_then(Value::as_u64) {
        if c != 255 {
            rec.push("confidence", c);
        }
    }
}

fn user_var(
    ctx: &TypeCtx,
    regs: &Regs,
    arch: &str,
    var: &Value,
    cov: &mut Coverage,
    at: &str,
    forward: &mut BTreeSet<String>,
) -> J {
    check_object_keys(var, &["auto_defined", "name", "type", "type_confidence", "var"], cov, "user variable");
    let mut out = regs.var(arch, var.get("var").unwrap_or(&Value::Null), cov, at);
    out.push("name", var.get("name").and_then(Value::as_str).unwrap_or(""));
    if var.get("auto_defined").and_then(Value::as_bool).unwrap_or(false) {
        out.push("auto_defined", true);
    }
    let mut sink = Sink::default();
    let t = ctx.type_ref(var.get("type").unwrap_or(&Value::Null), &mut sink);
    drain(cov, sink, &format!("variable in {at}"), forward);
    out.push("type", t);
    if let Some(c) = var.get("type_confidence").and_then(Value::as_u64) {
        if c != 255 {
            out.push("type_confidence", c);
        }
    }
    out
}

fn same_hint(h: &Value, e: &Value) -> bool {
    ["arch", "instr", "operand", "value"].iter().all(|k| h.get(*k) == e.get(*k))
}

#[allow(clippy::too_many_arguments)]
fn display_hint(
    ctx: &TypeCtx,
    h: &Value,
    enums: Option<&Vec<Value>>,
    f: &FuncIn,
    base: u64,
    addr: Addr,
    cov: &mut Coverage,
    at: &str,
) -> J {
    check_object_keys(h, &["arch", "instr", "operand", "type", "value"], cov, "display hint");
    let instr = h.get("instr").and_then(Value::as_u64).unwrap_or(0) + base;
    let mut out = J::obj().with("addr", addr.fmt(instr));
    match h.get("operand").and_then(Value::as_u64) {
        Some(0xffff_ffff) | None => {}
        Some(op) => out.push("operand", op),
    }
    out.push("value", h.get("value").map(J::verbatim).unwrap_or(J::Null));
    let kind = h.get("type").and_then(Value::as_str).unwrap_or("");
    out.push("as", kind);
    if kind == "enum" {
        let e = enums.and_then(|es| es.iter().find(|e| same_hint(h, e)));
        match e.and_then(|e| e.get("typeID")).and_then(Value::as_str) {
            Some(id) => match ctx.name_of(id) {
                Some(n) => out.push("enum", n),
                None => {
                    cov.issue("display hint naming an enum the view does not have", at);
                    out.push("enum_id", id);
                }
            },
            None => cov.issue("enum display hint without its enum", at),
        }
    }
    if let Some(a) = h.get("arch").and_then(Value::as_str) {
        if a != f.arch {
            out.push("arch", a);
        }
    }
    out
}

fn param_vars(info: &Value) -> Vec<&Value> {
    if let Some(params) = info.get("parameters").and_then(Value::as_array) {
        return params.iter().collect();
    }
    info.get("parameter_locations")
        .and_then(Value::as_array)
        .map(|locs| {
            locs.iter()
                .filter_map(|p| p.get("components")?.as_array()?.first()?.get("var"))
                .collect()
        })
        .unwrap_or_default()
}

fn match_var<'a>(analysis: &'a Value, key: &Value) -> Option<&'a Value> {
    analysis
        .get("auto_vars")?
        .get("list")?
        .as_array()?
        .iter()
        .find(|v| var_key(v.get("var")) == var_key(Some(key)))
}

fn var_key(v: Option<&Value>) -> Option<(String, i64, i64)> {
    let v = v?;
    Some((
        v.get("type")?.as_str()?.to_string(),
        v.get("index").and_then(Value::as_i64).unwrap_or(0),
        v.get("storage").and_then(Value::as_i64).unwrap_or(0),
    ))
}

#[allow(clippy::too_many_arguments)]
fn function_prototype(
    ctx: &TypeCtx,
    regs: &Regs,
    arch: &str,
    info: &Value,
    vars: &[Option<Value>],
    sink: &mut Sink,
    cov: &mut Coverage,
    at: &str,
) -> J {
    let mut out = J::obj();
    let ret = info.get("return_type").map(|t| ctx.type_ref(t, sink)).unwrap_or(J::from("void"));
    out.push("ret", ret);
    let default_int = serde_json::json!({"type": "int", "width": 4, "sign": true});
    let locations: Vec<Vec<&Value>> = match info.get("parameter_locations").and_then(Value::as_array) {
        Some(locs) => locs
            .iter()
            .map(|p| {
                if p.get("indirect").and_then(Value::as_bool).unwrap_or(false) {
                    sink.issue("parameter passed indirectly", p);
                }
                p.get("components")
                    .and_then(Value::as_array)
                    .map(|cs| cs.iter().filter_map(|c| c.get("var")).collect())
                    .unwrap_or_default()
            })
            .collect(),
        None => param_vars(info).into_iter().map(|v| vec![v]).collect(),
    };
    let mut params = Vec::new();
    for (i, loc) in locations.iter().enumerate() {
        let var = vars.get(i).and_then(Option::as_ref);
        let mut p = J::obj();
        if let Some(n) = var.and_then(|v| v.get("name")).and_then(Value::as_str) {
            if !n.is_empty() {
                p.push("name", n);
            }
        }
        let ty = var.and_then(|v| v.get("type")).unwrap_or(&default_int);
        p.push("type", ctx.type_ref(ty, sink));
        let places: Vec<J> = loc.iter().map(|v| regs.var(arch, v, cov, at)).collect();
        match places.len() {
            0 => {}
            1 => p.push("at", places.into_iter().next().expect("one place")),
            _ => p.push("at", J::Arr(places)),
        }
        params.push(p);
    }
    out.push("params", J::Arr(params));
    if info.get("variable_arguments").and_then(Value::as_bool).unwrap_or(false) {
        out.push("vararg", true);
    }
    if !info.get("returns").and_then(Value::as_bool).unwrap_or(true) {
        out.push("noreturn", true);
    }
    if info.get("pure").and_then(Value::as_bool).unwrap_or(false) {
        out.push("pure", true);
    }
    if let Some(cc) = info.get("convention").and_then(Value::as_str) {
        out.push("cc", cc);
    }
    if let Some(n) = info.get("stack_adjust").and_then(Value::as_i64) {
        if n != 0 {
            out.push("stack_adjust", n);
        }
    }
    if info.get("return_value_default_location").and_then(Value::as_bool) == Some(false) {
        let comps: Vec<J> = info
            .get("return_value_location")
            .and_then(|l| l.get("components"))
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|c| c.get("var"))
            .map(|v| regs.var(arch, v, cov, at))
            .collect();
        out.push("ret_at", J::Arr(comps));
    }
    if let Some(adj) = ctx.reg_stack_adjust(info, arch, sink) {
        out.push("reg_stack_adjust", adj);
    }
    if let Some(o) = info.as_object() {
        const KNOWN: &[&str] = &[
            "arch", "clobbered", "convention", "parameter_locations", "parameters", "pure",
            "reg_stack_adjust", "return_type", "return_value_default_location",
            "return_value_location", "returns", "stack_adjust", "variable_arguments",
            "return_regs",
        ];
        for k in o.keys() {
            if !KNOWN.contains(&k.as_str()) && !k.ends_with("_confidence") {
                sink.issue(format!("prototype with key {k:?}"), info);
            }
        }
    }
    out
}

fn memory_region(
    r: &Value,
    base: u64,
    addr: Addr,
    peripherals: &Peripherals,
    files: &mut BTreeMap<String, Vec<u8>>,
    cov: &mut Coverage,
) -> Result<J> {
    check_object_keys(r, &["start", "end", "region"], cov, "memory region");
    let start = r.get("start").and_then(Value::as_u64).unwrap_or(0) + base;
    let end = r.get("end").and_then(Value::as_u64).unwrap_or(0) + base + 1;
    let g = r.get("region").cloned().unwrap_or(Value::Null);
    check_object_keys(
        &g,
        &["display_name", "enabled", "flags", "is_load_segment", "name", "rebaseable", "segment", "fill", "databuffer"],
        cov,
        "memory region",
    );
    let name = g.get("name").and_then(Value::as_str).unwrap_or("");
    let mut out = J::obj()
        .with("start", addr.fmt(start))
        .with("end", addr.fmt(end))
        .with("name", name);
    if let Some(d) = g.get("display_name").and_then(Value::as_str) {
        if d != name {
            out.push("display_name", d);
        }
    }
    out.push("flags", g.get("flags").map(J::verbatim).unwrap_or(J::Null));
    if let Some(s) = g.get("segment") {
        out.push("segment", J::verbatim(s));
    }
    if let Some(f) = g.get("fill") {
        out.push("fill", J::verbatim(f));
    }
    if let Some(buf) = g.get("databuffer") {
        let bytes = match buf.as_str().map(unescape_bytes) {
            Some(Ok(b)) => b,
            Some(Err(e)) => {
                cov.unknown("issue", &format!("memory region buffer not decodable: {e}"), name, &Value::Null);
                Vec::new()
            }
            None => {
                cov.unknown("issue", "memory region buffer that is not a string", name, buf);
                Vec::new()
            }
        };
        if bytes.len() as u64 != end - start {
            cov.issue(
                &format!("memory region buffer of {} bytes for a {}-byte region", bytes.len(), end - start),
                name,
            );
        }
        if bytes.iter().all(|b| *b == 0) {
            out.push("data", "zeros");
        } else {
            let path = format!("memory/{}_{}.bin", &addr.fmt(start)[2..], sanitize(name));
            out.push(
                "data",
                J::obj()
                    .with("file", path.as_str())
                    .with("size", bytes.len() as u64)
                    .with("sha256", sha256::hex(&bytes)),
            );
            files.insert(path, bytes);
        }
    }
    for (k, label) in [("enabled", "enabled"), ("rebaseable", "rebaseable"), ("is_load_segment", "load")] {
        if g.get(k).and_then(Value::as_bool) == Some(false) {
            out.push(label, false);
        }
    }
    if let Some(p) = peripherals.at(start) {
        out.push("peripheral", p);
    }
    Ok(out)
}

struct Peripherals(Vec<(u64, u64, String)>);

impl Peripherals {
    fn at(&self, a: u64) -> Option<&str> {
        let i = self.0.partition_point(|(s, _, _)| *s <= a);
        (i > 0 && a < self.0[i - 1].1).then(|| self.0[i - 1].2.as_str())
    }
}

fn sanitize(name: &str) -> String {
    name.chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '.' { c } else { '_' })
        .collect()
}

fn segment(s: &Value, base: u64, addr: Addr, peripherals: &Peripherals, cov: &mut Coverage) -> J {
    check_object_keys(s, &["auto_defined", "data_length", "data_offset", "flags", "length", "start"], cov, "segment");
    let start = s.get("start").and_then(Value::as_u64).unwrap_or(0) + base;
    let len = s.get("length").and_then(Value::as_u64).unwrap_or(0);
    let mut out = J::obj().with("start", addr.fmt(start)).with("end", addr.fmt(start + len));
    out.push("flags", s.get("flags").map(J::verbatim).unwrap_or(J::Null));
    for k in ["data_offset", "data_length"] {
        if let Some(v) = s.get(k).and_then(Value::as_u64) {
            if v != 0 {
                out.push(k, v);
            }
        }
    }
    if let Some(p) = peripherals.at(start) {
        out.push("peripheral", p);
    }
    out
}

fn section(s: &Value, base: u64, addr: Addr, cov: &mut Coverage) -> J {
    check_object_keys(
        s,
        &["align", "auto_defined", "entry_size", "info_data", "info_section", "length", "link", "name", "semantics", "start", "type"],
        cov,
        "section",
    );
    let start = s.get("start").and_then(Value::as_u64).unwrap_or(0) + base;
    let len = s.get("length").and_then(Value::as_u64).unwrap_or(0);
    let mut out = J::obj()
        .with("name", s.get("name").and_then(Value::as_str).unwrap_or(""))
        .with("start", addr.fmt(start))
        .with("end", addr.fmt(start + len));
    for k in ["type", "semantics", "info_section", "link"] {
        if let Some(v) = s.get(k).and_then(Value::as_str) {
            if !v.is_empty() {
                out.push(k, v);
            }
        }
    }
    for (k, default) in [("align", 1), ("entry_size", 1), ("info_data", 0)] {
        if let Some(v) = s.get(k).and_then(Value::as_u64) {
            if v != default {
                out.push(k, v);
            }
        }
    }
    out
}

pub fn write(dir: &std::path::Path, files: &BTreeMap<String, Vec<u8>>) -> Result<()> {
    if dir.exists() && std::fs::read_dir(dir)?.next().is_some() {
        return Err(anyhow!("{} is not empty; export writes only into an empty folder", dir.display()));
    }
    for (rel, bytes) in files {
        let path = dir.join(rel);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&path, bytes).with_context(|| format!("writing {}", path.display()))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn databuffer_escapes_decode_to_bytes() {
        assert_eq!(unescape_bytes(r"\x00\xfeA\n\\\'").unwrap(), vec![0, 0xfe, b'A', b'\n', b'\\', b'\'']);
        assert!(unescape_bytes(r"\q").is_err());
        assert!(unescape_bytes(r"\x4").is_err());
    }

    #[test]
    fn vacancy() {
        assert!(vacant(&json!({"a": [], "b": {"c": ""}, "d": false, "e": 0})));
        assert!(!vacant(&json!({"a": [1]})));
        assert!(typed_vacant(&json!({"type": "KeyValueDataType", "value": {
            "debugger.breakpoints": {"type": "ArrayDataType", "value": []}}})));
        assert!(!typed_vacant(&json!({"type": "KeyValueDataType", "value": {
            "mine": {"type": "StringDataType", "value": "x"}}})));
    }

    #[test]
    fn every_rule_names_a_reason() {
        for (name, rule) in VIEW_FIELDS.iter().chain(FUNCTION_KEYS).chain(GLOBALS) {
            let text = match rule {
                Rule::Export(s) | Rule::Derived(s) | Rule::Ui(s) | Rule::Vacant(s) => s,
            };
            assert!(!text.is_empty(), "{name}");
        }
        for table in [VIEW_FIELDS, FUNCTION_KEYS, GLOBALS] {
            let mut names: Vec<&str> = table.iter().map(|(n, _)| *n).collect();
            names.sort();
            let before = names.len();
            names.dedup();
            assert_eq!(before, names.len());
        }
    }

    #[test]
    fn variable_identity_names_the_register() {
        let regs = Regs::parse(Some(&json!({"thumb2": {"reg": {"r0": 0, "r4": 4}}})));
        let mut cov = Coverage::default();
        let v = regs.var("thumb2", &json!({"type": "reg", "index": 216, "storage": 4}), &mut cov, "f");
        assert_eq!(v.line(), r#"{"reg":"r4","index":216}"#);
        let v = regs.var("thumb2", &json!({"type": "reg", "index": 0, "storage": 0}), &mut cov, "f");
        assert_eq!(v.line(), r#"{"reg":"r0"}"#);
        let v = regs.var("thumb2", &json!({"type": "stack", "index": 2, "storage": -96}), &mut cov, "f");
        assert_eq!(v.line(), r#"{"stack":-96,"index":2}"#);
        let v = regs.var("thumb2", &json!({"type": "reg", "index": 44, "storage": 0x8000_0001u64}), &mut cov, "f");
        assert_eq!(v.line(), r#"{"temp":1,"index":44}"#);
        assert_eq!(cov.unknown_count(), 0);
        regs.var("thumb2", &json!({"type": "reg", "index": 0, "storage": 99}), &mut cov, "f");
        assert_eq!(cov.unknown_count(), 1);
    }

    #[test]
    fn prototype_is_structured() {
        let ctx = TypeCtx::new(&[], &BTreeSet::new(), Some(4), Some("thumb2".into()));
        let regs = Regs::parse(Some(&json!({"thumb2": {"reg": {"r0": 0, "r1": 1}}})));
        let info = json!({"return_type": {"type": "void"}, "returns": false, "convention": "cdecl",
            "parameter_locations": [
                {"components": [{"offset": 0, "var": {"type": "reg", "index": 0, "storage": 0}}], "indirect": false},
                {"components": [{"offset": 0, "var": {"type": "reg", "index": 0, "storage": 1}}], "indirect": false}]});
        let vars = vec![
            Some(json!({"name": "len", "type": {"type": "int", "width": 4, "sign": false}})),
            None,
        ];
        let mut sink = Sink::default();
        let mut cov = Coverage::default();
        let p = function_prototype(&ctx, &regs, "thumb2", &info, &vars, &mut sink, &mut cov, "f");
        assert_eq!(
            p.line(),
            r#"{"ret":"void","params":[{"name":"len","type":"uint32_t","at":{"reg":"r0"}},{"type":"int32_t","at":{"reg":"r1"}}],"noreturn":true,"cc":"cdecl"}"#
        );
        assert!(sink.issues.is_empty());
    }

    #[test]
    fn memory_region_kinds() {
        let mut files = BTreeMap::new();
        let mut cov = Coverage::default();
        let addr = Addr { digits: 8 };
        let none = Peripherals(Vec::new());
        let zeros = json!({"start": 0x100, "end": 0x103, "region": {"name": "z", "flags": 6,
            "enabled": true, "rebaseable": true, "is_load_segment": false,
            "databuffer": "\\x00\\x00\\x00\\x00"}});
        let r = memory_region(&zeros, 0x1000, addr, &none, &mut files, &mut cov).unwrap();
        assert_eq!(r.line(), r#"{"start":"0x00001100","end":"0x00001104","name":"z","flags":6,"data":"zeros","load":false}"#);
        let data = json!({"start": 0, "end": 1, "region": {"name": "ram dump", "flags": 0,
            "databuffer": "A\\x01"}});
        let r = memory_region(&data, 0, addr, &none, &mut files, &mut cov).unwrap();
        assert!(r.line().contains(r#""file":"memory/00000000_ram_dump.bin""#));
        assert_eq!(files["memory/00000000_ram_dump.bin"], vec![b'A', 1]);
        assert_eq!(cov.unknown_count(), 0);
    }
}
