use anyhow::{anyhow, Result};
use bndb_rs::Bndb;
use clap::{Args, Parser, Subcommand};
use std::io::{self, Write};
use std::path::PathBuf;

mod project;
mod sha256;

#[derive(Parser)]
#[command(name = "bndb", about = "Inspect Binary Ninja .bndb databases", version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Summarise the database: version, original file, snapshots, views
    Info(Target),
    /// List every symbol in a view
    Symbols(Target),
    /// List every function in a view
    ///
    /// With --json this joins in the analysis cache, so it needs a database
    /// whose cache covers the snapshot being read — see `info`.
    Functions(Target),
    /// List every data variable in a view
    DataVars(Target),
    /// List every named type in a view
    Types(Target),
    /// One row per symbol with everything the file knows about it
    ///
    /// Functions and data in one table — address, name, size, callers,
    /// references and type — which is what a symbol table export wants and
    /// what `symbols` on its own cannot give. Needs the analysis cache, so it
    /// needs a database saved at the snapshot being read; see `info`.
    Symtab(Target),
    /// Every comment: the view's, and both kinds a function holds
    Comments(Target),
    /// What calls or references an address
    Xrefs {
        #[command(flatten)]
        target: Target,
        /// The address, e.g. 0x0800124c
        address: String,
    },
    /// Write out the original file the database was made from
    Image {
        #[command(flatten)]
        target: Target,
        /// Where to write it; without this only the hash and size are reported
        #[arg(short, long)]
        out: Option<PathBuf>,
        /// Fail unless the image has this sha256
        #[arg(long)]
        verify: Option<String>,
    },
    /// List the snapshot history
    Snapshots(Target),
    /// What changed between two snapshots
    ///
    /// Names, comments, types and data variables, from the two snapshots'
    /// stored state — so it works across the whole history, unlike anything
    /// that needs the analysis cache.
    Diff {
        #[command(flatten)]
        target: Target,
        /// The older snapshot (defaults to the parent of `--to`)
        #[arg(long)]
        from: Option<i64>,
        /// The newer snapshot (defaults to the one the database was saved at)
        #[arg(long)]
        to: Option<i64>,
    },
    /// List the field names of a snapshot
    Fields(Target),
    /// Print the decoded contents of one field, e.g. Mapped/comments
    Cat {
        #[command(flatten)]
        target: Target,
        field: String,
    },
    /// Write the user state of a snapshot to a folder of plain text files
    ///
    /// See docs/project-format.md. Prints what was exported, what was
    /// deliberately left out and why, and anything it could not place.
    Export {
        #[command(flatten)]
        target: Target,
        /// The folder to write; must be empty or absent
        #[arg(short, long)]
        out: PathBuf,
        /// Fail if anything with content could not be placed
        #[arg(long)]
        strict: bool,
        /// Read the written files back and compare them with this crate's
        /// own readers
        #[arg(long)]
        check: bool,
        /// Write a fresh git repository with one commit per snapshot instead
        #[arg(long)]
        history: bool,
    },
    /// Generate types.h from a project folder's type files
    TypesH {
        /// The project folder
        dir: PathBuf,
    },
}

#[derive(Args)]
struct Target {
    /// Path to the .bndb database
    database: PathBuf,
    /// Snapshot to read (defaults to the one the database was saved at)
    #[arg(short, long)]
    snapshot: Option<i64>,
    /// View to read, e.g. Mapped or Raw (defaults to the analysed view)
    #[arg(short = 'V', long)]
    view: Option<String>,
    /// Emit JSON instead of a table
    #[arg(long)]
    json: bool,
}

impl Target {
    fn open(&self) -> Result<(Bndb, i64)> {
        let db = Bndb::open(&self.database)?;
        let snapshot = match self.snapshot {
            Some(s) => s,
            None => db.current_snapshot()?,
        };
        Ok((db, snapshot))
    }

    fn view(&self, db: &Bndb, snapshot: i64) -> Result<String> {
        if let Some(view) = &self.view {
            return Ok(view.clone());
        }
        let views = db.views(snapshot)?;
        views
            .iter()
            .find(|v| *v != "Raw")
            .or_else(|| views.first())
            .cloned()
            .ok_or_else(|| anyhow!("snapshot {snapshot} has no fields"))
    }
}

fn main() -> Result<()> {
    match run() {
        Err(e) if is_broken_pipe(&e) => Ok(()),
        other => other,
    }
}

fn is_broken_pipe(e: &anyhow::Error) -> bool {
    matches!(e.downcast_ref::<io::Error>(), Some(e) if e.kind() == io::ErrorKind::BrokenPipe)
}

fn emit(lines: impl IntoIterator<Item = String>) -> Result<()> {
    let stdout = io::stdout();
    let mut out = stdout.lock();
    for line in lines {
        writeln!(out, "{line}")?;
    }
    out.flush()?;
    Ok(())
}

fn run() -> Result<()> {
    match Cli::parse().command {
        Command::Info(t) => info(&t),
        Command::Symbols(t) => symbols(&t),
        Command::Functions(t) => functions(&t),
        Command::DataVars(t) => data_vars(&t),
        Command::Types(t) => types(&t),
        Command::Symtab(t) => symtab(&t),
        Command::Comments(t) => comments(&t),
        Command::Xrefs { target, address } => xrefs(&target, &address),
        Command::Image { target, out, verify } => image(&target, out.as_deref(), verify.as_deref()),
        Command::Snapshots(t) => snapshots(&t),
        Command::Diff { target, from, to } => diff(&target, from, to),
        Command::Fields(t) => fields(&t),
        Command::Cat { target, field } => cat(&target, &field),
        Command::Export { target, out, strict, check, history } => {
            export(&target, &out, strict, check, history)
        }
        Command::TypesH { dir } => types_h(&dir),
    }
}

fn address(s: &str) -> Result<u64> {
    let t = s.trim();
    let parsed = match t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        Some(hex) => u64::from_str_radix(hex, 16),
        None => u64::from_str_radix(t, 16),
    };
    parsed.map_err(|_| anyhow!("{s} is not an address"))
}

fn text(db: &Bndb, name: &str) -> String {
    match db.global(name) {
        Ok(Some(v)) => String::from_utf8_lossy(&v).into_owned(),
        _ => String::new(),
    }
}

fn info(t: &Target) -> Result<()> {
    let (db, snapshot) = t.open()?;
    let view = t.view(&db, snapshot)?;
    let analysis = match db.analysis_cache() {
        Ok(Some(cache)) => {
            let covers = match cache.snapshot() {
                Some(s) if s == snapshot => format!("snapshot {s}"),
                Some(s) => format!("snapshot {s}, NOT the {snapshot} being read"),
                None => "an unnamed snapshot".into(),
            };
            format!("{covers}, written by {}", cache.version().unwrap_or_else(|| "?".into()))
        }
        Ok(None) => "none — no basic blocks or cross references in this file".into(),
        Err(e) => format!("unreadable: {e}"),
    };
    emit([
        format!("database:   {}", t.database.display()),
        format!("version:    {}", text(&db, "version")),
        format!("original:   {}", text(&db, "filename")),
        format!("snapshot:   {snapshot}"),
        format!("views:      {}", db.views(snapshot)?.join(", ")),
        format!("image base: {:#x} in {view}", db.image_base(snapshot, &view)?),
        format!("symbols:    {} in {view}", db.symbols(snapshot, &view)?.len()),
        format!("functions:  {} in {view}", db.functions(snapshot, &view)?.len()),
        format!("data vars:  {} in {view}", db.data_vars(snapshot, &view)?.len()),
        format!("types:      {} in {view}", db.types(snapshot, &view)?.len()),
        format!("analysis:   {analysis}"),
    ])
}

fn symbols(t: &Target) -> Result<()> {
    let (db, snapshot) = t.open()?;
    let view = t.view(&db, snapshot)?;
    let mut symbols = db.symbols(snapshot, &view)?;
    symbols.sort_by_key(|s| (s.addr, s.full.clone()));
    if t.json {
        let rows: Vec<_> = symbols
            .iter()
            .map(|s| {
                serde_json::json!({
                    "addr": s.addr, "name": s.full, "raw": s.raw, "short": s.short,
                    "type": s.kind, "binding": s.binding, "namespace": s.namespace,
                    "ordinal": s.ordinal, "auto": s.auto,
                })
            })
            .collect();
        emit([serde_json::to_string_pretty(&rows)?])
    } else {
        emit(symbols.iter().map(|s| {
            let origin = if s.auto { "auto" } else { "user" };
            format!("0x{:08x}  {:<8}  {:<4}  {}", s.addr, s.kind, origin, s.full)
        }))
    }
}

fn functions(t: &Target) -> Result<()> {
    let (db, snapshot) = t.open()?;
    let view = t.view(&db, snapshot)?;
    let functions = db.functions(snapshot, &view)?;
    let base = db.image_base(snapshot, &view)?;
    let types = db.function_types(snapshot, &view)?;

    if !t.json {
        return emit(functions.iter().map(|f| {
            let name = f.name.clone().unwrap_or_else(|| format!("sub_{:x}", f.addr));
            let ty = types.get(&f.addr).map(String::as_str).unwrap_or("");
            format!("0x{:08x}  {:<8}  {:<40}  {ty}", f.addr, f.platform, name)
        }));
    }

    let cache = db.analysis_cache_at(snapshot)?;
    let mut rows = Vec::with_capacity(functions.len());
    for f in &functions {
        let key = bndb_rs::cache::AnalysisCache::function_key(&view, &f.platform, f.addr - base);
        if !cache.describes_function(&key) {
            return Err(anyhow!(
                "the analysis cache has nothing for {key}, a function this snapshot lists, so \
                 the two do not describe the same state"
            ));
        }
        let blocks: Vec<_> = cache
            .basic_blocks(&key, f.addr)?
            .iter()
            .map(|b| serde_json::json!({"start": b.start, "end": b.end,
                                        "outgoing_edges": b.outgoing_edges}))
            .collect();
        let call_sites: Vec<_> = cache
            .call_sites(&key)?
            .iter()
            .map(|c| serde_json::json!({"addr": c.addr, "arch": c.arch, "targets": c.targets}))
            .collect();
        let refs = |which: &str| -> Result<Vec<_>> {
            Ok(cache
                .code_refs(&key, which)?
                .iter()
                .map(|r| serde_json::json!({"from": r.from, "to": r.to, "arch": r.arch}))
                .collect())
        };
        rows.push(serde_json::json!({
            "addr": f.addr,
            "platform": f.platform,
            "name": f.name.clone().unwrap_or_else(|| format!("sub_{:x}", f.addr)),
            "named": f.name.is_some(),
            "auto": f.auto,
            "type": types.get(&f.addr),
            "basic_blocks": blocks,
            "call_sites": call_sites,
            "direct_refs": refs("direct_refs")?,
            "indirect_refs": refs("indirect_refs")?,
        }));
    }
    emit([serde_json::to_string_pretty(&rows)?])
}

fn data_vars(t: &Target) -> Result<()> {
    let (db, snapshot) = t.open()?;
    let view = t.view(&db, snapshot)?;
    let printer = db.type_printer(snapshot, &view)?;
    let mut vars = db.data_vars(snapshot, &view)?;
    vars.sort_by_key(|v| (v.addr, v.auto));
    if t.json {
        let rows: Vec<_> = vars
            .iter()
            .map(|v| {
                serde_json::json!({
                    "addr": v.addr, "auto": v.auto, "confidence": v.confidence,
                    "type": printer.render(&v.ty), "width": printer.width(&v.ty),
                })
            })
            .collect();
        emit([serde_json::to_string_pretty(&rows)?])
    } else {
        emit(vars.iter().map(|v| {
            let origin = if v.auto { "auto" } else { "user" };
            format!(
                "0x{:08x}  {origin}  {:>8}  {}",
                v.addr,
                printer.width(&v.ty),
                printer.render(&v.ty)
            )
        }))
    }
}

fn types(t: &Target) -> Result<()> {
    let (db, snapshot) = t.open()?;
    let view = t.view(&db, snapshot)?;
    let mut types = db.types(snapshot, &view)?;
    types.sort_by_key(|ty| (ty.auto, ty.name()));
    if t.json {
        let rows: Vec<_> = types
            .iter()
            .map(|ty| {
                serde_json::json!({
                    "id": ty.id, "name": ty.name(), "kind": ty.kind(),
                    "auto": ty.auto, "type": ty.definition,
                })
            })
            .collect();
        emit([serde_json::to_string_pretty(&rows)?])
    } else {
        emit(types.iter().map(|ty| {
            let origin = if ty.auto { "auto" } else { "user" };
            let detail = match (ty.members(), ty.enum_members(), ty.width()) {
                (Some(m), _, Some(w)) => format!("{} members, 0x{w:x} bytes", m.len()),
                (Some(m), _, None) => format!("{} members", m.len()),
                (_, Some(m), _) => format!("{} values", m.len()),
                (_, _, Some(w)) => format!("0x{w:x} bytes", ),
                _ => String::new(),
            };
            format!("{:<8}  {:<4}  {:<40}  {}", ty.kind(), origin, ty.name(), detail)
        }))
    }
}

fn fields(t: &Target) -> Result<()> {
    let (db, snapshot) = t.open()?;
    let mut names = db.field_names(snapshot)?;
    names.sort();
    emit(names)
}

fn cat(t: &Target, field: &str) -> Result<()> {
    let (db, snapshot) = t.open()?;
    let raw = db
        .field(snapshot, field)?
        .ok_or_else(|| anyhow!("snapshot {snapshot} has no field {field}"))?;
    let text = match serde_json::from_slice::<serde_json::Value>(&raw) {
        Ok(json) => serde_json::to_string_pretty(&json)?,
        Err(_) => String::from_utf8_lossy(&raw).into_owned(),
    };
    emit([text])
}

fn symtab(t: &Target) -> Result<()> {
    let (db, snapshot) = t.open()?;
    let view = t.view(&db, snapshot)?;
    let base = db.image_base(snapshot, &view)?;
    let cache = db.analysis_cache_at(snapshot)?;
    let functions = db.functions(snapshot, &view)?;
    let xrefs = bndb_rs::xrefs::Xrefs::build(&cache, &view, base, &functions)?;
    let types = db.function_prototypes(snapshot, &view)?;
    let printer = db.type_printer(snapshot, &view)?;
    let vars = db.data_var_map(snapshot, &view)?;
    let mapped = db.mapped_regions(snapshot, &view)?;
    let is_mapped = |addr: u64| {
        let i = mapped.partition_point(|(start, _)| *start <= addr);
        i > 0 && addr < mapped[i - 1].1
    };

    let mut rows: Vec<serde_json::Value> = Vec::new();
    for f in &functions {
        let key = bndb_rs::cache::AnalysisCache::function_key(&view, &f.platform, f.addr - base);
        let blocks = cache.basic_blocks(&key, f.addr)?;
        let size: u64 = blocks.iter().map(|b| b.end - b.start).sum();
        let extent = blocks.iter().map(|b| b.end).max().unwrap_or(f.addr + size) - f.addr;
        rows.push(serde_json::json!({
            "kind": "function",
            "addr": f.addr,
            "name": f.name.clone().unwrap_or_else(|| format!("sub_{:x}", f.addr)),
            "named": f.name.is_some(),
            "auto": f.auto,
            "platform": f.platform,
            "size": size,
            "extent": extent,
            "callers": xrefs.caller_count(f.addr),
            "referrers": xrefs.referrer_count(f.addr),
            "mapped": is_mapped(f.addr),
            "type": types.get(&f.addr).map(|p| &p.text),
            "annotated": types.get(&f.addr).is_some_and(|p| p.annotated),
        }));
    }
    for sym in db.symbols(snapshot, &view)?.into_iter().filter(|s| s.kind == "data") {
        let var = vars.at(sym.addr);
        rows.push(serde_json::json!({
            "kind": "data",
            "addr": sym.addr,
            "name": sym.full,
            "named": true,
            "auto": sym.auto,
            "size": var.map_or(0, |v| v.width),
            "callers": 0,
            "referrers": xrefs.referrer_count(sym.addr),
            "mapped": is_mapped(sym.addr),
            "type": var.map(|v| printer.render(&v.ty)),
            "annotated": var.is_some_and(|v| !v.auto),
        }));
    }
    rows.sort_by_key(|r| {
        (r["addr"].as_u64().unwrap_or(0), r["kind"].as_str().unwrap_or("").to_string())
    });

    if t.json {
        return emit([serde_json::to_string_pretty(&rows)?]);
    }
    emit(rows.iter().map(|r| {
        format!(
            "0x{:08x}  {:<8}  {:>7}  {:>7}  {:>4}  {:>4}  {:<40}  {}",
            r["addr"].as_u64().unwrap_or(0),
            r["kind"].as_str().unwrap_or(""),
            r["size"].as_u64().unwrap_or(0),
            r["extent"].as_u64().unwrap_or(0),
            r["callers"].as_u64().unwrap_or(0),
            r["referrers"].as_u64().unwrap_or(0),
            r["name"].as_str().unwrap_or(""),
            r["type"].as_str().unwrap_or(""),
        )
    }))
}

fn comments(t: &Target) -> Result<()> {
    let (db, snapshot) = t.open()?;
    let view = t.view(&db, snapshot)?;
    let comments = db.comments(snapshot, &view)?;
    if t.json {
        let rows: Vec<_> = comments
            .iter()
            .map(|c| {
                serde_json::json!({
                    "addr": c.addr, "function": c.function,
                    "kind": c.kind.as_str(), "text": c.text,
                })
            })
            .collect();
        return emit([serde_json::to_string_pretty(&rows)?]);
    }
    emit(comments.iter().map(|c| {
        let owner = match c.function {
            Some(f) if f != c.addr => format!(" in 0x{f:08x}"),
            _ => String::new(),
        };
        format!("0x{:08x}  {}{}\n    {}\n", c.addr, c.kind.as_str(), owner,
                c.text.replace('\n', "\n    "))
    }))
}

fn xrefs(t: &Target, addr: &str) -> Result<()> {
    let (db, snapshot) = t.open()?;
    let view = t.view(&db, snapshot)?;
    let addr = address(addr)?;
    let xrefs = db.xrefs(snapshot, &view)?;
    let names = bndb_rs::resolve_names(db.symbols(snapshot, &view)?);
    let name = |a: u64| names.get(&a).cloned().unwrap_or_else(|| format!("0x{a:08x}"));

    if t.json {
        let callers: Vec<_> = xrefs
            .callers(addr)
            .iter()
            .map(|a| serde_json::json!({"addr": a, "name": name(*a)}))
            .collect();
        let referrers: Vec<_> = xrefs
            .referrers(addr)
            .iter()
            .map(|r| {
                serde_json::json!({
                    "function": r.function, "name": name(r.function),
                    "from": r.from, "indirect": r.indirect,
                })
            })
            .collect();
        let rows = serde_json::json!({
            "addr": addr, "name": name(addr),
            "callers": callers, "referrers": referrers,
        });
        return emit([serde_json::to_string_pretty(&rows)?]);
    }
    let mut lines = vec![format!("0x{addr:08x}  {}", name(addr))];
    let callers = xrefs.callers(addr);
    lines.push(format!("called by {} function(s)", callers.len()));
    lines.extend(callers.iter().map(|a| format!("  0x{a:08x}  {}", name(*a))));
    let referrers = xrefs.referrers(addr);
    lines.push(format!("referenced from {} site(s)", referrers.len()));
    lines.extend(referrers.iter().map(|r| {
        format!(
            "  0x{:08x}  {:<8}  in {}",
            r.from,
            if r.indirect { "indirect" } else { "direct" },
            name(r.function)
        )
    }));
    emit(lines)
}

fn image(t: &Target, out: Option<&std::path::Path>, verify: Option<&str>) -> Result<()> {
    let db = bndb_rs::Bndb::open(&t.database)?;
    let image = db.image()?.ok_or_else(|| {
        anyhow!("this database holds no file_data row, so it does not carry its own image")
    })?;
    let hash = sha256::hex(&image);
    if let Some(want) = verify {
        if !want.eq_ignore_ascii_case(&hash) {
            return Err(anyhow!(
                "the image in this database is sha256 {hash}, not the {want} it was checked \
                 against, so it is not the capture that was expected"
            ));
        }
    }
    if let Some(path) = out {
        std::fs::write(path, &image)?;
    }
    emit([
        format!("original: {}", text(&db, "filename")),
        format!("size:     {} bytes", image.len()),
        format!("sha256:   {hash}"),
        match (out, verify) {
            (Some(p), _) => format!("written:  {}", p.display()),
            (None, Some(_)) => "verified: matches".into(),
            (None, None) => "written:  nothing (pass --out to save it)".into(),
        },
    ])
}

fn snapshots(t: &Target) -> Result<()> {
    let db = bndb_rs::Bndb::open(&t.database)?;
    let current = db.current_snapshot()?;
    let snapshots = db.snapshots()?;
    if t.json {
        let rows: Vec<_> = snapshots
            .iter()
            .map(|s| {
                serde_json::json!({
                    "id": s.id, "name": s.name, "parent": s.parent,
                    "auto": s.auto, "current": s.id == current,
                })
            })
            .collect();
        return emit([serde_json::to_string_pretty(&rows)?]);
    }
    emit(snapshots.iter().map(|s| {
        format!(
            "{:>5}  {:<4}  {}{}",
            s.id,
            if s.auto { "auto" } else { "user" },
            s.name,
            if s.id == current { "   <- saved here" } else { "" }
        )
    }))
}

fn diff(t: &Target, from: Option<i64>, to: Option<i64>) -> Result<()> {
    let db = bndb_rs::Bndb::open(&t.database)?;
    let to = match to {
        Some(s) => s,
        None => db.current_snapshot()?,
    };
    let from = match from {
        Some(s) => s,
        None => db
            .snapshots()?
            .iter()
            .find(|s| s.id == to)
            .and_then(|s| s.parent)
            .unwrap_or(to - 1),
    };
    let view = t.view(&db, to)?;

    let (a, b) = (db.manifest(from)?, db.manifest(to)?);
    let mut changed: Vec<&String> = b
        .iter()
        .filter(|(name, hash)| a.get(*name) != Some(hash))
        .map(|(name, _)| name)
        .collect();
    changed.sort();

    let names = |snapshot: i64| -> Result<std::collections::HashMap<u64, String>> {
        Ok(bndb_rs::resolve_names(db.symbols(snapshot, &view)?))
    };
    let (old, new) = (names(from)?, names(to)?);
    let mut renamed: Vec<String> = Vec::new();
    let mut added: Vec<String> = Vec::new();
    for (addr, name) in &new {
        match old.get(addr) {
            Some(before) if before != name => {
                renamed.push(format!("  0x{addr:08x}  {before}  ->  {name}"))
            }
            None => added.push(format!("  0x{addr:08x}  {name}")),
            _ => {}
        }
    }
    let mut removed: Vec<String> = old
        .iter()
        .filter(|(addr, _)| !new.contains_key(addr))
        .map(|(addr, name)| format!("  0x{addr:08x}  {name}"))
        .collect();
    for list in [&mut renamed, &mut added, &mut removed] {
        list.sort();
    }

    let comments = |snapshot: i64| -> Result<std::collections::HashMap<(u64, u8), String>> {
        Ok(db
            .comments(snapshot, &view)?
            .into_iter()
            .map(|c| ((c.addr, c.kind as u8), c.text))
            .collect())
    };
    let (oc, nc) = (comments(from)?, comments(to)?);
    let first = |s: &str| s.lines().next().unwrap_or("").to_string();
    let mut comment_changes: Vec<String> = nc
        .iter()
        .filter(|(key, text)| oc.get(*key) != Some(text))
        .map(|(key, text)| {
            let verb = if oc.contains_key(key) { "edited" } else { "new" };
            format!("  0x{:08x}  {verb}  {}", key.0, first(text))
        })
        .chain(
            oc.iter()
                .filter(|(key, _)| !nc.contains_key(*key))
                .map(|(key, text)| format!("  0x{:08x}  removed  {}", key.0, first(text))),
        )
        .collect();
    comment_changes.sort();

    let mut lines = vec![
        format!("snapshot {from} -> {to} in {view}"),
        format!("fields changed: {}", changed.len()),
    ];
    let section = |lines: &mut Vec<String>, title: &str, rows: &[String]| {
        lines.push(format!("{title}: {}", rows.len()));
        lines.extend(rows.iter().cloned());
    };
    section(&mut lines, "renamed", &renamed);
    section(&mut lines, "added", &added);
    section(&mut lines, "removed", &removed);
    section(&mut lines, "comments", &comment_changes);
    emit(lines)
}

fn export(t: &Target, out: &std::path::Path, strict: bool, check: bool, history: bool) -> Result<()> {
    let (db, snapshot) = t.open()?;
    let view = t.view(&db, snapshot)?;
    if history {
        return emit(project::history::replay(&db, &view, out)?);
    }
    let export = project::export(&db, snapshot, &view)?;
    project::write(out, &export.files)?;
    let mut lines = export.coverage.report();
    let size: usize = export.files.values().map(Vec::len).sum();
    lines.push(format!(
        "snapshot {snapshot} of {view}: {} functions, {} files, {size} bytes written to {}",
        export.functions,
        export.files.len(),
        out.display()
    ));
    let mut differ = 0;
    if check {
        let (report, n) = project::check::check(&db, snapshot, &view, out)?;
        lines.extend(report);
        differ = n;
    }
    emit(lines)?;
    if strict && export.coverage.unknown_count() > 0 {
        return Err(anyhow!(
            "{} unknown items with content (see unknown.json); --strict refuses them",
            export.coverage.unknown_count()
        ));
    }
    if strict && differ > 0 {
        return Err(anyhow!("{differ} disagreements between the export and the library's reading; --strict refuses them"));
    }
    Ok(())
}

fn types_h(dir: &std::path::Path) -> Result<()> {
    let header = project::header::generate(dir)?;
    let path = dir.join("types.h");
    std::fs::write(&path, header.text)?;
    let mut lines = vec![format!("written: {}", path.display())];
    match &header.target {
        Some(t) => lines.push(format!("check: clang --target={t} -ffreestanding -fsyntax-only -std=c23 {}", path.display())),
        None => lines.push("no clang target known for this platform; layout decisions assumed 8-byte alignment for 8-byte scalars".into()),
    }
    lines.extend(header.notes);
    emit(lines)
}
