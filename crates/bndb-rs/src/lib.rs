//! Reader for Binary Ninja `.bndb` databases.

pub mod cache;
pub mod comments;
pub mod contents;
pub mod ctype;
pub mod datavars;
pub mod functype;
pub mod lzf;
pub mod value;
pub mod xrefs;

use anyhow::{anyhow, Context, Result};
use rusqlite::{Connection, OpenFlags};
use serde::Deserialize;
use serde_json::Value as Json;
use std::collections::HashMap;
use std::path::Path;

use cache::AnalysisCache;
use ctype::TypePrinter;
use datavars::DataVarMap;
use functype::Registers;
use xrefs::Xrefs;

#[derive(Debug, Clone, Deserialize)]
pub struct Symbol {
    pub addr: u64,
    pub raw: String,
    pub full: String,
    pub short: String,
    #[serde(default)]
    pub binding: String,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub namespace: Vec<String>,
    #[serde(default)]
    pub ordinal: i64,
    #[serde(skip)]
    pub auto: bool,
}

pub fn resolve_names(symbols: impl IntoIterator<Item = Symbol>) -> HashMap<u64, String> {
    let mut names = HashMap::new();
    for sym in symbols {
        names.entry(sym.addr).or_insert(sym.full);
    }
    names
}

#[derive(Debug, Clone)]
pub struct Function {
    pub addr: u64,
    pub platform: String,
    pub name: Option<String>,
    pub auto: bool,
}

#[derive(Debug, Clone)]
pub struct DataVar {
    pub addr: u64,
    pub auto: bool,
    pub confidence: u64,
    pub width: u64,
    pub ty: Json,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Type {
    pub id: String,
    pub name: Vec<String>,
    #[serde(rename = "type")]
    pub definition: serde_json::Value,
    #[serde(skip)]
    pub auto: bool,
}

impl Type {
    pub fn name(&self) -> String {
        self.name.join("::")
    }

    pub fn kind(&self) -> &str {
        self.definition.get("type").and_then(|k| k.as_str()).unwrap_or("?")
    }

    pub fn members(&self) -> Option<&Vec<serde_json::Value>> {
        self.definition.get("struct")?.get("members")?.as_array()
    }

    pub fn enum_members(&self) -> Option<&Vec<serde_json::Value>> {
        self.definition.get("enum")?.get("members")?.as_array()
    }

    pub fn width(&self) -> Option<u64> {
        self.definition
            .get("struct")
            .and_then(|s| s.get("width"))
            .or_else(|| self.definition.get("width"))
            .and_then(|w| w.as_u64())
    }
}

#[derive(Debug, Clone)]
pub struct Snapshot {
    pub id: i64,
    pub name: String,
    pub parent: Option<i64>,
    pub auto: bool,
}

pub struct Bndb {
    conn: Connection,
}

impl Bndb {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .with_context(|| format!("opening {}", path.display()))?;
        Ok(Self { conn })
    }

    /// Open a self-contained database image from memory, read-only.
    ///
    /// Use a closed snapshot with no pending SQLite journal or WAL. This copies
    /// the bytes into SQLite-owned memory, so callers can release the original
    /// buffer immediately. For large local databases prefer [Self::open].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        use rusqlite::{ffi, serialize::OwnedData, DatabaseName};
        use std::ptr::NonNull;

        let mut conn = Connection::open_in_memory()?;
        // SAFETY: SQLite must free the deserialized image with sqlite3_free.
        // Allocate the full length with its matching allocator, initialize all
        // bytes from a disjoint live slice, then transfer ownership exactly once.
        let image = unsafe {
            let ptr = NonNull::new(ffi::sqlite3_malloc64(bytes.len() as u64).cast::<u8>())
                .context("allocating SQLite database image")?;
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr.as_ptr(), bytes.len());
            OwnedData::from_raw_nonnull(ptr, bytes.len())
        };
        conn.deserialize(DatabaseName::Main, image, true)?;
        // Deserialization defers decoding until the first database read.
        conn.query_row("SELECT count(*) FROM sqlite_schema", [], |_| Ok(()))?;
        Ok(Self { conn })
    }

    pub fn global(&self, name: &str) -> Result<Option<Vec<u8>>> {
        let blob: Option<Vec<u8>> = self
            .conn
            .query_row("SELECT value FROM global WHERE name = ?1", [name], |r| r.get(0))
            .ok();
        blob.map(|b| value::decode(&b)).transpose()
    }

    pub fn current_snapshot(&self) -> Result<i64> {
        let raw = self
            .global("current")?
            .ok_or_else(|| anyhow!("no `current` entry in the global table"))?;
        Ok(String::from_utf8(raw)?.trim().parse()?)
    }

    fn data_id(&self, snapshot: i64) -> Result<i64> {
        self.conn
            .query_row("SELECT data FROM snapshot WHERE id = ?1", [snapshot], |r| r.get(0))
            .with_context(|| format!("no snapshot {snapshot}"))
    }

    pub fn views(&self, snapshot: i64) -> Result<Vec<String>> {
        let mut views: Vec<String> = self
            .field_names(snapshot)?
            .into_iter()
            .filter_map(|n| n.split_once('/').map(|(v, _)| v.to_string()))
            .collect();
        views.sort();
        views.dedup();
        Ok(views)
    }

    pub fn field_names(&self, snapshot: i64) -> Result<Vec<String>> {
        let data_id = self.data_id(snapshot)?;
        let mut stmt = self
            .conn
            .prepare("SELECT field_name FROM snapshot_data_fields WHERE data_id = ?1")?;
        let names = stmt
            .query_map([data_id], |r| r.get::<_, Vec<u8>>(0))?
            .map(|blob| value::decode_str(&blob?))
            .collect::<Result<Vec<_>>>()?;
        Ok(names)
    }

    pub fn field(&self, snapshot: i64, name: &str) -> Result<Option<Vec<u8>>> {
        let data_id = self.data_id(snapshot)?;
        let key = value::encode_raw(name.as_bytes());
        let row = self
            .conn
            .query_row(
                "SELECT c.contents, f.chunk_offset
                   FROM snapshot_data_fields d
                   JOIN snapshot_fields f ON f.hash = d.field_hash
                   JOIN snapshot_field_chunks c ON c.id = f.chunk_id
                  WHERE d.data_id = ?1 AND d.field_name = ?2",
                rusqlite::params![data_id, key],
                |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?)),
            )
            .ok();
        let Some((chunk, offset)) = row else { return Ok(None) };
        let offset = offset as usize;
        if offset > chunk.len() {
            return Err(anyhow!("chunk offset {offset} past end of chunk for {name}"));
        }
        Ok(Some(
            value::decode(&chunk[offset..]).with_context(|| format!("decoding field {name}"))?,
        ))
    }

    pub fn fields(&self, snapshot: i64, prefix: &str) -> Result<Vec<(String, Vec<u8>)>> {
        let data_id = self.data_id(snapshot)?;
        let mut stmt = self.conn.prepare(
            "SELECT d.field_name, c.contents, f.chunk_offset
               FROM snapshot_data_fields d
               JOIN snapshot_fields f ON f.hash = d.field_hash
               JOIN snapshot_field_chunks c ON c.id = f.chunk_id
              WHERE d.data_id = ?1",
        )?;
        let mut out = Vec::new();
        let mut rows = stmt.query([data_id])?;
        while let Some(row) = rows.next()? {
            let name = value::decode_str(&row.get::<_, Vec<u8>>(0)?)?;
            if !name.starts_with(prefix) {
                continue;
            }
            let chunk: Vec<u8> = row.get(1)?;
            let offset = row.get::<_, i64>(2)? as usize;
            if offset > chunk.len() {
                return Err(anyhow!("chunk offset {offset} past end of chunk for {name}"));
            }
            let decoded = value::decode(&chunk[offset..])
                .with_context(|| format!("decoding field {name}"))?;
            out.push((name, decoded));
        }
        Ok(out)
    }

    pub(crate) fn json_field<T: serde::de::DeserializeOwned>(
        &self,
        snapshot: i64,
        name: &str,
    ) -> Result<Option<T>> {
        let Some(raw) = self.field(snapshot, name)? else { return Ok(None) };
        Ok(Some(
            parse_json(&raw).with_context(|| format!("parsing field {name}"))?,
        ))
    }

    pub fn image_base(&self, snapshot: i64, view: &str) -> Result<u64> {
        let settings: Option<Json> = self.json_field(snapshot, "Raw/bvt_settings")?;
        Ok(settings
            .as_ref()
            .and_then(|s| s.get(view))
            .and_then(|s| s.get("loader.imageBase"))
            .and_then(Json::as_u64)
            .unwrap_or(0))
    }

    pub fn mapped_regions(&self, snapshot: i64, view: &str) -> Result<Vec<(u64, u64)>> {
        let base = self.image_base(snapshot, view)?;
        let mut ranges: Vec<(u64, u64)> = Vec::new();

        let map: Option<Json> = self.json_field(snapshot, &format!("{view}/memory_map"))?;
        for r in map
            .as_ref()
            .and_then(|m| m.get("memory_regions"))
            .and_then(Json::as_array)
            .into_iter()
            .flatten()
        {
            let (Some(start), Some(end)) =
                (r.get("start").and_then(Json::as_u64), r.get("end").and_then(Json::as_u64))
            else {
                continue;
            };
            ranges.push((start + base, end + base + 1));
        }

        let segments: Option<Vec<Json>> = self.json_field(snapshot, &format!("{view}/segments"))?;
        for seg in segments.unwrap_or_default() {
            let (Some(start), Some(len)) =
                (seg.get("start").and_then(Json::as_u64), seg.get("length").and_then(Json::as_u64))
            else {
                continue;
            };
            ranges.push((start + base, start + base + len));
        }

        ranges.sort_unstable();
        let mut merged: Vec<(u64, u64)> = Vec::with_capacity(ranges.len());
        for (start, end) in ranges {
            match merged.last_mut() {
                Some(last) if start <= last.1 => last.1 = last.1.max(end),
                _ => merged.push((start, end)),
            }
        }
        Ok(merged)
    }

    pub fn analysis_cache(&self) -> Result<Option<AnalysisCache>> {
        let blob: Option<Vec<u8>> = self
            .conn
            .query_row("SELECT chunk FROM analysis_cache LIMIT 1", [], |r| r.get(0))
            .ok();
        let Some(blob) = blob else { return Ok(None) };
        let decoded = value::decode(&blob).context("decoding the analysis cache")?;
        Ok(Some(AnalysisCache::parse(&decoded)?))
    }

    pub fn analysis_cache_at(&self, snapshot: i64) -> Result<AnalysisCache> {
        let cache = self.analysis_cache()?.ok_or_else(|| {
            anyhow!(
                "this database has no analysis_cache row, so it holds no basic blocks and no \
                 cross references; open it in Binary Ninja and save it to write one"
            )
        })?;
        match cache.snapshot() {
            Some(cached) if cached == snapshot => Ok(cache),
            Some(cached) => Err(anyhow!(
                "the analysis cache describes snapshot {cached}, not {snapshot}; analysis is \
                 cached only for the snapshot the database was last saved at, so basic blocks \
                 and cross references cannot be read for any other one"
            )),
            None => Err(anyhow!("the analysis cache does not say which snapshot it describes")),
        }
    }

    pub fn symbols(&self, snapshot: i64, view: &str) -> Result<Vec<Symbol>> {
        let base = self.image_base(snapshot, view)?;
        let mut out = Vec::new();
        for (field, auto) in [("symbols", false), ("auto_symbols", true)] {
            let syms: Option<Vec<Symbol>> = self.json_field(snapshot, &format!("{view}/{field}"))?;
            out.extend(syms.unwrap_or_default().into_iter().map(|mut s| {
                s.auto = auto;
                s.addr += base;
                s
            }));
        }
        Ok(out)
    }

    pub fn data_vars(&self, snapshot: i64, view: &str) -> Result<Vec<DataVar>> {
        let base = self.image_base(snapshot, view)?;
        let printer = self.type_printer(snapshot, view)?;
        let mut out = Vec::new();
        for (field, auto) in [("data_vars", false), ("auto_data_vars", true)] {
            let vars: Option<Vec<Json>> = self.json_field(snapshot, &format!("{view}/{field}"))?;
            for v in vars.unwrap_or_default() {
                let Some(addr) = v.get("address").and_then(Json::as_u64) else { continue };
                let ty = v.get("type").cloned().unwrap_or(Json::Null);
                out.push(DataVar {
                    addr: addr + base,
                    auto,
                    confidence: v.get("confidence").and_then(Json::as_u64).unwrap_or(0),
                    width: printer.width(&ty),
                    ty,
                });
            }
        }
        Ok(out)
    }

    pub fn data_var_map(&self, snapshot: i64, view: &str) -> Result<DataVarMap> {
        Ok(DataVarMap::build(&self.data_vars(snapshot, view)?))
    }

    pub fn xrefs(&self, snapshot: i64, view: &str) -> Result<Xrefs> {
        let cache = self.analysis_cache_at(snapshot)?;
        let base = self.image_base(snapshot, view)?;
        Xrefs::build(&cache, view, base, &self.functions(snapshot, view)?)
    }

    pub fn image(&self) -> Result<Option<Vec<u8>>> {
        let blob: Option<Vec<u8>> = self
            .conn
            .query_row("SELECT data FROM file_data LIMIT 1", [], |r| r.get(0))
            .ok();
        blob.map(|b| value::decode(&b).context("decoding the stored image")).transpose()
    }

    pub fn snapshots(&self) -> Result<Vec<Snapshot>> {
        let mut stmt = self
            .conn
            .prepare("SELECT id, name, parent, auto FROM snapshot ORDER BY id")?;
        let rows = stmt
            .query_map([], |r| {
                Ok(Snapshot {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    parent: r.get(2)?,
                    auto: r.get::<_, Option<bool>>(3)?.unwrap_or(false),
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn manifest(&self, snapshot: i64) -> Result<HashMap<String, Vec<u8>>> {
        let data_id = self.data_id(snapshot)?;
        let mut stmt = self
            .conn
            .prepare("SELECT field_name, field_hash FROM snapshot_data_fields WHERE data_id = ?1")?;
        let mut out = HashMap::new();
        let mut rows = stmt.query([data_id])?;
        while let Some(row) = rows.next()? {
            out.insert(value::decode_str(&row.get::<_, Vec<u8>>(0)?)?, row.get::<_, Vec<u8>>(1)?);
        }
        Ok(out)
    }

    pub fn type_printer(&self, snapshot: i64, view: &str) -> Result<TypePrinter> {
        Ok(TypePrinter::new(&self.types(snapshot, view)?))
    }

    pub fn registers(&self, snapshot: i64, view: &str) -> Result<Registers> {
        let t: Option<Json> =
            self.json_field(snapshot, &format!("{view}/ArchitectureEnumTranslation"))?;
        Ok(Registers::parse(&t.unwrap_or(Json::Null)))
    }

    pub fn function_type(
        &self,
        snapshot: i64,
        view: &str,
        base: u64,
        printer: &TypePrinter,
        regs: &Registers,
        func: &Function,
    ) -> Result<Option<String>> {
        let key = AnalysisCache::function_key(view, &func.platform, func.addr - base);
        let Some(analysis): Option<Json> = self.json_field(snapshot, &format!("{key}/analysis"))?
        else {
            return Ok(None);
        };
        Ok(functype::render(printer, regs, &analysis, &func.platform))
    }

    pub fn function_prototypes(
        &self,
        snapshot: i64,
        view: &str,
    ) -> Result<HashMap<u64, functype::Prototype>> {
        let base = self.image_base(snapshot, view)?;
        let printer = self.type_printer(snapshot, view)?;
        let regs = self.registers(snapshot, view)?;
        let prefix = format!("{view}/func_");
        let mut out = HashMap::new();
        for (name, raw) in self.fields(snapshot, &prefix)? {
            let Some(rest) = name.strip_prefix(&prefix).and_then(|r| r.strip_suffix("/analysis"))
            else {
                continue;
            };
            let Some((platform, addr)) = rest.rsplit_once('_') else { continue };
            let Ok(addr) = u64::from_str_radix(addr, 16) else { continue };
            let analysis: Json =
                parse_json(&raw).with_context(|| format!("parsing field {name}"))?;
            if let Some(p) = functype::describe(&printer, &regs, &analysis, platform) {
                out.insert(addr + base, p);
            }
        }
        Ok(out)
    }

    pub fn function_types(&self, snapshot: i64, view: &str) -> Result<HashMap<u64, String>> {
        let base = self.image_base(snapshot, view)?;
        let printer = self.type_printer(snapshot, view)?;
        let regs = self.registers(snapshot, view)?;
        let prefix = format!("{view}/func_");
        let mut out = HashMap::new();
        for (name, raw) in self.fields(snapshot, &prefix)? {
            let Some(rest) = name.strip_prefix(&prefix).and_then(|r| r.strip_suffix("/analysis"))
            else {
                continue;
            };
            let Some((platform, addr)) = rest.rsplit_once('_') else { continue };
            let Ok(addr) = u64::from_str_radix(addr, 16) else { continue };
            let analysis: Json =
                parse_json(&raw).with_context(|| format!("parsing field {name}"))?;
            if let Some(ty) = functype::render(&printer, &regs, &analysis, platform) {
                out.insert(addr + base, ty);
            }
        }
        Ok(out)
    }

    pub fn types(&self, snapshot: i64, view: &str) -> Result<Vec<Type>> {
        let mut out = Vec::new();
        for (field, auto) in [("types_by_id", false), ("auto_types_by_id", true)] {
            let types: Option<Vec<Type>> = self.json_field(snapshot, &format!("{view}/{field}"))?;
            out.extend(types.unwrap_or_default().into_iter().map(|mut t| {
                t.auto = auto;
                t
            }));
        }
        Ok(out)
    }

    pub fn functions(&self, snapshot: i64, view: &str) -> Result<Vec<Function>> {
        let base = self.image_base(snapshot, view)?;
        let names =
            resolve_names(self.symbols(snapshot, view)?.into_iter().filter(|s| s.kind != "data"));
        let listed: Option<Vec<Json>> = self.json_field(snapshot, &format!("{view}/functions"))?;
        let mut funcs: Vec<Function> = match listed {
            Some(list) => list
                .iter()
                .filter_map(|f| {
                    let addr = f.get("addr").and_then(Json::as_u64)? + base;
                    Some(Function {
                        addr,
                        platform: f.get("platform").and_then(Json::as_str)?.to_string(),
                        name: names.get(&addr).cloned(),
                        auto: f.get("auto").and_then(Json::as_bool).unwrap_or(false),
                    })
                })
                .collect(),
            None => {
                let prefix = format!("{view}/func_");
                self.field_names(snapshot)?
                    .iter()
                    .filter_map(|name| {
                        let rest = name.strip_prefix(&prefix)?.strip_suffix("/data")?;
                        let (platform, addr) = rest.rsplit_once('_')?;
                        let addr = u64::from_str_radix(addr, 16).ok()? + base;
                        Some(Function {
                            addr,
                            platform: platform.to_string(),
                            name: names.get(&addr).cloned(),
                            auto: false,
                        })
                    })
                    .collect()
            }
        };
        funcs.sort_by_key(|f| f.addr);
        Ok(funcs)
    }
}

pub fn parse_json<T: serde::de::DeserializeOwned>(raw: &[u8]) -> Result<T> {
    let strict = match from_json_bytes(raw) {
        Ok(v) => return Ok(v),
        Err(e) => e,
    };
    match std::str::from_utf8(raw) {
        Ok(_) => Err(strict.into()),
        Err(_) => Ok(from_json_bytes(String::from_utf8_lossy(raw).as_bytes())?),
    }
}

fn from_json_bytes<T: serde::de::DeserializeOwned>(raw: &[u8]) -> serde_json::Result<T> {
    let mut de = serde_json::Deserializer::from_slice(raw);
    de.disable_recursion_limit();
    let value = T::deserialize(&mut de)?;
    de.end()?;
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn image_is_read_only_and_owns_its_bytes() -> Result<()> {
        let db = {
            let src = Connection::open_in_memory()?;
            src.execute("CREATE TABLE global (name TEXT, value BLOB)", [])?;
            src.execute("INSERT INTO global VALUES ('current', ?1)", [value::encode_raw(b"22")])?;
            let image = src.serialize(rusqlite::DatabaseName::Main)?;
            Bndb::from_bytes(&image)?
        };
        assert_eq!(db.current_snapshot()?, 22);
        assert!(db.conn.execute("DELETE FROM global", []).is_err());
        assert!(Bndb::from_bytes(b"invalid").is_err());
        assert!(Bndb::from_bytes(&[]).is_err());
        Ok(())
    }

    fn sym(addr: u64, full: &str, auto: bool) -> Symbol {
        Symbol {
            addr,
            raw: full.into(),
            full: full.into(),
            short: full.into(),
            binding: String::new(),
            kind: "func".into(),
            namespace: Vec::new(),
            ordinal: 0,
            auto,
        }
    }

    #[test]
    fn a_user_name_wins_over_the_auto_one_beneath_it() {
        let names = resolve_names([
            sym(0x8001008, "_localtime_r", false),
            sym(0x8001008, "sub_8001008", true),
        ]);
        assert_eq!(names[&0x8001008], "_localtime_r");
    }
}
