//! The file a snapshot describes, and how snapshots follow one another.

use anyhow::{anyhow, Context, Result};

use crate::{value, Bndb};

pub type HashedField = (String, Vec<u8>, Option<Vec<u8>>);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Contents {
    pub id: i64,
    pub size: u64,
    pub pieces: Vec<(u64, i64)>,
}

impl Bndb {
    pub fn contents_of(&self, snapshot: i64) -> Result<Option<Contents>> {
        let id: Option<i64> = self
            .conn
            .query_row("SELECT contents FROM snapshot WHERE id = ?1", [snapshot], |r| r.get(0))
            .with_context(|| format!("no snapshot {snapshot}"))?;
        let Some(id) = id else { return Ok(None) };
        let size: i64 = self
            .conn
            .query_row("SELECT size FROM file_contents WHERE id = ?1", [id], |r| r.get(0))
            .with_context(|| format!("no file_contents row {id}"))?;
        let mut stmt = self
            .conn
            .prepare("SELECT offset, data FROM file_section WHERE contents = ?1 ORDER BY offset")?;
        let pieces = stmt
            .query_map([id], |r| Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Some(Contents { id, size: size as u64, pieces }))
    }

    pub fn file_at(&self, snapshot: i64) -> Result<Option<Vec<u8>>> {
        let Some(contents) = self.contents_of(snapshot)? else { return Ok(None) };
        let mut out: Vec<u8> = Vec::with_capacity(contents.size as usize);
        for (offset, data) in &contents.pieces {
            if *offset != out.len() as u64 {
                return Err(anyhow!(
                    "file contents {}: piece at {offset:#x} does not follow the {:#x} bytes \
                     before it",
                    contents.id,
                    out.len()
                ));
            }
            let blob: Vec<u8> = self
                .conn
                .query_row("SELECT data FROM file_data WHERE id = ?1", [data], |r| r.get(0))
                .with_context(|| format!("no file_data row {data}"))?;
            out.extend(value::decode(&blob).context("decoding a stored file piece")?);
        }
        if out.len() as u64 != contents.size {
            return Err(anyhow!(
                "file contents {}: pieces add up to {} bytes, not the recorded {}",
                contents.id,
                out.len(),
                contents.size
            ));
        }
        Ok(Some(out))
    }

    pub fn snapshot_edges(&self) -> Result<Vec<(i64, i64)>> {
        let mut stmt = self
            .conn
            .prepare("SELECT parent_id, child_id FROM snapshot_relations ORDER BY child_id")?;
        let edges = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(edges)
    }

    pub fn fields_hashed(
        &self,
        snapshot: i64,
        want: impl Fn(&str, &[u8]) -> bool,
    ) -> Result<Vec<HashedField>> {
        let data_id: i64 = self
            .conn
            .query_row("SELECT data FROM snapshot WHERE id = ?1", [snapshot], |r| r.get(0))
            .with_context(|| format!("no snapshot {snapshot}"))?;
        let mut stmt = self
            .conn
            .prepare("SELECT field_name, field_hash FROM snapshot_data_fields WHERE data_id = ?1")?;
        let mut chunk_of = self.conn.prepare(
            "SELECT c.contents, f.chunk_offset
               FROM snapshot_fields f
               JOIN snapshot_field_chunks c ON c.id = f.chunk_id
              WHERE f.hash = ?1",
        )?;
        let mut out = Vec::new();
        let mut rows = stmt.query([data_id])?;
        while let Some(row) = rows.next()? {
            let name = value::decode_str(&row.get::<_, Vec<u8>>(0)?)?;
            let hash: Vec<u8> = row.get(1)?;
            if !want(&name, &hash) {
                out.push((name, hash, None));
                continue;
            }
            let (chunk, offset): (Vec<u8>, i64) = chunk_of
                .query_row([&hash], |r| Ok((r.get(0)?, r.get(1)?)))
                .with_context(|| format!("no stored value for field {name}"))?;
            let offset = offset as usize;
            if offset > chunk.len() {
                return Err(anyhow!("chunk offset {offset} past end of chunk for {name}"));
            }
            let decoded = value::decode(&chunk[offset..])
                .with_context(|| format!("decoding field {name}"))?;
            out.push((name, hash, Some(decoded)));
        }
        Ok(out)
    }
}
