use anyhow::{anyhow, bail, Result};
use std::collections::HashMap;

use crate::value;

const MAGIC: [u8; 4] = [0xf8, 0xe1, 0x87, 0xcd];

#[derive(Debug, Clone, Copy)]
pub struct BasicBlock {
    pub start: u64,
    pub end: u64,
    pub outgoing_edges: u32,
}

#[derive(Debug, Clone)]
pub struct CallSite {
    pub arch: u64,
    pub addr: u64,
    pub targets: Vec<u64>,
}

#[derive(Debug, Clone, Copy)]
pub struct CodeRef {
    pub arch: u64,
    pub from: u64,
    pub to: u64,
}

pub struct AnalysisCache {
    fields: HashMap<String, Vec<u8>>,
}

impl AnalysisCache {
    pub fn parse(blob: &[u8]) -> Result<Self> {
        if blob.len() < 4 || blob[..4] != MAGIC {
            bail!("analysis cache does not start with the expected magic");
        }
        let mut fields = HashMap::new();
        let mut i = 4;
        while i < blob.len() {
            let name_len = read_u16(blob, i)? as usize;
            i += 2;
            let name = blob
                .get(i..i + name_len)
                .ok_or_else(|| anyhow!("truncated field name in analysis cache"))?;
            let name = String::from_utf8_lossy(name).into_owned();
            i += name_len;
            let len = read_u32(blob, i)? as usize;
            i += 4;
            let raw = blob
                .get(i..i + len)
                .ok_or_else(|| anyhow!("truncated value for {name} in analysis cache"))?;
            i += len;
            fields.insert(name, value::decode(raw)?);
        }
        Ok(Self { fields })
    }

    pub fn snapshot(&self) -> Option<i64> {
        let raw = self.fields.get("snapshot")?;
        std::str::from_utf8(raw).ok()?.trim().parse().ok()
    }

    pub fn version(&self) -> Option<String> {
        let raw = self.fields.get("version_string")?;
        Some(String::from_utf8_lossy(raw).trim_matches('"').to_string())
    }

    pub fn field(&self, name: &str) -> Option<&[u8]> {
        self.fields.get(name).map(|v| v.as_slice())
    }

    pub fn field_names(&self) -> impl Iterator<Item = &str> {
        self.fields.keys().map(|k| k.as_str())
    }

    pub fn function_key(view: &str, platform: &str, addr: u64) -> String {
        format!("{view}/func_{platform}_{addr:x}")
    }

    pub fn describes_function(&self, key: &str) -> bool {
        self.fields.contains_key(&format!("{key}/basic_block_info"))
    }

    pub fn basic_blocks(&self, key: &str, entry: u64) -> Result<Vec<BasicBlock>> {
        let Some(raw) = self.field(&format!("{key}/basic_block_info")) else {
            return Ok(Vec::new());
        };
        let blocks: Vec<BasicBlock> = records(raw, 24, "basic_block_info")?
            .map(|r| {
                let (start, end) = (read_u64(r, 0)?, read_u64(r, 8)?);
                if start > end {
                    bail!("{key} has a basic block ending ({end:#x}) before it starts ({start:#x})");
                }
                Ok(BasicBlock { start, end, outgoing_edges: read_u32(r, 16)? })
            })
            .collect::<Result<_>>()?;
        if !blocks.is_empty() && !blocks.iter().any(|b| b.start == entry) {
            bail!(
                "{key}: none of its {} cached basic blocks starts at the function's own \
                 entry {entry:#x}, so the cache does not describe this function",
                blocks.len()
            );
        }
        Ok(blocks)
    }

    pub fn call_sites(&self, key: &str) -> Result<Vec<CallSite>> {
        let Some(raw) = self.field(&format!("{key}/callSites")) else {
            return Ok(Vec::new());
        };
        let mut out = Vec::new();
        let mut i = 0;
        while i < raw.len() {
            let arch = read_u64(raw, i)?;
            let addr = read_u64(raw, i + 8)?;
            let len = read_u64(raw, i + 16)? as usize;
            i += 24;
            if !len.is_multiple_of(8) || i + len > raw.len() {
                bail!("callSites target list of {len} bytes does not fit the record");
            }
            let mut targets = Vec::with_capacity(len / 8);
            for j in (0..len).step_by(8) {
                targets.push(read_u64(raw, i + j)?);
            }
            i += len;
            out.push(CallSite { arch, addr, targets });
        }
        Ok(out)
    }

    pub fn code_refs(&self, key: &str, which: &str) -> Result<Vec<CodeRef>> {
        let Some(raw) = self.field(&format!("{key}/{which}")) else {
            return Ok(Vec::new());
        };
        records(raw, 24, which)?
            .map(|r| {
                Ok(CodeRef {
                    arch: read_u64(r, 0)?,
                    from: read_u64(r, 8)?,
                    to: read_u64(r, 16)?,
                })
            })
            .collect()
    }
}

fn records<'a>(
    raw: &'a [u8],
    size: usize,
    what: &str,
) -> Result<impl Iterator<Item = &'a [u8]> + 'a> {
    if !raw.len().is_multiple_of(size) {
        bail!("{what} is {} bytes, not a multiple of {size}", raw.len());
    }
    Ok(raw.chunks_exact(size))
}

fn read_u16(b: &[u8], at: usize) -> Result<u16> {
    let s = b.get(at..at + 2).ok_or_else(|| anyhow!("short read at {at}"))?;
    Ok(u16::from_le_bytes(s.try_into().unwrap()))
}

fn read_u32(b: &[u8], at: usize) -> Result<u32> {
    let s = b.get(at..at + 4).ok_or_else(|| anyhow!("short read at {at}"))?;
    Ok(u32::from_le_bytes(s.try_into().unwrap()))
}

fn read_u64(b: &[u8], at: usize) -> Result<u64> {
    let s = b.get(at..at + 8).ok_or_else(|| anyhow!("short read at {at}"))?;
    Ok(u64::from_le_bytes(s.try_into().unwrap()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn blob(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        for (name, val) in entries {
            let val = value::encode_raw(val);
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(&(val.len() as u32).to_le_bytes());
            out.extend_from_slice(&val);
        }
        out
    }

    #[test]
    fn rejects_foreign_blob() {
        assert!(AnalysisCache::parse(b"not a cache").is_err());
    }

    #[test]
    fn reads_scalars() {
        let c = AnalysisCache::parse(&blob(&[
            ("snapshot", b"296"),
            ("version_string", b"\"5.3.9757\""),
        ]))
        .unwrap();
        assert_eq!(c.snapshot(), Some(296));
        assert_eq!(c.version().as_deref(), Some("5.3.9757"));
    }

    #[test]
    fn reads_basic_blocks() {
        let mut rec = Vec::new();
        rec.extend_from_slice(&0x0800124cu64.to_le_bytes());
        rec.extend_from_slice(&0x0800124eu64.to_le_bytes());
        rec.extend_from_slice(&2u32.to_le_bytes());
        rec.extend_from_slice(&[0, 0, 0, 1]);
        let c = AnalysisCache::parse(&blob(&[("V/func_a_1/basic_block_info", &rec)])).unwrap();
        let bb = c.basic_blocks("V/func_a_1", 0x0800124c).unwrap();
        assert_eq!(bb.len(), 1);
        assert_eq!((bb[0].start, bb[0].end, bb[0].outgoing_edges), (0x0800124c, 0x0800124e, 2));
    }

    #[test]
    fn blocks_that_do_not_belong_to_the_function_are_refused() {
        let mut rec = Vec::new();
        rec.extend_from_slice(&0x0800124cu64.to_le_bytes());
        rec.extend_from_slice(&0x0800124eu64.to_le_bytes());
        rec.extend_from_slice(&2u32.to_le_bytes());
        rec.extend_from_slice(&[0, 0, 0, 1]);
        let c = AnalysisCache::parse(&blob(&[("V/func_a_1/basic_block_info", &rec)])).unwrap();
        assert!(c.basic_blocks("V/func_a_1", 0x124c).is_err());
    }

    #[test]
    fn a_truncated_record_is_refused_rather_than_rounded_down() {
        let c = AnalysisCache::parse(&blob(&[("V/func_a_1/basic_block_info", &[0u8; 30])])).unwrap();
        assert!(c.basic_blocks("V/func_a_1", 0).is_err());
    }

    #[test]
    fn call_site_targets_are_length_prefixed() {
        let mut rec = Vec::new();
        rec.extend_from_slice(&0u64.to_le_bytes());
        rec.extend_from_slice(&0x080001c6u64.to_le_bytes());
        rec.extend_from_slice(&8u64.to_le_bytes());
        rec.extend_from_slice(&0x08000298u64.to_le_bytes());
        rec.extend_from_slice(&0u64.to_le_bytes());
        rec.extend_from_slice(&0x080001deu64.to_le_bytes());
        rec.extend_from_slice(&0u64.to_le_bytes());
        let c = AnalysisCache::parse(&blob(&[("V/func_a_1/callSites", &rec)])).unwrap();
        let sites = c.call_sites("V/func_a_1").unwrap();
        assert_eq!(sites.len(), 2);
        assert_eq!(sites[0].targets, vec![0x08000298]);
        assert!(sites[1].targets.is_empty());
    }

    #[test]
    fn missing_function_has_no_blocks() {
        let c = AnalysisCache::parse(&blob(&[])).unwrap();
        assert!(c.basic_blocks("V/func_a_1", 0x1000).unwrap().is_empty());
    }
}
