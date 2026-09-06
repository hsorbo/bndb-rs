//! Who points at what: the reference index, inverted.

use anyhow::Result;
use std::collections::{BTreeSet, HashMap};

use crate::cache::AnalysisCache;
use crate::Function;

pub struct Xrefs {
    callers: HashMap<u64, BTreeSet<u64>>,
    referrers: HashMap<u64, BTreeSet<Referrer>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Referrer {
    pub function: u64,
    pub from: u64,
    pub indirect: bool,
}

impl Xrefs {
    pub fn build(
        cache: &AnalysisCache,
        view: &str,
        base: u64,
        functions: &[Function],
    ) -> Result<Self> {
        let mut callers: HashMap<u64, BTreeSet<u64>> = HashMap::new();
        let mut referrers: HashMap<u64, BTreeSet<Referrer>> = HashMap::new();
        for f in functions {
            let key = AnalysisCache::function_key(view, &f.platform, f.addr - base);
            for site in cache.call_sites(&key)? {
                for target in site.targets {
                    callers.entry(target).or_default().insert(f.addr);
                }
            }
            for (which, indirect) in [("direct_refs", false), ("indirect_refs", true)] {
                for r in cache.code_refs(&key, which)? {
                    referrers
                        .entry(r.to)
                        .or_default()
                        .insert(Referrer { function: f.addr, from: r.from, indirect });
                }
            }
        }
        Ok(Self { callers, referrers })
    }

    pub fn callers(&self, addr: u64) -> Vec<u64> {
        self.callers.get(&addr).map(|s| s.iter().copied().collect()).unwrap_or_default()
    }

    pub fn caller_count(&self, addr: u64) -> usize {
        self.callers.get(&addr).map_or(0, BTreeSet::len)
    }

    pub fn referrers(&self, addr: u64) -> Vec<Referrer> {
        self.referrers.get(&addr).map(|s| s.iter().copied().collect()).unwrap_or_default()
    }

    pub fn referrer_count(&self, addr: u64) -> usize {
        self.referrers
            .get(&addr)
            .map(|s| s.iter().map(|r| r.function).collect::<BTreeSet<_>>().len())
            .unwrap_or(0)
    }

    pub fn referenced_addresses(&self) -> Vec<u64> {
        let mut addrs: Vec<u64> = self.referrers.keys().copied().collect();
        addrs.sort_unstable();
        addrs
    }
}
