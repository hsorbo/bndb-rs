//! Which data variable is *live* at an address.

use crate::DataVar;

pub struct DataVarMap {
    live: Vec<DataVar>,
    widest: u64,
}

impl DataVarMap {
    pub fn build(vars: &[DataVar]) -> Self {
        let mut by_addr: std::collections::HashMap<u64, DataVar> = std::collections::HashMap::new();
        for v in vars {
            let keep = match by_addr.get(&v.addr) {
                Some(kept) => kept.auto && !v.auto,
                None => true,
            };
            if keep {
                by_addr.insert(v.addr, v.clone());
            }
        }

        let mut user: Vec<(u64, u64)> =
            by_addr.values().filter(|v| !v.auto).map(|v| (v.addr, v.width)).collect();
        user.sort_unstable();
        let covered = |addr: u64| {
            let i = user.partition_point(|(start, _)| *start <= addr);
            i > 0 && {
                let (start, width) = user[i - 1];
                start < addr && addr < start + width
            }
        };

        let mut live: Vec<DataVar> =
            by_addr.into_values().filter(|v| !v.auto || !covered(v.addr)).collect();
        live.sort_by_key(|v| v.addr);
        let widest = live.iter().map(|v| v.width).max().unwrap_or(0);
        Self { live, widest }
    }

    pub fn at(&self, addr: u64) -> Option<&DataVar> {
        let end = self.live.partition_point(|v| v.addr <= addr);
        self.live[..end]
            .iter()
            .rev()
            .take_while(|v| addr - v.addr <= self.widest)
            .find(|v| (addr < v.addr + v.width) || (v.addr == addr && !v.auto))
    }

    pub fn all(&self) -> &[DataVar] {
        &self.live
    }
}
