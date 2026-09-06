use anyhow::{anyhow, Context, Result};
use bndb_rs::Bndb;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Instant;

use super::{export_fields, Memo};

fn zone_offset(abbr: &str) -> Option<&'static str> {
    Some(match abbr {
        "UTC" | "GMT" => "+0000",
        "BST" | "CET" => "+0100",
        "CEST" | "EET" => "+0200",
        "EEST" => "+0300",
        "EST" => "-0500",
        "EDT" | "CST" => "-0400",
        "PST" => "-0800",
        "PDT" => "-0700",
        _ => return None,
    })
}

pub fn snapshot_date(name: &str) -> Option<String> {
    let parts: Vec<&str> = name.split_whitespace().collect();
    let [_, _, month, day, time, year, zone] = parts[..] else { return None };
    let month = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
        .iter()
        .position(|m| *m == month)?
        + 1;
    let day: u32 = day.parse().ok()?;
    let year: u32 = year.parse().ok()?;
    if time.len() != 8 || time.split(':').count() != 3 {
        return None;
    }
    Some(format!("{year:04}-{month:02}-{day:02} {time} {}", zone_offset(zone)?))
}

fn line_changes(old: &[u8], new: &[u8]) -> (usize, usize) {
    let mut count: HashMap<&[u8], i64> = HashMap::new();
    for l in old.split(|&b| b == b'\n') {
        *count.entry(l).or_default() -= 1;
    }
    for l in new.split(|&b| b == b'\n') {
        *count.entry(l).or_default() += 1;
    }
    let added = count.values().filter(|&&n| n > 0).map(|&n| n as usize).sum();
    let removed = count.values().filter(|&&n| n < 0).map(|&n| (-n) as usize).sum();
    (added, removed)
}

fn line_changes_ignoring_commas(old: &[u8], new: &[u8]) -> usize {
    let strip = |l: &[u8]| -> Vec<u8> { l.strip_suffix(b",").unwrap_or(l).to_vec() };
    let mut count: HashMap<Vec<u8>, i64> = HashMap::new();
    for l in old.split(|&b| b == b'\n') {
        *count.entry(strip(l)).or_default() -= 1;
    }
    for l in new.split(|&b| b == b'\n') {
        *count.entry(strip(l)).or_default() += 1;
    }
    count.values().map(|n| n.unsigned_abs() as usize).sum()
}

fn prototype_only(old: &[u8], new: &[u8]) -> usize {
    let strip = |l: &[u8]| -> Option<String> {
        let l = std::str::from_utf8(l).ok()?.trim_end_matches(',');
        let mut v: Value = serde_json::from_str(l).ok()?;
        let o = v.as_object_mut()?;
        o.remove("proto");
        o.remove("annotated");
        Some(v.to_string())
    };
    let mut count: HashMap<&[u8], i64> = HashMap::new();
    for l in old.split(|&b| b == b'\n') {
        *count.entry(l).or_default() -= 1;
    }
    for l in new.split(|&b| b == b'\n') {
        *count.entry(l).or_default() += 1;
    }
    let mut rest: HashMap<String, i64> = HashMap::new();
    for (l, n) in count.into_iter().filter(|(_, n)| *n != 0) {
        if let Some(s) = strip(l) {
            *rest.entry(s).or_default() += n.signum();
        }
    }
    rest.values().filter(|&&n| n == 0).count()
}

fn git(dir: &Path, args: &[&str], env: &[(&str, &str)], input: Option<&str>) -> Result<String> {
    let mut cmd = Command::new("git");
    cmd.arg("-C").arg(dir).args(["-c", "core.hooksPath=/dev/null", "-c", "commit.gpgsign=false"]).args(args);
    for (k, v) in env {
        cmd.env(k, v);
    }
    cmd.stdin(if input.is_some() { Stdio::piped() } else { Stdio::null() });
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn().context("running git")?;
    if let Some(text) = input {
        use std::io::Write;
        child.stdin.take().expect("piped").write_all(text.as_bytes())?;
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        return Err(anyhow!("git {}: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim()));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn dir_size(p: &Path) -> u64 {
    let mut total = 0;
    if let Ok(entries) = std::fs::read_dir(p) {
        for e in entries.flatten() {
            match e.metadata() {
                Ok(m) if m.is_dir() => total += dir_size(&e.path()),
                Ok(m) => total += m.len(),
                Err(_) => {}
            }
        }
    }
    total
}

fn linear_order(db: &Bndb) -> Result<Vec<bndb_rs::Snapshot>> {
    let snapshots = db.snapshots()?;
    let edges = db.snapshot_edges()?;
    let mut child_of: HashMap<i64, i64> = HashMap::new();
    let mut has_parent: HashMap<i64, i64> = HashMap::new();
    for &(p, c) in &edges {
        if child_of.insert(p, c).is_some() || has_parent.insert(c, p).is_some() {
            return Err(anyhow!("the snapshot history branches at {p}; only a linear history is replayed"));
        }
    }
    let by_id: HashMap<i64, &bndb_rs::Snapshot> = snapshots.iter().map(|s| (s.id, s)).collect();
    let roots: Vec<i64> = snapshots.iter().map(|s| s.id).filter(|id| !has_parent.contains_key(id)).collect();
    let [root] = roots[..] else {
        return Err(anyhow!("the snapshot history has {} roots; only a linear history is replayed", roots.len()));
    };
    let mut order = Vec::new();
    let mut at = Some(root);
    while let Some(id) = at {
        let s = by_id.get(&id).ok_or_else(|| anyhow!("snapshot {id} is linked but missing"))?;
        order.push(bndb_rs::Snapshot { id: s.id, name: s.name.clone(), parent: s.parent, auto: s.auto });
        at = child_of.get(&id).copied();
    }
    if order.len() != snapshots.len() {
        return Err(anyhow!("{} snapshots are not on the line from the first", snapshots.len() - order.len()));
    }
    Ok(order)
}

pub fn replay(db: &Bndb, view: &str, out: &Path) -> Result<Vec<String>> {
    if out.exists() && std::fs::read_dir(out)?.next().is_some() {
        return Err(anyhow!("{} is not empty; the history goes into a fresh repository", out.display()));
    }
    std::fs::create_dir_all(out)?;
    git(out, &["init", "-q", "-b", "main"], &[], None)?;
    let order = linear_order(db)?;
    let started = Instant::now();

    let memo = Memo::default();
    let mut hashes: HashMap<String, Vec<u8>> = HashMap::new();
    let mut raw: HashMap<String, Vec<u8>> = HashMap::new();
    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut changed_lines: Vec<usize> = Vec::new();
    let mut per_file: BTreeMap<String, usize> = BTreeMap::new();
    let mut proto_only = 0usize;
    let mut comma_only = 0usize;
    let mut symbol_changes = 0usize;
    let mut notes: Vec<String> = Vec::new();
    let mut last_date: Option<String> = None;
    let mut fields_read = 0usize;

    for s in &order {
        let listed = db.fields_hashed(s.id, |name, hash| hashes.get(name).is_none_or(|h| h.as_slice() != hash))?;
        let mut next_hashes = HashMap::with_capacity(listed.len());
        let mut next_raw = HashMap::with_capacity(listed.len());
        for (name, hash, value) in listed {
            let value = match value {
                Some(v) => {
                    fields_read += 1;
                    v
                }
                None => raw.remove(&name).unwrap_or_default(),
            };
            next_raw.insert(name.clone(), value);
            next_hashes.insert(name, hash);
        }
        (hashes, raw) = (next_hashes, next_raw);

        let mut summary: Vec<String> = Vec::new();
        let new_files = if raw.contains_key(&format!("{view}/functions")) {
            let export = export_fields(db, s.id, view, &raw, &memo).with_context(|| format!("snapshot {}", s.id))?;
            let unknown = export.coverage.unknown_count();
            if unknown > 0 {
                summary.push(format!("{unknown} unknown items (see unknown.json)"));
            }
            export.files
        } else {
            summary.push(format!("the snapshot has no {view} view"));
            BTreeMap::new()
        };

        let mut total = 0usize;
        for (rel, bytes) in &new_files {
            let old = files.get(rel).map(Vec::as_slice).unwrap_or(&[]);
            if old == bytes.as_slice() {
                continue;
            }
            let path = out.join(rel);
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(&path, bytes)?;
            let (a, r) = if rel.ends_with(".json") { line_changes(old, bytes) } else { (1, usize::from(!old.is_empty())) };
            if rel.ends_with(".json") {
                comma_only += (a + r).saturating_sub(line_changes_ignoring_commas(old, bytes));
            }
            if rel == "symbols.json" {
                proto_only += prototype_only(old, bytes);
                symbol_changes += a.max(r);
            }
            *per_file.entry(rel.clone()).or_default() += a + r;
            total += a + r;
            summary.push(format!("{rel} +{a} -{r}"));
        }
        for rel in files.keys().filter(|k| !new_files.contains_key(*k)) {
            std::fs::remove_file(out.join(rel))?;
            let (_, r) = line_changes(&files[rel], &[]);
            *per_file.entry(rel.clone()).or_default() += r;
            total += r;
            summary.push(format!("{rel} removed"));
        }
        files = new_files;
        changed_lines.push(total);

        let date = match snapshot_date(&s.name) {
            Some(d) => Some(d),
            None => {
                notes.push(format!("snapshot {} ({:?}): no date in its name, dated as the one before", s.id, s.name));
                last_date.clone()
            }
        };
        last_date = date.clone();
        let mut message = format!("{}\n\nsnapshot {}{}\n", s.name, s.id, if s.auto { ", autosave" } else { "" });
        if summary.is_empty() {
            message.push_str("no change to the exported state\n");
        } else {
            for l in &summary {
                message.push_str(l);
                message.push('\n');
            }
        }
        let date = date.unwrap_or_else(|| "1970-01-01 00:00:00 +0000".into());
        let env = [
            ("GIT_AUTHOR_NAME", "bndb export"),
            ("GIT_AUTHOR_EMAIL", "bndb-export@localhost"),
            ("GIT_COMMITTER_NAME", "bndb export"),
            ("GIT_COMMITTER_EMAIL", "bndb-export@localhost"),
            ("GIT_AUTHOR_DATE", date.as_str()),
            ("GIT_COMMITTER_DATE", date.as_str()),
        ];
        git(out, &["add", "-A"], &[], None)?;
        git(out, &["commit", "-q", "--allow-empty", "-F", "-"], &env, Some(&message))?;
    }
    let elapsed = started.elapsed();
    let loose = dir_size(&out.join(".git"));
    git(out, &["gc", "-q", "--aggressive", "--prune=now"], &[], None)?;
    let packed = dir_size(&out.join(".git"));
    let worktree: u64 = files.values().map(|b| b.len() as u64).sum();

    let mut sorted = changed_lines.clone();
    sorted.sort_unstable();
    let pct = |p: f64| sorted.get(((sorted.len() as f64 - 1.0) * p).round() as usize).copied().unwrap_or(0);
    let mut lines = vec![
        format!("{} commits, one per snapshot, in {:.1} s ({} fields read)", order.len(), elapsed.as_secs_f64(), fields_read),
        format!("repository: .git {} KiB before gc, {} KiB after; last tree {} KiB", loose / 1024, packed / 1024, worktree / 1024),
        format!(
            "changed lines per commit: {} with none, median {}, p90 {}, p99 {}, max {}, total {}",
            sorted.iter().filter(|&&n| n == 0).count(),
            pct(0.5),
            pct(0.9),
            pct(0.99),
            sorted.last().copied().unwrap_or(0),
            sorted.iter().sum::<usize>()
        ),
    ];
    let mut by_size: Vec<(&String, &usize)> = per_file.iter().collect();
    by_size.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
    lines.push(format!(
        "changed lines by file: {}",
        by_size.iter().map(|(f, n)| format!("{f} {n}")).collect::<Vec<_>>().join(", ")
    ));
    lines.push(format!("{comma_only} changed lines are only a trailing comma gained or lost next to an added or removed record"));
    lines.push(format!(
        "symbols.json: {symbol_changes} record changes, {proto_only} of them only in the prototype analysis wrote"
    ));
    lines.extend(notes);
    Ok(lines)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_come_from_snapshot_names() {
        assert_eq!(snapshot_date("Snapshot Sun Jun 22 00:09:37 2025 CEST").as_deref(), Some("2025-06-22 00:09:37 +0200"));
        assert_eq!(snapshot_date("Snapshot Mon Jan  6 09:01:02 2025 CET").as_deref(), Some("2025-01-06 09:01:02 +0100"));
        assert_eq!(snapshot_date("Snapshot Mon Jan  6 09:01:02 2025 XYZT"), None);
        assert_eq!(snapshot_date("my snapshot"), None);
    }

    #[test]
    fn changes_are_counted_by_line() {
        assert_eq!(line_changes(b"[\na,\nb\n]\n", b"[\na,\nc,\nd\n]\n"), (2, 1));
        let old = br#"{"addr":"0x1","kind":"function","proto":{"ret":"void"}},"#;
        let new = br#"{"addr":"0x1","kind":"function","proto":{"ret":"int32_t"}},"#;
        assert_eq!(prototype_only(old, new), 1);
        let renamed = br#"{"addr":"0x1","kind":"function","name":"f","proto":{"ret":"int32_t"}},"#;
        assert_eq!(prototype_only(old, renamed), 0);
    }
}
