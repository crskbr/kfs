//! Paths to keep on this device. Only the live tree decides which blobs they cover.
use super::*;
use crate::{index::Kind, layout::nfc};
use serde_json::{Value, json};

fn ancestors(path: &str) -> impl Iterator<Item = &str> {
    std::iter::successors(Some(path), |p| {
        (!p.is_empty()).then(|| p.rsplit_once('/').map_or("", |(parent, _)| parent))
    })
}

fn display(path: &str) -> &str {
    if path.is_empty() { "." } else { path }
}

#[derive(Default)]
struct Progress {
    found: bool,
    total: usize,
    here: usize,
    short: bool,
}

impl Progress {
    fn message(&self) -> String {
        if !self.found {
            return "Waiting for this path to appear".into();
        }
        let state = if self.here == self.total {
            "Available offline"
        } else if self.short {
            "Not enough disk space"
        } else {
            "Waiting for files"
        };
        format!("{state} ({} of {} files here)", self.here, self.total)
    }
}

/// Reuse the set across download batches. After an index change or a new
/// mark, eviction waits until the live tree has caught up.
#[derive(Default)]
pub(super) struct Marks {
    paths: BTreeSet<String>,
    generation: Option<u64>,
    pub(super) blobs: HashSet<Hash>,
}

impl Marks {
    pub(super) fn current(&self, generation: u64) -> bool {
        self.paths.is_empty() || self.generation == Some(generation)
    }

    pub(super) fn refresh(&mut self, tree: &Tree, generation: u64) {
        if self.current(generation) { return }
        self.blobs = tree.nodes.values().filter_map(|node| {
            let Kind::File(f) = &node.kind else { return None };
            ancestors(&nfc(&node.path)).any(|p| self.paths.contains(p)).then_some(f.hash)
        }).collect();
        self.generation = Some(generation);
    }
}

impl Core {
    pub(super) fn load_marks(&self) -> Result<()> {
        match std::fs::read(self.set.home.join("keep.json")) {
            Ok(data) => self.marks.write().unwrap().paths = serde_json::from_slice(&data).context("reading keep.json")?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => return Err(e).context("reading keep.json"),
        }
        Ok(())
    }

    pub(super) async fn offline(&self, path: Option<String>, stop: bool) -> Result<Value> {
        if let Some(path) = path {
            let path = self.mark(&path, stop).await?;
            if stop {
                return Ok(json!(format!("Removed the mark at {:?}", display(&path))));
            }
            return Ok(json!(format!("Keeping {:?} on this device. Run `kfs keep` to see progress.", display(&path))));
        }
        let mut rows: BTreeMap<_, _> = self.marks.read().unwrap().paths.iter().cloned()
            .map(|p| (p, Progress::default())).collect();
        self.progress(&mut rows);
        Ok(Value::Array(rows.into_iter().map(|(path, p)| json!({
            "path": display(&path), "files": p.total, "here": p.here, "message": p.message(),
            "complete": p.found && p.here == p.total, "short_space": p.short,
        })).collect()))
    }

    pub(crate) async fn mark(&self, path: &str, stop: bool) -> Result<String> {
        // Serialize changes with eviction, including the deletion of the store tags.
        let _gate = self.cache_gate.lock().await;
        let path = nfc(path.trim_end_matches('/'));
        let path = if path == "." { String::new() } else { path };
        let mut marks = self.marks.read().unwrap().paths.clone();
        if stop {
            ensure!(marks.remove(&path), "no mark at {:?}; run `kfs keep` to see marked paths", display(&path));
        } else {
            ensure!(self.checkout().is_none(), "run `kfs checkout HEAD` to keep files from the live pool");
            ensure!(path.is_empty() || crate::index::path_ok(&path) && !storage::hidden(&path), "invalid pool path");
            let spelled = self.spelled(&path);
            if !self.with_tree(|t| t.find(&spelled).is_some()) {
                // A new file can already be visible in work while it settles.
                self.info(&path).await?;
            }
            marks.insert(path.clone());
        }
        write_durable(&self.set.home.join("keep.json"), &serde_json::to_vec(&marks)?)?;
        *self.marks.write().unwrap() = Marks { paths: marks, ..Default::default() };
        self.dirty.notify_one();
        self.publish.notify_one();
        Ok(path)
    }

    pub(super) fn offline_info(&self, reply: &mut Value) {
        if self.checkout().is_some() { return }
        let path = nfc(reply["path"].as_str().unwrap_or_default());
        let marks = self.marks.read().unwrap();
        let direct = marks.paths.contains(&path);
        let parent = ancestors(&path).skip(1).find(|p| marks.paths.contains(*p));
        drop(marks);
        let kept = direct || parent.is_some();
        reply["kept"] = json!(kept);
        reply["inherited"] = json!(!direct && kept);
        if kept {
            let mut rows = BTreeMap::from([(path.clone(), Progress::default())]);
            self.progress(&mut rows);
            let mut message = rows[&path].message();
            if let Some(p) = parent {
                message.push_str(&format!(" · Included by {:?}", display(p)));
            }
            reply["keep_status"] = json!(message);
        }
    }

    fn progress(&self, rows: &mut BTreeMap<String, Progress>) {
        if rows.is_empty() { return }
        let tree = self.tree.read().unwrap();
        let st = self.state.read().unwrap();
        let flight = self.inflight.lock().unwrap();
        let space = self.disk_room(&st, &flight);
        for node in tree.nodes.values() {
            let path = nfc(&node.path);
            if let Some(p) = rows.get_mut(&path) { p.found = true }
            let Kind::File(f) = &node.kind else { continue };
            for key in ancestors(&path) {
                let Some(p) = rows.get_mut(key) else { continue };
                p.total += 1;
                if st.blobs.get(&f.hash).is_some_and(|b| b.complete) {
                    p.here += 1;
                } else if !flight.contains_key(&f.hash)
                    && storage::remaining(&st, &f.hash, crypto::sealed_size(f.size)) > space
                {
                    p.short = true;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_current_versions_under_the_mark_are_protected() {
        let mut tree = Tree::empty();
        let file = |data: &str| crate::index::FileBody {
            hash: Hash::new(data), size: 1, key: [0; 32], plain: [0; 32], exec: false,
        };
        let mut marks = Marks { paths: BTreeSet::from(["docs".into()]), ..Default::default() };
        tree.put_file("docs/file", file("a"), 1, 1);
        tree.put_file("docs2/file", file("b"), 1, 1);
        marks.refresh(&tree, 1);
        assert_eq!(marks.blobs, HashSet::from([file("a").hash]));
        tree.put_file("docs/file", file("c"), 2, 2);
        assert!(!marks.current(2));
        marks.refresh(&tree, 2);
        assert_eq!(marks.blobs, HashSet::from([file("c").hash]));
        tree.remove("docs", 3);
        marks.refresh(&tree, 3);
        assert!(marks.blobs.is_empty());
    }

    #[test]
    fn marks_cover_whole_components_and_the_pool() {
        let path = nfc("cafe\u{301}/docs/a");
        assert_eq!(ancestors(&path).collect::<Vec<_>>(), ["café/docs/a", "café/docs", "café", ""]);
        assert!(!ancestors("docs2/a").any(|p| p == "docs"));
        assert_eq!(ancestors("").count(), 1);
    }
}
