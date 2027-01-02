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
/// mark, eviction waits until the live tree and chunk lists have caught up.
#[derive(Default)]
pub(super) struct Marks {
    paths: BTreeSet<String>,
    generation: Option<u64>,
    complete: bool,
    pub(super) blobs: HashSet<Hash>,
    /// When `blobs` was last worked out.
    pub(super) refreshed: Option<Instant>,
}

impl Marks {
    pub(super) fn current(&self, generation: u64) -> bool {
        self.paths.is_empty() || (self.generation == Some(generation) && self.complete)
    }

    /// Whether `blobs` belongs to this generation. Chunk lists may still be missing, so it can name
    /// what to download, but not what may be removed.
    pub(super) fn known(&self, generation: u64) -> bool {
        self.paths.is_empty() || self.generation == Some(generation)
    }

    pub(super) fn refresh(&mut self, tree: &Tree, st: &State) {
        if self.current(st.generation) { return }
        let mut blobs = HashSet::new();
        let mut complete = true;
        for node in tree.nodes.values() {
            let Kind::File(f) = &node.kind else { continue };
            if ancestors(&nfc(&node.path)).any(|p| self.paths.contains(p))
                && !st.for_file_blobs(f, |h, _| { blobs.insert(h); })
            {
                complete = false;
            }
        }
        self.blobs = blobs;
        self.generation = Some(st.generation);
        self.complete = complete;
        self.refreshed = Some(Instant::now());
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
            return Ok(json!(format!("Keeping {:?} on this device. Run `puddle keep` to see progress.", display(&path))));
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
            ensure!(marks.remove(&path), "no mark at {:?}; run `puddle keep` to see marked paths", display(&path));
        } else {
            ensure!(self.checkout().is_none(), "run `puddle checkout HEAD` to keep files from the live pool");
            ensure!(path.is_empty() || crate::index::path_ok(&path) && !storage::hidden(&path), "invalid pool path");
            let spelled = self.spelled(&path);
            if !self.with_tree(|t| t.find(&spelled).is_some()) {
                // A new file can already be visible in work while it settles.
                self.info(&path).await?;
            }
            marks.insert(path.clone());
        }
        self.save_marks(marks)?;
        Ok(path)
    }

    /// The caller holds `cache_gate`.
    fn save_marks(&self, marks: BTreeSet<String>) -> Result<()> {
        write_durable(&self.set.home.join("keep.json"), &serde_json::to_vec(&marks)?)?;
        *self.marks.write().unwrap() = Marks { paths: marks, ..Default::default() };
        self.dirty.notify_one();
        self.publish.notify_one();
        Ok(())
    }

    /// Whether `puddle keep .` is in force.
    #[cfg(feature = "service")]
    pub(super) fn whole_pool_marked(&self) -> bool {
        self.marks.read().unwrap().paths.contains("")
    }

    /// Set or remove the mark on the whole pool. The caller holds `cache_gate`.
    #[cfg(feature = "service")]
    pub(super) fn mark_whole_pool(&self, on: bool) -> Result<()> {
        let mut marks = self.marks.read().unwrap().paths.clone();
        let changed = if on { marks.insert(String::new()) } else { marks.remove("") };
        if changed { self.save_marks(marks)? }
        Ok(())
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
                if st.has_file(f) {
                    p.here += 1;
                } else {
                    let mut needed = 0u64;
                    st.for_file_blobs(f, |h, s| {
                        if !flight.contains_key(&h) && !st.blobs.get(&h).is_some_and(|b| b.complete) {
                            needed = needed.saturating_add(storage::remaining(&st, &h, s));
                        }
                    });
                    if needed > space {
                        p.short = true;
                    }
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
        let file = |data: &str| crate::index::FileBody::new(Hash::new(data), 1, [0; 32], [0; 32], false);
        let mut marks = Marks { paths: BTreeSet::from(["docs".into()]), ..Default::default() };
        let mut st = State { generation: 1, ..Default::default() };
        tree.put_file("docs/file", file("a"), 1, 1);
        tree.put_file("docs2/file", file("b"), 1, 1);
        marks.refresh(&tree, &st);
        assert_eq!(marks.blobs, HashSet::from([file("a").hash]));
        tree.put_file("docs/file", file("c"), 2, 2);
        st.generation = 2;
        assert!(!marks.current(2));
        marks.refresh(&tree, &st);
        assert_eq!(marks.blobs, HashSet::from([file("c").hash]));
        // A chunked file under the mark protects its list and chunks once loaded, and waits until then.
        let secret = [5; 32];
        let plain = [7; 32];
        let list_plain = [8; 32];
        let ckey = crypto::chunk_list_key(&secret, &list_plain, 200, &plain, 10 << 20);
        let chunked = crate::index::FileBody::new(Hash::new("list"), 200, ckey, plain, false);
        let (c1, c2) = (Hash::new("c1"), Hash::new("c2"));
        tree.put_file("docs/big", chunked.clone(), 3, 3);
        st.generation = 3;
        marks.refresh(&tree, &st);
        assert!(!marks.current(3), "missing chunk list keeps marks incomplete");
        assert!(marks.known(3) && !marks.known(2));
        assert_eq!(marks.blobs, HashSet::from([file("c").hash, chunked.hash]), "the rest can be downloaded meanwhile");
        st.chunks.insert(chunked.hash, vec![(c1, 100), (c2, 200)]);
        marks.refresh(&tree, &st);
        assert!(marks.current(3));
        assert_eq!(marks.blobs, HashSet::from([file("c").hash, chunked.hash, c1, c2]));
        tree.remove("docs", 4);
        st.generation = 4;
        marks.refresh(&tree, &st);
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
