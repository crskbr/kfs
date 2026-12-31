// SPDX-License-Identifier: MPL-2.0
use super::*;
use std::collections::{BTreeMap, BTreeSet};
use rand::RngExt;

/// Paths, with contents for files.
#[derive(Clone, Default)]
struct Fake(BTreeMap<String, Option<(u64, FileBody)>>, BTreeSet<String>, bool);

fn body(n: u64) -> FileBody {
    let hash = |tag: u8| { let mut h = [tag; 32]; h[..8].copy_from_slice(&n.to_le_bytes()); h };
    FileBody::new(hash(1).into(), n, hash(2), hash(3), false)
}

impl Fake {
    fn dir(&mut self, path: &str) { self.0.insert(path.into(), None); }
    fn file(&mut self, path: &str, n: u64) { self.0.insert(path.into(), Some((n, body(n)))); }
    fn remove(&mut self, path: &str) {
        let below = format!("{path}/");
        self.0.retain(|p, _| p != path && !p.starts_with(&below));
    }
    fn rename(&mut self, from: &str, to: &str) {
        let below = format!("{from}/");
        self.0 = std::mem::take(&mut self.0).into_iter().map(|(p, v)| match p.strip_prefix(&below) {
            _ if p == from => (to.to_owned(), v),
            Some(rest) => (format!("{to}/{rest}"), v),
            None => (p, v),
        }).collect();
    }
}

impl Source for Fake {
    fn view(&self, look: &mut dyn FnMut(&dyn View)) { look(self) }
    fn about(&self) -> About { About { name: "secret pool".into(), can_edit: !self.2 } }
}

impl View for Fake {
    fn walk(&self, visit: &mut dyn FnMut(Place)) {
        // Compare by parts, so that a folder is followed by what is in it.
        let mut all: Vec<_> = self.0.iter().map(|(p, v)| (p.split('/').collect::<Vec<_>>(), p, v)).collect();
        all.sort_by(|a, b| a.0.cmp(&b.0));
        for (parts, path, v) in all {
            visit(Place { depth: parts.len() - 1, name: parts[parts.len() - 1], mtime: v.as_ref().map_or(5, |v| v.0),
                file: v.as_ref().map(|v| &v.1), only_here: self.1.contains(path) });
        }
    }
    fn shows(&self, path: &str) -> bool { self.0.contains_key(path) }
}

#[derive(Default)]
struct Memory(Mutex<HashMap<String, Vec<u8>>>);
impl KeyStore for Arc<Memory> {
    fn load(&self, id: String) -> Result<Option<Vec<u8>>> { Ok(self.0.lock().unwrap().get(&id).cloned()) }
    fn save(&self, id: String, record: Vec<u8>) -> Result<()> { self.0.lock().unwrap().insert(id, record); Ok(()) }
    fn delete(&self, id: String) -> Result<()> { self.0.lock().unwrap().remove(&id); Ok(()) }
}

struct Rig { dir: tempfile::TempDir, memory: Arc<Memory>, pool: String, renames: Renames, writer: Writer }

impl Rig {
    fn new() -> Self {
        let (dir, memory, pool, renames) = (tempfile::tempdir().unwrap(), Arc::new(Memory::default()), "ab".repeat(32), Renames::default());
        let writer = Writer::new(dir.path(), &pool, Arc::new(Keys(Box::new(memory.clone()))), &renames);
        Self { dir, memory, pool, renames, writer }
    }
    /// As after a restart of the app.
    fn restart(&mut self) {
        self.writer = Writer::new(self.dir.path(), &self.pool, Arc::new(Keys(Box::new(self.memory.clone()))), &self.renames);
    }
    fn update(&mut self, fake: &Fake) -> bool { self.writer.update(fake, &|| false).unwrap() }
    fn open(&self) -> Catalog {
        Catalog::open(self.dir.path().to_str().unwrap().into(), self.pool.clone(), Box::new(self.memory.clone())).unwrap()
    }
    fn file(&self) -> PathBuf { folder(self.dir.path(), &self.pool).join("catalog.sqlite") }
}

/// Everything, by listing folder after folder.
fn list(c: &Catalog, page: u32) -> BTreeMap<String, FilesItem> {
    let (mut out, mut todo) = (BTreeMap::new(), vec!["root".to_owned()]);
    while let Some(parent) = todo.pop() {
        let mut after = None;
        loop {
            let part = c.children(parent.clone(), after, page).unwrap();
            assert!(part.items.len() <= page as usize);
            for i in part.items {
                assert_eq!(i.parent, parent);
                assert_eq!(c.item(i.id.clone()).unwrap(), i);
                if i.folder { todo.push(i.id.clone()) }
                assert!(out.insert(i.id.clone(), i).is_none());
            }
            after = part.next;
            if after.is_none() { break }
        }
    }
    out
}

/// None if the anchor has expired.
fn catch_up(c: &Catalog, mut have: BTreeMap<String, FilesItem>, mut at: Vec<u8>, page: u32) -> Option<BTreeMap<String, FilesItem>> {
    loop {
        let more = c.changes(at, page).unwrap()?;
        for id in more.deleted { have.remove(&id); }
        for i in more.updated { have.insert(i.id.clone(), i); }
        at = more.anchor;
        if !more.more { return Some(have) }
    }
}

fn paths(items: &BTreeMap<String, FilesItem>) -> BTreeMap<String, String> {
    items.values().map(|i| {
        let (mut path, mut at) = (i.name.clone(), i);
        while at.parent != "root" { at = &items[&at.parent]; path = format!("{}/{path}", at.name); }
        (path, i.id.clone())
    }).collect()
}

#[test]
fn changes_since_any_anchor_equal_a_full_listing() {
    let mut rng = rand::rng();
    for _ in 0..12 {
        let (mut rig, mut fake) = (Rig::new(), Fake::default());
        let mut past = Vec::new();
        for step in 0..60 {
            for _ in 0..rng.random_range(1..4) {
                let all: Vec<String> = fake.0.keys().cloned().collect();
                let dirs: Vec<String> = all.iter().filter(|p| fake.0[*p].is_none()).cloned().chain([String::new()]).collect();
                let dir = &dirs[rng.random_range(0..dirs.len())];
                let name = format!("n{}", rng.random_range(0..12));
                let new = if dir.is_empty() { name } else { format!("{dir}/{name}") };
                let some = (!all.is_empty()).then(|| all[rng.random_range(0..all.len())].clone());
                match (rng.random_range(0..6), some) {
                    (0, _) if !fake.shows(&new) => fake.dir(&new),
                    (1, Some(p)) => fake.remove(&p),
                    (2, Some(p)) if !fake.shows(&new) && !format!("{new}/").starts_with(&format!("{p}/")) => {
                        rig.renames.add(&p, &new);
                        fake.rename(&p, &new);
                    }
                    (3, Some(p)) => { fake.remove(&p); fake.dir(&p) }
                    (4, Some(p)) if fake.0[&p].is_some() => fake.file(&p, step + 1000),
                    _ if !fake.shows(&new) => { fake.file(&new, step); if step % 3 == 0 { fake.1.insert(new); } }
                    _ => {}
                }
            }
            if rng.random_range(0..5) == 0 { rig.restart() }
            rig.update(&fake);
            assert!(!rig.update(&fake), "wrote without a change");
            let c = rig.open();
            let now = list(&c, 3);
            assert_eq!(paths(&now).keys().collect::<Vec<_>>(), fake.0.keys().collect::<Vec<_>>());
            for (path, id) in paths(&now) {
                assert_eq!(c.path(&id).unwrap().as_deref(), Some(&*path));
                assert_eq!(c.body(&id).ok(), fake.0[&path].as_ref().map(|v| v.1.clone()));
            }
            past.push((c.anchor().unwrap(), now.clone()));
            for _ in 0..4 {
                let (at, then) = &past[rng.random_range(0..past.len())];
                assert_eq!(catch_up(&c, then.clone(), at.clone(), rng.random_range(1..9)), Some(now.clone()));
            }
        }
    }
}

#[test]
fn ids_follow_edits_and_own_renames_only() {
    let (mut rig, mut fake) = (Rig::new(), Fake::default());
    fake.dir("a"); fake.dir("a/b"); fake.file("a/b/x", 1); fake.file("y", 2);
    rig.update(&fake);
    let ids = |rig: &Rig| paths(&list(&rig.open(), 100));
    let first = ids(&rig);
    fake.file("a/b/x", 9);
    rig.update(&fake);
    assert_eq!(ids(&rig), first);
    rig.restart();
    // Added before the pool shows it, so an update in between keeps it for the next.
    rig.renames.add("a", "c");
    rig.update(&fake);
    fake.rename("a", "c");
    rig.update(&fake);
    let second = ids(&rig);
    assert_eq!((&second["c"], &second["c/b"], &second["c/b/x"]), (&first["a"], &first["a/b"], &first["a/b/x"]));
    // An update that is stopped, as when the app closes, leaves the rename to the next one.
    rig.renames.add("c", "s");
    fake.rename("c", "s");
    let mut large = fake.clone();
    for i in 0..260 { large.file(&format!("extra{i}"), i) }
    assert!(!rig.writer.update(&large, &|| true).unwrap());
    rig.update(&fake);
    assert_eq!((&ids(&rig)["s"], &ids(&rig)["s/b/x"]), (&first["a"], &first["a/b/x"]));
    rig.renames.add("s", "c");
    fake.rename("s", "c");
    rig.update(&fake);
    // Several in a row, into a folder that is new as well.
    fake.dir("new");
    for (from, to) in [("c/b/x", "c/b/z"), ("c", "new/e"), ("new/e/b", "f"), ("new/e", "g"), ("g", "c"), ("f", "c/b"), ("c/b/z", "c/b/x")] {
        rig.renames.add(from, to);
        fake.rename(from, to);
    }
    fake.rename("c", "new/c");
    rig.renames.add("c", "new/c");
    rig.update(&fake);
    let now = ids(&rig);
    assert_eq!((&now["new/c"], &now["new/c/b"], &now["new/c/b/x"]), (&first["a"], &first["a/b"], &first["a/b/x"]));
    fake.rename("new/c", "c");
    rig.renames.add("new/c", "c");
    rig.update(&fake);
    // The same from another device is a deletion and a new item.
    fake.rename("c", "d");
    rig.update(&fake);
    let third = ids(&rig);
    assert!(third["d"] != first["a"] && third["d/b/x"] != first["a/b/x"] && third["y"] == first["y"]);
    assert_eq!(rig.open().item(first["a"].clone()), Err(EngineError::NotFound));
    assert_eq!(rig.open().children(first["a"].clone(), None, 9), Err(EngineError::NotFound));
    // A folder in place of a file is something else.
    fake.dir("y");
    rig.update(&fake);
    assert!(ids(&rig)["y"] != first["y"]);
    // Backed up once stays so for the same contents.
    fake.file("z", 1); fake.1.insert("z".into());
    let only_here = |rig: &Rig| rig.open().item(ids(rig)["z"].clone()).unwrap().only_here;
    rig.update(&fake); assert!(only_here(&rig) && rig.writer.waiting());
    fake.1.clear(); rig.update(&fake); assert!(!only_here(&rig) && !rig.writer.waiting());
    fake.1.insert("z".into()); assert!(!rig.update(&fake)); assert!(!only_here(&rig));
    fake.file("z", 2); rig.update(&fake); assert!(only_here(&rig));
    // Another role allows other things with every item.
    let at = rig.open().anchor().unwrap();
    fake.2 = true; rig.update(&fake);
    assert_eq!(rig.open().changes(at, 500).unwrap().unwrap().updated.len(), ids(&rig).len());
    assert!(!rig.update(&fake));
}

#[test]
fn damage_lost_keys_and_interruptions() {
    let (mut rig, mut fake) = (Rig::new(), Fake::default());
    for i in 0..600 { fake.file(&format!("private name {i}"), i) }
    rig.update(&fake);
    let (c, at) = (rig.open(), rig.open().anchor().unwrap());
    // Not until there is a place to keep edits.
    assert_eq!(c.about().unwrap(), FilesAbout { name: "secret pool".into(), can_edit: false });
    assert_eq!(c.remove(list(&c, 500).into_keys().next().unwrap(), vec![], true), Err(EngineError::Unavailable));
    let before = list(&c, 500);

    // Stopped part of the way: the old state in full, and the next update catches up.
    let mut more = fake.clone();
    for i in 0..600 { more.file(&format!("private name {i}"), i + 5000) }
    let calls = std::cell::Cell::new(0);
    assert!(!rig.writer.update(&more, &|| { calls.set(calls.get() + 1); calls.get() > 1 }).unwrap());
    assert_eq!((list(&c, 500), c.anchor().unwrap()), (before.clone(), at.clone()));
    rig.update(&more);
    assert_eq!(list(&c, 500).len(), 600);
    assert!(list(&c, 500).keys().eq(before.keys()) && list(&c, 500) != before);

    // Nothing readable on disk, also while a write-ahead log exists.
    let hold = db::open(&rig.file(), false).unwrap();
    hold.query_row("SELECT count(*) FROM items", [], |r| r.get::<_, i64>(0)).unwrap();
    more.file("private name new", 77);
    rig.update(&more);
    let mut names = 0;
    for f in fs::read_dir(rig.file().parent().unwrap()).unwrap() {
        let bytes = fs::read(f.unwrap().path()).unwrap();
        names += 1;
        let b = body(77);
        for secret in [&b"private name"[..], b"secret pool", &b.key, &b.plain, b.hash.as_bytes(), &body(5003).key] {
            assert!(!bytes.windows(secret.len()).any(|w| w == secret));
        }
    }
    assert!(names >= 2, "no write-ahead log to search");
    drop(hold);

    // A row copied over another one is not accepted, and the catalog is made again.
    let mut generation = c.anchor().unwrap();
    let ids: Vec<String> = list(&c, 500).into_keys().take(2).collect();
    let swap = |rig: &Rig| {
        let sql = "UPDATE items SET sealed=(SELECT sealed FROM items WHERE id=?1) WHERE id=?2";
        db::open(&rig.file(), false).unwrap().execute(sql, params![id_from(&ids[0]).unwrap(), id_from(&ids[1]).unwrap()]).unwrap();
    };
    let damage: [&dyn Fn(&Rig); 5] = [
        &swap,
        &|rig| { rig.memory.0.lock().unwrap().clear() },
        &|rig| { rig.memory.0.lock().unwrap().values_mut().for_each(|k| *k = vec![1; 32]) },
        &|rig| { fs::write(rig.file(), vec![0xa5; 9000]).unwrap() },
        &|rig| { fs::remove_file(rig.file()).unwrap() },
    ];
    for (n, harm) in damage.iter().enumerate() {
        harm(&rig);
        rig.restart();
        assert!(rig.update(&more), "case {n}");
        let c = rig.open();
        assert_eq!(list(&c, 500).len(), 601, "case {n}");
        assert_eq!(c.changes(generation, 5).unwrap(), None, "case {n}");
        generation = c.anchor().unwrap();
    }
    assert_eq!(rig.open().changes(vec![1, 2], 5).unwrap(), None);
}

#[test]
fn old_anchors_expire_with_the_markers() {
    let (mut rig, mut fake) = (Rig::new(), Fake::default());
    for i in 0..MARKERS + 50 { fake.file(&format!("f{i}"), 1) }
    rig.update(&fake);
    let old = rig.open().anchor().unwrap();
    fake.0.clear();
    fake.file("last", 1);
    rig.update(&fake);
    let c = rig.open();
    assert_eq!(c.changes(old, 500).unwrap(), None);
    let now = c.anchor().unwrap();
    fake.remove("last");
    rig.update(&fake);
    assert_eq!(catch_up(&c, BTreeMap::new(), now, 1), Some(BTreeMap::new()));
}

#[test]
fn listing_while_the_engine_writes_misses_nothing() {
    let (mut rig, mut fake) = (Rig::new(), Fake::default());
    for i in 0..300 { fake.file(&format!("f{i}"), 1) }
    rig.update(&fake);
    let c = rig.open();
    let (at, mut have, mut after) = (c.anchor().unwrap(), BTreeMap::new(), None);
    for round in 0.. {
        let items = c.children("root".into(), after, 7).unwrap().items;
        let Some(last) = items.last() else { break };
        after = Some(last.id.clone());
        have.extend(items.into_iter().map(|i| (i.id.clone(), i)));
        fake.file(&format!("new{round}"), 1);
        fake.file(&format!("f{round}"), 2);
        fake.remove(&format!("f{}", 299 - round));
        rig.update(&fake);
    }
    assert_eq!(catch_up(&c, have, at, 11).unwrap(), list(&c, 100));
}

#[test]
fn stop_writes_small_changes_and_rolls_back_large_ones() {
    let (mut rig, mut fake) = (Rig::new(), Fake::default());
    fake.file("a", 1);
    rig.update(&fake);
    let c = rig.open();

    // A small change is still written even if stop is already true.
    fake.file("a", 2);
    fake.file("b", 3);
    assert!(rig.writer.update(&fake, &|| true).unwrap());
    let after_small = list(&c, 500);
    assert_eq!(paths(&after_small).keys().collect::<Vec<_>>(), ["a", "b"]);
    assert_eq!(c.body(&paths(&after_small)["a"]).unwrap(), body(2));
    assert_eq!(c.body(&paths(&after_small)["b"]).unwrap(), body(3));

    // Over 256 changed rows rolls back completely when stop is true, and the next update writes it all.
    let before_large = (after_small, c.anchor().unwrap());
    for i in 0..300 { fake.file(&format!("f{i}"), i + 10); }
    assert!(!rig.writer.update(&fake, &|| true).unwrap());
    assert_eq!((list(&c, 500), c.anchor().unwrap()), before_large);
    assert!(rig.update(&fake));
    let after_large = list(&c, 500);
    assert_eq!(after_large.len(), 302);
    assert_eq!(c.body(&paths(&after_large)["f299"]).unwrap(), body(309));
}

/// cargo test --release -p puddle-engine large_catalog -- --ignored --nocapture
#[test]
#[ignore = "measures"]
fn large_catalog() {
    let (mut rig, mut fake) = (Rig::new(), Fake::default());
    for d in 0..1000 {
        fake.dir(&format!("folder {d}"));
        for i in 0..99 { fake.file(&format!("folder {d}/a photo with a usual name {i}.jpeg"), d * 1000 + i) }
    }
    let time = |what: &str, work: &mut dyn FnMut()| { let t = Instant::now(); work(); println!("{what}: {:.0?}", t.elapsed()) };
    time("first build of 100,000", &mut || { rig.update(&fake); });
    time("nothing changed", &mut || { rig.update(&fake); });
    fake.file("folder 5/new", 1);
    time("one edit", &mut || { rig.update(&fake); });
    rig.restart();
    fake.file("folder 5/new", 2);
    time("one edit after a restart", &mut || { rig.update(&fake); });
    println!("{} MB on disk", fs::metadata(rig.file()).unwrap().len() / 1_000_000);
    time("a page of 200", &mut || { rig.open().children("root".into(), None, 200).unwrap(); });
    let child = |go: bool| {
        fs::write(rig.dir.path().join("key"), rig.memory.0.lock().unwrap().values().next().unwrap()).unwrap();
        let out = std::process::Command::new("/usr/bin/time").arg("-l").arg(std::env::current_exe().unwrap())
            .args(["catalog::tests::catalog_paging_child", "--exact", "--ignored"])
            .env("PUDDLE_CATALOG", rig.dir.path()).env("PUDDLE_CATALOG_GO", go.to_string()).output().unwrap();
        assert!(out.status.success());
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        err.lines().find(|l| l.contains("peak memory footprint")).unwrap().split_whitespace().next().unwrap().parse::<f64>().unwrap() / 1048576.0
    };
    println!("peak memory: idle {:.1} MiB, after listing everything {:.1} MiB", child(false), child(true));
}

#[test]
#[ignore = "run by large_catalog"]
fn catalog_paging_child() {
    let Ok(dir) = std::env::var("PUDDLE_CATALOG") else { return };
    let (pool, memory) = ("ab".repeat(32), Arc::new(Memory::default()));
    memory.0.lock().unwrap().insert(key_id(&pool), fs::read(Path::new(&dir).join("key")).unwrap());
    let c = Catalog::open(dir, pool, Box::new(memory)).unwrap();
    if std::env::var("PUDDLE_CATALOG_GO").unwrap() == "false" { return }
    let (mut todo, mut n) = (vec!["root".to_owned()], 0);
    while let Some(parent) = todo.pop() {
        let mut after = None;
        loop {
            let items = c.children(parent.clone(), after, 100).unwrap().items;
            let Some(last) = items.last() else { break };
            after = Some(last.id.clone());
            n += items.len();
            todo.extend(items.into_iter().filter(|i| i.folder).map(|i| i.id));
        }
    }
    assert_eq!(n, 100_001);
}
