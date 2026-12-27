// SPDX-License-Identifier: MPL-2.0
use super::*;
use crate::tests::{App, text, transfer, until};
use catalog::{Catalog, Renames};
use std::{cell::Cell, collections::BTreeMap};

thread_local!(static CRASH: Cell<Option<usize>> = const { Cell::new(None) });
pub(super) fn step() -> Result<()> {
    CRASH.with(|c| match c.get() {
        Some(0) => { Err(EngineError::Failed) }
        Some(n) => { c.set(Some(n - 1)); Ok(()) }
        None => Ok(()),
    })
}

type Tree = BTreeMap<String, Option<Vec<u8>>>;

/// Everything the pool has, with contents.
fn pool_tree(p: &Pool) -> Tree {
    let (mut out, mut todo) = (Tree::new(), vec![String::new()]);
    while let Some(dir) = todo.pop() {
        for e in p.list(dir, None, 500).unwrap() {
            out.insert(e.path.clone(), (!e.folder).then(|| p.read(e.path.clone(), 0, 1 << 20).unwrap()));
            if e.folder { todo.push(e.path) }
        }
    }
    out
}

/// What the Files app shows: path, ID and content version.
fn shown(c: &Catalog) -> BTreeMap<String, (String, Vec<u8>)> {
    let (mut out, mut todo) = (BTreeMap::new(), vec![("root".to_owned(), String::new())]);
    while let Some((id, path)) = todo.pop() {
        let mut after = None;
        loop {
            let page = c.children(id.clone(), after, 3).unwrap();
            for i in page.items {
                let path = if path.is_empty() { i.name.clone() } else { format!("{path}/{}", i.name) };
                assert_eq!(c.item(i.id.clone()).unwrap(), i);
                assert!(out.insert(path.clone(), (i.id.clone(), i.content.clone())).is_none(), "two at {path}");
                if i.folder { todo.push((i.id, path)) }
            }
            after = page.next;
            if after.is_none() { break }
        }
    }
    out
}

impl App {
    fn try_catalog(&self) -> Result<Catalog> {
        let id = files_pools(text(self.dir.path())).unwrap().pop().unwrap().id;
        Catalog::open(text(self.dir.path()), id, Box::new(self.memory.clone()))
    }
    fn waiting(&self) -> u64 { self.engine.files_waiting("test".into()).unwrap().changes }
    fn put(&self, p: &Pool, path: &str, bytes: &[u8]) {
        let base = p.stat(path.into()).ok().and_then(|e| e.version);
        p.import_file(self.source(bytes), path.into(), base, transfer()).unwrap();
    }
    fn folder(&self) -> PathBuf { fs::read_dir(self.dir.path().join("files")).unwrap().next().unwrap().unwrap().path() }
    fn create_in(&self, c: &Catalog, parent: &str, name: &str, bytes: Option<&[u8]>) -> Result<FilesItem> {
        c.create(parent.into(), name.into(), 1_700_000_000_000, bytes.map(|b| self.source(b)))
    }
    fn write(&self, c: &Catalog, item: &FilesItem, bytes: &[u8]) -> FilesItem {
        c.change(item.id.clone(), item.content.clone(), None, None, 1_700_000_001_000, Some(self.source(bytes))).unwrap()
    }
    fn settled(&self) { until(|| self.waiting() == 0) }
}
use catalog::{FilesItem, files_pools};

fn ready(files: &[(&str, &[u8])]) -> (App, Catalog) {
    let app = App::new();
    app.create();
    let p = app.start();
    for (path, bytes) in files {
        if let Some((dir, _)) = path.rsplit_once('/') { let _ = p.make_dir(dir.into()); }
        app.put(&p, path, bytes);
    }
    app.engine.set_files_enabled("test".into(), true).unwrap();
    // Stopping does not wait for the first list.
    let mut first = None;
    until(|| { first = app.try_catalog().ok(); first.is_some() });
    let c = first.unwrap();
    until(|| c.about().is_ok_and(|a| a.can_edit) && shown(&c).len() >= files.len());
    app.stop();
    (app, c)
}

#[test]
fn changes_show_at_once_and_reach_the_pool() {
    let (app, c) = ready(&[("a.txt", b"one"), ("d/b.txt", b"two")]);
    let item = |path: &str| c.item(shown(&c)[path].0.clone()).unwrap();
    let dir = app.create_in(&c, "root", "New", None).unwrap();
    let new = app.create_in(&c, &dir.id, "n.txt", Some(b"fresh")).unwrap();
    assert!(new.only_here);
    assert_eq!(app.create_in(&c, "root", "a.txt", Some(b"x")), Err(EngineError::Exists));
    // iOS asks again after the extension was killed.
    assert_eq!(app.create_in(&c, "root", "New", None).unwrap(), dir);
    assert_eq!(app.create_in(&c, &dir.id, "n.txt", Some(b"fresh")).unwrap(), new);
    assert_eq!(app.create_in(&c, "root", "../x", Some(b"x")), Err(EngineError::BadName));
    assert_eq!(app.create_in(&c, "root", ".DS_Store", Some(b"x")), Err(EngineError::BadName));
    let new = app.write(&c, &new, b"fresher");
    let a = app.write(&c, &item("a.txt"), b"one more");
    let a = app.write(&c, &a, b"one more time");
    let a = c.change(a.id, a.content, Some(dir.id.clone()), Some("moved.txt".into()), 0, None).unwrap();
    let d = item("d");
    assert_eq!(c.change(dir.id.clone(), vec![], Some(dir.id.clone()), None, 0, None), Err(EngineError::BadName));
    assert_eq!(c.remove(d.id.clone(), d.content.clone(), false), Err(EngineError::NotEmpty));
    c.remove(d.id, d.content, true).unwrap();
    // Gone before the pool ever hears of it.
    let brief = app.create_in(&c, "root", "brief", Some(b"x")).unwrap();
    c.remove(brief.id, brief.content, false).unwrap();

    let out = app.dir.path().join("out");
    assert!(c.waiting_contents(a.id.clone(), text(&out)).unwrap());
    assert_eq!(fs::read(&out).unwrap(), b"one more time");
    let before = shown(&c);
    assert_eq!(before.keys().collect::<Vec<_>>(), ["New", "New/moved.txt", "New/n.txt"]);
    // Nothing readable is left on the disk.
    for entry in fs::read_dir(app.folder().join("changes")).unwrap().chain(fs::read_dir(app.folder()).unwrap()) {
        let bytes = fs::read(entry.unwrap().path()).unwrap_or_default();
        for secret in [&b"moved.txt"[..], b"fresh", b"one more"] {
            assert!(!bytes.windows(secret.len()).any(|w| w == secret));
        }
    }
    assert_eq!(app.engine.set_files_enabled("test".into(), false), Err(EngineError::Waiting));

    let p = app.start();
    app.settled();
    let tree = pool_tree(&p);
    assert_eq!(tree, Tree::from([("New".into(), None), ("New/moved.txt".into(), Some(b"one more time".to_vec())),
        ("New/n.txt".into(), Some(b"fresher".to_vec()))]));
    assert_eq!(p.stat("New/n.txt".into()).unwrap().modified_ms, 1_700_000_001_000);
    assert_eq!(p.history("brief".into(), 0, 9).map(|h| h.len()).unwrap_or(0), 0);
    // The same items under the same IDs.
    assert_eq!(shown(&c), before);
    assert_eq!(c.item(new.id).unwrap().content, new.content);
    assert_eq!(fs::read_dir(app.folder().join("changes")).unwrap().count(), 0);
    // Also while the engine runs.
    app.create_in(&c, "root", "live", Some(b"live")).unwrap();
    app.settled();
    assert_eq!(p.read("live".into(), 0, 9).unwrap(), b"live");
    app.stop();
}

#[test]
fn both_versions_survive() {
    let (app, c) = ready(&[("same", b"0"), ("deleted", b"0"), ("kept", b"0"), ("d/x", b"0"), ("gone/y", b"0")]);
    let at = |path: &str| c.item(shown(&c)[path].0.clone()).unwrap();
    app.write(&c, &at("same"), b"files");
    app.write(&c, &at("deleted"), b"files");
    app.create_in(&c, "root", "taken", Some(b"files")).unwrap();
    app.create_in(&c, "root", "folder", None).unwrap();
    app.create_in(&c, &at("gone").id, "z", Some(b"files")).unwrap();
    let (kept, d) = (at("kept"), at("d"));
    c.remove(kept.id.clone(), kept.content, false).unwrap();
    c.remove(d.id.clone(), d.content, true).unwrap();
    // Meanwhile in the pool, before the changes are made.
    let start = |on: bool| { let f = app.folder().join("on"); if on { fs::write(f, b"").unwrap() } else { fs::remove_file(f).unwrap() } };
    start(false);
    let p = app.start();
    app.put(&p, "same", b"pool");
    app.put(&p, "kept", b"pool");
    app.put(&p, "taken", b"pool");
    app.put(&p, "folder", b"pool");
    app.put(&p, "d/new", b"pool");
    let v = p.stat("deleted".into()).unwrap().version;
    p.delete("deleted".into(), v).unwrap();
    let v = p.stat("gone/y".into()).unwrap().version;
    p.delete("gone/y".into(), v).unwrap();
    p.delete("gone".into(), None).unwrap();
    app.stop();
    start(true);
    let since = c.anchor().unwrap();
    let p = app.start();
    app.settled();
    let tree = pool_tree(&p);
    let of = |want: &[u8]| tree.iter().filter(|(_, v)| v.as_deref() == Some(want)).map(|(k, _)| k.as_str()).collect::<Vec<_>>();
    assert_eq!(of(b"files").len(), 4, "{tree:?}");
    assert_eq!(of(b"pool").len(), 5, "{tree:?}");
    for (path, bytes) in [("deleted", &b"files"[..]), ("z", b"files"), ("taken", b"pool"), ("taken 2", b"files"),
        ("folder", b"pool"), ("kept", b"pool"), ("d/new", b"pool")] { assert_eq!(tree[path].as_deref(), Some(bytes), "{path}") }
    assert!(tree["folder 2"].is_none() && !tree.contains_key("d/x"));
    // Files hears again of what it was told is gone.
    let news = c.changes(since, 500).unwrap().unwrap();
    for id in [&kept.id, &d.id, &at("d/new").id] { assert!(news.updated.iter().any(|i| i.id == **id)) }
    assert_eq!(shown(&c).keys().collect::<Vec<_>>(), tree.keys().collect::<Vec<_>>());
    app.stop();
}

/// Dies after each step in turn, and starts again.
#[test]
fn a_crash_at_any_step_loses_and_repeats_nothing() {
    let next = std::sync::atomic::AtomicUsize::new(0);
    // As many as there are steps, a few at the same time.
    thread::scope(|scope| for _ in 0..6 { scope.spawn(|| while !crash_after(next.fetch_add(1, SeqCst)) {}); });
    assert!(next.into_inner() > 20);
}

/// True if it was done before that.
fn crash_after(crash: usize) -> bool {
    let (app, c) = ready(&[("a", b"a"), ("b", b"b"), ("d/x", b"x"), ("e/y", b"y")]);
    let at = |path: &str| c.item(shown(&c)[path].0.clone()).unwrap();
    // Two files swap their names, through a third.
    let (a, b) = (at("a"), at("b"));
    let name = |id: &str, name: &str| c.change(id.into(), vec![], None, Some(name.into()), 0, None).unwrap();
    name(&a.id, "t"); name(&b.id, "a"); name(&a.id, "b");
    app.write(&c, &at("a"), b"b2");
    let dir = app.create_in(&c, "root", "n", None).unwrap();
    let sub = app.create_in(&c, &dir.id, "s", None).unwrap();
    app.create_in(&c, &sub.id, "f", Some(b"f")).unwrap();
    c.change(at("d").id, vec![], Some(sub.id), None, 0, None).unwrap();
    let e = at("e");
    c.remove(e.id, e.content, true).unwrap();
    let before = shown(&c);

    fs::remove_file(app.folder().join("on")).unwrap();
    let p = app.start();
    let id = kfs::embedded::pool_id(app.dir.path(), "test").unwrap();
    let run = |crash| {
        CRASH.set(crash);
        let keys = Arc::new(Keys(Box::new(app.memory.clone())));
        let journal = Journal::create(app.dir.path(), &id, &keys).unwrap();
        let applier = Applier::new(journal, Arc::default());
        let mut writer = Writer::new(app.dir.path(), &id, keys, &Renames::default());
        let slot = p.session.read().unwrap();
        let done = applier.run(&p, slot.as_ref().unwrap(), &mut writer, &|| false);
        CRASH.set(None);
        done.is_ok()
    };
    let finished = run(Some(crash));
    if !finished { assert!(run(None), "after {crash}") }
    assert_eq!(app.waiting(), 0);
    let tree = pool_tree(&p);
    let want = Tree::from([("a", Some("b2")), ("b", Some("a")), ("n", None), ("n/s", None), ("n/s/d", None), ("n/s/d/x", Some("x")),
        ("n/s/f", Some("f"))].map(|(k, v): (&str, Option<&str>)| (k.to_owned(), v.map(|v| v.as_bytes().to_vec()))));
    assert_eq!(tree, want, "after {crash}");
    let after = shown(&c);
    assert_eq!(after.keys().collect::<Vec<_>>(), before.keys().collect::<Vec<_>>());
    // The same items, apart from the one that was being made.
    let other = before.iter().filter(|(path, item)| after[*path] != **item).count();
    assert!(other <= usize::from(!finished), "after {crash}");
    app.stop();
    finished
}

#[test]
fn random_changes_end_as_they_were_shown() {
    let rounds: usize = std::env::var("ROUNDS").ok().and_then(|n| n.parse().ok()).unwrap_or(1);
    thread::scope(|scope| for _ in 0..4 { scope.spawn(|| random_changes(rounds)); });
}

fn brief(all: &BTreeMap<String, (String, Vec<u8>)>) -> Vec<String> {
    all.iter().map(|(path, (id, v))| format!("{path} {} {:?}", &id[..6], &v[..v.len().min(3)])).collect()
}

fn random_changes(rounds: usize) {
    use rand::RngExt;
    let mut rng = rand::rng();
    for _ in 0..rounds {
        let (app, c) = ready(&[("n1", b"1"), ("n2", b"2"), ("n3/n1", b"3")]);
        for round in 0..3 {
            let mut log = Vec::new();
            for step in 0..40 {
                let all: Vec<_> = shown(&c).into_values().map(|(id, _)| c.item(id).unwrap()).collect();
                let dirs: Vec<_> = all.iter().filter(|i| i.folder).map(|i| i.id.clone()).chain(["root".into()]).collect();
                let dir = &dirs[rng.random_range(0..dirs.len())];
                let name = format!("n{}", rng.random_range(0..6));
                let bytes = format!("{round} {step}").into_bytes();
                let some = (!all.is_empty()).then(|| all[rng.random_range(0..all.len())].clone());
                let kind = rng.random_range(0..7);
                let what = format!("{kind} {:?} to {dir} {name}", some.as_ref().map(|i| (&i.id, &i.name, i.folder)));
                let result = match (kind, some) {
                    (0, _) => app.create_in(&c, dir, &name, None).map(drop),
                    (1 | 2, _) => app.create_in(&c, dir, &name, Some(&bytes)).map(drop),
                    (3 | 4, Some(i)) if !i.folder => { app.write(&c, &i, &bytes); Ok(()) }
                    (5, Some(i)) => c.change(i.id, i.content, Some(dir.clone()), Some(name), 0, None).map(drop),
                    (6, Some(i)) if step % 3 == 0 => c.remove(i.id, i.content, true),
                    _ => Ok(()),
                };
                if result.is_ok() { log.push(what) }
                assert!(matches!(result, Ok(()) | Err(EngineError::Exists | EngineError::BadName)), "{result:?}");
            }
            let before = shown(&c);
            let p = app.start();
            // Many deletions wait until someone allows them.
            let (mut left, mut since) = (app.waiting(), Instant::now());
            while left > 0 {
                if p.deletes().unwrap().paused { p.allow().unwrap() }
                thread::sleep(Duration::from_millis(20));
                let now = app.waiting();
                if now < left { (left, since) = (now, Instant::now()) }
                assert!(since.elapsed() < Duration::from_secs(60), "stuck: {:?} {:?}", app.engine.files_waiting("test".into()), c.stuck());
            }
            let after = shown(&c);
            for (path, item) in &before { assert_eq!(after.get(path), Some(item), "{path}\n{log:#?}\nwas {:#?}\nis {:#?}", brief(&before), brief(&after)) }
            let tree = pool_tree(&p);
            assert_eq!(tree.keys().collect::<Vec<_>>(), before.keys().collect::<Vec<_>>());
            for (path, (_, content)) in &before {
                if tree[path].is_some() { assert_eq!(p.stat(path.clone()).unwrap().version.as_ref(), Some(content)) }
            }
            app.stop();
        }
    }
}

fn copy(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for e in fs::read_dir(from).unwrap().map(|e| e.unwrap()) {
        let to = to.join(e.file_name());
        if e.file_type().unwrap().is_dir() { copy(&e.path(), &to) } else { let _ = fs::copy(e.path(), to); }
    }
}

/// iOS kills the app without a word. What the journal has let go of has to be on the disk.
#[test]
fn a_kill_right_after_loses_nothing() {
    let (app, c) = ready(&[("a", b"a"), ("b", b"b"), ("d/x", b"x")]);
    let at = |path: &str| c.item(shown(&c)[path].0.clone()).unwrap();
    let (a, b) = (at("a"), at("b"));
    c.change(a.id, a.content, None, Some("c".into()), 0, None).unwrap();
    c.remove(b.id, b.content, false).unwrap();
    let n = app.create_in(&c, "root", "n", None).unwrap();
    c.change(at("d").id, vec![], Some(n.id), None, 0, None).unwrap();
    app.start();
    app.settled();
    let left = App::new();
    copy(app.dir.path(), left.dir.path());
    for (id, record) in app.memory.all() { left.memory.save(id, record).unwrap() }
    let tree = pool_tree(&left.start());
    assert_eq!(tree.keys().collect::<Vec<_>>(), ["c", "n", "n/d", "n/d/x"]);
    left.stop();
    app.stop();
}

/// The extension may still be at work, and iOS keeps what it could not hand over.
#[test]
fn nothing_is_added_to_a_list_that_was_turned_off() {
    let (app, c) = ready(&[("a", b"a")]);
    let on = |on| app.engine.set_files_enabled("test".into(), on);
    app.create_in(&c, "root", "b", Some(b"b")).unwrap();
    assert_eq!(on(false), Err(EngineError::Waiting));
    app.create_in(&c, "root", "c", Some(b"c")).unwrap();
    app.start();
    app.settled();
    let journal = c.held();
    on(false).unwrap();
    let add = || journal.add(random(), Change::Create { parent: ROOT, name: "d".into(), mtime: 0, contents: None });
    assert_eq!(add(), Err(EngineError::Unavailable));
    on(true).unwrap();
    until(|| app.try_catalog().is_ok_and(|c| c.about().is_ok() && shown(&c).len() == 3));
    assert_eq!(add(), Err(EngineError::KeysMissing));
    app.create_in(&app.try_catalog().unwrap(), "root", "d", None).unwrap();
    app.settled();
    app.stop();
}

/// The folder has to be made after all, or the file in it stays in the way of the new one.
#[test]
fn a_new_folder_deleted_with_an_old_file_in_it() {
    let (app, c) = ready(&[("a", b"old")]);
    let a = c.item(shown(&c)["a"].0.clone()).unwrap();
    let d = app.create_in(&c, "root", "d", None).unwrap();
    app.create_in(&c, &d.id, "never", Some(b"x")).unwrap();
    c.change(a.id, a.content, Some(d.id.clone()), None, 0, None).unwrap();
    app.create_in(&c, "root", "a", Some(b"new")).unwrap();
    c.remove(d.id, d.content, true).unwrap();
    let p = app.start();
    app.settled();
    assert_eq!(pool_tree(&p), BTreeMap::from([("a".into(), Some(b"new".to_vec()))]));
    app.stop();
}

#[test]
fn waiting_changes_can_be_saved_or_dropped() {
    let (app, c) = ready(&[("a.txt", b"one")]);
    let a = c.item(shown(&c)["a.txt"].0.clone()).unwrap();
    app.write(&c, &a, b"edit");
    let d = app.create_in(&c, "root", "d", None).unwrap();
    app.create_in(&c, &d.id, "a.txt", Some(b"new")).unwrap();
    assert_eq!(app.waiting(), 3);
    assert!(matches!(app.engine.leave("test".into(), text(app.dir.path()), false), Err(EngineError::UnsafeLeave { unindexed: 3, .. })));
    let out = app.dir.path().join("out");
    fs::create_dir(&out).unwrap();
    assert_eq!(app.engine.save_files_waiting("test".into(), text(&out)).unwrap(), 2);
    assert_eq!((fs::read(out.join("a.txt")).unwrap(), fs::read(out.join("a 2.txt")).unwrap()), (b"edit".to_vec(), b"new".to_vec()));
    app.engine.drop_files_waiting("test".into()).unwrap();
    assert_eq!((app.waiting(), shown(&c).len()), (0, 1));
    assert_eq!(c.item(a.id.clone()).unwrap().content, a.content);
    // iOS still shows them, so it has to hear about each.
    let before = c.anchor().unwrap();
    app.start();
    until(|| c.anchor().unwrap() != before);
    let new = c.changes(before, 500).unwrap().unwrap();
    assert_eq!(new.updated.iter().map(|i| &i.id).collect::<Vec<_>>(), [&a.id]);
    assert!(new.deleted.contains(&d.id) && new.deleted.len() == 2);
    app.stop();
    app.engine.set_files_enabled("test".into(), false).unwrap();
    assert!(!app.dir.path().join("files").read_dir().unwrap().any(|_| true));
}

#[test]
fn numbers() {
    assert_eq!(numbered("a.txt", 1), "a.txt");
    assert_eq!(numbered("a.tar.gz", 2), "a.tar 2.gz");
    assert_eq!(numbered("folder", 3), "folder 3");
    let long = "é".repeat(127) + "x";
    assert!(numbered(&long, 12).len() <= 255);
}
