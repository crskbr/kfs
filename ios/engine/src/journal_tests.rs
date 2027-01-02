// SPDX-License-Identifier: MPL-2.0
use super::*;
use crate::tests::{App, noise, text, transfer, until};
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

thread_local!(static FULL: Cell<bool> = const { Cell::new(false) });
pub(super) fn link(from: &Path, to: &Path) -> std::io::Result<()> {
    // The files next to it still fit.
    if FULL.get() && to.extension().is_some_and(|e| e == "sqlite") { return Err(std::io::ErrorKind::StorageFull.into()) }
    fs::hard_link(from, to)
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

impl Engine {
    /// As when the pool starts, without anything after it.
    fn call_renew(&self) { let _ = self.waiting_journal().renew(); }
    fn waiting_journal(&self) -> Journal {
        let id = puddle::embedded::pool_id(&self.base, "test").unwrap();
        Journal::open(&self.base, &id, &*self.keys.0).unwrap().unwrap()
    }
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
    fn export(&self, p: &Pool, path: &str) -> Vec<u8> {
        let out = self.dir.path().join(format!("export-{}", catalog::hex(&random::<8>())));
        p.export_file(path.into(), text(&out), transfer()).unwrap();
        let bytes = fs::read(&out).unwrap();
        let _ = fs::remove_file(&out);
        bytes
    }
    fn body(&self, p: &Pool, path: &str) -> puddle::embedded::FileBody {
        p.call(|s| Ok(p.wait(s.body(path))??)).unwrap()
    }
}

fn patch_middle(bytes: &[u8], tag: &[u8]) -> Vec<u8> {
    let mut out = bytes.to_vec();
    let mid = out.len() / 2;
    out.splice(mid..mid + 10, tag.iter().copied());
    out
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
    thread::scope(|scope| for _ in 0..6 { scope.spawn(|| while !crash_after(next.fetch_add(1, SeqCst), false) {}); });
    assert!(next.into_inner() > 20);
}

/// The same when the list is gone as well, which has to be made again with other IDs.
#[test]
fn a_crash_that_loses_the_list_loses_and_repeats_nothing() {
    let next = std::sync::atomic::AtomicUsize::new(0);
    thread::scope(|scope| for _ in 0..6 { scope.spawn(|| while !crash_after(next.fetch_add(1, SeqCst), true) {}); });
    assert!(next.into_inner() > 20);
}

/// As after a start of the app, up to a crash after so many steps.
fn run_once(app: &App, p: &Pool, crash: Option<usize>) -> Result<(bool, bool)> {
    CRASH.set(crash);
    let id = puddle::embedded::pool_id(app.dir.path(), "test").unwrap();
    let keys = Arc::new(Keys(Box::new(app.memory.clone())));
    let journal = Journal::create(app.dir.path(), &id, &keys).unwrap();
    let applier = Applier::new(journal, Arc::default());
    let mut writer = Writer::new(app.dir.path(), &id, keys, &Renames::default());
    let slot = p.session.read().unwrap();
    let done = applier.run(p, slot.as_ref().unwrap(), &mut writer, &|| false);
    CRASH.set(None);
    done
}

/// Two files swap their names, and the list is lost when the last of the three steps is left.
#[test]
fn changes_left_for_later_know_what_moved_before_them() {
    let (app, c) = ready(&[("a", b"a"), ("b", b"b")]);
    let (a, b) = (shown(&c)["a"].0.clone(), shown(&c)["b"].0.clone());
    for n in 0..BATCH - 2 { app.create_in(&c, "root", &format!("n{n}"), None).unwrap(); }
    let name = |id: &str, name: &str| c.change(id.into(), vec![], None, Some(name.into()), 0, None).unwrap();
    name(&a, "t"); name(&b, "a"); name(&a, "b");
    fs::remove_file(app.folder().join("on")).unwrap();
    let p = app.start();
    assert_eq!(run_once(&app, &p, None), Ok((true, true)));
    assert_eq!(app.waiting(), 1);
    lose_list(&app);
    run_once(&app, &p, None).unwrap();
    let tree = pool_tree(&p);
    assert_eq!((app.waiting(), tree.len()), (0, BATCH));
    assert_eq!((tree["a"].as_deref(), tree["b"].as_deref()), (Some(&b"b"[..]), Some(&b"a"[..])));
    app.stop();
}

/// True if it was done before that.
fn crash_after(crash: usize, lose: bool) -> bool {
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
    let run = |crash| run_once(&app, &p, crash).is_ok();
    let finished = run(Some(crash));
    if !finished && lose { lose_list(&app) }
    if !finished { assert!(run(None), "after {crash}") }
    assert_eq!(app.waiting(), 0);
    let tree = pool_tree(&p);
    let want = Tree::from([("a", Some("b2")), ("b", Some("a")), ("n", None), ("n/s", None), ("n/s/d", None), ("n/s/d/x", Some("x")),
        ("n/s/f", Some("f"))].map(|(k, v): (&str, Option<&str>)| (k.to_owned(), v.map(|v| v.as_bytes().to_vec()))));
    assert_eq!(tree, want, "after {crash}");
    let after = shown(&c);
    assert_eq!(after.keys().collect::<Vec<_>>(), before.keys().collect::<Vec<_>>());
    if lose { app.stop(); return finished }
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
    let add = || journal.add_all(vec![(random(), Change::Create { parent: ROOT, name: "d".into(), mtime: 0, contents: None }, Before::default())]);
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
fn leave_propagates_a_missing_journal_key() {
    let (app, c) = ready(&[]);
    app.create_in(&c, "root", "edit", Some(b"only copy")).unwrap();
    let (id, key) = app.memory.all().into_iter().find(|(id, _)| id.starts_with("journal-")).unwrap();
    app.memory.delete(id.clone()).unwrap();
    for force in [false, true] {
        assert_eq!(app.engine.leave("test".into(), text(app.dir.path()), force, false), Err(EngineError::KeysMissing));
    }
    app.memory.save(id, key).unwrap();
    assert_eq!(app.waiting(), 1);
}

#[test]
fn waiting_changes_can_be_saved_or_dropped() {
    let (app, c) = ready(&[("a.txt", b"one")]);
    let a = c.item(shown(&c)["a.txt"].0.clone()).unwrap();
    app.write(&c, &a, b"edit");
    let d = app.create_in(&c, "root", "d", None).unwrap();
    app.create_in(&c, &d.id, "a.txt", Some(b"new")).unwrap();
    assert_eq!(app.waiting(), 3);
    for force in [false, true] {
        assert_eq!(app.engine.leave("test".into(), text(app.dir.path()), force, false), Err(EngineError::Waiting));
        assert_eq!(app.waiting(), 3);
    }
    let out = app.dir.path().join("out");
    fs::create_dir(&out).unwrap();
    assert_eq!(app.engine.save_files_waiting("test".into(), text(&out)).unwrap(), FilesSaved { saved: 2, ..Default::default() });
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

fn lose_list(app: &App) {
    for end in ["", "-wal", "-shm"] { let _ = fs::remove_file(app.folder().join(format!("catalog.sqlite{end}"))); }
}

/// What another device does while the phone has the list turned off, so that it gets new IDs.
fn elsewhere(app: &App, work: impl FnOnce(&Pool)) {
    let on = app.folder().join("on");
    fs::remove_file(&on).unwrap();
    let p = app.start();
    work(&p);
    app.stop();
    fs::write(on, b"").unwrap();
}

fn files(all: &[(&str, &[u8])]) -> Tree { all.iter().map(|(k, v)| (k.to_string(), Some(v.to_vec()))).collect() }

#[test]
fn an_edit_of_a_file_that_left_its_place_is_kept() {
    let (app, c) = ready(&[("a", b"a"), ("b", b"b"), ("d/x", b"x"), ("e/y", b"y"), ("z", b"z")]);
    let at = |path: &str| c.item(shown(&c)[path].0.clone()).unwrap();
    let (a, b, x, y, z) = (at("a"), at("b"), at("d/x"), at("e/y"), at("z"));
    elsewhere(&app, |p| {
        let delete = |path: &str| { let v = p.stat(path.into()).unwrap().version; p.delete(path.into(), v).unwrap() };
        p.rename("a".into(), "renamed".into()).unwrap();
        app.put(p, "a", b"new a");
        delete("b");
        p.rename("d/x".into(), "x2".into()).unwrap();
        p.delete("d".into(), None).unwrap();
        p.rename("e/y".into(), "y2".into()).unwrap();
        p.delete("e".into(), None).unwrap();
    });
    let p = app.start();
    until(|| c.find("root".into(), "renamed".into()).is_ok_and(|i| i.is_some()));
    // `a` has kept its ID, as the list goes by names. The others are gone.
    app.write(&c, &a, b"edit a");
    let edit = |i: &FilesItem, parent: &str, bytes: &[u8]| {
        let source = app.source(bytes);
        assert_eq!(c.change(i.id.clone(), i.content.clone(), None, None, 5, Some(source.clone())), Err(EngineError::NotFound));
        c.save_edit(i.id.clone(), i.content.clone(), parent.into(), i.name.clone(), 5, source).unwrap()
    };
    app.stop();
    let new = edit(&b, "root", b"edit b");
    assert_eq!((&new.id, &*new.name), (&b.id, "b"));
    edit(&x, &x.parent, b"edit x");
    edit(&y, &z.id, b"edit y");
    // Asked again after a kill, and edited once more.
    assert_eq!(c.save_edit(b.id.clone(), b.content, "root".into(), "b".into(), 5, app.source(b"edit b")).unwrap(), new);
    app.write(&c, &new, b"edit b2");
    // Only the folder it was moved to is gone.
    let moved = c.save_edit(z.id.clone(), z.content, x.parent, "z".into(), 5, app.source(b"edit z")).unwrap();
    assert_eq!((moved.id, &*moved.parent), (z.id, "root"));
    drop(p);
    let p = app.start();
    app.settled();
    let tree = pool_tree(&p);
    let all: std::collections::BTreeSet<&[u8]> = tree.values().flatten().map(|v| &v[..]).collect();
    for want in [&b"a"[..], b"new a", b"edit a", b"edit b2", b"x", b"edit x", b"y", b"edit y", b"edit z"] {
        assert!(all.contains(want) || want == b"new a" && p.history("a".into(), 0, 9).unwrap().len() > 1, "{tree:?}");
    }
    assert_eq!(tree["x"].as_deref(), Some(&b"edit x"[..]));
    app.stop();
}

/// Every kind of change, made before the list was lost in some way.
#[test]
fn changes_survive_the_loss_of_the_list() {
    for way in 0..3 {
        let (app, c) = ready(&[("d/edit", b"0"), ("d/name", b"1"), ("d/gone", b"2"), ("other/x", b"3")]);
        let at = |path: &str| c.item(shown(&c)[path].0.clone()).unwrap();
        app.write(&c, &at("d/edit"), b"edited");
        let (name, gone) = (at("d/name"), at("d/gone"));
        c.change(name.id, name.content, Some(at("other").id), Some("renamed".into()), 0, None).unwrap();
        c.remove(gone.id, gone.content, false).unwrap();
        app.create_in(&c, &at("d").id, "new", Some(b"new")).unwrap();
        match way {
            0 => lose_list(&app),
            1 => { lose_list(&app); fs::write(app.folder().join("catalog.sqlite"), vec![0xa5; 9000]).unwrap() }
            _ => { let id = app.memory.all().into_keys().find(|id| id.starts_with("files-")).unwrap(); app.memory.delete(id).unwrap() }
        }
        let p = app.start();
        app.settled();
        let mut want = files(&[("d/edit", b"edited"), ("d/new", b"new"), ("other/renamed", b"1"), ("other/x", b"3")]);
        want.extend([("d".into(), None), ("other".into(), None)]);
        assert_eq!(pool_tree(&p), want, "way {way}");
        assert_eq!(p.stat("d/edit".into()).unwrap().modified_ms, 1_700_000_001_000);
        app.stop();
    }
}

/// v0.4.1 and older write only the change, and ignore what follows it.
#[test]
fn journals_of_older_versions_are_read() {
    let (app, c) = ready(&[("a", b"a"), ("b", b"b")]);
    let at = |path: &str| c.item(shown(&c)[path].0.clone()).unwrap();
    app.write(&c, &at("a"), b"edit");
    c.change(at("b").id, vec![], None, Some("c".into()), 0, None).unwrap();
    let journal = c.held();
    let db = journal.connected().unwrap();
    for op in journal.ops().unwrap() {
        assert!(!op.before.spots.is_empty());
        let sealed: Vec<u8> = db.query_row("SELECT sealed FROM ops WHERE seq=?", [op.seq], |r| r.get(0)).unwrap();
        let bytes = open_bytes(&journal.key, &context(op.seq, &op.id), &sealed).unwrap();
        assert_eq!(postcard::from_bytes::<Change>(&bytes).unwrap(), op.change);
        let old = seal_bytes(&journal.key, &context(op.seq, &op.id), &postcard::to_stdvec(&op.change).unwrap());
        db.execute("UPDATE ops SET sealed=? WHERE seq=?", params![old, op.seq]).unwrap();
    }
    assert!(journal.ops().unwrap().iter().all(|op| op.before == Before::default()));
    drop(db);
    let p = app.start();
    app.settled();
    assert_eq!(pool_tree(&p), files(&[("a", b"edit"), ("c", b"b")]));
    app.stop();
}

#[test]
fn saving_goes_on_after_a_damaged_file() {
    let (app, c) = ready(&[]);
    for name in ["1", "2", "3", "4"] { app.create_in(&c, "root", name, Some(name.as_bytes())).unwrap(); }
    let journal = c.held();
    let file = |n: usize| journal.file(&journal.ops().unwrap()[n].change.contents().unwrap().file);
    let mut bytes = fs::read(file(0)).unwrap();
    bytes[0] ^= 1;
    fs::write(file(0), bytes).unwrap();
    fs::remove_file(file(2)).unwrap();
    let out = app.dir.path().join("out");
    fs::create_dir(&out).unwrap();
    assert_eq!(app.engine.save_files_waiting("test".into(), text(&out)).unwrap(),
        FilesSaved { saved: 2, failed: 2, problem: Some(EngineError::Damaged) });
    assert_eq!((fs::read(out.join("2")).unwrap(), fs::read(out.join("4")).unwrap()), (b"2".to_vec(), b"4".to_vec()));
    assert_eq!(fs::read_dir(&out).unwrap().count(), 2);
}

#[test]
fn a_damaged_change_is_reported_and_can_be_given_up() {
    let (app, c) = ready(&[("a", b"a")]);
    let a = c.item(shown(&c)["a"].0.clone()).unwrap();
    app.write(&c, &a, b"lost");
    app.create_in(&c, "root", "b", Some(b"kept")).unwrap();
    db::open(&app.folder().join("journal.sqlite"), false).unwrap()
        .execute("UPDATE ops SET sealed=x'00' WHERE seq=(SELECT min(seq) FROM ops)", []).unwrap();
    let p = app.start();
    let waiting = || app.engine.files_waiting("test".into()).unwrap();
    until(|| waiting().problem.is_some());
    assert_eq!(waiting(), FilesWaiting { changes: 2, problem: Some(EngineError::ChangeDamaged), only_damaged: false });
    let out = app.dir.path().join("out");
    fs::create_dir(&out).unwrap();
    assert_eq!(app.engine.save_files_waiting("test".into(), text(&out)).unwrap(),
        FilesSaved { saved: 1, failed: 1, problem: Some(EngineError::ChangeDamaged) });
    assert_eq!(fs::read(out.join("b")).unwrap(), b"kept");
    // Later changes go through again, and iOS shows the file as it is in the pool.
    let before = c.anchor().unwrap();
    app.engine.drop_files_waiting("test".into()).unwrap();
    until(|| c.changes(before.clone(), 500).is_ok_and(|n| n.unwrap().updated.iter().any(|i| i.id == a.id && i.content == a.content)));
    app.create_in(&c, "root", "later", Some(b"later")).unwrap();
    app.settled();
    assert_eq!(pool_tree(&p), files(&[("a", b"a"), ("later", b"later")]));
    app.stop();
}

/// The list and the journal have keys of their own, which may be there without the pool's.
#[test]
fn forgetting_a_pool_saves_what_waits_in_its_journal() {
    let (app, c) = ready(&[("a", b"a")]);
    let a = c.item(shown(&c)["a"].0.clone()).unwrap();
    app.write(&c, &a, b"edit");
    app.create_in(&c, "root", "b", Some(b"new")).unwrap();
    let out = app.dir.path().join("out");
    fs::create_dir(&out).unwrap();
    let forget = || app.engine.forget("test".into(), text(&out));
    assert_eq!(forget(), Err(EngineError::NotRunning));
    assert_eq!((app.waiting(), fs::read_dir(&out).unwrap().count()), (2, 0));
    assert_eq!(c.item(a.id).unwrap().size, 4);

    let pool = app.memory.all().into_keys().find(|id| !id.starts_with("files-") && !id.starts_with("journal-")).unwrap();
    app.memory.delete(pool).unwrap();
    let folder = PathBuf::from(forget().unwrap().folder.unwrap());
    assert_eq!((fs::read(folder.join("a")).unwrap(), fs::read(folder.join("b")).unwrap()), (b"edit".to_vec(), b"new".to_vec()));
    assert!(app.engine.pools().unwrap().is_empty() && app.memory.all().is_empty());
    assert!(!app.dir.path().join("files").read_dir().unwrap().any(|_| true));
}

/// iOS asks again with the old ID when it did not hear the answer, and the list may be new by then.
#[test]
fn an_edit_asked_for_again_after_the_list_is_lost_is_made_once() {
    let (app, c) = ready(&[("b", b"b")]);
    let b = c.item(shown(&c)["b"].0.clone()).unwrap();
    elsewhere(&app, |p| { let v = p.stat("b".into()).unwrap().version; p.delete("b".into(), v).unwrap(); });
    app.start();
    until(|| c.find("root".into(), "b".into()).is_ok_and(|i| i.is_none()));
    app.stop();
    let edit = || c.save_edit(b.id.clone(), b.content.clone(), "root".into(), "b".into(), 5, app.source(b"edit")).unwrap();
    edit();
    app.start();
    app.settled();
    app.stop();
    lose_list(&app);
    let p = app.start();
    app.settled();
    until(|| c.find("root".into(), "b".into()).is_ok_and(|i| i.is_some()));
    let now = edit();
    assert_ne!(now.id, b.id);
    assert_eq!(app.waiting(), 0);
    // The same when it had to take another name.
    let other = |bytes: &[u8]| c.save_edit("22".repeat(16), vec![], "root".into(), "b".into(), 5, app.source(bytes)).unwrap();
    other(b"other");
    app.settled();
    until(|| c.find("root".into(), "b 2".into()).is_ok_and(|i| i.is_some()));
    assert_eq!(c.save_edit("11".repeat(16), vec![], "root".into(), "b".into(), 5, app.source(b"other")).unwrap().name, "b 2");
    app.settled();
    assert_eq!(pool_tree(&p), files(&[("b", b"edit"), ("b 2", b"other")]));
    app.stop();
}

#[test]
fn an_edit_below_a_folder_that_is_gone_is_kept_while_its_change_is_held() {
    let (app, c) = ready(&[("d/x", b"x")]);
    let d = c.item(shown(&c)["d"].0.clone()).unwrap();
    let new = app.create_in(&c, "root", "n", Some(b"new")).unwrap();
    let new = c.change(new.id, new.content, Some(d.id.clone()), None, 0, None).unwrap();
    // Contents that cannot be read hold up the first change, and with it the move.
    let journal = c.held();
    let file = journal.file(&journal.ops().unwrap()[0].change.contents().unwrap().file);
    let good = fs::read(&file).unwrap();
    fs::write(&file, b"bad").unwrap();
    elsewhere(&app, |p| {
        let v = p.stat("d/x".into()).unwrap().version;
        p.delete("d/x".into(), v).unwrap();
        p.delete("d".into(), None).unwrap();
    });
    app.start();
    until(|| matches!(c.item(d.id.clone()), Err(EngineError::NotFound)));
    until(|| app.engine.files_waiting("test".into()).unwrap().problem.is_some());
    app.stop();
    let source = app.source(b"edit");
    assert_eq!(c.change(new.id.clone(), new.content.clone(), None, Some("m".into()), 5, Some(source.clone())), Err(EngineError::NotFound));
    let kept = c.save_edit(new.id.clone(), new.content, d.id, "m".into(), 5, source).unwrap();
    assert_eq!((kept.id, &*kept.parent, &*kept.name, kept.size), (new.id, "root", "m", 4));
    fs::write(&file, good).unwrap();
    let p = app.start();
    app.settled();
    assert_eq!(pool_tree(&p), files(&[("m", b"edit")]));
    app.stop();
}

/// Overwrites some pages of the journal.
fn damage_journal(app: &App, pages: std::ops::Range<usize>) {
    let path = app.folder().join("journal.sqlite");
    let db = db::open(&path, false).unwrap();
    db.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(())).unwrap();
    drop(db);
    let mut bytes = fs::read(&path).unwrap();
    let end = bytes.len().min(pages.end * 4096);
    if let Some(part) = bytes.get_mut(pages.start * 4096..end) { part.fill(0xa5) }
    // In place: a running app that finds the file empty for a moment would start a new one in it.
    use std::os::unix::fs::FileExt;
    fs::File::options().write(true).open(&path).unwrap().write_all_at(&bytes, 0).unwrap();
}

#[test]
fn a_damaged_journal_is_set_aside_and_new_changes_go_on() {
    for running in [false, true] {
        let (app, c) = ready(&[("a", b"a")]);
        let a = c.item(shown(&c)["a"].0.clone()).unwrap();
        if running { app.start(); }
        else {
            app.write(&c, &a, b"edit");
            app.create_in(&c, "root", "b", Some(b"new")).unwrap();
        }
        damage_journal(&app, 0..99);
        let asides = || fs::read_dir(app.folder()).unwrap().flatten().filter(|e| e.file_name().to_string_lossy().starts_with("damaged-")).count();
        let waiting = || app.engine.files_waiting("test".into()).unwrap();
        // Also before the pool runs.
        let lost = if running { 1 } else { 2 };
        until(|| {
            let now = waiting();
            // A running app may be setting it aside right now, but never hides that something is lost.
            assert_eq!(now.changes, lost, "{now:?}");
            now == FilesWaiting { changes: lost, problem: Some(EngineError::ChangeDamaged), only_damaged: true }
        });
        assert!(asides() > 0);
        let p = if running { app.engine.sessions.lock().unwrap()["test"].clone() } else { app.start() };
        app.create_in(&c, "root", "later", Some(b"later")).unwrap();
        until(|| p.stat("later".into()).is_ok());
        until(|| waiting() == FilesWaiting { changes: lost, problem: Some(EngineError::ChangeDamaged), only_damaged: true });
        if !running { assert_eq!(fs::read_dir(app.folder().join("changes")).unwrap().count(), 2) }
        assert_eq!(app.engine.set_files_enabled("test".into(), false), Err(EngineError::Waiting));
        assert_eq!(app.engine.leave("test".into(), text(app.dir.path()), true, false), Err(EngineError::Waiting));
        let out = app.dir.path().join("out");
        fs::create_dir(&out).unwrap();
        assert_eq!(app.engine.save_files_waiting("test".into(), text(&out)).unwrap(),
            FilesSaved { saved: 0, failed: lost, problem: Some(EngineError::ChangeDamaged) });
        assert!(asides() > 0);
        // iOS has to list everything anew, since nobody knows what it still shows.
        let before = c.anchor().unwrap();
        app.engine.drop_files_waiting("test".into()).unwrap();
        assert_eq!((waiting(), asides()), (FilesWaiting::default(), 0));
        until(|| c.changes(before.clone(), 500).is_ok_and(|n| n.is_none()) && c.find("root".into(), "later".into()).is_ok_and(|i| i.is_some()));
        assert_eq!(pool_tree(&p), files(&[("a", b"a"), ("later", b"later")]));
        app.stop();
        app.engine.set_files_enabled("test".into(), false).unwrap();
    }
}

#[test]
fn what_can_be_read_of_a_damaged_journal_is_saved() {
    let (app, c) = ready(&[]);
    let names: Vec<String> = (0..60).map(|i| format!("{i:02}-{}", "x".repeat(200))).collect();
    for name in &names { app.create_in(&c, "root", name, Some(name.as_bytes())).unwrap(); }
    // Somewhere in the middle of the changes.
    damage_journal(&app, 7..8);
    let out = app.dir.path().join("out");
    fs::create_dir(&out).unwrap();
    let saved = app.engine.save_files_waiting("test".into(), text(&out)).unwrap();
    assert_eq!((saved.saved + saved.failed, saved.problem), (60, Some(EngineError::ChangeDamaged)));
    assert!(saved.failed > 0 && saved.failed < 20, "{}", saved.failed);
    let there: Vec<_> = names.iter().map(|n| out.join(n).exists()).collect();
    assert!(there[0] && there[59], "{there:?}");

    // Removing the pool saves the same, and says what it could not.
    let pool = app.memory.all().into_keys().find(|id| !id.starts_with("files-") && !id.starts_with("journal-")).unwrap();
    app.memory.delete(pool).unwrap();
    assert!(app.engine.files_take_edits("test".into()).unwrap());
    let done = app.engine.forget("test".into(), text(&out)).unwrap();
    assert_eq!(done.lost, saved.failed);
    assert_eq!(fs::read_dir(done.folder.unwrap()).unwrap().count() as u64, saved.saved);
    assert!(!app.dir.path().join("files").read_dir().unwrap().any(|_| true));
}

fn names_in(dir: &Path) -> Vec<String> {
    let mut all: Vec<_> = fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    all.sort();
    all
}

fn drop_pool_key(app: &App) {
    let pool = app.memory.all().into_keys().find(|id| !id.starts_with("files-") && !id.starts_with("journal-")).unwrap();
    app.memory.delete(pool).unwrap();
}

/// Ways to lose what waits: none may go on.
fn nothing_can_be_erased(app: &App, out: &Path) {
    let before = names_in(&app.folder().join("changes"));
    assert!(app.engine.set_files_enabled("test".into(), false).is_err());
    assert!(app.engine.leave("test".into(), text(out), true, true).is_err());
    assert_eq!(names_in(&app.folder().join("changes")), before);
}

/// A journal of many pages with one that is damaged, and with changes in its log or not.
fn damaged_in_the_middle(log: bool) -> (App, Catalog, PathBuf) {
    let (app, c) = ready(&[]);
    for i in 0..60 { app.create_in(&c, "root", &format!("{i:02}-{}", "x".repeat(200)), Some(format!("{i}").as_bytes())).unwrap(); }
    damage_journal(&app, 7..8);
    if log {
        // As if the extension was killed. What it wrote last is in the log only.
        let path = app.folder().join("journal.sqlite");
        let db = db::open(&path, false).unwrap();
        db.execute("UPDATE ops SET state=0 WHERE seq=1", []).unwrap();
        let kept = ["", "-wal", "-shm"].map(|end| (with(&path, end), fs::read(with(&path, end)).unwrap()));
        drop(db);
        for (path, bytes) in kept { fs::write(path, bytes).unwrap() }
    }
    let spare = app.dir.path().join("spare");
    copy(&app.folder(), &spare);
    (app, c, spare)
}

#[test]
fn a_journal_that_cannot_be_set_aside_is_not_taken_for_empty() {
    let (app, _, _) = damaged_in_the_middle(false);
    let out = app.dir.path().join("out");
    fs::create_dir(&out).unwrap();
    FULL.set(true);
    for _ in 0..2 {
        let waiting = app.engine.files_waiting("test".into()).unwrap();
        assert_eq!((waiting.changes, waiting.problem), (60, Some(EngineError::NoSpace)));
        nothing_can_be_erased(&app, &out);
        // Nothing half done is left either.
        assert!(!names_in(&app.folder()).iter().any(|n| n.starts_with("damaged-")));
    }
    let key = app.memory.all();
    drop_pool_key(&app);
    assert_eq!(app.engine.forget("test".into(), text(&out)), Err(EngineError::NoSpace));
    assert_eq!(names_in(&app.folder().join("changes")).len(), 60);
    for (id, record) in key { app.memory.save(id, record).unwrap() }
    FULL.set(false);
    let waiting = app.engine.files_waiting("test".into()).unwrap();
    assert_eq!((waiting.changes, waiting.problem), (60, Some(EngineError::ChangeDamaged)));
}

#[test]
fn a_kill_while_a_journal_is_set_aside_loses_and_repeats_nothing() {
    for log in [false, true] {
        let (app, _, spare) = damaged_in_the_middle(log);
        let folder = app.folder();
        let mut crash = 0;
        loop {
            fs::remove_dir_all(&folder).unwrap();
            copy(&spare, &folder);
            let out = app.dir.path().join(format!("out-{log}-{crash}"));
            fs::create_dir(&out).unwrap();
            CRASH.set(Some(crash));
            let _ = app.engine.files_waiting("test".into());
            let over = CRASH.get() != Some(0);
            nothing_can_be_erased(&app, &out);
            CRASH.set(None);
            nothing_can_be_erased(&app, &out);
            let waiting = app.engine.files_waiting("test".into()).unwrap();
            assert_eq!((waiting.changes, waiting.problem), (60, Some(EngineError::ChangeDamaged)), "{crash}");
            app.engine.call_renew();
            let aside: Vec<_> = names_in(&folder).into_iter().filter(|n| n.starts_with("damaged-")).collect();
            assert!(aside.iter().all(|n| n.starts_with("damaged-1.sqlite")) && aside[0] == "damaged-1.sqlite", "{crash}: {aside:?}");
            let saved = app.engine.save_files_waiting("test".into(), text(&out)).unwrap();
            assert_eq!(saved.saved + saved.failed, 60, "{crash}");
            assert!(saved.failed < 20 && !names_in(&out).iter().any(|n| n.ends_with(" 2")), "{crash}");
            if over { break }
            crash += 1;
        }
        assert!(crash > 7, "{crash}");
    }
}

#[test]
fn a_closed_journal_that_holds_something_is_not_empty() {
    let (app, c) = ready(&[]);
    app.create_in(&c, "root", "a", Some(b"a")).unwrap();
    let close = || db::open(&app.folder().join("journal.sqlite"), false).unwrap().pragma_update(None, "user_version", CLOSED).unwrap();
    close();
    assert_eq!(app.waiting(), 1);
    nothing_can_be_erased(&app, app.dir.path());
    let p = app.start();
    app.settled();
    assert_eq!(pool_tree(&p), files(&[("a", b"a")]));
    app.stop();
    // Contents that were never added are in nobody's way.
    fs::write(app.folder().join("changes").join("0".repeat(32)), b"x").unwrap();
    close();
    app.engine.set_files_enabled("test".into(), false).unwrap();
}

#[test]
fn a_journal_that_can_be_read_after_all_is_taken_back() {
    for way in 0..4 {
        let (app, c) = ready(&[("a", b"a")]);
        let a = c.item(shown(&c)["a"].0.clone()).unwrap();
        app.write(&c, &a, b"edit");
        app.create_in(&c, "root", "b", Some(b"b")).unwrap();
        let path = app.folder().join("journal.sqlite");
        damage_journal(&app, 99..99);
        let good = fs::read(&path).unwrap();
        damage_journal(&app, 0..99);
        assert_eq!(app.waiting(), 2);
        let aside = app.folder().join("damaged-1.sqlite");
        // Something later must not come before what waits in it.
        if way == 1 { app.create_in(&c, "root", "later", Some(b"later")).unwrap(); }
        // A version that this one does not know.
        let mut good = good;
        if way == 2 { good[63] = 9 }
        fs::write(&aside, good).unwrap();
        if way == 3 { CRASH.set(Some(0)) }
        app.engine.call_renew();
        CRASH.set(None);
        assert_eq!(aside.exists(), way != 0, "way {way}");
        let p = app.start();
        let mut want = files(&[("a", b"edit"), ("b", b"b")]);
        match way {
            1 => want = files(&[("a", b"a"), ("later", b"later")]),
            2 => want = files(&[("a", b"a")]),
            _ => {}
        }
        if want.contains_key("b") { app.settled() } else { until(|| app.waiting() == 2) }
        assert_eq!(pool_tree(&p), want, "way {way}");
        assert_eq!(aside.exists(), way == 1 || way == 2);
        app.stop();
    }
}

#[test]
fn a_kill_while_a_journal_is_made_is_not_damage() {
    let (app, c) = ready(&[]);
    app.create_in(&c, "root", "a", Some(b"a")).unwrap();
    for end in ["", "-wal", "-shm"] { remove(&with(&app.folder().join("journal.sqlite"), end)).unwrap() }
    CRASH.set(Some(0));
    app.engine.call_renew();
    CRASH.set(None);
    app.start();
    until(|| c.about().is_ok_and(|a| a.can_edit));
    assert_eq!(app.engine.files_waiting("test".into()).unwrap(), FilesWaiting::default());
    app.stop();
    // One that was cut to nothing is.
    app.create_in(&c, "root", "b", Some(b"b")).unwrap();
    damage_journal(&app, 99..99);
    fs::write(app.folder().join("journal.sqlite"), b"").unwrap();
    assert_eq!(app.engine.files_waiting("test".into()).unwrap().problem, Some(EngineError::ChangeDamaged));
}

#[test]
fn forgetting_a_pool_says_what_could_not_be_saved() {
    for way in 0..3 {
        let (app, c) = ready(&[]);
        for name in ["1", "2", "3"] { app.create_in(&c, "root", name, Some(name.as_bytes())).unwrap(); }
        let keys: Vec<_> = app.memory.all().into_keys().collect();
        for id in keys.iter().filter(|id| way == 2 || !id.starts_with("files-") && !id.starts_with("journal-")) { app.memory.delete(id.clone()).unwrap(); }
        if way == 1 {
            db::open(&app.folder().join("journal.sqlite"), false).unwrap()
                .execute("UPDATE ops SET sealed=x'00' WHERE seq=(SELECT min(seq) FROM ops)", []).unwrap();
        }
        assert_eq!(app.engine.files_take_edits("test".into()).unwrap(), way < 2);
        app.engine.check_forget("test".into()).unwrap();
        assert_eq!(app.engine.pools().unwrap().len(), 1);
        let done = app.engine.forget("test".into(), text(app.dir.path())).unwrap();
        assert_eq!((done.lost, done.folder.is_some()), [(0, true), (1, true), (3, false)][way], "way {way}");
    }
}

#[test]
fn numbers() {
    assert_eq!(numbered("a.txt", 1), "a.txt");
    assert_eq!(numbered("a.tar.gz", 2), "a.tar 2.gz");
    assert_eq!(numbered("folder", 3), "folder 3");
    let long = "é".repeat(127) + "x";
    assert!(numbered(&long, 12).len() <= 255);
}

#[test]
fn large_file_edited_through_journal_and_restored() {
    let original = noise((9 << 20) + 123);
    let edited = patch_middle(&original, b"edited in the middle");
    let (app, c) = ready(&[("big.bin", &original)]);
    let before = c.item(shown(&c)["big.bin"].0.clone()).unwrap();
    assert_eq!(before.size, original.len() as u64);

    let after = app.write(&c, &before, &edited);
    assert_eq!((&after.id, after.size, after.only_here), (&before.id, edited.len() as u64, true));
    assert_ne!(after.content, before.content);
    assert_eq!(c.item(before.id.clone()).unwrap(), after);
    let waiting = app.dir.path().join("waiting");
    assert!(c.waiting_contents(after.id.clone(), text(&waiting)).unwrap());
    assert!(fs::read(&waiting).unwrap() == edited);
    let _ = fs::remove_file(&waiting);

    let p = app.start();
    app.settled();
    let body = app.body(&p, "big.bin");
    assert!(body.is_chunked() && body.len() == edited.len() as u64 && body.blob_size() < edited.len() as u64);
    assert_eq!(p.stat("big.bin".into()).unwrap().size, edited.len() as u64);
    assert!(app.export(&p, "big.bin") == edited);
    let settled = c.item(before.id.clone()).unwrap();
    assert_eq!((settled.size, &settled.content), (edited.len() as u64, &after.content));

    let hist = p.history("big.bin".into(), 0, 10).unwrap();
    assert_eq!(hist.len(), 2);
    assert!(hist[0].current && hist[0].size == edited.len() as u64);
    assert!(!hist[1].current && hist[1].size == original.len() as u64);
    assert_eq!(p.restore("big.bin".into(), Some(hist[1].version.clone())).unwrap(), 1);
    assert_eq!(p.stat("big.bin".into()).unwrap().size, original.len() as u64);
    assert!(app.export(&p, "big.bin") == original);
    until(|| c.item(before.id.clone()).unwrap().content == before.content);
    app.stop();
    let restored = c.item(before.id).unwrap();
    assert_eq!((restored.size, restored.content), (original.len() as u64, before.content));
}

#[test]
fn large_file_conflict_keeps_both_versions() {
    let original = noise((9 << 20) + 123);
    let from_files = patch_middle(&original, b"from files app!");
    let from_pool = patch_middle(&original, b"changed in the pool!!");
    let (app, c) = ready(&[("big.bin", &original)]);
    let item = c.item(shown(&c)["big.bin"].0.clone()).unwrap();
    app.write(&c, &item, &from_files);

    // Meanwhile in the pool, before the journal change is applied.
    let start = |on: bool| { let f = app.folder().join("on"); if on { fs::write(f, b"").unwrap() } else { fs::remove_file(f).unwrap() } };
    start(false);
    let p = app.start();
    app.put(&p, "big.bin", &from_pool);
    app.stop();
    start(true);

    let p = app.start();
    app.settled();
    assert_eq!(p.status().unwrap().conflicts, 1);
    let entries = p.list("".into(), None, 100).unwrap();
    assert_eq!(entries.len(), 2);
    assert!(entries.iter().any(|e| e.path == "big.bin"));
    assert!(entries.iter().any(|e| e.path.starts_with("big (conflict ") && e.path.ends_with(").bin")));
    let mut got: Vec<Vec<u8>> = entries.iter().map(|e| {
        let body = app.body(&p, &e.path);
        assert!(body.is_chunked());
        let bytes = app.export(&p, &e.path);
        assert_eq!(e.size, bytes.len() as u64);
        bytes
    }).collect();
    got.sort_by_key(Vec::len);
    assert!(got[0] == from_files && got[1] == from_pool);
    let catalog_items = shown(&c);
    assert_eq!(catalog_items.len(), 2);
    for e in &entries {
        assert_eq!(c.item(catalog_items[&e.path].0.clone()).unwrap().size, e.size);
    }
    app.stop();
}

#[test]
fn large_file_created_and_size_crossings_through_journal() {
    let base = noise((9 << 20) + 123);
    let created_data = patch_middle(&base, b"created through journal");
    let grown_data = patch_middle(&base, b"replaced small with large");
    let small_initial = b"tiny";
    let small_final = b"shrunk down";

    let (app, c) = ready(&[("shrink.bin", &base), ("grow.bin", small_initial)]);
    let at = |path: &str| c.item(shown(&c)[path].0.clone()).unwrap();
    let (before_shrink, before_grow) = (at("shrink.bin"), at("grow.bin"));
    assert_eq!((before_shrink.size, before_grow.size), (base.len() as u64, small_initial.len() as u64));

    let created = app.create_in(&c, "root", "created.bin", Some(&created_data)).unwrap();
    let shrunk = app.write(&c, &before_shrink, small_final);
    let grown = app.write(&c, &before_grow, &grown_data);
    assert_eq!((created.size, created.only_here), (created_data.len() as u64, true));
    assert_eq!((&shrunk.id, shrunk.size), (&before_shrink.id, small_final.len() as u64));
    assert_eq!((&grown.id, grown.size), (&before_grow.id, grown_data.len() as u64));

    let p = app.start();
    app.settled();
    assert!(app.body(&p, "created.bin").is_chunked());
    assert!(!app.body(&p, "shrink.bin").is_chunked());
    assert!(app.body(&p, "grow.bin").is_chunked());
    for (name, id, content, want) in [
        ("created.bin", &created.id, &created.content, &created_data[..]),
        ("shrink.bin", &before_shrink.id, &shrunk.content, &small_final[..]),
        ("grow.bin", &before_grow.id, &grown.content, &grown_data[..]),
    ] {
        assert_eq!(p.stat(name.into()).unwrap().size, want.len() as u64, "{name}");
        assert!(app.export(&p, name) == want, "{name}");
        let item = c.item(id.clone()).unwrap();
        assert_eq!((item.size, &item.content), (want.len() as u64, content), "{name}");
    }
    let shrink_hist = p.history("shrink.bin".into(), 0, 10).unwrap();
    assert_eq!(shrink_hist.len(), 2);
    assert_eq!((shrink_hist[0].size, shrink_hist[1].size), (small_final.len() as u64, base.len() as u64));
    let grow_hist = p.history("grow.bin".into(), 0, 10).unwrap();
    assert_eq!(grow_hist.len(), 2);
    assert_eq!((grow_hist[0].size, grow_hist[1].size), (grown_data.len() as u64, small_initial.len() as u64));
    app.stop();
}
