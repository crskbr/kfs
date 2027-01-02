// SPDX-License-Identifier: MPL-2.0
//! Runs random pools on the index alone. Several devices save, delete, rename, restore and take
//! snapshots, out of contact, with wrong clocks, lost listings and restored backups. Nothing that
//! was written may disappear before it expires, and in the end all have to agree.
//! `PUDDLE_MODEL_SEEDS` chooses the runs: a number of them, or a range such as `41..42`.
use super::*;
use iroh::SecretKey;
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};

const PATHS: [&str; 5] = ["a", "b.txt", "d", "d/a", "d/b.txt"];
const MINUTE: u64 = 60_000;
/// How far a clock may be off.
const SKEW: u64 = 10 * MINUTE;
const KEEP: Keep = Keep::Days(90);

struct Device {
    index: Index,
    id: EndpointId,
    clock: u64,
    /// A file being edited: the path, and the version it started from.
    open: Option<(String, Option<Key>)>,
    /// The version of a file that was only shared because writing it takes long.
    interim: Option<(String, Key)>,
    backup: Index,
    /// An older puddle: it lists 30 old versions, and counts as puddle did up to 0.4.1.
    old: bool,
}

struct World {
    rng: StdRng,
    now: u64,
    devices: Vec<Device>,
    /// What users wrote, except what may be gone: it expired, only stood in for a file that was
    /// being written, or was on a lost disk only.
    wrote: BTreeMap<Key, String>,
    /// When each old version was replaced.
    replaced: BTreeMap<(String, Past), u64>,
    slots: u64,
    count: u64,
}

fn file(text: &str) -> FileBody {
    let plain = *blake3::hash(text.as_bytes()).as_bytes();
    FileBody::new(Hash::new(text), text.len() as u64, [7; 32], plain, false)
}

fn tree(index: &Index) -> Tree {
    Tree::build(&index.records, &HashSet::new(), &Tree::empty(), 1)
}

/// The record behind a path and the version shown there, as `Core::shown` finds them.
fn shown(index: &Index, path: &str) -> (String, Option<Key>) {
    let tree = tree(index);
    if let Some((record, plain)) = tree.conflicts.get(path) {
        return (record.clone(), Some(*plain));
    }
    let plain = tree.find(path).and_then(|n| match &n.kind {
        Kind::File(f) => Some(f.plain),
        Kind::Dir(_) => None,
    });
    (path.to_string(), plain)
}

fn names(index: &Index, plain: &Key) -> bool {
    index.records.values().any(|r| {
        r.heads.iter().any(|h| matches!(&h.body, Body::File(f) if f.plain == *plain)) || r.past.iter().any(|p| p.body.plain == *plain)
    })
}

/// `write_over` up to 0.4.1. It claims to have seen versions that it leaves alone, and a later
/// change there can lose one. A change by a newer puddle on top of that must not.
fn write_over_before(index: &mut Index, path: &str, over: Option<Key>, me: EndpointId, body: Body, now: u64) {
    let rec = index.records.entry(path.to_string()).or_default();
    let (gone, stay): (Vec<Head>, Vec<Head>) = rec.heads.iter().cloned().partition(|h| match &h.body {
        Body::File(f) => over == Some(f.plain),
        _ => true,
    });
    if gone.is_empty() && body == Body::Deleted {
        return;
    }
    let (now, mine) = (stamp(rec, now), index.slot.unwrap());
    let seen = rec.heads.iter().filter_map(|h| h.vv.get(&mine)).max().copied().unwrap_or(0);
    let mut vv = union(gone.iter().map(|h| &h.vv));
    let mut next = vv.clone();
    next.insert(mine, seen + 1);
    if stay.iter().any(|h| covers(&next, &h.vv)) {
        vv.insert(u64::from_le_bytes(blake3::hash(&now.to_le_bytes()).as_bytes()[..8].try_into().unwrap()), 1);
        next = vv;
    }
    rec.heads = stay;
    rec.past.extend(gone.into_iter().filter_map(|h| match h.body {
        Body::File(body) => Some(Past { body, mtime: h.mtime, author: h.author, replaced: now, by: me }),
        _ => None,
    }));
    rec.heads.push(Head { vv: next, mtime: now, time: now, author: me, body });
    canon(rec);
    rec.past.truncate(PAST_MAX);
}

impl World {
    fn new(seed: u64) -> Self {
        let mut rng = StdRng::seed_from_u64(seed);
        let old = [0, 0, 0, 0, 0, 0, 0, 1, 1, 2][rng.random_range(0..10)];
        let devices = (0..4u8).map(|n| {
            let index = Index { slot: Some(u64::from(n) + 1), ..Index::default() };
            let (id, clock) = (SecretKey::from_bytes(&[n + 1; 32]).public(), rng.random_range(0..2 * SKEW));
            Device { backup: index.clone(), index, id, clock, open: None, interim: None, old: n >= 4 - old }
        }).collect();
        Self { rng, now: 1_800_000_000_000, devices, wrote: BTreeMap::new(), replaced: BTreeMap::new(), slots: 100, count: 0 }
    }

    fn pick<T>(&mut self, from: Vec<T>) -> Option<T> {
        let n = from.len();
        (n > 0).then(|| from.into_iter().nth(self.rng.random_range(0..n)).unwrap())
    }

    /// Changes the index of device `n`, and notes when versions went into the history.
    fn edit<T>(&mut self, n: usize, f: impl FnOnce(&mut Index, EndpointId, u64) -> T) -> T {
        let d = &mut self.devices[n];
        let before = d.index.clone();
        let out = f(&mut d.index, d.id, self.now - SKEW + d.clock);
        for (path, rec) in &d.index.records {
            let had = before.records.get(path).map_or(&[][..], |r| &r.past);
            for p in rec.past.iter().filter(|p| !had.contains(p)) {
                self.replaced.insert((path.clone(), p.clone()), self.now);
            }
        }
        if d.old {
            self.forgive(n, &before);
        }
        out
    }

    /// What device `n` listed in `before` and not now may be gone. Another device may still have
    /// such a version as a current one, but drops it on hearing that it was replaced, and the
    /// history that should have it then is no longer anywhere.
    ///
    /// It is the same when it has the version as a current one again, and nobody else ever
    /// heard from it what was in the history.
    fn forgive(&mut self, n: usize, before: &Index) {
        let now = &self.devices[n].index;
        let past = |index: &Index, plain: &Key| index.records.values().any(|r| r.past.iter().any(|p| p.body.plain == *plain));
        let kept = |plain: &Key| names(now, plain) && (!past(before, plain) || self.devices.iter().any(|d| past(&d.index, plain)));
        self.wrote.retain(|plain, _| !names(before, plain) || kept(plain));
    }

    fn write_over(&mut self, n: usize, path: &str, over: Option<Key>, body: Body) {
        let old = self.devices[n].old;
        self.edit(n, |index, me, now| match old {
            true => write_over_before(index, path, over, me, body, now),
            false => { index.write_over(path, over, me, body, now, now); }
        });
    }

    /// Saves a file as `Core::import_one` does.
    fn save(&mut self, n: usize, path: &str, base: Option<Key>, stands_in: bool) -> Key {
        self.count += 1;
        let text = format!("text {}", self.count);
        let f = file(&text);
        let plain = f.plain;
        self.wrote.insert(plain, text);
        let (record, _) = shown(&self.devices[n].index, path);
        let interim = self.devices[n].interim.take_if(|(p, _)| p == path).map(|(_, plain)| plain);
        if record != path {
            self.write_over(n, &record, base, Body::Deleted);
            self.write_over(n, path, None, Body::File(f));
        } else if let Some(over) = base.filter(|_| base == interim && !self.devices[n].old) {
            self.edit(n, |index, me, now| index.write_over_interim(path, over, me, Body::File(f), now, now));
            // It has only stood in, so this is the one way to go without a trace.
            self.wrote.remove(&over);
        } else {
            self.write_over(n, path, base, Body::File(f));
        }
        if self.devices[n].old && !names(&self.devices[n].index, &plain) {
            // Two changes at the same time got the same name there, so the other one covers this.
            self.wrote.remove(&plain);
        }
        if stands_in && record == path {
            self.devices[n].interim = Some((path.to_string(), plain));
        }
        plain
    }

    /// Drops what is older than the pool keeps, and nothing else.
    fn expire(&mut self, path: &str, past: &mut Vec<Past>) {
        let now = self.now;
        past.retain(|p| {
            if p.kept(KEEP, now) { return true }
            let at = self.replaced[&(path.to_string(), p.clone())];
            assert!(now - at + SKEW > 90 * DAY_MS, "{path:?}: a version expired {} days after it was replaced", (now - at) / DAY_MS);
            self.wrote.remove(&p.body.plain);
            false
        });
    }

    /// Device `to` reads the listings of `from`. Each part fails to arrive with chance `lose`.
    fn sync(&mut self, from: usize, to: usize, lose: f64) {
        let buckets = self.pick(vec![16, 256]).unwrap();
        let sender = &self.devices[from];
        let (index, older) = (sender.index.encode(buckets), (!sender.old).then(|| sender.index.encode_older()).flatten());
        for part in index.into_iter().flatten() {
            // What every puddle since 0.1 accepts.
            let records = Index::decode(&part).expect("others can read what is sent");
            for (path, mut rec) in records {
                if self.rng.random_bool(lose) { continue }
                self.expire(&path, &mut rec.past);
                self.devices[to].index.merge(&path, &rec);
            }
        }
        let older = older.filter(|_| !self.devices[to].old);
        for part in older.into_iter().flatten().flatten() {
            for (path, mut past) in Index::decode_older(&part).expect("others can read what is sent") {
                if self.rng.random_bool(lose) { continue }
                self.expire(&path, &mut past);
                self.devices[to].index.merge_past(&path, past);
            }
        }
        if self.devices[to].old {
            let before = self.devices[to].index.clone();
            self.devices[to].index.records.values_mut().for_each(|r| r.past.truncate(PAST_MAX));
            self.forgive(to, &before);
        }
    }

    fn step(&mut self) {
        // Mostly minutes, and now and then weeks.
        self.now += if self.rng.random_bool(0.03) { self.rng.random_range(1..60) * DAY_MS } else { self.rng.random_range(0..10) * MINUTE };
        let n = self.rng.random_range(0..self.devices.len());
        let files: Vec<String> = tree(&self.devices[n].index).files_under("").into_iter().map(|f| f.0).collect();
        let any = self.pick(PATHS.map(String::from).into_iter().chain(files.clone()).collect()).unwrap();
        let index = self.devices[n].index.clone();
        match self.rng.random_range(0..100) {
            0..25 => {
                let base = shown(&index, &any).1;
                self.save(n, &any, base, false);
            }
            // Opens a file now and saves it after something else happened.
            25..32 => self.devices[n].open = Some((any.clone(), shown(&index, &any).1)),
            32..40 => if let Some((path, base)) = self.devices[n].open.take() {
                self.save(n, &path, base, false);
            },
            // A long history, and a file that is shared while it is written.
            40..46 => {
                let (times, stands_in) = (self.rng.random_range(2..40), self.rng.random_bool(0.5));
                let mut base = shown(&index, &any).1;
                for i in 0..times {
                    base = Some(self.save(n, &any, base, stands_in && i + 1 < times));
                }
            }
            46..56 => if let Some(path) = self.pick(files) {
                let (record, plain) = shown(&self.devices[n].index, &path);
                self.write_over(n, &record, plain, Body::Deleted);
            },
            56..62 => if let Some(from) = self.pick(files) {
                // As `Core::rename` does.
                let (source, target) = (shown(&index, &from), shown(&index, &any));
                let Some(f) = tree(&index).files_under(&from).first().map(|f| f.1.clone()).filter(|_| from != any) else { return };
                self.write_over(n, &source.0, source.1, Body::Deleted);
                self.write_over(n, &any, target.1.filter(|_| target.0 == any), Body::File(f));
            },
            62..68 => {
                let old = index.records.iter().filter(|(p, _)| path_ok(p))
                    .flat_map(|(path, r)| r.past.iter().map(|p| (path.clone(), p.clone()))).collect();
                let Some((path, p)) = self.pick(old).filter(|_| !self.devices[n].old) else { return };
                let (record, over) = shown(&self.devices[n].index, &path);
                self.edit(n, |index, me, now| index.restore(&path, over.filter(|_| record == path), me, p.body.clone(), p.mtime, now));
                let now = shown(&self.devices[n].index, &path);
                let folder = tree(&self.devices[n].index).find(&path).is_some_and(|n| matches!(n.kind, Kind::Dir(_)));
                assert!(folder || now == (path, Some(p.body.plain)), "a restored file has its own name");
            }
            68..71 => {
                let tag = format!("{TAG_PREFIX}{}", any.replace('/', "-"));
                let there = index.records.get(&tag).is_some_and(|r| r.heads.iter().any(|h| h.body != Body::Deleted));
                self.count += 1;
                let text = format!("snapshot {}", self.count);
                let body = if there { Body::Deleted } else { Body::File(file(&text)) };
                if !there { self.wrote.insert(file(&text).plain, text); }
                self.edit(n, |index, me, now| index.write(&tag, me, body, now, now));
            }
            71..73 => self.write_over(n, "d", None, Body::Dir),
            73..75 => self.devices[n].backup = index.clone(),
            75..76 => {
                let lost = std::mem::take(&mut self.devices[n].index);
                self.slots += 1;
                let d = &mut self.devices[n];
                d.index = Index { slot: Some(self.slots), ..d.backup.clone() };
                (d.open, d.interim) = (None, None);
                self.forgive(n, &lost);
            }
            76..78 => {
                let mut records = std::mem::take(&mut self.devices[n].index.records);
                records.iter_mut().for_each(|(path, r)| self.expire(path, &mut r.past));
                self.devices[n].index.records = records;
            }
            _ => {
                let from = self.rng.random_range(0..self.devices.len());
                let lose = self.pick(vec![0.0, 0.0, 0.2, 0.7]).unwrap();
                self.sync(from, n, lose);
            }
        }
    }

    fn run(mut self) {
        let mut seen: Vec<Record> = vec![];
        let steps = if self.rng.random_bool(0.3) { 120..400 } else { 10..120 };
        for _ in 0..self.rng.random_range(steps) {
            self.step();
            let n = self.rng.random_range(0..self.devices.len());
            seen.extend(self.devices[n].index.records.get("a").cloned());
        }
        for _ in 0..10 {
            let [a, b, c] = std::array::from_fn(|_| self.pick(seen.clone()).unwrap_or_default());
            laws(&a, &b, &c);
        }

        // Everybody hears everything.
        let old = self.devices.iter_mut().fold(false, |any, d| std::mem::take(&mut d.old) | any);
        for _ in 0..2 {
            for (from, to) in (0..16).map(|i| (i / 4, i % 4)) {
                self.sync(from, to, 0.0);
            }
        }
        let now = self.now;
        for d in &mut self.devices {
            d.index.prune(KEEP, now);
        }
        let all = &self.devices[0].index;
        let view = tree(all);
        for d in &self.devices {
            assert_eq!(d.index.records, all.records, "devices that exchanged everything differ");
            assert_eq!((d.index.encode(16), d.index.encode_older()), (all.encode(16), all.encode_older()));
            assert_eq!(tree(&d.index).conflicts, view.conflicts);
        }
        for (plain, text) in &self.wrote {
            assert!(names(all, plain), "{text:?} is neither shown nor in the history");
        }
        let visible: HashSet<Key> = view.files_under("").iter().map(|f| f.1.plain).collect();
        for (path, rec) in &all.records {
            let counters = rec.heads.iter().map(|h| h.vv.len()).max().unwrap();
            assert!(old || counters < 40, "{path:?} has {counters} counters");
            for h in rec.heads.iter().filter(|_| path_ok(path)) {
                assert!(!matches!(&h.body, Body::File(f) if !visible.contains(&f.plain)), "{path:?} has a version that is not shown");
            }
        }
    }
}

fn laws(a: &Record, b: &Record, c: &Record) {
    let join = |a: &Record, b: &Record| {
        let mut r = a.clone();
        absorb(&mut r, b.clone());
        r
    };
    let ab = join(a, b);
    assert_eq!(ab, join(b, a));
    assert_eq!(join(&ab, c), join(a, &join(b, c)));
    assert_eq!(join(&ab, b), ab);
    assert_eq!(join(&ab, &ab), ab);
}

/// Of the first 2000 runs, these also noticed when versions that others claimed to have seen were
/// counted wrongly or not at all. What `World` does for a seed changes with this file, so look for
/// others then.
const KNOWN: [u64; 2] = [537, 1019];

#[test]
fn random_pools_lose_nothing_and_agree() {
    let seeds = std::env::var("PUDDLE_MODEL_SEEDS").unwrap_or_else(|_| "120".into());
    let (from, to) = seeds.split_once("..").unwrap_or(("0", &seeds));
    let (from, to): (u64, u64) = (from.parse().unwrap(), to.parse().unwrap());
    let seeds: Vec<u64> = (from..to).chain(KNOWN.into_iter().filter(|n| from == 0 && *n >= to)).collect();
    let next = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(|| loop {
                let Some(&seed) = seeds.get(next.fetch_add(1, std::sync::atomic::Ordering::Relaxed)) else { return };
                if std::panic::catch_unwind(|| World::new(seed).run()).is_err() {
                    panic!("run it again with PUDDLE_MODEL_SEEDS={seed}..{}", seed + 1);
                }
            });
        }
    });
}
