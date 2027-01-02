// SPDX-License-Identifier: MPL-2.0
//! A pool with one device and no network, and changes that arrive from another member.
use super::*;
use crate::index::{Head, Vv};

pub(crate) struct Solo {
    pub home: PathBuf,
    pub core: Arc<Core>,
    _stop: watch::Sender<bool>,
}

impl Solo {
    pub async fn new(name: &str) -> Self {
        let home = std::env::temp_dir().join(format!("puddle-{name}-{:016x}", rand::random::<u64>()));
        crate::create_pool(&home, None, "test", Some("mac".into()), None).unwrap();
        Self::open(home).await.unwrap()
    }

    pub async fn open(home: PathBuf) -> Result<Self> {
        let set = Settings::new(home.clone(), crate::layout::work(&home)?, RelayMode::Disabled, Discovery::default(), Default::default());
        let (stop, mut stopped) = watch::channel(false);
        let core = start(Config::load_with(&home, None)?, set, &mut stopped).await?.context("stopped")?;
        Ok(Self { home, core, _stop: stop })
    }

    /// Stops the device but leaves its files.
    pub async fn stop(self) -> PathBuf {
        self.core.stop(Instant::now() + Duration::from_secs(5)).await;
        self.home
    }

    pub async fn restart(self) -> Result<Self> {
        Self::open(self.stop().await).await
    }

    pub async fn end(self) {
        std::fs::remove_dir_all(self.stop().await).ok();
    }

    /// Adds a file and waits until it is shared.
    pub async fn share(&self, name: &str, data: &[u8]) -> FileBody {
        std::fs::write(crate::layout::work(&self.home).unwrap().join(name), data).unwrap();
        self.core.import_now().await;
        self.published().await;
        self.file(name)
    }

    /// The contents of the first current version.
    pub fn file(&self, path: &str) -> FileBody {
        match &self.core.state.read().unwrap().index.records[path].heads[0].body {
            Body::File(f) => f.clone(),
            other => panic!("{path:?} is {other:?}"),
        }
    }

    pub fn vv(&self, path: &str) -> Vv {
        self.core.state.read().unwrap().index.records[path].heads[0].vv.clone()
    }

    /// Waits until this device has worked out everything that followed from the last change.
    pub async fn quiet(&self) {
        let count = || self.core.refreshes.load(Ordering::Relaxed);
        let (mut last, mut since, end) = (count(), Instant::now(), Instant::now() + Duration::from_secs(60));
        while since.elapsed() < Duration::from_secs(4) {
            assert!(Instant::now() < end, "it never ends");
            tokio::time::sleep(Duration::from_millis(50)).await;
            if count() != last { (last, since) = (count(), Instant::now()) }
        }
    }

    pub async fn published(&self) {
        assert!(self.core.saved().await, "not published");
    }

    /// As `load` does with a bucket from a peer, after decrypting it.
    pub fn receive(&self, path: &str, rec: Record) {
        let i = Index { records: BTreeMap::from([(path.to_string(), rec)]), slot: None };
        let bytes = i.encode(1).remove(0).unwrap();
        let from = i.records[path].heads[0].author;
        self.core.merge_index(from, Hash::new(&bytes), Index::decode(&bytes).unwrap());
    }

    /// A change by another member that covers the current version, without a history.
    pub fn cover(&self, path: &str, author: EndpointId, body: Body) {
        let (vv, now) = (self.vv(path).iter().map(|(k, v)| (*k, v + 1)).collect(), now_ms());
        self.receive(path, Record { heads: vec![Head { vv, mtime: now, time: now, author, body }], past: vec![] });
    }
}

pub(crate) fn stranger() -> EndpointId {
    SecretKey::generate().public()
}
