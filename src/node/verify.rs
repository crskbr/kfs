// SPDX-License-Identifier: MPL-2.0
//! Audit only the local file store. Going through the swarm could fetch missing
//! data, hide damage, and change what this device advertises.
use super::*;
use iroh_blobs::api::{Error as BlobError, blobs::BlobStatus, proto::ExportRangesItem};
use std::io::ErrorKind;
use serde_json::{Value, json};

#[derive(Default, Serialize)]
struct Report {
    verified: usize,
    missing: usize,
    corrupt: usize,
    unreadable: usize,
    uncached: usize,
    partial: usize,
    evicted: usize,
    wanted_known: bool,
    issues: Vec<Value>,
}

impl Report {
    fn inventory(st: &State) -> (Self, Vec<Hash>) {
        // A rename or restore can make us the author without downloading the file.
        // Only a complete local inventory entry promises a readable copy.
        let mut report = Self {
            wanted_known: st.wanted_known,
            uncached: st.wanted.keys().filter(|h| !st.blobs.contains_key(*h)).count(),
            ..Self::default()
        };
        let mut copies = Vec::new();
        for (&hash, item) in &st.blobs {
            if item.complete {
                copies.push(hash);
            } else {
                report.partial += 1;
            }
        }
        (report, copies)
    }

    fn record(&mut self, hash: Hash, result: Result<Check>) {
        let status = match result {
            Ok(Check::Verified) => {
                self.verified += 1;
                return;
            }
            Ok(Check::Missing) => {
                self.missing += 1;
                "missing"
            }
            Ok(Check::Corrupt) => {
                self.corrupt += 1;
                "corrupt"
            }
            Err(_) => {
                self.unreadable += 1;
                "unreadable"
            }
        };
        self.issues.push(json!({ "hash": hash.to_hex().to_string(), "status": status }));
    }

    fn finish(self) -> Value {
        let mut value = serde_json::to_value(&self).expect("serializes");
        value["ok"] = self.issues.is_empty().into();
        value
    }
}

impl Core {
    pub(super) async fn verify(&self) -> Value {
        let (mut report, mut copies) = Report::inventory(&self.state.read().unwrap());
        copies.sort_unstable();
        for hash in copies {
            let result = check(&self.store, hash).await;
            // Let normal eviction proceed during a long scan.
            if !self.state.read().unwrap().blobs.get(&hash).is_some_and(|b| b.complete) {
                report.evicted += 1;
                continue;
            }
            report.record(hash, result);
        }
        report.finish()
    }
}

#[derive(Debug, PartialEq)]
enum Check {
    Verified,
    Missing,
    Corrupt,
}

async fn check(store: &Store, hash: Hash) -> Result<Check> {
    let BlobStatus::Complete { .. } = store.blobs().status(hash).await? else {
        return Ok(Check::Missing);
    };
    let stream = store.blobs().export_ranges(hash, 0..).stream();
    tokio::pin!(stream);
    let mut digest = blake3::Hasher::new();
    while let Some(item) = stream.next().await {
        match item {
            ExportRangesItem::Size(_) => {}
            ExportRangesItem::Data(leaf) => { digest.update(&leaf.data); }
            ExportRangesItem::Error(BlobError::Io(e)) => return match e.kind() {
                ErrorKind::NotFound => Ok(Check::Missing),
                ErrorKind::UnexpectedEof => Ok(Check::Corrupt),
                _ => Err(e.into()),
            },
        }
    }
    Ok(if digest.finalize().as_bytes() == hash.as_bytes() { Check::Verified } else { Check::Corrupt })
}

#[cfg(test)]
mod tests {
    use super::*;
    use iroh_blobs::store::mem::MemStore;

    #[tokio::test]
    async fn only_promised_copies_can_be_missing() -> Result<()> {
        let store: Store = MemStore::new().into();
        let good = store.blobs().add_bytes(b"sealed".to_vec()).with_named_tag("file").await?.hash;
        let missing = Hash::new("missing");
        let remote = Hash::new("remote");
        let partial = Hash::new("partial");
        let mut st = State::default();
        st.wanted.extend([(remote, 6), (partial, 7), (missing, 7)]);
        st.mine.insert(remote); // Restored here without fetching.
        for hash in [good, missing, partial] {
            st.blobs.insert(hash, storage::Item { bytes: 6, complete: hash != partial, used: Instant::now() });
        }
        let (mut report, copies) = Report::inventory(&st);
        for hash in copies {
            report.record(hash, check(&store, hash).await);
        }
        let value = report.finish();
        assert_eq!(value["verified"], 1);
        assert_eq!(value["uncached"], 1);
        assert_eq!(value["partial"], 1);
        assert_eq!(value["missing"], 1);
        assert_eq!(value["ok"], false);
        assert_eq!(value["issues"], json!([{ "hash": missing.to_hex().to_string(), "status": "missing" }]));
        Ok(())
    }

    #[test]
    fn read_errors_are_failures_without_exposing_local_paths() {
        let mut report = Report::default();
        report.record(Hash::new("bad"), Err(anyhow::anyhow!("private path")));
        let value = report.finish();
        assert_eq!(value["ok"], false);
        assert_eq!(value["unreadable"], 1);
        assert!(!value.to_string().contains("private path"));
    }
}
