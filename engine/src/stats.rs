use crate::{
    config::Line,
    logs::{Event, Log, slot},
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    cell::Cell,
    fs::OpenOptions,
    io::{Read, Seek, SeekFrom},
    os::unix::fs::OpenOptionsExt,
    path::Path,
    time::Duration,
};
use tokio::sync::Notify;

#[derive(Default, Serialize, Deserialize)]
struct Ratio {
    hits: Cell<u64>,
    total: Cell<u64>,
}

impl Ratio {
    fn count(&self, hit: bool) {
        self.total.set(self.total.get().saturating_add(1));
        if hit {
            self.hits.set(self.hits.get().saturating_add(1));
        }
    }

    fn report(&self) -> Value {
        let (hits, total) = (self.hits.get(), self.total.get());
        let percent = (total != 0).then(|| (10000.0 * hits as f64 / total as f64).round() / 100.0);
        json!({"hits": hits, "total": total, "percent": percent})
    }
}

#[derive(Default, Serialize, Deserialize)]
pub struct Counters {
    dns_cache: Ratio,
    doh_reuse: Ratio,
    http_reuse: Ratio,
}

impl Counters {
    fn report(&self) -> Value {
        json!({
            "dns_cache": self.dns_cache.report(),
            "doh_reuse": self.doh_reuse.report(),
            "http_reuse": self.http_reuse.report()
        })
    }
}

#[derive(Default)]
pub struct Traffic {
    domestic: Counters,
    foreign: Counters,
    dirty: Cell<bool>,
    wake: Notify,
}

#[derive(Clone, Copy)]
pub struct Meter<'a>(&'a Traffic, &'a Counters);

impl Meter<'_> {
    pub fn dns(self, hit: bool) {
        self.record(&self.1.dns_cache, hit);
    }

    pub fn http(self, reused: bool) {
        self.record(&self.1.http_reuse, reused);
    }

    pub fn doh(self, reused: bool) {
        self.record(&self.1.doh_reuse, reused);
    }

    fn record(self, ratio: &Ratio, hit: bool) {
        ratio.count(hit);
        if !self.0.dirty.replace(true) {
            self.0.wake.notify_one();
        }
    }
}

impl Traffic {
    #[cfg(test)]
    pub fn snapshot(&self, line: Line) -> Value {
        self.meter(line).1.report()
    }

    pub fn meter(&self, line: Line) -> Meter<'_> {
        Meter(
            self,
            match line {
                Line::Domestic => &self.domestic,
                Line::Foreign => &self.foreign,
            },
        )
    }

    pub fn flush(&self, log: &Log) {
        if self.dirty.replace(false) {
            log.emit(Event::Traffic {
                pid: std::process::id(),
                domestic: &self.domestic,
                foreign: &self.foreign,
            });
        }
    }

    pub async fn publish(&self, log: &Log, delay: Duration) {
        loop {
            self.wake.notified().await;
            tokio::time::sleep(delay).await;
            self.flush(log);
        }
    }
}

#[derive(Deserialize)]
struct Snapshot {
    time: String,
    pid: u32,
    domestic: Counters,
    foreign: Counters,
}

pub fn report(path: &Path) -> Result<Value> {
    let mut buf = Vec::new();
    'logs: for index in 0..=3 {
        let mut file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(slot(path, index))
        {
            Err(e) if index > 0 && e.kind() == std::io::ErrorKind::NotFound => break,
            result => result.context("open proxy log")?,
        };
        let meta = file.metadata()?;
        ensure!(meta.is_file(), "expected regular proxy log");
        let start = meta.len().saturating_sub(2 << 20);
        file.seek(SeekFrom::Start(start))?;
        buf.clear();
        file.take(meta.len() - start).read_to_end(&mut buf)?;
        for row in buf.rsplit(|b| *b == b'\n') {
            let Ok(row) = std::str::from_utf8(row) else {
                continue;
            };
            if !row.contains(r#""traffic""#)
                && !row.contains(r#""started""#)
                && !row.contains(r#""startup_failed""#)
            {
                continue;
            }
            let Ok(record) = serde_json::from_str::<Value>(row) else {
                continue;
            };
            match record["event"].as_str() {
                Some("started" | "startup_failed") => break 'logs,
                Some("traffic") => {
                    let sample: Snapshot = serde_json::from_value(record)?;
                    return Ok(json!({
                        "as_of": sample.time, "pid": sample.pid, "scope": "since_process_start",
                        "domestic": sample.domestic.report(), "foreign": sample.foreign.report()
                    }));
                }
                _ => {}
            }
        }
        if start != 0 || buf.is_empty() {
            break;
        }
    }
    Ok(json!({"as_of":null, "reason":"no traffic snapshot for this run"}))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[tokio::test]
    async fn active_traffic_is_batched_and_idle_time_adds_no_records() -> Result<()> {
        let root = tempfile::tempdir()?;
        let path = root.path().join("service.log");
        let log = Log::new(Some(path.clone()), 2048, 1)?;
        let traffic = &log.traffic;
        let local = traffic.meter(Line::Domestic);
        let remote = traffic.meter(Line::Foreign);
        for hit in [false, true, true] {
            local.dns(hit);
        }
        remote.doh(false);
        remote.doh(true);
        assert_eq!(log.groups(), 0);
        let publish = traffic.publish(&log, Duration::from_millis(2));
        tokio::pin!(publish);
        tokio::select! {
            _ = &mut publish => unreachable!(),
            _ = tokio::time::sleep(Duration::from_millis(25)) => {}
        }
        assert_eq!(log.groups(), 1);
        traffic.flush(&log);
        assert_eq!(log.groups(), 1);
        let sample = report(&path)?;
        assert_eq!(sample["domestic"]["dns_cache"]["percent"], 66.67);
        assert_eq!(sample["foreign"]["doh_reuse"]["percent"], 50.0);
        assert_eq!(sample["foreign"]["dns_cache"]["total"], 0);
        assert_eq!(sample["domestic"]["doh_reuse"]["total"], 0);
        local.dns(true);
        traffic.flush(&log);
        assert_eq!(report(&path)?["domestic"]["dns_cache"]["percent"], 75.0);
        assert_eq!(fs::read_to_string(path)?.lines().count(), 2);
        Ok(())
    }

    #[test]
    fn rotation_preserves_totals_but_a_new_run_invalidates_previous_samples() -> Result<()> {
        let root = tempfile::tempdir()?;
        let path = root.path().join("service.log");
        let log = Log::new(Some(path.clone()), 1024, 1)?;
        log.traffic.meter(Line::Domestic).http(true);
        log.traffic.flush(&log);
        drop(log);
        fs::rename(&path, slot(&path, 1))?;
        fs::write(&path, b"{\"event\":\"incoming\"}\n{\"event\":\"traffic\"")?;
        assert_eq!(report(&path)?["domestic"]["http_reuse"]["hits"], 1);
        for event in ["started", "startup_failed"] {
            fs::write(&path, serde_json::to_vec(&json!({"event":event}))?)?;
            assert!(report(&path)?["as_of"].is_null());
        }
        fs::remove_file(&path)?;
        std::os::unix::fs::symlink(slot(&path, 1), &path)?;
        assert!(report(&path).is_err());
        Ok(())
    }
}
