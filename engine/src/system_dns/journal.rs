use super::*;
use std::{
    fmt::Write as _,
    fs::OpenOptions,
    io::{self, Write as _},
    net::SocketAddr,
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::Path,
    process,
    sync::Arc,
};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio::sync::Mutex;

pub(super) const LIMIT: u64 = 64 << 20;
pub(super) struct Journal {
    path: PathBuf,
    sequence: u64,
    dropped: u64,
    failures: u64,
}

fn open(path: &Path) -> Result<File> {
    let file = OpenOptions::new()
        .append(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    ensure!(
        meta.is_file()
            && meta.nlink() == 1
            && meta.uid() == unsafe { libc::geteuid() }
            && meta.mode() & 0o007 == 0,
        "unsafe DNS query log"
    );
    Ok(file)
}

impl Journal {
    pub fn new(path: &Path) -> Result<Self> {
        open(path)?;
        Ok(Self {
            path: path.into(),
            sequence: 0,
            dropped: 0,
            failures: 0,
        })
    }

    fn append(&mut self, batch: &str) -> Result<()> {
        let mut file = open(&self.path)?;
        // The DNS observer holds the same lock during EOF verification
        // and reclamation. Recheck length only once we own the lock.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0 {
            return Err(io::Error::last_os_error().into());
        }
        if file.metadata()?.len().saturating_add(batch.len() as u64) > LIMIT {
            self.dropped = self.dropped.saturating_add(1);
            return Ok(());
        }
        file.write_all(batch.as_bytes())?;
        self.failures = 0;
        self.dropped = 0;
        Ok(())
    }

    fn format(
        &mut self,
        q: &Message,
        a: &Answer,
        client: SocketAddr,
        elapsed: Duration,
        cause: Option<&str>,
    ) -> Result<String> {
        let now = OffsetDateTime::now_utc().format(&Rfc3339)?;
        let pid = process::id();
        self.sequence += 1;
        let prefix = format!("network-dns[{pid}]: {} {client} ", self.sequence);
        let mut batch = String::with_capacity(256);
        if self.failures > 0 {
            writeln!(
                batch,
                "\n{now} network-dns[{pid}]: log_gap reason=write_error dropped_batches={}",
                self.failures
            )?;
        }
        if self.dropped > 0 {
            writeln!(
                batch,
                "{now} network-dns[{pid}]: log_gap reason=capacity dropped_batches={}",
                self.dropped
            )?;
        }
        let query = &q.queries()[0];
        let ascii = query.name().to_ascii();
        let name = ascii.strip_suffix('.').unwrap_or(&ascii);
        let ms = elapsed.as_millis();
        writeln!(
            batch,
            "{now} {prefix}query[TYPE{}] {name} from {client} rcode={} elapsed_ms={ms} cached={}",
            u16::from(query.query_type()),
            u16::from(a.packet.code),
            a.cached
        )?;
        let kind = if a.cached { "cached" } else { "reply" };
        for ip in &a.packet.ips {
            writeln!(batch, "{prefix}{kind} {name} is {ip}")?;
        }
        if let Some(reason) = cause {
            let reason = reason.chars().take(512).collect::<String>();
            writeln!(batch, "{prefix}failure {reason:?}")?;
        }
        if ms >= 1000 {
            writeln!(batch, "{prefix}elapsed {ms}ms")?;
        }
        Ok(batch)
    }

    pub async fn record(
        log: &Arc<Mutex<Self>>,
        q: &Message,
        a: &Answer,
        client: SocketAddr,
        elapsed: Duration,
        cause: Option<&str>,
    ) -> Result<()> {
        // A slow reclaim must not block socket I/O on the single-thread runtime.
        // Only one blocking writer is submitted, even under a burst of queries.
        let mut guard = log.clone().lock_owned().await;
        let batch = guard.format(q, a, client, elapsed, cause)?;
        tokio::task::spawn_blocking(move || {
            if let Err(error) = guard.append(&batch) {
                if guard.failures == 0 {
                    eprintln!("DNS query log write failed: {error}");
                }
                guard.failures = guard.failures.saturating_add(1);
            }
        })
        .await?;
        Ok(())
    }
}
