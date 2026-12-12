use crate::config::{Kind, Line};
use anyhow::{Result, ensure};
use serde::Serialize;
use std::{
    cell::{Cell, RefCell},
    fs::{self, File, OpenOptions, Permissions},
    io::{self, Write},
    net::SocketAddr,
    os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

#[derive(Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum Event<'a> {
    StartupFailed {
        error: &'a str,
    },
    Started {
        version: &'static str,
        listener: SocketAddr,
    },
    AcceptRetry {
        errno: i32,
    },
    Incoming {
        id: u64,
        from: SocketAddr,
        protocol: &'static str,
    },
    Route {
        id: u64,
        target: &'a str,
        outbound: Line,
        interface: &'a str,
    },
    Connected {
        id: u64,
        source: SocketAddr,
        destination: SocketAddr,
        outbound: Line,
        reused: bool,
        #[serde(flatten)]
        timing: Option<Metrics>,
    },
    Rejected {
        id: u64,
        error: &'a str,
    },
    RuleUpdateFailed {
        kind: Kind,
        error: &'a str,
    },
    RuleUpdated {
        kind: Kind,
    },
    RuleUnchanged {
        kind: Kind,
    },
}

#[derive(Serialize)]
pub struct Metrics {
    pub tcp_connect_ms: f64,
    pub dial_total_ms: f64,
    pub dial_attempts: usize,
    pub node_selection: &'static str,
}

struct Private {
    path: PathBuf,
    limit: u64,
    backups: usize,
    file: File,
    newline: bool,
    size: u64,
}

fn slot(path: &Path, n: usize) -> PathBuf {
    if n == 0 {
        return path.to_owned();
    }
    let mut p = path.as_os_str().to_owned();
    p.push(format!(".{n}"));
    p.into()
}

fn empty_slot(path: &Path, backups: usize) -> Result<usize> {
    let mut first = backups;
    for i in 0..=backups {
        match fs::symlink_metadata(slot(path, i)) {
            Ok(m) => ensure!(m.is_file() && m.nlink() == 1, "unsafe log file"),
            Err(e) if e.kind() == io::ErrorKind::NotFound => first = first.min(i),
            Err(e) => return Err(e.into()),
        }
    }
    Ok(first)
}

impl Private {
    fn new(path: PathBuf, limit: u64, backups: usize) -> Result<Self> {
        ensure!(limit >= 1024 && backups <= 32, "invalid log retention");
        empty_slot(&path, backups)?;
        let file = OpenOptions::new()
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .create(true)
            .read(true)
            .append(true)
            .mode(0o600)
            .open(&path)?;
        let meta = file.metadata()?;
        ensure!(meta.is_file() && meta.nlink() == 1, "unsafe log");
        file.set_permissions(Permissions::from_mode(0o600))?;
        let size = meta.len();
        let newline = Self::unfinished(&file, size)?;
        Ok(Self {
            path,
            limit,
            backups,
            file,
            size,
            newline,
        })
    }
    fn unfinished(file: &File, size: u64) -> io::Result<bool> {
        let mut tail = [0u8];
        if size > 0 {
            file.read_exact_at(&mut tail, size - 1)?;
        }
        Ok(size > 0 && tail[0] != b'\n')
    }
    fn rotate(&mut self) -> Result<()> {
        let first = empty_slot(&self.path, self.backups)?;
        if self.backups == 0 && self.path.try_exists()? {
            fs::remove_file(&self.path)?;
        }
        for i in (1..=first).rev() {
            fs::rename(slot(&self.path, i - 1), slot(&self.path, i))?;
        }
        *self = Self::new(self.path.clone(), self.limit, self.backups)?;
        Ok(())
    }
    fn write(&mut self, data: &[u8]) -> Result<()> {
        if self.newline || self.size + data.len() as u64 > self.limit {
            return self.write_line(data);
        }

        // A short write can end inside a record. Resume at the exact byte
        // and give subsequent records the same chance as individual writes.
        let n = self.file.write(data).unwrap_or(0);
        self.size += n as u64;
        if n == data.len() {
            return Ok(());
        }
        self.resume(&data[n..])
    }
    #[cold]
    fn resume(&mut self, tail: &[u8]) -> Result<()> {
        // Try every remaining line but return the first failure.
        let mut result = Ok(());
        for line in tail.split_inclusive(|&b| b == b'\n') {
            result = result.and(self.write_line(line));
        }
        result
    }
    fn write_line(&mut self, mut data: &[u8]) -> Result<()> {
        if data.len() as u64 > self.limit {
            data = b"{\"event\":\"entry_truncated\"}\n";
        }
        if self.size + data.len() as u64 + u64::from(self.newline) > self.limit {
            self.rotate()?;
        }
        if self.newline {
            self.file.write_all(b"\n")?;
            self.size += 1;
            self.newline = false;
        }
        if let Err(err) = self.file.write_all(data) {
            self.newline = true;
            self.size = self.file.metadata()?.len();
            self.newline = Self::unfinished(&self.file, self.size)?;
            return Err(err.into());
        }
        self.size += data.len() as u64;
        Ok(())
    }
}

// Flush early during a burst, always at a complete record boundary.
const GROUP_LIMIT: usize = 8 * 1024;

pub struct Log {
    file: RefCell<Option<Private>>,
    buf: RefCell<Vec<u8>>,
    grouping: Cell<bool>,
    #[cfg(test)]
    writes: Cell<u64>,
}

impl Log {
    pub fn new(path: Option<PathBuf>, limit: u64, backups: usize) -> Result<Self> {
        let mut file = path
            .map(|path| Private::new(path, limit, backups))
            .transpose()?;
        if let Some(f) = &mut file
            && f.size > limit
        {
            f.rotate()?;
        }
        Ok(Self {
            file: RefCell::new(file),
            buf: RefCell::new(Vec::with_capacity(1024)),
            grouping: Cell::new(false),
            #[cfg(test)]
            writes: Cell::new(0),
        })
    }

    #[cfg(test)]
    pub(crate) fn groups(&self) -> u64 {
        self.writes.get()
    }

    pub fn group<T>(&self, run: impl FnOnce() -> T) -> T {
        struct Flush<'a>(&'a Log);
        impl Drop for Flush<'_> {
            fn drop(&mut self) {
                self.0.grouping.set(false);
                self.0.flush();
            }
        }
        if self.grouping.replace(true) {
            return run();
        }
        let _flush = Flush(self);
        run()
    }

    pub fn emit(&self, event: Event<'_>) {
        // Errors and lifecycle events flush earlier records too.
        let pending = self.grouping.get()
            && matches!(
                event,
                Event::Incoming { .. } | Event::Route { .. } | Event::Connected { .. }
            );
        self.append(event);
        if !pending {
            self.flush();
        }
    }

    fn flush(&self) {
        let mut buf = self.buf.borrow_mut();
        if !buf.is_empty() {
            let file = &mut *self.file.borrow_mut();
            self.write(file, &buf);
            buf.clear();
        }
    }

    fn write(&self, file: &mut Option<Private>, data: &[u8]) {
        #[cfg(test)]
        self.writes.set(self.writes.get() + 1);
        let result = match file {
            Some(f) => f.write(data),
            None => io::stdout().lock().write_all(data).map_err(Into::into),
        };
        if let Err(e) = result {
            eprintln!("cannot write proxy event: {e}");
        }
    }

    fn append(&self, event: Event<'_>) {
        let mut buf = self.buf.borrow_mut();
        let start = buf.len();
        if let Err(e) = Self::encode(&mut buf, event) {
            buf.truncate(start);
            eprintln!("cannot encode proxy event: {e}");
            return;
        }
        let file = &mut *self.file.borrow_mut();
        // Keep the original per-line size limit, including an unfinished
        // line found when the file was opened.
        if file
            .as_ref()
            .is_some_and(|f| f.newline || f.size + buf.len() as u64 > f.limit)
        {
            if start != 0 {
                self.write(file, &buf[..start]);
            }
            self.write(file, &buf[start..]);
        } else if file.is_none() || buf.len() >= GROUP_LIMIT {
            self.write(file, &buf);
        } else {
            return;
        }
        buf.clear();
    }

    fn encode(buf: &mut Vec<u8>, event: Event<'_>) -> Result<()> {
        #[derive(Serialize)]
        struct Record<'a> {
            time: &'a str,
            #[serde(flatten)]
            event: Event<'a>,
        }
        let mut stamp = io::Cursor::new([0u8; 40]);
        OffsetDateTime::now_utc().format_into(&mut stamp, &Rfc3339)?;
        serde_json::to_writer(
            &mut *buf,
            &Record {
                time: std::str::from_utf8(&stamp.get_ref()[..stamp.position() as usize])?,
                event,
            },
        )?;
        buf.push(b'\n');
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn event(id: u64) -> Event<'static> {
        Event::Rejected {
            id,
            error: "fixture",
        }
    }

    fn ids(path: &Path) -> Vec<u64> {
        fs::read_to_string(path)
            .unwrap()
            .lines()
            .map(|line| {
                let record: Value = serde_json::from_str(line).unwrap();
                record["id"].as_u64().unwrap()
            })
            .collect()
    }

    fn incoming(id: u64) -> Event<'static> {
        Event::Incoming {
            id,
            from: "127.0.0.1:8000".parse().unwrap(),
            protocol: "http",
        }
    }

    #[test]
    fn ready_events_share_writes_and_rejections_flush_immediately() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("events");
        let log = Log::new(Some(path.clone()), 1024, 1)?;
        log.group(|| {
            log.emit(incoming(1));
            log.group(|| log.emit(incoming(2)));
            assert_eq!(log.groups(), 0);
            log.emit(event(3));
            assert_eq!(ids(&path), [1, 2, 3]);
            log.emit(incoming(4));
            log.emit(incoming(5));
        });
        assert_eq!(log.groups(), 2);
        assert_eq!(ids(&path), [1, 2, 3, 4, 5]);
        log.emit(incoming(6));
        assert_eq!(ids(&path), [1, 2, 3, 4, 5, 6]);
        Ok(())
    }

    #[tokio::test]
    async fn yielding_and_cancelling_a_proxy_flush_the_pending_group() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("events");
        let log = Log::new(Some(path.clone()), 1024, 1)?;
        let mut service = Box::pin(crate::proxy_tasks(&log, async {
            log.emit(incoming(1));
            std::future::pending::<()>().await;
        }));
        let mut context = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(service.as_mut().poll(&mut context).is_pending());
        assert_eq!(ids(&path), [1]);
        drop(service);
        assert_eq!(log.groups(), 1);
        Ok(())
    }

    #[test]
    fn rotation_preserves_whole_records_and_truncates_only_an_oversize_event() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("events");
        fs::write(&path, "previous fragment")?;
        let log = Log::new(Some(path.clone()), 1024, 8)?;
        for id in 1..=30 {
            log.append(event(id));
        }
        log.emit(Event::Rejected {
            id: 31,
            error: &"x".repeat(1024),
        });
        log.emit(event(32));
        let mut lines = Vec::new();
        for i in (0..=8).rev() {
            let part = slot(&path, i);
            if part.exists() {
                let data = fs::read_to_string(part)?;
                assert!(data.len() <= 1024 && data.ends_with('\n'));
                lines.extend(data.lines().map(str::to_owned));
            }
        }
        assert_eq!(lines.len(), 33);
        assert_eq!(lines[0], "previous fragment");
        for (id, line) in lines.iter().enumerate().skip(1) {
            let v: Value = serde_json::from_str(line)?;
            if id == 31 {
                assert_eq!(v["event"], "entry_truncated");
            } else {
                assert_eq!(v["id"], id);
            }
        }
        Ok(())
    }

    #[test]
    fn short_writes_resume_at_the_first_unwritten_byte() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("events");
        let mut file = Private::new(path.clone(), 1024, 1)?;
        let data = b"first\nsecond\nthird\n";
        let partial = 9;
        file.file.write_all(&data[..partial])?;
        file.size += partial as u64;
        file.resume(&data[partial..])?;
        assert_eq!(fs::read(&path)?, data);
        file.file.write_all(b"fragment")?;
        file.size += 8;
        let writer = std::mem::replace(&mut file.file, File::open(&path)?);
        assert!(file.resume(b" missing\n").is_err());
        file.file = writer;
        file.write(b"next\n")?;
        assert_eq!(fs::read(&path)?, b"first\nsecond\nthird\nfragment\nnext\n");
        Ok(())
    }

    #[test]
    fn a_failed_write_does_not_replay_stale_entries() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("events");
        let log = Log::new(Some(path.clone()), 1024, 1)?;
        let replace = |fd| std::mem::replace(&mut log.file.borrow_mut().as_mut().unwrap().file, fd);
        let writer = replace(File::open(&path)?);
        log.append(event(1));
        log.emit(event(2));
        assert!(log.buf.borrow().is_empty());
        drop(replace(writer));
        log.emit(event(3));
        assert_eq!(ids(&path), [3]);
        Ok(())
    }
}
