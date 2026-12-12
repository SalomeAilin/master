use crate::config::{Kind, Line};
use anyhow::{Result, ensure};
use serde::Serialize;
use std::{
    cell::RefCell,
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
        let mut tail = [0u8];
        if size > 0 {
            file.read_exact_at(&mut tail, size - 1)?;
        }
        Ok(Self {
            path,
            limit,
            backups,
            file,
            size,
            newline: size > 0 && tail[0] != b'\n',
        })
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
    fn write(&mut self, mut data: &[u8]) -> Result<()> {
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
            self.size = self.file.metadata()?.len();
            self.newline = true;
            return Err(err.into());
        }
        self.size += data.len() as u64;
        Ok(())
    }
}

pub struct Log {
    file: RefCell<Option<Private>>,
    buf: RefCell<Vec<u8>>,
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
            buf: RefCell::new(Vec::with_capacity(512)),
        })
    }
    pub fn emit(&self, event: Event<'_>) {
        if let Err(e) = self.record(event) {
            eprintln!("cannot write proxy event: {e}");
        }
    }
    fn record(&self, event: Event<'_>) -> Result<()> {
        #[derive(Serialize)]
        struct Record<'a> {
            time: &'a str,
            #[serde(flatten)]
            event: Event<'a>,
        }
        let mut stamp = io::Cursor::new([0u8; 40]);
        OffsetDateTime::now_utc().format_into(&mut stamp, &Rfc3339)?;
        let mut buf = self.buf.borrow_mut();
        buf.clear();
        serde_json::to_writer(
            &mut *buf,
            &Record {
                time: std::str::from_utf8(&stamp.get_ref()[..stamp.position() as usize])?,
                event,
            },
        )?;
        buf.push(b'\n');
        match &mut *self.file.borrow_mut() {
            Some(f) => f.write(&buf)?,
            None => io::stdout().lock().write_all(&buf)?,
        }
        Ok(())
    }
}
