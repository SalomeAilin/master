use super::*;
use crate::lru::Lru;
use crate::names::{NameList, Names};
use routes::{Policy, Signature};
use std::io::{Seek, SeekFrom};
use std::{borrow::Cow, rc::Rc};
const LOG: &str = "/var/log/network-split-dns-event-route-agent.log";
const MAX: usize = 4096;
const PARTIAL: usize = 65536;
const HIGH: u64 = 48 << 20;

#[derive(Default)]
pub(super) struct Correlator {
    suffixes: Names,
    entries: Lru<str, (Instant, Box<str>)>,
}
impl Correlator {
    fn clear(&mut self) {
        self.entries = Lru::default();
    }
    pub fn reload(&mut self, policy: &str) -> Result<()> {
        let mut names = NameList::default();
        names.push("cn")?;
        for line in policy.lines() {
            if let Some(s) = line.trim().strip_prefix("server=/") {
                let (name, _) = s.split_once('/').context("invalid suffix")?;
                names.push(name)?;
            }
        }
        self.suffixes = Names::build(names)?;
        self.clear();
        Ok(())
    }
    fn domestic(&self, mut domain: &str) -> bool {
        loop {
            if self.suffixes.contains(domain) {
                return true;
            }
            let Some((_, suffix)) = domain.split_once('.') else {
                return false;
            };
            domain = suffix;
        }
    }
    fn expire(&mut self, t: Instant) {
        while self
            .entries
            .expire_oldest(|(at, _)| t.saturating_duration_since(*at) >= Duration::from_secs(30))
        {
        }
    }
    pub fn process<'a>(
        &'a mut self,
        line: &'a str,
        t: Instant,
    ) -> Option<(Cow<'a, str>, Ipv4Addr)> {
        self.expire(t);
        let (_, body) = line
            .split_once("network-dns[")
            .or_else(|| line.split_once("dnsmasq["))?;
        let (pid, raw) = body.split_once("]:")?;
        pid.parse::<u32>().ok()?;
        let mut tokens = raw.split_ascii_whitespace();
        let seq = tokens.next()?;
        if seq == "log_gap" {
            self.clear();
            return None;
        }
        seq.parse::<u64>().ok()?;
        let client = tokens.next()?;
        if client.len() > 256 {
            return None;
        }
        let n = pid.len() + seq.len() + client.len() + 4;
        let key = if raw.starts_with(" ")
            && raw[1..].starts_with(seq)
            && raw[1 + seq.len()..].starts_with(" ")
            && raw[2 + seq.len()..].starts_with(client)
        {
            Cow::Borrowed(body.get(..n)?)
        } else {
            Cow::Owned(format!("{pid}]: {seq} {client}"))
        };
        let kind = tokens.next()?;
        let rawname = tokens.next()?.trim_end_matches('.');
        let op = tokens.next()?;
        let normalized = || {
            if rawname.bytes().any(|c| c.is_ascii_uppercase()) {
                Cow::Owned(rawname.to_ascii_lowercase())
            } else {
                Cow::Borrowed(rawname)
            }
        };
        if kind.starts_with("query[") && kind.ends_with(']') && op == "from" {
            let name = normalized();
            if crate::config::checked(&name).is_err() || !self.domestic(&name) {
                self.entries.remove(key.as_ref());
            } else if let Some((at, old)) = self.entries.get_mut(key.as_ref()) {
                *at = t;
                if old.as_ref() != name {
                    *old = Box::from(name);
                }
            } else {
                if self.entries.len() == MAX {
                    self.entries.expire_oldest(|_| true);
                }
                self.entries
                    .insert_new(Rc::from(key.as_ref()), (t, Box::from(name)));
            }
            return None;
        }
        if !matches!(kind, "reply" | "cached") || op != "is" {
            return None;
        }
        let ip = tokens.next()?.trim_end_matches('.').parse().ok()?;
        if let Some((_, original)) = self.entries.peek(key.as_ref()) {
            return Some((Cow::Borrowed(original), ip));
        }
        let name = normalized();
        crate::config::checked(&name).ok()?;
        self.domestic(&name).then_some((name, ip))
    }
    #[cfg(test)]
    pub fn len(&self) -> usize {
        assert_eq!(self.entries.indexed(), self.entries.len());
        self.entries.len()
    }
}
struct Reader {
    f: File,
    offset: u64,
    identity: (u64, u64),
    partial: Vec<u8>,
    overflow: bool,
}
fn id(m: &fs::Metadata) -> (u64, u64) {
    (m.dev(), m.ino())
}
impl Reader {
    fn open(path: &str) -> Result<Self> {
        let mut f = OpenOptions::new()
            .read(true)
            .custom_flags(PRIVATE)
            .open(path)?;
        let m = f.metadata()?;
        ensure!(m.is_file() && m.nlink() == 1, "unsafe query log");
        let offset = f.seek(SeekFrom::End(0))?;
        Ok(Self {
            f,
            offset,
            identity: id(&m),
            partial: vec![],
            overflow: false,
        })
    }
    fn reclaim(&mut self, path: &str, native: bool) -> Result<bool> {
        if !native && (self.overflow || !self.partial.is_empty()) {
            return Ok(false);
        }
        let writer = OpenOptions::new()
            .write(true)
            .custom_flags(PRIVATE)
            .open(path)?;
        if !try_lock(&writer, false)? {
            return Ok(false);
        }
        for m in [
            writer.metadata()?,
            self.f.metadata()?,
            fs::symlink_metadata(path)?,
        ] {
            if !m.is_file() || m.nlink() != 1 || id(&m) != self.identity || m.len() != self.offset {
                return Ok(false);
            }
        }
        writer.set_len(0)?;
        self.f.rewind()?;
        self.offset = 0;
        self.partial.clear();
        self.overflow = false;
        Ok(true)
    }
    fn consume(&mut self, bytes: &[u8], mut process: impl FnMut(&str)) {
        for part in bytes.split_inclusive(|b| *b == b'\n') {
            let complete = part.ends_with(b"\n");
            let data = part.strip_suffix(b"\n").unwrap_or(part);
            if complete && self.partial.is_empty() && !self.overflow {
                if data.len() <= PARTIAL
                    && let Ok(line) = std::str::from_utf8(data)
                {
                    process(line);
                }
                continue;
            }
            self.overflow |= self.partial.len() + data.len() > PARTIAL;
            if !self.overflow {
                self.partial.extend_from_slice(data);
            }
            if complete {
                if !self.overflow
                    && let Ok(line) = std::str::from_utf8(&self.partial)
                {
                    process(line);
                }
                self.partial.clear();
                if self.partial.capacity() > 4096 {
                    self.partial = Vec::new();
                }
                self.overflow = false;
            }
        }
    }
}
pub(super) fn run(h: &dyn Host, c: &Service) -> Result<()> {
    let mut reader: Option<Reader> = None;
    let mut signature = None;
    let mut correlator = Correlator::default();
    let mut policy = Policy::default();
    let mut data = [0; 16384];
    while !stopping() {
        let step = (|| -> Result<bool> {
            let sig = Signature::read(DNS)?;
            if signature != Some(sig) {
                correlator.reload(std::str::from_utf8(&load(DNS, 1 << 20, None)?)?)?;
                signature = Some(sig);
                log(
                    LOG,
                    format!("reloaded suffixes={}", correlator.suffixes.len()),
                );
            }
            let m = fs::symlink_metadata(QUERY)?;
            if reader
                .as_ref()
                .is_none_or(|r| r.identity != id(&m) || m.len() < r.offset)
            {
                reader = Some(Reader::open(QUERY)?);
                correlator.clear();
            }
            let r = reader.as_mut().context("no query reader")?;
            let n = r.f.read(&mut data)?;
            if n == 0 {
                correlator.expire(Instant::now());
                if r.offset >= HIGH {
                    let old = r.offset;
                    if r.reclaim(QUERY, c.version == 2)? {
                        log(LOG, format!("query log reclaimed bytes={old}"));
                        return Ok(true);
                    }
                }
                return Ok(false);
            }
            r.offset += n as u64;
            let mut queries = crate::rejects::RouteQueries::default();
            r.consume(&data[..n], |line| {
                if !stopping()
                    && let Some((domain, ip)) = correlator.process(line, Instant::now())
                {
                    match policy.bind(h, &c.routes, &mut queries, ip, false) {
                        Ok(routes::Binding::Restored) => {
                            log(LOG, format!("route bound domain={domain} ip={ip}"))
                        }
                        Err(e) => log(
                            LOG,
                            format!("route bind failed domain={domain} ip={ip} error={e:#}"),
                        ),
                        _ => {}
                    }
                }
            });
            Ok(true)
        })();
        match step {
            Ok(true) => continue,
            Ok(false) => h.wait(Duration::from_millis(50))?,
            Err(e) => {
                log(LOG, format!("observer error={e}"));
                h.wait(Duration::from_millis(200))?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn suffix_reload_deduplicates_and_keeps_the_last_valid_table() -> Result<()> {
        let mut c = Correlator::default();
        c.reload("server=/Example.Test./1.1.1.1\nserver=/example.test/8.8.8.8\n")?;
        assert_eq!(c.suffixes.len(), 2);
        assert!(c.domestic("video.example.test") && c.domestic("a.cn"));
        assert!(!c.domestic("notexample.test"));
        assert!(c.reload("server=/bad..test/8.8.8.8").is_err());
        assert!(c.domestic("example.test"));
        c.reload("server=/new.test/1.1.1.1")?;
        assert!(!c.domestic("example.test") && c.domestic("new.test"));
        Ok(())
    }

    #[test]
    fn no_truncate_on_concurrent_append_lock_or_replacement() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("query");
        let path = path.to_str().unwrap();
        fs::write(path, b"x")?;
        let mut r = Reader::open(path)?;
        let mut other = OpenOptions::new().append(true).open(path)?;
        assert!(try_lock(&other, false)?);
        assert!(!r.reclaim(path, true)?);
        other.write_all(b"later")?;
        drop(other);
        assert!(!r.reclaim(path, true)?);
        let mut r = Reader::open(path)?;
        r.consume(b"partial", |_| unreachable!());
        assert!(!r.reclaim(path, false)?);
        assert!(r.reclaim(path, true)?);
        assert_eq!(fs::metadata(path)?.len(), 0);
        fs::remove_file(path)?;
        fs::write(path, [])?;
        assert!(!r.reclaim(path, true)?);
        Ok(())
    }
    #[test]
    fn partial_or_huge_records_do_not_inject_replies() -> Result<()> {
        let f = tempfile::NamedTempFile::new()?;
        let mut r = Reader::open(f.path().to_str().unwrap())?;
        let mut seen = vec![];
        for data in [
            &vec![b'x'; PARTIAL + 1][..],
            b"ignored\nfrag",
            b"ment\nlast\n",
        ] {
            r.consume(data, |l| seen.push(l.to_owned()));
        }
        assert_eq!(seen, ["fragment", "last"]);
        r.consume(&vec![b'x'; PARTIAL], |_| unreachable!());
        r.consume(b"\n\xff\nok\n", |l| seen.push(l.to_owned()));
        assert_eq!(seen[2].len(), PARTIAL);
        assert_eq!(&seen[3..], ["ok"]);
        assert_eq!(r.partial.capacity(), 0);
        r.consume(b"direct\n", |line| assert_eq!(line, "direct"));
        assert_eq!(r.partial.capacity(), 0);
        Ok(())
    }

    #[test]
    fn idle_shrink_retains_live_query_and_original_expiry() -> Result<()> {
        let mut c = Correlator::default();
        c.reload("")?;
        let t = Instant::now();
        for n in 0..MAX {
            c.process(&format!("network-dns[1]: {n} x query[A] a.cn from x"), t);
        }
        let peak = c.entries.capacity();
        let later = t + Duration::from_secs(20);
        c.process("network-dns[1]: 4 x query[A] a.cn from x", later);
        for _ in 0..512 {
            c.process("network-dns[1]: 5 x query[A] b.cn from x", later);
        }
        c.expire(t + Duration::from_secs(31));
        assert_eq!(c.len(), 2);
        assert!(c.entries.capacity() < peak / 2);
        let reply = "network-dns[1]: 5 x reply cdn.test is 1.2.3.4";
        assert_eq!(
            c.process(reply, t + Duration::from_secs(49)).unwrap().0,
            "b.cn"
        );
        assert!(c.process(reply, t + Duration::from_secs(50)).is_none());
        Ok(())
    }
}

#[test]
#[ignore = "explicit DNS journal replay"]
fn journal_batch() -> Result<()> {
    let mut c = Correlator::default();
    c.reload("server=/example.com/223.5.5.5")?;
    let mut lines = Vec::with_capacity(8192);
    for n in 0..4096 {
        let name = if n % 2 == 0 {
            "api.example.com"
        } else {
            "cdn.other.test"
        };
        let head = format!(
            "2026-01-01T12:00:00Z network-dns[12]: {n} 127.0.0.1:{} ",
            2000 + n
        );
        lines.push(format!("{head}query[TYPE1] {name} from 127.0.0.1"));
        lines.push(format!("{head}reply edge.example.net is 223.5.5.5"));
    }
    let mut samples = [0; 21];
    for sample in &mut samples {
        let t = Instant::now();
        let n = lines
            .iter()
            .filter(|line| c.process(std::hint::black_box(line.as_str()), t).is_some())
            .count();
        *sample = t.elapsed().as_nanos();
        assert_eq!(n, 2048);
        assert_eq!(c.len(), 2048);
    }
    samples.sort_unstable();
    println!(
        "journal_8192_median_ns={} samples={}",
        samples[10],
        samples.len()
    );
    Ok(())
}

#[test]
fn reused_sequence_keeps_the_latest_client_until_its_own_expiry() -> Result<()> {
    let mut c = Correlator::default();
    c.reload("server=/example.com/223.5.5.5")?;
    let t = Instant::now();
    c.process(
        "dnsmasq[42]: 3 127.0.0.1/8 query[A] old.cn from 127.0.0.1",
        t,
    );
    c.process(
        "dnsmasq[42]:   3\t127.0.0.1/8 query[A] New.Example.com from 127.0.0.1",
        t + Duration::from_secs(20),
    );
    let reply = "dnsmasq[42]: 3 127.0.0.1/8 reply unknown.net is 1.1.1.1";
    assert_eq!(
        c.process(reply, t + Duration::from_secs(31)).unwrap().0,
        "new.example.com"
    );
    c.process(
        "dnsmasq[42]: 3 127.0.0.1/8 query[A] other.test from 127.0.0.1",
        t + Duration::from_secs(32),
    );
    assert!(c.process(reply, t + Duration::from_secs(32)).is_none());
    for i in 0..9000 {
        c.process(
            &format!(
                "network-dns[1]: {} 127.0.0.1:9 query[A] a.cn from local",
                i % 512
            ),
            t + Duration::from_secs(33),
        );
    }
    assert_eq!(c.len(), 512);
    c.expire(t + Duration::from_secs(64));
    assert_eq!(c.entries.capacity(), 0);
    Ok(())
}
