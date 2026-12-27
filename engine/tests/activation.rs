use anyhow::{Context, Result, ensure};
use hickory_proto::{
    op::{Message, MessageType, Query, ResponseCode},
    rr::{Name, RData, RecordType, rdata::A},
};
use std::{
    env, fs,
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket},
    os::unix::fs::{PermissionsExt, chown},
    process::{self, Command},
    time::{Duration, Instant},
};

const EXE: &str = env!("CARGO_BIN_EXE_network-domain-engine");
const WAIT: Duration = Duration::from_secs(8);
const LOCAL: Ipv4Addr = Ipv4Addr::LOCALHOST;

#[test]
fn dns_role_refuses_an_ordinary_process() -> Result<()> {
    if unsafe { libc::geteuid() } == u32::MAX - 1 {
        return Ok(());
    }
    let out = Command::new(EXE).args(["worker", "dns"]).output()?;
    ensure!(
        !out.status.success()
            && String::from_utf8_lossy(&out.stderr).contains("must run as nobody"),
        "worker must check its identity before accessing the policy"
    );
    Ok(())
}

#[test]
fn bridge_recovery_requires_the_installed_privileged_worker() -> Result<()> {
    let out = Command::new(EXE)
        .args(["worker", "bridge-recover", "10:12:14:16"])
        .output()?;
    let expected = if unsafe { libc::geteuid() } == 0 {
        "installed worker required"
    } else {
        "administrator authorization required"
    };
    ensure!(
        !out.status.success() && String::from_utf8_lossy(&out.stderr).contains(expected),
        "untrusted recovery entry"
    );
    let out = Command::new(EXE).args(["wired-app", "--help"]).output()?;
    let help = std::str::from_utf8(&out.stdout)?;
    ensure!(
        out.status.success() && help.contains("bridge-enable") && help.contains("guard-enable"),
        "missing manager"
    );
    Ok(())
}

struct Fixture(String);
impl Fixture {
    fn running(&self) -> Result<u32> {
        let deadline = Instant::now() + WAIT;
        let mut pid = 0;
        loop {
            let info = Command::new("/bin/launchctl")
                .args(["print", &self.0])
                .output()?;
            ensure!(info.status.success(), "DNS job disappeared");
            let raw = std::str::from_utf8(&info.stdout)?;
            let field = |name: &str| raw.lines().find_map(|line| line.trim().strip_prefix(name));
            ensure!(
                matches!(field("last exit code = "), None | Some("(never exited)")),
                "DNS worker exited"
            );
            if let Some(raw) = field("pid = ") {
                let next = raw.parse::<u32>()?;
                ensure!(pid == 0 || pid == next, "DNS worker restarted");
                pid = next;
                if pid > 0 && field("state = ") == Some("running") {
                    return Ok(pid);
                }
            }
            ensure!(Instant::now() < deadline, "DNS job failed to start");
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let result = Command::new("/bin/launchctl")
            .args(["bootout", &self.0])
            .status();
        if !result.is_ok_and(|s| s.success() || s.code() == Some(113)) && !std::thread::panicking()
        {
            panic!("failed to unload the isolated DNS job");
        }
    }
}

fn socket(name: &str, kind: &str, port: u16) -> String {
    format!(
        r#"<key>{name}</key><array><dict>
<key>SockType</key><string>{kind}</string>
<key>SockFamily</key><string>IPv4</string>
<key>SockNodeName</key><string>127.0.0.1</string>
<key>SockServiceName</key><string>{port}</string>
<key>SockPassive</key><true/>
</dict></array>"#
    )
}

fn check(bytes: &[u8]) -> Result<()> {
    let m = Message::from_vec(bytes)?;
    ensure!(
        m.id() == 42
            && m.message_type() == MessageType::Response
            && m.authoritative()
            && m.response_code() == ResponseCode::NoError
            && m.answers().iter().any(|r| r.data() == &RData::A(A(LOCAL))),
        "unexpected local answer"
    );
    Ok(())
}

fn exercise(addr: SocketAddr) -> Result<()> {
    let mut q = Message::new();
    let bytes = q
        .set_id(42)
        .set_recursion_desired(true)
        .add_query(Query::query(Name::from_ascii("localhost.")?, RecordType::A))
        .to_vec()?;
    let sock = UdpSocket::bind((LOCAL, 0))?;
    sock.connect(addr)?;
    sock.set_read_timeout(Some(WAIT))?;
    sock.send(&bytes)?;
    let mut data = [0; 512];
    let n = sock.recv(&mut data)?;
    check(&data[..n])?;
    let mut tcp = TcpStream::connect_timeout(&addr, WAIT)?;
    tcp.set_read_timeout(Some(WAIT))?;
    tcp.set_write_timeout(Some(WAIT))?;
    tcp.write_all(&u16::try_from(bytes.len())?.to_be_bytes())?;
    tcp.write_all(&bytes)?;
    let mut len = [0; 2];
    tcp.read_exact(&mut len)?;
    let mut response = vec![0; usize::from(u16::from_be_bytes(len))];
    tcp.read_exact(&mut response)?;
    check(&response)
}

#[test]
#[ignore = "requires a disposable GitHub macOS runner and launchd"]
fn launchd_dns_as_nobody() -> Result<()> {
    ensure!(
        env::var("NETWORK_SPLIT_LAUNCHD_TEST").as_deref() == Ok("1")
            && env::var("GITHUB_ACTIONS").as_deref() == Ok("true")
            && unsafe { libc::geteuid() } == 0,
        "CI fixture only"
    );
    let dir = tempfile::Builder::new()
        .prefix("split-rust-dns-")
        .tempdir_in("/private/tmp")?;
    let path = dir.path();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
    let worker = path.join("worker");
    fs::copy(EXE, &worker)?;
    fs::set_permissions(&worker, fs::Permissions::from_mode(0o755))?;
    let log = path.join("queries");
    fs::write(&log, [])?;
    fs::set_permissions(&log, fs::Permissions::from_mode(0o600))?;
    chown(&log, Some(u32::MAX - 1), None)?;
    let port = (54..60)
        .find(|&port| {
            TcpListener::bind((LOCAL, port)).is_ok() && UdpSocket::bind((LOCAL, port)).is_ok()
        })
        .context("no free low loopback port")?;
    let policy = path.join("policy");
    fs::write(
        &policy,
        format!(
            "port={port}
listen-address=127.0.0.1
bind-interfaces
no-resolv
filter-AAAA
domain-needed
bogus-priv
stop-dns-rebind
dns-loop-detect
local-service
server=1.1.1.1
server=/cn/223.5.5.5
log-queries=extra
log-facility={}
",
            log.display()
        ),
    )?;
    fs::set_permissions(&policy, fs::Permissions::from_mode(0o644))?;
    let label = format!(
        "com.local.split-dns-rust-test.{}.{:x}",
        process::id(),
        getrandom::u64()?
    );
    let file = path.join(format!("{label}.plist"));
    let xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>Label</key><string>{label}</string>
<key>ProgramArguments</key><array>
<string>{}</string><string>worker</string><string>dns</string>
<string>-policy</string><string>{}</string>
<string>-wired-interface</string><string>fixture-no-wired-interface</string>
<string>-wifi-interface</string><string>fixture-no-wifi-interface</string>
</array>
<key>UserName</key><string>nobody</string>
<key>RunAtLoad</key><true/><key>KeepAlive</key><false/>
<key>Sockets</key><dict>{}{}</dict>
</dict></plist>"#,
        worker.display(),
        policy.display(),
        socket("DNSUDP", "dgram", port),
        socket("DNSTCP", "stream", port)
    );
    fs::write(&file, xml)?;
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600))?;
    let status = Command::new("/bin/launchctl")
        .args(["bootstrap", "system"])
        .arg(file)
        .status()?;
    ensure!(status.success(), "launchd rejected DNS job");
    let job = Fixture(format!("system/{label}"));
    let result = job.running().and_then(|pid| {
        exercise((LOCAL, port).into())?;
        ensure!(job.running()? == pid, "DNS worker changed during queries");
        Ok::<_, anyhow::Error>(())
    });
    if result.is_err() {
        let _ = Command::new("/bin/launchctl")
            .args(["print", &job.0])
            .status();
    }
    result?;
    let text = fs::read_to_string(log)?;
    ensure!(
        text.matches("query[TYPE1] localhost from 127.0.0.1:")
            .count()
            == 2,
        "missing UDP or TCP log"
    );
    eprintln!(
        "verified DNS worker over UDP and TCP on loopback port {port}; unloading {}",
        job.0
    );
    drop(job);
    Ok(())
}
