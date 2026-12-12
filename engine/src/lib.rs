mod config;
mod dns;
mod http;
mod logs;
mod net;
mod nodes;
mod proxy;
mod relay;
mod rules;
#[cfg(test)]
mod tests;

use anyhow::{Context, Result, bail, ensure};
use config::Config;
use logs::{Event, Log};
use rules::Rules;
use std::{env, path::PathBuf, rc::Rc};
use tokio::{
    runtime::Builder,
    signal::unix::{SignalKind, signal},
    task::LocalSet,
};

const VERSION: &str = env!("CARGO_PKG_VERSION");

struct Options {
    check: bool,
    path: PathBuf,
    log: Option<PathBuf>,
    limit: u64,
    backups: usize,
    fd: Option<i32>,
}

fn parse(cmd: &str, mut args: impl Iterator<Item = String>) -> Result<Options> {
    ensure!(matches!(cmd, "run" | "check"), "unknown command");
    let mut opts = Options {
        check: cmd == "check",
        path: PathBuf::new(),
        log: None,
        limit: 2 << 20,
        backups: 3,
        fd: None,
    };
    while let Some(arg) = args.next() {
        let flag = arg
            .strip_prefix("--")
            .or_else(|| arg.strip_prefix('-'))
            .context("invalid argument")?;
        let (flag, value) = flag
            .split_once('=')
            .map_or((flag, None), |(a, b)| (a, Some(b)));
        if flag == "disable-color" {
            if let Some(v) = value {
                v.parse::<bool>()?;
            }
            continue;
        }
        let value = value
            .map(str::to_owned)
            .or_else(|| args.next())
            .context("missing option value")?;
        match flag {
            "c" => opts.path = value.into(),
            "log-file" => opts.log = Some(value.into()),
            "log-max-size" => opts.limit = value.parse()?,
            "log-max-backups" => opts.backups = value.parse()?,
            "listen-fd" => {
                let fd = value.parse()?;
                ensure!(
                    !opts.check && (3..=1024).contains(&fd),
                    "invalid inherited listener descriptor"
                );
                opts.fd = Some(fd);
            }
            _ => bail!("unknown argument"),
        }
    }
    ensure!(
        !opts.path.as_os_str().is_empty(),
        "configuration path required"
    );
    Ok(opts)
}

async fn serve(
    opts: Options,
    config: Config,
    rules: Rules,
    log: Rc<Log>,
    stop_fd: Option<i32>,
) -> Result<()> {
    let run = proxy::run(config, rules, log, opts.fd);
    if let Some(fd) = stop_fd {
        use std::os::fd::{FromRawFd, OwnedFd};
        // Register a private duplicate so only the runtime owns this descriptor.
        let cancel = unsafe {
            let copy = libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3);
            ensure!(copy >= 0, "invalid stop descriptor");
            tokio::io::unix::AsyncFd::register_with_interest(
                OwnedFd::from_raw_fd(copy),
                tokio::io::Interest::READABLE,
            )?
        };
        tokio::select! {
            r=run=>r,
            r=cancel.readable()=>{drop(r?);Ok(())}
        }
    } else {
        let mut term = signal(SignalKind::terminate())?;
        let mut interrupt = signal(SignalKind::interrupt())?;
        tokio::select! {
            r=run=>r,
            _=term.recv()=>Ok(()),
            _=interrupt.recv()=>Ok(()),
        }
    }
}

fn command(stop_fd: Option<i32>) -> Result<()> {
    let mut args = env::args().skip(1);
    let cmd = args.next().unwrap_or_default();
    if cmd == "version" {
        println!("network-domain-engine {VERSION}");
        return Ok(());
    }
    if matches!(cmd.as_str(), "" | "--help" | "-h") {
        println!("network-domain-proxy: version | check -c CONFIG | run -c CONFIG");
        return Ok(());
    }
    let opts = parse(&cmd, args)?;
    let log = Rc::new(Log::new(opts.log.clone(), opts.limit, opts.backups)?);
    let start = || -> Result<()> {
        let mut c = Config::load(&opts.path)?;
        let rules = Rules::new(&mut c, &opts.path)?;
        if opts.check {
            return Ok(());
        }
        let rt = Builder::new_current_thread().enable_all().build()?;
        LocalSet::new().block_on(&rt, serve(opts, c, rules, log.clone(), stop_fd))
    };
    let status = start();
    if let Err(err) = &status {
        log.emit(Event::StartupFailed {
            error: &format!("{err:#}"),
        });
    }
    status
}

pub fn entry(stop_fd: Option<i32>) -> i32 {
    match command(stop_fd) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("{e:#}");
            1
        }
    }
}

// One call for the entire worker lifetime. No request buffers cross this boundary.
#[unsafe(no_mangle)]
pub extern "C" fn network_proxy_main(stop_fd: i32) -> i32 {
    std::panic::catch_unwind(|| entry(Some(stop_fd))).unwrap_or(1)
}
