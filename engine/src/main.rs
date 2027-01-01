mod addresses;
#[cfg(test)]
mod batch;
mod config;
mod control;
mod dns;
mod dns_policy;
mod flights;
mod http;
mod logs;
mod lru;
mod names;
mod net;
mod nodes;
mod policy;
mod proxy;
mod rejects;
mod relay;
mod rules;
mod stats;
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
    wired: Option<proxy::WiredListener>,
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
        wired: None,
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
            "wired-listener" => {
                ensure!(
                    !opts.check && opts.wired.is_none(),
                    "invalid wired listener option"
                );
                opts.wired = Some(value.parse()?);
            }
            "listen-fd" => {
                let fd = value.parse()?;
                ensure!(
                    !opts.check && opts.fd.is_none() && (3..=1024).contains(&fd),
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

fn proxy_runtime() -> std::io::Result<tokio::runtime::Runtime> {
    Builder::new_current_thread()
        .event_interval(8)
        .max_io_events_per_tick(512)
        .max_io_events_per_busy_tick(128)
        .enable_all()
        .build()
}

async fn proxy_tasks(log: &Log, run: impl Future<Output = Result<()>> + 'static) -> Result<()> {
    let tasks = LocalSet::new();
    let service = tasks.run_until(tasks.spawn_local(run));
    tokio::pin!(service);
    std::future::poll_fn(|cx| log.group(|| service.as_mut().poll(cx))).await?
}

async fn serve(opts: Options, config: Config, rules: Rules, log: Rc<Log>) -> Result<()> {
    let run = proxy::run(config, rules, log.clone(), opts.fd, opts.wired);
    let mut term = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let result = tokio::select! {
        r=run=>r,
        _=term.recv()=>Ok(()),
        _=interrupt.recv()=>Ok(()),
        _=log.traffic.publish(&log, std::time::Duration::from_secs(60))=>unreachable!(),
    };
    log.traffic.flush(&log);
    result
}

fn command() -> Result<()> {
    let mut args = env::args().skip(1);
    let cmd = args.next().unwrap_or_default();
    if cfg!(split_resident) {
        if cmd == "version" {
            println!("network-domain-resident {VERSION}");
            return Ok(());
        }
        ensure!(
            matches!(cmd.as_str(), "service" | "worker"),
            "resident command required"
        );
        return control::command(&cmd, args.collect());
    }
    if control::COMMANDS.contains(&cmd.as_str()) {
        return control::command(&cmd, args.collect());
    }
    if cmd == "proxy-stats" {
        let path = args.next().unwrap_or_else(|| control::PROXY_LOG.into());
        ensure!(args.next().is_none(), "usage: proxy-stats [LOG]");
        println!("{}", stats::report(std::path::Path::new(&path))?);
        return Ok(());
    }
    if cmd == "check-dns" {
        return dns_policy::check(args);
    }
    if cmd == "check-addresses" {
        return addresses::check(&args.collect::<Vec<_>>());
    }
    if cmd == "inspect-blocks" {
        ensure!(args.next().is_none(), "inspect-blocks takes no arguments");
        return rejects::inspect();
    }
    if cmd == "config" {
        return policy::generate(args);
    }
    if cmd == "version" {
        println!("network-domain-engine {VERSION}");
        return Ok(());
    }
    if matches!(cmd.as_str(), "" | "--help" | "-h") {
        println!(
            "network-domain-engine: version | service | worker | check-resident | prepare-service | check-service | upgrade | maintenance | status | proxy-stats [LOG] | evidence | wired-app | inspect-blocks | check-dns -c POLICY [NAME ...] | check-addresses BASE EXTRA SOURCE [REFERENCE] | config [options] OUTPUT | check -c CONFIG | run -c CONFIG"
        );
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
        let rt = proxy_runtime()?;
        rt.block_on(proxy_tasks(&log, serve(opts, c, rules, log.clone())))
    };
    let status = start();
    if let Err(err) = &status {
        log.emit(Event::StartupFailed {
            error: &format!("{err:#}"),
        });
    }
    status
}

fn main() -> std::process::ExitCode {
    match command() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e:#}");
            if e.is::<control::ProbePending>() {
                control::PROBE_PENDING.into()
            } else {
                std::process::ExitCode::FAILURE
            }
        }
    }
}
