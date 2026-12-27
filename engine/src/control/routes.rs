use super::*;
use crate::{
    addresses,
    rejects::{Block, Blocks},
};
use domains::{Answer, Resolver, YK_STATIC};
const NETWORKS: [&str; 2] = ["0.0.0.0/1", "128.0.0.0/1"];
const SAMPLES: [&str; 2] = ["8.8.8.8", "208.67.222.222"];
pub(super) const MARKER: &str = "/var/db/china-route-force-rebuild";
const ACTIVE: &str = "/var/db/china-route-force-rebuild.in-progress";
pub(super) const RECEIPT: &str = "/var/db/network-split-guard.flock.fallback";
const CHINA_LOG: &str = "/var/log/china-route.log";

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub(super) struct Route {
    pub gateway: String,
    pub interface: String,
    pub reject: bool,
}

impl Routes {
    pub fn wired(&self) -> Route {
        Route {
            gateway: self.wired_gateway.to_string(),
            interface: self.wired_interface.clone(),
            reject: false,
        }
    }
    fn wireless(&self, gw: Ipv4Addr) -> Route {
        Route {
            gateway: gw.to_string(),
            interface: self.wifi_interface.clone(),
            reject: false,
        }
    }
    pub fn wired_ready(&self, h: &dyn Host) -> Result<bool> {
        Ok(h.up(&self.wired_interface, Some(self.wired_ip))?
            && lookup(h, &self.wired_gateway.to_string())?
                .is_some_and(|r| !r.reject && r.interface == self.wired_interface))
    }
}
impl From<&Block> for Route {
    fn from(b: &Block) -> Self {
        Self {
            gateway: b.gateway.to_string(),
            interface: b.interface.clone(),
            reject: true,
        }
    }
}
pub(super) fn parse(raw: &str) -> Result<(Route, bool)> {
    let mut route = Route::default();
    let (mut valid, mut via) = (false, false);
    for line in raw.lines() {
        let Some((key, value)) = line.trim().split_once(':') else {
            continue;
        };
        let value = value.trim();
        match key {
            "gateway" => route.gateway = value.to_string(),
            "interface" => route.interface = value.to_string(),
            "flags" => {
                let content = value
                    .strip_prefix('<')
                    .and_then(|s| s.strip_suffix('>'))
                    .context("invalid route flags")?;
                let mut flags = content.split([',', ' ', '\t']).filter(|s| !s.is_empty());
                valid = flags.clone().next().is_some();
                via = flags.clone().any(|f| f == "GATEWAY");
                route.reject = flags.any(|f| f == "REJECT");
            }
            _ => {}
        }
    }
    ensure!(
        valid
            && !route.interface.is_empty()
            && (!(via || route.reject) || !route.gateway.is_empty()),
        "incomplete route"
    );
    Ok((route, via))
}
fn absent(r: &Response) -> bool {
    r.suffix("not in table") || r.suffix("No such process")
}
pub(super) fn lookup(h: &dyn Host, target: &str) -> Result<Option<Route>> {
    let r = h.exec(&[ROUTE, "-n", "get", target], 8)?;
    if absent(&r) {
        return Ok(None);
    }
    let (route, _) = parse(&r.ok()?)?;
    ensure!(
        target != "default" || !route.gateway.is_empty(),
        "missing default gateway"
    );
    Ok(Some(route))
}
pub(super) fn boot(h: &dyn Host) -> Result<String> {
    let id = h
        .run(&["/usr/sbin/sysctl", "-n", "kern.bootsessionuuid"])?
        .trim()
        .to_owned();
    ensure!(valid_boot(&id), "invalid boot session");
    Ok(id)
}
pub(super) fn valid_boot(id: &str) -> bool {
    id.len() == 36
        && id.bytes().enumerate().all(|(i, c)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                c == b'-'
            } else {
                c.is_ascii_hexdigit()
            }
        })
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    boot: String,
    wired: String,
    wifi: String,
    prefixes: Vec<String>,
}

fn local() -> Block {
    Block {
        gateway: Ipv4Addr::LOCALHOST,
        interface: "lo0".into(),
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Claim {
    None,
    Added,
    Confirmed,
}

pub(super) struct Guard<'a> {
    h: &'a dyn Host,
    r: &'a Routes,
    file: &'a Path,
    claims: [Claim; 2],
}
impl<'a> Guard<'a> {
    pub fn new(h: &'a dyn Host, r: &'a Routes, file: &'a Path) -> Self {
        Self {
            h,
            r,
            file,
            claims: [Claim::None; 2],
        }
    }
    fn receipt(&self, owned: [bool; 2]) -> Result<Receipt> {
        Ok(Receipt {
            boot: boot(self.h)?,
            wired: self.r.wired_interface.clone(),
            wifi: self.r.wifi_interface.clone(),
            prefixes: NETWORKS
                .into_iter()
                .zip(owned)
                .filter(|p| p.1)
                .map(|p| p.0.into())
                .collect(),
        })
    }
    fn save(&self, owned: [bool; 2]) -> Result<()> {
        if !owned.contains(&true) {
            optional(fs::remove_file(self.file).map_err(Into::into))?;
            return Ok(());
        }
        save(self.file, &self.receipt(owned)?)
    }
    fn read(&self) -> Result<[bool; 2]> {
        let Some(bytes) = optional(load(self.file, 1024, Some((0o600, uid()))))? else {
            return Ok([false; 2]);
        };
        let receipt: Receipt = serde_json::from_slice(&bytes)?;
        ensure!(
            valid_boot(&receipt.boot)
                && !receipt.prefixes.is_empty()
                && !receipt.wifi.is_empty()
                && !receipt.wired.is_empty(),
            "invalid fallback receipt"
        );
        let mut owned = [false; 2];
        for prefix in receipt.prefixes {
            let slot = NETWORKS
                .iter()
                .position(|s| *s == prefix)
                .context("unknown reject prefix")?;
            ensure!(!owned[slot], "duplicate reject prefix");
            owned[slot] = true;
        }
        if receipt.boot != boot(self.h)?
            || receipt.wired != self.r.wired_interface
            || receipt.wifi != self.r.wifi_interface
        {
            self.save([false; 2])?;
            return Ok([false; 2]);
        }
        Ok(owned)
    }
    fn reconcile(&mut self, table: &Blocks, gateway: Option<Ipv4Addr>) -> Result<[bool; 2]> {
        let original = self.read();
        let mut owned = [false; 2];
        for (i, b) in table.iter().enumerate() {
            let is_local = b.as_ref() == Some(&local());
            let recognized = is_local
                || b.as_ref().is_some_and(|x| {
                    x.interface == self.r.wifi_interface && gateway.is_none_or(|g| g == x.gateway)
                });
            if !recognized || (self.claims[i] == Claim::Added && !is_local) {
                self.claims[i] = Claim::None;
            } else if self.claims[i] == Claim::Added {
                self.claims[i] = Claim::Confirmed;
            }
            owned[i] = recognized
                && (original.as_ref().is_ok_and(|v| v[i]) || self.claims[i] == Claim::Confirmed);
        }
        if original? != owned {
            self.save(owned)?;
        }
        self.claims = [Claim::None; 2];
        Ok(owned)
    }
    fn sample(&self, i: usize) -> Result<Route> {
        lookup(self.h, SAMPLES[i])?.context("missing fallback route")
    }
    fn arm(&mut self, gateway: Option<Ipv4Addr>) -> Result<Blocks> {
        let before = self.h.blocks();
        let mut receipt = before.as_ref().ok().map(|v| self.reconcile(v, gateway));
        let before = before.unwrap_or([None, None]);
        for (i, network) in NETWORKS.iter().enumerate() {
            if before[i].is_none() {
                if self
                    .h
                    .run(&[ROUTE, "-n", "add", "-net", network, "127.0.0.1", "-reject"])
                    .is_ok()
                {
                    self.claims[i] = Claim::Added;
                    receipt = Some(self.h.blocks().and_then(|v| self.reconcile(&v, gateway)));
                }
            } else if let Some(gateway) = gateway
                && let Some(Ok(mut owned)) = receipt.as_ref().map(|v| v.as_ref().copied())
                && owned[i]
                && before[i]
                    .as_ref()
                    .is_some_and(|b| b.interface == self.r.wifi_interface && b.gateway == gateway)
            {
                if self.h.blocks()?[i] != before[i] {
                    owned[i] = false;
                    self.save(owned)?;
                    bail!("reject route changed before repair");
                }
                let _ = self.h.run(&[
                    ROUTE,
                    "-n",
                    "change",
                    "-net",
                    network,
                    "127.0.0.1",
                    "-ifp",
                    "lo0",
                    "-reject",
                ]);
            }
        }
        let target = [Some(local()), Some(local())];
        let after = if before == target {
            target
        } else {
            self.h.blocks()?
        };
        if receipt.is_none() || self.claims != [Claim::None; 2] {
            receipt = Some(self.reconcile(&after, gateway));
        }
        let owned = receipt.context("no fallback receipt result")??;
        for (i, slot) in after.iter().enumerate() {
            let entry = slot
                .as_ref()
                .context("both foreign fallback blocks required")?;
            ensure!(
                *entry == local()
                    || (gateway.is_none()
                        && owned[i]
                        && *slot == before[i]
                        && entry.interface == self.r.wifi_interface),
                "unverified reject route {}",
                NETWORKS[i]
            );
            ensure!(
                self.sample(i)? == Route::from(entry),
                "reject prefix shadowed"
            );
        }
        Ok(after)
    }
    pub fn block(&mut self, gateway: Option<Ipv4Addr>) -> Result<()> {
        ensure!(
            self.arm(gateway)? == [Some(local()), Some(local())],
            "both foreign fallback blocks required"
        );
        Ok(())
    }
    fn default_is(&self, want: &Route) -> Result<()> {
        ensure!(
            lookup(self.h, "default")?.as_ref() == Some(want),
            "Wi-Fi default changed during recovery"
        );
        Ok(())
    }
    pub fn unblock(&mut self, gw: Ipv4Addr) -> Result<()> {
        self.withdraw(gw, self.h.blocks()?)
    }
    fn withdraw(&mut self, gw: Ipv4Addr, before: Blocks) -> Result<()> {
        let want = self.r.wireless(gw);
        let any = before.iter().any(Option::is_some);
        let mut withdrawing = any && before.iter().any(Option::is_none);
        let result = (|| -> Result<()> {
            let mut owned = self.reconcile(&before, Some(gw))?;
            if any {
                for (i, entry) in before.iter().enumerate() {
                    if let Some(b) = entry {
                        ensure!(
                            *b == local()
                                || (owned[i] && b.gateway == gw && b.interface == want.interface),
                            "unowned reject route {}",
                            NETWORKS[i]
                        );
                    }
                    let route = self.sample(i)?;
                    ensure!(
                        route == want || entry.as_ref().map(Route::from) == Some(route),
                        "unexpected fallback sample"
                    );
                }
                for (i, entry) in before.iter().enumerate() {
                    let Some(b) = entry else { continue };
                    withdrawing = true;
                    ensure!(
                        self.h.wifi_ready(&want.interface)?,
                        "Wi-Fi disconnected during recovery"
                    );
                    self.default_is(&want)?;
                    let current = self.h.blocks()?;
                    if current[..i].iter().any(Option::is_some) || current[i..] != before[i..] {
                        for j in 0..2 {
                            owned[j] &= j >= i && current[j] == before[j];
                        }
                        self.save(owned)?;
                        bail!("reject changed before removal");
                    }
                    let deletion = self.h.run(&[
                        ROUTE,
                        "-n",
                        "delete",
                        "-net",
                        NETWORKS[i],
                        &b.gateway.to_string(),
                    ]);
                    let after = self.h.blocks()?;
                    if after[i] != *entry && owned[i] {
                        owned[i] = false;
                        self.save(owned)?;
                    }
                    if after[i].is_some() {
                        deletion?;
                        bail!("reject route still present");
                    }
                }
            }
            self.default_is(&want)?;
            ensure!(self.h.blocks()? == [None, None], "fallback still active");
            for i in 0..2 {
                ensure!(self.sample(i)? == want, "incorrect route after recovery");
            }
            if any {
                ensure!(
                    self.h.wifi_ready(&want.interface)?,
                    "Wi-Fi disconnected during recovery"
                );
            }
            Ok(())
        })();
        if let Err(e) = result {
            if withdrawing || self.default_is(&want).is_err() {
                self.block(Some(gw))
                    .with_context(|| format!("failed to rearm fallback after {e}"))?;
            }
            return Err(e);
        }
        Ok(())
    }
    fn lease(&self) -> Result<String> {
        self.h
            .run(&["/usr/sbin/ipconfig", "getpacket", &self.r.wifi_interface])
    }
    fn dhcp_routers(packet: &str) -> impl Iterator<Item = Ipv4Addr> {
        packet
            .lines()
            .filter(|s| s.trim_start().starts_with("router (ip_mult):"))
            .filter_map(|s| s.split_once('{')?.1.split('}').next())
            .flat_map(|s| s.split([',', ' ', '\t']))
            .filter_map(|s| s.parse().ok())
    }
    fn protect_error(&mut self, error: anyhow::Error) -> anyhow::Error {
        match self.arm(None) {
            Ok(_) => error,
            Err(arm) => error.context(format!("could not verify fallback protection ({arm:#})")),
        }
    }
    fn gateway(&mut self, current: Option<&Route>) -> Result<Option<Ipv4Addr>> {
        let iface = &self.r.wifi_interface;
        let default = current
            .filter(|r| !r.reject && r.interface == *iface)
            .and_then(|r| r.gateway.parse::<Ipv4Addr>().ok());
        if default.is_none() {
            self.arm(None)?;
        }
        let packet = self.lease().unwrap_or_default();
        let candidates = Self::dhcp_routers(&packet)
            .chain(default)
            .chain([self.r.wifi_gateway]);
        let mut error = None;
        for ip in candidates {
            let result = (|| -> Result<bool> {
                let out = self.h.exec(&[ROUTE, "-n", "get", &ip.to_string()], 8)?;
                if absent(&out) {
                    return Ok(false);
                }
                let (r, via) = parse(&out.ok()?)?;
                Ok(!r.reject
                    && r.interface == *iface
                    && (!via || (current == Some(&r) && r == self.r.wireless(ip))))
            })();
            match result {
                Ok(true) => return Ok(Some(ip)),
                Err(e) => error = Some(e),
                _ => {}
            }
        }
        if let Some(e) = error {
            return Err(self.protect_error(e));
        }
        Ok(None)
    }
    fn verify_rebound(&self, gw: Ipv4Addr) -> Result<Blocks> {
        let iface = &self.r.wifi_interface;
        ensure!(
            self.h.wifi_ready(iface)? && Self::dhcp_routers(&self.lease()?).any(|ip| ip == gw),
            "Wi-Fi lease changed"
        );
        let (direct, via) = parse(&self.h.run(&[ROUTE, "-n", "get", &gw.to_string()])?)?;
        ensure!(
            !via && !direct.reject && direct.interface == *iface,
            "Wi-Fi router is not directly reachable"
        );
        let expected = Block {
            gateway: gw,
            interface: iface.clone(),
        };
        for i in 0..2 {
            ensure!(
                self.sample(i)? == Route::from(&expected),
                "unexpected fallback sample"
            );
        }
        self.default_is(&self.r.wireless(gw))?;
        let table = self.h.blocks()?;
        ensure!(
            table.iter().all(|b| b.as_ref() == Some(&expected)),
            "expected both Wi-Fi reject routes"
        );
        Ok(table)
    }
    pub(super) fn verify_0513(&self) -> Result<Ipv4Addr> {
        ensure!(
            self.h.run(&[BIN, "version"])?.trim() == "network-domain-engine 0.5.13",
            "requires installed 0.5.13"
        );
        let current = lookup(self.h, "default")?.context("no default route")?;
        let gw = current.gateway.parse()?;
        self.verify_rebound(gw)?;
        let old = self.h.exec(&[BIN, "inspect-blocks"], 8)?;
        ensure!(
            old.code == 1 && old.err.trim() == "invalid mask" && old.out.is_empty(),
            "legacy mask failure not reproduced"
        );
        Ok(gw)
    }
    pub(super) fn recover_0513(&mut self) -> Result<()> {
        let gw = self.verify_0513()?;
        let record = serde_json::to_vec(&self.receipt([true; 2])?)?;
        let before = self.verify_rebound(gw)?;
        atomic(self.file, &record, 0o600, true)
            .context("cannot create recovery receipt; existing files must be preserved")?;
        self.withdraw(gw, before)
    }
    pub fn restore(&self, current: Option<&Route>, want: &Route) -> Result<()> {
        let read = || lookup(self.h, "default");
        let now = read()?;
        if now.as_ref() == Some(want) {
            return Ok(());
        }
        ensure!(now.as_ref() == current, "default changed before repair");
        if let Some(old) = current {
            let change = self.h.exec(
                &[
                    ROUTE,
                    "-n",
                    "change",
                    "default",
                    &want.gateway,
                    "-ifp",
                    &want.interface,
                ],
                8,
            );
            let new = read()?;
            if new.as_ref() == Some(want) {
                return Ok(());
            }
            change?;
            if let Some(new) = new {
                ensure!(
                    new == *old
                        && !old.gateway.is_empty()
                        && (old.reject
                            || old.interface != self.r.wifi_interface
                            || want.interface != self.r.wifi_interface),
                    "preserving current default"
                );
                self.h
                    .run(&[ROUTE, "-n", "delete", "default", &old.gateway])?;
                if let Some(other) = read()? {
                    ensure!(other == *want, "new default present");
                    return Ok(());
                }
            }
        }
        let _ = self.h.run(&[
            ROUTE,
            "-n",
            "add",
            "default",
            &want.gateway,
            "-ifp",
            &want.interface,
        ]);
        ensure!(read()?.as_ref() == Some(want), "default route not restored");
        Ok(())
    }
    pub fn foreign(&mut self) -> Result<bool> {
        let path = self.file.with_extension("wifi");
        let _transaction = match lock(&path, false)? {
            Some(file) => file,
            None => {
                self.h.wait(Duration::from_millis(50))?;
                exclusive(path)?
            }
        };
        let ready = self.h.wifi_ready(&self.r.wifi_interface);
        let up = ready.as_ref().is_ok_and(|v| *v);
        if !up {
            self.block(None)?;
            ready?;
        }
        let current = lookup(self.h, "default").map_err(|e| self.protect_error(e))?;
        let gw = if up {
            self.gateway(current.as_ref())?
        } else {
            None
        };
        if let Some(gw) = gw {
            let want = self.r.wireless(gw);
            if current.as_ref() != Some(&want) {
                self.block(Some(gw))?;
                self.restore(current.as_ref(), &want)?;
            }
            self.unblock(gw)?;
            Ok(true)
        } else {
            if up {
                self.block(None)?;
            }
            if self.r.wired_ready(self.h)? {
                self.restore(current.as_ref(), &self.r.wired())?;
            }
            Ok(false)
        }
    }
    fn ready(&mut self) -> Result<()> {
        self.foreign()?;
        ensure!(self.r.wired_ready(self.h)?, "wired network not ready");
        Ok(())
    }
    pub(super) fn wait_ready(&mut self, report: impl FnOnce(&anyhow::Error)) -> Result<()> {
        running()?;
        let Err(first) = self.ready() else {
            return Ok(());
        };
        report(&first);
        for _ in 0..20 {
            running()?;
            if self.ready().is_ok() {
                return Ok(());
            }
            self.h.wait(Duration::from_secs(3))?;
        }
        self.ready().context("network unavailable after 60 seconds")
    }
}

pub(super) fn prefix_arg(p: addresses::Prefix) -> (&'static str, String) {
    let ip = Ipv4Addr::from(p.0);
    if p.0 == p.1 {
        ("-host", ip.to_string())
    } else {
        ("-net", cidr(p))
    }
}
pub(super) fn cidr(p: addresses::Prefix) -> String {
    format!("{}/{}", Ipv4Addr::from(p.0), (p.0 ^ p.1).leading_zeros())
}
pub(super) fn pending() -> bool {
    !matches!(fs::symlink_metadata(PENDING),Err(e) if e.kind()==io::ErrorKind::NotFound)
}
pub(super) fn ensure_host(h: &dyn Host, ip: &str, want: &Route) -> Result<bool> {
    let before = lookup(h, ip)?;
    if before.as_ref() == Some(want) {
        return Ok(false);
    }
    let args = |action: &str| {
        h.exec(
            &[
                ROUTE,
                "-n",
                action,
                "-host",
                ip,
                &want.gateway,
                "-ifp",
                &want.interface,
            ],
            8,
        )
    };
    let added = args("add");
    let after = lookup(h, ip)?;
    if after.as_ref() == Some(want) {
        return Ok(true);
    }
    if before == after && added.as_ref().is_ok_and(|v| v.suffix("File exists")) {
        let _ = args("change");
        if lookup(h, ip)?.as_ref() == Some(want) {
            return Ok(true);
        }
    }
    bail!("host route verification failed for {ip}")
}
#[derive(Default)]
pub(super) struct Policy {
    signature: Option<[Signature; 2]>,
    ranges: crate::rules::Ranges,
}
#[derive(Eq, PartialEq, Clone, Copy)]
pub(super) struct Signature(u64, u64, i64, i64, i64, i64, u64);
impl Signature {
    pub fn read(path: &str) -> Result<Self> {
        let m = fs::symlink_metadata(path)?;
        ensure!(
            m.is_file() && m.nlink() == 1 && m.len() <= 4 << 20,
            "invalid route policy"
        );
        Ok(Self(
            m.dev(),
            m.ino(),
            m.mtime(),
            m.mtime_nsec(),
            m.ctime(),
            m.ctime_nsec(),
            m.len(),
        ))
    }
}
impl Policy {
    pub fn allows(&mut self, paths: [&str; 2], ip: Ipv4Addr) -> Result<bool> {
        if !addresses::public_network(ip, 32) {
            return Ok(false);
        }
        let sig = || -> Result<_> { Ok([Signature::read(paths[0])?, Signature::read(paths[1])?]) };
        let current = sig()?;
        if self.signature != Some(current) {
            self.signature = None;
            let mut ranges = crate::rules::Ranges::default();
            let mut buf = crate::config::InputBuffer::new(4 << 20)?;
            for file in paths {
                let (input, _) = open_input(Path::new(file), 4 << 20, None)?;
                let data = buf.read(input, "file exceeds limit")?;
                ensure!(data.is_ascii(), "non-ASCII policy");
                addresses::append_prefixes(data, &mut ranges.0)?;
            }
            ensure!(sig()? == current, "policy changed during read");
            ranges.merge();
            self.ranges = ranges;
            self.signature = Some(current);
        }
        Ok(self.ranges.contains(ip))
    }
    fn verify_wired(
        &mut self,
        h: &dyn Host,
        r: &Routes,
        queries: &mut crate::rejects::RouteQueries,
        ip: Ipv4Addr,
    ) -> Result<()> {
        ensure!(self.allows([CHINA, EXTRA], ip)?, "outside domestic policy");
        ensure!(
            h.confirms_wired(queries, ip, r) || lookup(h, &ip.to_string())? == Some(r.wired()),
            "wired route not confirmed"
        );
        Ok(())
    }
    pub fn bind(
        &mut self,
        h: &dyn Host,
        r: &Routes,
        queries: &mut crate::rejects::RouteQueries,
        ip: Ipv4Addr,
        scan: bool,
    ) -> Result<bool> {
        let Some(_guard) = lock(BIND_LOCK, true)? else {
            return Ok(false);
        };
        if pending() || !self.allows([CHINA, EXTRA], ip)? {
            return Ok(false);
        }
        if h.confirms_wired(queries, ip, r) {
            return Ok(false);
        }
        let ip = ip.to_string();
        let changed = ensure_host(h, &ip, &r.wired())?;
        if changed && scan {
            let _ = h.run(&[
                ROUTE,
                "-n",
                "delete",
                "-host",
                "-ifscope",
                &r.wifi_interface,
                &ip,
                &r.wifi_gateway.to_string(),
            ]);
        }
        Ok(changed)
    }
}
#[derive(Default)]
struct Scan {
    unavailable: usize,
    unverified: usize,
    failed_bindings: usize,
}

impl Scan {
    fn targets(
        &mut self,
        domain: &str,
        answer: Result<Answer>,
        mut verify: impl FnMut(Ipv4Addr) -> Result<()>,
        mut warn: impl FnMut(String),
    ) -> Vec<Ipv4Addr> {
        let answer = match answer {
            Ok(answer) if !answer.ips.is_empty() => answer,
            other => {
                self.unavailable += 1;
                let reason = other
                    .err()
                    .map(|e| format!("{e:#}"))
                    .unwrap_or_else(|| "no IPv4 answers".into());
                warn(format!(
                    "domain lookup unavailable domain={domain} error={reason}"
                ));
                return Vec::new();
            }
        };
        if !answer.verify_only {
            return answer.ips;
        }
        for ip in answer.ips {
            if let Err(e) = verify(ip) {
                self.unverified += 1;
                warn(format!(
                    "route failed {domain} {ip} source={YK_STATIC} {e:#}"
                ));
            }
        }
        Vec::new()
    }

    fn needs_rebuild(&self) -> bool {
        self.failed_bindings != 0
    }

    fn finish(&self) -> Result<()> {
        ensure!(
            self.unavailable == 0 && self.unverified == 0 && !self.needs_rebuild(),
            "domestic scan incomplete: DNS failures={}, unverified routes={}, binding failures={}",
            self.unavailable,
            self.unverified,
            self.failed_bindings
        );
        Ok(())
    }
}

fn scan(h: &Mac, r: &Routes, mut on_lookup: impl FnMut()) -> Result<Scan> {
    let mut policy = Policy::default();
    let mut queries = crate::rejects::RouteQueries::default();
    let mut report = Scan::default();
    let resolver = Resolver {
        host: h,
        dns: r.dns,
        wired: &r.wired_interface,
        options: None,
    };
    let names = domains::lines(DOMAINS)?;
    ensure!(
        (1..=256).contains(&names.len()),
        "invalid domestic domain list"
    );
    for domain in names {
        running()?;
        let end = Instant::now() + Duration::from_secs(6);
        let result = resolver.lookup(&domain, end, &mut on_lookup);
        running()?;
        on_lookup();
        let ips = report.targets(
            &domain,
            result,
            |ip| {
                on_lookup();
                policy.verify_wired(h, r, &mut queries, ip)
            },
            |message| log(GUARD_LOG, message),
        );
        for ip in ips {
            match policy.bind(h, r, &mut queries, ip, true) {
                Ok(true) => log(
                    GUARD_LOG,
                    format!("domestic route restored domain={domain} ip={ip}"),
                ),
                Ok(false) => {}
                Err(e) => {
                    report.failed_bindings += 1;
                    log(GUARD_LOG, format!("route failed {domain} {ip} {e}"));
                }
            }
        }
    }
    Ok(report)
}
pub(super) fn fixed(
    h: &dyn Host,
    r: &Routes,
    extra: &str,
    sample: Option<Ipv4Addr>,
) -> Result<bool> {
    let extra = addresses::prefixes(&load(extra, 4 << 20, None)?)?;
    let want = r.wired();
    for ip in addresses::HEALTH
        .into_iter()
        .chain(extra.into_iter().map(|p| Ipv4Addr::from(p.0)))
        .chain(sample)
    {
        if lookup(h, &ip.to_string())
            .with_context(|| format!("check domestic route {ip}"))?
            .as_ref()
            != Some(&want)
        {
            return Ok(false);
        }
    }
    Ok(true)
}
pub(super) fn ensure_dns(h: &dyn Host, c: &Service) -> Result<()> {
    let r = &c.routes;
    let ip = r.dns.to_string();
    let services = h.run(&[NETSETUP, "-listallnetworkservices"])?;
    let restore = |name: &str| -> Result<()> {
        if services.lines().any(|v| v == name)
            && !h
                .run(&[NETSETUP, "-getdnsservers", name])
                .is_ok_and(|v| v.trim() == ip)
        {
            h.run(&[NETSETUP, "-setdnsservers", name, &ip])
                .with_context(|| format!("could not restore DNS {name}"))?;
        }
        Ok(())
    };
    combine_checks([restore(&r.wifi_service), restore(&r.wired_service)])
}
fn dns_ready(h: &dyn Host, c: &Service) -> Result<()> {
    for i in 0..3 {
        if h.run(&[
            "/usr/bin/dig",
            "+time=2",
            "+tries=1",
            "+norecurse",
            "+noall",
            "+comments",
            "A",
            &format!("@{}", c.routes.dns),
            "localhost.",
        ])
        .is_ok_and(|s| {
            s.lines().any(|l| {
                l.starts_with(";; flags:")
                    && l.trim_start_matches(";; flags:")
                        .split(';')
                        .next()
                        .unwrap_or("")
                        .split_whitespace()
                        .any(|f| f == "qr")
            })
        }) {
            return Ok(());
        }
        if i == 0 {
            let reset = (|| -> Result<()> {
                let label = if c.version == 2 {
                    service::trusted(BIN, 0o755)?;
                    h.run(&[BIN, "check-service", "-c", CFG])?;
                    DNS_LABEL
                } else {
                    service::trusted(EXTERNAL, 0o555)?;
                    h.run(&[EXTERNAL, "--test", &format!("--conf-file={DNS}")])?;
                    LEGACY_DNS
                };
                h.run(&[LAUNCH, "kickstart", "-k", &format!("system/{label}")])?;
                Ok(())
            })();
            if let Err(e) = reset {
                log(GUARD_LOG, format!("DNS recovery refused or failed: {e}"));
            }
        }
        h.wait(Duration::from_secs(2))?;
    }
    bail!("local DNS unavailable")
}
fn marker(paths: [&str; 2]) -> Result<bool> {
    let mut pending = false;
    for path in paths {
        if let Some(m) = optional(fs::symlink_metadata(path).map_err(Into::into))? {
            regular(&m, 0o600, uid())?;
            pending = true;
        }
    }
    Ok(pending)
}
pub(super) fn recover_0513(h: &Mac, c: &Service) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(75);
    let _guard = loop {
        if let Some(lock) = record_lock(GUARD_LOCK)? {
            break lock;
        }
        ensure!(Instant::now() < deadline, "network guard busy");
        h.wait(Duration::from_secs(1))?;
    };
    ensure!(c.version == 2, "native service required");
    c.installed()?;
    let guard = c
        .jobs()
        .into_iter()
        .find(|j| j.label() == GUARD)
        .context("missing guard definition")?;
    ensure!(
        service::parent().inspect(h)? && guard.inspect(h)?,
        "installed service and guard required"
    );
    Guard::new(h, &c.routes, Path::new(RECEIPT)).recover_0513()?;
    log(
        GUARD_LOG,
        "administrator recovered 0.5.13 Wi-Fi reject routes",
    );
    Ok(())
}
pub(super) fn guard(h: &Mac, c: &Service) -> Result<()> {
    let Some(_guard) = record_lock(GUARD_LOCK)? else {
        return Ok(());
    };
    let r = &c.routes;
    let mut g = Guard::new(h, r, Path::new(RECEIPT));
    g.wait_ready(|e| log(GUARD_LOG, format!("network readiness check failed: {e:#}")))?;
    let dns = ensure_dns(h, c).inspect_err(|e| log(GUARD_LOG, format!("{e:#}")));
    dns_ready(h, c)?;
    let fixed = fixed(h, r, EXTRA, Some(addresses::GUARD));
    let mut checked = Instant::now();
    let mut wifi = Ok(());
    let scan = scan(h, r, || {
        if checked.elapsed() >= Duration::from_secs(2) {
            if let Err(e) = g.foreign() {
                log(GUARD_LOG, format!("Wi-Fi check during scan failed: {e}"));
                wifi = Err(e.context("Wi-Fi check during scan failed"));
            }
            checked = Instant::now();
        }
    });
    running()?;
    if matches!(fixed, Ok(false)) || scan.as_ref().is_ok_and(Scan::needs_rebuild) {
        private(MARKER)?;
    }
    g.foreign()?;
    if (marker([MARKER, ACTIVE])? || update::due())
        && service::Launch::read(h, ROUTES)?.is_none_or(|j| j.state != "running")
    {
        h.run(&[LAUNCH, "kickstart", &format!("system/{ROUTES}")])?;
    }
    g.foreign()?;
    combine_checks([
        fixed.and_then(|matches| {
            ensure!(matches, "domestic route drift, rebuild requested");
            Ok(())
        }),
        scan.and_then(|report| report.finish()),
        dns,
        wifi,
    ])
}

fn pass(m: &str, active: &str, work: impl FnOnce() -> Result<Scan>) -> Result<()> {
    marker([m, active])?;
    if optional(fs::rename(m, active).map_err(Into::into))?.is_none() {
        private(active)?;
    }
    let result = work();
    if result.as_ref().is_ok_and(|report| !report.needs_rebuild()) {
        fs::remove_file(active)?;
    } else if !Path::new(m).try_exists()? {
        fs::rename(active, m)?;
    }
    result?.finish()
}
pub(super) fn rebuild(h: &Mac, c: &Service) -> Result<()> {
    let Some(_guard) = record_lock(CHINA_LOCK)? else {
        return Ok(());
    };
    let r = &c.routes;
    if pending() {
        update::sync(h, r)?;
    }
    let mut prefixes = vec![];
    for p in [CHINA, EXTRA] {
        prefixes.extend(addresses::prefixes(&load(p, 4 << 20, None)?)?);
    }
    for n in 0..=24 {
        if r.wired_ready(h).unwrap_or(false) {
            break;
        }
        ensure!(n < 24, "wired network not ready after 120 seconds");
        h.wait(Duration::from_secs(5))?;
    }
    if !marker([MARKER, ACTIVE])? && fixed(h, r, EXTRA, None)? {
        if update::due()
            && let Err(e) = update::sync(h, r)
        {
            log(CHINA_LOG, format!("address update deferred: {e}"));
            if pending() {
                return Err(e);
            }
        }
        return scan(h, r, || {})?.finish();
    }
    pass(MARKER, ACTIVE, || {
        let gw = r.wired_gateway.to_string();
        let mut failed = 0;
        for &p in &prefixes {
            running()?;
            let (kind, ip) = prefix_arg(p);
            let _ = h.run(&[
                ROUTE,
                "-n",
                "delete",
                kind,
                "-ifscope",
                &r.wifi_interface,
                &ip,
                &gw,
            ]);
            let _ = h.run(&[ROUTE, "-n", "delete", kind, &ip, &gw]);
            if h.run(&[
                ROUTE,
                "-n",
                "add",
                kind,
                &ip,
                &gw,
                "-ifp",
                &r.wired_interface,
            ])
            .is_err()
            {
                failed += 1;
            }
        }
        let report = scan(h, r, || {})?;
        log(
            CHINA_LOG,
            format!(
                "domestic rebuild completed prefixes={} failures={failed}",
                prefixes.len()
            ),
        );
        ensure!(failed == 0, "{failed} domestic route additions failed");
        running()?;
        Ok(report)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use domains::YK_ROOT;

    #[test]
    fn route_rebuild_retries_and_preserves_arrivals_during_pass() -> Result<()> {
        let dir = super::super::tests::tmp()?;
        let [pending, active] =
            ["requested", "active"].map(|n| dir.path().join(n).display().to_string());
        private(&pending)?;
        assert!(pass(&pending, &active, || bail!("failure")).is_err());
        assert!(Path::new(&pending).exists());
        pass(&pending, &active, || {
            private(&pending)?;
            Ok(Scan::default())
        })?;
        assert!(marker([&pending, &active])?);
        pass(&pending, &active, || Ok(Scan::default()))?;
        assert!(!marker([&pending, &active])?);
        private(&active)?;
        pass(&pending, &active, || Ok(Scan::default()))?;
        assert!(!marker([&pending, &active])?);
        Ok(())
    }

    #[test]
    fn incomplete_scan_fails_but_only_failed_bindings_requeue_a_rebuild() -> Result<()> {
        let dir = super::super::tests::tmp()?;
        let [pending, active] =
            ["requested", "active"].map(|n| dir.path().join(n).display().to_string());
        for (unavailable, unverified, failed_bindings) in
            [(1, 0, 0), (0, 1, 0), (0, 0, 1), (1, 1, 1)]
        {
            private(&pending)?;
            let error = pass(&pending, &active, || {
                Ok(Scan {
                    unavailable,
                    unverified,
                    failed_bindings,
                })
            })
            .unwrap_err();
            assert!(error.to_string().contains("domestic scan incomplete"));
            assert_eq!(Path::new(&pending).exists(), failed_bindings != 0);
            assert!(!Path::new(&active).exists());
        }
        Ok(())
    }

    #[test]
    fn ykimg_substitute_is_checked_in_full_and_never_bound() {
        let ips = [1, 2, 3].map(|n| Ipv4Addr::new(1, 1, 1, n));
        for bad in [None, Some(ips[1])] {
            let mut seen = Vec::new();
            let mut warnings = Vec::new();
            let mut report = Scan::default();
            let targets = report.targets(
                YK_ROOT,
                Ok(Answer {
                    ips: ips.to_vec(),
                    verify_only: true,
                }),
                |ip| {
                    seen.push(ip);
                    ensure!(Some(ip) != bad, "route drift");
                    Ok(())
                },
                |msg| warnings.push(msg),
            );
            assert!(targets.is_empty());
            assert_eq!(seen, ips);
            assert_eq!(report.finish().is_err(), bad.is_some());
            assert!(!report.needs_rebuild());
            assert_eq!(warnings.len(), usize::from(bad.is_some()));
            if let Some(ip) = bad {
                assert!(warnings[0].contains(&format!("{ip} source=static.ykimg.com route drift")));
            }
        }
    }

    #[test]
    fn ykimg_and_regular_domains_keep_real_answers_and_lookup_warnings() {
        let ip = Ipv4Addr::new(1, 1, 1, 1);
        for name in [YK_ROOT, "example.org"] {
            let mut warnings = Vec::new();
            let mut report = Scan::default();
            let mut scan = |answer| {
                report.targets(
                    name,
                    answer,
                    |_| panic!("unexpected substitute"),
                    |msg| warnings.push(msg),
                )
            };
            assert_eq!(
                scan(Ok(Answer {
                    ips: vec![ip],
                    verify_only: false
                })),
                [ip]
            );
            assert!(scan(Ok(Answer::default())).is_empty());
            assert!(scan(Err(anyhow::anyhow!("timeout"))).is_empty());
            assert!(report.finish().is_err());
            assert_eq!(report.unavailable, 2);
            assert!(!report.needs_rebuild());
            assert_eq!(warnings.len(), 2);
            assert!(warnings.iter().all(|msg| msg.starts_with(&format!("domain lookup unavailable domain={name}"))));
            if name == YK_ROOT {
                assert!(warnings[1].contains("timeout"));
            }
        }
    }

    #[test]
    #[ignore = "read-only DNS and wired route check on an installed Mac"]
    fn live_ykimg_scan() -> Result<()> {
        let h = Mac::new()?;
        let mut r = super::super::tests::config().routes;
        r.wired_interface = crate::config::Config::load(Path::new(PROXY))?
            .domestic
            .interface;
        r.dns = h
            .run(&["/usr/sbin/ipconfig", "getifaddr", &r.wired_interface])?
            .trim()
            .parse()?;
        let (wired, via) = parse(&h.run(&[
            ROUTE,
            "-n",
            "get",
            "-ifscope",
            &r.wired_interface,
            "default",
        ])?)?;
        ensure!(
            via && !wired.reject && wired.interface == r.wired_interface,
            "no wired default"
        );
        r.wired_gateway = wired.gateway.parse()?;
        let mut policy = Policy::default();
        let mut queries = crate::rejects::RouteQueries::default();
        let start = Instant::now();
        let resolver = Resolver {
            host: &h,
            dns: r.dns,
            wired: &r.wired_interface,
            options: None,
        };
        let answer = resolver.lookup(YK_ROOT, start + Duration::from_secs(6), || {})?;
        let count = answer.ips.len();
        let mut checked = 0;
        let mut warnings = Vec::new();
        let mut report = Scan::default();
        let targets = report.targets(
            YK_ROOT,
            Ok(answer),
            |ip| {
                policy.verify_wired(&h, &r, &mut queries, ip)?;
                checked += 1;
                Ok(())
            },
            |msg| warnings.push(msg),
        );
        println!(
            "answers={count} wired={checked} warnings={warnings:?} targets={} elapsed_ms={}",
            targets.len(),
            start.elapsed().as_millis()
        );
        report.finish()?;
        assert!(warnings.is_empty());
        assert_eq!(checked + targets.len(), count);
        Ok(())
    }
}
