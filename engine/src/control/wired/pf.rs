use super::*;
fn rules(s: &State) -> Result<String> {
    s.validate()?;
    Ok(format!(
        r#"pass out quick on lo0 inet proto tcp from 127.0.0.1 to 127.0.0.1 port = 17891 user = {uid} group = {gid} flags any no state label "wired-app-loopback"
pass in quick on lo0 inet proto tcp from 127.0.0.1 to 127.0.0.1 port = 17891 user = 0 group = 0 flags any no state label "wired-app-root-listener"
block drop in quick on lo0 inet proto tcp from 127.0.0.1 to 127.0.0.1 port = 17891 label "wired-app-deny-server"
pass out quick on lo0 inet proto tcp from 127.0.0.1 port = 17891 to 127.0.0.1 user = 0 group = 0 flags any no state label "wired-app-server-reply"
pass in quick on lo0 inet proto tcp from 127.0.0.1 port = 17891 to 127.0.0.1 user = {uid} group = {gid} flags any no state label "wired-app-client-reply"
pass out quick on {wired} inet proto tcp all user = {uid} group = {gid} flags any no state label "wired-app-wired-tcp-out"
pass in quick on {wired} inet proto tcp all user = {uid} group = {gid} flags any no state label "wired-app-wired-tcp-in"
block drop out quick proto tcp all user = {uid} group = {gid} label "wired-app-deny-tcp"
block drop out quick proto udp all user = {uid} group = {gid} label "wired-app-deny-udp"
block drop in quick proto tcp all user = {uid} group = {gid} label "wired-app-deny-tcp-in"
block drop in quick proto udp all user = {uid} group = {gid} label "wired-app-deny-udp-in"
"#,
        uid = s.uid,
        gid = s.gid,
        wired = s.wired
    ))
}

fn clean(text: &str) -> String {
    text.split('\n')
        .filter(|s| {
            !matches!(
                s.trim(),
                "No ALTQ support in kernel" | "ALTQ related functions disabled"
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}
pub(super) fn call(h: &Mac, args: &[&str], input: &str) -> Result<String> {
    let mut cmd = vec!["/sbin/pfctl"];
    cmd.extend_from_slice(args);
    let r = h.pipe(&cmd, 15, input.as_bytes())?;
    ensure!(
        r.code == 0 && r.out.len() + r.err.len() <= 1 << 20,
        "PF command failed or returned excessive data"
    );
    Ok(clean(&format!("{}{}", r.out, r.err)))
}
fn lines(s: &str) -> impl Iterator<Item = &str> {
    s.lines().map(str::trim).filter(|s| !s.is_empty())
}
fn compact(s: &str) -> String {
    s.replace('"', "")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}
fn same_rules(raw: &str, s: &State, name: &str) -> Result<()> {
    let want = rules(s)?;
    ensure!(
        lines(raw).count() == lines(&want).count(),
        "unexpected PF rule count"
    );
    let normalize =
        |v: &str| format!(" {} ", compact(v)).replace(" flags any no state ", " no state ");
    for (got, expected) in lines(raw).zip(lines(&want)) {
        let actual = normalize(got)
            .replace(" user = root ", " user = 0 ")
            .replace(" group = wheel ", " group = 0 ")
            .replace(&format!(" user = {name} "), &format!(" user = {} ", s.uid));
        ensure!(actual == normalize(expected), "private PF rules changed");
    }
    Ok(())
}
fn translations(text: &str) -> Result<()> {
    for l in lines(text) {
        let rule = compact(l);
        let mut parts = rule.split_whitespace();
        ensure!(
            matches!(
                parts.next(),
                Some("nat-anchor" | "rdr-anchor" | "binat-anchor")
            ) && parts.clone().next().is_some()
                && !parts.any(|f| f == "pass"),
            "unexpected PF translation"
        );
    }
    Ok(())
}
fn permissible(anchor: &str, rule: &str) -> bool {
    if anchor == "com.apple/250.ApplicationFirewall"
        && matches!(
            rule.split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .as_str(),
            "scrub in all fragment reassemble"
                | "block drop in quick inet proto icmp all icmp-type echoreq"
                | "block drop in quick inet6 proto ipv6-icmp all icmp6-type echoreq"
        )
    {
        return true;
    }
    let text = compact(rule);
    let mut parts = text.split_whitespace();
    matches!(parts.next(), Some("block" | "anchor"))
        && !parts.any(|s| {
            matches!(
                s,
                "quick" | "route-to" | "reply-to" | "dup-to" | "divert-to" | "skip" | "floating"
            )
        })
}
#[derive(Default)]
struct Inventory {
    root: String,
    interfaces: String,
    nat: String,
    states: String,
    anchors: HashMap<String, (String, String)>,
}
impl Inventory {
    fn read(h: &Mac) -> Result<Self> {
        let get = |args: &[&str]| call(h, args, "");
        let mut data = Self {
            root: get(&["-sr"])?,
            nat: get(&["-sn"])?,
            interfaces: get(&["-v", "-s", "Interfaces"])?,
            states: get(&["-ss"])?,
            ..Default::default()
        };
        let mut queue = vec!["com.apple".to_owned()];
        while let Some(a) = queue.pop() {
            if data.anchors.contains_key(&a) {
                continue;
            }
            ensure!(
                data.anchors.len() < 128 && a.matches('/').count() <= 8,
                "PF anchor inventory exceeds limit"
            );
            let entry = (get(&["-a", &a, "-sr"])?, get(&["-a", &a, "-sn"])?);
            let prefix = format!("{a}/");
            for child in lines(&get(&["-a", &a, "-s", "Anchors"])?) {
                let child = child.trim_matches('"');
                let id = child.strip_prefix(&prefix).unwrap_or(child);
                ensure!(
                    queue.len() < 128
                        && !id.is_empty()
                        && !matches!(id, "." | "..")
                        && id
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b)),
                    "invalid PF child anchor"
                );
                queue.push(format!("{prefix}{id}"));
            }
            data.anchors.insert(a, entry);
        }
        Ok(data)
    }
    fn validate(&self, wired: &str) -> Result<&str> {
        let root: Vec<_> = lines(&self.root).map(compact).collect();
        ensure!(
            root == ["anchor com.apple/* all"]
                || root
                    == [
                        "scrub-anchor com.apple/* all fragment reassemble",
                        "anchor com.apple/* all"
                    ],
            "unsupported PF root"
        );
        let devices = |id: &str| self.interfaces.split_whitespace().any(|v| v == id);
        ensure!(
            !self.interfaces.to_ascii_lowercase().contains("skip")
                && devices("lo0")
                && devices(wired),
            "incomplete PF coverage"
        );
        ensure!(
            self.states.trim().is_empty(),
            "unattributed PF states present"
        );
        translations(&self.nat)?;
        let mut own = "";
        for (label, (filters, nat)) in &self.anchors {
            translations(nat)?;
            if label == ANCHOR {
                ensure!(nat.trim().is_empty(), "unexpected private translation");
                own = filters.as_str();
            } else {
                ensure!(
                    lines(filters).all(|l| permissible(label, l)),
                    "unsupported PF filter in {label}"
                );
            }
        }
        Ok(own)
    }
}
pub(super) fn empty(h: &Mac, s: &State) -> Result<()> {
    ensure!(
        Inventory::read(h)?.validate(&s.wired)?.trim().is_empty(),
        "private PF anchor already in use"
    );
    Ok(())
}
pub(super) fn enable(h: &Mac, s: &mut State, name: &str) -> Result<()> {
    let r = call(h, &["-E"], "")?;
    let token = r
        .lines()
        .find_map(|l| {
            l.trim()
                .strip_prefix("Token")
                .and_then(|t| t.trim_start().strip_prefix(':'))
                .map(str::trim)
        })
        .context("PF token missing")?;
    ensure!(
        !token.is_empty() && token.bytes().all(|c| c.is_ascii_digit()),
        "PF token invalid"
    );
    s.token = token.into();
    s.phase("enabled")?;
    empty(h, s)?;
    call(h, &["-a", ANCHOR, "-f", "-"], &rules(s)?)?;
    let actual = call(h, &["-a", ANCHOR, "-sr"], "")?;
    same_rules(&actual, s, name)?;
    s.digest = sha(actual.as_bytes());
    s.phase("barrier")?;
    verify(h, s, name)
}
fn token_in(text: &str, token: &str) -> bool {
    !token.is_empty()
        && text
            .split(|c: char| !c.is_ascii_digit())
            .any(|n| n == token)
}
pub(super) fn barrier(h: &Mac, s: &State, name: &str) -> Result<bool> {
    let data = Inventory::read(h)?;
    let actual = data.validate(&s.wired)?;
    if actual.is_empty() && s.releasing() {
        return Ok(false);
    }
    ensure!(
        !actual.is_empty() && sha(actual.as_bytes()) == s.digest,
        "PF barrier is missing or changed"
    );
    same_rules(actual, s, name)?;
    Ok(true)
}
pub(super) fn verify(h: &Mac, s: &State, name: &str) -> Result<()> {
    ensure!(
        barrier(h, s, name)?
            && call(h, &["-s", "info"], "")?.contains("Status: Enabled")
            && token_in(&call(h, &["-s", "References"], "")?, &s.token),
        "missing PF barrier or reference"
    );
    Ok(())
}
pub(super) fn release(h: &Mac, s: &mut State, name: &str) -> Result<()> {
    ensure!(
        s.releasing() && !s.digest.is_empty() && !s.token.is_empty(),
        "missing release intent"
    );
    if barrier(h, s, name)? {
        call(h, &["-a", ANCHOR, "-F", "rules"], "")?;
        ensure!(!barrier(h, s, name)?, "anchor remains after clear");
    }
    s.phase("cleared")?;
    if token_in(&call(h, &["-s", "References"], "")?, &s.token) {
        call(h, &["-X", &s.token], "")?;
    }
    s.phase("released")
}
#[test]
fn managed_guard_stays_independent_of_the_extension() -> Result<()> {
    let mut s = State {
        version: 3,
        boot_id: "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE".into(),
        phase: "active".into(),
        ..fixture()
    };
    let original = rules(&s)?;
    s.managed = true;
    let guarded = rules(&s)?;
    assert_eq!(guarded, original);
    for line in guarded.lines().filter(|line| line.starts_with("pass out")) {
        ensure!(
            line.contains(" on lo0 ") && line.contains("17891")
                || line.contains(" on en9 inet proto tcp "),
            "unexpected egress"
        );
    }
    for protocol in ["tcp", "udp"] {
        ensure!(guarded.contains(&format!(
            "block drop out quick proto {protocol} all user = 501 group = 62000 "
        )));
    }
    assert!(same_rules(&guarded.replace("on en9", "on en8"), &s, "example").is_err());
    Ok(())
}
#[test]
fn full_rule_validation_and_token_boundaries() -> Result<()> {
    let s = fixture();
    let generated = rules(&s)?;
    assert_eq!(generated.lines().count(), 11);
    same_rules(
        &generated.replace("user = 501", "user = example"),
        &s,
        "example",
    )?;
    assert!(same_rules(&generated.replace("17891", "17892"), &s, "example").is_err());
    assert!(!token_in("Token: 1234", "123"));
    assert!(token_in("Token: 1234", "1234"));
    let mut inv = Inventory {
        root: "anchor \"com.apple/*\" all".into(),
        interfaces: "lo0 en9".into(),
        ..Default::default()
    };
    inv.validate("en9")?;
    assert!(inv.validate("en").is_err());
    inv.anchors.insert(
        "other".into(),
        ("block quick out all".into(), String::new()),
    );
    assert!(inv.validate("en9").is_err());
    assert!(translations("nat-anchor other pass").is_err());
    Ok(())
}
