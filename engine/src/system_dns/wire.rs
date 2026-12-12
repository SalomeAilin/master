use super::*;
use crate::{addresses::public_network, dns::decode};
use hickory_proto::rr::rdata::svcb::{SVCB, SvcParamValue};
use std::collections::{HashMap, HashSet, VecDeque};

pub(super) fn public(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => public_network(v4, 32),
        IpAddr::V6(v6) => {
            !v6.is_multicast()
                && !v6.is_loopback()
                && !v6.is_unspecified()
                && !v6.is_unique_local()
                && !v6.is_unicast_link_local()
        }
    }
}

fn valid_hints(svc: &SVCB) -> bool {
    svc.svc_params().iter().all(|(_, v)| match v {
        SvcParamValue::Ipv4Hint(ips) => ips.0.iter().all(|ip| public_network(ip.0, 32)),
        SvcParamValue::Ipv6Hint(ips) => ips.0.iter().all(|ip| public(ip.0.into())),
        _ => true,
    })
}

fn filtered(rr: &Record) -> bool {
    if rr.record_type() == RecordType::AAAA {
        return true;
    }
    // Without DNSSEC validation Hickory exposes RRSIG as opaque wire data.
    matches!(rr.data(), RData::Unknown{code,rdata} if u16::from(*code)==46 && rdata.anything().starts_with(&[0,28]))
}

pub(super) fn validate(q: &Message, m: &Message) -> Result<()> {
    ensure!(
        m.id() == q.id()
            && m.message_type() == MessageType::Response
            && m.op_code() == OpCode::Query
            && m.queries() == q.queries()
            && m.signature().is_empty(),
        "mismatched DNS response"
    );
    Ok(())
}

pub(super) fn clean(q: &Message, mut m: Message, max_ttl: u32) -> Result<Message> {
    validate(q, &m)?;
    ensure!(
        !m.truncated() && !matches!(m.response_code(), ServFail | Refused),
        "unusable upstream response"
    );
    for rr in m.all_sections() {
        let valid = match rr.data() {
            RData::A(a) => public_network(a.0, 32),
            RData::SVCB(svc) => valid_hints(svc),
            RData::HTTPS(https) => valid_hints(https),
            _ => true,
        };
        ensure!(valid, "private DNS answer or service hint rejected");
    }
    let mut changed = false;
    for section in [
        Message::answers_mut,
        Message::name_servers_mut,
        Message::additionals_mut,
    ] {
        let records = section(&mut m);
        records.retain_mut(|rr| {
            if filtered(rr) {
                changed = true;
                return false;
            }
            rr.set_ttl(if rr.ttl() > i32::MAX as u32 {
                0
            } else {
                rr.ttl().min(max_ttl)
            });
            true
        });
    }
    if changed {
        m.set_authentic_data(false);
    }
    if m.response_code() == NXDomain || m.answers().is_empty() {
        for rr in m.name_servers_mut() {
            if let RData::SOA(soa) = rr.data() {
                rr.set_ttl(rr.ttl().min(soa.minimum()));
            }
        }
    }
    Ok(m)
}

pub(super) fn reply(q: &Message, code: ResponseCode) -> Message {
    let mut m = Message::new();
    m.set_id(q.id())
        .set_message_type(MessageType::Response)
        .set_response_code(code)
        .set_recursion_available(true)
        .set_recursion_desired(q.recursion_desired())
        .set_checking_disabled(q.checking_disabled())
        .add_queries(q.queries().iter().cloned());
    m
}

pub(super) enum Input {
    Ignore,
    Error(Vec<u8>),
    Query(Box<Message>),
}

fn short_error(bytes: &[u8], code: ResponseCode) -> Input {
    let mut header = vec![0; 12];
    header[..2].copy_from_slice(&bytes[..2]);
    header[2] = 0x80 | (bytes[2] & 0x79);
    header[3] = 0x80 | code.low();
    Input::Error(header)
}

pub(super) fn parse(bytes: &[u8]) -> Result<Input> {
    if bytes.len() < 12 || bytes[2] & 0x80 != 0 {
        return Ok(Input::Ignore);
    }
    if bytes[2] & 0x78 != 0 {
        return Ok(short_error(bytes, NotImp));
    }
    if bytes[4..11] != [0, 1, 0, 0, 0, 0, 0] || bytes[11] > 1 {
        return Ok(short_error(bytes, FormErr));
    }
    let Ok(q) = decode(bytes) else {
        return Ok(short_error(bytes, FormErr));
    };
    if !q.additionals().is_empty() || !q.signature().is_empty() {
        return Ok(Input::Error(reply(&q, Refused).to_vec()?));
    }
    if let Some(opt) = q.extensions()
        && opt.version() != 0
    {
        let mut m = reply(&q, BADVERS);
        let mut e = Edns::new();
        e.set_max_payload(1232);
        m.set_edns(e);
        return Ok(Input::Error(m.to_vec()?));
    }
    Ok(Input::Query(Box::new(q)))
}

// Follow only CNAME edges reachable from the question. An unrelated A record
// must never feed a host route into the DNS observer.
fn addresses(m: &Message) -> Box<[Ipv4Addr]> {
    if m.response_code() != NoError
        || m.answers().is_empty()
        || m.queries()[0].name().iter().any(|l| !safe_label(l))
    {
        return Box::new([]);
    }
    let mut edges: HashMap<&Name, Vec<&Name>> = HashMap::new();
    for r in m.answers() {
        if let RData::CNAME(c) = r.data()
            && r.dns_class() == DNSClass::IN
        {
            edges.entry(r.name()).or_default().push(&c.0);
        }
    }
    let root = m.queries()[0].name();
    let mut names = HashSet::from([root]);
    let mut todo = VecDeque::from([(root, 0)]);
    while let Some((name, level)) = todo.pop_front() {
        if level < 32
            && let Some(next) = edges.get(name)
        {
            for &alias in next {
                if names.insert(alias) {
                    todo.push_back((alias, level + 1));
                }
            }
        }
    }
    let mut seen = HashSet::new();
    m.answers()
        .iter()
        .filter_map(|r| {
            if r.dns_class() == DNSClass::IN
                && names.contains(r.name())
                && let RData::A(a) = r.data()
                && public_network(a.0, 32)
                && seen.insert(a.0)
            {
                Some(a.0)
            } else {
                None
            }
        })
        .take(64)
        .collect()
}

fn lifetime(m: &Message) -> u32 {
    if !matches!(m.response_code(), NoError | NXDomain)
        || m.truncated()
        || m.extensions()
            .as_ref()
            .is_some_and(|o| !o.options().as_ref().is_empty())
        || ((m.response_code() == NXDomain || m.answers().is_empty())
            && !m
                .name_servers()
                .iter()
                .any(|r| matches!(r.data(), RData::SOA(_))))
    {
        return 0;
    }
    m.all_sections().map(Record::ttl).min().unwrap_or(0)
}

// This index is built once, only over our own re-encoded reply. On a hit
// we copy the packet and patch its TTLs without rebuilding a record tree.
fn skip_name(data: &[u8], mut i: usize) -> Result<usize> {
    loop {
        let n = *data.get(i).context("short encoded name")? as usize;
        match n {
            0 => return Ok(i + 1),
            1..=63 => i += n + 1,
            192..=255 => return Ok(i + 2),
            _ => bail!("invalid encoded name"),
        }
    }
}

fn offsets(data: &[u8], count: usize) -> Result<Box<[u16]>> {
    let mut at = skip_name(data, 12)? + 4;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let pos = skip_name(data, at)?;
        let hdr = data.get(pos..pos + 10).context("short encoded record")?;
        ensure!(hdr[..2] != [0, 41], "unexpected OPT in answer");
        out.push(u16::try_from(pos + 4)?);
        at = pos + 10 + usize::from(u16::from_be_bytes([hdr[8], hdr[9]]));
        ensure!(at <= data.len(), "truncated encoded data");
    }
    Ok(out.into_boxed_slice())
}

pub(super) struct Packet {
    wire: Box<[u8]>,
    ttls: Box<[u16]>,
    pub ips: Box<[Ipv4Addr]>,
    pub code: ResponseCode,
    pub ttl: u32,
}

impl Packet {
    pub fn new(m: &Message) -> Result<Self> {
        ensure!(m.queries().len() == 1, "DNS question required");
        let wire = m.to_vec()?.into_boxed_slice();
        ensure!(
            wire.len() <= 65535 && wire[2] & 2 == 0,
            "DNS response too large"
        );
        let ttl = lifetime(m);
        let ttls = if ttl > 0 {
            offsets(&wire, m.all_sections().count())?
        } else {
            Box::default()
        };
        Ok(Self {
            wire,
            ttls,
            ips: addresses(m),
            code: m.response_code(),
            ttl,
        })
    }

    pub fn bytes(&self) -> usize {
        size_of::<Self>() + self.wire.len() + self.ttls.len() * 2 + self.ips.len() * 4
    }

    pub fn render(&self, q: &Message, age: u32, udp: bool) -> Result<Vec<u8>> {
        if udp && self.wire.len() > usize::from(q.max_payload().clamp(512, 1232)) {
            let mut short = reply(q, self.code);
            short
                .set_truncated(true)
                .set_authoritative(self.wire[2] & 4 != 0);
            if let Some(opt) = q.extensions() {
                let mut e = Edns::new();
                e.set_max_payload(1232).set_dnssec_ok(opt.flags().dnssec_ok);
                short.set_edns(e);
            }
            return Ok(short.to_vec()?);
        }
        let mut out = self.wire.to_vec();
        out[..2].copy_from_slice(&q.id().to_be_bytes());
        // The first name follows the header, so the encoder cannot use a
        // backward pointer. Preserve the client's case without shifting bytes.
        let mut i = 12;
        for label in q.queries()[0].name().iter() {
            ensure!(
                out.get(i) == Some(&(label.len() as u8)),
                "DNS label length changed"
            );
            i += 1;
            let bytes = out.get_mut(i..i + label.len()).context("short question")?;
            ensure!(bytes.eq_ignore_ascii_case(label), "DNS question changed");
            bytes.copy_from_slice(label);
            i += label.len();
        }
        ensure!(out.get(i) == Some(&0), "DNS question changed");
        if age > 0 {
            for &offset in &self.ttls {
                let pos = usize::from(offset);
                let value = &mut out[pos..pos + 4];
                let remaining = u32::from_be_bytes(value[..].try_into()?).saturating_sub(age);
                value.copy_from_slice(&remaining.to_be_bytes());
            }
        }
        Ok(out)
    }
}
