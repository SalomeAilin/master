use super::*;
use activation::{Listeners, Networks};
use journal::Journal;
use std::{net::SocketAddr, sync::Arc};
use tokio::{
    net::{TcpListener, UdpSocket},
    signal::unix::{SignalKind, signal},
    sync::{Mutex, Semaphore},
};
use wire::{Input, parse};

const MAX_CONCURRENT: usize = 64;
const SEND: Duration = Duration::from_secs(2);

struct Server {
    resolver: Rc<Resolver>,
    allowed: Networks,
    journal: Arc<Mutex<Journal>>,
    queries: Semaphore,
    clients: Arc<Semaphore>,
}

impl Server {
    async fn answer(&self, input: Input, peer: SocketAddr, udp: bool) -> Result<Option<Vec<u8>>> {
        let q = match input {
            Input::Ignore => return Ok(None),
            Input::Error(data) => return Ok(Some(data)),
            Input::Query(q) => q,
        };
        let Ok(_slot) = self.queries.try_acquire() else {
            return Ok(Some(reply(&q, ServFail).to_vec()?));
        };
        let start = Instant::now();
        let result = timeout(Duration::from_secs(6), self.resolver.resolve(&q))
            .await
            .context("DNS resolution timeout")
            .and_then(|v| v);
        let (a, error) = match result {
            Ok(a) => (a, None),
            Err(e) => (Answer::local(&reply(&q, ServFail))?, Some(e.to_string())),
        };
        Journal::record(
            &self.journal,
            &q,
            &a,
            peer,
            start.elapsed(),
            error.as_deref(),
        )
        .await?;
        Ok(Some(a.packet.render(&q, a.age, udp)?))
    }

    async fn udp(self: Rc<Self>, sock: UdpSocket) -> Result<()> {
        let sock = Rc::new(sock);
        let mut tasks = JoinSet::new();
        let mut data = [0; 4097];
        loop {
            let (n, peer) = tokio::select! {
                biased;
                Some(done)=tasks.join_next()=>{done?;continue;}
                packet=sock.recv_from(&mut data)=>packet?,
            };
            if n >= data.len() || !self.allowed.allows(peer) {
                continue;
            }
            let Ok(input) = parse(&data[..n]) else {
                continue;
            };
            if matches!(input, Input::Ignore) {
                continue;
            }
            if tasks.len() >= MAX_CONCURRENT {
                if let Input::Query(q) = input
                    && let Ok(fail) = reply(&q, ServFail).to_vec()
                {
                    let _ = sock.try_send_to(&fail, peer);
                }
                continue;
            }
            let (s, socket) = (self.clone(), sock.clone());
            tasks.spawn_local(async move {
                if let Ok(Some(out)) = s.answer(input, peer, true).await {
                    let _ = timeout(SEND, socket.send_to(&out, peer)).await;
                }
            });
        }
    }

    async fn connection(&self, mut client: TcpStream, peer: SocketAddr) -> Result<()> {
        for _ in 0..32 {
            let bytes = timeout(Duration::from_secs(5), read_frame(&mut client)).await??;
            if let Some(reply) = self.answer(parse(&bytes)?, peer, false).await? {
                timeout(SEND, send_frame(&mut client, &reply)).await??;
            }
        }
        Ok(())
    }

    async fn tcp(self: Rc<Self>, listener: TcpListener) -> Result<()> {
        let mut tasks = JoinSet::new();
        loop {
            let (client, peer) = tokio::select! {
                biased;
                Some(done)=tasks.join_next()=>{done?;continue;}
                result=listener.accept()=>result?,
            };
            if !self.allowed.allows(peer) {
                continue;
            }
            let Ok(slot) = self.clients.clone().try_acquire_owned() else {
                continue;
            };
            let s = self.clone();
            tasks.spawn_local(async move {
                let _slot = slot;
                let _ = s.connection(client, peer).await;
            });
        }
    }
}

pub(super) async fn shutdown() -> Result<()> {
    let mut term = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    tokio::select! {_=term.recv()=>{},_=interrupt.recv()=>{}}
    Ok(())
}

pub(super) async fn serve(
    resolver: Resolver,
    allowed: Networks,
    journal: Journal,
    listeners: Listeners,
    stop: impl Future<Output = Result<()>>,
) -> Result<()> {
    ensure!(
        !listeners.udp.is_empty() && !listeners.tcp.is_empty() && !allowed.0.is_empty(),
        "missing DNS listeners or networks"
    );
    let server = Rc::new(Server {
        resolver: Rc::new(resolver),
        allowed,
        journal: Arc::new(Mutex::new(journal)),
        clients: Arc::new(Semaphore::new(MAX_CONCURRENT)),
        queries: Semaphore::new(MAX_CONCURRENT),
    });
    let mut jobs = JoinSet::new();
    for socket in listeners.udp {
        jobs.spawn_local(server.clone().udp(socket));
    }
    for listener in listeners.tcp {
        jobs.spawn_local(server.clone().tcp(listener));
    }
    let mut probes = server.resolver.probes()?;
    tokio::pin!(stop);
    let result = loop {
        tokio::select! {
            res=&mut stop=>break res,
            Some(res)=jobs.join_next()=>break res?,
            Some(res)=probes.join_next()=>res?,
            _=server.resolver.reclaim()=>{}
        }
    };
    jobs.shutdown().await;
    probes.shutdown().await;
    result
}
