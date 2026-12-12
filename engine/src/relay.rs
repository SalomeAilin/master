use std::{
    cell::Cell,
    future::poll_fn,
    io,
    mem::MaybeUninit,
    pin::Pin,
    task::{Context, Poll, ready},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf},
    net::TcpStream,
    time::{Instant, sleep_until},
};

const SMALL: usize = 2048;
const LARGE: usize = 32768;

// Scratch space lives only on the polling thread's stack. A parked tunnel
// owns just the bytes its destination could not accept.
fn forward_ready(
    cx: &mut Context<'_>,
    source: &mut (impl AsyncRead + Unpin),
    dest: &mut (impl AsyncWrite + Unpin),
    limit: usize,
    moved: &Cell<Instant>,
) -> Poll<io::Result<(usize, Vec<u8>)>> {
    let mut space = [MaybeUninit::uninit(); LARGE];
    let mut frame = ReadBuf::uninit(&mut space[..limit]);
    ready!(Pin::new(source).poll_read(cx, &mut frame))?;
    let mut rest = frame.filled();
    while !rest.is_empty() {
        let Poll::Ready(result) = Pin::new(&mut *dest).poll_write(cx, rest) else {
            break;
        };
        let sent = result?;
        if sent == 0 {
            return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
        }
        rest = &rest[sent..];
        moved.set(Instant::now());
    }
    Poll::Ready(Ok((frame.filled().len(), rest.to_vec())))
}

async fn pump(
    mut source: impl AsyncRead + Unpin,
    mut dest: impl AsyncWrite + Unpin,
    moved: &Cell<Instant>,
) -> io::Result<()> {
    let mut limit = SMALL;
    let mut full = false;
    loop {
        let (n, pending) =
            poll_fn(|cx| forward_ready(cx, &mut source, &mut dest, limit, moved)).await?;
        if n == 0 {
            return dest.shutdown().await;
        }
        let mut sent = 0;
        while sent < pending.len() {
            let m = dest.write(&pending[sent..]).await?;
            if m == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            sent += m;
            moved.set(Instant::now());
        }
        if limit == SMALL {
            if full && n == SMALL {
                limit = LARGE;
            }
            full = n == SMALL;
        }
    }
}

pub async fn tunnel(client: BufReader<TcpStream>, mut upstream: TcpStream) -> io::Result<()> {
    // Keep at most one small prefetched frame. Empty slices do not allocate.
    let first = client.buffer().to_vec();
    let mut stream = client.into_inner();
    let (read, write) = stream.split();
    relay((first.as_slice().chain(read), write), upstream.split()).await
}

pub async fn relay(
    client: (impl AsyncRead + Unpin, impl AsyncWrite + Unpin),
    upstream: (impl AsyncRead + Unpin, impl AsyncWrite + Unpin),
) -> io::Result<()> {
    transfer(
        client,
        upstream,
        Duration::from_secs(300),
        Duration::from_secs(30),
    )
    .await
}

async fn transfer(
    (ar, aw): (impl AsyncRead + Unpin, impl AsyncWrite + Unpin),
    (br, bw): (impl AsyncRead + Unpin, impl AsyncWrite + Unpin),
    idle: Duration,
    linger: Duration,
) -> io::Result<()> {
    let moved = Cell::new(Instant::now());
    let upload = pump(ar, bw, &moved);
    let download = pump(br, aw, &moved);
    tokio::pin!(upload, download);
    let (mut sent, mut received) = (false, false);
    let mut half = None;
    // Activity extends the deadline in either direction. Rearm only on expiry
    // or half-close, so a large transfer never allocates a timer per write.
    while !sent || !received {
        let deadline = match half {
            Some(at) if at >= moved.get() => at + linger,
            _ => moved.get() + idle,
        };
        tokio::select! {
            result=&mut upload,if !sent=>{result?;sent=true;half=Some(Instant::now());},
            result=&mut download,if !received=>{result?;received=true;half=Some(Instant::now());},
            _=sleep_until(deadline)=>if moved.get()+idle<=Instant::now() ||
                half.is_some_and(|at|at>=moved.get() && at+linger<=Instant::now()){
                    return Err(io::ErrorKind::TimedOut.into());
                },
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[tokio::test]
    async fn stalled_writes_preserve_the_unsent_tail_in_both_directions() {
        let (mut client, a) = duplex(71);
        let (b, mut server) = duplex(337);
        let body: Vec<u8> = (0..131071).map(|i| (i % 251) as u8).collect();
        let exchange = async {
            let remote = async {
                let mut data = Vec::new();
                server.read_to_end(&mut data).await.unwrap();
                assert_eq!(data, body);
                data.reverse();
                server.write_all(&data).await.unwrap();
                server.shutdown().await.unwrap();
            };
            let local = async {
                client.write_all(&body).await.unwrap();
                client.shutdown().await.unwrap();
                let mut received = Vec::new();
                client.read_to_end(&mut received).await.unwrap();
                assert!(received.iter().eq(body.iter().rev()));
            };
            let (r, _, _) = tokio::join!(
                relay(tokio::io::split(a), tokio::io::split(b)),
                remote,
                local
            );
            r.unwrap();
        };
        tokio::time::timeout(Duration::from_secs(3), exchange)
            .await
            .unwrap();
    }
    #[tokio::test]
    async fn idle_and_one_sided_eof_release_both_ends() {
        for half_closed in [false, true] {
            let (mut client, a) = duplex(32);
            let (b, mut peer) = duplex(32);
            if half_closed {
                client.shutdown().await.unwrap();
            }
            let limit = Duration::from_millis(20);
            let idle = if half_closed {
                Duration::from_secs(60)
            } else {
                limit
            };
            let result = tokio::time::timeout(
                Duration::from_secs(2),
                transfer(tokio::io::split(a), tokio::io::split(b), idle, limit),
            )
            .await
            .unwrap();
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
            assert_eq!(client.read(&mut [0; 1]).await.unwrap(), 0);
            assert_eq!(peer.read(&mut [0; 1]).await.unwrap(), 0);
        }
    }
}
