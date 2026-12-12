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

#[inline(never)]
fn forward_ready<const N: usize>(
    cx: &mut Context<'_>,
    source: &mut (impl AsyncRead + Unpin),
    dest: &mut (impl AsyncWrite + Unpin),
    moved: &Cell<Instant>,
) -> Poll<io::Result<(usize, Vec<u8>)>> {
    let mut space = [MaybeUninit::uninit(); N];
    let mut frame = ReadBuf::uninit(&mut space);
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
    let mut full = 0;
    loop {
        let (n, pending) = poll_fn(|cx| {
            if full < 2 {
                forward_ready::<SMALL>(cx, &mut source, &mut dest, moved)
            } else {
                forward_ready::<LARGE>(cx, &mut source, &mut dest, moved)
            }
        })
        .await?;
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
        if full < 2 {
            full = if n == SMALL { full + 1 } else { 0 };
        }
    }
}

pub async fn tunnel(client: BufReader<TcpStream>, mut upstream: TcpStream) -> io::Result<()> {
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
    async fn larger_reads_require_two_consecutive_full_frames() {
        struct Frames(usize);
        impl AsyncRead for Frames {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                let n = [SMALL, 1, SMALL, SMALL, LARGE, 1, 0][self.0];
                assert_eq!(buf.remaining(), if self.0 < 4 { SMALL } else { LARGE });
                buf.put_slice(&vec![self.0 as u8; n]);
                self.0 += 1;
                Poll::Ready(Ok(()))
            }
        }
        let mut output = Vec::new();
        pump(Frames(0), &mut output, &Cell::new(Instant::now()))
            .await
            .unwrap();
        let expected = [SMALL, 1, SMALL, SMALL, LARGE, 1]
            .into_iter()
            .enumerate()
            .flat_map(|(i, n)| std::iter::repeat_n(i as u8, n));
        assert!(output.into_iter().eq(expected));
    }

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
