use std::{cell::Cell, io, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    net::TcpStream,
    time::{Instant, sleep_until},
};

async fn pump(
    mut source: impl AsyncRead + Unpin,
    mut dest: impl AsyncWrite + Unpin,
    moved: &Cell<Instant>,
) -> io::Result<()> {
    let mut buf = vec![0u8; 2048];
    let mut full = false;
    loop {
        let n = source.read(&mut buf).await?;
        if n == 0 {
            return dest.shutdown().await;
        }
        let mut sent = 0;
        while sent < n {
            let m = dest.write(&buf[sent..n]).await?;
            if m == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            sent += m;
            moved.set(Instant::now());
        }
        if buf.len() == 2048 {
            if full && n == 2048 {
                buf.resize(32768, 0);
            }
            full = n == 2048;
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
