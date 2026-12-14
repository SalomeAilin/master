use crate::nodes::Feedback;
use std::{
    future::poll_fn,
    io,
    mem::MaybeUninit,
    pin::Pin,
    task::{Context, Poll, ready},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, BufReader, ReadBuf},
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
    moved: &mut Instant,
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
        *moved = Instant::now();
    }
    Poll::Ready(Ok((frame.filled().len(), rest.to_vec())))
}

#[derive(Default)]
struct Direction {
    pending: Vec<u8>,
    sent: usize,
    full: u8,
    eof: bool,
    closed: bool,
}

impl Direction {
    fn poll(
        &mut self,
        cx: &mut Context<'_>,
        source: &mut (impl AsyncRead + Unpin),
        dest: &mut (impl AsyncWrite + Unpin),
        moved: &mut Instant,
    ) -> Poll<io::Result<()>> {
        if self.closed {
            return Poll::Ready(Ok(()));
        }
        let mut frames = 0;
        while !self.eof {
            while self.sent < self.pending.len() {
                let n = ready!(Pin::new(&mut *dest).poll_write(cx, &self.pending[self.sent..]))?;
                if n == 0 {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                self.sent += n;
                *moved = Instant::now();
            }
            if self.sent != 0 {
                self.pending = Vec::new();
                self.sent = 0;
            }
            if frames == 8 {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            let (n, tail) = if self.full < 2 {
                ready!(forward_ready::<SMALL>(cx, source, dest, moved))?
            } else {
                ready!(forward_ready::<LARGE>(cx, source, dest, moved))?
            };
            if n == 0 {
                self.eof = true;
                break;
            }
            if self.full < 2 {
                self.full = if n == SMALL { self.full + 1 } else { 0 };
            }
            frames += 1;
            if !tail.is_empty() {
                self.pending = tail;
                return Poll::Pending;
            }
        }
        ready!(Pin::new(dest).poll_shutdown(cx))?;
        self.closed = true;
        Poll::Ready(Ok(()))
    }
}

const IDLE: Duration = Duration::from_secs(300);
const LINGER: Duration = Duration::from_secs(30);

pub async fn tunnel(
    client: BufReader<TcpStream>,
    mut upstream: TcpStream,
    feedback: Option<Feedback>,
) -> io::Result<()> {
    let first = client.buffer().to_vec();
    let mut stream = client.into_inner();
    transfer(
        stream.split(),
        upstream.split(),
        first,
        IDLE,
        LINGER,
        feedback,
    )
    .await
}

pub async fn relay(
    client: (impl AsyncRead + Unpin, impl AsyncWrite + Unpin),
    upstream: (impl AsyncRead + Unpin, impl AsyncWrite + Unpin),
    feedback: Option<Feedback>,
) -> io::Result<()> {
    transfer(client, upstream, Vec::new(), IDLE, LINGER, feedback).await
}

async fn transfer(
    (mut ar, mut aw): (impl AsyncRead + Unpin, impl AsyncWrite + Unpin),
    (mut br, mut bw): (impl AsyncRead + Unpin, impl AsyncWrite + Unpin),
    first: Vec<u8>,
    idle: Duration,
    linger: Duration,
    mut feedback: Option<Feedback>,
) -> io::Result<()> {
    let mut upload = Direction {
        pending: first,
        ..Direction::default()
    };
    let mut download = Direction::default();
    let mut moved = Instant::now();
    let timer = sleep_until(moved + idle);
    tokio::pin!(timer);
    let mut half = None;
    let mut uploaded = false;
    poll_fn(|cx| {
        let before = moved;
        let sent = upload.poll(cx, &mut ar, &mut bw, &mut moved)?.is_ready();
        let upload_end = (sent && half.is_none()).then(Instant::now);
        let last_write = moved;
        let received = download.poll(cx, &mut br, &mut aw, &mut moved)?.is_ready();
        if feedback.is_some() {
            uploaded |= last_write > before;
            if sent || received || !upload.pending.is_empty() || !download.pending.is_empty() {
                feedback = None;
            } else if moved > last_write
                && let Some(sample) = feedback.take()
                && uploaded
            {
                sample.first_reply(moved - last_write);
            }
        }
        if sent && received {
            return Poll::Ready(Ok(()));
        }
        if (sent || received) && half.is_none() {
            let at = upload_end.unwrap_or_else(Instant::now);
            half = Some(at);
            timer.as_mut().reset(at + linger);
        }
        while timer.as_mut().poll(cx).is_ready() {
            let deadline = match half {
                Some(at) if at >= moved => at + linger,
                _ => moved + idle,
            };
            if deadline <= Instant::now() {
                return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
            }
            timer.as_mut().reset(deadline);
        }
        Poll::Pending
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    #[tokio::test]
    async fn pending_prefix_frees_storage_as_soon_as_it_drains() {
        let (mut stream, _sender) = duplex(1);
        let (mut dest, mut receiver) = duplex(2);
        let mut direction = Direction {
            pending: vec![1, 2, 3, 4],
            ..Direction::default()
        };
        let mut moved = Instant::now();
        for expected in [[1, 2], [3, 4]] {
            poll_fn(|cx| {
                assert!(
                    direction
                        .poll(cx, &mut stream, &mut dest, &mut moved)
                        .is_pending()
                );
                Poll::Ready(())
            })
            .await;
            let mut out = [0; 2];
            receiver.read_exact(&mut out).await.unwrap();
            assert_eq!(out, expected);
        }
        assert_eq!(direction.pending.capacity(), 0);
        assert!(!direction.closed);
    }

    #[tokio::test]
    async fn a_busy_direction_yields_and_resumes_without_losing_bytes() {
        let data = vec![7u8; LARGE * 12];
        let mut source = data.as_slice();
        let mut out = Vec::new();
        let mut moved = Instant::now();
        let mut dir = Direction::default();
        let mut polls = 0;
        let copy = poll_fn(|cx| {
            polls += 1;
            dir.poll(cx, &mut source, &mut out, &mut moved)
        });
        tokio::time::timeout(Duration::from_secs(1), copy)
            .await
            .unwrap()
            .unwrap();
        assert!(polls > 1);
        assert_eq!(out, data);
    }

    #[tokio::test]
    async fn a_late_write_rearms_the_idle_timer() {
        let (mut client, a) = duplex(32);
        let (b, mut peer) = duplex(32);
        let limit = Duration::from_millis(80);
        let task = transfer(
            tokio::io::split(a),
            tokio::io::split(b),
            Vec::new(),
            limit,
            limit,
            None,
        );
        let run = async {
            client.write_all(b"a").await.unwrap();
            assert_eq!(peer.read_u8().await.unwrap(), b'a');
            tokio::time::sleep(Duration::from_millis(30)).await;
            peer.write_all(b"b").await.unwrap();
            assert_eq!(client.read_u8().await.unwrap(), b'b');
            assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
        };
        let (end, _) =
            tokio::time::timeout(Duration::from_secs(1), async { tokio::join!(task, run) })
                .await
                .unwrap();
        assert_eq!(end.unwrap_err().kind(), io::ErrorKind::TimedOut);
    }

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
        let mut dir = Direction::default();
        let mut frames = Frames(0);
        let mut moved = Instant::now();
        poll_fn(|cx| dir.poll(cx, &mut frames, &mut output, &mut moved))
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
                relay(tokio::io::split(a), tokio::io::split(b), None),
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
                transfer(
                    tokio::io::split(a),
                    tokio::io::split(b),
                    Vec::new(),
                    idle,
                    limit,
                    None,
                ),
            )
            .await
            .unwrap();
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
            assert_eq!(client.read(&mut [0; 1]).await.unwrap(), 0);
            assert_eq!(peer.read(&mut [0; 1]).await.unwrap(), 0);
        }
    }
}
