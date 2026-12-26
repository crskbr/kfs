// SPDX-License-Identifier: MPL-2.0
//! Tells the system how much space is free. nfs3_server always answers 1 TiB and has no way
//! to change that, so Finder would start copies that cannot fit. This stream sits between
//! the server and its socket and corrects that one reply.
use std::{
    io::{self, IoSlice},
    path::PathBuf,
    pin::Pin,
    task::{Context, Poll, ready},
};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const MARK: usize = 4;
/// A whole reply: record mark, RPC header, status, the folder's attributes, then the numbers.
const REPLY: usize = MARK + 24 + 4 + 88 + NUMBERS;
const NUMBERS: usize = 6 * 8 + 4;

/// The end of the server's answer: total, free and available bytes, the same for files, and
/// how long it holds. A reply of this length that ends like this can be no other: in one
/// that carries file contents, the first of these bytes hold the length of those contents.
fn fixed() -> [u8; NUMBERS] {
    let mut out = [0xff; NUMBERS];
    for (i, n) in [1u64 << 40; 3].into_iter().chain([1 << 30; 3]).enumerate() {
        out[i * 8..][..8].copy_from_slice(&n.to_be_bytes());
    }
    out
}

pub struct Space<S> {
    socket: S,
    /// A folder on the disk that holds the pool.
    disk: PathBuf,
    /// Bytes of the current reply that are still to be written.
    rest: usize,
    /// The corrected reply, while that is the current one.
    fixed: Option<[u8; REPLY]>,
}

impl<S> Space<S> {
    pub fn new(socket: S, disk: PathBuf) -> Self {
        Self { socket, disk, rest: 0, fixed: None }
    }

    /// Looks at the start of a reply. The server hands over each reply's head in one piece.
    fn begin(&mut self, head: &[u8]) {
        let Some(mark) = head.first_chunk::<MARK>() else { return };
        self.rest = MARK + (u32::from_be_bytes(*mark) & 0x7fff_ffff) as usize;
        self.fixed = None;
        let Some(reply) = head.first_chunk::<REPLY>().filter(|r| self.rest == REPLY && r.ends_with(&fixed())) else { return };
        let Ok(disk) = rustix::fs::statvfs(&self.disk) else { return };
        let mut reply = *reply;
        let numbers = [disk.f_blocks, disk.f_bfree, disk.f_bavail].map(|n| n.saturating_mul(disk.f_frsize));
        for (i, n) in numbers.into_iter().chain([disk.f_files, disk.f_ffree, disk.f_favail]).enumerate() {
            reply[REPLY - NUMBERS + i * 8..][..8].copy_from_slice(&n.to_be_bytes());
        }
        // How long the numbers stay true: not at all.
        reply[REPLY - 4..].fill(0);
        self.fixed = Some(reply);
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Space<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Space<S> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        self.poll_write_vectored(cx, &[IoSlice::new(buf)])
    }

    fn poll_write_vectored(self: Pin<&mut Self>, cx: &mut Context<'_>, bufs: &[IoSlice<'_>]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.rest == 0 {
            this.begin(bufs.iter().find(|b| !b.is_empty()).map_or(&[], |b| b));
        }
        let n = match &this.fixed {
            Some(reply) => ready!(Pin::new(&mut this.socket).poll_write(cx, &reply[REPLY - this.rest..]))?,
            None => ready!(Pin::new(&mut this.socket).poll_write_vectored(cx, bufs))?,
        };
        // The server writes one reply at a time, so a write never runs into the next.
        this.rest = this.rest.saturating_sub(n);
        Poll::Ready(Ok(n))
    }

    fn is_write_vectored(&self) -> bool {
        self.socket.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn only_the_free_space_reply_changes() {
        let reply = |len: usize, end: &[u8]| {
            let mut r = vec![7; len];
            r[..4].copy_from_slice(&(0x8000_0000 | (len - 4) as u32).to_be_bytes());
            r[len - end.len()..].copy_from_slice(end);
            r
        };
        let space = reply(REPLY, &fixed());
        // The same bytes at the end of a file, and a reply of the same length.
        let others = [reply(REPLY + 8, &fixed()), reply(REPLY, b"end")];
        // A pipe this small also splits each write.
        let (near, mut far) = tokio::io::duplex(50);
        let mut stream = Space::new(near, "/".into());
        let sent = [others[0].clone(), space.clone(), others[1].clone()].concat();
        let writes = [others[0].clone(), space, others[1].clone()];
        tokio::spawn(async move {
            for w in writes {
                stream.write_all(&w).await.unwrap();
            }
        });
        let mut got = vec![];
        far.read_to_end(&mut got).await.unwrap();
        assert_eq!(got.len(), sent.len());
        let numbers = others[0].len() + REPLY - NUMBERS..others[0].len() + REPLY;
        assert_eq!(got[..numbers.start], sent[..numbers.start]);
        assert_eq!(got[numbers.end..], sent[numbers.end..]);
        let disk = rustix::fs::statvfs("/").unwrap();
        assert_eq!(got[numbers][..8], (disk.f_blocks * disk.f_frsize).to_be_bytes());
    }
}
