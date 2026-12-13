//! Readiness-driven I/O on a TUN/TAP device (#999).

use std::{
    fs::File,
    io::{self, Read, Write},
    os::fd::{AsFd, AsRawFd, BorrowedFd, RawFd},
    pin::Pin,
    task::{Context, Poll, ready},
};

use tokio::io::{AsyncRead, AsyncWrite, Interest, ReadBuf, unix::AsyncFd};

use super::{
    device::{Mode, TunTap},
    error::{Error, Result},
};

/// A TUN/TAP device read and written without blocking a thread: what
/// [`TunTap::into_async`] returns.
///
/// One [`recv`](Self::recv) is one packet and one [`send`](Self::send) is
/// one packet, as on the blocking device: a packet longer than the buffer
/// is cut to it, and the rest is gone. Both take `&self`, so one task can
/// read while another writes. [`AsyncRead`] and [`AsyncWrite`] are there
/// for code written against those traits; they keep the same packet
/// boundaries, so a buffered reader in front of a TUN device is rarely
/// what is wanted.
///
/// ```no_run
/// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
/// use nlink::tuntap::{Mode, TunTap};
///
/// let tun = TunTap::builder().name("tun0").mode(Mode::Tun).no_pi(true).create()?.into_async()?;
/// let mut buf = [0u8; 1500];
/// loop {
///     let len = tun.recv(&mut buf).await?;
///     // … answer the packet in buf[..len] …
///     tun.send(&buf[..len]).await?;
/// }
/// # }
/// ```
#[derive(Debug)]
pub struct AsyncTunTap {
    io: AsyncFd<File>,
    name: String,
    mode: Mode,
    persistent: bool,
}

/// Set or clear `O_NONBLOCK` on `fd`.
fn set_nonblocking(fd: BorrowedFd<'_>, nonblocking: bool) -> Result<()> {
    // SAFETY: F_GETFL and F_SETFL on a descriptor borrowed for the call
    // read and write its status flags and nothing else.
    let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
    if flags < 0 {
        return Err(Error::Io(io::Error::last_os_error()));
    }
    let wanted = match nonblocking {
        true => flags | libc::O_NONBLOCK,
        false => flags & !libc::O_NONBLOCK,
    };
    // SAFETY: as above.
    if wanted != flags && unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, wanted) } < 0 {
        return Err(Error::Io(io::Error::last_os_error()));
    }
    Ok(())
}

impl TunTap {
    /// Make this device asynchronous: its descriptor becomes non-blocking
    /// and is registered with the tokio runtime this is called in.
    ///
    /// # Panics
    ///
    /// Outside a tokio runtime, as every tokio I/O type does.
    pub fn into_async(self) -> Result<AsyncTunTap> {
        let TunTap {
            file,
            name,
            mode,
            persistent,
        } = self;
        set_nonblocking(file.as_fd(), true)?;
        // SAFETY: `File` owns its descriptor and returns the same one from
        // every `as_raw_fd`. The `AsyncFd` owns the `File` from here until
        // it is dropped or `into_blocking` takes the file out with
        // `into_inner`, which deregisters it first: the descriptor is open
        // and names the same file description for as long as it is
        // registered.
        let io = unsafe { AsyncFd::register(file) }.map_err(|e| {
            let (_file, cause) = e.into_parts();
            Error::Io(cause)
        })?;
        Ok(AsyncTunTap {
            io,
            name,
            mode,
            persistent,
        })
    }
}

#[nlink_macros::send_futures]
impl AsyncTunTap {
    /// The device's name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// TUN or TAP.
    pub fn mode(&self) -> Mode {
        self.mode
    }

    /// Whether the device outlives this handle.
    pub fn is_persistent(&self) -> bool {
        self.persistent
    }

    /// Read one packet into `buf`, waiting until there is one. Returns its
    /// length; a packet longer than `buf` is cut to it.
    pub async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.io
            .async_io(Interest::READABLE, |mut file| file.read(buf))
            .await
    }

    /// Write one packet, waiting until the device takes it.
    pub async fn send(&self, buf: &[u8]) -> io::Result<usize> {
        self.io
            .async_io(Interest::WRITABLE, |mut file| file.write(buf))
            .await
    }

    /// Back to the blocking device: the descriptor leaves the runtime and
    /// is made blocking again.
    ///
    /// # Errors
    ///
    /// If the descriptor cannot be made blocking, the device is closed with
    /// the error, and a device that is not persistent is gone with it.
    pub fn into_blocking(self) -> Result<TunTap> {
        let file = self.io.into_inner();
        set_nonblocking(file.as_fd(), false)?;
        Ok(TunTap {
            file,
            name: self.name,
            mode: self.mode,
            persistent: self.persistent,
        })
    }
}

impl AsyncRead for AsyncTunTap {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        loop {
            let mut guard = ready!(self.io.poll_read_ready(cx))?;
            let unfilled = buf.initialize_unfilled();
            match guard.try_io(|io| io.get_ref().read(unfilled)) {
                Ok(Ok(len)) => {
                    buf.advance(len);
                    return Poll::Ready(Ok(()));
                }
                Ok(Err(e)) => return Poll::Ready(Err(e)),
                // Not ready after all: the guard cleared the readiness.
                Err(_would_block) => continue,
            }
        }
    }
}

impl AsyncWrite for AsyncTunTap {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        loop {
            let mut guard = ready!(self.io.poll_write_ready(cx))?;
            match guard.try_io(|io| io.get_ref().write(buf)) {
                Ok(result) => return Poll::Ready(result),
                Err(_would_block) => continue,
            }
        }
    }

    /// A packet is with the kernel once it is written: nothing to flush.
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    /// A TUN/TAP device has no write half to close.
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsRawFd for AsyncTunTap {
    fn as_raw_fd(&self) -> RawFd {
        self.io.as_raw_fd()
    }
}

impl AsFd for AsyncTunTap {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.io.get_ref().as_fd()
    }
}
