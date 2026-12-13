//! Record a connection's netlink traffic, and replay it without a kernel
//! (#168, feature `replay`).
//!
//! A [`Recorder`] hands out a connection whose socket keeps every datagram
//! it sends and receives. Its [`Fixture`] — saved as a text file, one hex
//! frame per line — hands out a connection whose socket answers from the
//! recording instead: code that drives nlink can then be tested without
//! root, a namespace or a kernel that has the feature.
//!
//! ```no_run
//! # async fn example() -> nlink::Result<()> {
//! use nlink::netlink::Route;
//! use nlink::replay::{Fixture, Recorder};
//!
//! // Once, as root, against a real kernel:
//! let recorder = Recorder::new();
//! let conn = recorder.connection::<Route>()?;
//! let links = conn.get_links().await?;
//! recorder.fixture().save("tests/fixtures/links.nlreplay")?;
//!
//! // Then anywhere, as anyone:
//! let conn = Fixture::load("tests/fixtures/links.nlreplay")?.connection::<Route>()?;
//! assert_eq!(conn.get_links().await?.len(), links.len());
//! # Ok(())
//! # }
//! ```
//!
//! **How a replay answers.** Each datagram the code sends must be the next
//! one recorded, its sequence numbers and port id aside; the datagrams
//! recorded after it are then received, with the live sequence numbers
//! written in (an acknowledgement's copy of the request included).
//! Multicast datagrams come back as they were. A send that differs from the
//! recording is an error; so is a receive once the recording has ended,
//! rather than a wait that never ends. A receive while the recording's next
//! frame is a send waits for that send, so a dispatcher's receive task can
//! run ahead of its requests.
//!
//! **A fixture is every byte, in clear hex.** A recorded WireGuard, XFRM,
//! MACsec or ovpn session has its private keys in it, and a fixture is
//! made to be committed. Give the recorder a [`Mask`] before it records
//! such a session: the payload of every attribute the mask names is zeroed
//! in the recording, and its place noted, so a replay compares what the
//! code sends with those bytes zeroed too. The key the code under test
//! uses then does not matter, and never reaches the file.
//!
//! ```no_run
//! # async fn example() -> nlink::Result<()> {
//! use nlink::netlink::Wireguard;
//! use nlink::replay::{Mask, Recorder};
//!
//! let recorder = Recorder::new().mask(Mask::wireguard());
//! let wg = recorder.connection_async::<Wireguard>().await?;
//! // … set_device with a private key, peers with preshared keys …
//! let fixture = recorder.fixture();
//! assert!(fixture.masked_bytes() > 0, "the mask matched nothing");
//! fixture.save("tests/fixtures/wg.nlreplay")?;
//! # Ok(())
//! # }
//! ```
//!
//! **What it does not do.** One recorder or fixture is one connection's
//! traffic, in order: requests that go out concurrently replay only in the
//! order they were recorded. File descriptors passed with a message are
//! not recorded, and a socket option set on a replayed connection goes to a
//! real, idle socket.

use std::{
    collections::{HashMap, VecDeque},
    os::fd::AsFd,
    path::Path,
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker},
};

use crate::{
    Error, Result,
    netlink::{
        AsyncProtocolInit, Connection, ProtocolState,
        construction::{AsyncConstructible, SyncConstructible},
        NetlinkSocket,
    },
};

/// The first line of a fixture.
const HEADER: &str = "nlink-replay v1";
/// The first line of a fixture that has masked spans (`ms` lines), which
/// a reader of v1 does not know.
const HEADER_MASKED: &str = "nlink-replay v2";

/// Bytes of a frame that were zeroed in the recording: `(start, length)`.
type Span = (usize, usize);

/// Where an attribute is, for a [`Mask`] to say whether its payload is a
/// secret.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct AttrAt<'a> {
    /// The message's `nlmsg_type`: an rtnetlink or XFRM message type, a
    /// Generic Netlink family's id.
    pub message_type: u16,
    /// The family header between the netlink header and the attributes:
    /// for Generic Netlink, `genlmsghdr`, whose first byte is the command.
    pub header: &'a [u8],
    /// The attribute's type and those of the nests it is in, outermost
    /// first, without the `NLA_F_NESTED` / `NLA_F_NET_BYTEORDER` bits. An
    /// array nest's entries count: WireGuard's preshared key is at
    /// `[WGDEVICE_A_PEERS, <index>, WGPEER_A_PRESHARED_KEY]`.
    pub path: &'a [u16],
}

type HeaderLen = dyn Fn(u16) -> Option<usize> + Send + Sync;
type Secret = dyn Fn(&AttrAt<'_>) -> bool + Send + Sync;

/// Which attribute payloads of a recording are secrets (#998). Given to
/// [`Recorder::mask`]; see the [module documentation](self).
///
/// A payload that parses as a chain of attributes is walked as a nest
/// whether or not it carries `NLA_F_NESTED`, which many families leave
/// out: a real nest is never missed, and the price is that the predicate
/// may be asked about a path inside binary data that only looks like
/// attributes. Match on the whole path, not on its last element alone.
#[derive(Clone)]
pub struct Mask {
    header_len: Arc<HeaderLen>,
    secret: Arc<Secret>,
}

impl std::fmt::Debug for Mask {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Mask").finish_non_exhaustive()
    }
}

impl Mask {
    /// A mask for messages whose attributes start `header_len(nlmsg_type)`
    /// bytes after the netlink header (`None`: not a message this mask
    /// reads), and whose attribute `secret` says is one.
    ///
    /// ```
    /// use nlink::replay::Mask;
    ///
    /// // MACsec's keys: MACSEC_ATTR_SA_CONFIG (3) > MACSEC_SA_ATTR_KEY (4),
    /// // in a Generic Netlink message (a 4-byte header).
    /// let macsec = Mask::genl(|at| at.path == [3, 4]);
    /// // The same, spelled out.
    /// let same = Mask::new(|message_type| (message_type > 0x10).then_some(4), |at| at.path == [3, 4]);
    /// # let _ = (macsec, same);
    /// ```
    pub fn new(
        header_len: impl Fn(u16) -> Option<usize> + Send + Sync + 'static,
        secret: impl Fn(&AttrAt<'_>) -> bool + Send + Sync + 'static,
    ) -> Self {
        Self {
            header_len: Arc::new(header_len),
            secret: Arc::new(secret),
        }
    }

    /// A mask for a Generic Netlink family's messages: a 4-byte header,
    /// and not the control family's (`nlctrl`, id 16), whose attributes
    /// are numbered apart from the family's own.
    pub fn genl(secret: impl Fn(&AttrAt<'_>) -> bool + Send + Sync + 'static) -> Self {
        Self::new(|message_type| (message_type > 0x10).then_some(4), secret)
    }

    /// WireGuard's secrets: a device's private key and each peer's
    /// preshared key.
    pub fn wireguard() -> Self {
        // WGDEVICE_A_PRIVATE_KEY; WGDEVICE_A_PEERS > index >
        // WGPEER_A_PRESHARED_KEY.
        Self::genl(|at| matches!(at.path, [3] | [8, _, 2]))
    }

    /// MACsec's secrets: the key of a secure association being added.
    pub fn macsec() -> Self {
        // MACSEC_ATTR_SA_CONFIG > MACSEC_SA_ATTR_KEY.
        Self::genl(|at| matches!(at.path, [3, 4]))
    }

    /// ovpn's secrets: the cipher key and nonce tail of each direction of
    /// a key configuration.
    pub fn ovpn() -> Self {
        // OVPN_A_KEYCONF > OVPN_A_KEYCONF_{ENCRYPT,DECRYPT}_DIR >
        // OVPN_A_KEYDIR_{CIPHER_KEY,NONCE_TAIL}.
        Self::genl(|at| matches!(at.path, [3, 5 | 6, 1 | 2]))
    }

    /// XFRM's secrets: the algorithm attributes of a security
    /// association (`XFRMA_ALG_AUTH`, `_CRYPT`, `_AEAD`, `_AUTH_TRUNC`),
    /// which carry the key after the algorithm's name. The whole payload
    /// is masked, name included.
    pub fn xfrm() -> Self {
        // XFRM_MSG_NEWSA (also what a get answers with) and
        // XFRM_MSG_UPDSA: `xfrm_usersa_info`, then the attributes.
        Self::new(
            |message_type| {
                matches!(message_type, 16 | 26)
                    .then_some(std::mem::size_of::<crate::netlink::xfrm::XfrmUsersaInfo>())
            },
            |at| matches!(at.path, [1 | 2 | 18 | 20]),
        )
    }

    /// The spans of `data`'s attribute payloads this mask calls secret.
    fn spans(&self, data: &[u8], out: &mut Vec<Span>) {
        const NLMSG_ERROR: u16 = 2;
        for (at, _, _) in headers(data) {
            let len = u32::from_ne_bytes(data[at..at + 4].try_into().unwrap()) as usize;
            let end = (at + len).min(data.len());
            let kind = u16::from_ne_bytes(data[at + 4..at + 6].try_into().unwrap());
            let (kind, body) = if kind == NLMSG_ERROR && at + 36 <= end {
                // The errno, then the request: its header, and its body
                // too unless the socket asked for capped acks.
                let inner = at + 20;
                let inner_len = u32::from_ne_bytes(data[inner..inner + 4].try_into().unwrap()) as usize;
                let kind = u16::from_ne_bytes(data[inner + 4..inner + 6].try_into().unwrap());
                (kind, inner + 16..(inner + inner_len).min(end).max(inner + 16))
            } else {
                (kind, at + 16..end.max(at + 16))
            };
            let Some(header_len) = (self.header_len)(kind) else {
                continue;
            };
            if body.len() < header_len {
                continue;
            }
            let attrs = body.start + header_len;
            let header = &data[body.start..attrs];
            let mut path = Vec::new();
            self.walk(data, attrs..body.end, kind, header, &mut path, out);
        }
    }

    fn walk(
        &self,
        data: &[u8],
        attrs: std::ops::Range<usize>,
        message_type: u16,
        header: &[u8],
        path: &mut Vec<u16>,
        out: &mut Vec<Span>,
    ) {
        let mut at = attrs.start;
        while at + 4 <= attrs.end {
            let len = u16::from_ne_bytes([data[at], data[at + 1]]) as usize;
            if len < 4 || at + len > attrs.end {
                break;
            }
            let kind = u16::from_ne_bytes([data[at + 2], data[at + 3]]);
            let payload = at + 4..at + len;
            path.push(kind & 0x3fff);
            if (self.secret)(&AttrAt { message_type, header, path }) {
                out.push((payload.start, payload.len()));
            } else if path.len() < 8 && (kind & 0x8000 != 0 || looks_nested(&data[payload.clone()])) {
                self.walk(data, payload, message_type, header, path, out);
            }
            path.pop();
            at += len.next_multiple_of(4);
        }
    }
}

/// Whether `payload` reads as a chain of attributes to its last byte.
fn looks_nested(payload: &[u8]) -> bool {
    let mut at = 0;
    while at + 4 <= payload.len() {
        let len = u16::from_ne_bytes([payload[at], payload[at + 1]]) as usize;
        if len < 4 || at + len > payload.len() {
            return false;
        }
        at += len.next_multiple_of(4);
    }
    !payload.is_empty() && at >= payload.len()
}

/// One datagram of a recording.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Frame {
    /// What the code sent (`tx`).
    Sent(Vec<u8>),
    /// What the kernel answered it (`rx`).
    Received(Vec<u8>),
    /// A multicast datagram (`mc`).
    Multicast(Vec<u8>),
}

/// A recording: the frames of one connection, in order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Fixture {
    frames: Vec<Frame>,
    /// Per frame, the spans a [`Mask`] zeroed. As long as `frames`.
    masked: Vec<Vec<Span>>,
}

#[nlink_macros::send_futures]
impl Fixture {
    /// A fixture of `frames`.
    pub fn new(frames: Vec<Frame>) -> Self {
        let masked = vec![Vec::new(); frames.len()];
        Self { frames, masked }
    }

    /// How many bytes of this recording a [`Mask`] zeroed (#998). Check
    /// it is not 0 before committing a fixture that was meant to be
    /// masked: a mask that matches nothing leaves every key in.
    pub fn masked_bytes(&self) -> usize {
        self.masked.iter().flatten().map(|(_, len)| len).sum()
    }

    /// Its frames.
    pub fn frames(&self) -> &[Frame] {
        &self.frames
    }

    /// Read a fixture's text: a `nlink-replay v1` line, then one frame per
    /// line, `tx`, `rx` or `mc` and the datagram in hex. Blank lines and
    /// lines starting with `#` are skipped. A masked recording starts
    /// `nlink-replay v2` and has `ms` lines: the spans zeroed in the
    /// frame above, each `<start>+<length>`.
    pub fn parse(text: &str) -> Result<Self> {
        let mut lines = text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'));
        if !matches!(lines.next(), Some(HEADER | HEADER_MASKED)) {
            return Err(Error::invalid_message(format!(
                "replay: a fixture starts with `{HEADER}` or `{HEADER_MASKED}`"
            )));
        }
        let mut fixture = Self::default();
        for line in lines {
            // An empty datagram is its kind alone.
            let (kind, rest) = line.split_once(' ').unwrap_or((line, ""));
            if kind == "ms" {
                let (Some(frame), Some(spans)) = (fixture.frames.last(), fixture.masked.last_mut()) else {
                    return Err(Error::invalid_message("replay: an `ms` line before any frame"));
                };
                let (Frame::Sent(bytes) | Frame::Received(bytes) | Frame::Multicast(bytes)) = frame;
                for span in rest.split_whitespace() {
                    let parsed = span
                        .split_once('+')
                        .and_then(|(start, len)| Some((start.parse::<usize>().ok()?, len.parse::<usize>().ok()?)))
                        .filter(|(start, len)| start.checked_add(*len).is_some_and(|end| end <= bytes.len()));
                    let Some(parsed) = parsed else {
                        return Err(Error::invalid_message(format!(
                            "replay: `{span}` is not a span of the frame above (`<start>+<length>`)"
                        )));
                    };
                    spans.push(parsed);
                }
                continue;
            }
            let bytes = from_hex(rest.trim())?;
            fixture.frames.push(match kind {
                "tx" => Frame::Sent(bytes),
                "rx" => Frame::Received(bytes),
                "mc" => Frame::Multicast(bytes),
                other => return Err(Error::invalid_message(format!("replay: unknown frame kind `{other}`"))),
            });
            fixture.masked.push(Vec::new());
        }
        Ok(fixture)
    }

    /// Read the fixture at `path`.
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let text = std::fs::read_to_string(path)
            .map_err(|e| Error::from(e).with_context(format!("replay: read {}", path.display())))?;
        Self::parse(&text)
    }

    /// The fixture's text, as [`parse`](Self::parse) reads it.
    pub fn to_text(&self) -> String {
        let header = if self.masked_bytes() == 0 { HEADER } else { HEADER_MASKED };
        let mut out = format!("{header}\n");
        for (frame, masked) in self.frames.iter().zip(&self.masked) {
            let (kind, bytes) = match frame {
                Frame::Sent(b) => ("tx", b),
                Frame::Received(b) => ("rx", b),
                Frame::Multicast(b) => ("mc", b),
            };
            out.push_str(kind);
            if !bytes.is_empty() {
                out.push(' ');
            }
            for byte in bytes {
                out.push_str(&format!("{byte:02x}"));
            }
            out.push('\n');
            if !masked.is_empty() {
                out.push_str("ms");
                for (start, len) in masked {
                    out.push_str(&format!(" {start}+{len}"));
                }
                out.push('\n');
            }
        }
        out
    }

    /// Write the fixture to `path`.
    pub fn save(&self, path: impl AsRef<Path>) -> Result<()> {
        let path = path.as_ref();
        std::fs::write(path, self.to_text())
            .map_err(|e| Error::from(e).with_context(format!("replay: write {}", path.display())))
    }

    /// A connection that answers from this recording. For a protocol a
    /// connection is made for at once (`Route`, `SockDiag`, …).
    pub fn connection<P>(&self) -> Result<Connection<P>>
    where
        P: ProtocolState + Default + SyncConstructible,
    {
        let socket = NetlinkSocket::new(P::PROTOCOL)?.with_hook(Hook::replay(self));
        Ok(Connection::from_parts(socket, P::default()))
    }

    /// [`connection`](Self::connection) for a Generic Netlink family: the
    /// family's id is resolved from the recording too.
    pub async fn connection_async<P>(&self) -> Result<Connection<P>>
    where
        P: AsyncProtocolInit + AsyncConstructible,
    {
        let socket = NetlinkSocket::new(P::PROTOCOL)?.with_hook(Hook::replay(self));
        let state = P::resolve_async(&socket).await?;
        Ok(Connection::from_parts(socket, state))
    }
}

/// Records one connection's traffic. Cheap to clone; the clones share the
/// recording.
#[derive(Debug, Clone, Default)]
pub struct Recorder {
    recording: Arc<Mutex<Fixture>>,
    masks: Vec<Mask>,
}

#[nlink_macros::send_futures]
impl Recorder {
    /// An empty recording.
    pub fn new() -> Self {
        Self::default()
    }

    /// Zero the attribute payloads `mask` calls secret in everything this
    /// recorder records from now on, sent and received (#998). Call it
    /// before the connection is made; several masks add up. The fixture
    /// notes what was zeroed, and a replay compares what the code sends
    /// with those bytes zeroed too. [`Fixture::masked_bytes`] says how
    /// much a recording lost: 0 is a mask that matched nothing.
    pub fn mask(mut self, mask: Mask) -> Self {
        self.masks.push(mask);
        self
    }

    /// A connection in this process's namespace whose traffic is recorded.
    pub fn connection<P>(&self) -> Result<Connection<P>>
    where
        P: ProtocolState + Default + SyncConstructible,
    {
        let socket = NetlinkSocket::new(P::PROTOCOL)?.with_hook(Hook::Record(self.clone()));
        Ok(Connection::from_parts(socket, P::default()))
    }

    /// [`connection`](Self::connection) in the namespace `ns` (an open
    /// nsfs fd, a [`Netns`](crate::netlink::namespace::Netns)).
    pub fn connection_in<P>(&self, ns: impl AsFd) -> Result<Connection<P>>
    where
        P: ProtocolState + Default + SyncConstructible,
    {
        let socket = NetlinkSocket::new_in_namespace(P::PROTOCOL, ns)?
            .with_hook(Hook::Record(self.clone()));
        Ok(Connection::from_parts(socket, P::default()))
    }

    /// [`connection`](Self::connection) for a Generic Netlink family, its
    /// id resolution recorded too.
    pub async fn connection_async<P>(&self) -> Result<Connection<P>>
    where
        P: AsyncProtocolInit + AsyncConstructible,
    {
        let socket = NetlinkSocket::new(P::PROTOCOL)?.with_hook(Hook::Record(self.clone()));
        let state = P::resolve_async(&socket).await?;
        Ok(Connection::from_parts(socket, state))
    }

    /// [`connection_async`](Self::connection_async) in the namespace `ns`.
    pub async fn connection_async_in<P>(&self, ns: impl AsFd) -> Result<Connection<P>>
    where
        P: AsyncProtocolInit + AsyncConstructible,
    {
        let socket = NetlinkSocket::new_in_namespace(P::PROTOCOL, ns)?
            .with_hook(Hook::Record(self.clone()));
        let state = P::resolve_async(&socket).await?;
        Ok(Connection::from_parts(socket, state))
    }

    /// What has been recorded so far.
    pub fn fixture(&self) -> Fixture {
        self.recording.lock().expect("recorder lock").clone()
    }

    /// Keep a datagram, its secrets zeroed.
    fn push(&self, mut data: Vec<u8>, frame: fn(Vec<u8>) -> Frame) {
        let mut spans = Vec::new();
        for mask in &self.masks {
            mask.spans(&data, &mut spans);
        }
        for (start, len) in &spans {
            data[*start..*start + *len].fill(0);
        }
        let mut recording = self.recording.lock().expect("recorder lock");
        recording.frames.push(frame(data));
        recording.masked.push(spans);
    }
}

/// What a socket does with its traffic besides sending it.
#[derive(Debug)]
pub(crate) enum Hook {
    Record(Recorder),
    Replay(Replay),
}

impl Hook {
    pub(crate) fn replay(fixture: &Fixture) -> Self {
        Self::Replay(Replay {
            state: Mutex::new(ReplayState {
                frames: fixture.frames.iter().cloned().zip(fixture.masked.iter().cloned()).collect(),
                seqs: HashMap::new(),
                pid: None,
                wakers: Vec::new(),
            }),
            notify: tokio::sync::Notify::new(),
        })
    }

    /// Before a datagram goes out: a replay takes it instead, and says so
    /// with `Some`.
    pub(crate) fn before_send(&self, msg: &[u8]) -> Option<Result<()>> {
        match self {
            Self::Record(_) => None,
            Self::Replay(replay) => Some(replay.send(msg)),
        }
    }

    /// After a datagram went out.
    pub(crate) fn after_send(&self, msg: &[u8]) {
        if let Self::Record(recorder) = self {
            recorder.push(msg.to_vec(), Frame::Sent);
        }
    }

    /// After a datagram came in.
    pub(crate) fn after_recv(&self, data: &[u8], multicast: bool) {
        if let Self::Record(recorder) = self {
            recorder.push(data.to_vec(), if multicast { Frame::Multicast } else { Frame::Received });
        }
    }

    pub(crate) fn as_replay(&self) -> Option<&Replay> {
        match self {
            Self::Replay(replay) => Some(replay),
            Self::Record(_) => None,
        }
    }
}

/// A socket answering from a recording.
#[derive(Debug)]
pub(crate) struct Replay {
    state: Mutex<ReplayState>,
    /// Signalled when a send lets the next received frames through.
    notify: tokio::sync::Notify,
}

#[derive(Debug)]
struct ReplayState {
    /// Each frame with the spans a mask zeroed in it.
    frames: VecDeque<(Frame, Vec<Span>)>,
    /// Recorded sequence number → the live one the code used.
    seqs: HashMap<u32, u32>,
    /// The port id the code's messages carry, written into what it
    /// receives.
    pid: Option<u32>,
    wakers: Vec<Waker>,
}

/// What a receive finds.
enum Next {
    Frame(Vec<u8>, bool),
    /// The recording's next frame is a send.
    Waiting,
    Ended,
}

impl Replay {
    fn send(&self, msg: &[u8]) -> Result<()> {
        let mut state = self.state.lock().expect("replay lock");
        let (recorded, spans) = match state.frames.front() {
            Some((Frame::Sent(recorded), spans)) => (recorded.clone(), spans.clone()),
            Some(_) => {
                return Err(Error::invalid_message(
                    "replay: the code sent a message where the recording receives one",
                ));
            }
            None => {
                return Err(Error::invalid_message(
                    "replay: the code sent a message after the recording ended",
                ));
            }
        };
        let live = headers(msg);
        let then = headers(&recorded);
        // What a mask zeroed in the recording is zeroed in what the code
        // sends: the key it uses is not the one that was recorded (#998).
        if live.len() != then.len() || masked(msg, &spans) != masked(&recorded, &spans) {
            return Err(Error::invalid_message(format!(
                "replay: the code sent {} bytes that differ from the {} recorded",
                msg.len(),
                recorded.len()
            )));
        }
        for ((_, then_seq, _), (_, live_seq, live_pid)) in then.iter().zip(&live) {
            state.seqs.insert(*then_seq, *live_seq);
            if *live_pid != 0 {
                state.pid = Some(*live_pid);
            }
        }
        state.frames.pop_front();
        for waker in state.wakers.drain(..) {
            waker.wake();
        }
        drop(state);
        self.notify.notify_waiters();
        Ok(())
    }

    fn next(&self) -> Next {
        let mut state = self.state.lock().expect("replay lock");
        let (data, multicast) = match state.frames.front().map(|(frame, _)| frame) {
            Some(Frame::Received(data)) => (data.clone(), false),
            Some(Frame::Multicast(data)) => (data.clone(), true),
            Some(Frame::Sent(_)) => return Next::Waiting,
            None => return Next::Ended,
        };
        state.frames.pop_front();
        let data = if multicast { data } else { rewrite(data, &state.seqs, state.pid) };
        Next::Frame(data, multicast)
    }

    /// The next received datagram, waiting while the recording's next frame
    /// is a send; an error once it has ended.
    pub(crate) async fn recv(&self) -> Result<(Vec<u8>, bool)> {
        loop {
            let notified = self.notify.notified();
            match self.next() {
                Next::Frame(data, multicast) => return Ok((data, multicast)),
                Next::Ended => return Err(ended()),
                Next::Waiting => notified.await,
            }
        }
    }

    /// The next received datagram if one is due now.
    pub(crate) fn try_recv(&self) -> Option<(Vec<u8>, bool)> {
        match self.next() {
            Next::Frame(data, multicast) => Some((data, multicast)),
            Next::Waiting | Next::Ended => None,
        }
    }

    /// [`recv`](Self::recv), polled.
    pub(crate) fn poll_recv(&self, cx: &mut Context<'_>) -> Poll<Result<(Vec<u8>, bool)>> {
        match self.next() {
            Next::Frame(data, multicast) => Poll::Ready(Ok((data, multicast))),
            Next::Ended => Poll::Ready(Err(ended())),
            Next::Waiting => {
                let mut state = self.state.lock().expect("replay lock");
                // A send may have come between the look and the lock.
                if !matches!(state.frames.front(), Some((Frame::Sent(_), _))) {
                    cx.waker().wake_by_ref();
                } else {
                    state.wakers.push(cx.waker().clone());
                }
                Poll::Pending
            }
        }
    }
}

fn ended() -> Error {
    Error::invalid_message("replay: the recording has ended; nothing more is received")
}

/// The `(offset, seq, pid)` of each netlink header in a datagram.
fn headers(data: &[u8]) -> Vec<(usize, u32, u32)> {
    let mut out = Vec::new();
    let mut at = 0;
    while at + 16 <= data.len() {
        let len = u32::from_ne_bytes(data[at..at + 4].try_into().unwrap()) as usize;
        let seq = u32::from_ne_bytes(data[at + 8..at + 12].try_into().unwrap());
        let pid = u32::from_ne_bytes(data[at + 12..at + 16].try_into().unwrap());
        out.push((at, seq, pid));
        if len < 16 {
            break;
        }
        at += len.next_multiple_of(4);
    }
    out
}

/// A datagram with every header's seq and pid zeroed, and the spans a
/// mask zeroed in the recording: what a send is compared by.
fn masked(data: &[u8], spans: &[Span]) -> Vec<u8> {
    let mut out = data.to_vec();
    for (at, _, _) in headers(data) {
        out[at + 8..at + 16].fill(0);
    }
    for (start, len) in spans {
        if let Some(secret) = out.get_mut(*start..*start + *len) {
            secret.fill(0);
        }
    }
    out
}

/// A received datagram with the live seqs (and port id) written in: in each
/// header, and in the copy of the request an `NLMSG_ERROR` carries.
fn rewrite(mut data: Vec<u8>, seqs: &HashMap<u32, u32>, pid: Option<u32>) -> Vec<u8> {
    const NLMSG_ERROR: u16 = 2;
    for (at, seq, _) in headers(&data) {
        let mut fix = |at: usize, seq: u32| {
            if let Some(live) = seqs.get(&seq) {
                data[at + 8..at + 12].copy_from_slice(&live.to_ne_bytes());
            }
            if let Some(pid) = pid {
                data[at + 12..at + 16].copy_from_slice(&pid.to_ne_bytes());
            }
        };
        fix(at, seq);
        let kind = u16::from_ne_bytes(data[at + 4..at + 6].try_into().unwrap());
        // nlmsgerr: the errno, then the request's header.
        let inner = at + 16 + 4;
        if kind == NLMSG_ERROR && inner + 16 <= data.len() {
            let inner_seq = u32::from_ne_bytes(data[inner + 8..inner + 12].try_into().unwrap());
            let mut fix = |at: usize, seq: u32| {
                if let Some(live) = seqs.get(&seq) {
                    data[at + 8..at + 12].copy_from_slice(&live.to_ne_bytes());
                }
                if let Some(pid) = pid {
                    data[at + 12..at + 16].copy_from_slice(&pid.to_ne_bytes());
                }
            };
            fix(inner, inner_seq);
        }
    }
    data
}

fn from_hex(hex: &str) -> Result<Vec<u8>> {
    if !hex.len().is_multiple_of(2) {
        return Err(Error::invalid_message("replay: an odd number of hex digits"));
    }
    (0..hex.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&hex[i..i + 2], 16)
                .map_err(|_| Error::invalid_message(format!("replay: `{}` is not hex", &hex[i..i + 2])))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg(kind: u16, seq: u32, pid: u32, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&((16 + body.len()) as u32).to_ne_bytes());
        out.extend_from_slice(&kind.to_ne_bytes());
        out.extend_from_slice(&0u16.to_ne_bytes());
        out.extend_from_slice(&seq.to_ne_bytes());
        out.extend_from_slice(&pid.to_ne_bytes());
        out.extend_from_slice(body);
        out
    }

    #[test]
    fn a_fixture_reads_back_as_written() {
        let fixture = Fixture::new(vec![
            Frame::Sent(vec![1, 2, 255]),
            Frame::Received(vec![0]),
            Frame::Multicast(vec![]),
        ]);
        let text = fixture.to_text();
        assert!(text.starts_with("nlink-replay v1\ntx 0102ff\nrx 00\n"));
        assert_eq!(Fixture::parse(&text).unwrap(), fixture);
        assert!(Fixture::parse("tx 00").is_err(), "no header");
        assert!(Fixture::parse("nlink-replay v1\nzz 00").is_err());
        assert!(Fixture::parse("nlink-replay v1\ntx 0").is_err());
    }

    /// A send matches the recording whatever its seq and pid; what comes
    /// back carries the live seq, in the ack's copy of the request too;
    /// then the recording has ended.
    #[tokio::test]
    async fn a_replay_answers_with_the_live_seq() {
        let request = msg(18, 7, 100, &[1, 2, 3, 4]);
        let mut errno = 0i32.to_ne_bytes().to_vec();
        errno.extend_from_slice(&request);
        let ack = msg(2, 7, 100, &errno);
        let Hook::Replay(replay) = Hook::replay(&Fixture::new(vec![
            Frame::Sent(request),
            Frame::Received(ack),
        ])) else {
            unreachable!()
        };
        assert!(replay.try_recv().is_none(), "nothing before the send");
        replay.send(&msg(18, 42, 9, &[1, 2, 3, 4])).unwrap();
        let (got, multicast) = replay.recv().await.unwrap();
        assert!(!multicast);
        let heads = headers(&got);
        assert_eq!((heads[0].1, heads[0].2), (42, 9));
        assert_eq!(&got[20 + 8..20 + 16], [42u32.to_ne_bytes(), 9u32.to_ne_bytes()].concat());
        assert!(replay.recv().await.is_err(), "the recording has ended");
    }

    /// The committed recording (`scripts/regen-replay-fixtures.sh`) of
    /// listing a namespace's links, adding a dummy and listing them again,
    /// replayed with no kernel and no root: the second listing has the
    /// dummy the first did not.
    #[tokio::test]
    async fn a_committed_recording_replays_without_a_kernel() {
        use crate::netlink::Route;
        use crate::netlink::link::DummyLink;
        let fixture = Fixture::parse(include_str!("../tests/fixtures/route-links.nlreplay")).unwrap();
        let conn = fixture.connection::<Route>().unwrap();
        let names = |links: Vec<crate::netlink::messages::LinkMessage>| -> Vec<String> {
            let mut names: Vec<String> =
                links.iter().filter_map(|l| l.name().map(str::to_string)).collect();
            names.sort();
            names
        };
        // Whatever the recording namespace had — `lo`, and the fallback
        // tunnels of the modules loaded — and then `rp0` as well.
        let mut before = names(conn.get_links().await.unwrap());
        assert!(before.contains(&"lo".to_string()), "{before:?}");
        conn.add_link(DummyLink::new("rp0")).await.unwrap();
        before.push("rp0".to_string());
        before.sort();
        assert_eq!(names(conn.get_links().await.unwrap()), before);
    }

    /// One attribute: its header, payload and padding.
    fn attr(kind: u16, payload: &[u8]) -> Vec<u8> {
        let mut out = ((4 + payload.len()) as u16).to_ne_bytes().to_vec();
        out.extend_from_slice(&kind.to_ne_bytes());
        out.extend_from_slice(payload);
        out.resize(out.len().next_multiple_of(4), 0);
        out
    }

    /// A WireGuard `SET_DEVICE` as the kernel sees it: family id 0x1c, a
    /// `genlmsghdr`, the interface index, the private key, a listen port
    /// and one peer with a public and a preshared key.
    fn wg_set_device(seq: u32, private: u8, preshared: u8, port: u16) -> Vec<u8> {
        let peer = [attr(1, &[0xAA; 32]), attr(2, &[preshared; 32])].concat();
        // The peers array without NLA_F_NESTED, the entry with it: both
        // shapes are on real wires.
        let peers = attr(0x8000, &peer);
        let body = [
            vec![1, 1, 0, 0],
            attr(1, &7u32.to_ne_bytes()),
            attr(3, &[private; 32]),
            attr(6, &port.to_ne_bytes()),
            attr(8, &peers),
        ]
        .concat();
        msg(0x1c, seq, 0, &body)
    }

    fn recorded(recorder: &Recorder, frames: &[(&[u8], bool)]) -> Fixture {
        for (data, sent) in frames {
            if *sent {
                Hook::Record(recorder.clone()).after_send(data);
            } else {
                Hook::Record(recorder.clone()).after_recv(data, false);
            }
        }
        recorder.fixture()
    }

    /// #998: a masked recording has the secret attributes' payloads
    /// zeroed, in what was sent and in the copy an acknowledgement
    /// carries, and nothing else; the fixture's text says where, and
    /// reads back the same.
    #[test]
    fn a_mask_zeroes_the_secrets_and_nothing_else() {
        let request = wg_set_device(5, 0x11, 0x22, 51820);
        let mut errno = 0i32.to_ne_bytes().to_vec();
        errno.extend_from_slice(&request);
        let ack = msg(2, 5, 0, &errno);

        // Unmasked: the keys are there, in clear.
        let plain = recorded(&Recorder::new(), &[(&request, true), (&ack, false)]);
        assert_eq!(plain.masked_bytes(), 0);
        assert!(plain.to_text().starts_with("nlink-replay v1\n"));
        assert!(plain.to_text().contains(&"11".repeat(32)) && plain.to_text().contains(&"22".repeat(32)));

        let masked = recorded(&Recorder::new().mask(Mask::wireguard()), &[(&request, true), (&ack, false)]);
        let text = masked.to_text();
        assert!(!text.contains(&"11".repeat(8)), "the private key is in the fixture");
        assert!(!text.contains(&"22".repeat(8)), "the preshared key is in the fixture");
        // The public key, the port and the ifindex are not secrets.
        assert!(text.contains(&"aa".repeat(32)), "the public key was zeroed");
        let port: String = 51820u16.to_ne_bytes().iter().map(|b| format!("{b:02x}")).collect();
        assert!(text.contains(&port), "the listen port was zeroed");
        // Two keys in the request, the same two in the ack's copy.
        assert_eq!(masked.masked_bytes(), 4 * 32);
        assert!(text.starts_with("nlink-replay v2\n"), "{text}");
        assert_eq!(text.lines().filter(|l| l.starts_with("ms ")).count(), 2);
        assert_eq!(Fixture::parse(&text).unwrap(), masked);
        // Only the masked spans differ from the unmasked recording.
        for (frame, plain) in masked.frames().iter().zip(plain.frames()) {
            let (Frame::Sent(a) | Frame::Received(a) | Frame::Multicast(a)) = frame;
            let (Frame::Sent(b) | Frame::Received(b) | Frame::Multicast(b)) = plain;
            assert_eq!(a.iter().zip(b).filter(|(a, b)| a != b).count(), 2 * 32);
        }

        // A span outside its frame, or before any frame, is refused.
        assert!(Fixture::parse("nlink-replay v2\ntx 0102\nms 1+2").is_err());
        assert!(Fixture::parse("nlink-replay v2\nms 0+1").is_err());
        assert!(Fixture::parse("nlink-replay v2\ntx 0102\nms 0+2").is_ok());

        // The control family's messages are not the family's: attribute 3
        // of nlctrl is not a key.
        let mut spans = Vec::new();
        Mask::wireguard().spans(&msg(0x10, 1, 0, &[vec![3, 1, 0, 0], attr(3, &[9; 32])].concat()), &mut spans);
        assert!(spans.is_empty(), "{spans:?}");
        // A truncated or zero-length attribute ends the walk.
        Mask::wireguard().spans(&msg(0x1c, 1, 0, &[1, 1, 0, 0, 0, 0, 3, 0, 40, 0, 3, 0, 1]), &mut spans);
        assert!(spans.is_empty(), "{spans:?}");
    }

    /// #998: a replay of a masked recording matches a send whatever key
    /// it carries, and still refuses one that differs anywhere else.
    #[test]
    fn a_masked_replay_matches_any_key_and_nothing_else() {
        let fixture = recorded(
            &Recorder::new().mask(Mask::wireguard()),
            &[(&wg_set_device(5, 0x11, 0x22, 51820), true)],
        );
        let replay = |fixture: &Fixture| {
            let Hook::Replay(replay) = Hook::replay(fixture) else { unreachable!() };
            replay
        };
        // Another private key, another preshared key, another seq.
        assert!(replay(&fixture).send(&wg_set_device(9, 0x77, 0x88, 51820)).is_ok());
        // The recorded keys too.
        assert!(replay(&fixture).send(&wg_set_device(9, 0x11, 0x22, 51820)).is_ok());
        // A different listen port is a different request.
        assert!(replay(&fixture).send(&wg_set_device(9, 0x11, 0x22, 51821)).is_err());
        // Read back from its text, the same.
        let reread = Fixture::parse(&fixture.to_text()).unwrap();
        assert!(replay(&reread).send(&wg_set_device(9, 0x77, 0x88, 51820)).is_ok());
        assert!(replay(&reread).send(&wg_set_device(9, 0x77, 0x88, 51821)).is_err());
        // Without a mask, the key is part of the request.
        let plain = recorded(&Recorder::new(), &[(&wg_set_device(5, 0x11, 0x22, 51820), true)]);
        assert!(replay(&plain).send(&wg_set_device(9, 0x77, 0x88, 51820)).is_err());
    }

    #[test]
    fn a_send_the_recording_does_not_have_is_an_error() {
        let Hook::Replay(replay) =
            Hook::replay(&Fixture::new(vec![Frame::Sent(msg(18, 1, 0, &[1]))]))
        else {
            unreachable!()
        };
        assert!(replay.send(&msg(18, 1, 0, &[2])).is_err());
        assert!(replay.send(&msg(18, 1, 0, &[1])).is_ok());
        assert!(replay.send(&msg(18, 1, 0, &[1])).is_err(), "after the end");
    }
}
