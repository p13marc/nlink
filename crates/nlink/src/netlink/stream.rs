//! Stream-based event monitoring for netlink protocols.
//!
//! This module provides the [`EventSource`] trait and stream types for
//! protocols that support event monitoring via multicast groups.
//!
//! # Overview
//!
//! Protocols that implement [`EventSource`] can produce events via:
//! - [`Connection::events()`] - returns a borrowed stream; the connection is yours
//!   again when it is dropped (and serves requests meanwhile only in
//!   dispatcher mode — see [`EventSubscription`])
//! - [`Connection::into_events()`] - consumes connection, returns owned stream
//!
//! # Example
//!
//! ```no_run
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! use nlink::netlink::{Connection, KobjectUevent};
//! use tokio_stream::StreamExt;
//!
//! let conn = Connection::<KobjectUevent>::new()?;
//!
//! // Get event stream (borrows connection)
//! let mut events = conn.events().await;
//! while let Some(event) = events.try_next().await? {
//!     println!("[{}] {}", event.action, event.devpath);
//! }
//!
//! // Connection still usable after dropping stream
//! drop(events);
//! # Ok(())
//! # }
//! ```
//!
//! # Combining Multiple Event Sources
//!
//! ```no_run
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! use nlink::netlink::{Connection, KobjectUevent, SELinux};
//! use tokio_stream::StreamExt;
//! use std::pin::pin;
//!
//! let uevent_conn = Connection::<KobjectUevent>::new()?;
//! let selinux_conn = Connection::<SELinux>::new()?;
//!
//! let mut uevent_events = pin!(uevent_conn.events().await);
//! let mut selinux_events = pin!(selinux_conn.events().await);
//!
//! loop {
//!     tokio::select! {
//!         Some(event) = uevent_events.next() => {
//!             println!("[device] {:?}", event?);
//!         }
//!         Some(event) = selinux_events.next() => {
//!             println!("[selinux] {:?}", event?);
//!         }
//!     }
//! }
//! # Ok(())
//! # }
//! ```

use std::{
    pin::Pin,
    task::{Context, Poll},
};

use tokio_stream::Stream;

use super::{connection::Connection, error::Result, message::MessageIter, protocol::ProtocolState};

/// How an event stream sources its frames (#134).
///
/// In the default (mutex) mode the stream holds the Connection's request
/// lock and polls the socket directly. In dispatcher mode the background
/// driver owns recv, so the stream instead consumes the per-subscriber
/// channel the driver fans multicast (`seq == 0`) frames into.
pub(crate) enum EventBackend {
    /// Mutex mode — hold the request lock for the stream's lifetime and
    /// poll the socket. (0.19 Finding B: the lock keeps concurrent dumps
    /// / streams on a shared `Arc<Connection>` from racing on `poll_recv`.)
    /// While it is held, requests fail with `EventStreamActive` (#505).
    /// The guard is held purely for its `Drop` (lock release), never read.
    Direct(#[allow(dead_code)] super::connection::EventLock),
    /// Dispatcher mode — consume driver-routed multicast frames.
    Dispatched(super::dispatcher::EventGuard),
}

/// Sealed trait module to prevent external implementations.
mod private {
    pub trait Sealed {}
}

/// Trait for protocols that can produce events via multicast subscription.
///
/// This trait is sealed and cannot be implemented outside this crate.
/// Protocols implementing this trait can use [`Connection::events()`]
/// and [`Connection::into_events()`] to receive events as a [`Stream`].
///
/// # Implementors
///
/// - [`Route`] - Network configuration events (link, address, route, neighbor, TC)
/// - [`KobjectUevent`] - Device hotplug events
/// - [`Connector`] - Process lifecycle events (fork, exec, exit)
/// - [`SELinux`] - SELinux policy/enforcement events
pub trait EventSource: ProtocolState + private::Sealed {
    /// The event type produced by this protocol.
    type Event: Send + 'static;

    /// Parse events from raw netlink message data.
    ///
    /// Returns a vector of parsed events. Multiple events may be present
    /// in a single netlink message batch.
    fn parse_events(data: &[u8]) -> Vec<Self::Event>;

    /// [`parse_events`](Self::parse_events), each event with the
    /// [`EventMeta`] of the message it came from (#523): the datagram is
    /// parsed one message at a time.
    fn parse_events_with_meta(data: &[u8]) -> Vec<(EventMeta, Self::Event)> {
        let mut out = Vec::new();
        let mut rest = data;
        while rest.len() >= super::message::NLMSG_HDRLEN {
            let len = u32::from_ne_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
            if len < super::message::NLMSG_HDRLEN || len > rest.len() {
                break;
            }
            let meta = EventMeta {
                kind: u16::from_ne_bytes([rest[4], rest[5]]),
                seq: u32::from_ne_bytes([rest[8], rest[9], rest[10], rest[11]]),
                portid: u32::from_ne_bytes([rest[12], rest[13], rest[14], rest[15]]),
                group: None,
                nsid: None,
            };
            out.extend(Self::parse_events(&rest[..len]).into_iter().map(|e| (meta, e)));
            rest = &rest[((len + 3) & !3).min(rest.len())..];
        }
        out
    }
}

/// Ask for each datagram's multicast group. Without it the metadata only
/// lacks the group, so a failure is logged, not returned.
fn enable_pktinfo<P: EventSource>(conn: &Connection<P>) {
    if let Err(e) = conn.socket().set_pktinfo(true) {
        tracing::debug!(error = %e, "event stream: no NETLINK_PKTINFO; events carry no group");
    }
}

/// An event with the [`EventMeta`] of its notification.
type MetaEvent<P> = (EventMeta, <P as EventSource>::Event);

/// Where an event came from (#523): the header of the notification it
/// was parsed from.
///
/// A change a request caused is notified with the request's port id and
/// sequence number — the requesting socket's, `ip`'s, `nft`'s, this
/// process's own — and one the kernel originated (a link losing carrier,
/// an expiring address, a learned neighbour) with port id 0. So a watcher
/// can tell its own changes from others', and drift from kernel noise.
///
/// The datagram's control messages add where it was sent: its multicast
/// group, and — on a connection that
/// [listens to every namespace](crate::Connection::listen_all_nsid) —
/// the id of the namespace it happened in. A stream in dispatcher mode
/// ([`Connection::with_dispatcher`](crate::Connection::with_dispatcher))
/// has both too (0.34, #995).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct EventMeta {
    /// The originating socket's port id; 0 for the kernel.
    pub portid: u32,
    /// The originating request's sequence number; 0 for the kernel.
    pub seq: u32,
    /// The message type (`RTM_NEWLINK`, …).
    pub kind: u16,
    /// The multicast group the notification was sent to
    /// (`RTNLGRP_LINK` is 1, …), from `NETLINK_PKTINFO`. Groups past 32,
    /// which the socket address cannot name, included.
    pub group: Option<u32>,
    /// The id, in the receiving connection's namespace, of the namespace
    /// the change happened in — only on a connection that
    /// [listens to every namespace](crate::Connection::listen_all_nsid),
    /// and absent for its own.
    pub nsid: Option<i32>,
}

impl EventMeta {
    /// Whether the kernel originated the change, rather than a request.
    pub fn is_kernel(&self) -> bool {
        self.portid == 0
    }
}

// ============================================================================
// EventSubscription - Borrowed stream
// ============================================================================

/// A stream of events that borrows the underlying connection.
///
/// Created by [`Connection::events()`]. In the default mutex mode the
/// stream holds the connection's request lock until it is dropped, and a
/// request on the connection meanwhile fails at once with the error
/// [`Error::is_event_stream_active`](crate::Error::is_event_stream_active)
/// recognizes (#505).
/// Send requests on a second connection, or build this one with
/// [`Connection::with_dispatcher`], where events and requests share the
/// socket.
///
/// # Example
///
/// ```no_run
/// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
/// use nlink::netlink::{Connection, KobjectUevent};
/// use tokio_stream::StreamExt;
///
/// let conn = Connection::<KobjectUevent>::new()?;
/// let mut events = conn.events().await;
///
/// while let Some(event) = events.try_next().await? {
///     println!("{:?}", event);
/// }
/// # Ok(())
/// # }
/// ```
pub struct EventSubscription<'a, P: EventSource> {
    conn: &'a Connection<P>,
    buffer: Vec<u8>,
    pending: Vec<(EventMeta, P::Event)>,
    /// #134 — frame source: the request lock + socket (mutex mode) or a
    /// driver-routed channel (dispatcher mode). Both keep concurrent
    /// streams/dumps on a shared `Arc<Connection>` from racing recv.
    backend: EventBackend,
    terminated: bool,
    /// #504 — ends the stream when its namespace is deleted.
    netns_watch: Option<NetnsWatch>,
}

impl<'a, P: EventSource> EventSubscription<'a, P> {
    pub(crate) fn new(conn: &'a Connection<P>, backend: EventBackend) -> Self {
        Self {
            conn,
            buffer: Vec::new(),
            pending: Vec::new(),
            backend,
            terminated: false,
            netns_watch: NetnsWatch::for_socket(conn.socket()),
        }
    }
}

/// Checks, once a [`NetnsWatch::PERIOD`], that the marker a namespaced
/// socket was opened through still names its namespace (#504).
///
/// The socket holds a reference on its namespace, so a deleted namespace
/// lives on — interfaces and all — for as long as the stream does, and the
/// stream itself sees nothing: no event marks the deletion. Polling a
/// `stat` of the marker is what is left.
pub(crate) struct NetnsWatch {
    marker: super::namespace::NamespaceMarker,
    tick: tokio::time::Interval,
}

impl NetnsWatch {
    /// How often the marker is checked.
    pub(crate) const PERIOD: std::time::Duration = std::time::Duration::from_secs(1);

    fn for_socket(socket: &super::socket::NetlinkSocket) -> Option<Self> {
        let marker = socket.namespace_marker()?.clone();
        let mut tick =
            tokio::time::interval_at(tokio::time::Instant::now() + Self::PERIOD, Self::PERIOD);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        Some(Self { marker, tick })
    }

    /// `Some(error)` once the namespace is gone; registers the next check
    /// with `cx` otherwise.
    fn poll_deleted(&mut self, cx: &mut Context<'_>) -> Option<crate::Error> {
        while self.tick.poll_tick(cx).is_ready() {
            if !self.marker.is_live() {
                tracing::info!(
                    path = %self.marker.path().display(),
                    "event stream: its network namespace was deleted; ending"
                );
                return Some(crate::Error::from(crate::ErrorDetail::NamespaceDeleted {
                    path: self.marker.path().to_path_buf(),
                }));
            }
        }
        None
    }
}

/// Shared poll body for both event streams (#134). Drains `pending`
/// first, then sources the next multicast batch from the backend:
/// `Direct` polls the socket (mutex mode); `Dispatched` polls the
/// driver-routed channel (dispatcher mode). Returns the head event of
/// each freshly parsed batch. An error it yields carries the socket's
/// namespace (#718).
fn poll_event_backend<P: EventSource>(
    backend: &mut EventBackend,
    conn: &Connection<P>,
    buffer: &mut Vec<u8>,
    pending: &mut Vec<(EventMeta, P::Event)>,
    terminated: &mut bool,
    netns_watch: &mut Option<NetnsWatch>,
    cx: &mut Context<'_>,
) -> Poll<Option<Result<MetaEvent<P>>>> {
    poll_event_backend_unstamped(backend, conn, buffer, pending, terminated, netns_watch, cx)
        .map(|item| item.map(|r| r.map_err(|e| conn.socket().stamp(e))))
}

fn poll_event_backend_unstamped<P: EventSource>(
    backend: &mut EventBackend,
    conn: &Connection<P>,
    buffer: &mut Vec<u8>,
    pending: &mut Vec<(EventMeta, P::Event)>,
    terminated: &mut bool,
    netns_watch: &mut Option<NetnsWatch>,
    cx: &mut Context<'_>,
) -> Poll<Option<Result<MetaEvent<P>>>> {
    if let Some(event) = pending.pop() {
        return Poll::Ready(Some(Ok(event)));
    }
    if *terminated {
        return Poll::Ready(None);
    }
    // A deleted namespace ends the stream: nothing more happens in it,
    // and only dropping the socket lets the kernel free it (#504).
    if let Some(watch) = netns_watch
        && let Some(e) = watch.poll_deleted(cx)
    {
        *terminated = true;
        return Poll::Ready(Some(Err(e)));
    }
    loop {
        let (data, recv): (Vec<u8>, super::socket::RecvMeta) = match backend {
            EventBackend::Direct(_) => match conn.socket().poll_recv_meta(cx) {
                Poll::Ready(Ok(got)) => got,
                // ENOBUFS is recoverable and must NOT fuse: the socket
                // is fine, its buffer overflowed, and the whole resync
                // machinery is built on the stream continuing after
                // one. Anything else is the fd itself going bad —
                // namespace teardown, EBADF, ENOTCONN — and repeats on
                // every poll forever.
                //
                // This arm never fused, so a consumer that logs and
                // continues (`if let Err(e) = item { warn!(); continue }`,
                // or `.filter_map(Result::ok)`) spun at 100% CPU
                // producing an unbounded error stream. Only a consumer
                // that broke on the first error escaped. The
                // `Dispatched` arm below already got this right (#277).
                // A notification past the receive cap was dropped: an
                // event lost, like an overflow, not a dead socket. Report
                // it as one so a resync wrapper re-dumps (#505).
                Poll::Ready(Err(e)) if e.is_truncated() => {
                    if let crate::ErrorDetail::FrameTruncated {
                        received,
                        buffer_size,
                    } = e.detail()
                    {
                        tracing::warn!(
                            received,
                            buffer_size,
                            "event stream: dropped a notification larger than the receive cap"
                        );
                    }
                    return Poll::Ready(Some(Err(crate::Error::from(
                        std::io::Error::from_raw_os_error(libc::ENOBUFS),
                    ))));
                }
                Poll::Ready(Err(e)) => {
                    if !e.is_no_buffer_space() {
                        *terminated = true;
                    }
                    return Poll::Ready(Some(Err(e)));
                }
                Poll::Pending => return Poll::Pending,
            },
            EventBackend::Dispatched(guard) => {
                // Frames were lost — the listener fell behind, or the
                // kernel overflowed the socket. Say so as the socket would
                // in mutex mode, so a resync wrapper re-dumps (#466).
                if guard.take_overrun() {
                    return Poll::Ready(Some(Err(crate::Error::from(
                        std::io::Error::from_raw_os_error(libc::ENOBUFS),
                    ))));
                }
                match guard.rx.poll_recv(cx) {
                    Poll::Ready(Some(super::dispatcher::EventFrame::Data(frame, meta))) => {
                        ((*frame).clone(), meta)
                    }
                    // The wake-up for an overrun: the flag says the rest.
                    Poll::Ready(Some(super::dispatcher::EventFrame::Overrun)) => continue,
                    Poll::Ready(None) => {
                        // Driver stopped — surface the fatal error once, end after.
                        *terminated = true;
                        return Poll::Ready(Some(Err(conn.dispatcher().take_fatal_error())));
                    }
                    Poll::Pending => return Poll::Pending,
                }
            }
        };

        *buffer = data;
        *pending = P::parse_events_with_meta(buffer);
        for (meta, _) in pending.iter_mut() {
            meta.group = recv.group;
            meta.nsid = recv.nsid;
        }
        tracing::trace!(
            protocol = std::any::type_name::<P>(),
            events = pending.len(),
            "delivered multicast batch"
        );
        pending.reverse();
        if let Some(event) = pending.pop() {
            return Poll::Ready(Some(Ok(event)));
        }
        // Empty batch (no parseable events) — keep polling.
    }
}

impl<'a, P: EventSource> EventSubscription<'a, P> {
    /// This stream, each event with the [`EventMeta`] of its notification
    /// (#523): who caused it, and where it was sent. Turns on
    /// `NETLINK_PKTINFO` on the connection's socket for the group.
    pub fn with_meta(self) -> WithMeta<Self> {
        enable_pktinfo(self.conn);
        WithMeta(self)
    }

    fn poll_with_meta(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<MetaEvent<P>>>> {
        poll_event_backend(
            &mut self.backend,
            self.conn,
            &mut self.buffer,
            &mut self.pending,
            &mut self.terminated,
            &mut self.netns_watch,
            cx,
        )
    }
}

impl<P: EventSource> Stream for EventSubscription<'_, P> {
    type Item = Result<P::Event>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.get_mut()
            .poll_with_meta(cx)
            .map(|item| item.map(|r| r.map(|(_, event)| event)))
    }
}

/// An event stream whose items carry their [`EventMeta`] (#523); from
/// [`EventSubscription::with_meta`] or [`OwnedEventStream::with_meta`].
#[derive(Debug)]
pub struct WithMeta<S>(S);

impl<S> WithMeta<S> {
    /// The stream without the metadata.
    pub fn into_inner(self) -> S {
        self.0
    }
}

impl<P: EventSource> Stream for WithMeta<EventSubscription<'_, P>> {
    type Item = Result<(EventMeta, P::Event)>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.get_mut().0.poll_with_meta(cx)
    }
}

impl<P: EventSource> Stream for WithMeta<OwnedEventStream<P>> {
    type Item = Result<(EventMeta, P::Event)>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.get_mut().0.poll_with_meta(cx)
    }
}

impl<P: EventSource> Unpin for EventSubscription<'_, P> {}

// ============================================================================
// OwnedEventStream - Owned stream
// ============================================================================

/// A stream of events that owns the underlying connection.
///
/// Created by [`Connection::into_events()`]. Use [`EventSubscription`]
/// via [`Connection::subscribe()`] if you need to retain access to the connection.
///
/// # Example
///
/// ```no_run
/// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
/// use nlink::netlink::{Connection, SELinux};
/// use tokio_stream::StreamExt;
///
/// let conn = Connection::<SELinux>::new()?;
/// let mut stream = conn.into_events().await;
///
/// while let Some(event) = stream.try_next().await? {
///     println!("{:?}", event);
/// }
///
/// // Recover the connection if needed
/// let conn = stream.into_connection();
/// # Ok(())
/// # }
/// ```
pub struct OwnedEventStream<P: EventSource> {
    conn: Connection<P>,
    buffer: Vec<u8>,
    pending: Vec<(EventMeta, P::Event)>,
    /// #134 — frame source; see [`EventSubscription::backend`]. In mutex
    /// mode this is the owned request-lock guard (0.19 Finding B); in
    /// dispatcher mode it's the driver-routed event channel.
    backend: EventBackend,
    terminated: bool,
    /// #504 — see [`EventSubscription`].
    netns_watch: Option<NetnsWatch>,
}

impl<P: EventSource> OwnedEventStream<P> {
    pub(crate) fn new(conn: Connection<P>, backend: EventBackend) -> Self {
        let netns_watch = NetnsWatch::for_socket(conn.socket());
        Self {
            conn,
            buffer: Vec::new(),
            pending: Vec::new(),
            backend,
            terminated: false,
            netns_watch,
        }
    }

    /// Get a reference to the underlying connection.
    pub fn connection(&self) -> &Connection<P> {
        &self.conn
    }

    /// Consume this stream and return the underlying connection.
    /// 0.19 Finding B — the guard is dropped here, releasing the
    /// Connection's request lock so subsequent requests can proceed.
    pub fn into_connection(self) -> Connection<P> {
        // Drop the guard explicitly via struct destructure so the
        // released lock is observable before we return.
        let Self { conn, .. } = self;
        conn
    }
}

impl<P: EventSource> OwnedEventStream<P> {
    /// This stream, each event with the [`EventMeta`] of its notification
    /// (#523): who caused it, and where it was sent. Turns on
    /// `NETLINK_PKTINFO` on the connection's socket for the group.
    pub fn with_meta(self) -> WithMeta<Self> {
        enable_pktinfo(&self.conn);
        WithMeta(self)
    }

    fn poll_with_meta(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<MetaEvent<P>>>> {
        poll_event_backend(
            &mut self.backend,
            &self.conn,
            &mut self.buffer,
            &mut self.pending,
            &mut self.terminated,
            &mut self.netns_watch,
            cx,
        )
    }
}

impl<P: EventSource> Stream for OwnedEventStream<P> {
    type Item = Result<P::Event>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.get_mut()
            .poll_with_meta(cx)
            .map(|item| item.map(|r| r.map(|(_, event)| event)))
    }
}

impl<P: EventSource> Unpin for OwnedEventStream<P> {}

// ============================================================================
// Connection methods for EventSource protocols
// ============================================================================

#[nlink_macros::send_futures]
impl<P: EventSource> Connection<P> {
    /// Create an event stream that borrows this connection.
    ///
    /// Returns a [`Stream`] that borrows the connection. The connection
    /// remains usable for **non-recv** operations (`set_strict_checking`,
    /// `subscribe` to add more groups, etc.) while the stream is active.
    ///
    /// **0.19 Finding B — now `async`.** In the default mutex mode it
    /// acquires the connection's request lock for the subscription's
    /// lifetime so concurrent streams (multiple `events()`, `events()` +
    /// `dump_stream()`) do not race on `poll_recv` and steal each other's
    /// frames. A request or dump on the connection while the stream is
    /// alive fails at once with the error
    /// [`Error::is_event_stream_active`](crate::Error::is_event_stream_active)
    /// recognizes (#505;
    /// it used to wait out the operation timeout), and a second `events()`
    /// waits until the first stream is dropped. Use a second connection,
    /// or [`with_dispatcher()`](Connection::with_dispatcher), where none of
    /// this applies: events and requests share the socket.
    ///
    /// **Namespaces (#504).** A socket keeps its network namespace alive,
    /// so a stream would keep a deleted namespace, with its interfaces,
    /// alive and silent for as long as it ran. A stream on a connection
    /// opened through a namespace *path* — [`namespace::connection_for`],
    /// [`Connection::new_in_namespace_path`], `LabNamespace::connection` —
    /// checks once a second that the path still names its namespace. Once
    /// the namespace is deleted it yields
    /// [`ErrorDetail::NamespaceDeleted`](crate::ErrorDetail::NamespaceDeleted) and ends;
    /// drop it, and the connection, to let the kernel free the namespace.
    /// The resync wrappers pass that on and end too. A connection opened
    /// from a file descriptor or a `/proc/<pid>/ns/net` path is not
    /// watched.
    ///
    /// [`namespace::connection_for`]: crate::netlink::namespace::connection_for
    ///
    /// # Example
    ///
    /// ```no_run
    /// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// use nlink::netlink::{Connection, KobjectUevent};
    /// use tokio_stream::StreamExt;
    ///
    /// let conn = Connection::<KobjectUevent>::new()?;
    ///
    /// // Borrow connection for streaming (0.19: now async).
    /// let mut events = conn.events().await;
    /// while let Some(event) = events.try_next().await? {
    ///     if event.is_add() {
    ///         println!("Device added: {}", event.devpath);
    ///     }
    /// }
    ///
    /// // Connection still usable
    /// drop(events);
    /// # Ok(())
    /// # }
    /// ```
    pub async fn events(&self) -> EventSubscription<'_, P> {
        EventSubscription::new(self, self.event_backend().await)
    }

    /// Convert this connection into an owned event stream.
    ///
    /// This consumes the connection. Use [`events()`](Self::events) to
    /// keep it — in mutex mode it serves requests again once that stream
    /// is dropped.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// use nlink::netlink::{Connection, SELinux};
    /// use tokio_stream::StreamExt;
    ///
    /// let conn = Connection::<SELinux>::new()?;
    /// let mut stream = conn.into_events().await;
    ///
    /// while let Some(event) = stream.try_next().await? {
    ///     println!("{:?}", event);
    /// }
    ///
    /// // Recover connection if needed
    /// let conn = stream.into_connection();
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// **0.19 Finding B — now `async`.** Same locking semantics as
    /// [`Self::events`]; see that method's docstring for the trade-off,
    /// and for how a stream ends when its namespace is deleted (#504).
    pub async fn into_events(self) -> OwnedEventStream<P> {
        let backend = self.event_backend().await;
        OwnedEventStream::new(self, backend)
    }

    /// Build the right [`EventBackend`] for this connection's mode (#134).
    /// Dispatcher mode ensures the driver is running and registers a
    /// raw-frame event listener; mutex mode claims the request lock.
    async fn event_backend(&self) -> EventBackend {
        if self.is_dispatcher_mode() {
            self.ensure_driver();
            EventBackend::Dispatched(self.dispatcher().subscribe_events())
        } else {
            EventBackend::Direct(self.claim_for_events().await)
        }
    }
}

// ============================================================================
// EventSource implementations
// ============================================================================

use super::{
    connector::ProcEvent,
    events::NetworkEvent,
    message::NlMsgType,
    messages::{AddressMessage, LinkMessage, NeighborMessage, RouteMessage, TcMessage},
    netfilter::{ConntrackEvent, parse_conntrack_event},
    parse::FromNetlink,
    protocol::{
        Connector, Devlink, Ethtool, KobjectUevent, Netfilter, Nl80211, Route, SELinux, Xfrm,
    },
    selinux::SELinuxEvent,
    uevent::Uevent,
};

// Route protocol events
impl private::Sealed for Route {}

impl EventSource for Route {
    type Event = NetworkEvent;

    fn parse_events(data: &[u8]) -> Vec<NetworkEvent> {
        let mut events = Vec::new();

        for msg in MessageIter::new(data) {
            // A malformed frame must not end a long-lived subscription
            // (Plan 193 rule 3), but it should not vanish without a trace
            // either (#505).
            let (header, payload) = match msg {
                Ok(msg) => msg,
                Err(e) => {
                    tracing::debug!(error = %e, "event stream: skipping a malformed frame");
                    continue;
                }
            };
            if let Some(event) = parse_route_event(header.nlmsg_type, payload) {
                events.push(event);
            }
        }

        events
    }
}

/// Log a notification that does not parse and drop it (#505).
fn dropped<E: std::fmt::Display>(e: E) -> E {
    tracing::debug!(error = %e, "event stream: dropping a notification that does not parse");
    e
}

fn parse_route_event(msg_type: u16, payload: &[u8]) -> Option<NetworkEvent> {
    match msg_type {
        // Link events
        t if t == NlMsgType::RTM_NEWLINK => LinkMessage::from_bytes(payload)
            .map_err(dropped)
            .ok()
            .map(NetworkEvent::NewLink),
        t if t == NlMsgType::RTM_DELLINK => LinkMessage::from_bytes(payload)
            .map_err(dropped)
            .ok()
            .map(NetworkEvent::DelLink),

        // Address events
        t if t == NlMsgType::RTM_NEWADDR => AddressMessage::from_bytes(payload)
            .map_err(dropped)
            .ok()
            .map(NetworkEvent::NewAddress),
        t if t == NlMsgType::RTM_DELADDR => AddressMessage::from_bytes(payload)
            .map_err(dropped)
            .ok()
            .map(NetworkEvent::DelAddress),

        // Route events
        t if t == NlMsgType::RTM_NEWROUTE => RouteMessage::from_bytes(payload)
            .map_err(dropped)
            .ok()
            .map(NetworkEvent::NewRoute),
        t if t == NlMsgType::RTM_DELROUTE => RouteMessage::from_bytes(payload)
            .map_err(dropped)
            .ok()
            .map(NetworkEvent::DelRoute),

        // Neighbor events (including FDB for AF_BRIDGE family)
        t if t == NlMsgType::RTM_NEWNEIGH => NeighborMessage::from_bytes(payload).ok().map(|msg| {
            // AF_BRIDGE (7) neighbor messages are FDB entries
            if msg.family() == 7 {
                super::fdb::FdbEntry::from_neighbor(&msg)
                    .map(NetworkEvent::NewFdb)
                    .unwrap_or(NetworkEvent::NewNeighbor(msg))
            } else {
                NetworkEvent::NewNeighbor(msg)
            }
        }),
        t if t == NlMsgType::RTM_DELNEIGH => NeighborMessage::from_bytes(payload).ok().map(|msg| {
            // AF_BRIDGE (7) neighbor messages are FDB entries
            if msg.family() == 7 {
                super::fdb::FdbEntry::from_neighbor(&msg)
                    .map(NetworkEvent::DelFdb)
                    .unwrap_or(NetworkEvent::DelNeighbor(msg))
            } else {
                NetworkEvent::DelNeighbor(msg)
            }
        }),

        // TC events - qdiscs
        t if t == NlMsgType::RTM_NEWQDISC => TcMessage::from_bytes(payload)
            .map_err(dropped)
            .ok()
            .map(NetworkEvent::NewQdisc),
        t if t == NlMsgType::RTM_DELQDISC => TcMessage::from_bytes(payload)
            .map_err(dropped)
            .ok()
            .map(NetworkEvent::DelQdisc),

        // TC events - classes
        t if t == NlMsgType::RTM_NEWTCLASS => TcMessage::from_bytes(payload)
            .map_err(dropped)
            .ok()
            .map(NetworkEvent::NewClass),
        t if t == NlMsgType::RTM_DELTCLASS => TcMessage::from_bytes(payload)
            .map_err(dropped)
            .ok()
            .map(NetworkEvent::DelClass),

        // TC events - filters
        t if t == NlMsgType::RTM_NEWTFILTER => TcMessage::from_bytes(payload)
            .map_err(dropped)
            .ok()
            .map(NetworkEvent::NewFilter),
        t if t == NlMsgType::RTM_DELTFILTER => TcMessage::from_bytes(payload)
            .map_err(dropped)
            .ok()
            .map(NetworkEvent::DelFilter),

        // TC events - actions
        t if t == NlMsgType::RTM_NEWACTION => TcMessage::from_bytes(payload)
            .map_err(dropped)
            .ok()
            .map(NetworkEvent::NewAction),
        t if t == NlMsgType::RTM_DELACTION => TcMessage::from_bytes(payload)
            .map_err(dropped)
            .ok()
            .map(NetworkEvent::DelAction),

        // Policy-routing rule events
        t if t == NlMsgType::RTM_NEWRULE => super::messages::RuleMessage::from_bytes(payload)
            .map_err(dropped)
            .ok()
            .map(NetworkEvent::NewRule),
        t if t == NlMsgType::RTM_DELRULE => super::messages::RuleMessage::from_bytes(payload)
            .map_err(dropped)
            .ok()
            .map(NetworkEvent::DelRule),

        // Nexthop-object events
        t if t == NlMsgType::RTM_NEWNEXTHOP => super::nexthop::Nexthop::parse(payload)
            .map_err(dropped)
            .ok()
            .map(NetworkEvent::NewNexthop),
        t if t == NlMsgType::RTM_DELNEXTHOP => super::nexthop::Nexthop::parse(payload)
            .map_err(dropped)
            .ok()
            .map(NetworkEvent::DelNexthop),

        // Network-namespace ID events
        t if t == NlMsgType::RTM_NEWNSID => {
            super::messages::NsIdMessage::parse(payload).map(NetworkEvent::NewNsId)
        }
        t if t == NlMsgType::RTM_DELNSID => {
            super::messages::NsIdMessage::parse(payload).map(NetworkEvent::DelNsId)
        }

        // Netconf events (#523)
        t if t == NlMsgType::RTM_NEWNETCONF => {
            super::netconf::NetconfMessage::parse(payload).map(NetworkEvent::NewNetconf)
        }
        t if t == NlMsgType::RTM_DELNETCONF => {
            super::netconf::NetconfMessage::parse(payload).map(NetworkEvent::DelNetconf)
        }

        // Bridge multicast-database events
        t if t == NlMsgType::RTM_NEWMDB => {
            super::mdb::parse_mdb_event_payload(payload).map(NetworkEvent::NewMdb)
        }
        t if t == NlMsgType::RTM_DELMDB => {
            super::mdb::parse_mdb_event_payload(payload).map(NetworkEvent::DelMdb)
        }

        _ => None,
    }
}

// XFRM (IPsec) protocol events
impl private::Sealed for Xfrm {}

impl EventSource for Xfrm {
    type Event = super::xfrm::XfrmEvent;

    fn parse_events(data: &[u8]) -> Vec<super::xfrm::XfrmEvent> {
        super::xfrm::parse_xfrm_events(data)
    }
}

// KobjectUevent protocol events
impl private::Sealed for KobjectUevent {}

impl EventSource for KobjectUevent {
    type Event = Uevent;

    fn parse_events(data: &[u8]) -> Vec<Uevent> {
        // Uevent messages don't have netlink headers, parse directly
        Uevent::parse(data).into_iter().collect()
    }

    /// The whole datagram, as [`parse_events`](Self::parse_events): a
    /// uevent has no netlink header, so no metadata past the kernel's.
    fn parse_events_with_meta(data: &[u8]) -> Vec<(EventMeta, Uevent)> {
        let meta = EventMeta {
            portid: 0,
            seq: 0,
            kind: 0,
            group: None,
            nsid: None,
        };
        Self::parse_events(data).into_iter().map(|e| (meta, e)).collect()
    }
}

// Connector protocol events
impl private::Sealed for Connector {}

impl EventSource for Connector {
    type Event = ProcEvent;

    fn parse_events(data: &[u8]) -> Vec<ProcEvent> {
        // Connector messages need special parsing
        parse_connector_event(data).into_iter().collect()
    }
}

fn parse_connector_event(data: &[u8]) -> Option<ProcEvent> {
    // Skip netlink header (16 bytes) and connector header
    const NLMSG_HDRLEN: usize = 16;
    const CN_MSG_HDRLEN: usize = 20;

    if data.len() < NLMSG_HDRLEN + CN_MSG_HDRLEN {
        return None;
    }

    let payload = &data[NLMSG_HDRLEN + CN_MSG_HDRLEN..];
    ProcEvent::parse_from_bytes(payload)
}

// Netfilter protocol events (ctnetlink multicast)
impl private::Sealed for Netfilter {}

impl EventSource for Netfilter {
    type Event = ConntrackEvent;

    fn parse_events(data: &[u8]) -> Vec<ConntrackEvent> {
        let mut events = Vec::new();
        for (header, payload) in MessageIter::new(data).flatten() {
            if let Some(evt) = parse_conntrack_event(header.nlmsg_type, header.nlmsg_flags, payload) {
                events.push(evt);
            }
        }
        events
    }
}

// NFLOG: the packets a bound `log group` sends (#528).
impl private::Sealed for super::protocol::Nflog {}

impl EventSource for super::protocol::Nflog {
    type Event = super::nflog::NflogPacket;

    fn parse_events(data: &[u8]) -> Vec<super::nflog::NflogPacket> {
        MessageIter::new(data)
            .flatten()
            .filter(|(header, _)| super::nflog::is_packet(header.nlmsg_type))
            .filter_map(|(_, payload)| super::nflog::NflogPacket::parse(payload))
            .collect()
    }
}

// Nftables protocol events (NFNLGRP_NFTABLES multicast — table /
// chain / rule / flowtable mutations).
impl private::Sealed for super::protocol::Nftables {}

impl EventSource for super::protocol::Nftables {
    type Event = super::nftables::NftablesEvent;

    fn parse_events(data: &[u8]) -> Vec<super::nftables::NftablesEvent> {
        let mut events = Vec::new();
        for (header, payload) in MessageIter::new(data).flatten() {
            if let Some(evt) =
                super::nftables::events::parse_nftables_event(header.nlmsg_type, payload)
            {
                events.push(evt);
            }
        }
        events
    }
}

// SELinux protocol events
impl private::Sealed for SELinux {}

impl EventSource for SELinux {
    type Event = SELinuxEvent;

    fn parse_events(data: &[u8]) -> Vec<SELinuxEvent> {
        parse_selinux_event(data).into_iter().collect()
    }
}

fn parse_selinux_event(data: &[u8]) -> Option<SELinuxEvent> {
    use zerocopy::FromBytes;

    use super::selinux::{SelnlMsgPolicyload, SelnlMsgSetenforce};

    const NLMSG_HDRLEN: usize = 16;
    const SELNL_MSG_SETENFORCE: u16 = 0x10;
    const SELNL_MSG_POLICYLOAD: u16 = 0x11;

    if data.len() < NLMSG_HDRLEN {
        return None;
    }

    let nlmsg_type = u16::from_ne_bytes([data[4], data[5]]);
    let payload = &data[NLMSG_HDRLEN..];

    match nlmsg_type {
        SELNL_MSG_SETENFORCE => {
            let (msg, _) = SelnlMsgSetenforce::ref_from_prefix(payload).ok()?;
            Some(SELinuxEvent::SetEnforce {
                enforcing: msg.val != 0,
            })
        }
        SELNL_MSG_POLICYLOAD => {
            let (msg, _) = SelnlMsgPolicyload::ref_from_prefix(payload).ok()?;
            Some(SELinuxEvent::PolicyLoad { seqno: msg.seqno })
        }
        _ => None,
    }
}

// Devlink protocol events
impl private::Sealed for Devlink {}

impl EventSource for Devlink {
    type Event = super::genl::devlink::DevlinkEvent;

    fn parse_events(data: &[u8]) -> Vec<Self::Event> {
        parse_devlink_events(data)
    }
}

fn parse_devlink_events(data: &[u8]) -> Vec<super::genl::devlink::DevlinkEvent> {
    use super::genl::{
        GENL_HDRLEN, GenlMsgHdr,
        devlink::{
            DEVLINK_ATTR_BUS_NAME, DEVLINK_ATTR_DEV_NAME, DEVLINK_ATTR_FLASH_UPDATE_COMPONENT,
            DEVLINK_ATTR_FLASH_UPDATE_STATUS_DONE, DEVLINK_ATTR_FLASH_UPDATE_STATUS_MSG,
            DEVLINK_ATTR_FLASH_UPDATE_STATUS_TOTAL, DEVLINK_ATTR_HEALTH_REPORTER,
            DEVLINK_ATTR_HEALTH_REPORTER_NAME, DEVLINK_ATTR_PORT_INDEX,
            DEVLINK_ATTR_PORT_NETDEV_NAME, DEVLINK_CMD_DEL, DEVLINK_CMD_FLASH_UPDATE_STATUS,
            DEVLINK_CMD_HEALTH_REPORTER_RECOVER, DEVLINK_CMD_NEW, DEVLINK_CMD_PORT_DEL,
            DEVLINK_CMD_PORT_NEW,
            DevlinkEvent, FlashProgress,
        },
    };

    let mut events = Vec::new();

    for msg_result in MessageIter::new(data) {
        let Ok((header, payload)) = msg_result else {
            continue;
        };

        if header.is_error() || header.is_done() {
            continue;
        }

        if payload.len() < GENL_HDRLEN {
            continue;
        }

        let Some(genl_hdr) = GenlMsgHdr::from_bytes(payload) else {
            continue;
        };

        let cmd = genl_hdr.cmd;
        let attrs_data = &payload[GENL_HDRLEN..];

        // Param, region and trap notifications (#1012) are read by the
        // parsers of their GET replies.
        if let Some(event) = super::genl::devlink::parse_object_notification(cmd, attrs_data) {
            events.push(event);
            continue;
        }

        let mut bus = String::new();
        let mut device = String::new();
        let mut port_index = 0u32;
        let mut netdev_name: Option<String> = None;
        let mut reporter_name: Option<String> = None;
        let mut flash_msg: Option<String> = None;
        let mut flash_component: Option<String> = None;
        let mut flash_done: u64 = 0;
        let mut flash_total: u64 = 0;

        for (attr_type, attr_payload) in super::attr::AttrIter::new(attrs_data) {
            match attr_type {
                DEVLINK_ATTR_BUS_NAME => {
                    bus = std::str::from_utf8(attr_payload)
                        .unwrap_or("")
                        .trim_end_matches('\0')
                        .to_string();
                }
                DEVLINK_ATTR_DEV_NAME => {
                    device = std::str::from_utf8(attr_payload)
                        .unwrap_or("")
                        .trim_end_matches('\0')
                        .to_string();
                }
                DEVLINK_ATTR_PORT_INDEX if attr_payload.len() >= 4 => {
                    port_index = u32::from_ne_bytes(attr_payload[..4].try_into().unwrap());
                }
                DEVLINK_ATTR_PORT_NETDEV_NAME => {
                    netdev_name = Some(
                        std::str::from_utf8(attr_payload)
                            .unwrap_or("")
                            .trim_end_matches('\0')
                            .to_string(),
                    );
                }
                DEVLINK_ATTR_HEALTH_REPORTER => {
                    // Parse nested reporter to get name
                    for (inner_type, inner_payload) in super::attr::AttrIter::new(attr_payload) {
                        if inner_type == DEVLINK_ATTR_HEALTH_REPORTER_NAME {
                            reporter_name = Some(
                                std::str::from_utf8(inner_payload)
                                    .unwrap_or("")
                                    .trim_end_matches('\0')
                                    .to_string(),
                            );
                        }
                    }
                }
                DEVLINK_ATTR_FLASH_UPDATE_STATUS_MSG => {
                    flash_msg = Some(
                        std::str::from_utf8(attr_payload)
                            .unwrap_or("")
                            .trim_end_matches('\0')
                            .to_string(),
                    );
                }
                DEVLINK_ATTR_FLASH_UPDATE_COMPONENT => {
                    flash_component = Some(
                        std::str::from_utf8(attr_payload)
                            .unwrap_or("")
                            .trim_end_matches('\0')
                            .to_string(),
                    );
                }
                DEVLINK_ATTR_FLASH_UPDATE_STATUS_DONE if attr_payload.len() >= 8 => {
                    flash_done = u64::from_ne_bytes(attr_payload[..8].try_into().unwrap());
                }
                DEVLINK_ATTR_FLASH_UPDATE_STATUS_TOTAL if attr_payload.len() >= 8 => {
                    flash_total = u64::from_ne_bytes(attr_payload[..8].try_into().unwrap());
                }
                _ => {}
            }
        }

        // A device notification is DEVLINK_CMD_NEW (3) or DEVLINK_CMD_DEL
        // (4): `devlink_notify` sends nothing else. They were matched on
        // DEVLINK_CMD_GET (1), the request's command, which the kernel
        // never notifies with, so neither event was ever produced (#979).
        // Port notifications are DEVLINK_CMD_PORT_NEW (7) and
        // DEVLINK_CMD_PORT_DEL (8).
        let event = match cmd {
            DEVLINK_CMD_NEW => DevlinkEvent::NewDevice { bus, device },
            DEVLINK_CMD_DEL => DevlinkEvent::DelDevice { bus, device },
            DEVLINK_CMD_PORT_NEW => DevlinkEvent::NewPort {
                bus,
                device,
                port_index,
                netdev_name,
            },
            DEVLINK_CMD_PORT_DEL => DevlinkEvent::DelPort {
                bus,
                device,
                port_index,
            },
            DEVLINK_CMD_HEALTH_REPORTER_RECOVER => DevlinkEvent::HealthEvent {
                bus,
                device,
                reporter: reporter_name,
            },
            DEVLINK_CMD_FLASH_UPDATE_STATUS => DevlinkEvent::FlashUpdate(FlashProgress {
                message: flash_msg,
                component: flash_component,
                done: flash_done,
                total: flash_total,
            }),
            _ => continue,
        };

        events.push(event);
    }

    events
}

// Nl80211 protocol events
impl private::Sealed for Nl80211 {}

impl EventSource for Nl80211 {
    type Event = super::genl::nl80211::Nl80211Event;

    fn parse_events(data: &[u8]) -> Vec<Self::Event> {
        parse_nl80211_events(data)
    }
}

fn parse_nl80211_events(data: &[u8]) -> Vec<super::genl::nl80211::Nl80211Event> {
    use super::genl::{
        GENL_HDRLEN, GenlMsgHdr,
        nl80211::{
            InterfaceType, NL80211_ATTR_IFINDEX, NL80211_ATTR_IFNAME, NL80211_ATTR_IFTYPE,
            NL80211_ATTR_MAC, NL80211_ATTR_REASON_CODE, NL80211_ATTR_REG_ALPHA2,
            NL80211_ATTR_STATUS_CODE, NL80211_CMD_CONNECT, NL80211_CMD_DEL_INTERFACE,
            NL80211_CMD_DISCONNECT, NL80211_CMD_NEW_INTERFACE, NL80211_CMD_NEW_SCAN_RESULTS,
            NL80211_CMD_REG_CHANGE, NL80211_CMD_SCAN_ABORTED, Nl80211Event,
            ChannelSwitch, ChannelWidth, NL80211_ATTR_CENTER_FREQ1, NL80211_ATTR_CENTER_FREQ2,
            NL80211_ATTR_CHANNEL_WIDTH, NL80211_ATTR_CH_SWITCH_COUNT, NL80211_ATTR_WIPHY_FREQ,
            NL80211_CMD_CH_SWITCH_NOTIFY, NL80211_CMD_CH_SWITCH_STARTED_NOTIFY,
            NL80211_CMD_DEL_STATION, NL80211_CMD_NEW_STATION, NL80211_CMD_ROAM,
        },
    };

    let mut events = Vec::new();

    for msg_result in MessageIter::new(data) {
        let Ok((header, payload)) = msg_result else {
            continue;
        };

        if header.is_error() || header.is_done() {
            continue;
        }

        if payload.len() < GENL_HDRLEN {
            continue;
        }

        let Some(genl_hdr) = GenlMsgHdr::from_bytes(payload) else {
            continue;
        };

        let cmd = genl_hdr.cmd;
        let attrs_data = &payload[GENL_HDRLEN..];

        // Parse common attributes
        let mut ifindex = 0u32;
        let mut ifname: Option<String> = None;
        let mut iftype = InterfaceType::Unspecified;
        let mut mac: Option<[u8; 6]> = None;
        let mut reason_code = 0u16;
        let mut status_code = 0u16;
        let mut country: Option<String> = None;
        let mut switch = ChannelSwitch::default();
        let u32_of = |p: &[u8]| p.get(..4).map(|b| u32::from_ne_bytes(b.try_into().unwrap()));

        for (attr_type, attr_payload) in super::attr::AttrIter::new(attrs_data) {
            match attr_type {
                NL80211_ATTR_WIPHY_FREQ => switch.frequency = u32_of(attr_payload),
                NL80211_ATTR_CHANNEL_WIDTH => {
                    switch.width = u32_of(attr_payload).and_then(|w| ChannelWidth::try_from(w).ok());
                }
                NL80211_ATTR_CENTER_FREQ1 => switch.center_freq1 = u32_of(attr_payload),
                NL80211_ATTR_CENTER_FREQ2 => switch.center_freq2 = u32_of(attr_payload),
                NL80211_ATTR_CH_SWITCH_COUNT => switch.count = u32_of(attr_payload),
                NL80211_ATTR_IFINDEX if attr_payload.len() >= 4 => {
                    ifindex = u32::from_ne_bytes(attr_payload[..4].try_into().unwrap());
                }
                NL80211_ATTR_IFNAME => {
                    ifname = std::str::from_utf8(attr_payload)
                        .ok()
                        .map(|s| s.trim_end_matches('\0').to_string())
                        .filter(|s| !s.is_empty());
                }
                NL80211_ATTR_IFTYPE if attr_payload.len() >= 4 => {
                    let val = u32::from_ne_bytes(attr_payload[..4].try_into().unwrap());
                    iftype = InterfaceType::try_from(val).unwrap_or(InterfaceType::Unspecified);
                }
                NL80211_ATTR_MAC if attr_payload.len() >= 6 => {
                    let mut m = [0u8; 6];
                    m.copy_from_slice(&attr_payload[..6]);
                    mac = Some(m);
                }
                NL80211_ATTR_REASON_CODE if attr_payload.len() >= 2 => {
                    reason_code = u16::from_ne_bytes(attr_payload[..2].try_into().unwrap());
                }
                NL80211_ATTR_STATUS_CODE if attr_payload.len() >= 2 => {
                    status_code = u16::from_ne_bytes(attr_payload[..2].try_into().unwrap());
                }
                NL80211_ATTR_REG_ALPHA2 => {
                    country = std::str::from_utf8(attr_payload)
                        .ok()
                        .map(|s| s.trim_end_matches('\0').to_string())
                        .filter(|s| !s.is_empty());
                }
                _ => {}
            }
        }

        let event = match cmd {
            NL80211_CMD_NEW_SCAN_RESULTS => Nl80211Event::ScanComplete { ifindex },
            NL80211_CMD_SCAN_ABORTED => Nl80211Event::ScanAborted { ifindex },
            NL80211_CMD_CONNECT => Nl80211Event::Connect {
                ifindex,
                bssid: mac.unwrap_or([0; 6]),
                status_code,
            },
            NL80211_CMD_DISCONNECT => Nl80211Event::Disconnect {
                ifindex,
                bssid: mac,
                reason_code,
            },
            NL80211_CMD_NEW_INTERFACE => Nl80211Event::NewInterface {
                ifindex,
                name: ifname,
                iftype,
            },
            NL80211_CMD_DEL_INTERFACE => Nl80211Event::DelInterface { ifindex },
            NL80211_CMD_REG_CHANGE => Nl80211Event::RegChange { country },
            // A roam names the new BSS, a station event the station: one
            // without the address is not one of them.
            NL80211_CMD_ROAM => match mac {
                Some(bssid) => Nl80211Event::Roam { ifindex, bssid },
                None => continue,
            },
            NL80211_CMD_NEW_STATION | NL80211_CMD_DEL_STATION => match mac {
                Some(mac) if cmd == NL80211_CMD_NEW_STATION => Nl80211Event::NewStation { ifindex, mac },
                Some(mac) => Nl80211Event::DelStation { ifindex, mac },
                None => continue,
            },
            NL80211_CMD_CH_SWITCH_NOTIFY => Nl80211Event::ChannelSwitch(ChannelSwitch { ifindex, ..switch }),
            NL80211_CMD_CH_SWITCH_STARTED_NOTIFY => {
                Nl80211Event::ChannelSwitchStarted(ChannelSwitch { ifindex, ..switch })
            }
            _ => continue,
        };

        events.push(event);
    }

    events
}

// Ethtool protocol events
impl private::Sealed for Ethtool {}

impl EventSource for Ethtool {
    type Event = super::genl::ethtool::EthtoolEvent;

    fn parse_events(data: &[u8]) -> Vec<Self::Event> {
        parse_ethtool_events(data)
    }
}

// DPLL multicast monitor events (Plan 156 Phase 5). Uses the
// generic GENL-family group-resolution infra in the macro
// stack — see `Connection::<Dpll>::subscribe_monitor()` and
// `crates/nlink/src/netlink/genl/dpll/events.rs`.
impl private::Sealed for super::genl::dpll::Dpll {}

impl EventSource for super::genl::dpll::Dpll {
    type Event = super::genl::dpll::DpllEvent;

    fn parse_events(data: &[u8]) -> Vec<Self::Event> {
        let mut events = Vec::new();
        for msg_result in MessageIter::new(data) {
            let Ok((_header, payload)) = msg_result else {
                continue;
            };
            if let Some(evt) = super::genl::dpll::events::parse_dpll_event(payload) {
                events.push(evt);
            }
        }
        events
    }
}

// OVPN multicast `peers` group events (Plan 197). Mirrors the
// DPLL pattern: forward-compat skip on parse errors, dispatch
// via the GENL header's cmd byte. See
// `Connection::<Ovpn>::subscribe_peers()` and
// `crates/nlink/src/netlink/genl/ovpn/events.rs`.
impl private::Sealed for super::genl::ovpn::Ovpn {}

impl EventSource for super::genl::ovpn::Ovpn {
    type Event = super::genl::ovpn::OvpnEvent;

    fn parse_events(data: &[u8]) -> Vec<Self::Event> {
        let mut events = Vec::new();
        for msg_result in MessageIter::new(data) {
            let Ok((_header, payload)) = msg_result else {
                continue;
            };
            if let Some(evt) = super::genl::ovpn::events::parse_ovpn_event(payload) {
                events.push(evt);
            }
        }
        events
    }
}

// MPTCP `mptcp_pm_events` group (#1011). The same shape again: one
// message that does not parse is skipped. The event ids overlap the
// command ids (`MPTCP_EVENT_ANNOUNCED` and `MPTCP_PM_CMD_GET_LIMITS`
// are both 6), so a reply to this socket's own request is told apart
// by its sequence number: the kernel sends events with 0.
impl private::Sealed for super::protocol::Mptcp {}

impl EventSource for super::protocol::Mptcp {
    type Event = super::genl::mptcp::MptcpEvent;

    fn parse_events(data: &[u8]) -> Vec<Self::Event> {
        let mut events = Vec::new();
        for msg_result in MessageIter::new(data) {
            let Ok((header, payload)) = msg_result else {
                continue;
            };
            if header.nlmsg_seq != 0 || header.nlmsg_type < 0x10 {
                continue;
            }
            if let Some(evt) = super::genl::mptcp::events::parse_mptcp_event(payload) {
                events.push(evt);
            }
        }
        events
    }
}

fn parse_ethtool_events(data: &[u8]) -> Vec<super::genl::ethtool::EthtoolEvent> {
    use super::genl::{GENL_HDRLEN, GenlMsgHdr};

    let mut events = Vec::new();

    for msg_result in MessageIter::new(data) {
        let Ok((header, payload)) = msg_result else {
            continue;
        };

        if header.is_error() || header.is_done() {
            continue;
        }

        // Parse GENL header
        if payload.len() < GENL_HDRLEN {
            continue;
        }

        let Some(genl_hdr) = GenlMsgHdr::from_bytes(payload) else {
            continue;
        };

        let cmd = genl_hdr.cmd;
        let attrs_data = &payload[GENL_HDRLEN..];

        // The id is `ETHTOOL_MSG_*_NTF`, and the body what the matching
        // GET reply carries (#976).
        if let Some(event) = Connection::<Ethtool>::parse_notification(cmd, attrs_data) {
            events.push(event);
        }
    }

    events
}

#[cfg(test)]
mod tests {
    use super::*;

    // -------------------------------------------------------------
    // Plan 193 §2.3 — parse-error skip regression coverage.
    //
    // Per CLAUDE.md §"Parser robustness" rule 3, event parsers
    // walking `MessageIter::new(data)` must skip malformed
    // frames rather than propagate via `?`. One bad frame from
    // a future kernel must NOT kill a long-lived multicast
    // subscriber. These tests pin the contract.
    //
    // The audit script `scripts/audit-recv-loop-error-handling.sh`
    // is the CI-side defense (Plan 193 phase 1); these tests
    // are the runtime-side defense.
    // -------------------------------------------------------------

    /// Build a length-tagged netlink frame: nlmsg_len (u32) +
    /// nlmsg_type (u16) + flags (u16) + seq (u32) + pid (u32)
    /// + payload. Used for the parse_events skip tests.
    fn build_nl_frame(msg_type: u16, payload: &[u8]) -> Vec<u8> {
        // Netlink header is 16 bytes.
        let mut frame = Vec::with_capacity(16 + payload.len());
        let total_len = 16 + payload.len() as u32;
        frame.extend_from_slice(&total_len.to_ne_bytes());
        frame.extend_from_slice(&msg_type.to_ne_bytes());
        frame.extend_from_slice(&0u16.to_ne_bytes()); // flags
        frame.extend_from_slice(&0u32.to_ne_bytes()); // seq
        frame.extend_from_slice(&0u32.to_ne_bytes()); // pid
        frame.extend_from_slice(payload);
        // Align to 4 bytes.
        while frame.len() % 4 != 0 {
            frame.push(0);
        }
        frame
    }

    /// Build a frame with a header that claims more bytes than
    /// the actual buffer carries — `MessageIter` should report
    /// the truncation as an Err the event parser silently skips.
    fn build_truncated_frame(msg_type: u16, claimed_payload_size: usize) -> Vec<u8> {
        let mut frame = Vec::with_capacity(16);
        // Claim a payload size that goes beyond what we'll write.
        let total_len = (16 + claimed_payload_size) as u32;
        frame.extend_from_slice(&total_len.to_ne_bytes());
        frame.extend_from_slice(&msg_type.to_ne_bytes());
        frame.extend_from_slice(&0u16.to_ne_bytes());
        frame.extend_from_slice(&0u32.to_ne_bytes());
        frame.extend_from_slice(&0u32.to_ne_bytes());
        // ... but write NO payload bytes. Iter advances past
        // the header, then sees the buffer is too short.
        frame
    }

    /// Two notifications in one datagram: each event gets its own
    /// message's port id, sequence number and type (#523).
    #[test]
    fn events_carry_the_meta_of_their_own_message() {
        let nsid = |id: i32| {
            // rtgenmsg, padded, then NETNSA_NSID.
            let mut p = vec![0u8; 4];
            p.extend_from_slice(&8u16.to_ne_bytes());
            p.extend_from_slice(&1u16.to_ne_bytes());
            p.extend_from_slice(&id.to_ne_bytes());
            p
        };
        let mut datagram = Vec::new();
        for (kind, seq, pid, id) in [(NlMsgType::RTM_NEWNSID, 7, 4242, 1), (NlMsgType::RTM_DELNSID, 0, 0, 2)] {
            let mut frame = build_nl_frame(kind, &nsid(id));
            frame[8..12].copy_from_slice(&(seq as u32).to_ne_bytes());
            frame[12..16].copy_from_slice(&(pid as u32).to_ne_bytes());
            datagram.extend(frame);
        }
        let events = Route::parse_events_with_meta(&datagram);
        let metas: Vec<(u16, u32, u32, bool)> = events.iter().map(|(m, _)| (m.kind, m.seq, m.portid, m.is_kernel())).collect();
        assert_eq!(
            metas,
            [(NlMsgType::RTM_NEWNSID, 7, 4242, false), (NlMsgType::RTM_DELNSID, 0, 0, true)]
        );
        assert!(matches!(events[0].1, NetworkEvent::NewNsId(_)));
        assert!(matches!(events[1].1, NetworkEvent::DelNsId(_)));
        // The same events as the datagram parsed whole.
        assert_eq!(Route::parse_events(&datagram).len(), 2);
    }

    #[test]
    fn route_parse_events_skips_unknown_msg_type() {
        // Build a frame with an unknown msg type. Per Plan 193
        // §2.3, the iterator surfaces it; parse_route_event
        // returns None; parse_events yields an empty vec rather
        // than panicking. Pins the kernel-version-forward
        // compatibility contract.
        let payload = vec![0u8; 16];
        let frame = build_nl_frame(0xFFFF, &payload);
        let events = Route::parse_events(&frame);
        assert!(events.is_empty(), "unknown msg-type must skip silently");
    }

    #[test]
    fn route_parse_events_skips_truncated_frame_without_panic() {
        // A frame that claims 100 bytes of payload but carries
        // 0. MessageIter should report the truncation; the
        // event parser ignores it and yields an empty vec.
        let frame = build_truncated_frame(NlMsgType::RTM_NEWLINK, 100);
        let events = Route::parse_events(&frame);
        // No panic, no infinite loop.
        let _: Vec<NetworkEvent> = events;
    }

    #[test]
    fn route_parse_events_skips_garbage_payload_on_known_msg_type() {
        // Known msg_type (RTM_NEWLINK) but a 4-byte payload
        // that won't satisfy IfInfoMsg::SIZE (16 bytes). The
        // typed parser returns Err; the event parser drops
        // the result via `.ok()` per the lib's parse contract.
        let bogus_payload = vec![0xDE, 0xAD, 0xBE, 0xEF];
        let frame = build_nl_frame(NlMsgType::RTM_NEWLINK, &bogus_payload);
        let events = Route::parse_events(&frame);
        // The parser silently dropped the malformed frame —
        // exactly the "one malformed frame must NOT kill the
        // subscriber" contract.
        assert!(
            events.is_empty(),
            "malformed payload on known msg-type must skip"
        );
    }

    #[test]
    fn route_parse_events_handles_empty_buffer_without_loop() {
        // Empty data — must terminate immediately, not spin.
        let events = Route::parse_events(&[]);
        assert!(events.is_empty());
    }

    // -------------------------------------------------------------
    // #165 — dispatch coverage for the rule / nexthop / nsid / mdb
    // event variants added in 0.24. Canned minimal frames per type;
    // the MDB payload builder is exercised in mdb.rs (nest fixture
    // already lives there).
    // -------------------------------------------------------------

    #[test]
    fn route_parse_events_dispatches_rule_events() {
        // Minimal fib_rule_hdr (12 bytes): family=AF_INET, table=254,
        // no attributes.
        let mut payload = vec![0u8; 12];
        payload[0] = 2; // family
        payload[4] = 254; // table

        let frame = build_nl_frame(NlMsgType::RTM_NEWRULE, &payload);
        let events = Route::parse_events(&frame);
        assert_eq!(events.len(), 1);
        match &events[0] {
            NetworkEvent::NewRule(rule) => {
                assert!(rule.is_ipv4());
                assert_eq!(rule.table_id(), 254);
                assert!(events[0].is_new());
                assert_eq!(events[0].ifindex(), None);
            }
            other => panic!("expected NewRule, got {other:?}"),
        }

        let frame = build_nl_frame(NlMsgType::RTM_DELRULE, &payload);
        let events = Route::parse_events(&frame);
        assert!(matches!(&events[0], NetworkEvent::DelRule(_)));
        assert!(events[0].is_del());
        assert!(events[0].as_rule().is_some());
    }

    #[test]
    fn route_parse_events_dispatches_nexthop_events() {
        use crate::netlink::types::nexthop::nha;
        // nhmsg (8 bytes) + NHA_ID + NHA_OIF attributes.
        let mut payload = vec![0u8; 8];
        payload[0] = 2; // family
        for (attr_type, value) in [(nha::ID, 42u32), (nha::OIF, 7u32)] {
            payload.extend_from_slice(&8u16.to_ne_bytes()); // nla_len
            payload.extend_from_slice(&attr_type.to_ne_bytes());
            payload.extend_from_slice(&value.to_ne_bytes());
        }

        let frame = build_nl_frame(NlMsgType::RTM_NEWNEXTHOP, &payload);
        let events = Route::parse_events(&frame);
        assert_eq!(events.len(), 1);
        match &events[0] {
            NetworkEvent::NewNexthop(nh) => {
                assert_eq!(nh.id(), 42);
                assert!(events[0].is_new());
                assert_eq!(events[0].ifindex(), Some(7));
            }
            other => panic!("expected NewNexthop, got {other:?}"),
        }

        let frame = build_nl_frame(NlMsgType::RTM_DELNEXTHOP, &payload);
        let events = Route::parse_events(&frame);
        assert!(matches!(&events[0], NetworkEvent::DelNexthop(_)));
        assert!(events[0].as_nexthop().is_some());
    }

    #[test]
    fn route_parse_events_dispatches_nsid_events() {
        use crate::netlink::types::nsid::netnsa;
        // rtgenmsg (4 bytes) + NETNSA_NSID attribute.
        let mut payload = vec![0u8; 4];
        payload.extend_from_slice(&8u16.to_ne_bytes());
        payload.extend_from_slice(&netnsa::NSID.to_ne_bytes());
        payload.extend_from_slice(&9u32.to_ne_bytes());

        let frame = build_nl_frame(NlMsgType::RTM_NEWNSID, &payload);
        let events = Route::parse_events(&frame);
        assert_eq!(events.len(), 1);
        match &events[0] {
            NetworkEvent::NewNsId(msg) => {
                assert_eq!(msg.nsid(), Some(9));
                assert!(events[0].is_new());
                assert_eq!(events[0].ifindex(), None);
            }
            other => panic!("expected NewNsId, got {other:?}"),
        }

        let frame = build_nl_frame(NlMsgType::RTM_DELNSID, &payload);
        let events = Route::parse_events(&frame);
        assert!(matches!(&events[0], NetworkEvent::DelNsId(_)));
        assert!(events[0].as_nsid().is_some());
    }

    #[test]
    fn event_subscription_is_unpin() {
        fn assert_unpin<T: Unpin>() {}
        assert_unpin::<EventSubscription<'_, KobjectUevent>>();
        assert_unpin::<EventSubscription<'_, SELinux>>();
    }

    #[test]
    fn owned_event_stream_is_unpin() {
        fn assert_unpin<T: Unpin>() {}
        assert_unpin::<OwnedEventStream<KobjectUevent>>();
        assert_unpin::<OwnedEventStream<SELinux>>();
    }

    /// #976: each ethtool notification id is the kernel→user one
    /// (`ETHTOOL_MSG_*_NTF` in `ethtool_netlink.h`: 3, 5, 13, 17, 19, 21,
    /// 23), and its body is read as the matching GET reply. The frames are
    /// written by hand, ids and attribute numbers by value.
    /// #1012: roam, station and channel-switch notifications, on frames
    /// written by hand from `nl80211.h` (attribute ids as numbers): there is
    /// no wireless device on the test host.
    #[test]
    fn nl80211_roam_station_and_channel_switch_events() {
        use super::super::genl::nl80211::{ChannelWidth, Nl80211Event as E};

        fn nla(ty: u16, payload: &[u8]) -> Vec<u8> {
            let mut out = Vec::new();
            out.extend_from_slice(&((4 + payload.len()) as u16).to_ne_bytes());
            out.extend_from_slice(&ty.to_ne_bytes());
            out.extend_from_slice(payload);
            out.resize(out.len().next_multiple_of(4), 0);
            out
        }
        let u32_attr = |ty: u16, v: u32| nla(ty, &v.to_ne_bytes());
        let mac = [0x02, 0, 0, 0, 0, 0x42];
        // IFINDEX (3), MAC (6).
        let frame = |cmd: u8, attrs: &[Vec<u8>]| {
            let mut payload = vec![cmd, 1, 0, 0];
            payload.extend(u32_attr(3, 5));
            for a in attrs {
                payload.extend_from_slice(a);
            }
            build_nl_frame(0x1c, &payload)
        };
        let one = |cmd: u8, attrs: &[Vec<u8>]| {
            let mut events = Nl80211::parse_events(&frame(cmd, attrs));
            assert_eq!(events.len(), 1, "one event for command {cmd}: {events:?}");
            events.remove(0)
        };

        // ROAM (47).
        assert!(matches!(one(47, &[nla(6, &mac)]), E::Roam { ifindex: 5, bssid } if bssid == mac));
        // NEW_STATION (19), DEL_STATION (20), with STA_INFO (21) and
        // GENERATION (46) beside.
        let station = [nla(6, &mac), u32_attr(46, 9), nla(21 | 0x8000, &[])];
        assert!(matches!(one(19, &station), E::NewStation { ifindex: 5, mac: m } if m == mac));
        assert!(matches!(one(20, &station), E::DelStation { ifindex: 5, mac: m } if m == mac));
        // Without the address, neither is an event.
        assert!(Nl80211::parse_events(&frame(20, &[])).is_empty());
        // CH_SWITCH_NOTIFY (88): WIPHY_FREQ (38), CHANNEL_WIDTH (159) = 3
        // (80 MHz), CENTER_FREQ1 (160); STARTED (110) adds
        // CH_SWITCH_COUNT (183).
        let channel = [u32_attr(38, 5180), u32_attr(159, 3), u32_attr(160, 5210)];
        let E::ChannelSwitch(done) = one(88, &channel) else {
            panic!("command 88 is a channel switch");
        };
        assert_eq!((done.ifindex, done.frequency, done.width), (5, Some(5180), Some(ChannelWidth::Width80)));
        assert_eq!((done.center_freq1, done.center_freq2, done.count), (Some(5210), None, None));
        let started = [channel.as_slice(), &[u32_attr(183, 10)]].concat();
        let E::ChannelSwitchStarted(next) = one(110, &started) else {
            panic!("command 110 is an announced channel switch");
        };
        assert_eq!((next.frequency, next.count), (Some(5180), Some(10)));
    }

    #[test]
    fn ethtool_notifications_are_matched_on_the_ntf_ids() {
        use super::super::genl::ethtool::EthtoolEvent as E;

        fn nla(ty: u16, payload: &[u8]) -> Vec<u8> {
            let mut out = Vec::new();
            out.extend_from_slice(&((4 + payload.len()) as u16).to_ne_bytes());
            out.extend_from_slice(&ty.to_ne_bytes());
            out.extend_from_slice(payload);
            out.resize(out.len().next_multiple_of(4), 0);
            out
        }
        // ETHTOOL_A_HEADER (1, nested): DEV_INDEX (1), DEV_NAME (2).
        let header = nla(1 | 0x8000, &[nla(1, &7u32.to_ne_bytes()), nla(2, b"eth0\0")].concat());
        let frame = |cmd: u8, attrs: &[Vec<u8>]| {
            let mut payload = vec![cmd, 1, 0, 0];
            payload.extend_from_slice(&header);
            for a in attrs {
                payload.extend_from_slice(a);
            }
            build_nl_frame(0x15, &payload)
        };
        let one = |cmd: u8, attrs: &[Vec<u8>]| {
            let mut events = Ethtool::parse_events(&frame(cmd, attrs));
            assert_eq!(events.len(), 1, "one event for message {cmd}");
            events.remove(0)
        };
        let u32_attr = |ty: u16, v: u32| nla(ty, &v.to_ne_bytes());

        // LINKINFO_NTF = 3: PORT (2) = 3, MII.
        match one(3, &[nla(2, &[3])]) {
            E::LinkInfoChanged { ifname, info } => {
                assert_eq!((ifname.as_deref(), info.ifindex), (Some("eth0"), Some(7)));
                assert!(info.port.is_some());
            }
            other => panic!("message 3 is a link-info change, not {other:?}"),
        }
        // LINKMODES_NTF = 5: SPEED (5) = 1000.
        match one(5, &[u32_attr(5, 1000)]) {
            E::LinkModesChanged { modes, .. } => assert_eq!(modes.speed, Some(1000)),
            other => panic!("message 5 is a link-modes change, not {other:?}"),
        }
        // FEATURES_NTF = 13.
        assert!(matches!(one(13, &[]), E::FeaturesChanged { ifname: Some(n), .. } if n == "eth0"));
        // RINGS_NTF = 17: RX (6), TX (9).
        match one(17, &[u32_attr(6, 256), u32_attr(9, 512)]) {
            E::RingsChanged { rings, .. } => assert_eq!((rings.rx, rings.tx), (Some(256), Some(512))),
            other => panic!("message 17 is a rings change, not {other:?}"),
        }
        // CHANNELS_NTF = 19: RX_COUNT (6), COMBINED_COUNT (9).
        match one(19, &[u32_attr(6, 2), u32_attr(9, 4)]) {
            E::ChannelsChanged { channels, .. } => {
                assert_eq!((channels.rx_count, channels.combined_count), (Some(2), Some(4)));
            }
            other => panic!("message 19 is a channels change, not {other:?}"),
        }
        // COALESCE_NTF = 21: RX_USECS (2).
        match one(21, &[u32_attr(2, 50)]) {
            E::CoalesceChanged { coalesce, .. } => assert_eq!(coalesce.rx_usecs, Some(50)),
            other => panic!("message 21 is a coalesce change, not {other:?}"),
        }
        // PAUSE_NTF = 23: AUTONEG (2), RX (3), TX (4).
        match one(23, &[nla(2, &[1]), nla(3, &[1]), nla(4, &[0])]) {
            E::PauseChanged { pause, .. } => {
                assert_eq!((pause.autoneg, pause.rx, pause.tx), (Some(true), Some(true), Some(false)));
            }
            other => panic!("message 23 is a pause change, not {other:?}"),
        }

        // The user→kernel GET ids are not notifications: 11 is
        // FEATURES_GET_REPLY on this side, with no event of its own, and so
        // is 43, MM_NTF (15, PRIVFLAGS_NTF, has one since #1012).
        for cmd in [11u8, 43] {
            assert!(matches!(one(cmd, &[]), E::Unknown { cmd: c } if c == cmd));
        }
        // A bit set cut short is not fatal and not `Unknown`: the getter's
        // parser reads it as empty, and the notification still says which
        // kind of change it was.
        let events = Ethtool::parse_events(&frame(13, &[nla(4 | 0x8000, &[1, 0, 0])]));
        assert!(
            matches!(&events[..], [E::FeaturesChanged { features, .. }] if features.hw.is_empty()),
            "{events:?}"
        );
    }

    /// #979: a device notification's command is `DEVLINK_CMD_NEW` (3) or
    /// `DEVLINK_CMD_DEL` (4). The handle is `BUS_NAME` (1) and `DEV_NAME`
    /// (2). Frames written by hand, numbers from `devlink.h`.
    #[test]
    fn devlink_device_notifications_are_new_and_del() {
        use super::super::genl::devlink::DevlinkEvent as E;

        fn nla(ty: u16, payload: &[u8]) -> Vec<u8> {
            let mut out = Vec::new();
            out.extend_from_slice(&((4 + payload.len()) as u16).to_ne_bytes());
            out.extend_from_slice(&ty.to_ne_bytes());
            out.extend_from_slice(payload);
            out.resize(out.len().next_multiple_of(4), 0);
            out
        }
        let frame = |cmd: u8, extra: &[u8]| {
            let mut payload = vec![cmd, 1, 0, 0];
            payload.extend_from_slice(&nla(1, b"netdevsim\0"));
            payload.extend_from_slice(&nla(2, b"netdevsim1\0"));
            payload.extend_from_slice(extra);
            build_nl_frame(0x18, &payload)
        };
        let named = |bus: &str, device: &str| (bus == "netdevsim", device == "netdevsim1") == (true, true);

        let events = Devlink::parse_events(&[frame(3, &[]), frame(4, &[])].concat());
        assert_eq!(events.len(), 2, "a NEW and a DEL: {events:?}");
        assert!(matches!(&events[0], E::NewDevice { bus, device } if named(bus, device)), "{:?}", events[0]);
        assert!(matches!(&events[1], E::DelDevice { bus, device } if named(bus, device)), "{:?}", events[1]);

        // DEVLINK_CMD_GET (1) is a request's command and a reply's; the
        // kernel does not notify with it.
        assert!(Devlink::parse_events(&frame(1, &[])).is_empty());
        // A port notification (PORT_NEW, 7) still carries its index (3).
        let port = Devlink::parse_events(&frame(7, &nla(3, &2u32.to_ne_bytes())));
        assert!(matches!(port.as_slice(), [E::NewPort { port_index: 2, .. }]), "{port:?}");
    }
}
