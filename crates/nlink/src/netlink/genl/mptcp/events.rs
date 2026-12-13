//! The `mptcp_pm_events` group as a typed stream (#1011).
//!
//! The kernel reports what happens to every MPTCP connection of a
//! namespace: a connection created, established and closed, an address
//! the peer announced or took back, a subflow established or closed or
//! given a new priority, a listening socket opened or closed. A
//! userspace path manager (`net.mptcp.pm_type = 1`) is driven by them:
//! the token an `Established` event carries is what
//! [`announce_addr`](crate::netlink::Connection::announce_addr) and
//! [`create_subflow`](crate::netlink::Connection::create_subflow) take.
//!
//! ```no_run
//! # async fn example() -> nlink::Result<()> {
//! use nlink::netlink::genl::mptcp::MptcpEvent;
//! use nlink::netlink::{Connection, Mptcp};
//! use tokio_stream::StreamExt;
//!
//! let watcher = Connection::<Mptcp>::new_async().await?;
//! watcher.subscribe()?;
//! let mut events = watcher.events().await;
//! while let Some(event) = events.next().await {
//!     match event? {
//!         MptcpEvent::Established(c) => println!("{:08x}: {} -> {}", c.token, c.local, c.remote),
//!         MptcpEvent::Announced { token, rem_id, addr, .. } => {
//!             println!("{token:08x}: the peer has {addr} as id {rem_id}");
//!         }
//!         MptcpEvent::SubflowClosed(s) => println!("{:08x}: lost {}", s.token, s.local),
//!         _ => {}
//!     }
//! }
//! # Ok(())
//! # }
//! ```

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::netlink::attr::AttrIter;
use crate::netlink::genl::GENL_HDRLEN;
use crate::netlink::types::mptcp::mptcp_attr;

/// `MPTCP_PM_EV_GRP_NAME` — the multicast group the events are sent to.
pub const MPTCP_PM_EV_GRP_NAME: &str = "mptcp_pm_events";

const MPTCP_EVENT_CREATED: u8 = 1;
const MPTCP_EVENT_ESTABLISHED: u8 = 2;
const MPTCP_EVENT_CLOSED: u8 = 3;
const MPTCP_EVENT_ANNOUNCED: u8 = 6;
const MPTCP_EVENT_REMOVED: u8 = 7;
const MPTCP_EVENT_SUB_ESTABLISHED: u8 = 10;
const MPTCP_EVENT_SUB_CLOSED: u8 = 11;
const MPTCP_EVENT_SUB_PRIORITY: u8 = 13;
const MPTCP_EVENT_LISTENER_CREATED: u8 = 15;
const MPTCP_EVENT_LISTENER_CLOSED: u8 = 16;

/// One event of the `mptcp_pm_events` group (#1011).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum MptcpEvent {
    /// `MPTCP_EVENT_CREATED` — a connection exists: the first subflow's
    /// handshake is under way. The time to announce addresses.
    Created(MptcpConnectionInfo),
    /// `MPTCP_EVENT_ESTABLISHED` — the connection is established, and new
    /// subflows can be opened. It can come long after `Created`: the
    /// kernel waits for data from the peer.
    Established(MptcpConnectionInfo),
    /// `MPTCP_EVENT_CLOSED` — the connection is gone.
    Closed {
        /// The connection's token.
        token: u32,
    },
    /// `MPTCP_EVENT_ANNOUNCED` — the peer announced an address.
    Announced {
        /// The connection's token.
        token: u32,
        /// The id the peer gave the address.
        rem_id: u8,
        /// The address.
        addr: IpAddr,
        /// The port to reach it on: the announced one, or the
        /// connection's when the peer named none.
        port: Option<u16>,
    },
    /// `MPTCP_EVENT_REMOVED` — the peer took an address back.
    Removed {
        /// The connection's token.
        token: u32,
        /// The address's id.
        rem_id: u8,
    },
    /// `MPTCP_EVENT_SUB_ESTABLISHED` — a subflow joined the connection.
    SubflowEstablished(MptcpSubflowInfo),
    /// `MPTCP_EVENT_SUB_CLOSED` — a subflow is gone.
    SubflowClosed(MptcpSubflowInfo),
    /// `MPTCP_EVENT_SUB_PRIORITY` — a subflow's backup flag changed.
    SubflowPriority(MptcpSubflowInfo),
    /// `MPTCP_EVENT_LISTENER_CREATED` — an MPTCP socket started
    /// listening: an application's `listen(2)`, or the listener the
    /// kernel opens for an address announced with a port.
    ListenerCreated {
        /// Where it listens.
        addr: SocketAddr,
    },
    /// `MPTCP_EVENT_LISTENER_CLOSED` — a listening MPTCP socket closed.
    ListenerClosed {
        /// Where it listened.
        addr: SocketAddr,
    },
}

impl MptcpEvent {
    /// The token of the connection the event is about; `None` for a
    /// listener's.
    pub fn token(&self) -> Option<u32> {
        match self {
            Self::Created(c) | Self::Established(c) => Some(c.token),
            Self::SubflowEstablished(s) | Self::SubflowClosed(s) | Self::SubflowPriority(s) => Some(s.token),
            Self::Closed { token } | Self::Announced { token, .. } | Self::Removed { token, .. } => Some(*token),
            Self::ListenerCreated { .. } | Self::ListenerClosed { .. } => None,
        }
    }
}

/// A connection, as a [`Created`](MptcpEvent::Created) or
/// [`Established`](MptcpEvent::Established) event describes it: its
/// token and its first subflow.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct MptcpConnectionInfo {
    /// The connection's token: what the per-connection commands take.
    pub token: u32,
    /// The first subflow's local address and port.
    pub local: SocketAddr,
    /// Its remote address and port.
    pub remote: SocketAddr,
    /// The local address's id.
    pub loc_id: u8,
    /// The remote address's id.
    pub rem_id: u8,
    /// Whether this end accepted the connection (`MPTCP_ATTR_SERVER_SIDE`,
    /// Linux 6.3). `None` from a kernel that does not say.
    pub server_side: Option<bool>,
    /// `MPTCP_ATTR_FLAGS`, from a kernel that sends them.
    pub flags: Option<u16>,
}

/// A subflow, as the subflow events describe it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct MptcpSubflowInfo {
    /// The connection's token.
    pub token: u32,
    /// The subflow's local address and port.
    pub local: SocketAddr,
    /// Its remote address and port.
    pub remote: SocketAddr,
    /// The local address's id.
    pub loc_id: u8,
    /// The remote address's id.
    pub rem_id: u8,
    /// Whether it is a backup subflow.
    pub backup: bool,
    /// The interface it is bound to, if it is bound to one.
    pub ifindex: Option<u32>,
    /// The socket error (an errno), if there is one: why a subflow
    /// closed.
    pub error: Option<u8>,
    /// The reason of the reset that closed it (`MPTCP_RST_*`).
    pub reset_reason: Option<u32>,
    /// That reset's flags.
    pub reset_flags: Option<u32>,
    /// `MPTCP_ATTR_TIMEOUT`.
    pub timeout: Option<u32>,
}

/// The attributes of one event, whichever it is.
#[derive(Default)]
struct Attrs {
    token: Option<u32>,
    loc_id: Option<u8>,
    rem_id: Option<u8>,
    saddr: Option<IpAddr>,
    daddr: Option<IpAddr>,
    sport: Option<u16>,
    dport: Option<u16>,
    backup: Option<u8>,
    error: Option<u8>,
    flags: Option<u16>,
    timeout: Option<u32>,
    if_idx: Option<i32>,
    reset_reason: Option<u32>,
    reset_flags: Option<u32>,
    server_side: Option<u8>,
}

impl Attrs {
    fn read(data: &[u8]) -> Self {
        let u8_of = |v: &[u8]| v.first().copied();
        let u16_of = |v: &[u8]| v.first_chunk::<2>().copied();
        let u32_of = |v: &[u8]| v.first_chunk::<4>().copied();
        let v4 = |v: &[u8]| u32_of(v).map(|b| IpAddr::V4(Ipv4Addr::from(b)));
        let v6 = |v: &[u8]| v.first_chunk::<16>().map(|b| IpAddr::V6(Ipv6Addr::from(*b)));
        let mut attrs = Self::default();
        for (kind, value) in AttrIter::new(data) {
            match kind & 0x3FFF {
                mptcp_attr::TOKEN => attrs.token = u32_of(value).map(u32::from_ne_bytes),
                mptcp_attr::LOC_ID => attrs.loc_id = u8_of(value),
                mptcp_attr::REM_ID => attrs.rem_id = u8_of(value),
                mptcp_attr::SADDR4 => attrs.saddr = v4(value),
                mptcp_attr::SADDR6 => attrs.saddr = v6(value),
                mptcp_attr::DADDR4 => attrs.daddr = v4(value),
                mptcp_attr::DADDR6 => attrs.daddr = v6(value),
                mptcp_attr::SPORT => attrs.sport = u16_of(value).map(u16::from_be_bytes),
                mptcp_attr::DPORT => attrs.dport = u16_of(value).map(u16::from_be_bytes),
                mptcp_attr::BACKUP => attrs.backup = u8_of(value),
                mptcp_attr::ERROR => attrs.error = u8_of(value),
                mptcp_attr::FLAGS => attrs.flags = u16_of(value).map(u16::from_ne_bytes),
                mptcp_attr::TIMEOUT => attrs.timeout = u32_of(value).map(u32::from_ne_bytes),
                mptcp_attr::IF_IDX => attrs.if_idx = u32_of(value).map(i32::from_ne_bytes),
                mptcp_attr::RESET_REASON => attrs.reset_reason = u32_of(value).map(u32::from_ne_bytes),
                mptcp_attr::RESET_FLAGS => attrs.reset_flags = u32_of(value).map(u32::from_ne_bytes),
                mptcp_attr::SERVER_SIDE => attrs.server_side = u8_of(value),
                _ => {}
            }
        }
        attrs
    }

    fn local(&self) -> Option<SocketAddr> {
        Some(SocketAddr::new(self.saddr?, self.sport?))
    }

    fn remote(&self) -> Option<SocketAddr> {
        Some(SocketAddr::new(self.daddr?, self.dport?))
    }

    fn connection(&self) -> Option<MptcpConnectionInfo> {
        Some(MptcpConnectionInfo {
            token: self.token?,
            local: self.local()?,
            remote: self.remote()?,
            loc_id: self.loc_id.unwrap_or(0),
            rem_id: self.rem_id.unwrap_or(0),
            server_side: self.server_side.map(|side| side != 0),
            flags: self.flags,
        })
    }

    fn subflow(&self) -> Option<MptcpSubflowInfo> {
        Some(MptcpSubflowInfo {
            token: self.token?,
            local: self.local()?,
            remote: self.remote()?,
            loc_id: self.loc_id.unwrap_or(0),
            rem_id: self.rem_id.unwrap_or(0),
            backup: self.backup.is_some_and(|backup| backup != 0),
            // The kernel sends the bound interface as an s32, and none
            // when the subflow is not bound.
            ifindex: self.if_idx.and_then(|index| u32::try_from(index).ok()).filter(|&index| index != 0),
            error: self.error,
            reset_reason: self.reset_reason,
            reset_flags: self.reset_flags,
            timeout: self.timeout,
        })
    }
}

/// Parse one GENL message payload (after the nlmsghdr) of the events
/// group. `None` for a command this does not know, or for an event
/// missing what defines it: a subscriber skips it.
pub(crate) fn parse_mptcp_event(payload: &[u8]) -> Option<MptcpEvent> {
    let cmd = *payload.first()?;
    let attrs = Attrs::read(payload.get(GENL_HDRLEN..)?);
    Some(match cmd {
        MPTCP_EVENT_CREATED => MptcpEvent::Created(attrs.connection()?),
        MPTCP_EVENT_ESTABLISHED => MptcpEvent::Established(attrs.connection()?),
        MPTCP_EVENT_CLOSED => MptcpEvent::Closed { token: attrs.token? },
        MPTCP_EVENT_ANNOUNCED => MptcpEvent::Announced {
            token: attrs.token?,
            rem_id: attrs.rem_id?,
            addr: attrs.daddr?,
            port: attrs.dport,
        },
        MPTCP_EVENT_REMOVED => MptcpEvent::Removed {
            token: attrs.token?,
            rem_id: attrs.rem_id?,
        },
        MPTCP_EVENT_SUB_ESTABLISHED => MptcpEvent::SubflowEstablished(attrs.subflow()?),
        MPTCP_EVENT_SUB_CLOSED => MptcpEvent::SubflowClosed(attrs.subflow()?),
        MPTCP_EVENT_SUB_PRIORITY => MptcpEvent::SubflowPriority(attrs.subflow()?),
        MPTCP_EVENT_LISTENER_CREATED => MptcpEvent::ListenerCreated { addr: attrs.local()? },
        MPTCP_EVENT_LISTENER_CLOSED => MptcpEvent::ListenerClosed { addr: attrs.local()? },
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nla(kind: u16, value: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&((4 + value.len()) as u16).to_ne_bytes());
        out.extend_from_slice(&kind.to_ne_bytes());
        out.extend_from_slice(value);
        out.resize(out.len().next_multiple_of(4), 0);
        out
    }

    /// A genlmsghdr (cmd, version 1, reserved) and the attributes.
    fn event(cmd: u8, attrs: &[Vec<u8>]) -> Vec<u8> {
        let mut out = vec![cmd, 1, 0, 0];
        out.extend(attrs.iter().flatten());
        out
    }

    /// A subflow as `mptcp_event_add_subflow` writes it: family, ids,
    /// addresses in network order, ports big-endian.
    fn subflow_attrs() -> Vec<Vec<u8>> {
        vec![
            nla(1, &0xdead_beef_u32.to_ne_bytes()), // TOKEN
            nla(2, &2u16.to_ne_bytes()),            // FAMILY
            nla(5, &[10, 0, 0, 3]),                 // SADDR4
            nla(7, &[10, 0, 0, 2]),                 // DADDR4
            nla(9, &40000u16.to_be_bytes()),        // SPORT
            nla(10, &443u16.to_be_bytes()),         // DPORT
            nla(3, &[2]),                           // LOC_ID
            nla(4, &[1]),                           // REM_ID
        ]
    }

    #[test]
    fn a_connections_events_carry_its_token_and_first_subflow() {
        let mut attrs = subflow_attrs();
        attrs.push(nla(18, &[1])); // SERVER_SIDE
        let created = parse_mptcp_event(&event(1, &attrs)).expect("a Created event");
        let MptcpEvent::Created(info) = &created else {
            panic!("{created:?}");
        };
        assert_eq!(info.token, 0xdead_beef);
        assert_eq!(info.local, "10.0.0.3:40000".parse().unwrap());
        assert_eq!(info.remote, "10.0.0.2:443".parse().unwrap());
        assert_eq!((info.loc_id, info.rem_id, info.server_side), (2, 1, Some(true)));
        assert_eq!(created.token(), Some(0xdead_beef));
        assert!(matches!(parse_mptcp_event(&event(2, &attrs)), Some(MptcpEvent::Established(_))));
        // CLOSED has the token alone.
        assert_eq!(
            parse_mptcp_event(&event(3, &attrs[..1])),
            Some(MptcpEvent::Closed { token: 0xdead_beef })
        );
    }

    #[test]
    fn a_subflows_events_carry_backup_interface_and_reset() {
        let mut attrs = subflow_attrs();
        attrs.push(nla(11, &[1])); // BACKUP
        attrs.push(nla(15, &7i32.to_ne_bytes())); // IF_IDX
        attrs.push(nla(12, &[104])); // ERROR: ECONNRESET
        attrs.push(nla(16, &4u32.to_ne_bytes())); // RESET_REASON
        attrs.push(nla(17, &1u32.to_ne_bytes())); // RESET_FLAGS
        let Some(MptcpEvent::SubflowClosed(info)) = parse_mptcp_event(&event(11, &attrs)) else {
            panic!("a SubflowClosed event");
        };
        assert!(info.backup);
        assert_eq!((info.ifindex, info.error), (Some(7), Some(104)));
        assert_eq!((info.reset_reason, info.reset_flags), (Some(4), Some(1)));
        assert!(matches!(parse_mptcp_event(&event(10, &attrs)), Some(MptcpEvent::SubflowEstablished(_))));
        assert!(matches!(parse_mptcp_event(&event(13, &attrs)), Some(MptcpEvent::SubflowPriority(_))));
    }

    #[test]
    fn announcements_listeners_and_what_is_not_an_event() {
        let token = nla(1, &9u32.to_ne_bytes());
        let v6 = "2001:db8::7".parse::<Ipv6Addr>().unwrap();
        let announced = event(6, &[token.clone(), nla(4, &[3]), nla(8, &v6.octets()), nla(10, &8443u16.to_be_bytes())]);
        assert_eq!(
            parse_mptcp_event(&announced),
            Some(MptcpEvent::Announced { token: 9, rem_id: 3, addr: IpAddr::V6(v6), port: Some(8443) })
        );
        assert_eq!(
            parse_mptcp_event(&event(7, &[token.clone(), nla(4, &[3])])),
            Some(MptcpEvent::Removed { token: 9, rem_id: 3 })
        );
        let listener = [nla(2, &2u16.to_ne_bytes()), nla(9, &8443u16.to_be_bytes()), nla(5, &[10, 0, 0, 1])];
        let addr: SocketAddr = "10.0.0.1:8443".parse().unwrap();
        assert_eq!(parse_mptcp_event(&event(15, &listener)), Some(MptcpEvent::ListenerCreated { addr }));
        assert_eq!(parse_mptcp_event(&event(16, &listener)), Some(MptcpEvent::ListenerClosed { addr }));
        assert_eq!(parse_mptcp_event(&event(16, &listener)).and_then(|e| e.token()), None);

        // A reply to a request (GET_LIMITS is 6 too, on another group and
        // seq), an unknown command, an event short of its token, a frame
        // short of its header: none is an event, and none is fatal.
        assert_eq!(parse_mptcp_event(&event(99, std::slice::from_ref(&token))), None);
        assert_eq!(parse_mptcp_event(&event(7, &[token])), None, "no rem_id");
        assert_eq!(parse_mptcp_event(&event(3, &[])), None, "no token");
        assert_eq!(parse_mptcp_event(&[10, 1]), None);
        assert_eq!(parse_mptcp_event(&[]), None);
    }
}
