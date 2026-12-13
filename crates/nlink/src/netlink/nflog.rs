//! NFLOG: reading the packets `log group N` sends (#528).
//!
//! An nftables `log group N` (or iptables `-j NFLOG --nflog-group N`)
//! hands each matched packet to `nfnetlink_log`, which sends it to the
//! netlink socket bound to group `N` in that namespace. A syslog `log`
//! writes nothing in any namespace but the initial one unless the host
//! sets `net.netfilter.nf_log_all_netns=1`; an NFLOG group has no such
//! limit, which makes it how a lab sees what its firewall logged.
//!
//! ```no_run
//! # async fn example() -> nlink::Result<()> {
//! use nlink::netlink::{Connection, Nflog};
//! use tokio_stream::StreamExt;
//!
//! let nflog = Connection::<Nflog>::new()?;
//! nflog.bind_group(5, 0xffff).await?;
//! let mut packets = nflog.events().await;
//! while let Some(packet) = packets.next().await {
//!     let packet = packet?;
//!     println!("{:?}: {} bytes on {:?}", packet.prefix, packet.payload.len(), packet.indev);
//! }
//! # Ok(())
//! # }
//! ```

use std::time::Duration;

use super::attr::{AttrIter, get};
use super::builder::MessageBuilder;
use super::connection::Connection;
use super::error::Result;
use super::message::{NLM_F_ACK, NLM_F_REQUEST};
use super::protocol::Nflog;

/// `NFNL_SUBSYS_ULOG` — `nfnetlink_log`'s subsystem.
pub const NFNL_SUBSYS_ULOG: u16 = 4;
/// `NFULNL_MSG_PACKET` — a logged packet, kernel to user.
pub const NFULNL_MSG_PACKET: u16 = 0;
/// `NFULNL_MSG_CONFIG` — bind, unbind, set the copy mode.
pub const NFULNL_MSG_CONFIG: u16 = 1;

/// `NFULA_CFG_CMD` — an `nfulnl_msg_config_cmd`.
pub const NFULA_CFG_CMD: u16 = 1;
/// `NFULA_CFG_MODE` — an `nfulnl_msg_config_mode`.
pub const NFULA_CFG_MODE: u16 = 2;
/// `NFULA_CFG_NLBUFSIZ` — the size of the buffer a batch is built in.
pub const NFULA_CFG_NLBUFSIZ: u16 = 3;
/// `NFULA_CFG_TIMEOUT` — how long a batch waits, in 1/100 s.
pub const NFULA_CFG_TIMEOUT: u16 = 4;
/// `NFULA_CFG_QTHRESH` — how many packets make a batch.
pub const NFULA_CFG_QTHRESH: u16 = 5;
/// `NFULA_CFG_FLAGS` — `NFULNL_CFG_F_*`.
pub const NFULA_CFG_FLAGS: u16 = 6;
/// `NFULNL_CFG_F_SEQ` — number the group's packets.
pub const NFULNL_CFG_F_SEQ: u16 = 0x0001;
/// `NFULNL_CFG_F_SEQ_GLOBAL` — number them across all groups.
pub const NFULNL_CFG_F_SEQ_GLOBAL: u16 = 0x0002;
/// `NFULNL_CFG_F_CONNTRACK` — attach the packet's conntrack entry.
pub const NFULNL_CFG_F_CONNTRACK: u16 = 0x0004;
/// `NFULNL_CFG_CMD_BIND` — receive a group's packets.
pub const NFULNL_CFG_CMD_BIND: u8 = 1;
/// `NFULNL_CFG_CMD_UNBIND`.
pub const NFULNL_CFG_CMD_UNBIND: u8 = 2;
/// `NFULNL_COPY_PACKET` — copy the packet, up to the copy range.
pub const NFULNL_COPY_PACKET: u8 = 0x02;

/// `NFULA_PACKET_HDR` — an `nfulnl_msg_packet_hdr`.
pub const NFULA_PACKET_HDR: u16 = 1;
/// `NFULA_MARK` — the packet mark.
pub const NFULA_MARK: u16 = 2;
/// `NFULA_TIMESTAMP` — an `nfulnl_msg_packet_timestamp`.
pub const NFULA_TIMESTAMP: u16 = 3;
/// `NFULA_IFINDEX_INDEV`.
pub const NFULA_IFINDEX_INDEV: u16 = 4;
/// `NFULA_IFINDEX_OUTDEV`.
pub const NFULA_IFINDEX_OUTDEV: u16 = 5;
/// `NFULA_IFINDEX_PHYSINDEV` — the bridge port it came in on.
pub const NFULA_IFINDEX_PHYSINDEV: u16 = 6;
/// `NFULA_IFINDEX_PHYSOUTDEV`.
pub const NFULA_IFINDEX_PHYSOUTDEV: u16 = 7;
/// `NFULA_HWADDR` — an `nfulnl_msg_packet_hw`.
pub const NFULA_HWADDR: u16 = 8;
/// `NFULA_PAYLOAD` — the packet, from the network header.
pub const NFULA_PAYLOAD: u16 = 9;
/// `NFULA_PREFIX` — the rule's log prefix.
pub const NFULA_PREFIX: u16 = 10;
/// `NFULA_UID` — the sending socket's user.
pub const NFULA_UID: u16 = 11;
/// `NFULA_SEQ` — the group's sequence number (`NFULNL_CFG_F_SEQ`).
pub const NFULA_SEQ: u16 = 12;
/// `NFULA_SEQ_GLOBAL` — the sequence number across all groups
/// (`NFULNL_CFG_F_SEQ_GLOBAL`).
pub const NFULA_SEQ_GLOBAL: u16 = 13;
/// `NFULA_GID` — the sending socket's group.
pub const NFULA_GID: u16 = 14;
/// `NFULA_CT` — the packet's conntrack entry, as ctnetlink attributes
/// (`NFULNL_CFG_F_CONNTRACK`).
pub const NFULA_CT: u16 = 18;
/// `NFULA_CT_INFO` — an `ip_conntrack_info`.
pub const NFULA_CT_INFO: u16 = 19;

/// How a group delivers its packets (#1010), for
/// [`Connection::bind_group_with`].
///
/// The kernel batches a group's packets into one netlink message and
/// sends it when [`queue_threshold`](Self::queue_threshold) packets have
/// gathered or [`timeout`](Self::timeout) has passed, whichever is first.
/// Its defaults are 100 packets and one second, so a quiet group's packet
/// is up to a second late.
///
/// ```no_run
/// # async fn example() -> nlink::Result<()> {
/// use std::time::Duration;
///
/// use nlink::netlink::nflog::NflogGroupConfig;
/// use nlink::netlink::{Connection, Nflog};
///
/// let nflog = Connection::<Nflog>::new()?;
/// // Each packet at once, numbered, with its conntrack entry.
/// let config = NflogGroupConfig::new().queue_threshold(1).sequence(true).conntrack(true);
/// nflog.bind_group_with(5, &config).await?;
/// // Or: batches of 64, sent at least every 50 ms.
/// let batched = NflogGroupConfig::new().queue_threshold(64).timeout(Duration::from_millis(50));
/// nflog.bind_group_with(6, &batched).await?;
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NflogGroupConfig {
    copy_range: u32,
    queue_threshold: Option<u32>,
    timeout: Option<Duration>,
    buffer_size: Option<u32>,
    /// `None` until a flag setter is called: the kernel replaces the whole
    /// flag word when `NFULA_CFG_FLAGS` is sent, so it is sent once any
    /// setter was, turning flags off too.
    flags: Option<u16>,
}

impl Default for NflogGroupConfig {
    fn default() -> Self {
        Self::new()
    }
}

impl NflogGroupConfig {
    /// Whole packets, and the kernel's batching.
    pub fn new() -> Self {
        Self {
            copy_range: 0xffff,
            queue_threshold: None,
            timeout: None,
            buffer_size: None,
            flags: None,
        }
    }

    /// Copy at most `bytes` of each packet (at most 0xffff).
    pub fn copy_range(mut self, bytes: u32) -> Self {
        self.copy_range = bytes;
        self
    }

    /// Send a batch once it holds `packets` packets (`NFULA_CFG_QTHRESH`);
    /// 1 sends each packet at once. A rule's own `queue-threshold` lowers
    /// it for that rule's packets.
    pub fn queue_threshold(mut self, packets: u32) -> Self {
        self.queue_threshold = Some(packets);
        self
    }

    /// Send a batch at the latest this long after its first packet
    /// (`NFULA_CFG_TIMEOUT`). The kernel counts in hundredths of a
    /// second: a shorter time rounds up to one.
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// The size of the buffer a batch is built in (`NFULA_CFG_NLBUFSIZ`),
    /// in bytes. A batch that fills the buffer is sent whatever the
    /// threshold, so the default, about a page, sends three 1200-byte
    /// packets at a time. The kernel takes a size from that default up to
    /// 128 KiB and ignores any other, with no error.
    pub fn buffer_size(mut self, bytes: u32) -> Self {
        self.buffer_size = Some(bytes);
        self
    }

    /// Number the group's packets: [`NflogPacket::seq`]. A gap is a
    /// packet the listener lost.
    pub fn sequence(self, on: bool) -> Self {
        self.flag(NFULNL_CFG_F_SEQ, on)
    }

    /// Number packets across all groups: [`NflogPacket::seq_global`].
    pub fn global_sequence(self, on: bool) -> Self {
        self.flag(NFULNL_CFG_F_SEQ_GLOBAL, on)
    }

    /// Attach each packet's conntrack entry: [`NflogPacket::conntrack`].
    /// Needs `nf_conntrack_netlink`; the kernel answers `EOPNOTSUPP`
    /// without it.
    pub fn conntrack(self, on: bool) -> Self {
        self.flag(NFULNL_CFG_F_CONNTRACK, on)
    }

    fn flag(mut self, flag: u16, on: bool) -> Self {
        let flags = self.flags.unwrap_or(0);
        self.flags = Some(if on { flags | flag } else { flags & !flag });
        self
    }

    /// The config message's attributes, after the bind.
    fn write_into(&self, builder: &mut MessageBuilder) {
        let mut mode = self.copy_range.min(0xffff).to_be_bytes().to_vec();
        mode.extend_from_slice(&[NFULNL_COPY_PACKET, 0]);
        builder.append_attr(NFULA_CFG_MODE, &mode);
        if let Some(packets) = self.queue_threshold {
            builder.append_attr(NFULA_CFG_QTHRESH, &packets.to_be_bytes());
        }
        if let Some(timeout) = self.timeout {
            // Hundredths of a second, rounded up: 0 would be "at once"
            // for a timeout that was asked to be short, not absent.
            let ticks = timeout.as_millis().div_ceil(10).clamp(1, u128::from(u32::MAX)) as u32;
            builder.append_attr(NFULA_CFG_TIMEOUT, &ticks.to_be_bytes());
        }
        if let Some(bytes) = self.buffer_size {
            builder.append_attr(NFULA_CFG_NLBUFSIZ, &bytes.to_be_bytes());
        }
        if let Some(flags) = self.flags {
            builder.append_attr(NFULA_CFG_FLAGS, &flags.to_be_bytes());
        }
    }
}

/// One packet a `log group` rule sent (#528).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct NflogPacket {
    /// The protocol family, `NFPROTO_*`: 2 for IPv4, 10 for IPv6, 7 for
    /// bridge.
    pub family: u8,
    /// The group it was logged to.
    pub group: u16,
    /// The link-layer protocol (ethertype), 0x0800 for IPv4.
    pub hw_protocol: u16,
    /// The netfilter hook it was logged in (`NF_INET_*`).
    pub hook: u8,
    /// The rule's log prefix.
    pub prefix: Option<String>,
    /// The packet mark.
    pub mark: Option<u32>,
    /// When it was logged, since the epoch, if the kernel timestamped it.
    pub timestamp: Option<Duration>,
    /// The input interface's index.
    pub indev: Option<u32>,
    /// The output interface's index.
    pub outdev: Option<u32>,
    /// The bridge port it came in on.
    pub physindev: Option<u32>,
    /// The bridge port it goes out on.
    pub physoutdev: Option<u32>,
    /// The source link-layer address.
    pub hwaddr: Option<Vec<u8>>,
    /// The sending socket's user and group, for a local packet.
    pub uid: Option<u32>,
    /// See [`uid`](Self::uid).
    pub gid: Option<u32>,
    /// The packet's number within its group, from 0, when the group was
    /// bound with [`NflogGroupConfig::sequence`].
    pub seq: Option<u32>,
    /// Its number across all groups
    /// ([`NflogGroupConfig::global_sequence`]).
    pub seq_global: Option<u32>,
    /// The packet's conntrack entry ([`NflogGroupConfig::conntrack`]);
    /// `None` for a packet that is not tracked.
    pub conntrack: Option<super::netfilter::ConntrackEntry>,
    /// Where the packet stands in its connection (`NFULA_CT_INFO`, an
    /// `ip_conntrack_info`): 0 established, 2 new, 3 a reply.
    pub ct_info: Option<u32>,
    /// The packet, from its network header, up to the copy range.
    pub payload: Vec<u8>,
}

impl NflogPacket {
    /// Decode one `NFULNL_MSG_PACKET` payload: the nfgenmsg, then the
    /// attributes. `None` for one too short to hold the nfgenmsg.
    pub(crate) fn parse(payload: &[u8]) -> Option<Self> {
        let (head, attrs) = (payload.get(..4)?, &payload[4..]);
        let mut packet = Self {
            family: head[0],
            group: u16::from_be_bytes([head[2], head[3]]),
            hw_protocol: 0,
            hook: 0,
            prefix: None,
            mark: None,
            timestamp: None,
            indev: None,
            outdev: None,
            physindev: None,
            physoutdev: None,
            hwaddr: None,
            uid: None,
            gid: None,
            seq: None,
            seq_global: None,
            conntrack: None,
            ct_info: None,
            payload: Vec::new(),
        };
        for (attr, value) in AttrIter::new(attrs) {
            match attr & 0x7FFF {
                NFULA_PACKET_HDR if value.len() >= 3 => {
                    packet.hw_protocol = u16::from_be_bytes([value[0], value[1]]);
                    packet.hook = value[2];
                }
                NFULA_MARK => packet.mark = get::u32_be(value).ok(),
                NFULA_TIMESTAMP if value.len() >= 16 => {
                    let sec = u64::from_be_bytes(value[..8].try_into().ok()?);
                    let usec = u64::from_be_bytes(value[8..16].try_into().ok()?);
                    packet.timestamp = Some(Duration::from_secs(sec) + Duration::from_micros(usec));
                }
                NFULA_IFINDEX_INDEV => packet.indev = get::u32_be(value).ok(),
                NFULA_IFINDEX_OUTDEV => packet.outdev = get::u32_be(value).ok(),
                NFULA_IFINDEX_PHYSINDEV => packet.physindev = get::u32_be(value).ok(),
                NFULA_IFINDEX_PHYSOUTDEV => packet.physoutdev = get::u32_be(value).ok(),
                // `hw_addrlen` (be16), two bytes of padding, then the address.
                NFULA_HWADDR if value.len() >= 4 => {
                    let len = usize::from(u16::from_be_bytes([value[0], value[1]]));
                    packet.hwaddr = value.get(4..4 + len).map(<[u8]>::to_vec);
                }
                NFULA_PAYLOAD => packet.payload = value.to_vec(),
                NFULA_PREFIX => {
                    packet.prefix = get::string(value).ok().map(str::to_string);
                }
                NFULA_UID => packet.uid = get::u32_be(value).ok(),
                NFULA_GID => packet.gid = get::u32_be(value).ok(),
                NFULA_SEQ => packet.seq = get::u32_be(value).ok(),
                NFULA_SEQ_GLOBAL => packet.seq_global = get::u32_be(value).ok(),
                // The entry's ctnetlink attributes, with no nfgenmsg
                // ahead of them: the packet's family stands in.
                NFULA_CT => {
                    let body = [&[head[0], 0, 0, 0], value].concat();
                    packet.conntrack = super::netfilter::parse_conntrack_body(&body);
                }
                NFULA_CT_INFO => packet.ct_info = get::u32_be(value).ok(),
                _ => {}
            }
        }
        Some(packet)
    }
}

/// The netlink message type of an `nfnetlink_log` message.
const fn msg_type(msg: u16) -> u16 {
    (NFNL_SUBSYS_ULOG << 8) | msg
}

#[nlink_macros::send_futures]
impl Connection<Nflog> {
    /// Receive group `group`'s packets on this connection (#528), each
    /// copied up to `copy_range` bytes (at most 0xffff). Read them with
    /// [`events`](Connection::events); a group has one listener at a time
    /// per namespace (`EBUSY` for a second).
    ///
    /// The kernel's batching applies: a packet arrives when 100 have
    /// gathered or a second has passed. [`bind_group_with`] sets that.
    ///
    /// [`bind_group_with`]: Connection::bind_group_with
    pub async fn bind_group(&self, group: u16, copy_range: u32) -> Result<()> {
        self.bind_group_with(group, &NflogGroupConfig::new().copy_range(copy_range))
            .await
    }

    /// Receive group `group`'s packets as `config` says (#1010): how much
    /// of each, how many per batch, how long a batch may wait, and
    /// whether they are numbered or carry their conntrack entry.
    ///
    /// A group that is bound already, by this connection too, is `EBUSY`:
    /// [`configure_group`](Connection::configure_group) changes one.
    ///
    /// When the kernel refuses the configuration (`conntrack(true)`
    /// without `nf_conntrack_netlink` is `EOPNOTSUPP`), the group is
    /// unbound again before the error is returned, so a retry can bind it.
    pub async fn bind_group_with(&self, group: u16, config: &NflogGroupConfig) -> Result<()> {
        self.send_ack(self::config(group, NFULNL_CFG_CMD_BIND)).await?;
        if let Err(e) = self.configure_group(group, config).await {
            if let Err(unbind) = self.unbind_group(group).await {
                tracing::warn!(group, error = %unbind, "nflog: could not unbind a group whose configuration was refused");
            }
            return Err(e);
        }
        Ok(())
    }

    /// Change how a group this connection has bound delivers its packets
    /// (#1010). What `config` leaves unset keeps its value, except the
    /// copy range, which is always sent. The flags are sent, all of them,
    /// once any flag setter was called: `sequence(false)` turns numbering
    /// off. `ENODEV` for a group that is not bound, `EPERM`
    /// for one another socket holds.
    pub async fn configure_group(&self, group: u16, config: &NflogGroupConfig) -> Result<()> {
        let mut builder = config_message(group);
        config.write_into(&mut builder);
        self.send_ack(builder).await
    }

    /// Stop receiving group `group`'s packets.
    pub async fn unbind_group(&self, group: u16) -> Result<()> {
        self.send_ack(config(group, NFULNL_CFG_CMD_UNBIND)).await
    }
}

/// A config message for `group`, with no attributes yet.
fn config_message(group: u16) -> MessageBuilder {
    let mut builder = MessageBuilder::new(msg_type(NFULNL_MSG_CONFIG), NLM_F_REQUEST | NLM_F_ACK);
    // nfgenmsg: AF_UNSPEC, NFNETLINK_V0, the group as res_id (big-endian).
    let [hi, lo] = group.to_be_bytes();
    builder.append_bytes(&[0, 0, hi, lo]);
    builder
}

/// A config message for `group` carrying `command`.
fn config(group: u16, command: u8) -> MessageBuilder {
    let mut builder = config_message(group);
    builder.append_attr(NFULA_CFG_CMD, &[command]);
    builder
}

/// Whether a netlink message type is a logged packet.
pub(crate) fn is_packet(nlmsg_type: u16) -> bool {
    nlmsg_type == msg_type(NFULNL_MSG_PACKET)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #1010: the tuning attributes, as `nfulnl_recv_config` reads them:
    /// big-endian, the timeout in hundredths of a second.
    #[test]
    fn a_groups_tuning_is_written_big_endian() {
        let attrs = |config: &NflogGroupConfig| {
            let mut b = MessageBuilder::new(0, 0);
            config.write_into(&mut b);
            b.finish()[16..].to_vec()
        };
        // Only the copy mode by default: range 0xffff, NFULNL_COPY_PACKET.
        assert_eq!(attrs(&NflogGroupConfig::new()), [10, 0, 2, 0, 0, 0, 0xff, 0xff, 2, 0, 0, 0]);
        let tuned = NflogGroupConfig::new()
            .copy_range(64)
            .queue_threshold(5)
            .timeout(Duration::from_millis(1234))
            .buffer_size(65536)
            .sequence(true)
            .conntrack(true)
            .global_sequence(true)
            .global_sequence(false);
        #[rustfmt::skip]
        let want = [
            10, 0, 2, 0, 0, 0, 0, 64, 2, 0, 0, 0, // NFULA_CFG_MODE
            8, 0, 5, 0, 0, 0, 0, 5,               // NFULA_CFG_QTHRESH
            8, 0, 4, 0, 0, 0, 0, 124,             // NFULA_CFG_TIMEOUT: 1234 ms rounds up
            8, 0, 3, 0, 0, 1, 0, 0,               // NFULA_CFG_NLBUFSIZ
            6, 0, 6, 0, 0, 5, 0, 0,               // NFULA_CFG_FLAGS: SEQ | CONNTRACK
        ];
        assert_eq!(attrs(&tuned), want);
        // Flags turned off are sent as a zero word: the kernel replaces
        // the whole word, and nothing sent would leave them on.
        let off = attrs(&NflogGroupConfig::new().sequence(true).sequence(false));
        assert_eq!(off[12..], [6, 0, 6, 0, 0, 0, 0, 0]);
        // A timeout under a hundredth is one, not none.
        let short = attrs(&NflogGroupConfig::new().timeout(Duration::from_millis(1)));
        assert_eq!(short[12..], [8, 0, 4, 0, 0, 0, 0, 1]);
    }

    /// A packet as `__build_packet_message` lays it out.
    #[test]
    fn a_logged_packet_decodes() {
        let mut b = MessageBuilder::new(0, 0);
        b.append_bytes(&[2, 0, 0, 5]); // NFPROTO_IPV4, group 5
        b.append_attr(NFULA_PACKET_HDR, &[0x08, 0x00, 1, 0]);
        b.append_attr(NFULA_MARK, &7u32.to_be_bytes());
        let mut ts = 1_700_000_000u64.to_be_bytes().to_vec();
        ts.extend(250_000u64.to_be_bytes());
        b.append_attr(NFULA_TIMESTAMP, &ts);
        b.append_attr(NFULA_IFINDEX_INDEV, &3u32.to_be_bytes());
        b.append_attr(NFULA_HWADDR, &[0, 6, 0, 0, 2, 0, 0, 0, 0, 1, 0, 0]);
        b.append_attr(NFULA_PREFIX, b"lab: \0");
        b.append_attr(NFULA_PAYLOAD, &[0x45, 0, 0, 33]);
        let bytes = b.finish();
        let packet = NflogPacket::parse(&bytes[16..]).unwrap();
        assert_eq!((packet.family, packet.group, packet.hw_protocol, packet.hook), (2, 5, 0x0800, 1));
        assert_eq!(packet.mark, Some(7));
        assert_eq!(packet.timestamp, Some(Duration::from_secs(1_700_000_000) + Duration::from_millis(250)));
        assert_eq!(packet.indev, Some(3));
        assert_eq!(packet.hwaddr.as_deref(), Some(&[2, 0, 0, 0, 0, 1][..]));
        assert_eq!(packet.prefix.as_deref(), Some("lab: "));
        assert_eq!(packet.payload, [0x45, 0, 0, 33]);
        assert!(is_packet(0x0400));
        assert!(!is_packet(0x0401));
    }

    #[test]
    fn a_bind_names_the_group_in_res_id() {
        let bytes = config(0x0105, NFULNL_CFG_CMD_BIND).finish();
        assert_eq!(u16::from_ne_bytes([bytes[4], bytes[5]]), 0x0401);
        assert_eq!(&bytes[16..20], [0, 0, 0x01, 0x05]);
        assert_eq!(&bytes[20..25], [5, 0, 1, 0, 1]);
    }
}
