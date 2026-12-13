//! Named stateful objects — counters, quotas, limits, conntrack helpers,
//! timeouts and expectations, security marks, connection limits, synproxies
//! and tunnels a table holds by name and rules share (`counter name "web"`,
//! `quota name "q"`, `ct helper set "ftp-std"`), and that object maps pick
//! per packet. ipset's per-element `counters` become a map of counter objects.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use super::expr::{LimitExpr, QuotaExpr, SynproxyExpr};
use super::types::Family;
use super::*;
use crate::netlink::attr::{AttrIter, get};
use crate::netlink::builder::MessageBuilder;
use crate::netlink::error::{Error, Result};

/// The kind of a stateful object: `NFT_OBJECT_*`. Every kind the kernel had
/// at 6.12 is named (#1013); [`ObjectState::Other`] carries a later one as
/// read back.
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u32)]
#[non_exhaustive]
pub enum ObjectType {
    /// `NFT_OBJECT_COUNTER`.
    Counter = 1,
    /// `NFT_OBJECT_QUOTA`.
    Quota = 2,
    /// `NFT_OBJECT_CT_HELPER`.
    CtHelper = 3,
    /// `NFT_OBJECT_LIMIT`.
    Limit = 4,
    /// `NFT_OBJECT_CONNLIMIT`.
    Connlimit = 5,
    /// `NFT_OBJECT_TUNNEL`.
    Tunnel = 6,
    /// `NFT_OBJECT_CT_TIMEOUT`.
    CtTimeout = 7,
    /// `NFT_OBJECT_SECMARK`.
    Secmark = 8,
    /// `NFT_OBJECT_CT_EXPECT`.
    CtExpect = 9,
    /// `NFT_OBJECT_SYNPROXY`.
    Synproxy = 10,
}

impl ObjectType {
    pub(crate) fn from_u32(v: u32) -> Option<Self> {
        match v {
            1 => Some(Self::Counter),
            2 => Some(Self::Quota),
            3 => Some(Self::CtHelper),
            4 => Some(Self::Limit),
            5 => Some(Self::Connlimit),
            6 => Some(Self::Tunnel),
            7 => Some(Self::CtTimeout),
            8 => Some(Self::Secmark),
            9 => Some(Self::CtExpect),
            10 => Some(Self::Synproxy),
            _ => None,
        }
    }
}

/// What an object is configured to do.
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ObjectConfig {
    /// A counter: packets and bytes.
    Counter,
    /// A byte quota — see [`QuotaExpr`].
    Quota(QuotaExpr),
    /// A packet-rate limit — see [`LimitExpr`].
    Limit(LimitExpr),
    /// A conntrack helper — see [`CtHelperObject`] (#703).
    CtHelper(CtHelperObject),
    /// Conntrack timeouts — see [`CtTimeoutObject`].
    CtTimeout(CtTimeoutObject),
    /// A security mark, by its LSM security context (#703): `secmark
    /// <name> { "system_u:object_r:ssh_server_packet_t:s0" }` under
    /// SELinux, a label such as `"unconfined"` under AppArmor. Given with
    /// [`Rule::set_secmark`](super::Rule::set_secmark); the kernel refuses
    /// a context its LSM does not know.
    Secmark(String),
    /// A connection limit — see [`ConnlimitObject`] (#1013).
    Connlimit(ConnlimitObject),
    /// A conntrack expectation — see [`CtExpectObject`] (#1013).
    CtExpect(CtExpectObject),
    /// A SYN proxy, shared by the rules that name it (`synproxy <name> {
    /// mss 1460; wscale 7; }`, #1013), with
    /// [`Rule::synproxy_named`](super::Rule::synproxy_named). The kernel
    /// changes one in place. Its options are [`SynproxyExpr`]'s.
    Synproxy(SynproxyExpr),
    /// Tunnel metadata — see [`TunnelObject`] (#1013).
    Tunnel(TunnelObject),
}

impl ObjectConfig {
    /// The object type this configures.
    pub fn object_type(&self) -> ObjectType {
        match self {
            Self::Counter => ObjectType::Counter,
            Self::Quota(_) => ObjectType::Quota,
            Self::Limit(_) => ObjectType::Limit,
            Self::CtHelper(_) => ObjectType::CtHelper,
            Self::CtTimeout(_) => ObjectType::CtTimeout,
            Self::Secmark(_) => ObjectType::Secmark,
            Self::Connlimit(_) => ObjectType::Connlimit,
            Self::CtExpect(_) => ObjectType::CtExpect,
            Self::Synproxy(_) => ObjectType::Synproxy,
            Self::Tunnel(_) => ObjectType::Tunnel,
        }
    }

    /// The configuration as the kernel keeps it in a `family` table and
    /// reads it back: a packet limit's burst of 0 is 5, and a helper's or
    /// timeout's `l3proto` that names the table's own family is none. So
    /// is a helper's `inet` in a bridge or netdev table, where it is what
    /// no `l3proto` means (#986).
    pub(crate) fn echoed(&self, family: Family) -> Self {
        let unless_the_tables = |l3: Option<Family>| l3.filter(|l3| *l3 != family);
        match self.clone() {
            Self::Limit(mut limit) => {
                if limit.kind == LimitKind::Packets && limit.burst == 0 {
                    limit.burst = 5;
                }
                Self::Limit(limit)
            }
            // `Other(6)` is TCP, as the kernel reads it back, for all three.
            Self::CtHelper(mut helper) => {
                helper.family = helper_l3proto(helper.family, family);
                helper.protocol = helper.protocol.number().into();
                Self::CtHelper(helper)
            }
            Self::CtTimeout(mut timeout) => {
                timeout.family = unless_the_tables(timeout.family);
                timeout.protocol = timeout.protocol.number().into();
                Self::CtTimeout(timeout)
            }
            Self::CtExpect(mut expect) => {
                expect.family = expect.family.filter(|l3| *l3 as u8 != table_nfproto(family));
                expect.protocol = expect.protocol.number().into();
                Self::CtExpect(expect)
            }
            other => other,
        }
    }

    /// Is `current`, as the kernel reads it back, this configuration? Equal,
    /// but for conntrack timeouts, which [read back with every
    /// state](CtTimeoutObject::is_met_by), and for conntrack helpers, whose
    /// [family is compared only when one is
    /// declared](CtHelperObject::is_met_by). This is how the declarative
    /// diff compares objects, and how to check a change's target against
    /// the kernel. `self` is in the kernel's terms, as a change's target
    /// is: a declaration that names its table's own family as `l3proto`,
    /// or leaves a packet limit's burst at 0, reads back without the one
    /// and with a burst of 5.
    pub fn is_met_by(&self, current: &Self) -> bool {
        match (self, current) {
            (Self::CtTimeout(declared), Self::CtTimeout(current)) => declared.is_met_by(current),
            (Self::CtHelper(declared), Self::CtHelper(current)) => declared.is_met_by(current),
            _ => self == current,
        }
    }
}

/// A helper's `l3proto` as it is kept for a `family` table: none when it
/// names the table's own family, or `inet` in a bridge or netdev table.
/// There the kernel takes the table's family for both, as it does `inet`,
/// and dumps `inet` when it found the helper for both (#986). (On 6.12 a
/// netdev table takes no ct helper at all: `EPROTO`.)
fn helper_l3proto(l3: Option<Family>, family: Family) -> Option<Family> {
    let both = matches!(family, Family::Bridge | Family::Netdev);
    l3.filter(|l3| *l3 != family && !(both && *l3 == Family::Inet))
}

/// A conntrack helper object (#703): `ct helper <name> { type "<helper>"
/// protocol <proto>; [l3proto ip|ip6;] }`, which a rule assigns with
/// [`Rule::set_ct_helper`](super::Rule::set_ct_helper). The helper module
/// (`nf_conntrack_ftp`, …) must be loadable.
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CtHelperObject {
    /// The helper: `ftp`, `tftp`, `sip`, ….
    pub helper: String,
    /// Its layer-4 protocol: TCP or UDP.
    pub protocol: IpProtocol,
    /// Its layer-3 family, [`Family::Ip`] or [`Family::Ip6`]; `None`, the
    /// table's (both, in an inet or a bridge table). Read back, it is the
    /// families the kernel found the helper for: `Some(Family::Ip)` for an
    /// IPv4-only helper declared with none in an inet table (#986), and
    /// `Some(Family::Inet)` for one it found for both.
    pub family: Option<Family>,
}

impl CtHelperObject {
    /// The helper `helper` for `protocol`.
    pub fn new(helper: impl Into<String>, protocol: impl Into<IpProtocol>) -> Self {
        Self {
            helper: helper.into(),
            // `Other(6)` is TCP: the form the kernel reads back.
            protocol: protocol.into().number().into(),
            family: None,
        }
    }

    /// For one layer-3 family only (`l3proto ip`).
    pub fn family(mut self, family: Family) -> Self {
        self.family = Some(family);
        self
    }

    /// Is `current`, a helper as the kernel reads it back, this one? The
    /// same helper and protocol, and the same family **when this declares
    /// one**.
    ///
    /// The kernel does not echo a helper's family: it dumps the families
    /// it found the helper module registered for. A helper declared with
    /// no `l3proto` in an inet table reads back with none when the module
    /// has it for IPv4 and IPv6 (ftp, tftp, sip), and with `l3proto ip`
    /// when it is IPv4 only (pptp, irc, netbios-ns). Compared exactly, the
    /// second kind was deleted and recreated, with the rules that assign
    /// it, on every apply (#986).
    ///
    /// The cost: a declaration that drops its `l3proto` is met by the
    /// one-family helper the kernel still holds. To widen a helper, delete
    /// it or give it another name.
    pub fn is_met_by(&self, current: &Self) -> bool {
        self.helper == current.helper
            && self.protocol == current.protocol
            && (self.family.is_none() || self.family == current.family)
    }
}

/// A conntrack timeout object: `ct timeout <name> { protocol <proto>;
/// [l3proto ip|ip6;] policy = { <state>: <seconds>, … }; }`, which a rule
/// assigns with [`Rule::set_ct_timeout`](super::Rule::set_ct_timeout).
///
/// The states left out take the namespace's timeouts
/// (`net.netfilter.nf_conntrack_*_timeout*`) when the object is created, and
/// the kernel reads back every state: the declarative diff only compares the
/// declared ones. nlink records the declared states in the object's userdata
/// when it creates one, so a state that leaves a declaration recreates the
/// object, and the state goes back to the namespace's timeout (#921). An
/// object nlink did not create, or created before 0.34, has no record: a
/// state that leaves its declaration keeps the value it had.
///
/// The kernel cannot change the object in place, so a changed policy
/// recreates it. Deleting the object, as a recreate does, puts every
/// connection that holds it back on the namespace's timeouts from its next
/// packet on: only the connections that start after the change get the new
/// policy.
///
/// The kernel keeps a timeout in jiffies, in 32 bits, and checks neither the
/// multiplication nor the sign. Above `i32::MAX / HZ` seconds a connection
/// that takes the timeout has expired as soon as it is tracked, though the
/// object reads back as declared; above `u32::MAX / HZ` the value wraps
/// (17179870 s reads back as 0 at `HZ=250`). nlink refuses a timeout above
/// [`MAX_SECS`](Self::MAX_SECS), which is safe at any `HZ` up to 1000.
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CtTimeoutObject {
    /// Its layer-4 protocol.
    pub protocol: IpProtocol,
    /// Its layer-3 family, [`Family::Ip`] or [`Family::Ip6`]; `None`, the
    /// table's (both, in an inet table).
    pub family: Option<Family>,
    /// Seconds per state, by the protocol's `CTA_TIMEOUT_*` attribute.
    /// [`tcp_timeout`](Self::tcp_timeout) and
    /// [`udp_timeout`](Self::udp_timeout) read them by [`TcpTimeout`] and
    /// [`UdpTimeout`], and `TcpTimeout::from_number` names a key. As JSON
    /// the keys of a TCP or UDP timeout are the states' names.
    pub timeouts: BTreeMap<u16, u32>,
}

impl CtTimeoutObject {
    /// The longest timeout nlink sends, in seconds: `i32::MAX / 1000`, 24
    /// days. The kernel multiplies a timeout by its `HZ` into 32 bits and
    /// compares the result as signed, so at `HZ=1000` a longer one expires
    /// the connections that take it at once.
    pub const MAX_SECS: u32 = i32::MAX as u32 / 1000;

    /// Timeouts of TCP connections, in seconds per state.
    pub fn tcp(timeouts: impl IntoIterator<Item = (TcpTimeout, u32)>) -> Self {
        Self::new(
            IpProtocol::Tcp,
            timeouts
                .into_iter()
                .map(|(state, secs)| (state as u16, secs)),
        )
    }

    /// Timeouts of UDP flows, in seconds per state.
    pub fn udp(timeouts: impl IntoIterator<Item = (UdpTimeout, u32)>) -> Self {
        Self::new(
            IpProtocol::Udp,
            timeouts
                .into_iter()
                .map(|(state, secs)| (state as u16, secs)),
        )
    }

    /// Timeouts of another `protocol`, in seconds by its `CTA_TIMEOUT_*`
    /// attribute. The kernel ignores an attribute the protocol does not
    /// have: nlink refuses one for TCP and UDP, whose states it knows, and
    /// for the others the object reads back without it, so every apply
    /// recreates it.
    pub fn new(
        protocol: impl Into<IpProtocol>,
        timeouts: impl IntoIterator<Item = (u16, u32)>,
    ) -> Self {
        Self {
            protocol: protocol.into().number().into(),
            family: None,
            timeouts: timeouts.into_iter().collect(),
        }
    }

    /// The seconds a TCP timeout gives `state`, if it is a TCP timeout
    /// that sets it.
    pub fn tcp_timeout(&self, state: TcpTimeout) -> Option<u32> {
        (self.l4() == IpProtocol::Tcp)
            .then(|| self.timeouts.get(&(state as u16)).copied())
            .flatten()
    }

    /// The seconds a UDP timeout gives `state`, if it is a UDP timeout
    /// that sets it.
    pub fn udp_timeout(&self, state: UdpTimeout) -> Option<u32> {
        (self.l4() == IpProtocol::Udp)
            .then(|| self.timeouts.get(&(state as u16)).copied())
            .flatten()
    }

    /// A state's name as the JSON form writes it: the TCP or UDP state's,
    /// or else its number.
    #[cfg(feature = "serde")]
    fn state_name(&self, state: u16) -> String {
        let named = match self.l4() {
            IpProtocol::Tcp => TcpTimeout::from_number(state).map(TcpTimeout::name),
            IpProtocol::Udp => UdpTimeout::from_number(state).map(UdpTimeout::name),
            _ => None,
        };
        named.map_or_else(|| state.to_string(), str::to_string)
    }

    /// For one layer-3 family only (`l3proto ip`).
    pub fn family(mut self, family: Family) -> Self {
        self.family = Some(family);
        self
    }

    /// The protocol as the kernel reads it: `Other(6)` is TCP.
    fn l4(&self) -> IpProtocol {
        self.protocol.number().into()
    }

    /// Is `current`, as the kernel reads it back with every state, this
    /// object: same protocol and family, and every declared timeout? This is
    /// how the declarative diff compares them, and how to check a change's
    /// target, which carries the declared states only, against the kernel.
    pub fn is_met_by(&self, current: &Self) -> bool {
        self.l4() == current.l4()
            && self.family == current.family
            && self
                .timeouts
                .iter()
                .all(|(state, secs)| current.timeouts.get(state) == Some(secs))
    }

    /// Refuse a state the protocol does not have, and a timeout above
    /// [`MAX_SECS`](Self::MAX_SECS). The kernel would ignore the one and
    /// create the object without it, so every apply would recreate it. It
    /// would take the other, and expire every connection it is set on.
    pub(crate) fn check(&self) -> Result<()> {
        let last = match self.l4() {
            IpProtocol::Tcp => TcpTimeout::Unack as u16,
            IpProtocol::Udp => UdpTimeout::Replied as u16,
            _ => u16::MAX,
        };
        if let Some(state) = self.timeouts.keys().find(|s| !(1..=last).contains(*s)) {
            return Err(Error::invalid_message(format!(
                "ct timeout: protocol {} has no state {state}",
                self.protocol.number()
            )));
        }
        match self.timeouts.iter().find(|(_, secs)| **secs > Self::MAX_SECS) {
            Some((state, secs)) => Err(Error::invalid_message(format!(
                "ct timeout: {secs} s for state {state} of protocol {} is above {} s, \
                 the longest the kernel's 32-bit jiffies hold at any HZ",
                self.protocol.number(),
                Self::MAX_SECS
            ))),
            None => Ok(()),
        }
    }
}

/// The JSON form names a TCP or UDP timeout's states (#1016):
/// `{"protocol": "tcp", "family": null, "timeouts": {"established": 3600}}`.
#[cfg(feature = "serde")]
impl serde::Serialize for CtTimeoutObject {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let timeouts: BTreeMap<String, u32> = self
            .timeouts
            .iter()
            .map(|(state, secs)| (self.state_name(*state), *secs))
            .collect();
        let mut out = serializer.serialize_struct("CtTimeoutObject", 3)?;
        out.serialize_field("protocol", &self.protocol)?;
        out.serialize_field("family", &self.family)?;
        out.serialize_field("timeouts", &timeouts)?;
        out.end()
    }
}

/// A TCP conntrack state of a [`CtTimeoutObject`]: `enum ctattr_timeout_tcp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
#[non_exhaustive]
pub enum TcpTimeout {
    /// `CTA_TIMEOUT_TCP_SYN_SENT`.
    SynSent = 1,
    /// `CTA_TIMEOUT_TCP_SYN_RECV`.
    SynRecv = 2,
    /// `CTA_TIMEOUT_TCP_ESTABLISHED`.
    Established = 3,
    /// `CTA_TIMEOUT_TCP_FIN_WAIT`.
    FinWait = 4,
    /// `CTA_TIMEOUT_TCP_CLOSE_WAIT`.
    CloseWait = 5,
    /// `CTA_TIMEOUT_TCP_LAST_ACK`.
    LastAck = 6,
    /// `CTA_TIMEOUT_TCP_TIME_WAIT`.
    TimeWait = 7,
    /// `CTA_TIMEOUT_TCP_CLOSE`.
    Close = 8,
    /// `CTA_TIMEOUT_TCP_SYN_SENT2`.
    SynSent2 = 9,
    /// `CTA_TIMEOUT_TCP_RETRANS`.
    Retrans = 10,
    /// `CTA_TIMEOUT_TCP_UNACK`.
    Unack = 11,
}

/// A UDP conntrack state of a [`CtTimeoutObject`]: `enum ctattr_timeout_udp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
#[non_exhaustive]
pub enum UdpTimeout {
    /// `CTA_TIMEOUT_UDP_UNREPLIED`: a flow seen in one direction only.
    Unreplied = 1,
    /// `CTA_TIMEOUT_UDP_REPLIED`: a flow with replies.
    Replied = 2,
}

impl TcpTimeout {
    const ALL: [Self; 11] = [
        Self::SynSent,
        Self::SynRecv,
        Self::Established,
        Self::FinWait,
        Self::CloseWait,
        Self::LastAck,
        Self::TimeWait,
        Self::Close,
        Self::SynSent2,
        Self::Retrans,
        Self::Unack,
    ];

    /// The state a [`CtTimeoutObject`]'s key `n` is, for TCP (#1016).
    pub fn from_number(n: u16) -> Option<Self> {
        Self::ALL.into_iter().find(|s| *s as u16 == n)
    }

    /// Its name, as nft and the JSON form write it: `established`,
    /// `syn_sent2`, ….
    pub fn name(self) -> &'static str {
        match self {
            Self::SynSent => "syn_sent",
            Self::SynRecv => "syn_recv",
            Self::Established => "established",
            Self::FinWait => "fin_wait",
            Self::CloseWait => "close_wait",
            Self::LastAck => "last_ack",
            Self::TimeWait => "time_wait",
            Self::Close => "close",
            Self::SynSent2 => "syn_sent2",
            Self::Retrans => "retrans",
            Self::Unack => "unack",
        }
    }
}

impl UdpTimeout {
    /// The state a [`CtTimeoutObject`]'s key `n` is, for UDP (#1016).
    pub fn from_number(n: u16) -> Option<Self> {
        [Self::Unreplied, Self::Replied]
            .into_iter()
            .find(|s| *s as u16 == n)
    }

    /// Its name, as the JSON form writes it: `unreplied` or `replied`.
    pub fn name(self) -> &'static str {
        match self {
            Self::Unreplied => "unreplied",
            Self::Replied => "replied",
        }
    }
}

/// A named connection limit (#1013), which a rule checks with
/// [`Rule::connlimit_named`](super::Rule::connlimit_named): the `ct count`
/// statement as an object, one count shared by every rule that names it.
///
/// The count is of the connections whose packets reached such a rule and
/// that conntrack still holds. Without `over` the rule matches while there
/// are at most `count`; with it, once there are more. The kernel dumps the
/// configuration only, never how many connections it holds, and takes the
/// object only in a table with conntrack: ip, ip6 or inet (`EPROTO`
/// elsewhere). It cannot change one in place, so a changed one is
/// recreated, and counts afresh.
///
/// **nft cannot list a table that holds one.** nft 1.1.3 has no syntax for
/// the object, and `nft list ruleset` aborts on it (`obj_type_name:
/// Assertion … failed`), as it does on a [`TunnelObject`].
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ConnlimitObject {
    /// The number of connections.
    pub count: u32,
    /// `over`: match once there are more than `count`.
    pub over: bool,
}

impl ConnlimitObject {
    /// Match while there are at most `count` connections.
    pub fn new(count: u32) -> Self {
        Self { count, over: false }
    }

    /// Match once there are more than the count instead.
    pub fn over(mut self) -> Self {
        self.over = true;
        self
    }
}

/// A conntrack expectation object (#1013): `ct expectation <name> {
/// protocol <proto>; dport <port>; timeout <time>; size <n>; [l3proto
/// ip|ip6;] }`, which a rule assigns with
/// [`Rule::set_ct_expectation`](super::Rule::set_ct_expectation). The
/// packet's connection then expects one from the address it is talking to,
/// to the address it came from, on `dport`, as a helper would: that
/// connection is `ct state related`.
///
/// **The timeout is in seconds, which nft does not write.** The kernel
/// multiplies `NFTA_CT_EXPECT_TIMEOUT` by `HZ`; nft sends milliseconds, so
/// its `timeout 10s` keeps an expectation 10000 s (`/proc/net/nf_conntrack_expect`
/// counts down from 9999 on 6.12). nlink sends what the kernel reads:
/// [`timeout`](Self::timeout) is what the expectation lasts, nft lists
/// nlink's 10 s as `timeout 10ms`, and an object nft wrote reads back with
/// the 1000-fold timeout it has.
///
/// The kernel cannot change the object in place: a changed one is
/// recreated. It takes only TCP, UDP, UDP-Lite, DCCP and SCTP
/// (`EOPNOTSUPP`), and in an inet table it needs a family: nlink refuses one
/// without, where the kernel's answer is `EAFNOSUPPORT`.
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CtExpectObject {
    /// The expected connection's layer-4 protocol.
    pub protocol: crate::netlink::netfilter::IpProtocol,
    /// Its layer-3 family, [`Family::Ip`] or [`Family::Ip6`]; `None`, the
    /// table's. An inet table needs one.
    pub family: Option<Family>,
    /// The port it is expected on.
    pub dport: u16,
    /// How long the expectation lasts, in whole seconds.
    pub timeout: Duration,
    /// How many expectations the connection may hold at once.
    pub size: u8,
}

impl CtExpectObject {
    /// Expect a `protocol` connection to `dport` within `timeout`, at most
    /// `size` at a time.
    pub fn new(
        protocol: impl Into<crate::netlink::netfilter::IpProtocol>,
        dport: u16,
        timeout: Duration,
        size: u8,
    ) -> Self {
        Self {
            protocol: protocol.into().number().into(),
            family: None,
            dport,
            timeout,
            size,
        }
    }

    /// For one layer-3 family only (`l3proto ip`).
    pub fn family(mut self, family: Family) -> Self {
        self.family = Some(family);
        self
    }

    /// Refuse what the kernel would take wrongly or refuse unexplained: a
    /// timeout that is not whole seconds or does not fit its 32 bits, and no
    /// family in an inet table.
    pub(crate) fn check(&self, table: Family) -> Result<()> {
        if self.timeout.subsec_nanos() != 0 || u32::try_from(self.timeout.as_secs()).is_err() {
            return Err(Error::invalid_message(format!(
                "ct expectation: timeout {:?} is not a whole number of seconds that fits 32 bits",
                self.timeout
            )));
        }
        if self.family.is_none() && table == Family::Inet {
            return Err(Error::invalid_message(
                "ct expectation: an inet table's needs a family (l3proto ip or ip6)",
            ));
        }
        Ok(())
    }
}

/// A tunnel object (#1013): the metadata a rule's
/// [`Rule::set_tunnel`](super::Rule::set_tunnel) gives a packet, for a
/// collect-metadata device (`vxlan … external`, `geneve … external`,
/// `ip6tnl … external`) to encapsulate it with: the id, the outer
/// addresses and ports, and the options of the encapsulation.
///
/// The kernel reads it back with what it filled in: an unset source as
/// none, ports 0, TOS 0, TTL 255. It cannot change one in place, so a
/// changed one is recreated.
///
/// **nft cannot list a table that holds one.** nft 1.1.3 has no syntax for
/// the object, and `nft list ruleset` aborts on it (`obj_type_name:
/// Assertion … failed`), as it does on a [`ConnlimitObject`].
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct TunnelObject {
    /// The tunnel id: a VXLAN or Geneve VNI, a GRE key.
    pub id: u32,
    /// The outer source address; `None`, the route's.
    pub src: Option<IpAddr>,
    /// The outer destination address. Its family is the tunnel's.
    pub dst: IpAddr,
    /// The outer IPv6 flow label; 0 for an IPv4 tunnel.
    pub flowlabel: u32,
    /// The outer UDP source port; 0, the device's choice.
    pub sport: u16,
    /// The outer UDP destination port; 0, the device's.
    pub dport: u16,
    /// The outer TOS.
    pub tos: u8,
    /// The outer TTL.
    pub ttl: u8,
    /// Send without a UDP checksum (`NFT_TUNNEL_F_ZERO_CSUM_TX`).
    pub zero_csum_tx: bool,
    /// Set DF on the outer header (`NFT_TUNNEL_F_DONT_FRAGMENT`).
    pub dont_fragment: bool,
    /// GRE sequence numbers (`NFT_TUNNEL_F_SEQ_NUMBER`).
    pub seq_number: bool,
    /// The encapsulation's options.
    pub options: Option<TunnelOptions>,
}

impl TunnelObject {
    /// Tunnel `id` to `dst`, with the kernel's defaults: TTL 255, the rest
    /// unset.
    pub fn new(id: u32, dst: impl Into<IpAddr>) -> Self {
        Self {
            id,
            src: None,
            dst: dst.into(),
            flowlabel: 0,
            sport: 0,
            dport: 0,
            tos: 0,
            ttl: 255,
            zero_csum_tx: false,
            dont_fragment: false,
            seq_number: false,
            options: None,
        }
    }

    /// The outer source address, of `dst`'s family.
    pub fn src(mut self, src: impl Into<IpAddr>) -> Self {
        self.src = Some(src.into());
        self
    }

    /// The outer IPv6 flow label.
    pub fn flowlabel(mut self, label: u32) -> Self {
        self.flowlabel = label;
        self
    }

    /// The outer UDP ports.
    pub fn ports(mut self, sport: u16, dport: u16) -> Self {
        self.sport = sport;
        self.dport = dport;
        self
    }

    /// The outer TOS.
    pub fn tos(mut self, tos: u8) -> Self {
        self.tos = tos;
        self
    }

    /// The outer TTL.
    pub fn ttl(mut self, ttl: u8) -> Self {
        self.ttl = ttl;
        self
    }

    /// Send without a UDP checksum.
    pub fn zero_csum_tx(mut self) -> Self {
        self.zero_csum_tx = true;
        self
    }

    /// Set DF on the outer header.
    pub fn dont_fragment(mut self) -> Self {
        self.dont_fragment = true;
        self
    }

    /// GRE sequence numbers.
    pub fn seq_number(mut self) -> Self {
        self.seq_number = true;
        self
    }

    /// The encapsulation's options.
    pub fn options(mut self, options: TunnelOptions) -> Self {
        self.options = Some(options);
        self
    }

    fn flags(&self) -> u32 {
        let mut flags = 0;
        if self.zero_csum_tx {
            flags |= NFT_TUNNEL_F_ZERO_CSUM_TX;
        }
        if self.dont_fragment {
            flags |= NFT_TUNNEL_F_DONT_FRAGMENT;
        }
        if self.seq_number {
            flags |= NFT_TUNNEL_F_SEQ_NUMBER;
        }
        flags
    }

    /// Refuse what the kernel would keep otherwise than declared: a source
    /// of the other family, a flow label on IPv4 or above 20 bits, an
    /// ERSPAN v2 hardware id above six bits or direction above one, and
    /// Geneve data that is not whole words or does not fit.
    pub(crate) fn check(&self) -> Result<()> {
        let refuse = |what: String| Err(Error::invalid_message(format!("tunnel: {what}")));
        if self.src.is_some_and(|src| src.is_ipv4() != self.dst.is_ipv4()) {
            return refuse(format!("source {:?} is not of {}'s family", self.src, self.dst));
        }
        if self.flowlabel != 0 && (self.dst.is_ipv4() || self.flowlabel > 0xF_FFFF) {
            return refuse(format!("flow label {:#x} needs IPv6 and 20 bits", self.flowlabel));
        }
        match &self.options {
            Some(TunnelOptions::Erspan(ErspanOptions::V2 { hwid, direction }))
                if *hwid > 0x3F || *direction > 1 =>
            {
                refuse(format!("ERSPAN v2 hwid {hwid} (6 bits) or direction {direction} (1 bit)"))
            }
            Some(TunnelOptions::Geneve(options)) => {
                // The kernel's 255-byte option space, a 4-byte header each.
                let total: usize = options.iter().map(|o| 4 + o.data.len()).sum();
                match options.iter().find(|o| o.data.is_empty() || o.data.len() % 4 != 0) {
                    Some(o) => refuse(format!(
                        "Geneve option class {:#x} type {}: {} bytes of data, not whole words",
                        o.class,
                        o.kind,
                        o.data.len()
                    )),
                    None if total > 255 => refuse(format!("{total} bytes of Geneve options, above 255")),
                    None => Ok(()),
                }
            }
            _ => Ok(()),
        }
    }
}

/// A tunnel's encapsulation options: one kind per tunnel.
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum TunnelOptions {
    /// VXLAN's group policy id (`vxlan gbp`).
    Vxlan {
        /// The group policy id.
        gbp: u32,
    },
    /// ERSPAN's.
    Erspan(ErspanOptions),
    /// Geneve's, in order.
    Geneve(Vec<GeneveOption>),
}

/// An ERSPAN tunnel's options, by version.
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErspanOptions {
    /// Version 1: the session index.
    V1 {
        /// The index.
        index: u32,
    },
    /// Version 2: the hardware id (six bits) and direction (0 ingress, 1
    /// egress).
    V2 {
        /// The hardware id.
        hwid: u8,
        /// The direction.
        direction: u8,
    },
}

/// One Geneve option: its class, type and data, a whole number of 4-byte
/// words.
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct GeneveOption {
    /// The option class.
    pub class: u16,
    /// The option type.
    pub kind: u8,
    /// The data.
    pub data: Vec<u8>,
}

impl GeneveOption {
    /// The option `class`/`kind` carrying `data`.
    pub fn new(class: u16, kind: u8, data: impl Into<Vec<u8>>) -> Self {
        Self {
            class,
            kind,
            data: data.into(),
        }
    }
}

/// The `NFPROTO_*` a helper or timeout object in a `family` table defaults
/// to, and echoes: the table's own, `NFPROTO_INET` in an inet table, where it
/// serves both.
fn table_nfproto(family: Family) -> u8 {
    family as u8
}

/// A named stateful object, to create with
/// [`Connection::add_object`](crate::netlink::Connection::add_object).
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[derive(Debug, Clone)]
#[must_use = "builders do nothing unless used"]
pub struct Object {
    pub(crate) table: String,
    pub(crate) name: String,
    pub(crate) family: Family,
    pub(crate) config: ObjectConfig,
    pub(crate) comment: Option<String>,
    /// Tag it as the declarative apply's own (#527).
    pub(crate) owned: bool,
}

impl Object {
    /// An object named `name` in `table`, configured by `config`.
    pub fn new(table: &str, name: &str, config: ObjectConfig) -> Self {
        Self {
            table: table.to_string(),
            name: name.to_string(),
            family: Family::Inet,
            config,
            comment: None,
            owned: false,
        }
    }

    /// Give the object a comment, which `nft list` shows (#528). Written
    /// when the object is created. Adding one longer than 127 bytes fails.
    pub fn comment(mut self, comment: impl Into<String>) -> Self {
        self.comment = Some(comment.into());
        self
    }

    /// A named counter (`counter name`).
    pub fn counter(table: &str, name: &str) -> Self {
        Self::new(table, name, ObjectConfig::Counter)
    }

    /// A named quota (`quota name`).
    pub fn quota(table: &str, name: &str, quota: QuotaExpr) -> Self {
        Self::new(table, name, ObjectConfig::Quota(quota))
    }

    /// A named limit (`limit name`).
    pub fn limit(table: &str, name: &str, limit: LimitExpr) -> Self {
        Self::new(table, name, ObjectConfig::Limit(limit))
    }

    /// A named conntrack helper (`ct helper`).
    pub fn ct_helper(table: &str, name: &str, helper: CtHelperObject) -> Self {
        Self::new(table, name, ObjectConfig::CtHelper(helper))
    }

    /// A named conntrack timeout policy (`ct timeout`).
    pub fn ct_timeout(table: &str, name: &str, timeout: CtTimeoutObject) -> Self {
        Self::new(table, name, ObjectConfig::CtTimeout(timeout))
    }

    /// A named connection limit.
    pub fn connlimit(table: &str, name: &str, connlimit: ConnlimitObject) -> Self {
        Self::new(table, name, ObjectConfig::Connlimit(connlimit))
    }

    /// A named conntrack expectation (`ct expectation`).
    pub fn ct_expectation(table: &str, name: &str, expect: CtExpectObject) -> Self {
        Self::new(table, name, ObjectConfig::CtExpect(expect))
    }

    /// A named SYN proxy (`synproxy`).
    pub fn synproxy(table: &str, name: &str, synproxy: SynproxyExpr) -> Self {
        Self::new(table, name, ObjectConfig::Synproxy(synproxy))
    }

    /// A named tunnel.
    pub fn tunnel(table: &str, name: &str, tunnel: TunnelObject) -> Self {
        Self::new(table, name, ObjectConfig::Tunnel(tunnel))
    }

    /// Set the address family (default `inet`).
    pub fn family(mut self, family: Family) -> Self {
        self.family = family;
        self
    }

    /// Owning table.
    pub fn table(&self) -> &str {
        &self.table
    }

    /// Object name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Its configuration.
    pub fn config(&self) -> &ObjectConfig {
        &self.config
    }
}

/// A stateful object as read back from the kernel.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ObjectInfo {
    /// Owning table.
    pub table: String,
    /// Object name.
    pub name: String,
    /// Address family.
    pub family: Family,
    /// Kernel handle.
    pub handle: u64,
    /// How many rules and set elements reference it.
    pub use_count: u32,
    /// Its configuration and live state.
    pub state: ObjectState,
    /// Its comment (#528).
    pub comment: Option<String>,
    /// Created by nlink's declarative apply: it carries nlink's ownership
    /// tag (#527).
    pub managed: bool,
    /// A ct timeout's states as nlink created it with them, recorded in its
    /// userdata (#921); `None` for one nlink did not create, or created
    /// before it recorded them.
    pub(crate) declared_states: Option<Vec<u16>>,
}

impl ObjectInfo {
    /// The object type, if nlink models it. A notification that names the
    /// type and carries no data, as a delete may, still has its type: its
    /// state is [`ObjectState::Other`] with nothing in it (#989).
    pub fn object_type(&self) -> Option<ObjectType> {
        match &self.state {
            ObjectState::Counter { .. } => Some(ObjectType::Counter),
            ObjectState::Quota { .. } => Some(ObjectType::Quota),
            ObjectState::Limit(_) => Some(ObjectType::Limit),
            ObjectState::CtHelper(_) => Some(ObjectType::CtHelper),
            ObjectState::CtTimeout(_) => Some(ObjectType::CtTimeout),
            ObjectState::Secmark(_) => Some(ObjectType::Secmark),
            ObjectState::Connlimit(_) => Some(ObjectType::Connlimit),
            ObjectState::CtExpect(_) => Some(ObjectType::CtExpect),
            ObjectState::Synproxy(_) => Some(ObjectType::Synproxy),
            ObjectState::Tunnel(_) => Some(ObjectType::Tunnel),
            ObjectState::Other { object_type, .. } => ObjectType::from_u32(*object_type),
        }
    }

    /// The object's `NFT_OBJECT_*` type as the kernel numbers it, modelled
    /// or not.
    pub fn type_number(&self) -> u32 {
        match &self.state {
            ObjectState::Other { object_type, .. } => *object_type,
            _ => self.object_type().map_or(0, |ty| ty as u32),
        }
    }
}

/// An object's configuration and live state.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ObjectState {
    /// A counter's totals.
    #[non_exhaustive]
    Counter {
        /// Packets counted.
        packets: u64,
        /// Bytes counted.
        bytes: u64,
    },
    /// A quota.
    #[non_exhaustive]
    Quota {
        /// The quota, in bytes.
        bytes: u64,
        /// Bytes used, capped at the quota.
        consumed: u64,
        /// `quota over`: matches once used up.
        over: bool,
        /// Used up (`NFT_QUOTA_F_DEPLETED`).
        depleted: bool,
    },
    /// A packet-rate limit.
    Limit(LimitExpr),
    /// A conntrack helper.
    CtHelper(CtHelperObject),
    /// Conntrack timeouts, every state of the protocol.
    CtTimeout(CtTimeoutObject),
    /// A security mark's context.
    Secmark(String),
    /// A connection limit. The kernel does not dump how many connections
    /// it holds.
    Connlimit(ConnlimitObject),
    /// A conntrack expectation.
    CtExpect(CtExpectObject),
    /// A SYN proxy's options.
    Synproxy(SynproxyExpr),
    /// Tunnel metadata.
    Tunnel(TunnelObject),
    /// A kind nlink does not model (or a byte-rate limit): its
    /// `NFT_OBJECT_*` type and raw `NFTA_OBJ_DATA`.
    #[non_exhaustive]
    Other {
        /// `NFT_OBJECT_*`.
        object_type: u32,
        /// The raw `NFTA_OBJ_DATA` payload.
        data: Vec<u8>,
    },
}

impl ObjectState {
    /// The configuration part of this state, as the declarative diff
    /// compares it: live counts and consumption are not configuration.
    /// `None` for [`Other`](Self::Other).
    pub fn config(&self) -> Option<ObjectConfig> {
        match self {
            Self::Counter { .. } => Some(ObjectConfig::Counter),
            Self::Quota { bytes, over, .. } => {
                let mut quota = QuotaExpr::new(*bytes);
                quota.over = *over;
                Some(ObjectConfig::Quota(quota))
            }
            Self::Limit(limit) => Some(ObjectConfig::Limit(limit.clone())),
            Self::CtHelper(h) => Some(ObjectConfig::CtHelper(h.clone())),
            Self::CtTimeout(t) => Some(ObjectConfig::CtTimeout(t.clone())),
            Self::Secmark(context) => Some(ObjectConfig::Secmark(context.clone())),
            Self::Connlimit(c) => Some(ObjectConfig::Connlimit(c.clone())),
            Self::CtExpect(e) => Some(ObjectConfig::CtExpect(e.clone())),
            Self::Synproxy(s) => Some(ObjectConfig::Synproxy(s.clone())),
            Self::Tunnel(t) => Some(ObjectConfig::Tunnel(t.clone())),
            Self::Other { .. } => None,
        }
    }
}

/// Append `NFTA_OBJ_DATA` for `config` in a `family` table: what
/// `nft_obj_init` reads, in the shape the matching expression has. A
/// helper's or timeout's family goes as the kernel echoes it, the table's when
/// none is declared.
pub(crate) fn append_object_data(builder: &mut MessageBuilder, config: &ObjectConfig, family: Family) {
    let data = builder.nest_start(NFTA_OBJ_DATA | 0x8000);
    match config {
        ObjectConfig::Counter => {}
        ObjectConfig::Quota(quota) => super::expr::write_quota_attrs(builder, quota, false),
        ObjectConfig::Limit(limit) => super::expr::write_limit_attrs(builder, limit),
        ObjectConfig::CtHelper(h) => {
            builder.append_attr_str(NFTA_CT_HELPER_NAME, &h.helper);
            let nfproto = h.family.unwrap_or(family) as u8;
            builder.append_attr_u16_be(NFTA_CT_HELPER_L3PROTO, u16::from(nfproto));
            builder.append_attr(NFTA_CT_HELPER_L4PROTO, &[h.protocol.number()]);
        }
        ObjectConfig::CtTimeout(t) => {
            let nfproto = t.family.unwrap_or(family) as u8;
            builder.append_attr_u16_be(NFTA_CT_TIMEOUT_L3PROTO, u16::from(nfproto));
            builder.append_attr(NFTA_CT_TIMEOUT_L4PROTO, &[t.protocol.number()]);
            let timeouts = builder.nest_start(NFTA_CT_TIMEOUT_DATA | 0x8000);
            for (&state, &secs) in &t.timeouts {
                builder.append_attr_u32_be(state, secs);
            }
            builder.nest_end(timeouts);
        }
        ObjectConfig::Secmark(context) => builder.append_attr_str(NFTA_SECMARK_CTX, context),
        // `nft_connlimit_do_dump` writes the flags always; they are
        // optional to send.
        ObjectConfig::Connlimit(c) => {
            builder.append_attr_u32_be(NFTA_CONNLIMIT_COUNT, c.count);
            let flags = if c.over { NFT_CONNLIMIT_F_INV } else { 0 };
            builder.append_attr_u32_be(NFTA_CONNLIMIT_FLAGS, flags);
        }
        // As nft sends it: the family only when declared, and the timeout
        // in host order. Unlike nft, in seconds, the unit the kernel reads.
        ObjectConfig::CtExpect(e) => {
            if let Some(l3) = e.family {
                builder.append_attr_u16_be(NFTA_CT_EXPECT_L3PROTO, u16::from(l3 as u8));
            }
            builder.append_attr(NFTA_CT_EXPECT_L4PROTO, &[e.protocol.number()]);
            builder.append_attr_u16_be(NFTA_CT_EXPECT_DPORT, e.dport);
            let secs = u32::try_from(e.timeout.as_secs()).unwrap_or(u32::MAX);
            builder.append_attr_u32(NFTA_CT_EXPECT_TIMEOUT, secs);
            builder.append_attr(NFTA_CT_EXPECT_SIZE, &[e.size]);
        }
        ObjectConfig::Synproxy(s) => super::expr::write_synproxy_attrs(builder, s),
        ObjectConfig::Tunnel(t) => append_tunnel(builder, t),
    }
    builder.nest_end(data);
}

/// A tunnel's `NFTA_TUNNEL_KEY_*`, in `nft_tunnel_obj_dump`'s order. The
/// source goes only when set; the kernel dumps an unset one as the
/// unspecified address.
fn append_tunnel(builder: &mut MessageBuilder, t: &TunnelObject) {
    builder.append_attr_u32_be(NFTA_TUNNEL_KEY_ID, t.id);
    match t.dst {
        IpAddr::V4(dst) => {
            let ip = builder.nest_start(NFTA_TUNNEL_KEY_IP | 0x8000);
            if let Some(IpAddr::V4(src)) = t.src {
                builder.append_attr(NFTA_TUNNEL_KEY_IP_SRC, &src.octets());
            }
            builder.append_attr(NFTA_TUNNEL_KEY_IP_DST, &dst.octets());
            builder.nest_end(ip);
        }
        IpAddr::V6(dst) => {
            let ip6 = builder.nest_start(NFTA_TUNNEL_KEY_IP6 | 0x8000);
            if let Some(IpAddr::V6(src)) = t.src {
                builder.append_attr(NFTA_TUNNEL_KEY_IP6_SRC, &src.octets());
            }
            builder.append_attr(NFTA_TUNNEL_KEY_IP6_DST, &dst.octets());
            builder.append_attr_u32_be(NFTA_TUNNEL_KEY_IP6_FLOWLABEL, t.flowlabel);
            builder.nest_end(ip6);
        }
    }
    builder.append_attr_u16_be(NFTA_TUNNEL_KEY_SPORT, t.sport);
    builder.append_attr_u16_be(NFTA_TUNNEL_KEY_DPORT, t.dport);
    builder.append_attr_u32_be(NFTA_TUNNEL_KEY_FLAGS, t.flags());
    builder.append_attr(NFTA_TUNNEL_KEY_TOS, &[t.tos]);
    builder.append_attr(NFTA_TUNNEL_KEY_TTL, &[t.ttl]);
    let Some(options) = &t.options else {
        return;
    };
    let opts = builder.nest_start(NFTA_TUNNEL_KEY_OPTS | 0x8000);
    match options {
        TunnelOptions::Vxlan { gbp } => {
            let vxlan = builder.nest_start(NFTA_TUNNEL_KEY_OPTS_VXLAN | 0x8000);
            builder.append_attr_u32_be(NFTA_TUNNEL_KEY_VXLAN_GBP, *gbp);
            builder.nest_end(vxlan);
        }
        TunnelOptions::Erspan(erspan) => {
            let nest = builder.nest_start(NFTA_TUNNEL_KEY_OPTS_ERSPAN | 0x8000);
            match erspan {
                ErspanOptions::V1 { index } => {
                    builder.append_attr_u32_be(NFTA_TUNNEL_KEY_ERSPAN_VERSION, 1);
                    builder.append_attr_u32_be(NFTA_TUNNEL_KEY_ERSPAN_V1_INDEX, *index);
                }
                ErspanOptions::V2 { hwid, direction } => {
                    builder.append_attr_u32_be(NFTA_TUNNEL_KEY_ERSPAN_VERSION, 2);
                    builder.append_attr(NFTA_TUNNEL_KEY_ERSPAN_V2_HWID, &[*hwid]);
                    builder.append_attr(NFTA_TUNNEL_KEY_ERSPAN_V2_DIR, &[*direction]);
                }
            }
            builder.nest_end(nest);
        }
        TunnelOptions::Geneve(options) => {
            for option in options {
                let geneve = builder.nest_start(NFTA_TUNNEL_KEY_OPTS_GENEVE | 0x8000);
                builder.append_attr_u16_be(NFTA_TUNNEL_KEY_GENEVE_CLASS, option.class);
                builder.append_attr(NFTA_TUNNEL_KEY_GENEVE_TYPE, &[option.kind]);
                builder.append_attr(NFTA_TUNNEL_KEY_GENEVE_DATA, &option.data);
                builder.nest_end(geneve);
            }
        }
    }
    builder.nest_end(opts);
}

/// The attribute `id` of a nest's payload.
fn field_of(payload: &[u8], id: u16) -> Option<&[u8]> {
    AttrIter::new(payload)
        .find(|(a, _)| a & 0x7FFF == id)
        .map(|(_, v)| v)
}

/// A tunnel as `nft_tunnel_obj_dump` writes it.
fn parse_tunnel(data: &[u8]) -> Option<TunnelObject> {
    let attrs: Vec<(u16, &[u8])> = AttrIter::new(data).map(|(a, v)| (a & 0x7FFF, v)).collect();
    let attr = |id| attrs.iter().find(|(a, _)| *a == id).map(|(_, v)| *v);
    let nested = field_of;
    let u8_of = |id| attr(id).and_then(|v| v.first().copied());
    let (src, dst, flowlabel) = if let Some(ip) = attr(NFTA_TUNNEL_KEY_IP) {
        let addr = |id| <[u8; 4]>::try_from(nested(ip, id)?).ok().map(Ipv4Addr::from);
        let src = addr(NFTA_TUNNEL_KEY_IP_SRC).filter(|a| !a.is_unspecified());
        (src.map(IpAddr::V4), IpAddr::V4(addr(NFTA_TUNNEL_KEY_IP_DST)?), 0)
    } else {
        let ip6 = attr(NFTA_TUNNEL_KEY_IP6)?;
        let addr = |id| <[u8; 16]>::try_from(nested(ip6, id)?).ok().map(Ipv6Addr::from);
        let src = addr(NFTA_TUNNEL_KEY_IP6_SRC).filter(|a| !a.is_unspecified());
        let label = nested(ip6, NFTA_TUNNEL_KEY_IP6_FLOWLABEL).and_then(|v| get::u32_be(v).ok());
        (src.map(IpAddr::V6), IpAddr::V6(addr(NFTA_TUNNEL_KEY_IP6_DST)?), label.unwrap_or(0))
    };
    let flags = attr(NFTA_TUNNEL_KEY_FLAGS).and_then(|v| get::u32_be(v).ok()).unwrap_or(0);
    let port = |id| attr(id).and_then(|v| get::u16_be(v).ok()).unwrap_or(0);
    let options = match attr(NFTA_TUNNEL_KEY_OPTS) {
        None => None,
        Some(opts) => parse_tunnel_options(opts)?,
    };
    Some(TunnelObject {
        id: get::u32_be(attr(NFTA_TUNNEL_KEY_ID)?).ok()?,
        src,
        dst,
        flowlabel,
        sport: port(NFTA_TUNNEL_KEY_SPORT),
        dport: port(NFTA_TUNNEL_KEY_DPORT),
        tos: u8_of(NFTA_TUNNEL_KEY_TOS).unwrap_or(0),
        ttl: u8_of(NFTA_TUNNEL_KEY_TTL).unwrap_or(255),
        zero_csum_tx: flags & NFT_TUNNEL_F_ZERO_CSUM_TX != 0,
        dont_fragment: flags & NFT_TUNNEL_F_DONT_FRAGMENT != 0,
        seq_number: flags & NFT_TUNNEL_F_SEQ_NUMBER != 0,
        options,
    })
}

/// A tunnel's options nest: `Some(None)` when it is empty, as the kernel
/// dumps a tunnel without any; `None` for one nlink cannot read.
fn parse_tunnel_options(opts: &[u8]) -> Option<Option<TunnelOptions>> {
    let entries: Vec<(u16, &[u8])> = AttrIter::new(opts).map(|(a, v)| (a & 0x7FFF, v)).collect();
    let field = field_of;
    let u32_in = |payload, id| field(payload, id).and_then(|v| get::u32_be(v).ok());
    let u8_in = |payload, id| field(payload, id).and_then(|v| v.first().copied());
    let Some(&(kind, first)) = entries.first() else {
        return Some(None);
    };
    let options = match kind {
        NFTA_TUNNEL_KEY_OPTS_VXLAN => TunnelOptions::Vxlan {
            gbp: u32_in(first, NFTA_TUNNEL_KEY_VXLAN_GBP)?,
        },
        NFTA_TUNNEL_KEY_OPTS_ERSPAN => TunnelOptions::Erspan(
            match u32_in(first, NFTA_TUNNEL_KEY_ERSPAN_VERSION)? {
                1 => ErspanOptions::V1 {
                    index: u32_in(first, NFTA_TUNNEL_KEY_ERSPAN_V1_INDEX)?,
                },
                2 => ErspanOptions::V2 {
                    hwid: u8_in(first, NFTA_TUNNEL_KEY_ERSPAN_V2_HWID)?,
                    direction: u8_in(first, NFTA_TUNNEL_KEY_ERSPAN_V2_DIR)?,
                },
                _ => return None,
            },
        ),
        NFTA_TUNNEL_KEY_OPTS_GENEVE => TunnelOptions::Geneve(
            entries
                .iter()
                .map(|&(kind, option)| {
                    (kind == NFTA_TUNNEL_KEY_OPTS_GENEVE).then_some(())?;
                    Some(GeneveOption {
                        class: get::u16_be(field(option, NFTA_TUNNEL_KEY_GENEVE_CLASS)?).ok()?,
                        kind: u8_in(option, NFTA_TUNNEL_KEY_GENEVE_TYPE)?,
                        data: field(option, NFTA_TUNNEL_KEY_GENEVE_DATA)?.to_vec(),
                    })
                })
                .collect::<Option<_>>()?,
        ),
        _ => return None,
    };
    Some(Some(options))
}

/// Parse one `NFT_MSG_NEWOBJ` dump payload (after the nfgenmsg).
pub(crate) fn parse_object(data: &[u8], family: Family) -> Option<ObjectInfo> {
    let mut table = None;
    let mut name = None;
    let mut object_type = None;
    let mut payload: &[u8] = &[];
    let mut handle = 0;
    let mut use_count = 0;
    let mut comment = None;
    let mut managed = false;
    let mut declared_states = None;
    for (attr, value) in AttrIter::new(data) {
        match attr & 0x7FFF {
            NFTA_OBJ_USERDATA => {
                comment = super::userdata::comment_of(value, super::userdata::NFTNL_UDATA_COMMENT);
                managed = super::userdata::is_owned(value);
                declared_states = super::userdata::ct_timeout_states(value);
            }
            NFTA_OBJ_TABLE => table = get::string(value).ok().map(str::to_string),
            NFTA_OBJ_NAME => name = get::string(value).ok().map(str::to_string),
            NFTA_OBJ_TYPE => object_type = get::u32_be(value).ok(),
            NFTA_OBJ_DATA => payload = value,
            NFTA_OBJ_HANDLE => handle = get::u64_be(value).unwrap_or(0),
            NFTA_OBJ_USE => use_count = get::u32_be(value).unwrap_or(0),
            _ => {}
        }
    }
    let object_type = object_type?;
    let state = parse_state(object_type, payload, family).unwrap_or_else(|| ObjectState::Other {
        object_type,
        data: payload.to_vec(),
    });
    Some(ObjectInfo {
        table: table?,
        name: name?,
        family,
        handle,
        use_count,
        state,
        comment,
        managed,
        declared_states,
    })
}

fn parse_state(object_type: u32, data: &[u8], family: Family) -> Option<ObjectState> {
    let attrs: Vec<(u16, &[u8])> = AttrIter::new(data).map(|(a, v)| (a & 0x7FFF, v)).collect();
    let attr = |id| attrs.iter().find(|(a, _)| *a == id).map(|(_, v)| *v);
    let u64_of = |id| attr(id).and_then(|v| get::u64_be(v).ok());
    let u32_of = |id| attr(id).and_then(|v| get::u32_be(v).ok());
    // An `l3proto`: the table's own reads as none, as it is declared.
    let l3proto = |id| {
        let l3 = Family::from_u8(u8::try_from(get::u16_be(attr(id)?).ok()?).ok()?)?;
        Some((l3 != family).then_some(l3))
    };
    // A helper's is the families the kernel found it for, and `inet` in a
    // bridge or netdev table is what none declared reads as (#986).
    let helper_l3proto = |id| Some(helper_l3proto(l3proto(id)?, family));
    match ObjectType::from_u32(object_type)? {
        ObjectType::Counter => Some(ObjectState::Counter {
            packets: u64_of(NFTA_COUNTER_PACKETS)?,
            bytes: u64_of(NFTA_COUNTER_BYTES)?,
        }),
        ObjectType::Quota => {
            let flags = u32_of(NFTA_QUOTA_FLAGS).unwrap_or(0);
            Some(ObjectState::Quota {
                bytes: u64_of(NFTA_QUOTA_BYTES)?,
                consumed: u64_of(NFTA_QUOTA_CONSUMED).unwrap_or(0),
                over: flags & NFT_QUOTA_F_INV != 0,
                depleted: flags & NFT_QUOTA_F_DEPLETED != 0,
            })
        }
        ObjectType::Limit => super::expr::parse_limit_attrs(data).map(ObjectState::Limit),
        ObjectType::CtHelper => Some(ObjectState::CtHelper(CtHelperObject {
            helper: get::string(attr(NFTA_CT_HELPER_NAME)?).ok()?.to_string(),
            protocol: IpProtocol::from(*attr(NFTA_CT_HELPER_L4PROTO)?.first()?),
            family: helper_l3proto(NFTA_CT_HELPER_L3PROTO)?,
        })),
        ObjectType::CtTimeout => Some(ObjectState::CtTimeout(CtTimeoutObject {
            protocol: IpProtocol::from(*attr(NFTA_CT_TIMEOUT_L4PROTO)?.first()?),
            family: l3proto(NFTA_CT_TIMEOUT_L3PROTO)?,
            timeouts: AttrIter::new(attr(NFTA_CT_TIMEOUT_DATA)?)
                .map(|(state, secs)| Some((state & 0x7FFF, get::u32_be(secs).ok()?)))
                .collect::<Option<_>>()?,
        })),
        ObjectType::Secmark => {
            let context = attr(NFTA_SECMARK_CTX)?;
            Some(ObjectState::Secmark(get::string(context).ok()?.to_string()))
        }
        ObjectType::Connlimit => {
            let flags = u32_of(NFTA_CONNLIMIT_FLAGS).unwrap_or(0);
            if flags & !NFT_CONNLIMIT_F_INV != 0 {
                return None;
            }
            Some(ObjectState::Connlimit(ConnlimitObject {
                count: u32_of(NFTA_CONNLIMIT_COUNT)?,
                over: flags & NFT_CONNLIMIT_F_INV != 0,
            }))
        }
        ObjectType::CtExpect => {
            let l3 = l3proto(NFTA_CT_EXPECT_L3PROTO)?;
            Some(ObjectState::CtExpect(CtExpectObject {
                protocol: crate::netlink::netfilter::IpProtocol::from(
                    *attr(NFTA_CT_EXPECT_L4PROTO)?.first()?,
                ),
                family: l3,
                dport: get::u16_be(attr(NFTA_CT_EXPECT_DPORT)?).ok()?,
                timeout: Duration::from_secs(u64::from(get::u32_ne(attr(NFTA_CT_EXPECT_TIMEOUT)?).ok()?)),
                size: *attr(NFTA_CT_EXPECT_SIZE)?.first()?,
            }))
        }
        ObjectType::Synproxy => match super::expr::parse_synproxy(data)? {
            super::expr::RuleExpr::Synproxy(s) => Some(ObjectState::Synproxy(s)),
            _ => None,
        },
        ObjectType::Tunnel => parse_tunnel(data).map(ObjectState::Tunnel),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlink::nftables::types::LimitUnit;

    fn data_of(config: &ObjectConfig) -> Vec<u8> {
        data_in(config, Family::Inet)
    }

    fn data_in(config: &ObjectConfig, family: Family) -> Vec<u8> {
        let mut b = MessageBuilder::new(0, 0);
        append_object_data(&mut b, config, family);
        // Header (16) + the NFTA_OBJ_DATA nest header (4).
        b.as_bytes()[20..].to_vec()
    }

    #[test]
    fn object_data_reads_back_as_its_configuration() {
        let quota = ObjectConfig::Quota(QuotaExpr::new(1_000_000).over());
        let state = parse_state(ObjectType::Quota as u32, &data_of(&quota), Family::Inet).unwrap();
        assert_eq!(state.config(), Some(quota));

        let limit = ObjectConfig::Limit(LimitExpr::packets(10, LimitUnit::Minute).burst(3));
        let state = parse_state(ObjectType::Limit as u32, &data_of(&limit), Family::Inet).unwrap();
        assert_eq!(state.config(), Some(limit));

        // A counter's request carries no data; the dump has its totals.
        assert!(data_of(&ObjectConfig::Counter).is_empty());
    }

    #[test]
    fn a_request_never_carries_a_quota_consumption_or_depletion() {
        // nft_quota_do_init starts the quota at CONSUMED if it is sent, and
        // refuses NFT_QUOTA_F_DEPLETED (EOPNOTSUPP).
        let data = data_of(&ObjectConfig::Quota(QuotaExpr::new(500)));
        let attrs: Vec<u16> = AttrIter::new(&data).map(|(a, _)| a & 0x7FFF).collect();
        assert_eq!(attrs, [NFTA_QUOTA_BYTES, NFTA_QUOTA_FLAGS]);
    }

    /// A byte limit is a limit (#528); an unknown type or kind is not a
    /// guess.
    #[test]
    fn a_byte_limit_decodes_and_an_unknown_kind_is_other() {
        let limit = |kind: u32| {
            let mut b = MessageBuilder::new(0, 0);
            b.append_attr_u64_be(NFTA_LIMIT_RATE, 1000);
            b.append_attr_u64_be(NFTA_LIMIT_UNIT, 1);
            b.append_attr_u32_be(NFTA_LIMIT_BURST, 1500);
            b.append_attr_u32_be(NFTA_LIMIT_TYPE, kind);
            parse_state(ObjectType::Limit as u32, &b.as_bytes()[16..], Family::Inet)
        };
        assert_eq!(
            limit(1), // NFT_LIMIT_PKT_BYTES
            Some(ObjectState::Limit(
                LimitExpr::bytes(crate::Bytes::new(1000), LimitUnit::Second).burst(1500)
            ))
        );
        assert_eq!(limit(7), None);
        assert_eq!(parse_state(11, &[], Family::Inet), None); // after 6.12's
        assert_eq!(ObjectType::from_u32(11), None);
    }

    /// #1013: every `NFT_OBJECT_*` of 6.12 has its name.
    #[test]
    fn every_object_type_of_the_kernel_is_named() {
        for n in 1..=10 {
            let ty = ObjectType::from_u32(n).unwrap_or_else(|| panic!("NFT_OBJECT {n}"));
            assert_eq!(ty as u32, n);
        }
    }

    /// The bytes `nft --debug=mnl` sends for `ct expectation inet t e2 {
    /// protocol udp; dport 5060; timeout 30s; size 4; l3proto ip }` but
    /// the timeout: nft's 30000 is milliseconds, which the kernel reads as
    /// seconds. nlink's 30 s is 30.
    #[test]
    fn a_ct_expectation_is_encoded_as_nft_does_but_in_seconds() {
        use crate::netlink::netfilter::IpProtocol;
        let expect = CtExpectObject::new(IpProtocol::Udp, 5060, Duration::from_secs(30), 4);
        #[rustfmt::skip]
        let expected: &[u8] = &[
            0x06, 0x00, 0x01, 0x00, 0, 2, 0, 0,             // l3proto ip
            0x05, 0x00, 0x02, 0x00, 17, 0, 0, 0,            // protocol udp
            0x06, 0x00, 0x03, 0x00, 0x13, 0xc4, 0, 0,       // dport 5060
            0x08, 0x00, 0x04, 0x00,                         // timeout, host order
        ];
        let config = ObjectConfig::CtExpect(expect.clone().family(Family::Ip));
        let data = data_in(&config, Family::Inet);
        assert_eq!(&data[..expected.len()], expected);
        let tail = &data[expected.len()..];
        assert_eq!(&tail[..4], 30u32.to_ne_bytes());
        assert_eq!(&tail[4..], [0x05, 0x00, 0x05, 0x00, 4, 0, 0, 0]); // size 4
        let state = parse_state(ObjectType::CtExpect as u32, &data, Family::Inet).unwrap();
        assert_eq!(state.config(), Some(config));
        // No family declared: none is sent, and the kernel's echo of the
        // table's own reads back as none.
        let bare = ObjectConfig::CtExpect(expect.clone());
        let data = data_in(&bare, Family::Ip);
        assert_eq!(AttrIter::new(&data).next().map(|(a, _)| a), Some(NFTA_CT_EXPECT_L4PROTO));
        let echo = data_in(&ObjectConfig::CtExpect(expect.clone().family(Family::Ip)), Family::Ip);
        let state = parse_state(ObjectType::CtExpect as u32, &echo, Family::Ip).unwrap();
        assert_eq!(state.config(), Some(bare.clone()));
        assert_eq!(ObjectConfig::CtExpect(expect.clone().family(Family::Ip)).echoed(Family::Ip), bare);
        // `Other(17)` is UDP as the kernel reads it back.
        let other = CtExpectObject::new(IpProtocol::Other(17), 5060, Duration::from_secs(30), 4);
        assert_eq!(ObjectConfig::CtExpect(other).echoed(Family::Ip), bare);
    }

    /// The kernel answers `EAFNOSUPPORT` to an expectation with no family in
    /// an inet table, and would take a fraction of a second as none.
    #[test]
    fn a_ct_expectation_the_kernel_would_refuse_or_round_is_refused() {
        use crate::netlink::netfilter::IpProtocol;
        let expect = |timeout| CtExpectObject::new(IpProtocol::Tcp, 21, timeout, 1);
        let secs = Duration::from_secs;
        assert!(expect(secs(60)).check(Family::Ip).is_ok());
        assert!(expect(secs(60)).family(Family::Ip6).check(Family::Inet).is_ok());
        for (expect, table, what) in [
            (expect(secs(60)), Family::Inet, "needs a family"),
            (expect(Duration::from_millis(1500)), Family::Ip, "whole number of seconds"),
            (expect(secs(u64::from(u32::MAX) + 1)), Family::Ip, "fits 32 bits"),
        ] {
            let refused = expect.check(table).unwrap_err().to_string();
            assert!(refused.contains("ct expectation: ") && refused.contains(what), "{refused}");
        }
    }

    /// A connection limit's count and `over` read back; a flag the kernel
    /// does not have is not a guess.
    #[test]
    fn a_connlimit_reads_back_as_declared() {
        for config in [ConnlimitObject::new(3), ConnlimitObject::new(10).over()] {
            let config = ObjectConfig::Connlimit(config);
            let state = parse_state(ObjectType::Connlimit as u32, &data_of(&config), Family::Inet);
            assert_eq!(state.and_then(|s| s.config()), Some(config));
        }
        let mut b = MessageBuilder::new(0, 0);
        b.append_attr_u32_be(NFTA_CONNLIMIT_COUNT, 1);
        b.append_attr_u32_be(NFTA_CONNLIMIT_FLAGS, 2);
        assert_eq!(parse_state(ObjectType::Connlimit as u32, &b.as_bytes()[16..], Family::Inet), None);
    }

    /// The bytes `nft --debug=mnl` sends for `synproxy ip t s3 { mss 1400;
    /// wscale 5; timestamp; }`, which read back as declared.
    #[test]
    fn a_synproxy_object_is_encoded_as_nft_does() {
        let config = ObjectConfig::Synproxy(SynproxyExpr::new().mss(1400).wscale(5).timestamp());
        #[rustfmt::skip]
        let expected: &[u8] = &[
            0x06, 0x00, 0x01, 0x00, 0x05, 0x78, 0, 0, // mss 1400
            0x05, 0x00, 0x02, 0x00, 5, 0, 0, 0,       // wscale 5
            0x08, 0x00, 0x03, 0x00, 0, 0, 0, 0x0b,    // mss | wscale | timestamp
        ];
        assert_eq!(data_in(&config, Family::Ip), expected);
        // Parsed from an owned copy: an attribute walk reads each header in
        // place, which needs the 2-byte alignment a kernel buffer has and a
        // byte literal need not (rustc 1.97 put this one at an odd address).
        let owned = expected.to_vec();
        let state = parse_state(ObjectType::Synproxy as u32, &owned, Family::Ip).unwrap();
        assert_eq!(state.config(), Some(config));
    }

    /// Review of #1050: `IpProtocol::Other(6)` is TCP everywhere: what a
    /// constructor stores, what a timeout's checks and accessors read, and
    /// what the comparison takes, set through the public field too.
    #[test]
    fn a_protocol_given_by_number_is_the_named_one() {
        let named = CtTimeoutObject::new(IpProtocol::Tcp, [(TcpTimeout::Established as u16, 600)]);
        let numbered = CtTimeoutObject::new(IpProtocol::Other(6), [(TcpTimeout::Established as u16, 600)]);
        assert_eq!(numbered.protocol, IpProtocol::Tcp);
        let mut by_field = named.clone();
        by_field.protocol = IpProtocol::Other(6);
        assert_eq!(by_field.tcp_timeout(TcpTimeout::Established), Some(600));
        assert!(by_field.is_met_by(&named) && named.is_met_by(&by_field));
        let mut past = by_field.clone();
        past.timeouts.insert(TcpTimeout::Unack as u16 + 1, 1);
        assert!(past.check().is_err(), "a state TCP does not have is refused");
        let echo = |c: ObjectConfig| c.echoed(Family::Ip);
        assert_eq!(echo(ObjectConfig::CtTimeout(by_field)), echo(ObjectConfig::CtTimeout(named)));
        let mut helper = CtHelperObject::new("ftp", 6);
        assert_eq!(helper.protocol, IpProtocol::Tcp);
        let named_helper = helper.clone();
        helper.protocol = IpProtocol::Other(6);
        assert_eq!(echo(ObjectConfig::CtHelper(helper)), echo(ObjectConfig::CtHelper(named_helper)));
        assert_eq!(CtExpectObject::new(17u8, 5060, Duration::from_secs(30), 4).protocol, IpProtocol::Udp);
    }

    /// A synproxy whose flags leave out the MSS and the window scale reads
    /// back without their attributes; one whose flags name the MSS and
    /// lacks it does not read.
    #[test]
    fn a_synproxy_without_its_options_attributes_reads_by_its_flags() {
        let mut b = MessageBuilder::new(0, 0);
        b.append_attr_u32_be(NFTA_SYNPROXY_FLAGS, NF_SYNPROXY_OPT_TIMESTAMP);
        let bare = b.as_bytes()[16..].to_vec();
        let state = parse_state(ObjectType::Synproxy as u32, &bare, Family::Ip).expect("a synproxy");
        assert_eq!(state.config(), Some(ObjectConfig::Synproxy(SynproxyExpr::new().timestamp())));
        let mut b = MessageBuilder::new(0, 0);
        b.append_attr_u32_be(NFTA_SYNPROXY_FLAGS, NF_SYNPROXY_OPT_MSS);
        let missing = b.as_bytes()[16..].to_vec();
        let read = parse_state(ObjectType::Synproxy as u32, &missing, Family::Ip).and_then(|s| s.config());
        assert!(!matches!(read, Some(ObjectConfig::Synproxy(_))), "{read:?}");
    }

    /// Tunnels of either family and with each kind of option read back as
    /// declared; the kernel's dump of an unset source (the unspecified
    /// address) and of no options (an empty nest) reads as none.
    #[test]
    fn a_tunnel_reads_back_as_declared() {
        let v4 = || TunnelObject::new(10, Ipv4Addr::new(192, 0, 2, 2));
        let v6 = || TunnelObject::new(20, "2001:db8::2".parse::<Ipv6Addr>().unwrap());
        for tunnel in [
            v4(),
            v4().src(Ipv4Addr::new(192, 0, 2, 1)).ports(1000, 4789).tos(8).ttl(64),
            v4().zero_csum_tx().dont_fragment().seq_number(),
            v4().options(TunnelOptions::Vxlan { gbp: 0x200 }),
            v4().options(TunnelOptions::Erspan(ErspanOptions::V1 { index: 7 })),
            v4().options(TunnelOptions::Erspan(ErspanOptions::V2 { hwid: 0x3F, direction: 1 })),
            v6().src("2001:db8::1".parse::<Ipv6Addr>().unwrap()).flowlabel(0xABCDE),
            v6().options(TunnelOptions::Geneve(vec![
                GeneveOption::new(0x0102, 0x80, [1, 2, 3, 4]),
                GeneveOption::new(0xFFFF, 1, [0; 8]),
            ])),
        ] {
            assert!(tunnel.check().is_ok(), "{tunnel:?}");
            let config = ObjectConfig::Tunnel(tunnel);
            let state = parse_state(ObjectType::Tunnel as u32, &data_of(&config), Family::Inet);
            assert_eq!(state.and_then(|s| s.config()), Some(config));
        }
        // The kernel's dump: the source and options always there.
        let mut b = MessageBuilder::new(0, 0);
        b.append_attr_u32_be(NFTA_TUNNEL_KEY_ID, 10);
        let ip = b.nest_start(NFTA_TUNNEL_KEY_IP | 0x8000);
        b.append_attr(NFTA_TUNNEL_KEY_IP_SRC, &[0; 4]);
        b.append_attr(NFTA_TUNNEL_KEY_IP_DST, &[192, 0, 2, 2]);
        b.nest_end(ip);
        let opts = b.nest_start(NFTA_TUNNEL_KEY_OPTS | 0x8000);
        b.nest_end(opts);
        let state = parse_state(ObjectType::Tunnel as u32, &b.as_bytes()[16..], Family::Inet);
        assert_eq!(state.and_then(|s| s.config()), Some(ObjectConfig::Tunnel(v4())));
    }

    /// What the kernel would keep otherwise than declared is refused.
    #[test]
    fn a_tunnel_the_kernel_would_change_is_refused() {
        let v4 = || TunnelObject::new(10, Ipv4Addr::new(192, 0, 2, 2));
        let v6 = || TunnelObject::new(20, "2001:db8::2".parse::<Ipv6Addr>().unwrap());
        let geneve = |data: Vec<u8>| TunnelOptions::Geneve(vec![GeneveOption::new(1, 1, data)]);
        for (tunnel, what) in [
            (v4().src("2001:db8::1".parse::<Ipv6Addr>().unwrap()), "family"),
            (v6().src(Ipv4Addr::new(192, 0, 2, 1)), "family"),
            (v4().flowlabel(1), "flow label"),
            (v6().flowlabel(0x10_0000), "flow label"),
            (v4().options(TunnelOptions::Erspan(ErspanOptions::V2 { hwid: 64, direction: 0 })), "ERSPAN"),
            (v4().options(TunnelOptions::Erspan(ErspanOptions::V2 { hwid: 1, direction: 2 })), "ERSPAN"),
            (v4().options(geneve(vec![1, 2, 3])), "whole words"),
            (v4().options(geneve(vec![])), "whole words"),
            (v4().options(TunnelOptions::Geneve(vec![GeneveOption::new(1, 1, [0; 124]); 3])), "above 255"),
        ] {
            let refused = tunnel.check().unwrap_err().to_string();
            assert!(refused.contains("tunnel: ") && refused.contains(what), "{what}: {refused}");
        }
    }

    /// A secmark's context reads back as written (#703).
    #[test]
    fn a_secmark_reads_back_its_context() {
        let config = ObjectConfig::Secmark("system_u:object_r:ssh_server_packet_t:s0".into());
        let state = parse_state(ObjectType::Secmark as u32, &data_of(&config), Family::Inet).unwrap();
        assert_eq!(state.config(), Some(config));
    }

    /// A helper always sends its family, as the kernel echoes it, and reads
    /// the table's back as none, as it is declared (#703).
    #[test]
    fn a_ct_helper_reads_back_as_declared() {
        for (family, helper, l3) in [
            (Family::Ip, CtHelperObject::new("ftp", 6), 2),
            (Family::Inet, CtHelperObject::new("tftp", 17), 1),
            (Family::Inet, CtHelperObject::new("ftp", 6).family(Family::Ip6), 10),
        ] {
            let config = ObjectConfig::CtHelper(helper);
            let data = data_in(&config, family);
            let attrs: Vec<(u16, &[u8])> = AttrIter::new(&data).collect();
            assert_eq!(attrs[1], (NFTA_CT_HELPER_L3PROTO, &[0, l3][..]), "{config:?}");
            let state = parse_state(ObjectType::CtHelper as u32, &data, family).unwrap();
            assert_eq!(state.config(), Some(config));
        }
    }

    /// A timeout policy sends its family as the kernel echoes it and reads
    /// back as declared.
    #[test]
    fn a_ct_timeout_reads_back_as_declared() {
        for (family, timeout, l3) in [
            (
                Family::Ip,
                CtTimeoutObject::tcp([(TcpTimeout::Established, 3600), (TcpTimeout::TimeWait, 60)]),
                2,
            ),
            (
                Family::Inet,
                CtTimeoutObject::udp([(UdpTimeout::Unreplied, 60)]),
                1,
            ),
            (Family::Inet, CtTimeoutObject::udp([]).family(Family::Ip6), 10),
        ] {
            let config = ObjectConfig::CtTimeout(timeout);
            let data = data_in(&config, family);
            let attrs: Vec<(u16, &[u8])> = AttrIter::new(&data).collect();
            assert_eq!(
                attrs[0],
                (NFTA_CT_TIMEOUT_L3PROTO, &[0, l3][..]),
                "{config:?}"
            );
            let state = parse_state(ObjectType::CtTimeout as u32, &data, family).unwrap();
            assert_eq!(state.config(), Some(config));
        }
    }

    /// #989: a notification that names an object's type and carries no
    /// data, as a delete may, is still an object of that type, and its
    /// event has the key its creation had.
    #[test]
    fn an_object_notification_without_data_keeps_its_type() {
        use crate::netlink::nftables::NftablesEvent;
        let notification = |with_data: bool| {
            let mut b = MessageBuilder::new(0, 0);
            b.append_attr_str(NFTA_OBJ_TABLE, "t");
            b.append_attr_str(NFTA_OBJ_NAME, "c");
            b.append_attr_u32_be(NFTA_OBJ_TYPE, ObjectType::Counter as u32);
            b.append_attr_u64_be(NFTA_OBJ_HANDLE, 4);
            if with_data {
                let data = b.nest_start(NFTA_OBJ_DATA | 0x8000);
                b.append_attr_u64_be(NFTA_COUNTER_PACKETS, 3);
                b.append_attr_u64_be(NFTA_COUNTER_BYTES, 180);
                b.nest_end(data);
            }
            parse_object(&b.as_bytes()[16..], Family::Ip).expect("an object")
        };
        let (created, deleted) = (notification(true), notification(false));
        assert!(matches!(created.state, ObjectState::Counter { packets: 3, bytes: 180 }));
        assert!(matches!(deleted.state, ObjectState::Other { object_type: 1, .. }));
        assert_eq!(deleted.object_type(), Some(ObjectType::Counter));
        assert_eq!((created.type_number(), deleted.type_number()), (1, 1));
        assert_eq!(
            NftablesEvent::DelObject(deleted).object_key(),
            NftablesEvent::NewObject(created).object_key()
        );
        // A type nlink does not model has its number, and no name.
        let mut b = MessageBuilder::new(0, 0);
        b.append_attr_str(NFTA_OBJ_TABLE, "t");
        b.append_attr_str(NFTA_OBJ_NAME, "x");
        b.append_attr_u32_be(NFTA_OBJ_TYPE, 250);
        let unknown = parse_object(&b.as_bytes()[16..], Family::Ip).expect("an object");
        assert_eq!((unknown.object_type(), unknown.type_number()), (None, 250));
    }

    /// An `l3proto` that names the table's own family is kept, and read
    /// back, as none: that is the echo. Another family stays.
    #[test]
    fn an_l3proto_that_is_the_tables_own_family_is_echoed_as_none() {
        let l3proto = |config: &ObjectConfig| match config {
            ObjectConfig::CtHelper(h) => h.family,
            ObjectConfig::CtTimeout(t) => t.family,
            other => panic!("{other:?}"),
        };
        for config in [
            ObjectConfig::CtHelper(CtHelperObject::new("ftp", 6).family(Family::Ip)),
            ObjectConfig::CtTimeout(CtTimeoutObject::udp([(UdpTimeout::Unreplied, 60)]).family(Family::Ip)),
        ] {
            for (family, echoed) in [(Family::Ip, None), (Family::Inet, Some(Family::Ip))] {
                let echo = config.echoed(family);
                assert_eq!(l3proto(&echo), echoed, "{config:?} in {family}");
                let state = parse_state(config.object_type() as u32, &data_in(&config, family), family);
                assert_eq!(state.and_then(|s| s.config()), Some(echo));
            }
        }
        // #986: in a bridge table a helper's `inet` is what none reads as:
        // the kernel dumps it for a helper sent with the table's family.
        // A timeout's is echoed as it was sent.
        let helper = |l3: Family| ObjectConfig::CtHelper(CtHelperObject::new("ftp", 6).family(l3));
        let inet = Family::Inet;
        assert_eq!(l3proto(&helper(inet).echoed(Family::Bridge)), None);
        assert_eq!(l3proto(&helper(Family::Ip).echoed(Family::Bridge)), Some(Family::Ip));
        let dumped = parse_state(ObjectType::CtHelper as u32, &data_in(&helper(inet), Family::Bridge), Family::Bridge);
        assert_eq!(dumped.and_then(|s| s.config()), Some(ObjectConfig::CtHelper(CtHelperObject::new("ftp", 6))));
        let timeout = ObjectConfig::CtTimeout(CtTimeoutObject::udp([(UdpTimeout::Unreplied, 60)]).family(inet));
        assert_eq!(l3proto(&timeout.echoed(Family::Bridge)), Some(inet));
    }

    /// #1016: a ct timeout's states are read back by name, and its JSON
    /// names them; a protocol whose states nlink does not know keeps
    /// numbers.
    #[test]
    fn a_ct_timeouts_states_are_named() {
        for n in 1..=11 {
            let state = TcpTimeout::from_number(n).expect("TCP has states 1 to 11");
            assert_eq!(state as u16, n);
        }
        assert_eq!(TcpTimeout::from_number(0), None);
        assert_eq!(TcpTimeout::from_number(12), None);
        assert_eq!(UdpTimeout::from_number(2), Some(UdpTimeout::Replied));
        assert_eq!(UdpTimeout::from_number(3), None);
        assert_eq!(TcpTimeout::SynSent2.name(), "syn_sent2");

        let tcp = CtTimeoutObject::tcp([(TcpTimeout::Established, 3600)]);
        assert_eq!(tcp.tcp_timeout(TcpTimeout::Established), Some(3600));
        assert_eq!(tcp.tcp_timeout(TcpTimeout::TimeWait), None);
        assert_eq!(tcp.udp_timeout(UdpTimeout::Unreplied), None, "a TCP timeout has no UDP state");
        // Read back from the kernel: the keys are the attributes' numbers.
        let data = data_in(&ObjectConfig::CtTimeout(tcp.clone()), Family::Inet);
        let read = parse_state(ObjectType::CtTimeout as u32, &data, Family::Inet).unwrap();
        let Some(ObjectConfig::CtTimeout(read)) = read.config() else { panic!() };
        assert_eq!(read.protocol, IpProtocol::Tcp);
        assert_eq!(read.tcp_timeout(TcpTimeout::Established), Some(3600));

        #[cfg(feature = "serde")]
        {
            let json = serde_json::to_value(&tcp).unwrap();
            assert_eq!(
                json,
                serde_json::json!({"protocol": "tcp", "family": null, "timeouts": {"established": 3600}})
            );
            let udp = CtTimeoutObject::udp([(UdpTimeout::Replied, 120)]).family(Family::Ip6);
            assert_eq!(
                serde_json::to_value(&udp).unwrap(),
                serde_json::json!({"protocol": "udp", "family": "ip6", "timeouts": {"replied": 120}})
            );
            let gre = CtTimeoutObject::new(47, [(1, 30)]);
            assert_eq!(
                serde_json::to_value(&gre).unwrap()["timeouts"],
                serde_json::json!({"1": 30})
            );
        }
    }

    /// #986: a helper declared without a family is met by whatever
    /// families the kernel found it for; one declared with a family, only
    /// by that family.
    #[test]
    fn a_ct_helper_is_compared_by_family_only_when_one_is_declared() {
        let pptp = || CtHelperObject::new("pptp", 6);
        // An IPv4-only helper in an inet table dumps `l3proto ip`.
        let read_back = ObjectConfig::CtHelper(pptp().family(Family::Ip));
        assert!(ObjectConfig::CtHelper(pptp()).is_met_by(&read_back));
        assert!(ObjectConfig::CtHelper(pptp().family(Family::Ip)).is_met_by(&read_back));
        assert!(!ObjectConfig::CtHelper(pptp().family(Family::Ip6)).is_met_by(&read_back));
        // A declared family is not met by a helper for both.
        assert!(!ObjectConfig::CtHelper(pptp().family(Family::Ip)).is_met_by(&ObjectConfig::CtHelper(pptp())));
        // Another helper or protocol is another helper.
        assert!(!ObjectConfig::CtHelper(CtHelperObject::new("irc", 6)).is_met_by(&read_back));
        assert!(!ObjectConfig::CtHelper(CtHelperObject::new("pptp", 17)).is_met_by(&read_back));
        // A byte limit keeps its burst of 0, a packet limit's is 5.
        let packets = LimitExpr::packets(10, LimitUnit::Second);
        let bytes = LimitExpr::bytes(crate::Bytes::new(1000), LimitUnit::Second);
        assert_eq!(
            ObjectConfig::Limit(packets.clone()).echoed(Family::Inet),
            ObjectConfig::Limit(packets.burst(5))
        );
        assert_eq!(
            ObjectConfig::Limit(bytes.clone()).echoed(Family::Inet),
            ObjectConfig::Limit(bytes)
        );
    }

    /// The kernel ignores a state the protocol does not have: TCP's and
    /// UDP's are known, and anything else is refused.
    #[test]
    fn a_ct_timeout_state_its_protocol_does_not_have_is_refused() {
        assert!(CtTimeoutObject::tcp([(TcpTimeout::Unack, 300)]).check().is_ok());
        assert!(CtTimeoutObject::udp([(UdpTimeout::Replied, 120)]).check().is_ok());
        assert!(CtTimeoutObject::udp([]).check().is_ok());
        // Another protocol's states are its own to know (ICMP has one).
        assert!(CtTimeoutObject::new(1, [(1, 30)]).check().is_ok());
        for (protocol, state) in [(6, 12), (17, 3), (17, 0), (1, 0)] {
            let refused = CtTimeoutObject::new(protocol, [(state, 5)]).check().unwrap_err();
            assert_eq!(
                refused.to_string(),
                format!("invalid message: ct timeout: protocol {protocol} has no state {state}")
            );
        }
    }

    /// The kernel multiplies a timeout by `HZ` into 32 bits and reads it as
    /// signed: one that is negative at `HZ=1000` is refused, the longest
    /// that is not is sent.
    #[test]
    fn a_ct_timeout_too_long_for_the_kernels_jiffies_is_refused() {
        let max = CtTimeoutObject::MAX_SECS;
        assert!(i64::from(max) * 1000 <= i64::from(i32::MAX));
        assert!(i64::from(max + 1) * 1000 > i64::from(i32::MAX));
        assert!(CtTimeoutObject::tcp([(TcpTimeout::Established, max)]).check().is_ok());
        assert!(CtTimeoutObject::new(47, [(1, max)]).check().is_ok());
        for timeout in [
            CtTimeoutObject::udp([(UdpTimeout::Unreplied, 30), (UdpTimeout::Replied, max + 1)]),
            CtTimeoutObject::new(132, [(3, u32::MAX)]),
        ] {
            let refused = timeout.check().unwrap_err().to_string();
            assert!(refused.starts_with("invalid message: ct timeout: "), "{refused}");
            assert!(refused.contains("is above 2147483 s"), "{refused}");
        }
    }

    /// The bytes `nft --debug=mnl` sends for `ct timeout ip t x { protocol
    /// udp; l3proto ip; policy = { unreplied: 60 }; }`, its own `replied`
    /// default left out.
    #[test]
    fn a_ct_timeout_is_encoded_as_nft_does() {
        let config = ObjectConfig::CtTimeout(CtTimeoutObject::udp([(UdpTimeout::Unreplied, 60)]));
        #[rustfmt::skip]
        let expected: &[u8] = &[
            0x06, 0x00, 0x01, 0x00, 0, 2, 0, 0,  // l3proto ip
            0x05, 0x00, 0x02, 0x00, 17, 0, 0, 0, // l4proto udp
            0x0c, 0x00, 0x03, 0x80,              // policy, nested
            0x08, 0x00, 0x01, 0x00, 0, 0, 0, 60, //   unreplied 60 s
        ];
        assert_eq!(data_in(&config, Family::Ip), expected);
    }

    /// The kernel reads back every state of the protocol: one it filled in
    /// from the namespace does not make a declared policy differ, a declared
    /// one changed does.
    #[test]
    fn a_ct_timeout_is_met_by_its_read_back_with_every_state() {
        let declared = CtTimeoutObject::udp([(UdpTimeout::Unreplied, 60)]);
        let read_back =
            CtTimeoutObject::udp([(UdpTimeout::Unreplied, 60), (UdpTimeout::Replied, 120)]);
        assert!(declared.is_met_by(&read_back));
        let changed =
            CtTimeoutObject::udp([(UdpTimeout::Unreplied, 30), (UdpTimeout::Replied, 120)]);
        assert!(!declared.is_met_by(&changed));
        assert!(!declared.clone().family(Family::Ip).is_met_by(&read_back));
        let tcp = CtTimeoutObject::new(6, [(1, 60), (2, 120)]);
        assert!(!declared.is_met_by(&tcp));
    }
}
