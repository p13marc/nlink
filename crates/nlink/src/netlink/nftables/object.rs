//! Named stateful objects — counters, quotas, limits, conntrack helpers and
//! timeouts a table holds by name and rules share (`counter name "web"`,
//! `quota name "q"`, `ct helper set "ftp-std"`), and that object maps pick
//! per packet. ipset's per-element `counters` become a map of counter objects.

use std::collections::BTreeMap;

use super::expr::{LimitExpr, QuotaExpr};
use super::types::Family;
use super::*;
use crate::netlink::attr::{AttrIter, get};
use crate::netlink::builder::MessageBuilder;
use crate::netlink::error::{Error, Result};

/// The kind of a stateful object: `NFT_OBJECT_*`. Only the kinds nlink can
/// build are named; [`ObjectState::Other`] carries the rest as read back.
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
    /// `NFT_OBJECT_CT_TIMEOUT`.
    CtTimeout = 7,
    /// `NFT_OBJECT_SECMARK`.
    Secmark = 8,
}

impl ObjectType {
    pub(crate) fn from_u32(v: u32) -> Option<Self> {
        match v {
            1 => Some(Self::Counter),
            2 => Some(Self::Quota),
            3 => Some(Self::CtHelper),
            4 => Some(Self::Limit),
            7 => Some(Self::CtTimeout),
            8 => Some(Self::Secmark),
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
        }
    }

    /// The configuration as the kernel keeps it in a `family` table and
    /// reads it back: a packet limit's burst of 0 is 5, and a helper's or
    /// timeout's `l3proto` that names the table's own family is none. So
    /// is a helper's `inet` in a bridge or netdev table, where it is what
    /// no `l3proto` means (#986).
    pub(crate) fn echoed(&self, family: Family) -> Self {
        let unless_the_tables = |l3: Option<u8>| l3.filter(|l3| *l3 != table_nfproto(family));
        match self.clone() {
            Self::Limit(mut limit) => {
                if limit.kind == LimitKind::Packets && limit.burst == 0 {
                    limit.burst = 5;
                }
                Self::Limit(limit)
            }
            Self::CtHelper(mut helper) => {
                helper.family = helper_l3proto(helper.family, family);
                Self::CtHelper(helper)
            }
            Self::CtTimeout(mut timeout) => {
                timeout.family = unless_the_tables(timeout.family);
                Self::CtTimeout(timeout)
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
fn helper_l3proto(l3: Option<u8>, family: Family) -> Option<u8> {
    let both = matches!(family, Family::Bridge | Family::Netdev);
    l3.filter(|l3| *l3 != table_nfproto(family) && !(both && *l3 == Family::Inet as u8))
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
    /// Its layer-4 protocol: 6 (TCP) or 17 (UDP).
    pub protocol: u8,
    /// Its layer-3 family, `NFPROTO_IPV4` or `NFPROTO_IPV6`; `None`, the
    /// table's (both, in an inet or a bridge table). Read back, it is the
    /// families the kernel found the helper for: `Some(2)` for an
    /// IPv4-only helper declared with none in an inet table (#986).
    pub family: Option<u8>,
}

impl CtHelperObject {
    /// The helper `helper` for `protocol`.
    pub fn new(helper: impl Into<String>, protocol: u8) -> Self {
        Self {
            helper: helper.into(),
            protocol,
            family: None,
        }
    }

    /// For one layer-3 family only (`l3proto ip`).
    pub fn family(mut self, nfproto: u8) -> Self {
        self.family = Some(nfproto);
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
/// declared ones. So a state that leaves a declaration keeps the value it
/// had: the diff cannot tell it from one the namespace filled in (#921).
/// Declare it with the namespace's value, or declare the object under
/// another name, to change it.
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
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CtTimeoutObject {
    /// Its layer-4 protocol: 6 (TCP), 17 (UDP), ….
    pub protocol: u8,
    /// Its layer-3 family, `NFPROTO_IPV4` or `NFPROTO_IPV6`; `None`, the
    /// table's (both, in an inet table).
    pub family: Option<u8>,
    /// Seconds per state, by the protocol's `CTA_TIMEOUT_*` attribute
    /// ([`TcpTimeout`], [`UdpTimeout`]).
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
            6,
            timeouts
                .into_iter()
                .map(|(state, secs)| (state as u16, secs)),
        )
    }

    /// Timeouts of UDP flows, in seconds per state.
    pub fn udp(timeouts: impl IntoIterator<Item = (UdpTimeout, u32)>) -> Self {
        Self::new(
            17,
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
    pub fn new(protocol: u8, timeouts: impl IntoIterator<Item = (u16, u32)>) -> Self {
        Self {
            protocol,
            family: None,
            timeouts: timeouts.into_iter().collect(),
        }
    }

    /// For one layer-3 family only (`l3proto ip`).
    pub fn family(mut self, nfproto: u8) -> Self {
        self.family = Some(nfproto);
        self
    }

    /// Is `current`, as the kernel reads it back with every state, this
    /// object: same protocol and family, and every declared timeout? This is
    /// how the declarative diff compares them, and how to check a change's
    /// target, which carries the declared states only, against the kernel.
    pub fn is_met_by(&self, current: &Self) -> bool {
        self.protocol == current.protocol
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
        let last = match self.protocol {
            6 => TcpTimeout::Unack as u16,
            17 => UdpTimeout::Replied as u16,
            _ => u16::MAX,
        };
        if let Some(state) = self.timeouts.keys().find(|s| !(1..=last).contains(*s)) {
            return Err(Error::invalid_message(format!(
                "ct timeout: protocol {} has no state {state}",
                self.protocol
            )));
        }
        match self.timeouts.iter().find(|(_, secs)| **secs > Self::MAX_SECS) {
            Some((state, secs)) => Err(Error::invalid_message(format!(
                "ct timeout: {secs} s for state {state} of protocol {} is above {} s, \
                 the longest the kernel's 32-bit jiffies hold at any HZ",
                self.protocol,
                Self::MAX_SECS
            ))),
            None => Ok(()),
        }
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
    /// The configuration part of this state, for the declarative diff; live
    /// counts and consumption are not configuration.
    pub(crate) fn config(&self) -> Option<ObjectConfig> {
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
            let nfproto = h.family.unwrap_or_else(|| table_nfproto(family));
            builder.append_attr_u16_be(NFTA_CT_HELPER_L3PROTO, u16::from(nfproto));
            builder.append_attr(NFTA_CT_HELPER_L4PROTO, &[h.protocol]);
        }
        ObjectConfig::CtTimeout(t) => {
            let nfproto = t.family.unwrap_or_else(|| table_nfproto(family));
            builder.append_attr_u16_be(NFTA_CT_TIMEOUT_L3PROTO, u16::from(nfproto));
            builder.append_attr(NFTA_CT_TIMEOUT_L4PROTO, &[t.protocol]);
            let timeouts = builder.nest_start(NFTA_CT_TIMEOUT_DATA | 0x8000);
            for (&state, &secs) in &t.timeouts {
                builder.append_attr_u32_be(state, secs);
            }
            builder.nest_end(timeouts);
        }
        ObjectConfig::Secmark(context) => builder.append_attr_str(NFTA_SECMARK_CTX, context),
    }
    builder.nest_end(data);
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
    for (attr, value) in AttrIter::new(data) {
        match attr & 0x7FFF {
            NFTA_OBJ_USERDATA => {
                comment = super::userdata::comment_of(value, super::userdata::NFTNL_UDATA_COMMENT);
                managed = super::userdata::is_owned(value);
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
    })
}

fn parse_state(object_type: u32, data: &[u8], family: Family) -> Option<ObjectState> {
    let attrs: Vec<(u16, &[u8])> = AttrIter::new(data).map(|(a, v)| (a & 0x7FFF, v)).collect();
    let attr = |id| attrs.iter().find(|(a, _)| *a == id).map(|(_, v)| *v);
    let u64_of = |id| attr(id).and_then(|v| get::u64_be(v).ok());
    let u32_of = |id| attr(id).and_then(|v| get::u32_be(v).ok());
    // An `l3proto`: the table's own reads as none, as it is declared.
    let l3proto = |id| {
        let l3 = u8::try_from(get::u16_be(attr(id)?).ok()?).ok()?;
        Some((l3 != table_nfproto(family)).then_some(l3))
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
            protocol: *attr(NFTA_CT_HELPER_L4PROTO)?.first()?,
            family: helper_l3proto(NFTA_CT_HELPER_L3PROTO)?,
        })),
        ObjectType::CtTimeout => Some(ObjectState::CtTimeout(CtTimeoutObject {
            protocol: *attr(NFTA_CT_TIMEOUT_L4PROTO)?.first()?,
            family: l3proto(NFTA_CT_TIMEOUT_L3PROTO)?,
            timeouts: AttrIter::new(attr(NFTA_CT_TIMEOUT_DATA)?)
                .map(|(state, secs)| Some((state & 0x7FFF, get::u32_be(secs).ok()?)))
                .collect::<Option<_>>()?,
        })),
        ObjectType::Secmark => {
            let context = attr(NFTA_SECMARK_CTX)?;
            Some(ObjectState::Secmark(get::string(context).ok()?.to_string()))
        }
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
        assert_eq!(parse_state(9, &[], Family::Inet), None); // ct expectation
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
            (Family::Inet, CtHelperObject::new("ftp", 6).family(10), 10),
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
            (Family::Inet, CtTimeoutObject::udp([]).family(10), 10),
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
            ObjectConfig::CtHelper(CtHelperObject::new("ftp", 6).family(2)),
            ObjectConfig::CtTimeout(CtTimeoutObject::udp([(UdpTimeout::Unreplied, 60)]).family(2)),
        ] {
            for (family, echoed) in [(Family::Ip, None), (Family::Inet, Some(2))] {
                let echo = config.echoed(family);
                assert_eq!(l3proto(&echo), echoed, "{config:?} in {family}");
                let state = parse_state(config.object_type() as u32, &data_in(&config, family), family);
                assert_eq!(state.and_then(|s| s.config()), Some(echo));
            }
        }
        // #986: in a bridge table a helper's `inet` is what none reads as:
        // the kernel dumps it for a helper sent with the table's family.
        // A timeout's is echoed as it was sent.
        let helper = |l3: u8| ObjectConfig::CtHelper(CtHelperObject::new("ftp", 6).family(l3));
        let inet = Family::Inet as u8;
        assert_eq!(l3proto(&helper(inet).echoed(Family::Bridge)), None);
        assert_eq!(l3proto(&helper(2).echoed(Family::Bridge)), Some(2));
        let dumped = parse_state(ObjectType::CtHelper as u32, &data_in(&helper(inet), Family::Bridge), Family::Bridge);
        assert_eq!(dumped.and_then(|s| s.config()), Some(ObjectConfig::CtHelper(CtHelperObject::new("ftp", 6))));
        let timeout = ObjectConfig::CtTimeout(CtTimeoutObject::udp([(UdpTimeout::Unreplied, 60)]).family(inet));
        assert_eq!(l3proto(&timeout.echoed(Family::Bridge)), Some(inet));
    }

    /// #986: a helper declared without a family is met by whatever
    /// families the kernel found it for; one declared with a family, only
    /// by that family.
    #[test]
    fn a_ct_helper_is_compared_by_family_only_when_one_is_declared() {
        let pptp = || CtHelperObject::new("pptp", 6);
        // An IPv4-only helper in an inet table dumps `l3proto ip`.
        let read_back = ObjectConfig::CtHelper(pptp().family(2));
        assert!(ObjectConfig::CtHelper(pptp()).is_met_by(&read_back));
        assert!(ObjectConfig::CtHelper(pptp().family(2)).is_met_by(&read_back));
        assert!(!ObjectConfig::CtHelper(pptp().family(10)).is_met_by(&read_back));
        // A declared family is not met by a helper for both.
        assert!(!ObjectConfig::CtHelper(pptp().family(2)).is_met_by(&ObjectConfig::CtHelper(pptp())));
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
        assert!(!declared.clone().family(2).is_met_by(&read_back));
        let tcp = CtTimeoutObject::new(6, [(1, 60), (2, 120)]);
        assert!(!declared.is_met_by(&tcp));
    }
}
