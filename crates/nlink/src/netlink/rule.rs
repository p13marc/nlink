//! Routing rule management.
//!
//! This module provides a builder for creating and deleting routing rules.
//!
//! # Example
//!
//! ```no_run
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! use std::net::Ipv4Addr;
//!
//! use nlink::netlink::{Connection, Route};
//! use nlink::netlink::rule::RuleBuilder;
//!
//! let conn = Connection::<Route>::new()?;
//!
//! // Add a rule to lookup table 100 for traffic from 10.0.0.0/8
//! conn.add_rule(
//!     RuleBuilder::v4()
//!         .priority(100)
//!         .from_v4(Ipv4Addr::new(10, 0, 0, 0), 8)
//!         .table(100)
//! ).await?;
//!
//! // Add a rule to blackhole traffic to 192.168.99.0/24
//! conn.add_rule(
//!     RuleBuilder::v4()
//!         .priority(200)
//!         .to_v4(Ipv4Addr::new(192, 168, 99, 0), 24)
//!         .blackhole()
//! ).await?;
//!
//! // Delete a rule by priority
//! conn.del_rule(
//!     RuleBuilder::v4()
//!         .priority(100)
//! ).await?;
//! # Ok(())
//! # }
//! ```
//!
//! # Deletes
//!
//! The kernel reads every field a delete leaves out as "any", and removes
//! the first rule that matches what is left. A delete that names nothing
//! would therefore remove the first rule there is, which is `0: from all
//! lookup local`. [`RuleBuilder::build_delete`] refuses one (#926), as `ip
//! rule del` does:
//!
//! ```
//! use nlink::netlink::rule::RuleBuilder;
//!
//! assert!(RuleBuilder::v4().build_delete().is_err());
//! assert!(RuleBuilder::v4().priority(100).build_delete().is_ok());
//! ```

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::{
    builder::MessageBuilder,
    error::{Error, Result},
    message::{NLM_F_ACK, NLM_F_CREATE, NLM_F_EXCL, NLM_F_REQUEST, NlMsgType},
    types::rule::{FibRuleAction, FibRuleHdr, FraAttr},
};

/// Address family constants.
const AF_INET: u8 = 2;
const AF_INET6: u8 = 10;

/// `FIB_RULE_INVERT` (`linux/fib_rules.h`): the rule matches what its
/// selectors do not.
pub(crate) const FIB_RULE_INVERT: u32 = 0x2;

/// Builder for routing rules.
#[derive(Debug, Clone)]
#[must_use = "builders do nothing unless used"]
pub struct RuleBuilder {
    family: u8,
    priority: Option<u32>,
    src: Option<IpAddr>,
    src_len: u8,
    dst: Option<IpAddr>,
    dst_len: u8,
    iif: Option<String>,
    oif: Option<String>,
    fwmark: Option<u32>,
    fwmask: Option<u32>,
    /// Unset: main for an add that looks a table up, none otherwise, and
    /// none for a delete — which then matches any table (#667).
    table: Option<u32>,
    /// Unset: a lookup for an add, any action for a delete (#667).
    action: Option<FibRuleAction>,
    ipproto: Option<u8>,
    sport: Option<(u16, u16)>,
    dport: Option<(u16, u16)>,
    protocol: Option<u8>,
    invert: bool,
    suppress_prefixlen: Option<u32>,
    suppress_ifgroup: Option<u32>,
    tos: Option<u8>,
    goto: Option<u32>,
    uid_range: Option<(u32, u32)>,
    l3mdev: bool,
    /// What a string setter could not parse. The message is not built
    /// while this is set: a selector that was dropped left a rule that
    /// matches everything (#926).
    invalid: Option<String>,
}

impl RuleBuilder {
    /// Create a new rule builder for the given address family.
    pub fn new(family: u8) -> Self {
        Self {
            family,
            priority: None,
            src: None,
            src_len: 0,
            dst: None,
            dst_len: 0,
            iif: None,
            oif: None,
            fwmark: None,
            fwmask: None,
            table: None,
            action: None,
            ipproto: None,
            sport: None,
            dport: None,
            protocol: None,
            invert: false,
            suppress_prefixlen: None,
            suppress_ifgroup: None,
            tos: None,
            goto: None,
            uid_range: None,
            l3mdev: false,
            invalid: None,
        }
    }

    /// Create a new IPv4 rule builder.
    pub fn v4() -> Self {
        Self::new(AF_INET)
    }

    /// Create a new IPv6 rule builder.
    pub fn v6() -> Self {
        Self::new(AF_INET6)
    }

    /// Set the rule priority.
    pub fn priority(mut self, priority: u32) -> Self {
        self.priority = Some(priority);
        self
    }

    /// Set the source prefix using an IP address and prefix length.
    pub fn from_addr(mut self, addr: IpAddr, prefix_len: u8) -> Self {
        self.src = Some(addr);
        self.src_len = prefix_len;
        self
    }

    /// Set the source prefix from a string address and prefix length.
    ///
    /// The address is an IP address alone (`"10.0.0.0"`, not
    /// `"10.0.0.0/8"`). One that does not parse makes
    /// [`build`](Self::build) and [`build_delete`](Self::build_delete)
    /// fail, and so every call that takes this builder. Until 0.34 it was
    /// dropped, and the rule went out with no source at all: an add
    /// installed `from all`, and a delete removed the first rule that
    /// matched the rest (#926). [`from_addr`](Self::from_addr),
    /// [`from_v4`](Self::from_v4) and [`from_v6`](Self::from_v6) take an
    /// address that cannot be wrong.
    ///
    /// ```
    /// use nlink::netlink::rule::RuleBuilder;
    ///
    /// let rule = RuleBuilder::v4().from_prefix("10.0.0.0/8", 8).table(100);
    /// assert!(rule.build().is_err());
    /// ```
    pub fn from_prefix(self, addr: &str, prefix_len: u8) -> Self {
        match addr.parse::<IpAddr>() {
            Ok(ip) => self.from_addr(ip, prefix_len),
            Err(_) => self.invalid_address("source", addr),
        }
    }

    /// Set the IPv4 source prefix.
    pub fn from_v4(mut self, addr: Ipv4Addr, prefix_len: u8) -> Self {
        self.src = Some(IpAddr::V4(addr));
        self.src_len = prefix_len;
        self
    }

    /// Set the IPv6 source prefix.
    pub fn from_v6(mut self, addr: Ipv6Addr, prefix_len: u8) -> Self {
        self.src = Some(IpAddr::V6(addr));
        self.src_len = prefix_len;
        self
    }

    /// Set the destination prefix using an IP address and prefix length.
    pub fn to_addr(mut self, addr: IpAddr, prefix_len: u8) -> Self {
        self.dst = Some(addr);
        self.dst_len = prefix_len;
        self
    }

    /// Set the destination prefix from a string address and prefix length.
    ///
    /// As [`from_prefix`](Self::from_prefix): an address that does not
    /// parse fails the build (#926).
    pub fn to_prefix(self, addr: &str, prefix_len: u8) -> Self {
        match addr.parse::<IpAddr>() {
            Ok(ip) => self.to_addr(ip, prefix_len),
            Err(_) => self.invalid_address("destination", addr),
        }
    }

    /// Remember the first address a string setter could not parse.
    fn invalid_address(mut self, which: &str, addr: &str) -> Self {
        self.invalid.get_or_insert_with(|| {
            format!(
                "rule: invalid {which} address `{addr}` (expected an IP address; the prefix \
                 length is the second argument)"
            )
        });
        self
    }

    /// Whether a delete built from this names anything the kernel matches
    /// a rule by.
    fn names_a_rule(&self) -> bool {
        // A prefix of length 0 is every address: it names nothing (#927).
        self.priority.is_some()
            || (self.src.is_some() && self.src_len != 0)
            || (self.dst.is_some() && self.dst_len != 0)
            || self.iif.is_some()
            || self.oif.is_some()
            || self.fwmark.is_some()
            || self.table.is_some()
            || self.action.is_some()
            || self.ipproto.is_some()
            || self.sport.is_some()
            || self.dport.is_some()
            || self.protocol.is_some()
            || self.suppress_prefixlen.is_some()
            || self.suppress_ifgroup.is_some()
            || self.tos.is_some_and(|tos| tos != 0)
            || self.uid_range.is_some()
            || self.l3mdev
    }

    /// Set the IPv4 destination prefix.
    pub fn to_v4(mut self, addr: Ipv4Addr, prefix_len: u8) -> Self {
        self.dst = Some(IpAddr::V4(addr));
        self.dst_len = prefix_len;
        self
    }

    /// Set the IPv6 destination prefix.
    pub fn to_v6(mut self, addr: Ipv6Addr, prefix_len: u8) -> Self {
        self.dst = Some(IpAddr::V6(addr));
        self.dst_len = prefix_len;
        self
    }

    /// Set the input interface name.
    pub fn iif(mut self, name: &str) -> Self {
        self.iif = Some(name.to_string());
        self
    }

    /// Set the output interface name.
    pub fn oif(mut self, name: &str) -> Self {
        self.oif = Some(name.to_string());
        self
    }

    /// Set the fwmark to match.
    pub fn fwmark(mut self, mark: u32) -> Self {
        self.fwmark = Some(mark);
        self
    }

    /// Set the fwmark and mask to match.
    pub fn fwmark_mask(mut self, mark: u32, mask: u32) -> Self {
        self.fwmark = Some(mark);
        self.fwmask = Some(mask);
        self
    }

    /// Set the routing table to lookup.
    pub fn table(mut self, table: u32) -> Self {
        self.table = Some(table);
        self.action = Some(FibRuleAction::ToTbl);
        self
    }

    /// Set the action to blackhole (drop packets silently).
    pub fn blackhole(mut self) -> Self {
        self.action = Some(FibRuleAction::Blackhole);
        self
    }

    /// Set the action to unreachable (return ICMP unreachable).
    pub fn unreachable(mut self) -> Self {
        self.action = Some(FibRuleAction::Unreachable);
        self
    }

    /// Set the action to prohibit (return ICMP prohibited).
    pub fn prohibit(mut self) -> Self {
        self.action = Some(FibRuleAction::Prohibit);
        self
    }

    /// The routing protocol the rule carries (`FRA_PROTOCOL`, `ip rule …
    /// protocol`): who installed it. Part of a rule's identity — the
    /// kernel keeps a rule with another protocol as another rule, and a
    /// delete that names one removes only that one (#516). Unset, the
    /// kernel stores 0 (`unspec`), as `ip rule add` does.
    pub fn protocol(mut self, protocol: u8) -> Self {
        self.protocol = Some(protocol);
        self
    }

    /// Match what the selectors do not (`ip rule add not …`,
    /// `FIB_RULE_INVERT`).
    pub fn invert(mut self) -> Self {
        self.invert = true;
        self
    }

    /// Ignore a table lookup whose route has this prefix length or less
    /// (`suppress_prefixlength`): `0` skips the table's default route, as
    /// `wg-quick` does with `table main suppress_prefixlength 0`.
    pub fn suppress_prefixlen(mut self, len: u32) -> Self {
        self.suppress_prefixlen = Some(len);
        self
    }

    /// Ignore a table lookup whose route leaves through a device of this
    /// group (`suppress_ifgroup`, `FRA_SUPPRESS_IFGROUP`).
    pub fn suppress_ifgroup(mut self, group: u32) -> Self {
        self.suppress_ifgroup = Some(group);
        self
    }

    /// Match the packet's TOS / DS field (`ip rule add tos`, the header's
    /// `tos`). The two ECN bits must be 0; the kernel refuses the rule
    /// otherwise.
    pub fn tos(mut self, tos: u8) -> Self {
        self.tos = Some(tos);
        self
    }

    /// Match the sending socket's owner: a uid from `first` to `last`,
    /// both included (`ip rule add uidrange`, `FRA_UID_RANGE`).
    pub fn uid_range(mut self, first: u32, last: u32) -> Self {
        self.uid_range = Some((first, last));
        self
    }

    /// Match a packet on a device that belongs to an L3 master device (a
    /// VRF), and look that device's table up (`ip rule add l3mdev`,
    /// `FRA_L3MDEV`). The rule names no table of its own: the kernel
    /// refuses one beside it. With a drop action
    /// ([`unreachable`](Self::unreachable), …) it is a selector only.
    pub fn l3mdev(mut self) -> Self {
        self.l3mdev = true;
        self
    }

    /// Continue at the rule with priority `target` (`ip rule add goto`,
    /// `FR_ACT_GOTO` with `FRA_GOTO`). The target must be after this rule;
    /// it need not exist yet.
    pub fn goto(mut self, target: u32) -> Self {
        self.action = Some(FibRuleAction::Goto);
        self.goto = Some(target);
        self
    }

    /// Set the IP protocol to match (6=TCP, 17=UDP, etc.).
    pub fn ipproto(mut self, proto: u8) -> Self {
        self.ipproto = Some(proto);
        self
    }

    /// Match TCP traffic.
    pub fn tcp(self) -> Self {
        self.ipproto(6)
    }

    /// Match UDP traffic.
    pub fn udp(self) -> Self {
        self.ipproto(17)
    }

    /// Set the source port range to match.
    pub fn sport(mut self, start: u16, end: u16) -> Self {
        self.sport = Some((start, end));
        self
    }

    /// Set a single source port to match.
    pub fn sport_eq(self, port: u16) -> Self {
        self.sport(port, port)
    }

    /// Set the destination port range to match.
    pub fn dport(mut self, start: u16, end: u16) -> Self {
        self.dport = Some((start, end));
        self
    }

    /// Set a single destination port to match.
    pub fn dport_eq(self, port: u16) -> Self {
        self.dport(port, port)
    }

    /// Build the netlink message for adding this rule.
    ///
    /// # Errors
    ///
    /// An address given to [`from_prefix`](Self::from_prefix) or
    /// [`to_prefix`](Self::to_prefix) did not parse (#926).
    pub fn build(&self) -> Result<MessageBuilder> {
        self.build_internal(NlMsgType::RTM_NEWRULE, NLM_F_CREATE | NLM_F_EXCL)
    }

    /// [`build`](Self::build) without `NLM_F_EXCL`, which the kernel checks
    /// leniently: a rule that leaves a selector out (a TOS, realms) "exists"
    /// when one with it does (#793).
    pub(crate) fn build_alongside(&self) -> Result<MessageBuilder> {
        self.build_internal(NlMsgType::RTM_NEWRULE, NLM_F_CREATE)
    }

    /// Build the netlink message for deleting this rule.
    ///
    /// # Errors
    ///
    /// - An address given to [`from_prefix`](Self::from_prefix) or
    ///   [`to_prefix`](Self::to_prefix) did not parse.
    /// - The builder names nothing: no priority, selector, table or action.
    ///   The kernel reads each field a delete leaves out as "any", so that
    ///   request removed the first rule of the family, `0: from all lookup
    ///   local` (#926). `ip rule del` refuses it too.
    pub fn build_delete(&self) -> Result<MessageBuilder> {
        if self.invalid.is_none() && !self.names_a_rule() {
            return Err(Error::invalid_message(
                "rule: a delete that names no priority, selector, table or action would \
                 remove the first rule there is (`0: from all lookup local`)",
            ));
        }
        self.build_internal(NlMsgType::RTM_DELRULE, 0)
    }

    fn build_internal(&self, msg_type: u16, create_flags: u16) -> Result<MessageBuilder> {
        if let Some(invalid) = &self.invalid {
            return Err(Error::invalid_message(invalid.clone()));
        }
        let flags = NLM_F_REQUEST | NLM_F_ACK | create_flags;

        let mut builder = MessageBuilder::new(msg_type, flags);

        // Build header
        let mut hdr = FibRuleHdr::new().with_family(self.family);
        hdr.src_len = self.src_len;
        hdr.dst_len = self.dst_len;
        // An add looks the main table up unless told otherwise, as `ip rule
        // add` does; a drop rule has no table. A delete sends only what was
        // set: the kernel's `rule_find` matches the action and table when
        // they are non-zero, so `lookup main` found nothing else (#667).
        let (action, table) = if create_flags & NLM_F_CREATE != 0 {
            let action = self.action.unwrap_or(FibRuleAction::ToTbl);
            let table = match action {
                // The table is the L3 master device's: the kernel refuses
                // one beside `FRA_L3MDEV`.
                FibRuleAction::ToTbl if self.l3mdev => self.table.unwrap_or(0),
                FibRuleAction::ToTbl => self.table.unwrap_or(254),
                _ => self.table.unwrap_or(0),
            };
            (action as u8, table)
        } else {
            (self.action.map_or(0, |a| a as u8), self.table.unwrap_or(0))
        };
        hdr.action = action;
        hdr.tos = self.tos.unwrap_or(0);
        if self.invert {
            hdr.flags |= FIB_RULE_INVERT;
        }
        hdr.table = if table <= 255 {
            table as u8
        } else {
            0
        };

        builder.append(&hdr);

        // Add priority
        if let Some(prio) = self.priority {
            builder.append_attr_u32(FraAttr::Priority as u16, prio);
        }

        // Add source. Not for a prefix of length 0: the kernel reads the
        // attribute only when the header has a length, and a rule from
        // `0.0.0.0/0` is a rule from anywhere (#927).
        if let Some(addr) = self.src.filter(|_| self.src_len != 0) {
            match addr {
                IpAddr::V4(v4) => {
                    builder.append_attr(FraAttr::Src as u16, &v4.octets());
                }
                IpAddr::V6(v6) => {
                    builder.append_attr(FraAttr::Src as u16, &v6.octets());
                }
            }
        }

        // Add destination
        if let Some(addr) = self.dst.filter(|_| self.dst_len != 0) {
            match addr {
                IpAddr::V4(v4) => {
                    builder.append_attr(FraAttr::Dst as u16, &v4.octets());
                }
                IpAddr::V6(v6) => {
                    builder.append_attr(FraAttr::Dst as u16, &v6.octets());
                }
            }
        }

        // Add input interface
        if let Some(ref iif) = self.iif {
            builder.append_attr_str(FraAttr::Iifname as u16, iif);
        }

        // Add output interface
        if let Some(ref oif) = self.oif {
            builder.append_attr_str(FraAttr::Oifname as u16, oif);
        }

        // Add fwmark
        if let Some(mark) = self.fwmark {
            builder.append_attr_u32(FraAttr::Fwmark as u16, mark);
            if let Some(mask) = self.fwmask {
                builder.append_attr_u32(FraAttr::Fwmask as u16, mask);
            }
        }

        // Add table if > 255
        if table > 255 {
            builder.append_attr_u32(FraAttr::Table as u16, table);
        }

        if let Some(protocol) = self.protocol {
            builder.append_attr(FraAttr::Protocol as u16, &[protocol]);
        }

        if let Some(len) = self.suppress_prefixlen {
            builder.append_attr_u32(FraAttr::SuppressPrefixlen as u16, len);
        }

        if let Some(group) = self.suppress_ifgroup {
            builder.append_attr_u32(FraAttr::SuppressIfgroup as u16, group);
        }

        if let Some(target) = self.goto {
            builder.append_attr_u32(FraAttr::Goto as u16, target);
        }

        if self.l3mdev {
            builder.append_attr(FraAttr::L3Mdev as u16, &[1]);
        }

        // `struct fib_rule_uid_range`: two native u32s.
        if let Some((first, last)) = self.uid_range {
            let mut range = [0u8; 8];
            range[..4].copy_from_slice(&first.to_ne_bytes());
            range[4..].copy_from_slice(&last.to_ne_bytes());
            builder.append_attr(FraAttr::UidRange as u16, &range);
        }

        // Add IP protocol
        if let Some(proto) = self.ipproto {
            builder.append_attr(FraAttr::IpProto as u16, &[proto]);
        }

        // Add sport
        if let Some((start, end)) = self.sport {
            // `struct fib_rule_port_range`'s __u16 fields are kernel-native —
            // the kernel compares them against `ntohs(fl4->fl4_sport)`. This
            // was hand-packed little-endian, which is right on x86 by accident
            // and wrong on any big-endian host (#278).
            let mut range_bytes = [0u8; 4];
            range_bytes[..2].copy_from_slice(&start.to_ne_bytes());
            range_bytes[2..].copy_from_slice(&end.to_ne_bytes());
            builder.append_attr(FraAttr::Sport as u16, &range_bytes);
        }

        // Add dport
        if let Some((start, end)) = self.dport {
            // `struct fib_rule_port_range`'s __u16 fields are kernel-native —
            // the kernel compares them against `ntohs(fl4->fl4_sport)`. This
            // was hand-packed little-endian, which is right on x86 by accident
            // and wrong on any big-endian host (#278).
            let mut range_bytes = [0u8; 4];
            range_bytes[..2].copy_from_slice(&start.to_ne_bytes());
            range_bytes[2..].copy_from_slice(&end.to_ne_bytes());
            builder.append_attr(FraAttr::Dport as u16, &range_bytes);
        }

        Ok(builder)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `(action, table)` from the `fib_rule_hdr` after the 16-byte
    /// `nlmsghdr`: family, dst_len, src_len, tos, table, res1, res2, action.
    fn action_and_table(b: MessageBuilder) -> (u8, u8) {
        let bytes = b.finish();
        (bytes[16 + 7], bytes[16 + 4])
    }

    /// An add looks the main table up by default and a drop rule has no
    /// table; a delete sends only what was set, so it matches any rule at
    /// the priority (#667).
    #[test]
    fn action_and_table_are_sent_as_ip_rule_sends_them() {
        let add = |r: RuleBuilder| action_and_table(r.build().unwrap());
        let del = |r: RuleBuilder| action_and_table(r.build_delete().unwrap());
        assert_eq!(add(RuleBuilder::v4().priority(1)), (FibRuleAction::ToTbl as u8, 254));
        assert_eq!(add(RuleBuilder::v4().table(100)), (FibRuleAction::ToTbl as u8, 100));
        assert_eq!(add(RuleBuilder::v4().prohibit()), (FibRuleAction::Prohibit as u8, 0));
        assert_eq!(del(RuleBuilder::v4().priority(1)), (0, 0));
        assert_eq!(del(RuleBuilder::v4().table(100)), (FibRuleAction::ToTbl as u8, 100));
        assert_eq!(del(RuleBuilder::v4().blackhole()), (FibRuleAction::Blackhole as u8, 0));
    }

    /// #926: an address that does not parse fails the build. It used to be
    /// dropped, which left a rule with no selector.
    #[test]
    fn an_address_that_does_not_parse_fails_the_build() {
        for bad in ["10.0.0.0/8", "10.0.0.o", "", " 10.0.0.0"] {
            let from = RuleBuilder::v4().priority(100).from_prefix(bad, 8).table(100);
            let to = RuleBuilder::v4().priority(100).to_prefix(bad, 8).table(100);
            for (which, rule) in [("source", from), ("destination", to)] {
                for built in [rule.build(), rule.build_alongside(), rule.build_delete()] {
                    let message = built.expect_err("refused").to_string();
                    assert!(
                        message.contains(&format!("rule: invalid {which} address `{bad}`")),
                        "{message}"
                    );
                }
            }
        }
        // The first one is the one reported, and a good address still builds.
        let both = RuleBuilder::v4().from_prefix("a", 8).to_prefix("b", 8).build();
        assert!(both.expect_err("refused").to_string().contains("source address `a`"));
        assert!(RuleBuilder::v6().from_prefix("fd00::", 8).to_prefix("::1", 128).build().is_ok());
    }

    /// #927: a prefix of length 0 sends no address, as `ip rule` sends none
    /// for `from all` or `from 0.0.0.0/0`; one with a length sends it.
    #[test]
    fn a_zero_length_prefix_sends_no_address() {
        use crate::netlink::test_support::parse_attrs;
        // The attributes follow the nlmsghdr (16) and the fib_rule_hdr (12).
        let builder_attrs = |b: &MessageBuilder| parse_attrs(&b.as_bytes()[28..]);
        let (src, dst) = (FraAttr::Src as u16, FraAttr::Dst as u16);
        let any = RuleBuilder::v6()
            .priority(100)
            .from_v6(Ipv6Addr::UNSPECIFIED, 0)
            .to_v6(Ipv6Addr::UNSPECIFIED, 0)
            .table(100);
        let attrs = builder_attrs(&any.build().unwrap());
        assert!(!attrs.contains_key(&src) && !attrs.contains_key(&dst), "{attrs:?}");
        // The family the prefix gave the builder is still the header's.
        assert_eq!(any.build().unwrap().finish()[16], AF_INET6);

        let some = RuleBuilder::v4().priority(100).from_v4(Ipv4Addr::new(10, 0, 0, 0), 8).table(100);
        let attrs = builder_attrs(&some.build().unwrap());
        assert!(attrs.contains_key(&src) && !attrs.contains_key(&dst), "{attrs:?}");
    }

    /// #926: a delete that names nothing is refused; one that names anything
    /// the kernel matches by is not.
    #[test]
    fn a_delete_names_something() {
        let message = RuleBuilder::v4().build_delete().expect_err("refused").to_string();
        assert!(message.contains("rule: a delete that names no priority"), "{message}");
        assert!(RuleBuilder::v6().invert().build_delete().is_err(), "`not` alone names nothing");
        // #927: a prefix of length 0 is every address.
        let any = RuleBuilder::v4().from_v4(Ipv4Addr::UNSPECIFIED, 0).to_v4(Ipv4Addr::UNSPECIFIED, 0);
        assert!(any.build_delete().is_err(), "`from 0.0.0.0/0 to 0.0.0.0/0` names nothing");
        let v4 = Ipv4Addr::new(10, 0, 0, 0);
        for named in [
            RuleBuilder::v4().priority(0),
            RuleBuilder::v4().from_v4(v4, 8),
            RuleBuilder::v4().to_v4(v4, 8),
            RuleBuilder::v4().iif("eth0"),
            RuleBuilder::v4().oif("eth0"),
            RuleBuilder::v4().fwmark(1),
            RuleBuilder::v4().table(100),
            RuleBuilder::v4().blackhole(),
            RuleBuilder::v4().tcp(),
            RuleBuilder::v4().sport_eq(53),
            RuleBuilder::v4().dport_eq(53),
            RuleBuilder::v4().protocol(4),
            RuleBuilder::v4().suppress_prefixlen(0),
        ] {
            assert!(named.build_delete().is_ok(), "{named:?}");
        }
    }
}
