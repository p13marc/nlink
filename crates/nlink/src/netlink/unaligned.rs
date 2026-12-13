//! Every parser reads the same bytes the same way at any address (#1049).
//!
//! A `Vec<u8>` is promised an alignment of 1, and the bytes nlink parses
//! need not come from its own receive buffer: a `replay` fixture, a capture
//! read from a file, a slice at an odd offset of a larger buffer. Each test
//! here parses one input twice, at an 8-byte boundary and one byte past
//! one, and checks the two read alike. Until #1049 the parsers borrowed
//! their headers with zerocopy's `ref_from_prefix`, which needs the slice
//! aligned to the struct: an attribute walk at an odd address read nothing,
//! and a header read failed as truncated.

use std::fmt::Debug;

use zerocopy::IntoBytes;

use super::{
    AttrIter, FromNetlink, MessageBuilder, MessageIter, NLMSG_HDRLEN,
    fixtures,
    genl::GenlMsgHdr,
    messages::{AddressMessage, LinkMessage, RouteMessage, RuleMessage, TcMessage},
    types::rule::FibRuleHdr,
    xfrm::{XfrmMark, XfrmUsersaInfo},
};

/// A copy of some bytes `offset` bytes past an 8-byte boundary.
///
/// The `Vec<u64>` puts the boundary there whatever the allocator does, so
/// an offset of 1 is one past a 4-byte boundary as well.
struct At {
    buf: Vec<u64>,
    offset: usize,
    len: usize,
}

impl At {
    fn new(bytes: &[u8], offset: usize) -> Self {
        let mut buf = vec![0u64; (offset + bytes.len()).div_ceil(8)];
        buf.as_mut_bytes()[offset..offset + bytes.len()].copy_from_slice(bytes);
        Self {
            buf,
            offset,
            len: bytes.len(),
        }
    }

    fn bytes(&self) -> &[u8] {
        &self.buf.as_bytes()[self.offset..self.offset + self.len]
    }
}

/// Parses `bytes` aligned and at an odd address, checks both read the
/// same, and returns what the aligned copy read.
fn reads_alike<T: Debug>(bytes: &[u8], parse: impl Fn(&[u8]) -> T) -> T {
    let aligned = At::new(bytes, 0);
    let odd = At::new(bytes, 1);
    assert_eq!(aligned.bytes().as_ptr() as usize % 8, 0);
    assert_eq!(odd.bytes().as_ptr() as usize % 4, 1);

    let expected = parse(aligned.bytes());
    let got = parse(odd.bytes());
    assert_eq!(
        format!("{got:?}"),
        format!("{expected:?}"),
        "the same bytes read differently at an odd address"
    );
    expected
}

/// The payload of a message `MessageBuilder` made, after its `nlmsghdr`.
fn payload(builder: MessageBuilder) -> Vec<u8> {
    builder.finish()[NLMSG_HDRLEN..].to_vec()
}

#[test]
fn an_attribute_walk() {
    let mut b = MessageBuilder::new(0, 0);
    b.append_attr_u32(1, 7);
    b.append_attr_str(2, "eth0");
    let nest = b.nest_start(3);
    b.append_attr_u16(1, 9);
    b.nest_end(nest);
    let attrs = payload(b);

    let read = reads_alike(&attrs, |data| {
        AttrIter::new(data)
            .map(|(kind, payload)| (kind, payload.to_vec()))
            .collect::<Vec<_>>()
    });
    assert_eq!(read.len(), 3);
}

#[test]
fn a_message_walk() {
    let mut frames = Vec::new();
    for seq in [1, 2] {
        let mut b = MessageBuilder::new(16, 0);
        b.set_seq(seq);
        b.append_attr_u32(1, seq);
        frames.extend(b.finish());
    }

    let read = reads_alike(&frames, |data| {
        MessageIter::new(data)
            .map(|msg| msg.map(|(header, payload)| (header.nlmsg_seq, payload.to_vec())))
            .collect::<Vec<_>>()
    });
    assert_eq!(read.len(), 2);
    assert!(read.iter().all(|msg| msg.is_ok()), "{read:?}");
}

#[test]
fn a_link_message() {
    let read = reads_alike(&fixtures::link_loopback(), |data| {
        LinkMessage::from_bytes(data).map_err(|e| e.to_string())
    });
    assert_eq!(read.unwrap().name(), Some("lo"));
}

#[test]
fn an_address_message() {
    // The fixture, with an `IFA_CACHEINFO` (6): a struct of its own,
    // preferred, valid, created and updated.
    let mut msg = fixtures::addr_loopback_v4();
    msg.extend(20u16.to_ne_bytes());
    msg.extend(6u16.to_ne_bytes());
    for value in [10u32, 20, 30, 40] {
        msg.extend(value.to_ne_bytes());
    }

    let read = reads_alike(&msg, |data| {
        AddressMessage::from_bytes(data).map_err(|e| e.to_string())
    });
    let read = read.unwrap();
    assert!(read.address().is_some());
    assert!(read.cache_info().is_some());
}

#[test]
fn a_route_message() {
    let read = reads_alike(&fixtures::route_default_v4(), |data| {
        RouteMessage::from_bytes(data).map_err(|e| e.to_string())
    });
    assert!(read.unwrap().gateway().is_some());
}

#[test]
fn a_rule_message() {
    let mut b = MessageBuilder::new(0, 0);
    b.append(&FibRuleHdr::new());
    // FRA_TABLE
    b.append_attr_u32(15, 1000);

    let read = reads_alike(&payload(b), |data| {
        RuleMessage::from_bytes(data).map_err(|e| e.to_string())
    });
    assert_eq!(read.unwrap().table_id(), 1000);
}

#[test]
fn a_tc_message() {
    let read = reads_alike(&fixtures::tc_qdisc_fq_codel(), |data| {
        TcMessage::from_bytes(data).map_err(|e| e.to_string())
    });
    assert_eq!(read.unwrap().kind(), Some("fq_codel"));
}

#[test]
fn an_xfrm_sa() {
    let mut info = XfrmUsersaInfo {
        family: libc::AF_INET as u16,
        reqid: 7,
        ..Default::default()
    };
    info.id.spi = 0x1234u32.to_be();
    info.id.proto = libc::IPPROTO_ESP as u8;
    let mut b = MessageBuilder::new(0, 0);
    b.append(&info);
    // XFRMA_MARK: a struct of its own, aligned to 4.
    b.append_attr(21, XfrmMark { v: 5, m: 0xff }.as_bytes());

    let read = reads_alike(&payload(b), super::xfrm::parse_sa_payload);
    let read = read.unwrap();
    assert_eq!(read.reqid, 7);
    assert!(read.mark.is_some());
}

#[test]
fn an_audit_status() {
    let status = super::audit::AuditStatus {
        enabled: 1,
        pid: 42,
        backlog_limit: 64,
        ..Default::default()
    };
    // AUDIT_GET
    let mut b = MessageBuilder::new(1000, 0);
    b.append(&status);
    let msg = b.finish();

    let read = reads_alike(&msg, |data| {
        super::audit::parse_status_response(data).map_err(|e| e.to_string())
    });
    assert_eq!(read.unwrap().pid, 42);
}

#[test]
fn a_genl_header() {
    let header = GenlMsgHdr::new(3, 1);
    let read = reads_alike(header.as_bytes(), |data| {
        GenlMsgHdr::from_bytes(data).map(|h| (h.cmd, h.version))
    });
    assert_eq!(read, Some((3, 1)));
}
