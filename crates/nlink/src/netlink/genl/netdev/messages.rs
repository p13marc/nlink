//! `netdev` requests and replies, `#[derive(GenlMessage)]`.

use crate::macros::{GenlMessage, NetlinkAttrs};

use super::types::{
    NetdevCmd, NetdevDevAttr, NetdevNapiAttr, NetdevPagePoolAttr, NetdevPagePoolStatsAttr,
    NetdevQstatsAttr, NetdevQueueAttr, NetdevQueueType, XdpFeatures,
};

/// `NETDEV_CMD_DEV_GET` for one device, or (with no ifindex) a dump of
/// every device.
#[derive(GenlMessage, Debug, Default, Clone)]
#[genl_message(cmd = NetdevCmd::DevGet)]
pub struct NetdevDevGetRequest {
    /// The device; `None` for a dump.
    #[genl_attr(NetdevDevAttr::Ifindex)]
    pub ifindex: Option<u32>,
}

/// A device's XDP and AF_XDP features.
#[derive(GenlMessage, Debug, Default, Clone)]
#[genl_message(cmd = NetdevCmd::DevGet)]
#[non_exhaustive]
pub struct NetdevDevReply {
    /// The device.
    #[genl_attr(NetdevDevAttr::Ifindex)]
    pub ifindex: Option<u32>,
    /// `NETDEV_XDP_ACT_*` bits; see [`xdp_features`](Self::xdp_features).
    #[genl_attr(NetdevDevAttr::XdpFeatures)]
    pub xdp_features_bits: Option<u64>,
    /// The most fragments an AF_XDP zero-copy frame may span.
    #[genl_attr(NetdevDevAttr::XdpZcMaxSegs)]
    pub xdp_zc_max_segs: Option<u32>,
    /// `NETDEV_XDP_RX_METADATA_*` bits: what an XDP program can read.
    #[genl_attr(NetdevDevAttr::XdpRxMetadataFeatures)]
    pub xdp_rx_metadata_features: Option<u64>,
    /// `NETDEV_XSK_FLAGS_*` bits: AF_XDP TX metadata support.
    #[genl_attr(NetdevDevAttr::XskFeatures)]
    pub xsk_features: Option<u64>,
}

impl NetdevDevReply {
    /// The XDP features, typed.
    pub fn xdp_features(&self) -> XdpFeatures {
        XdpFeatures(self.xdp_features_bits.unwrap_or(0))
    }
}

/// `NETDEV_CMD_QUEUE_GET`: one queue, or with only an ifindex a dump of
/// the device's queues.
#[derive(GenlMessage, Debug, Default, Clone)]
#[genl_message(cmd = NetdevCmd::QueueGet)]
pub struct NetdevQueueGetRequest {
    /// The device.
    #[genl_attr(NetdevQueueAttr::Ifindex)]
    pub ifindex: Option<u32>,
    /// The queue's index within its type.
    #[genl_attr(NetdevQueueAttr::Id)]
    pub id: Option<u32>,
    /// RX or TX.
    #[genl_attr(NetdevQueueAttr::Type, repr = "u32")]
    pub queue_type: Option<NetdevQueueType>,
}

/// A device queue.
#[derive(GenlMessage, Debug, Default, Clone)]
#[genl_message(cmd = NetdevCmd::QueueGet)]
#[non_exhaustive]
pub struct NetdevQueueReply {
    /// Its index within its type.
    #[genl_attr(NetdevQueueAttr::Id)]
    pub id: Option<u32>,
    /// The device.
    #[genl_attr(NetdevQueueAttr::Ifindex)]
    pub ifindex: Option<u32>,
    /// RX or TX.
    #[genl_attr(NetdevQueueAttr::Type, repr = "u32")]
    pub queue_type: Option<NetdevQueueType>,
    /// The NAPI instance serving it, if any.
    #[genl_attr(NetdevQueueAttr::NapiId)]
    pub napi_id: Option<u32>,
    /// The dmabuf bound to it for devmem TCP, if any.
    #[genl_attr(NetdevQueueAttr::Dmabuf)]
    pub dmabuf: Option<u32>,
}

/// `NETDEV_CMD_NAPI_GET`: one NAPI instance by id, or with only an
/// ifindex a dump of the device's.
#[derive(GenlMessage, Debug, Default, Clone)]
#[genl_message(cmd = NetdevCmd::NapiGet)]
pub struct NetdevNapiGetRequest {
    /// The device, for a dump.
    #[genl_attr(NetdevNapiAttr::Ifindex)]
    pub ifindex: Option<u32>,
    /// The NAPI instance.
    #[genl_attr(NetdevNapiAttr::Id)]
    pub id: Option<u32>,
}

/// A NAPI instance.
#[derive(GenlMessage, Debug, Default, Clone)]
#[genl_message(cmd = NetdevCmd::NapiGet)]
#[non_exhaustive]
pub struct NetdevNapiReply {
    /// The device.
    #[genl_attr(NetdevNapiAttr::Ifindex)]
    pub ifindex: Option<u32>,
    /// Its id, which `SO_INCOMING_NAPI_ID` reports on a socket.
    #[genl_attr(NetdevNapiAttr::Id)]
    pub id: Option<u32>,
    /// The interrupt it is scheduled from, if any.
    #[genl_attr(NetdevNapiAttr::Irq)]
    pub irq: Option<u32>,
    /// The pid of its kthread, when it runs threaded.
    #[genl_attr(NetdevNapiAttr::Pid)]
    pub pid: Option<u32>,
    /// Empty polls before hard interrupts are re-enabled (Linux 6.13).
    #[genl_attr(NetdevNapiAttr::DeferHardIrqs)]
    pub defer_hard_irqs: Option<u32>,
    /// The GRO flush timeout, in nanoseconds (Linux 6.13).
    #[genl_attr(NetdevNapiAttr::GroFlushTimeout)]
    pub gro_flush_timeout: Option<u64>,
    /// How long interrupts stay suspended while busy polling finds
    /// events, in nanoseconds (Linux 6.13).
    #[genl_attr(NetdevNapiAttr::IrqSuspendTimeout)]
    pub irq_suspend_timeout: Option<u64>,
}

/// `NETDEV_CMD_NAPI_SET` (Linux 6.13, #1012): tune the NAPI instance `id`.
/// What is `None` is left as it is. An older kernel has no such command,
/// and the request is `is_not_supported()`.
#[derive(GenlMessage, Debug, Default, Clone)]
#[genl_message(cmd = NetdevCmd::NapiSet)]
pub struct NetdevNapiSetRequest {
    /// The NAPI instance.
    #[genl_attr(NetdevNapiAttr::Id)]
    pub id: Option<u32>,
    /// Empty polls before hard interrupts are re-enabled.
    #[genl_attr(NetdevNapiAttr::DeferHardIrqs)]
    pub defer_hard_irqs: Option<u32>,
    /// The GRO flush timeout, in nanoseconds.
    #[genl_attr(NetdevNapiAttr::GroFlushTimeout)]
    pub gro_flush_timeout: Option<u64>,
    /// The IRQ suspend timeout, in nanoseconds.
    #[genl_attr(NetdevNapiAttr::IrqSuspendTimeout)]
    pub irq_suspend_timeout: Option<u64>,
}

/// `NETDEV_CMD_PAGE_POOL_GET`: one page pool by id, or a dump of every
/// pool in the namespace. The dump does not filter by device: the kernel
/// answers for every pool.
#[derive(GenlMessage, Debug, Default, Clone)]
#[genl_message(cmd = NetdevCmd::PagePoolGet)]
pub struct NetdevPagePoolGetRequest {
    /// The pool.
    #[genl_attr(NetdevPagePoolAttr::Id)]
    pub id: Option<u64>,
}

/// A page pool (#1012): the pages a driver's receive path allocates from
/// and recycles to.
#[derive(GenlMessage, Debug, Default, Clone)]
#[genl_message(cmd = NetdevCmd::PagePoolGet)]
#[non_exhaustive]
pub struct NetdevPagePoolReply {
    /// Its id.
    #[genl_attr(NetdevPagePoolAttr::Id)]
    pub id: Option<u64>,
    /// The device it belongs to. Absent once the device is gone, or for a
    /// pool of a device in another namespace.
    #[genl_attr(NetdevPagePoolAttr::Ifindex)]
    pub ifindex: Option<u32>,
    /// The NAPI instance that uses it.
    #[genl_attr(NetdevPagePoolAttr::NapiId)]
    pub napi_id: Option<u64>,
    /// Pages allocated and not yet returned.
    #[genl_attr(NetdevPagePoolAttr::Inflight)]
    pub inflight: Option<u64>,
    /// Bytes those pages hold.
    #[genl_attr(NetdevPagePoolAttr::InflightMem)]
    pub inflight_mem: Option<u64>,
    /// When the driver let go of it (seconds of `CLOCK_BOOTTIME`): set
    /// for a pool that waits for its in-flight pages to come back.
    #[genl_attr(NetdevPagePoolAttr::DetachTime)]
    pub detach_time: Option<u64>,
    /// The dmabuf it is bound to.
    #[genl_attr(NetdevPagePoolAttr::Dmabuf)]
    pub dmabuf: Option<u32>,
}

/// `NETDEV_A_PAGE_POOL_STATS_INFO`: which pool a statistics request or
/// reply is about.
#[derive(NetlinkAttrs, Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct NetdevPagePoolInfo {
    /// The pool's id.
    #[genl_attr(NetdevPagePoolAttr::Id)]
    pub id: Option<u64>,
    /// Its device.
    #[genl_attr(NetdevPagePoolAttr::Ifindex)]
    pub ifindex: Option<u32>,
}

/// `NETDEV_CMD_PAGE_POOL_STATS_GET`: one pool's statistics, or a dump of
/// every pool's. A kernel built without `CONFIG_PAGE_POOL_STATS` answers
/// `is_not_supported()`.
#[derive(GenlMessage, Debug, Default, Clone)]
#[genl_message(cmd = NetdevCmd::PagePoolStatsGet)]
pub struct NetdevPagePoolStatsGetRequest {
    /// The pool, by id.
    #[genl_attr(NetdevPagePoolStatsAttr::Info, nested)]
    pub info: Option<NetdevPagePoolInfo>,
}

/// A page pool's allocation and recycling counters (#1012).
#[derive(GenlMessage, Debug, Default, Clone)]
#[genl_message(cmd = NetdevCmd::PagePoolStatsGet)]
#[non_exhaustive]
pub struct NetdevPagePoolStatsReply {
    /// The pool.
    #[genl_attr(NetdevPagePoolStatsAttr::Info, nested)]
    pub info: Option<NetdevPagePoolInfo>,
    /// Allocations served from the pool's cache.
    #[genl_attr(NetdevPagePoolStatsAttr::AllocFast)]
    pub alloc_fast: Option<u64>,
    /// Allocations that went to the page allocator.
    #[genl_attr(NetdevPagePoolStatsAttr::AllocSlow)]
    pub alloc_slow: Option<u64>,
    /// Of those, of a higher order.
    #[genl_attr(NetdevPagePoolStatsAttr::AllocSlowHighOrder)]
    pub alloc_slow_high_order: Option<u64>,
    /// Allocations that found the ring empty.
    #[genl_attr(NetdevPagePoolStatsAttr::AllocEmpty)]
    pub alloc_empty: Option<u64>,
    /// Cache refills from the ring.
    #[genl_attr(NetdevPagePoolStatsAttr::AllocRefill)]
    pub alloc_refill: Option<u64>,
    /// Pages refused for the cache for being on the wrong NUMA node.
    #[genl_attr(NetdevPagePoolStatsAttr::AllocWaive)]
    pub alloc_waive: Option<u64>,
    /// Pages recycled into the cache.
    #[genl_attr(NetdevPagePoolStatsAttr::RecycleCached)]
    pub recycle_cached: Option<u64>,
    /// Recycles that found the cache full.
    #[genl_attr(NetdevPagePoolStatsAttr::RecycleCacheFull)]
    pub recycle_cache_full: Option<u64>,
    /// Pages recycled into the ring.
    #[genl_attr(NetdevPagePoolStatsAttr::RecycleRing)]
    pub recycle_ring: Option<u64>,
    /// Recycles that found the ring full.
    #[genl_attr(NetdevPagePoolStatsAttr::RecycleRingFull)]
    pub recycle_ring_full: Option<u64>,
    /// Pages released because something else still held them.
    #[genl_attr(NetdevPagePoolStatsAttr::RecycleReleasedRefcnt)]
    pub recycle_released_refcnt: Option<u64>,
}

/// `NETDEV_CMD_QSTATS_GET`: a dump of statistics, per device or per queue.
#[derive(GenlMessage, Debug, Default, Clone)]
#[genl_message(cmd = NetdevCmd::QstatsGet)]
pub struct NetdevQstatsGetRequest {
    /// One device; `None` for every device.
    #[genl_attr(NetdevQstatsAttr::Ifindex)]
    pub ifindex: Option<u32>,
    /// [`QSTATS_SCOPE_QUEUE`](super::QSTATS_SCOPE_QUEUE) for one reply per
    /// queue; `None` for one per device.
    #[genl_attr(NetdevQstatsAttr::Scope)]
    pub scope: Option<u32>,
}

/// Statistics of a device, or of one of its queues. A driver reports what
/// it counts; what it does not is `None`.
#[derive(GenlMessage, Debug, Default, Clone)]
#[genl_message(cmd = NetdevCmd::QstatsGet)]
#[non_exhaustive]
pub struct NetdevQstatsReply {
    /// The device.
    #[genl_attr(NetdevQstatsAttr::Ifindex)]
    pub ifindex: Option<u32>,
    /// The queue's type, per queue.
    #[genl_attr(NetdevQstatsAttr::QueueType, repr = "u32")]
    pub queue_type: Option<NetdevQueueType>,
    /// The queue's index, per queue.
    #[genl_attr(NetdevQstatsAttr::QueueId)]
    pub queue_id: Option<u32>,
    /// Packets received.
    #[genl_attr(NetdevQstatsAttr::RxPackets)]
    pub rx_packets: Option<u64>,
    /// Bytes received.
    #[genl_attr(NetdevQstatsAttr::RxBytes)]
    pub rx_bytes: Option<u64>,
    /// Packets sent.
    #[genl_attr(NetdevQstatsAttr::TxPackets)]
    pub tx_packets: Option<u64>,
    /// Bytes sent.
    #[genl_attr(NetdevQstatsAttr::TxBytes)]
    pub tx_bytes: Option<u64>,
    /// Receive buffer allocations that failed.
    #[genl_attr(NetdevQstatsAttr::RxAllocFail)]
    pub rx_alloc_fail: Option<u64>,
    /// Packets the device dropped on receive.
    #[genl_attr(NetdevQstatsAttr::RxHwDrops)]
    pub rx_hw_drops: Option<u64>,
    /// Of those, for lack of buffers.
    #[genl_attr(NetdevQstatsAttr::RxHwDropOverruns)]
    pub rx_hw_drop_overruns: Option<u64>,
    /// Packets received with `CHECKSUM_COMPLETE`.
    #[genl_attr(NetdevQstatsAttr::RxCsumComplete)]
    pub rx_csum_complete: Option<u64>,
    /// Packets received with `CHECKSUM_UNNECESSARY`.
    #[genl_attr(NetdevQstatsAttr::RxCsumUnnecessary)]
    pub rx_csum_unnecessary: Option<u64>,
    /// Packets received with no checksum help.
    #[genl_attr(NetdevQstatsAttr::RxCsumNone)]
    pub rx_csum_none: Option<u64>,
    /// Packets received with a bad checksum.
    #[genl_attr(NetdevQstatsAttr::RxCsumBad)]
    pub rx_csum_bad: Option<u64>,
    /// Packets the device dropped on send.
    #[genl_attr(NetdevQstatsAttr::TxHwDrops)]
    pub tx_hw_drops: Option<u64>,
    /// Times the queue was stopped.
    #[genl_attr(NetdevQstatsAttr::TxStop)]
    pub tx_stop: Option<u64>,
    /// Times the queue was woken.
    #[genl_attr(NetdevQstatsAttr::TxWake)]
    pub tx_wake: Option<u64>,
}

/// What this host's kernel (6.12, no `CONFIG_PAGE_POOL_STATS`, no listed
/// page pool) cannot answer, checked on bytes written by hand from
/// `third_party/ynl-specs/netdev.yaml` (#1012): attribute ids are the
/// spec's numbers, not the enums under test, and a `uint` is 4 bytes when
/// it fits, 8 when it does not.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlink::builder::MessageBuilder;

    /// One attribute as the kernel writes it: length, type, payload, and
    /// padding to four bytes.
    fn nla(kind: u16, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&((4 + payload.len()) as u16).to_ne_bytes());
        out.extend_from_slice(&kind.to_ne_bytes());
        out.extend_from_slice(payload);
        out.resize(out.len().next_multiple_of(4), 0);
        out
    }

    const NLA_F_NESTED: u16 = 1 << 15;

    #[test]
    fn a_page_pool_reads_as_the_spec_lays_it_out() {
        // page-pool: id 1 (uint), ifindex 2 (u32), napi-id 3 (uint),
        // inflight 4 (uint), inflight-mem 5 (uint), detach-time 6 (uint),
        // dmabuf 7 (u32).
        let body = [
            nla(1, &7u32.to_ne_bytes()),
            nla(2, &3u32.to_ne_bytes()),
            nla(3, &8241u32.to_ne_bytes()),
            nla(4, &(5u64 << 32).to_ne_bytes()),
            nla(5, &4096u32.to_ne_bytes()),
            nla(6, &100u32.to_ne_bytes()),
            nla(7, &9u32.to_ne_bytes()),
        ]
        .concat();
        let pool = NetdevPagePoolReply::from_bytes(&body).unwrap();
        assert_eq!((pool.id, pool.ifindex, pool.napi_id), (Some(7), Some(3), Some(8241)));
        assert_eq!((pool.inflight, pool.inflight_mem), (Some(5 << 32), Some(4096)));
        assert_eq!((pool.detach_time, pool.dmabuf), (Some(100), Some(9)));
    }

    #[test]
    fn page_pool_statistics_read_their_pool_from_the_info_nest() {
        // page-pool-stats: info 1 (nest of page-pool id 1 and ifindex 2),
        // then alloc-fast 8 … recycle-released-refcnt 18 (uint).
        let info = [nla(1, &7u32.to_ne_bytes()), nla(2, &3u32.to_ne_bytes())].concat();
        let mut body = nla(1 | NLA_F_NESTED, &info);
        for (kind, value) in (8u16..=18).zip(1u64..) {
            body.extend(nla(kind, &(value * 1000).to_ne_bytes()));
        }
        let stats = NetdevPagePoolStatsReply::from_bytes(&body).unwrap();
        let pool = stats.info.unwrap();
        assert_eq!((pool.id, pool.ifindex), (Some(7), Some(3)));
        let counters = [
            stats.alloc_fast,
            stats.alloc_slow,
            stats.alloc_slow_high_order,
            stats.alloc_empty,
            stats.alloc_refill,
            stats.alloc_waive,
            stats.recycle_cached,
            stats.recycle_cache_full,
            stats.recycle_ring,
            stats.recycle_ring_full,
            stats.recycle_released_refcnt,
        ];
        let expected: Vec<Option<u64>> = (1..=11).map(|v| Some(v * 1000)).collect();
        assert_eq!(counters.to_vec(), expected);
    }

    #[test]
    fn a_page_pool_statistics_request_names_its_pool_in_a_nest() {
        let request = NetdevPagePoolStatsGetRequest {
            info: Some(NetdevPagePoolInfo {
                id: Some(7),
                ifindex: None,
            }),
        };
        let mut b = MessageBuilder::new(0, 0);
        let start = b.len();
        request.to_bytes(&mut b).unwrap();
        let body = &b.as_bytes()[start..];
        // One nest, type 1, holding id 1 as a uint (8 bytes as nlink sends
        // it; the kernel's policy takes 4 or 8).
        assert_eq!(u16::from_ne_bytes([body[2], body[3]]) & !NLA_F_NESTED, 1);
        assert_eq!(&body[4..], nla(1, &7u64.to_ne_bytes()).as_slice());
    }

    #[test]
    fn a_napi_reads_its_6_13_settings() {
        // napi: ifindex 1, id 2, irq 3, pid 4 (u32), defer-hard-irqs 5
        // (u32), gro-flush-timeout 6 and irq-suspend-timeout 7 (uint).
        let body = [
            nla(1, &3u32.to_ne_bytes()),
            nla(2, &8241u32.to_ne_bytes()),
            nla(5, &2u32.to_ne_bytes()),
            nla(6, &200_000u32.to_ne_bytes()),
            nla(7, &(20_000_000_000u64).to_ne_bytes()),
        ]
        .concat();
        let napi = NetdevNapiReply::from_bytes(&body).unwrap();
        assert_eq!((napi.ifindex, napi.id, napi.defer_hard_irqs), (Some(3), Some(8241), Some(2)));
        assert_eq!(napi.gro_flush_timeout, Some(200_000));
        assert_eq!(napi.irq_suspend_timeout, Some(20_000_000_000));
    }

    #[test]
    fn a_napi_set_request_is_the_specs_napi_set() {
        // napi-set (command 14): id 2 (u32), defer-hard-irqs 5 (u32),
        // gro-flush-timeout 6 (uint); nothing for what is left alone.
        assert_eq!(<NetdevNapiSetRequest as GenlMessage>::CMD, 14);
        let request = NetdevNapiSetRequest {
            id: Some(8241),
            defer_hard_irqs: Some(2),
            gro_flush_timeout: Some(200_000),
            irq_suspend_timeout: None,
        };
        let mut b = MessageBuilder::new(0, 0);
        let start = b.len();
        request.to_bytes(&mut b).unwrap();
        let expected = [
            nla(2, &8241u32.to_ne_bytes()),
            nla(5, &2u32.to_ne_bytes()),
            nla(6, &200_000u64.to_ne_bytes()),
        ]
        .concat();
        assert_eq!(&b.as_bytes()[start..], expected.as_slice());
    }
}
