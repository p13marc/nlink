//! `Connection<Netdev>` helper methods.

use crate::macros::GenlTypedDumpStream;
use crate::netlink::{connection::Connection, error::Result};

use super::Netdev;
use super::messages::{
    NetdevDevGetRequest, NetdevDevReply, NetdevNapiGetRequest, NetdevNapiReply,
    NetdevNapiSetRequest, NetdevPagePoolGetRequest, NetdevPagePoolInfo, NetdevPagePoolReply,
    NetdevPagePoolStatsGetRequest, NetdevPagePoolStatsReply, NetdevQstatsGetRequest,
    NetdevQstatsReply, NetdevQueueGetRequest, NetdevQueueReply,
};
use super::types::{NetdevQueueType, QSTATS_SCOPE_QUEUE};

#[nlink_macros::send_futures]
impl Connection<Netdev> {
    /// The XDP and AF_XDP features of the device `ifindex`.
    pub async fn get_netdev(&self, ifindex: u32) -> Result<NetdevDevReply> {
        self.send_typed(NetdevDevGetRequest {
            ifindex: Some(ifindex),
        })
        .await
    }

    /// Every device's XDP and AF_XDP features.
    pub async fn dump_netdevs(&self) -> Result<GenlTypedDumpStream<'_, Netdev, NetdevDevReply>> {
        self.dump_typed_stream(NetdevDevGetRequest::default()).await
    }

    /// The queue `id` of `queue_type` on `ifindex`.
    pub async fn get_queue(
        &self,
        ifindex: u32,
        queue_type: NetdevQueueType,
        id: u32,
    ) -> Result<NetdevQueueReply> {
        self.send_typed(NetdevQueueGetRequest {
            ifindex: Some(ifindex),
            id: Some(id),
            queue_type: Some(queue_type),
        })
        .await
    }

    /// The RX and TX queues of `ifindex`.
    pub async fn dump_queues(
        &self,
        ifindex: u32,
    ) -> Result<GenlTypedDumpStream<'_, Netdev, NetdevQueueReply>> {
        self.dump_typed_stream(NetdevQueueGetRequest {
            ifindex: Some(ifindex),
            ..Default::default()
        })
        .await
    }

    /// The NAPI instance `id`.
    pub async fn get_napi(&self, id: u32) -> Result<NetdevNapiReply> {
        self.send_typed(NetdevNapiGetRequest {
            id: Some(id),
            ..Default::default()
        })
        .await
    }

    /// The NAPI instances of `ifindex`. A device with none (a veth with
    /// neither GRO nor XDP) has an empty dump.
    pub async fn dump_napis(
        &self,
        ifindex: u32,
    ) -> Result<GenlTypedDumpStream<'_, Netdev, NetdevNapiReply>> {
        self.dump_typed_stream(NetdevNapiGetRequest {
            ifindex: Some(ifindex),
            ..Default::default()
        })
        .await
    }

    /// Tune a NAPI instance (`napi-set`, Linux 6.13, #1012): what
    /// `settings` leaves `None` stays as it is. `settings.id` names the
    /// instance. An older kernel has no such command: `is_not_supported()`.
    ///
    /// ```no_run
    /// # async fn example(napi_id: u32) -> nlink::Result<()> {
    /// use nlink::netlink::Connection;
    /// use nlink::netlink::genl::netdev::{Netdev, NetdevNapiSetRequest};
    ///
    /// let netdev = Connection::<Netdev>::new_async().await?;
    /// netdev
    ///     .set_napi(NetdevNapiSetRequest {
    ///         id: Some(napi_id),
    ///         defer_hard_irqs: Some(2),
    ///         gro_flush_timeout: Some(200_000), // 200 µs
    ///         ..Default::default()
    ///     })
    ///     .await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn set_napi(&self, settings: NetdevNapiSetRequest) -> Result<()> {
        // An ACK and no body: the reply type reads it as all `None`.
        let _: NetdevNapiReply = self.send_typed(settings).await?;
        Ok(())
    }

    /// The page pool `id` (#1012).
    pub async fn get_page_pool(&self, id: u64) -> Result<NetdevPagePoolReply> {
        self.send_typed(NetdevPagePoolGetRequest { id: Some(id) }).await
    }

    /// Every page pool in the connection's namespace (#1012). Filter by
    /// [`NetdevPagePoolReply::ifindex`] for one device's: the kernel's dump
    /// does not.
    pub async fn dump_page_pools(
        &self,
    ) -> Result<GenlTypedDumpStream<'_, Netdev, NetdevPagePoolReply>> {
        self.dump_typed_stream(NetdevPagePoolGetRequest::default()).await
    }

    /// The allocation and recycling counters of page pool `id` (#1012). A
    /// kernel built without `CONFIG_PAGE_POOL_STATS` is
    /// `is_not_supported()`.
    pub async fn get_page_pool_stats(&self, id: u64) -> Result<NetdevPagePoolStatsReply> {
        self.send_typed(NetdevPagePoolStatsGetRequest {
            info: Some(NetdevPagePoolInfo {
                id: Some(id),
                ifindex: None,
            }),
        })
        .await
    }

    /// Every page pool's counters (#1012).
    pub async fn dump_page_pool_stats(
        &self,
    ) -> Result<GenlTypedDumpStream<'_, Netdev, NetdevPagePoolStatsReply>> {
        self.dump_typed_stream(NetdevPagePoolStatsGetRequest::default()).await
    }

    /// Queue statistics: of `ifindex`, or of every device that keeps them;
    /// one reply per device, or `per_queue` one per queue. A device whose
    /// driver keeps none (veth, `lo`) is left out of the dump of every
    /// device, and asking for it is `is_not_supported()`.
    pub async fn dump_qstats(
        &self,
        ifindex: Option<u32>,
        per_queue: bool,
    ) -> Result<GenlTypedDumpStream<'_, Netdev, NetdevQstatsReply>> {
        self.dump_typed_stream(NetdevQstatsGetRequest {
            ifindex,
            scope: per_queue.then_some(QSTATS_SCOPE_QUEUE),
        })
        .await
    }
}
