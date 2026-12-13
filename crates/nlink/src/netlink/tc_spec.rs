//! One qdisc spec for both paths (#515).
//!
//! [`QdiscSpec`] holds the imperative configs themselves — a netem is a
//! [`NetemConfig`], a TBF a [`TbfConfig`] — so the declarative
//! [`NetworkConfig`](crate::netlink::config::NetworkConfig) and the
//! imperative `Connection` take the same type, with the same defaults and
//! the same bugs fixed once. Before 0.32 the declarative side had its own
//! `DeclaredQdiscType`, with its own field types, a lowering per kind, and
//! its own comparison, and fixes reached one side or the other (#361 fixed
//! fq_codel's `flows` on one).
//!
//! A spec installs like any config (`conn.add_qdisc(dev, spec)`), says
//! whether a live qdisc already is it ([`QdiscSpec::matches`]), and checks
//! itself without a kernel ([`QdiscSpec::validate`]). With the `serde`
//! feature it reads and writes in the units tc(8) writes: `"10ms"`,
//! `"100mbit"`, `"1.5%"`, `"32kib"`.

use std::time::Duration;

use super::{
    builder::MessageBuilder,
    error::{Error, Result},
    messages::TcMessage,
    psched,
    tc::{
        CakeConfig, ClsactConfig, CodelConfig, DrrConfig, FqCodelConfig, FqConfig, FqPieConfig,
        HfscConfig, HtbQdiscConfig, InPlace, IngressConfig, NetemConfig, PrioConfig, QdiscConfig,
        QfqConfig, SfqConfig, TbfConfig,
    },
    tc_handle::TcHandle,
};

/// A qdisc, for the declarative and the imperative path alike (#515).
///
/// ```no_run
/// # async fn example() -> nlink::Result<()> {
/// # let conn = nlink::Connection::<nlink::Route>::new()?;
/// use std::time::Duration;
/// use nlink::netlink::{config::NetworkConfig, tc::NetemConfig, tc_spec::QdiscSpec};
///
/// let spec = QdiscSpec::from(NetemConfig::new().delay(Duration::from_millis(10)).seed(7));
/// conn.replace_qdisc("eth0", spec.clone()).await?;
/// let config = NetworkConfig::new().qdisc("eth0", |q| q.spec(spec));
/// # let _ = config;
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum QdiscSpec {
    /// netem.
    Netem(NetemConfig),
    /// HTB.
    Htb(HtbQdiscConfig),
    /// fq_codel.
    FqCodel(FqCodelConfig),
    /// TBF.
    Tbf(TbfConfig),
    /// sfq.
    Sfq(SfqConfig),
    /// prio.
    Prio(PrioConfig),
    /// HFSC: its classes are declared with
    /// [`NetworkConfig::tc`](crate::netlink::config::NetworkConfig::tc).
    Hfsc(HfscConfig),
    /// DRR, which has no parameters of its own.
    Drr(DrrConfig),
    /// QFQ, which has no parameters of its own.
    Qfq(QfqConfig),
    /// codel (#1000). As for fq_codel, only what the config sets is sent
    /// and compared; the kernel keeps the rest.
    Codel(CodelConfig),
    /// fq, the pacing scheduler (#1000). Only what the config sets is sent
    /// and compared.
    Fq(FqConfig),
    /// fq_pie (#1000). Only what the config sets is sent and compared,
    /// and its three flags, which are always sent.
    FqPie(FqPieConfig),
    /// cake (#1000). Every parameter is compared: one the config leaves
    /// unset is the kernel's default for it, which a change to a live cake
    /// sends (#957).
    Cake(CakeConfig),
    /// The ingress hook.
    Ingress,
    /// The clsact hooks.
    Clsact,
    /// The kernel's own root qdisc: declared, the installed root is
    /// deleted and the kernel puts its default back (#514). Not something
    /// to install.
    KernelDefault,
}

macro_rules! from_config {
    ($($cfg:ident => $variant:ident),*) => {$(
        impl From<$cfg> for QdiscSpec {
            fn from(cfg: $cfg) -> Self {
                Self::$variant(cfg)
            }
        }
    )*};
}
from_config!(
    NetemConfig => Netem,
    HtbQdiscConfig => Htb,
    FqCodelConfig => FqCodel,
    TbfConfig => Tbf,
    SfqConfig => Sfq,
    PrioConfig => Prio,
    HfscConfig => Hfsc,
    DrrConfig => Drr,
    QfqConfig => Qfq,
    CodelConfig => Codel,
    FqConfig => Fq,
    FqPieConfig => FqPie,
    CakeConfig => Cake
);

/// `ilog2` rounded up, as tc(8) and `FqConfig` turn `buckets` into
/// `TCA_FQ_BUCKETS_LOG`.
fn fq_buckets_log(buckets: u32) -> u32 {
    u32::BITS - buckets.saturating_sub(1).leading_zeros()
}

/// What a live cake reports for `cfg`: its values where it sets them,
/// `cake_init`'s where it does not (as `CakeConfig::write_change_options`
/// sends them, #957). The bandwidth is not compared under
/// `autorate-ingress`, which rewrites it from the traffic.
fn cake_matches(cfg: &CakeConfig, live: &crate::netlink::tc_options::CakeOptions) -> bool {
    use crate::netlink::tc::{CakeAckFilter, CakeAtmMode, CakeDiffserv, CakeFlowMode};
    let us = |d: Duration| u32::try_from(d.as_micros()).unwrap_or(u32::MAX);
    // `cake_change` keeps a time of 0 as 1.
    let rtt = cfg.rtt.map_or(100_000, |d| us(d).max(1));
    let target = cfg
        .target
        .map(|d| us(d).max(1))
        .or_else(|| cfg.rtt.map(|d| (us(d) / 20).max(1)))
        .unwrap_or(5_000);
    (cfg.autorate || live.bandwidth_bps == cfg.bandwidth.map_or(0, |r| r.as_bytes_per_sec()))
        && live.rtt_us == rtt
        && live.target_us == target
        // With no overhead a cake is in raw mode; `raw` after an overhead
        // keeps the overhead and is raw too.
        && live.overhead == cfg.overhead.unwrap_or(0)
        && live.raw == (cfg.raw || cfg.overhead.is_none())
        && live.mpu == cfg.mpu.unwrap_or(0)
        && live.memory_limit == cfg.memory_limit.map_or(0, |m| m.as_u32_saturating())
        && live.fwmark == cfg.fwmark.unwrap_or(0)
        && live.diffserv_mode == cfg.diffserv_mode.unwrap_or(CakeDiffserv::Diffserv3).to_kernel()
        && live.flow_mode == cfg.flow_mode.unwrap_or(CakeFlowMode::Triple).to_kernel()
        && live.atm_mode == cfg.atm_mode.unwrap_or(CakeAtmMode::None).to_kernel()
        && live.ack_filter == cfg.ack_filter.unwrap_or(CakeAckFilter::Disabled).to_kernel()
        && live.autorate == cfg.autorate
        && live.nat == cfg.nat
        && live.wash == cfg.wash
        && live.ingress == cfg.ingress
        && live.split_gso == cfg.split_gso
}

/// The config a live cake is; `None` for a mode this version has no name
/// for.
fn cake_from_live(o: &crate::netlink::tc_options::CakeOptions) -> Option<CakeConfig> {
    use crate::netlink::tc::{CakeAckFilter, CakeAtmMode, CakeDiffserv, CakeFlowMode};
    use crate::util::{Bytes, Rate};
    let us = |v: u32| Duration::from_micros(u64::from(v));
    Some(CakeConfig {
        bandwidth: Some(Rate::bytes_per_sec(o.bandwidth_bps)),
        rtt: Some(us(o.rtt_us)),
        target: Some(us(o.target_us)),
        // Raw mode with no overhead is a cake that was never given one.
        overhead: (!o.raw || o.overhead != 0).then_some(o.overhead),
        mpu: Some(o.mpu),
        memory_limit: Some(Bytes::new(u64::from(o.memory_limit))),
        fwmark: Some(o.fwmark),
        diffserv_mode: Some(CakeDiffserv::from_kernel(o.diffserv_mode)?),
        flow_mode: Some(CakeFlowMode::from_kernel(o.flow_mode)?),
        atm_mode: Some(CakeAtmMode::from_kernel(o.atm_mode)?),
        ack_filter: Some(CakeAckFilter::from_kernel(o.ack_filter)?),
        autorate: o.autorate,
        nat: o.nat,
        raw: o.raw && o.overhead != 0,
        wash: o.wash,
        ingress: o.ingress,
        split_gso: o.split_gso,
    })
}

/// A live HFSC qdisc's default class: `hfsc_dump_qdisc()` reports its
/// `tc_hfsc_qopt` as the bare `TCA_OPTIONS` payload.
fn hfsc_defcls(live: &TcMessage) -> Option<u16> {
    let b = live.raw_options()?.get(..2)?;
    Some(u16::from_ne_bytes([b[0], b[1]]))
}

/// fq_codel's smallest quantum: `fq_codel_change()` stores
/// `max(256, quantum)`.
const FQ_CODEL_MIN_QUANTUM: u32 = 256;

/// sfq's defaults and caps (`sch_sfq.c`): `SFQ_DEFAULT_FLOWS`,
/// `SFQ_MAX_DEPTH` (the default depth too) and `SFQ_MAX_FLOWS`.
const SFQ_DEFAULT_FLOWS: u32 = 128;
const SFQ_MAX_DEPTH: u32 = 127;
const SFQ_MAX_FLOWS: u32 = 0x10000 - SFQ_MAX_DEPTH - 1;

/// A live TBF's overhead, mpu and link layer (#806), from its rate; `None`
/// when its peak rate has others, which no `TbfConfig` sends (#783).
fn tbf_framing(live: &TcMessage) -> Option<(u16, u16, psched::LinkLayer)> {
    use crate::netlink::types::tc::qdisc::tbf::{TCA_TBF_PARMS, TcTbfQopt};
    use zerocopy::FromBytes;
    let (q, _) = crate::netlink::attr::AttrIter::new(live.raw_options().unwrap_or(&[]))
        .find(|(t, _)| t & 0x7FFF == TCA_TBF_PARMS)
        .and_then(|(_, p)| TcTbfQopt::read_from_prefix(p).ok())?;
    let layer = |r: &crate::netlink::types::tc::qdisc::TcRateSpec| match r.linklayer & 0x0F {
        0 => Some(psched::LinkLayer::Unaware),
        1 => Some(psched::LinkLayer::Ethernet),
        2 => Some(psched::LinkLayer::Atm),
        _ => None,
    };
    let framing = (q.rate.overhead, q.rate.mpu, layer(&q.rate)?);
    let peak_agrees = q.peakrate.rate == 0
        || (q.peakrate.overhead, q.peakrate.mpu, layer(&q.peakrate)) == (framing.0, framing.1, Some(framing.2));
    peak_agrees.then_some(framing)
}

impl QdiscSpec {
    /// The config to install, or `None` for the kernel default.
    fn config(&self) -> Option<&dyn QdiscConfig> {
        match self {
            Self::Netem(c) => Some(c),
            Self::Htb(c) => Some(c),
            Self::FqCodel(c) => Some(c),
            Self::Tbf(c) => Some(c),
            Self::Sfq(c) => Some(c),
            Self::Prio(c) => Some(c),
            Self::Hfsc(c) => Some(c),
            Self::Drr(c) => Some(c),
            Self::Qfq(c) => Some(c),
            Self::Codel(c) => Some(c),
            Self::Fq(c) => Some(c),
            Self::FqPie(c) => Some(c),
            Self::Cake(c) => Some(c),
            Self::Ingress => Some(&IngressConfig),
            Self::Clsact => Some(&ClsactConfig),
            Self::KernelDefault => None,
        }
    }

    /// The kind: `"netem"`, `"htb"`, …, and `"default"` for the kernel's
    /// default.
    pub fn kind(&self) -> &'static str {
        self.config().map_or("default", |c| c.kind())
    }

    /// The spec a live qdisc is, for putting it back (#649): the kinds
    /// [`matches`](Self::matches) reads, from their parsed options, and the
    /// kernel's default root. `None` for another kind; the spec read back
    /// [`matches`](Self::matches) the qdisc it came from.
    ///
    /// `None` too for a TBF whose peak rate is framed unlike its rate,
    /// which no `TbfConfig` sends (#783). An sfq's divisor, flows, depth
    /// and head drop, an fq_codel's drop batch and CE selector, and a TBF's
    /// overhead, mpu and link layer are their specs' (#806).
    pub(crate) fn from_live(live: &TcMessage) -> Option<Self> {
        use crate::netlink::tc_options::QdiscOptions as O;
        use crate::util::{Bytes, Packets, Rate};
        if live.handle().as_raw() == 0 {
            return Some(Self::KernelDefault);
        }
        // A codel time is echoed rounded down to its ticks: what to send
        // for it is the time that rounds to the same (#959).
        let us = |v: u32| {
            Duration::from_micros(u64::from(crate::netlink::tc_recipe_internals::codel_declared_us(v)))
        };
        Some(match (live.kind()?, live.options()) {
            ("ingress", _) => Self::Ingress,
            ("clsact", _) => Self::Clsact,
            ("hfsc", _) => Self::Hfsc(HfscConfig::new().default_class(hfsc_defcls(live)?)),
            ("drr", _) => Self::Drr(DrrConfig::new()),
            ("qfq", _) => Self::Qfq(QfqConfig::new()),
            (_, Some(O::Netem(o))) => Self::Netem(NetemConfig::from(&o)),
            (_, Some(O::FqCodel(o))) => {
                Self::FqCodel(FqCodelConfig {
                target: Some(us(o.target_us)),
                interval: Some(us(o.interval_us)),
                limit: Some(Packets::new(o.limit)),
                flows: Some(o.flows),
                quantum: Some(o.quantum),
                ecn: Some(o.ecn),
                ce_threshold: o.ce_threshold_us.map(us),
                memory_limit: o.memory_limit,
                drop_batch: o.drop_batch_size,
                ce_threshold_selector: o.ce_threshold_selector,
            })
            }
            (_, Some(O::Htb(o))) => Self::Htb(HtbQdiscConfig {
                default_class: o.default_class,
                r2q: o.rate2quantum,
                direct_qlen: o.direct_qlen.map(Packets::new),
            }),
            (_, Some(O::Tbf(o))) => {
                let framing @ (overhead, mpu, linklayer) = tbf_framing(live)?;
                // The dumped buckets are framed sizes; what to send for them
                // is not, unless there is no framing (#806).
                let mtu = if o.peakrate != 0 {
                    psched::tbf_bucket_declared(o.peakrate, o.mtu, framing)
                } else {
                    psched::tbf_mtu_declared(o.rate, o.mtu)
                };
                Self::Tbf(TbfConfig {
                    rate: Rate::bytes_per_sec(o.rate),
                    peakrate: (o.peakrate != 0).then(|| Rate::bytes_per_sec(o.peakrate)),
                    burst: Bytes::new(u64::from(psched::tbf_bucket_declared(o.rate, o.burst, framing))),
                    mtu,
                    limit: Bytes::new(u64::from(o.limit)),
                    overhead,
                    mpu,
                    linklayer,
                })
            }
            (_, Some(O::Sfq(o))) => Self::Sfq(SfqConfig {
                perturb: o.perturb_period,
                limit: Packets::new(o.limit),
                quantum: o.quantum,
                divisor: o.divisor,
                flows: o.flows,
                depth: o.depth.unwrap_or(0),
                headdrop: o.headdrop.unwrap_or(false),
            }),
            (_, Some(O::Prio(o))) => Self::Prio(PrioConfig {
                bands: o.bands,
                priomap: o.priomap,
            }),
            (_, Some(O::Codel(o))) => Self::Codel(CodelConfig {
                target: Some(us(o.target_us)),
                interval: Some(us(o.interval_us)),
                limit: Some(Packets::new(o.limit)),
                ecn: Some(o.ecn),
                ce_threshold: o.ce_threshold_us.map(us),
            }),
            (_, Some(O::Fq(o))) => {
                let plain = |v: u32| Duration::from_micros(u64::from(v));
                Self::Fq(FqConfig {
                    limit: Some(Packets::new(o.limit)),
                    flow_limit: Some(Packets::new(o.flow_limit)),
                    quantum: Some(o.quantum),
                    initial_quantum: Some(o.initial_quantum),
                    maxrate: o.maxrate(),
                    low_rate_threshold: Some(Rate::bytes_per_sec(u64::from(o.low_rate_threshold))),
                    refill_delay: Some(plain(o.refill_delay_us)),
                    orphan_mask: Some(o.orphan_mask),
                    ce_threshold: o.ce_threshold_us.map(plain),
                    pacing: Some(o.pacing),
                    buckets: Some(o.buckets()),
                    horizon: Some(plain(o.horizon_us)),
                    horizon_drop: Some(o.horizon_drop),
                    timer_slack: Some(o.timer_slack()),
                })
            }
            (_, Some(O::FqPie(o))) => {
                use crate::netlink::tc_recipe_internals::psched_declared_us;
                let plain = |v: u32| Duration::from_micros(u64::from(v));
                Self::FqPie(FqPieConfig {
                    limit: Some(Packets::new(o.limit)),
                    flows: Some(o.flows),
                    target: Some(plain(psched_declared_us(o.target_us))),
                    tupdate: Some(plain(o.tupdate_us)),
                    alpha: Some(o.alpha),
                    beta: Some(o.beta),
                    quantum: Some(Bytes::new(u64::from(o.quantum))),
                    memory_limit: Some(Bytes::new(u64::from(o.memory_limit))),
                    ecn_prob: Some(crate::util::Percent::new(f64::from(o.ecn_prob_percent))),
                    ecn: o.ecn,
                    bytemode: o.bytemode,
                    dq_rate_estimator: o.dq_rate_estimator,
                })
            }
            (_, Some(O::Cake(o))) => Self::Cake(cake_from_live(&o)?),
            _ => return None,
        })
    }

    /// Whether `live` already is this qdisc: the same kind, with every
    /// parameter the spec sets as the kernel keeps it.
    ///
    /// The comparison is in the kernel's own units and quantisation:
    /// probabilities as 32-bit fractions, codel times in 1.024 µs units (a
    /// 20 ms target reads back as 19999 µs), TBF buckets as the transmission
    /// time the kernel stores. A kind that has no parser here compares the
    /// options' bytes, which errs towards "differs". The kernel's default
    /// matches a root with handle 0, which is what the kernel installs.
    pub fn matches(&self, live: &TcMessage) -> bool {
        use crate::netlink::{
            tc_options::QdiscOptions,
            tc_recipe_internals::{codel_round_trip_us, netem_matches},
        };

        if let Self::KernelDefault = self {
            return live.handle().as_raw() == 0;
        }
        if live.kind() != Some(self.kind()) {
            return false;
        }
        // The message, which some arms read beside its parsed options.
        let live_msg = live;
        match (self, live.options()) {
            (Self::Netem(cfg), _) => netem_matches(cfg, live),
            (Self::Tbf(cfg), Some(QdiscOptions::Tbf(live))) => {
                // Rate, peakrate and limit come back exact. Burst and mtu
                // do not: the kernel keeps both buckets as nanoseconds and
                // reports them only as psched ticks, so the bytes read back
                // are a tick round trip of what was sent (32768 at 10 gbit
                // reads as 32719); compare against the same trip. The mtu
                // goes as TCA_TBF_PBURST only with a peak rate; otherwise
                // the kernel keeps the tick count written into `qopt.mtu`.
                let rate = cfg.rate.as_bytes_per_sec();
                let peak = cfg.peakrate.map(|r| r.as_bytes_per_sec());
                // The kernel charges the buckets with the rate's framing (#806).
                let framing = (cfg.overhead, cfg.mpu, cfg.linklayer);
                let burst = psched::tbf_bucket_round_trip_framed(rate, cfg.burst.as_u32_saturating(), framing);
                let mtu = match peak {
                    Some(peak) => psched::tbf_bucket_round_trip_framed(peak, cfg.mtu, framing),
                    None => psched::tc_calc_xmitsize(rate, psched::tc_calc_xmittime(rate, cfg.mtu)),
                };
                // Without a limit there is no match, so an apply gets to
                // refuse the spec (`TbfConfig::write_options`) even where
                // an older apply installed it: the kernel's limit-0 TBF has
                // no queue and drops everything.
                cfg.limit.as_u32_saturating() != 0
                    && live.rate == rate
                    && live.burst == burst
                    && live.limit == cfg.limit.as_u32_saturating()
                    && live.peakrate == peak.unwrap_or(0)
                    && live.mtu == mtu
                    && tbf_framing(live_msg) == Some((cfg.overhead, cfg.mpu, cfg.linklayer))
            }
            (Self::Htb(cfg), Some(QdiscOptions::Htb(live))) => {
                live.default_class == cfg.default_class
                    && live.rate2quantum == cfg.r2q
                    && cfg.direct_qlen.is_none_or(|q| live.direct_qlen == Some(q.as_u32()))
            }
            (Self::FqCodel(cfg), Some(QdiscOptions::FqCodel(live))) => {
                // Only what the spec sets is written; the kernel chooses
                // the rest. `quantum` is kept as `max(256, quantum)`.
                let us = |d: Duration| u32::try_from(d.as_micros()).unwrap_or(u32::MAX);
                cfg.limit.is_none_or(|l| live.limit == l.as_u32())
                    && cfg.flows.is_none_or(|f| live.flows == f)
                    && cfg
                        .target
                        .is_none_or(|t| codel_round_trip_us(us(t)) == live.target_us)
                    && cfg
                        .interval
                        .is_none_or(|i| codel_round_trip_us(us(i)) == live.interval_us)
                    && cfg
                        .quantum
                        .is_none_or(|q| live.quantum == q.max(FQ_CODEL_MIN_QUANTUM))
                    && cfg.ecn.is_none_or(|e| live.ecn == e)
                    && cfg
                        .ce_threshold
                        .is_none_or(|t| live.ce_threshold_us == Some(codel_round_trip_us(us(t))))
                    && cfg
                        .memory_limit
                        .is_none_or(|m| live.memory_limit == Some(m))
                    && cfg.drop_batch.is_none_or(|b| live.drop_batch_size == Some(b))
                    && cfg
                        .ce_threshold_selector
                        .is_none_or(|s| live.ce_threshold_selector == Some(s))
            }
            (Self::Sfq(cfg), Some(QdiscOptions::Sfq(live))) => {
                // A limit, quantum, divisor, flow count or depth of 0
                // leaves the kernel its default, so is not compared; the
                // perturbation period and head drop always are, 0 and off
                // being the kernel's. As `sfq_change()` has it, the flows
                // are capped at the divisor, the depth at 127, the limit at
                // `maxdepth * maxflows`, and a limit caps the flows in turn
                // (#806).
                let flows = if cfg.flows == 0 { SFQ_DEFAULT_FLOWS } else { cfg.flows.min(SFQ_MAX_FLOWS) };
                // A divisor caps the flows as well (#959).
                let flows = if cfg.divisor == 0 { flows } else { flows.min(cfg.divisor) };
                let depth = if cfg.depth == 0 { SFQ_MAX_DEPTH } else { cfg.depth.min(SFQ_MAX_DEPTH) };
                let limit = cfg.limit.as_u32().min(depth * flows);
                let live_flows = if cfg.limit == crate::util::Packets::ZERO { flows } else { flows.min(limit) };
                live.perturb_period == cfg.perturb
                    && (cfg.limit == crate::util::Packets::ZERO || live.limit == limit)
                    && (cfg.quantum == 0 || live.quantum == cfg.quantum)
                    && (cfg.divisor == 0 || live.divisor == cfg.divisor)
                    && (cfg.flows == 0 || live.flows == live_flows)
                    && (cfg.depth == 0 || live.depth == Some(depth))
                    && live.headdrop.unwrap_or(false) == cfg.headdrop
            }
            (Self::Prio(cfg), Some(QdiscOptions::Prio(live))) => {
                live.bands == cfg.bands && live.priomap == cfg.effective_priomap()
            }
            (Self::Codel(cfg), Some(QdiscOptions::Codel(live))) => {
                // The times are kept in 1.024 µs units, as fq_codel's.
                let us = |d: Duration| u32::try_from(d.as_micros()).unwrap_or(u32::MAX);
                cfg.limit.is_none_or(|l| live.limit == l.as_u32())
                    && cfg
                        .target
                        .is_none_or(|t| codel_round_trip_us(us(t)) == live.target_us)
                    && cfg
                        .interval
                        .is_none_or(|i| codel_round_trip_us(us(i)) == live.interval_us)
                    && cfg.ecn.is_none_or(|e| live.ecn == e)
                    && cfg
                        .ce_threshold
                        .is_none_or(|t| live.ce_threshold_us == Some(codel_round_trip_us(us(t))))
            }
            (Self::Fq(cfg), Some(QdiscOptions::Fq(live))) => {
                use crate::netlink::tc_recipe_internals::jiffies_reports;
                // As `FqConfig::write_options` sends them: times in µs, the
                // slack in ns, rates in bytes per second, all in 32 bits.
                // The refill delay is kept in jiffies; the rest come back
                // as sent.
                let us = |d: Duration| d.as_micros() as u32;
                let rate = |r: crate::util::Rate| r.as_u32_bytes_per_sec_saturating();
                cfg.limit.is_none_or(|l| live.limit == l.as_u32())
                    && cfg.flow_limit.is_none_or(|l| live.flow_limit == l.as_u32())
                    && cfg.quantum.is_none_or(|q| live.quantum == q)
                    && cfg.initial_quantum.is_none_or(|q| live.initial_quantum == q)
                    && cfg.maxrate.is_none_or(|r| live.flow_max_rate == rate(r))
                    && cfg
                        .low_rate_threshold
                        .is_none_or(|r| live.low_rate_threshold == rate(r))
                    && cfg
                        .refill_delay
                        .is_none_or(|d| jiffies_reports(us(d), live.refill_delay_us))
                    && cfg.orphan_mask.is_none_or(|m| live.orphan_mask == m)
                    && cfg
                        .ce_threshold
                        .is_none_or(|t| live.ce_threshold_us == Some(us(t)))
                    && cfg.pacing.is_none_or(|p| live.pacing == p)
                    && cfg
                        .buckets
                        .filter(|b| *b != 0)
                        .is_none_or(|b| live.buckets_log == fq_buckets_log(b))
                    && cfg.timer_slack.is_none_or(|s| {
                        live.timer_slack_ns == u32::try_from(s.as_nanos()).unwrap_or(u32::MAX)
                    })
                    && cfg.horizon.is_none_or(|h| {
                        live.horizon_us == u32::try_from(h.as_micros()).unwrap_or(u32::MAX)
                    })
                    && cfg.horizon_drop.is_none_or(|d| live.horizon_drop == d)
            }
            (Self::FqPie(cfg), Some(QdiscOptions::FqPie(live))) => {
                use crate::netlink::tc_recipe_internals::{jiffies_reports, psched_round_trip_us};
                // The target is kept in psched ticks and the update interval
                // in jiffies; the three flags are always sent.
                let us = |d: Duration| d.as_micros() as u32;
                cfg.limit.is_none_or(|l| live.limit == l.as_u32())
                    && cfg.flows.is_none_or(|f| live.flows == f)
                    && cfg
                        .target
                        .is_none_or(|t| psched_round_trip_us(us(t)) == live.target_us)
                    && cfg
                        .tupdate
                        .is_none_or(|t| jiffies_reports(us(t), live.tupdate_us))
                    && cfg.alpha.is_none_or(|a| live.alpha == a)
                    && cfg.beta.is_none_or(|b| live.beta == b)
                    && cfg
                        .quantum
                        .is_none_or(|q| live.quantum == q.as_u32_saturating())
                    && cfg
                        .memory_limit
                        .is_none_or(|m| live.memory_limit == m.as_u32_saturating())
                    && cfg
                        .ecn_prob
                        .is_none_or(|p| f64::from(live.ecn_prob_percent) == p.as_percent())
                    && live.ecn == cfg.ecn
                    && live.bytemode == cfg.bytemode
                    && live.dq_rate_estimator == cfg.dq_rate_estimator
            }
            (Self::Cake(cfg), Some(QdiscOptions::Cake(live))) => cake_matches(cfg, &live),
            (Self::Hfsc(cfg), _) => hfsc_defcls(live) == Some(cfg.default_class),
            (Self::Drr(_) | Self::Qfq(_) | Self::Ingress | Self::Clsact, _) => true,
            // No parser for this kind, or no options reported: compare the
            // bytes, which errs towards "differs".
            _ => self
                .options_bytes()
                .is_some_and(|b| b.as_slice() == live.raw_options().unwrap_or(&[])),
        }
    }

    /// The `TCA_OPTIONS` payload, when the spec writes one.
    fn options_bytes(&self) -> Option<Vec<u8>> {
        let cfg = self.config()?;
        let mut builder = MessageBuilder::new(0, 0);
        let start = builder.len();
        cfg.write_options(&mut builder).ok()?;
        Some(builder.as_bytes()[start..].to_vec())
    }

    /// Check the spec without a kernel: what installing it would refuse
    /// before sending anything (a netem distribution with no jitter, a TBF
    /// without a limit, a loss model beside random loss, …).
    pub fn validate(&self) -> Result<()> {
        match self.config() {
            Some(cfg) => {
                let mut scratch = MessageBuilder::new(0, 0);
                cfg.write_options(&mut scratch)
            }
            None => Ok(()),
        }
    }

    /// Whether the kind has classes, and so `1:` as its default handle.
    pub fn is_classful(&self) -> bool {
        self.default_handle().is_some()
    }
}

impl QdiscConfig for QdiscSpec {
    fn kind(&self) -> &'static str {
        QdiscSpec::kind(self)
    }

    fn write_options(&self, builder: &mut MessageBuilder) -> Result<()> {
        match self.config() {
            Some(cfg) => cfg.write_options(builder),
            None => Err(Error::invalid_message(
                "the kernel's default qdisc is not installed: delete the root qdisc, and the \
                 kernel puts it back"
                    ,
            )),
        }
    }

    fn has_options(&self) -> bool {
        self.config().is_some_and(|c| c.has_options())
    }

    fn default_handle(&self) -> Option<TcHandle> {
        self.config().and_then(|c| c.default_handle())
    }

    fn in_place(&self, live: &TcMessage) -> InPlace {
        self.config().map_or(InPlace::Change, |c| c.in_place(live))
    }

    fn write_change_options(&self, builder: &mut MessageBuilder) -> Result<()> {
        match self.config() {
            Some(cfg) => cfg.write_change_options(builder),
            None => self.write_options(builder),
        }
    }

    fn fixed_parent(&self) -> Option<TcHandle> {
        self.config().and_then(|c| c.fixed_parent())
    }
}

#[cfg(feature = "serde")]
mod serde_impl;
#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::{Bytes, Percent, Rate};

    /// A live qdisc as a dump would report it: kind + raw `TCA_OPTIONS`.
    fn live(kind: &str, options: Option<Vec<u8>>) -> TcMessage {
        TcMessage {
            kind: Some(kind.to_string()),
            options,
            ..TcMessage::default()
        }
    }

    /// One native-endian `u32` attribute, the way the kernel writes it.
    fn attr_u32(attr_type: u16, value: u32) -> Vec<u8> {
        let mut out = Vec::with_capacity(8);
        out.extend_from_slice(&8u16.to_ne_bytes());
        out.extend_from_slice(&attr_type.to_ne_bytes());
        out.extend_from_slice(&value.to_ne_bytes());
        out
    }

    fn bytes(spec: &QdiscSpec) -> Vec<u8> {
        spec.options_bytes().unwrap_or_default()
    }

    fn netem(delay_ms: u64) -> QdiscSpec {
        NetemConfig::new()
            .delay(Duration::from_millis(delay_ms))
            .jitter(Duration::from_millis(10))
            .loss(Percent::new(0.5))
            .reorder(Percent::new(3.0))
            .reorder_correlation(Percent::new(50.0))
            .rate(Rate::mbit(100))
            .gap(5)
            .into()
    }

    #[test]
    fn options_differ_when_a_parameter_does() {
        let htb = |class| QdiscSpec::from(HtbQdiscConfig::new().default_class(class));
        assert_ne!(bytes(&htb(0x10)), bytes(&htb(0x20)));
        assert_eq!(bytes(&netem(100)), bytes(&netem(100)));
        assert_ne!(bytes(&netem(100)), bytes(&netem(200)));
    }

    #[test]
    fn a_kind_without_options_matches_and_one_with_needs_them() {
        let htb = QdiscSpec::from(HtbQdiscConfig::new().default_class(0x10));
        assert!(!htb.matches(&live("htb", None)));
        assert!(!htb.matches(&live("htb", Some(Vec::new()))));
        assert!(QdiscSpec::Clsact.matches(&live("clsact", Some(Vec::new()))));
        assert!(QdiscSpec::Clsact.matches(&live("clsact", None)));
        assert!(
            !QdiscSpec::Clsact.matches(&live("ingress", None)),
            "another kind"
        );
    }

    /// The kernel reports attributes netem was never sent (`ECN`, `CORR`,
    /// …). A spec must still match its own qdisc (#346).
    #[test]
    fn netem_matches_the_kernels_echo_with_extra_attributes() {
        use crate::netlink::types::tc::qdisc::netem::TCA_NETEM_ECN;
        let spec = netem(100);
        let mut echo = bytes(&spec);
        echo.extend(attr_u32(TCA_NETEM_ECN, 0));
        assert!(spec.matches(&live("netem", Some(echo.clone()))));
        assert!(!netem(200).matches(&live("netem", Some(echo))));
    }

    /// codel stores time in 2^-10 s units: a 20 ms target is echoed as
    /// 19999 µs. Compare in the kernel's quantisation, and only the fields
    /// the spec sets.
    #[test]
    fn fq_codel_compares_in_codel_ticks_and_only_set_fields() {
        use crate::netlink::types::tc::qdisc::fq_codel::{
            TCA_FQ_CODEL_ECN, TCA_FQ_CODEL_FLOWS, TCA_FQ_CODEL_QUANTUM, TCA_FQ_CODEL_TARGET,
        };
        let target = |ms| QdiscSpec::from(FqCodelConfig::new().target(Duration::from_millis(ms)));
        let echo = live("fq_codel", Some(attr_u32(TCA_FQ_CODEL_TARGET, 19_999)));
        assert!(target(20).matches(&echo));
        assert!(!target(18).matches(&echo));
        assert!(QdiscSpec::from(FqCodelConfig::new()).matches(&echo));

        let fq = |flows: Option<u32>, quantum: Option<u32>, ecn: Option<bool>| {
            let mut c = FqCodelConfig::new();
            c.flows = flows;
            c.quantum = quantum;
            c.ecn = ecn;
            QdiscSpec::from(c)
        };
        let mut opts = attr_u32(TCA_FQ_CODEL_FLOWS, 1024);
        opts.extend(attr_u32(TCA_FQ_CODEL_QUANTUM, 300));
        opts.extend(attr_u32(TCA_FQ_CODEL_ECN, 1));
        let echo = live("fq_codel", Some(opts));
        assert!(fq(Some(1024), Some(300), Some(true)).matches(&echo));
        assert!(
            fq(None, None, None).matches(&echo),
            "unset knobs are not compared"
        );
        assert!(
            !fq(Some(512), None, None).matches(&echo),
            "flows recreates, so it is seen (#596)"
        );
        assert!(!fq(None, Some(1514), None).matches(&echo));
        assert!(!fq(None, None, Some(false)).matches(&echo));
        // The kernel stores quantum as max(256, quantum).
        let echo = live("fq_codel", Some(attr_u32(TCA_FQ_CODEL_QUANTUM, 256)));
        assert!(fq(None, Some(128), None).matches(&echo));
        assert!(!fq(None, Some(300), None).matches(&echo));
    }

    #[test]
    fn htb_default_class_is_compared_as_a_field() {
        use crate::netlink::types::tc::qdisc::htb::TCA_HTB_DIRECT_QLEN;
        let spec = QdiscSpec::from(HtbQdiscConfig::new().default_class(0x10));
        let mut echo = bytes(&spec);
        echo.extend(attr_u32(TCA_HTB_DIRECT_QLEN, 1000));
        assert!(spec.matches(&live("htb", Some(echo.clone()))));
        let other = QdiscSpec::from(HtbQdiscConfig::new().default_class(0x20));
        assert!(!other.matches(&live("htb", Some(echo))));
    }

    fn tbf(rate: u64, burst: u64, limit: u64, peak: Option<u64>, mtu: Option<u32>) -> QdiscSpec {
        let mut c = TbfConfig::new()
            .rate(Rate::bytes_per_sec(rate))
            .burst(Bytes::new(burst))
            .limit(Bytes::new(limit));
        c.peakrate = peak.map(Rate::bytes_per_sec);
        if let Some(mtu) = mtu {
            c.mtu = mtu;
        }
        c.into()
    }

    #[test]
    fn tbf_rate_burst_limit_peakrate_and_mtu_are_compared() {
        let spec = tbf(125_000, 32_768, 65_536, None, None);
        let echo = live("tbf", Some(bytes(&spec)));
        assert!(spec.matches(&echo));
        assert!(!tbf(250_000, 32_768, 65_536, None, None).matches(&echo));
        assert!(!tbf(125_000, 65_536, 65_536, None, None).matches(&echo));

        let peaked = tbf(125_000, 32_768, 65_536, Some(250_000), Some(1600));
        let peaked_echo = live("tbf", Some(bytes(&peaked)));
        assert!(peaked.matches(&peaked_echo));
        assert!(!tbf(125_000, 32_768, 65_536, Some(500_000), Some(1600)).matches(&peaked_echo));
        assert!(!tbf(125_000, 32_768, 65_536, Some(250_000), Some(9000)).matches(&peaked_echo));
        assert!(!spec.matches(&peaked_echo), "dropping the peakrate is seen");
    }

    /// What `tbf_dump()` sends back: `tc_tbf_qopt` alone, with `buffer`
    /// and `mtu` as psched ticks and no TCA_TBF_BURST/PBURST.
    fn kernel_tbf_echo(rate: u32, limit: u32, buffer_ticks: u32, mtu_ticks: u32) -> Vec<u8> {
        use crate::netlink::types::tc::qdisc::{TcRateSpec, tbf};
        // The kernel reports the link layer sent, Ethernet's 1 (#806).
        let qopt = tbf::TcTbfQopt {
            rate: TcRateSpec { linklayer: 1, ..TcRateSpec::new(rate) },
            peakrate: TcRateSpec::default(),
            limit,
            buffer: buffer_ticks,
            mtu: mtu_ticks,
        };
        let mut out = Vec::new();
        out.extend_from_slice(&((4 + tbf::TcTbfQopt::SIZE) as u16).to_ne_bytes());
        out.extend_from_slice(&tbf::TCA_TBF_PARMS.to_ne_bytes());
        out.extend_from_slice(qopt.as_bytes());
        out
    }

    /// 10 gbit, a 32 KiB burst, the default mtu: a 6.12 kernel dumps
    /// `buffer` 409 ticks and `mtu` 19, which read back as 32719 and 1520
    /// bytes; the comparison goes through the same round trip. The mtu is
    /// the ticks nlink sent, 1514 bytes rounded up to 19 as tc 6.15 does
    /// (#1046); it was 18, cut down.
    #[test]
    fn tbf_buckets_are_compared_after_the_kernels_tick_round_trip() {
        let echo = live("tbf", Some(kernel_tbf_echo(1_250_000_000, 65_536, 409, 19)));
        assert!(tbf(1_250_000_000, 32_768, 65_536, None, None).matches(&echo));
        assert!(!tbf(1_250_000_000, 65_536, 65_536, None, None).matches(&echo));
        // Without a limit nothing matches, so an apply refuses it (the
        // kernel's limit-0 TBF drops everything).
        let black_hole = live("tbf", Some(kernel_tbf_echo(1_250_000_000, 0, 409, 19)));
        assert!(!tbf(1_250_000_000, 32_768, 0, None, None).matches(&black_hole));
        assert!(
            tbf(1_250_000_000, 32_768, 0, None, None)
                .validate()
                .is_err()
        );
    }

    #[test]
    fn sfq_and_prio_compare_their_fields() {
        let sfq = |perturb: i32, limit: u32, quantum: u32| {
            let mut c = SfqConfig::new();
            c.perturb = perturb;
            c.limit = crate::util::Packets::new(limit);
            c.quantum = quantum;
            QdiscSpec::from(c)
        };
        let tuned = sfq(10, 200, 1514);
        let echo = live("sfq", Some(bytes(&tuned)));
        assert!(tuned.matches(&echo));
        assert!(!sfq(20, 200, 1514).matches(&echo));
        // A limit or quantum of 0 leaves the kernel its default and is not
        // compared; the perturbation period is, 0 being "off".
        assert!(sfq(10, 0, 0).matches(&echo));
        assert!(
            !sfq(0, 0, 0).matches(&echo),
            "an unset perturb is the kernel's 0, not 10"
        );
        assert!(!sfq(10, 64, 0).matches(&echo));
        assert!(!sfq(10, 0, 300).matches(&echo));
        // The limit is capped at maxdepth * maxflows.
        let echo = live("sfq", Some(bytes(&sfq(0, 16_256, 0))));
        assert!(sfq(0, 20_000, 0).matches(&echo));
        assert!(!sfq(0, 16_000, 0).matches(&echo));

        let prio = |bands| QdiscSpec::from(PrioConfig::new().bands(bands));
        let echo = live("prio", Some(bytes(&prio(3))));
        assert!(prio(3).matches(&echo));
        assert!(!prio(4).matches(&echo));
    }

    #[test]
    fn hfsc_drr_and_qfq_roots_compare_and_read_back() {
        let at_1 = |mut m: TcMessage| {
            m.header.tcm_handle = TcHandle::major_only(1).as_raw();
            m
        };
        let hfsc = |class| QdiscSpec::from(HfscConfig::new().default_class(class));
        let echo = at_1(live("hfsc", Some(bytes(&hfsc(0x20)))));
        assert!(hfsc(0x20).matches(&echo));
        assert!(!hfsc(0x10).matches(&echo));
        assert_eq!(QdiscSpec::from_live(&echo), Some(hfsc(0x20)));
        for spec in [QdiscSpec::from(DrrConfig::new()), QdiscSpec::from(QfqConfig::new())] {
            let echo = at_1(live(spec.kind(), None));
            assert!(spec.matches(&echo), "{}", spec.kind());
            assert_eq!(QdiscSpec::from_live(&echo).as_ref(), Some(&spec));
        }
        assert!(!QdiscSpec::from(DrrConfig::new()).matches(&live("qfq", None)));
    }

    #[test]
    fn a_spec_installs_as_its_config_does() {
        let spec = netem(100);
        let QdiscSpec::Netem(cfg) = &spec else {
            unreachable!()
        };
        assert_eq!(QdiscConfig::kind(&spec), "netem");
        assert_eq!(bytes(&spec), {
            let mut b = MessageBuilder::new(0, 0);
            let start = b.len();
            cfg.write_options(&mut b).unwrap();
            b.as_bytes()[start..].to_vec()
        });
        assert_eq!(QdiscSpec::Clsact.fixed_parent(), Some(TcHandle::INGRESS));
        assert_eq!(
            QdiscSpec::from(HtbQdiscConfig::new()).default_handle(),
            Some(TcHandle::major_only(1))
        );
        assert!(QdiscSpec::from(HtbQdiscConfig::new()).is_classful());
        assert!(!spec.is_classful());
        assert!(QdiscSpec::KernelDefault.validate().is_ok());
        let mut b = MessageBuilder::new(0, 0);
        assert!(QdiscSpec::KernelDefault.write_options(&mut b).is_err());
    }

    /// #959: a netem's distribution table is part of its JSON. It was left
    /// out with no error, so a declaration that went through a file came
    /// back with the jitter drawn uniformly.
    #[cfg(feature = "serde")]
    #[test]
    fn a_netem_distribution_table_survives_json() {
        use crate::netlink::tc::NetemDistribution;
        let table = NetemDistribution::from_table(vec![-3, -1, 0, 1, 3]).unwrap();
        let spec = QdiscSpec::from(
            NetemConfig::new()
                .delay(Duration::from_millis(10))
                .jitter(Duration::from_millis(2))
                .distribution(table.clone()),
        );

        let json = serde_json::to_string(&spec).unwrap();
        let back: QdiscSpec = serde_json::from_str(&json).unwrap();

        let QdiscSpec::Netem(netem) = back else { panic!("a netem: {json}") };
        assert_eq!(netem.distribution, Some(table), "{json}");
        // One the kernel would refuse is refused here.
        let empty = r#"{"netem":{"delay":"10ms","jitter":"2ms","distribution":[]}}"#;
        assert!(serde_json::from_str::<QdiscSpec>(empty).is_err());
    }

    /// #1000: codel, fq, fq_pie and cake with every field set survive
    /// JSON, in the units tc writes, and what they write matches the
    /// schema; a misspelt field is refused.
    #[cfg(feature = "serde")]
    #[test]
    fn the_new_kinds_survive_json_with_every_field_set() {
        use crate::netlink::tc::{CakeAckFilter, CakeAtmMode, CakeDiffserv, CakeFlowMode};
        use crate::util::Packets;
        let ms = Duration::from_millis;
        let specs: [QdiscSpec; 6] = [
            CodelConfig::new()
                .limit(Packets::new(500))
                .target(ms(3))
                .interval(ms(50))
                .ecn(false)
                .ce_threshold(ms(2))
                .into(),
            FqConfig::new()
                .limit(Packets::new(5000))
                .flow_limit(Packets::new(50))
                .quantum(3000)
                .initial_quantum(15000)
                .maxrate(Rate::mbit(10))
                .low_rate_threshold(Rate::kbit(100))
                .refill_delay(ms(30))
                .orphan_mask(511)
                .ce_threshold(ms(3))
                .pacing(false)
                .buckets(2048)
                .horizon(Duration::from_secs(5))
                .horizon_drop(false)
                .timer_slack(Duration::from_micros(20))
                .into(),
            FqPieConfig::new()
                .limit(Packets::new(5000))
                .flows(512)
                .target(ms(10))
                .tupdate(ms(30))
                .alpha(3)
                .beta(21)
                .quantum(Bytes::new(3000))
                .memory_limit(Bytes::mib(16))
                .ecn_prob(Percent::new(20.0))
                .ecn(true)
                .bytemode(true)
                .dq_rate_estimator(true)
                .into(),
            CakeConfig::new()
                .bandwidth(Rate::mbit(10))
                .rtt(ms(50))
                .target(ms(4))
                .overhead(-4)
                .mpu(64)
                .memory_limit(Bytes::mib(4))
                .fwmark(0xff)
                .diffserv_mode(CakeDiffserv::Diffserv4)
                .flow_mode(CakeFlowMode::Triple)
                .atm_mode(CakeAtmMode::Ptm)
                .ack_filter(CakeAckFilter::Aggressive)
                .autorate(true)
                .nat(true)
                .raw(true)
                .wash(true)
                .ingress(true)
                .split_gso(false)
                .into(),
            CakeConfig::new().into(),
            FqPieConfig::new().into(),
        ];
        for spec in &specs {
            let json = serde_json::to_string(spec).unwrap();
            let back: QdiscSpec = serde_json::from_str(&json).unwrap_or_else(|e| panic!("{json}: {e}"));
            assert_eq!(&back, spec, "{json}");
            #[cfg(feature = "schemars")]
            crate::netlink::config::schema_check::assert_matches_schema(
                spec,
                crate::netlink::config::draft07_schema::<QdiscSpec>(),
            );
        }
        // Modes are tc-cake(8)'s words, and units are tc's.
        let json = serde_json::to_string(&specs[3]).unwrap();
        for word in [
            r#""bandwidth":"10mbit""#,
            r#""rtt":"50ms""#,
            r#""diffserv":"diffserv4""#,
            r#""flow_mode":"triple-isolate""#,
            r#""atm":"ptm""#,
            r#""ack_filter":"ack-filter-aggressive""#,
            r#""split_gso":false"#,
        ] {
            assert!(json.contains(word), "no {word} in {json}");
        }
        assert_eq!(serde_json::to_string(&specs[4]).unwrap(), r#"{"cake":{}}"#);
        for bad in [
            r#"{"cake":{"bandwith":"10mbit"}}"#,
            r#"{"cake":{"flow_mode":"triple"}}"#,
            r#"{"fq":{"max_rate":"10mbit"}}"#,
            r#"{"codel":{"flows":4}}"#,
            r#"{"fq_pie":{"ecn_prob":"120%"}}"#,
        ] {
            assert!(serde_json::from_str::<QdiscSpec>(bad).is_err(), "{bad} was accepted");
        }
    }

    /// #1000: what a live cake, fq_pie, fq or codel reports reads back as
    /// a spec that matches it, in states tc cannot make as well: a cake
    /// raw over an overhead, times off the kernel's units, a jiffy count
    /// of any tick rate.
    #[test]
    fn the_new_kinds_read_back_as_specs_that_match() {
        use crate::netlink::tc_options::CakeOptions;
        use crate::netlink::tc_recipe_internals::{jiffies_reports, psched_round_trip_us};
        // The comparisons take the parsed options, so build those.
        let raw_over = CakeOptions {
            raw: true,
            overhead: 18,
            rtt_us: 100_000,
            target_us: 5_000,
            flow_mode: 7,
            split_gso: true,
            ..CakeOptions::default()
        };
        let cfg = cake_from_live(&raw_over).expect("known modes");
        assert_eq!((cfg.overhead, cfg.raw), (Some(18), true));
        assert!(cake_matches(&cfg, &raw_over), "{cfg:?}");
        let never_given = CakeOptions { overhead: 0, ..raw_over.clone() };
        let cfg = cake_from_live(&never_given).expect("known modes");
        assert_eq!((cfg.overhead, cfg.raw), (None, false));
        assert!(cake_matches(&cfg, &never_given));
        assert!(cake_matches(&CakeConfig::new(), &never_given), "an empty config is the kernel's cake");
        // One parameter off is not a match, whichever it is.
        for off in [
            CakeOptions { mpu: 1, ..never_given.clone() },
            CakeOptions { memory_limit: 1, ..never_given.clone() },
            CakeOptions { fwmark: 1, ..never_given.clone() },
            CakeOptions { bandwidth_bps: 1, ..never_given.clone() },
            CakeOptions { rtt_us: 99_999, ..never_given.clone() },
            CakeOptions { target_us: 4_999, ..never_given.clone() },
            CakeOptions { diffserv_mode: 1, ..never_given.clone() },
            CakeOptions { flow_mode: 0, ..never_given.clone() },
            CakeOptions { atm_mode: 1, ..never_given.clone() },
            CakeOptions { ack_filter: 1, ..never_given.clone() },
            CakeOptions { nat: true, ..never_given.clone() },
            CakeOptions { wash: true, ..never_given.clone() },
            CakeOptions { ingress: true, ..never_given.clone() },
            CakeOptions { autorate: true, ..never_given.clone() },
            CakeOptions { split_gso: false, ..never_given.clone() },
            CakeOptions { raw: false, ..never_given.clone() },
        ] {
            assert!(!cake_matches(&CakeConfig::new(), &off), "{off:?} matched an empty config");
        }
        // Under autorate-ingress the kernel rewrites the bandwidth.
        let autorate = CakeOptions { autorate: true, bandwidth_bps: 123_456, ..never_given.clone() };
        assert!(cake_matches(&CakeConfig::new().autorate(true), &autorate));
        // A mode this version has no name for is not read back as another.
        assert!(cake_from_live(&CakeOptions { flow_mode: 99, ..never_given }).is_none());

        // A tick is 64 ns: every microsecond count comes back as itself or
        // one less, and what is read back is sent as the same again.
        for us in [1, 7, 5_000, 5_001, 7_001, 15_000, 123_457] {
            let reported = psched_round_trip_us(us);
            assert!(reported == us || reported + 1 == us, "{us} -> {reported}");
            let declared = crate::netlink::tc_recipe_internals::psched_declared_us(reported);
            assert_eq!(psched_round_trip_us(declared), reported, "{us}");
        }
        // 31 ms in jiffies: itself at 1000 Hz, 32 ms at 250, 33.333 ms at
        // 300 and 40 ms at 100; never less than was asked, or another count.
        for (live, same) in [
            (31_000, true),
            (32_000, true),
            (33_333, true),
            (40_000, true),
            (30_000, false),
            (36_000, false),
        ] {
            assert_eq!(jiffies_reports(31_000, live), same, "{live}");
        }
        assert_eq!(fq_buckets_log(2048), 11);
        assert_eq!(fq_buckets_log(1500), 11);
        assert_eq!(fq_buckets_log(1), 0);
        // codel, fq and fq_pie as the kernel dumps them, at values that do
        // not land on its units: each reads back as a spec that matches.
        use crate::netlink::types::tc::qdisc::{codel::*, fq::*, fq_pie::*};
        let at_1 = |kind: &str, options: Vec<u8>| {
            let mut m = live(kind, Some(options));
            m.header.tcm_handle = TcHandle::major_only(1).as_raw();
            m
        };
        let attrs = |pairs: &[(u16, u32)]| -> Vec<u8> {
            pairs.iter().flat_map(|&(t, v)| attr_u32(t, v)).collect()
        };
        let echoes = [
            at_1(
                "codel",
                attrs(&[
                    (TCA_CODEL_TARGET, 2_999),
                    (TCA_CODEL_INTERVAL, 49_999),
                    (TCA_CODEL_LIMIT, 500),
                    (TCA_CODEL_ECN, 1),
                    (TCA_CODEL_CE_THRESHOLD, 1_999),
                ]),
            ),
            at_1(
                "fq",
                attrs(&[
                    (TCA_FQ_PLIMIT, 5_000),
                    (TCA_FQ_FLOW_PLIMIT, 50),
                    (TCA_FQ_QUANTUM, 3_000),
                    (TCA_FQ_INITIAL_QUANTUM, 15_000),
                    (TCA_FQ_RATE_ENABLE, 0),
                    (TCA_FQ_FLOW_MAX_RATE, 1_250_000),
                    (TCA_FQ_BUCKETS_LOG, 11),
                    (TCA_FQ_FLOW_REFILL_DELAY, 33_333),
                    (TCA_FQ_ORPHAN_MASK, 511),
                    (TCA_FQ_LOW_RATE_THRESHOLD, 12_500),
                    (TCA_FQ_CE_THRESHOLD, 3_000),
                    (TCA_FQ_TIMER_SLACK, 20_000),
                    (TCA_FQ_HORIZON, 5_000_000),
                ]),
            ),
            // No rate limit and no CE threshold, as a new fq has them.
            at_1(
                "fq",
                attrs(&[
                    (TCA_FQ_FLOW_MAX_RATE, u32::MAX),
                    (TCA_FQ_CE_THRESHOLD, u32::MAX),
                    (TCA_FQ_BUCKETS_LOG, 10),
                    (TCA_FQ_QUANTUM, 3_028),
                ]),
            ),
            at_1(
                "fq_pie",
                attrs(&[
                    (TCA_FQ_PIE_LIMIT, 5_000),
                    (TCA_FQ_PIE_FLOWS, 512),
                    (TCA_FQ_PIE_TARGET, 7_000),
                    (TCA_FQ_PIE_TUPDATE, 33_333),
                    (TCA_FQ_PIE_ALPHA, 3),
                    (TCA_FQ_PIE_BETA, 21),
                    (TCA_FQ_PIE_QUANTUM, 3_000),
                    (TCA_FQ_PIE_MEMORY_LIMIT, 1 << 24),
                    (TCA_FQ_PIE_ECN_PROB, 20),
                    (TCA_FQ_PIE_ECN, 1),
                    (TCA_FQ_PIE_BYTEMODE, 0),
                    (TCA_FQ_PIE_DQ_RATE_ESTIMATOR, 1),
                ]),
            ),
        ];
        for echo in &echoes {
            let spec = QdiscSpec::from_live(echo).unwrap_or_else(|| panic!("{:?} reads back", echo.kind()));
            assert!(spec.matches(echo), "{spec:?} does not match the qdisc it was read from");
        }
        // The unlimited fq's spec sets no rate, where a `u32::MAX` rate
        // would not survive JSON.
        let Some(QdiscSpec::Fq(open)) = QdiscSpec::from_live(&echoes[2]) else { panic!("an fq") };
        assert_eq!((open.maxrate, open.ce_threshold), (None, None));
        // A parameter the spec sets and the kernel has otherwise is seen.
        let fq = |f: fn(FqConfig) -> FqConfig| QdiscSpec::from(f(FqConfig::new()));
        assert!(fq(|c| c.refill_delay(Duration::from_millis(31))).matches(&echoes[1]));
        for differs in [
            fq(|c| c.refill_delay(Duration::from_millis(50))),
            fq(|c| c.maxrate(Rate::mbit(11))),
            fq(|c| c.buckets(1024)),
            fq(|c| c.pacing(true)),
            fq(|c| c.horizon_drop(true)),
            fq(|c| c.timer_slack(Duration::from_micros(21))),
            fq(|c| c.ce_threshold(Duration::from_millis(4))),
        ] {
            assert!(!differs.matches(&echoes[1]), "{differs:?} matched");
        }
    }

    /// #959: the spec read back from a live qdisc matches that qdisc, as
    /// `from_live` says. An fq_codel's times and a TBF's buckets come back
    /// rounded down to the kernel's ticks, and the rounded value sent again
    /// rounds down once more: every undo shrank them by a tick.
    #[test]
    fn a_spec_read_back_matches_the_qdisc_it_came_from() {
        use crate::netlink::types::tc::qdisc::fq_codel::{
            TCA_FQ_CODEL_CE_THRESHOLD, TCA_FQ_CODEL_INTERVAL, TCA_FQ_CODEL_TARGET,
        };
        let at_1 = |kind: &str, options: Vec<u8>| {
            let mut m = live(kind, Some(options));
            m.header.tcm_handle = TcHandle::major_only(1).as_raw();
            m
        };
        use crate::netlink::tc_recipe_internals::codel_round_trip_us;
        use crate::netlink::types::tc::qdisc::fq_codel::{
            TCA_FQ_CODEL_ECN, TCA_FQ_CODEL_FLOWS, TCA_FQ_CODEL_LIMIT, TCA_FQ_CODEL_QUANTUM,
        };
        let mut wrong: Vec<String> = Vec::new();
        // Times as codel echoes them: 20 ms comes back as 19999 µs.
        for us in [20_000, 100_000, 3_000, 5_000, 1, 1_000_000, 123_457] {
            let echoed = codel_round_trip_us(us);
            let mut opts = attr_u32(TCA_FQ_CODEL_TARGET, echoed);
            opts.extend(attr_u32(TCA_FQ_CODEL_INTERVAL, echoed));
            opts.extend(attr_u32(TCA_FQ_CODEL_CE_THRESHOLD, echoed));
            opts.extend(attr_u32(TCA_FQ_CODEL_LIMIT, 10_240));
            opts.extend(attr_u32(TCA_FQ_CODEL_FLOWS, 1_024));
            opts.extend(attr_u32(TCA_FQ_CODEL_QUANTUM, 1_514));
            opts.extend(attr_u32(TCA_FQ_CODEL_ECN, 1));
            let echo = at_1("fq_codel", opts);
            let spec = QdiscSpec::from_live(&echo).expect("an fq_codel");
            if !spec.matches(&echo) {
                wrong.push(format!("fq_codel {echoed} µs read back as {spec:?}"));
            }
        }
        // Rates where a tick is not a whole number of bytes: 300 mbit,
        // 10 gbit, 1 mbit, 30 gbit.
        for rate in [37_500_000, 1_250_000_000, 125_000, 3_750_000_000u32] {
            for (buffer, mtu) in [(409, 18), (26, 26), (1_000_003, 7), (5, 3)] {
                let echo = at_1("tbf", kernel_tbf_echo(rate, 65_536, buffer, mtu));
                let spec = QdiscSpec::from_live(&echo).expect("a tbf");
                if !spec.matches(&echo) {
                    wrong.push(format!("tbf {rate} B/s, {buffer}/{mtu} ticks read back as {spec:?}"));
                }
            }
        }
        assert!(wrong.is_empty(), "{} did not match:\n{}", wrong.len(), wrong.join("\n"));
    }
}
