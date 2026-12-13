//! codel, fq, fq_pie and cake as declarations (#1000).
//!
//! tc is the oracle: every step is declared on `d0` and installed with
//! tc's own words on `d1`, and `tc -d qdisc show` must print the two
//! alike. That holds under any tc that knows the words, where a table of
//! expected values would follow one version's output.

use std::time::Duration;

use nlink::netlink::config::NetworkConfig;
use nlink::netlink::tc::{
    CakeAckFilter, CakeAtmMode, CakeConfig, CakeDiffserv, CakeFlowMode, CodelConfig, FqConfig,
    FqPieConfig, NetemConfig,
};
use nlink::netlink::tc_spec::QdiscSpec;
use nlink::{Bytes, Packets, Percent, Rate};

use crate::common::TestNamespace;
use crate::common::converge::assert_transition;

const MS: fn(u64) -> Duration = Duration::from_millis;

/// Two dummies up, plus `spec` at `d0`'s root.
fn declared(spec: QdiscSpec) -> NetworkConfig {
    NetworkConfig::new()
        .link("d0", |l| l.dummy().up())
        .link("d1", |l| l.dummy().up())
        .qdisc("d0", move |q| q.spec(spec))
}

/// `dev`'s root qdisc as `tc -d` prints it, without the handle.
fn shown(ns: &TestNamespace, dev: &str) -> Result<String, String> {
    let out = ns
        .exec("tc", &["-d", "qdisc", "show", "dev", dev, "root"])
        .map_err(|e| e.to_string())?;
    let line = out.lines().next().unwrap_or_default();
    // "qdisc <kind> <handle>: root refcnt 2 <options>"
    let mut words = line.split_whitespace();
    let kind = words.nth(1).unwrap_or_default().to_string();
    let rest: Vec<&str> = words.skip(1).collect();
    Ok(format!("{kind} {}", rest.join(" ")))
}

/// Apply each `(spec, tc words)` step in order on `d0`; after each, a
/// fresh qdisc tc makes from the words on `d1` must print the same. A
/// step with no words is one tc cannot write, and only has to converge.
async fn steps_install_as_tcs(name: &str, steps: Vec<(QdiscSpec, &'static str)>) -> nlink::Result<()> {
    let ns = TestNamespace::new(name)?;
    let (specs, lines): (Vec<_>, Vec<_>) = steps.into_iter().unzip();
    let configs: Vec<NetworkConfig> = specs.into_iter().map(declared).collect();
    assert_transition(&ns, &configs, false, async |i, _conn| {
        if lines[i].is_empty() {
            return Ok(());
        }
        let _ = ns.exec("tc", &["qdisc", "del", "dev", "d1", "root"]);
        let mut add = vec!["qdisc", "add", "dev", "d1", "root"];
        add.extend(lines[i].split_whitespace());
        ns.exec("tc", &add).map_err(|e| format!("tc {}: {e}", lines[i]))?;
        let (nlink, tc) = (shown(&ns, "d0")?, shown(&ns, "d1")?);
        if nlink != tc {
            return Err(format!("step {i} `{}`:\n  nlink: {nlink}\n  tc:    {tc}", lines[i]));
        }
        Ok(())
    })
    .await
}

/// Every codel field, changed in place.
#[tokio::test]
async fn a_declared_codel_changes_in_place() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("dummy", "sch_codel");
    steps_install_as_tcs(
        "dq-codel",
        vec![
            (
                CodelConfig::new()
                    .limit(Packets::new(500))
                    .target(MS(3))
                    .interval(MS(50))
                    .ecn(true)
                    .ce_threshold(MS(2))
                    .into(),
                "codel limit 500 target 3ms interval 50ms ecn ce_threshold 2ms",
            ),
            (
                CodelConfig::new()
                    .limit(Packets::new(800))
                    .target(MS(7))
                    .interval(MS(120))
                    .ecn(false)
                    .ce_threshold(MS(4))
                    .into(),
                "codel limit 800 target 7ms interval 120ms noecn ce_threshold 4ms",
            ),
        ],
    )
    .await
}

/// Every fq field, changed in place. The refill delay is kept in jiffies,
/// so 30 ms reads back as more at some tick rates.
#[tokio::test]
async fn a_declared_fq_changes_in_place() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("dummy", "sch_fq");
    steps_install_as_tcs(
        "dq-fq",
        vec![
            (
                FqConfig::new()
                    .limit(Packets::new(5000))
                    .flow_limit(Packets::new(50))
                    .quantum(3000)
                    .initial_quantum(15000)
                    .maxrate(Rate::mbit(10))
                    .low_rate_threshold(Rate::kbit(100))
                    .refill_delay(MS(30))
                    .orphan_mask(511)
                    .ce_threshold(MS(3))
                    .pacing(false)
                    .buckets(2048)
                    .horizon(Duration::from_secs(5))
                    .horizon_drop(false)
                    .timer_slack(Duration::from_micros(20))
                    .into(),
                "fq limit 5000 flow_limit 50 quantum 3000 initial_quantum 15000 maxrate 10mbit \
                 low_rate_threshold 100kbit refill_delay 30ms orphan_mask 511 ce_threshold 3ms \
                 nopacing buckets 2048 horizon 5s horizon_cap timer_slack 20us",
            ),
            (
                FqConfig::new()
                    .limit(Packets::new(7000))
                    .flow_limit(Packets::new(70))
                    .quantum(6000)
                    .initial_quantum(30000)
                    .maxrate(Rate::mbit(20))
                    .low_rate_threshold(Rate::kbit(200))
                    .refill_delay(MS(55))
                    .orphan_mask(255)
                    .ce_threshold(MS(6))
                    .pacing(true)
                    .buckets(4096)
                    .horizon(Duration::from_secs(8))
                    .horizon_drop(true)
                    .timer_slack(Duration::from_micros(40))
                    .into(),
                "fq limit 7000 flow_limit 70 quantum 6000 initial_quantum 30000 maxrate 20mbit \
                 low_rate_threshold 200kbit refill_delay 55ms orphan_mask 255 ce_threshold 6ms \
                 pacing buckets 4096 horizon 8s horizon_drop timer_slack 40us",
            ),
        ],
    )
    .await
}

/// Every fq_pie field, changed in place; `flows`, which only creation
/// takes, makes the last step a new qdisc. A flag left out is off.
#[tokio::test]
async fn a_declared_fq_pie_changes_in_place() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("dummy", "sch_fq_pie");
    steps_install_as_tcs(
        "dq-fqpie",
        vec![
            (
                FqPieConfig::new()
                    .limit(Packets::new(5000))
                    .flows(512)
                    .target(MS(10))
                    .tupdate(MS(30))
                    .alpha(3)
                    .beta(21)
                    .quantum(Bytes::new(3000))
                    .memory_limit(Bytes::mib(16))
                    .ecn_prob(Percent::new(20.0))
                    .ecn(true)
                    .bytemode(true)
                    .dq_rate_estimator(true)
                    .into(),
                "fq_pie limit 5000 flows 512 target 10ms tupdate 30ms alpha 3 beta 21 quantum 3000 \
                 memory_limit 16mb ecn_prob 20 ecn bytemode dq_rate_estimator",
            ),
            (
                FqPieConfig::new()
                    .limit(Packets::new(6000))
                    .flows(512)
                    .target(Duration::from_micros(7001))
                    .tupdate(MS(45))
                    .alpha(4)
                    .beta(25)
                    .quantum(Bytes::new(1514))
                    .memory_limit(Bytes::mib(8))
                    .ecn_prob(Percent::new(30.0))
                    .into(),
                "fq_pie limit 6000 flows 512 target 7001us tupdate 45ms alpha 4 beta 25 quantum 1514 \
                 memory_limit 8mb ecn_prob 30 noecn nobytemode no_dq_rate_estimator",
            ),
            (
                FqPieConfig::new().limit(Packets::new(6000)).flows(256).into(),
                "fq_pie limit 6000 flows 256",
            ),
        ],
    )
    .await
}

/// Every cake field, changed in place, and then left out: a parameter
/// the declaration no longer sets goes back to the kernel's default.
#[tokio::test]
async fn a_declared_cake_changes_in_place_and_back_to_defaults() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("dummy", "sch_cake");
    steps_install_as_tcs(
        "dq-cake",
        vec![
            (
                CakeConfig::new()
                    .bandwidth(Rate::mbit(10))
                    .rtt(MS(50))
                    .overhead(20)
                    .mpu(64)
                    .memory_limit(Bytes::mib(4))
                    .fwmark(0xff)
                    .diffserv_mode(CakeDiffserv::Diffserv4)
                    .flow_mode(CakeFlowMode::DualSrchost)
                    .atm_mode(CakeAtmMode::Atm)
                    .ack_filter(CakeAckFilter::Filter)
                    .nat(true)
                    .wash(true)
                    .split_gso(false)
                    .into(),
                "cake bandwidth 10mbit rtt 50ms overhead 20 mpu 64 memlimit 4mb fwmark 0xff diffserv4 \
                 dual-srchost atm ack-filter nat wash no-split-gso",
            ),
            (
                CakeConfig::new()
                    .bandwidth(Rate::mbit(25))
                    .rtt(MS(80))
                    .overhead(-4)
                    .mpu(72)
                    .memory_limit(Bytes::mib(2))
                    .fwmark(0xf0)
                    .diffserv_mode(CakeDiffserv::Besteffort)
                    .flow_mode(CakeFlowMode::Hosts)
                    .atm_mode(CakeAtmMode::Ptm)
                    .ack_filter(CakeAckFilter::Aggressive)
                    .ingress(true)
                    .into(),
                "cake bandwidth 25mbit rtt 80ms overhead -4 mpu 72 memlimit 2mb fwmark 0xf0 besteffort \
                 hosts ptm ack-filter-aggressive ingress",
            ),
            // Nothing set: every parameter is the kernel's again.
            (CakeConfig::new().into(), "cake"),
            // Raw mode over an overhead, which tc's `raw` cannot keep: it
            // sends an overhead of 0 with it.
            (CakeConfig::new().overhead(18).raw(true).into(), ""),
            (CakeConfig::new().raw(true).into(), "cake raw"),
            (CakeConfig::new().overhead(18).into(), "cake overhead 18"),
            (CakeConfig::new().unlimited().autorate(true).into(), "cake unlimited autorate-ingress"),
        ],
    )
    .await
}

/// A second apply of the same declaration changes nothing for any of the
/// four kinds, set or not, and each declares through JSON as well.
#[tokio::test]
async fn the_new_kinds_converge_bare_and_from_json() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("dummy", "sch_codel", "sch_fq", "sch_fq_pie", "sch_cake");
    let ns = TestNamespace::new("dq-json")?;
    let from_json = |json: &str| -> QdiscSpec {
        serde_json::from_str(json).unwrap_or_else(|e| panic!("{json}: {e}"))
    };
    let steps = vec![
        declared(CodelConfig::new().into()),
        declared(from_json(r#"{"codel": {"target": "3ms", "limit": 300, "ecn": true}}"#)),
        declared(FqConfig::new().into()),
        declared(from_json(r#"{"fq": {"maxrate": "5mbit", "refill_delay": "30ms", "pacing": false}}"#)),
        declared(FqPieConfig::new().into()),
        declared(from_json(r#"{"fq_pie": {"target": "12ms", "tupdate": "30ms", "ecn": true}}"#)),
        declared(CakeConfig::new().into()),
        declared(from_json(
            r#"{"cake": {"bandwidth": "8mbit", "flow_mode": "dual-dsthost", "diffserv": "diffserv8",
                "ack_filter": "ack-filter", "atm": "ptm", "overhead": 22, "split_gso": false}}"#,
        )),
    ];
    let lines = [
        "codel",
        "codel target 3ms limit 300 ecn",
        "fq",
        "fq maxrate 5mbit refill_delay 30ms nopacing",
        "fq_pie",
        "fq_pie target 12ms tupdate 30ms ecn",
        "cake",
        "cake bandwidth 8mbit dual-dsthost diffserv8 ack-filter ptm overhead 22 no-split-gso",
    ];
    assert_transition(&ns, &steps, false, async |i, _conn| {
        let _ = ns.exec("tc", &["qdisc", "del", "dev", "d1", "root"]);
        let mut add = vec!["qdisc", "add", "dev", "d1", "root"];
        add.extend(lines[i].split_whitespace());
        ns.exec("tc", &add).map_err(|e| format!("tc {}: {e}", lines[i]))?;
        let (nlink, tc) = (shown(&ns, "d0")?, shown(&ns, "d1")?);
        (nlink == tc)
            .then_some(())
            .ok_or_else(|| format!("step {i} `{}`:\n  nlink: {nlink}\n  tc:    {tc}", lines[i]))
    })
    .await
}

/// A qdisc of one of the four kinds that a declaration replaces comes
/// back from the undo as it was: the spec read from the live qdisc
/// carries every parameter.
#[tokio::test]
async fn a_replaced_qdisc_of_the_new_kinds_comes_back_from_its_undo() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("dummy", "sch_codel", "sch_fq", "sch_fq_pie", "sch_cake", "sch_netem");
    let ns = TestNamespace::new("dq-undo")?;
    let conn = ns.connection()?;
    let base = NetworkConfig::new().link("d0", |l| l.dummy().up()).link("d1", |l| l.dummy().up());
    assert!(base.apply(&conn).await?.is_success());
    let netem = declared(NetemConfig::new().delay(MS(5)).into());
    for line in [
        "codel limit 500 target 3ms interval 50ms ecn ce_threshold 2ms",
        "fq limit 5000 flow_limit 50 quantum 3000 initial_quantum 15000 maxrate 10mbit \
         low_rate_threshold 100kbit refill_delay 30ms orphan_mask 511 ce_threshold 3ms nopacing \
         buckets 2048 horizon 5s horizon_cap timer_slack 20us",
        "fq",
        "fq_pie limit 5000 flows 512 target 7001us tupdate 30ms alpha 3 beta 21 quantum 3000 \
         memory_limit 16mb ecn_prob 20 ecn bytemode dq_rate_estimator",
        "cake bandwidth 10mbit rtt 50ms overhead 20 mpu 64 memlimit 4mb fwmark 0xff diffserv4 \
         dual-srchost atm ack-filter nat wash no-split-gso",
        "cake overhead 18 raw",
        "cake",
    ] {
        let _ = ns.exec("tc", &["qdisc", "del", "dev", "d0", "root"]);
        let mut add = vec!["qdisc", "add", "dev", "d0", "root", "handle", "1:"];
        add.extend(line.split_whitespace());
        ns.exec("tc", &add)?;
        let before = shown(&ns, "d0").map_err(nlink::Error::invalid_message)?;
        let applied = netem.apply(&conn).await?;
        assert!(applied.is_success(), "{line}: {applied:?}");
        assert_eq!(applied.irreversible().count(), 0, "{line}: {:?}", applied.journal);
        let undone = applied.undo().apply(&conn, nlink::ExecOptions::new()).await?;
        assert!(undone.is_success(), "{line}: {undone:?}");
        let after = shown(&ns, "d0").map_err(nlink::Error::invalid_message)?;
        assert_eq!(after, before, "the undo put back another qdisc for `{line}`");
    }
    Ok(())
}
