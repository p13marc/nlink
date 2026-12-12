//! Regression tests for the qdisc, class and declared-tree findings of the
//! 2026-12-12 pre-release review (#1019).
//!
//! Each test states what should hold; the assertion a known bug breaks is a
//! `known_bug!` naming its issue. Where the finding is "differs from tc",
//! tc installs the same words on `d0` in the test and its answer is the
//! expectation: CI's tc is 6.1 and a developer's is newer.

use std::net::Ipv4Addr;
use std::time::Duration;

use nlink::netlink::Connection;
use nlink::netlink::Route;
use nlink::netlink::config::NetworkConfig;
use nlink::netlink::filter::{FwFilter, MatchallFilter, U32Filter};
use nlink::netlink::tc::{
    CakeConfig, ClsactConfig, DrrClassConfig, DrrConfig, EtfConfig, EtsConfig, FqPieConfig,
    HhfConfig, HtbClassConfig, HtbQdiscConfig, IngressConfig, NetemConfig, NetemSlot, QdiscConfig,
    QfqClassConfig, TbfConfig,
};
use nlink::{Bytes, EthProto, FilterPriority, Rate, TcHandle};

use crate::common::TestNamespace;
use crate::common::converge::{
    assert_converges, assert_transition, assert_transition_with_previous, case,
};
use crate::common::known_bug::said;

fn h(major: u16, minor: u16) -> TcHandle {
    TcHandle::new(major, minor)
}

/// `tc -d <what> show dev <dev>` inside `ns`.
fn tc_show(ns: &TestNamespace, what: &str, dev: &str) -> String {
    ns.exec("tc", &["-d", what, "show", "dev", dev])
        .unwrap_or_else(|e| panic!("tc {what} show dev {dev}: {e}"))
}

/// The word after `key` in `text`.
fn word_after(text: &str, key: &str) -> Option<String> {
    let mut words = text.split_whitespace();
    words.find(|w| *w == key)?;
    words.next().map(str::to_string)
}

/// A namespace with two dummies up: `d0` for tc, `d1` for nlink.
fn two_dummies(name: &str) -> nlink::Result<(TestNamespace, Connection<Route>)> {
    let ns = TestNamespace::new(name)?;
    for dev in ["d0", "d1"] {
        ns.exec("ip", &["link", "add", dev, "type", "dummy"])?;
        ns.exec("ip", &["link", "set", dev, "up"])?;
    }
    let conn = ns.connection()?;
    Ok((ns, conn))
}

/// An HTB root on a dummy `d0`, the base of every declared tree here.
fn htb_base() -> NetworkConfig {
    NetworkConfig::new()
        .link("d0", |l| l.dummy().up())
        .qdisc("d0", |q| q.htb().default_class(0x10))
}

/// #949: adding a class that exists is refused, as `tc class add` refuses
/// it. Without `NLM_F_EXCL` the kernel changed the class in place.
#[tokio::test]
async fn adding_a_class_that_exists_is_refused() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("dummy", "sch_htb");
    let (ns, conn) = two_dummies("rg-classexcl")?;
    ns.exec(
        "tc",
        &["qdisc", "add", "dev", "d1", "root", "handle", "1:", "htb"],
    )?;
    conn.add_class(
        "d1",
        h(1, 0),
        h(1, 0x10),
        HtbClassConfig::new(Rate::mbit(1)),
    )
    .await?;

    let again = conn
        .add_class(
            "d1",
            h(1, 0),
            h(1, 0x10),
            HtbClassConfig::new(Rate::mbit(50)),
        )
        .await;

    let rate = word_after(&tc_show(&ns, "class", "d1"), "rate");
    assert!(
        again.as_ref().is_err_and(|e| e.is_already_exists()) && rate.as_deref() == Some("1Mbit"),
        "a second add of class 1:10 is refused and the class keeps 1Mbit (got {}, rate {rate:?})",
        said(&again)
    );

    // What an upsert calls instead.
    conn.replace_class(
        "d1",
        h(1, 0),
        h(1, 0x10),
        HtbClassConfig::new(Rate::mbit(50)),
    )
    .await?;
    let rate = word_after(&tc_show(&ns, "class", "d1"), "rate");
    assert_eq!(rate.as_deref(), Some("50Mbit"), "replace_class updates it");
    Ok(())
}

/// #949: adding a filter that exists is refused, as `tc filter add` refuses
/// it. An fw filter's handle is its mark, so a second add for the same mark
/// found the first and, without `NLM_F_EXCL`, retargeted it.
#[tokio::test]
async fn adding_a_filter_that_exists_is_refused() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("dummy", "sch_htb", "cls_fw");
    let (ns, conn) = two_dummies("rg-filterexcl")?;
    ns.exec(
        "tc",
        &["qdisc", "add", "dev", "d1", "root", "handle", "1:", "htb"],
    )?;
    for minor in [0x10, 0x20] {
        conn.add_class(
            "d1",
            h(1, 0),
            h(1, minor),
            HtbClassConfig::new(Rate::mbit(1)),
        )
        .await?;
    }
    let mark = Some(TcHandle::from_raw(5));
    let prio = FilterPriority::new(3);
    conn.add_filter_full(
        "d1",
        h(1, 0),
        mark,
        EthProto::IP,
        prio,
        FwFilter::new().classid(h(1, 0x10)),
    )
    .await?;

    let again = conn
        .add_filter_full(
            "d1",
            h(1, 0),
            mark,
            EthProto::IP,
            prio,
            FwFilter::new().classid(h(1, 0x20)),
        )
        .await;

    let target = word_after(&tc_show(&ns, "filter", "d1"), "classid");
    assert!(
        again.as_ref().is_err_and(|e| e.is_already_exists()) && target.as_deref() == Some("1:10"),
        "a second add of mark 5 is refused and it still selects 1:10 (got {}, classid {target:?})",
        said(&again)
    );

    // What an upsert calls instead.
    conn.replace_filter_full(
        "d1",
        h(1, 0),
        mark,
        EthProto::IP,
        prio,
        FwFilter::new().classid(h(1, 0x20)),
    )
    .await?;
    let target = word_after(&tc_show(&ns, "filter", "d1"), "classid");
    assert_eq!(target.as_deref(), Some("1:20"), "replace_filter updates it");
    Ok(())
}

/// The words of class `classid`'s line in `tc -d class show dev <dev>` that
/// follow each of `keys`.
fn class_words(ns: &TestNamespace, dev: &str, classid: &str, keys: &[&str]) -> Vec<Option<String>> {
    let text = tc_show(ns, "class", dev);
    let line = text
        .lines()
        .find(|l| l.split_whitespace().nth(2) == Some(classid))
        .unwrap_or_else(|| panic!("no class {classid} on {dev}: {text}"));
    keys.iter().map(|k| word_after(line, k)).collect()
}

/// #950: a declared class that drops its `prio`, ceil burst and quantum
/// goes back to what a class made without them has. The diff read an unset
/// field as "anything", so dropping one converged with the old value still
/// in the kernel. The expectation is the class tc makes on `d1`.
#[tokio::test]
async fn a_declared_class_that_drops_its_prio_goes_back_to_the_default() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("dummy", "sch_htb");
    let (ns, _conn) = two_dummies("rg-classprio")?;
    ns.exec(
        "tc",
        &["qdisc", "add", "dev", "d1", "root", "handle", "1:", "htb"],
    )?;
    ns.exec(
        "tc",
        &[
            "class", "add", "dev", "d1", "parent", "1:", "classid", "1:10", "htb", "rate", "1mbit",
        ],
    )?;
    let with = htb_base().tc("d0", |t| {
        t.class(
            h(1, 0),
            h(1, 0x10),
            HtbClassConfig::new(Rate::mbit(1))
                .prio(3)
                .cburst(Bytes::kb(64))
                .quantum(5000),
        )
    });
    let without = htb_base().tc("d0", |t| {
        t.class(h(1, 0), h(1, 0x10), HtbClassConfig::new(Rate::mbit(1)))
    });
    let keys = ["prio", "quantum", "cburst"];
    assert_transition(&ns, &[with, without], false, async |i, _conn| {
        let have = class_words(&ns, "d0", "1:10", &keys);
        if i == 0 {
            let cburst = have[2].as_deref().unwrap_or_default();
            if have[0].as_deref() != Some("3")
                || have[1].as_deref() != Some("5000")
                || !cburst.starts_with("64000b")
            {
                return Err(format!("1:10's {keys:?} are {have:?}, want 3, 5000, 64000b"));
            }
            return Ok(());
        }
        let want = class_words(&ns, "d1", "1:10", &keys);
        if have != want {
            return Err(format!("1:10's {keys:?} are {have:?}, want tc's {want:?}"));
        }
        Ok(())
    })
    .await
}

/// #950: a DRR quantum and a QFQ `lmax` (tc prints `maxpkt`) that a declaration drops go back
/// to what a class made without them has. No dump says what that default
/// is (the device's MTU plus its header), so the drop is seen against the
/// previous declaration. The expectation is the class tc makes on `d1`.
#[tokio::test]
async fn a_declared_drr_or_qfq_class_that_drops_its_size_goes_back_to_the_default()
-> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("dummy", "sch_drr", "sch_qfq");
    for (kind, key) in [("drr", "quantum"), ("qfq", "maxpkt")] {
        let (ns, _conn) = two_dummies(&format!("rg-{kind}drop"))?;
        ns.exec(
            "tc",
            &["qdisc", "add", "dev", "d1", "root", "handle", "1:", kind],
        )?;
        ns.exec(
            "tc",
            &["class", "add", "dev", "d1", "parent", "1:", "classid", "1:1", kind],
        )?;
        let tree = |sized: bool| {
            let base = NetworkConfig::new().link("d0", |l| l.dummy().up());
            let size = Bytes::new(3000);
            if kind == "drr" {
                let class = DrrClassConfig::new();
                base.qdisc("d0", |q| q.drr()).tc("d0", |t| {
                    t.class(h(1, 0), h(1, 1), if sized { class.quantum(size) } else { class })
                })
            } else {
                let class = QfqClassConfig::new();
                base.qdisc("d0", |q| q.qfq()).tc("d0", |t| {
                    t.class(h(1, 0), h(1, 1), if sized { class.lmax(size) } else { class })
                })
            }
        };
        assert_transition_with_previous(&ns, &[tree(true), tree(false)], async |i, _conn| {
            let have = class_words(&ns, "d0", "1:1", &[key]);
            let want = if i == 0 {
                vec![Some(if kind == "drr" { "3000b" } else { "3000" }.to_string())]
            } else {
                class_words(&ns, "d1", "1:1", &[key])
            };
            if have != want {
                return Err(format!("{kind} 1:1's {key} is {have:?}, want {want:?}"));
            }
            Ok(())
        })
        .await?;
    }
    Ok(())
}

/// #951: a filter can move off a class that the same apply removes. The
/// class was deleted before the filter was re-pointed, so the kernel
/// refused the delete as busy, on every apply.
#[tokio::test]
async fn a_filter_can_move_off_a_class_the_same_apply_removes() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("dummy", "sch_htb", "cls_matchall");
    let ns = TestNamespace::new("rg-repoint")?;
    let class = || HtbClassConfig::new(Rate::mbit(1));
    let v1 = htb_base().tc("d0", |t| {
        t.class(h(1, 0), h(1, 0x10), class())
            .class(h(1, 0), h(1, 0x20), class())
            .filter(
                h(1, 0),
                FilterPriority::new(2),
                EthProto::IP,
                MatchallFilter::new().classid(h(1, 0x20)),
            )
    });
    let v2 = htb_base().tc("d0", |t| {
        t.class(h(1, 0), h(1, 0x10), class()).filter(
            h(1, 0),
            FilterPriority::new(2),
            EthProto::IP,
            MatchallFilter::new().classid(h(1, 0x10)),
        )
    });
    assert_transition(&ns, &[v1, v2], false, async |i, _conn| {
        let has_class =
            |id: &str| tc_show(&ns, "class", "d0").contains(&format!("class htb {id} "));
        let target = word_after(&tc_show(&ns, "filter", "d0"), "flowid");
        let (gone, selects) = if i == 0 { (false, "1:20") } else { (true, "1:10") };
        if !has_class("1:10") || has_class("1:20") == gone || target.as_deref() != Some(selects) {
            return Err(format!(
                "1:10 present: {}, 1:20 present: {} (want {}), the filter selects {target:?} (want {selects})",
                has_class("1:10"),
                has_class("1:20"),
                !gone
            ));
        }
        Ok(())
    })
    .await
}

/// #952: a declared u32 filter converges. The diff compared the declared
/// filter with the automatic hash-table node a u32 dump lists first.
#[tokio::test]
async fn a_declared_u32_filter_converges() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("dummy", "sch_htb", "cls_u32");
    let ns = TestNamespace::new("rg-u32tree")?;
    let cfg = htb_base().tc("d0", |t| {
        t.class(h(1, 0), h(1, 0x10), HtbClassConfig::new(Rate::mbit(1)))
            .filter(
                h(1, 0),
                FilterPriority::new(1),
                EthProto::IP,
                U32Filter::new()
                    .match_dst_ipv4(Ipv4Addr::new(10, 0, 0, 1), 32)
                    .classid(h(1, 0x10)),
            )
    });
    // The same filter with another address: a change in place.
    let moved = htb_base().tc("d0", |t| {
        t.class(h(1, 0), h(1, 0x10), HtbClassConfig::new(Rate::mbit(1)))
            .filter(
                h(1, 0),
                FilterPriority::new(1),
                EthProto::IP,
                U32Filter::new()
                    .match_dst_ipv4(Ipv4Addr::new(10, 0, 0, 2), 32)
                    .classid(h(1, 0x10)),
            )
    });
    assert_transition(&ns, &[cfg, moved], false, async |i, _conn| {
        let filters = ns
            .exec("tc", &["filter", "show", "dev", "d0", "parent", "1:"])
            .map_err(|e| e.to_string())?;
        let key = if i == 0 { "0a000001/ffffffff" } else { "0a000002/ffffffff" };
        if filters.matches(" match ").count() != 1 || !filters.contains(key) {
            return Err(format!("want one u32 key, {key}: {filters}"));
        }
        Ok(())
    })
    .await
}

/// #953: a declared netem with a zero jitter, a zero delay or a slot with
/// no delays converges. The kernel's zero read back as "unset" and never
/// equalled the declared `Some(0)`, so the qdisc was rewritten on every
/// apply.
#[tokio::test]
async fn a_declared_netem_with_zero_jitter_converges() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("dummy", "sch_netem");
    let netem = |cfg: NetemConfig| {
        NetworkConfig::new()
            .link("d1", |l| l.dummy().up())
            .qdisc("d1", |q| q.spec(cfg))
    };
    let ms = Duration::from_millis;
    assert_converges(
        "rg-netem0",
        vec![
            case(
                "delay 10ms 0ms",
                vec![netem(NetemConfig::new().delay(ms(10)).jitter(ms(0)))],
            ),
            case("delay 0ms", vec![netem(NetemConfig::new().delay(ms(0)))]),
            case(
                "delay 10ms slot 0 0",
                vec![netem(
                    NetemConfig::new()
                        .delay(ms(10))
                        .slot(NetemSlot::new(ms(0), ms(0))),
                )],
            ),
            // A jitter that goes to zero in place is still a change.
            case(
                "delay 10ms 5ms, then 10ms 0ms",
                vec![
                    netem(NetemConfig::new().delay(ms(10)).jitter(ms(5))),
                    netem(NetemConfig::new().delay(ms(10)).jitter(ms(0))),
                ],
            )
            .check(|ns| {
                let shown = tc_show(ns, "qdisc", "d1");
                match word_after(&shown, "delay").as_deref() {
                    Some("10ms") if !shown.contains("5ms") => Ok(()),
                    _ => Err(format!("want delay 10ms and no jitter: {shown}")),
                }
            }),
        ],
    )
    .await
}

/// Add `first` at the root of `d1`, then replace it with `second`; the
/// replace's result and what `tc -d qdisc show` then prints. The qdisc is
/// removed again.
async fn add_then_replace<C: QdiscConfig>(
    ns: &TestNamespace,
    conn: &Connection<Route>,
    first: C,
    second: C,
) -> nlink::Result<(nlink::Result<()>, String)> {
    conn.add_qdisc("d1", first).await?;
    let replaced = conn.replace_qdisc("d1", second).await;
    let shown = tc_show(ns, "qdisc", "d1");
    conn.del_qdisc("d1", TcHandle::ROOT).await?;
    Ok((replaced, shown))
}

/// #954: replacing a qdisc with one of its own kind succeeds. A kind with
/// no options (drr) was sent an empty options nest, which the kernel reads
/// as a change it cannot do; fq_pie's `flows` cannot be changed in place;
/// and etf has no change operation, where the method promises a recreate.
/// `tc::every_qdisc_kind_replaces_itself` does this for every kind.
#[tokio::test]
async fn replacing_a_qdisc_with_one_of_its_own_kind_succeeds() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("dummy", "sch_drr", "sch_fq_pie", "sch_etf", "sch_ingress");
    let (ns, conn) = two_dummies("rg-replace")?;

    // tc's own replace of a drr over a drr works: that is the expectation.
    ns.exec("tc", &["qdisc", "replace", "dev", "d0", "root", "drr"])?;
    ns.exec("tc", &["qdisc", "replace", "dev", "d0", "root", "drr"])?;
    let (drr, _) = add_then_replace(
        &ns,
        &conn,
        DrrConfig::parse_params(&[])?,
        DrrConfig::parse_params(&[])?,
    )
    .await?;
    assert!(
        drr.is_ok(),
        "a drr replaces a drr, as with tc (got {})",
        said(&drr)
    );

    let flows = || FqPieConfig::parse_params(&["flows", "1024"]);
    let (fq_pie, _) = add_then_replace(&ns, &conn, flows()?, flows()?).await?;
    assert!(
        fq_pie.is_ok(),
        "an fq_pie with `flows 1024` replaces one with the same flows (got {})",
        said(&fq_pie)
    );
    // Another `flows` needs a new qdisc, and gets one.
    let (resized, shown) = add_then_replace(
        &ns,
        &conn,
        flows()?,
        FqPieConfig::parse_params(&["flows", "512"])?,
    )
    .await?;
    let now = word_after(&shown, "flows");
    assert!(
        resized.is_ok() && now.as_deref() == Some("512"),
        "an fq_pie replace with other flows takes effect (got {}, flows {now:?})",
        said(&resized)
    );

    let etf = |delta| EtfConfig::parse_params(&["clockid", "CLOCK_TAI", "delta", delta]);
    let (replaced, shown) = add_then_replace(&ns, &conn, etf("100000")?, etf("200000")?).await?;
    let delta = word_after(&shown, "delta");
    assert!(
        replaced.is_ok() && delta.as_deref() == Some("200000"),
        "an etf replace with another delta takes effect (got {}, delta {delta:?})",
        said(&replaced)
    );

    // The short form puts a clsact at its hook, not at the root, over
    // nothing, over itself and over an ingress.
    let hook = || tc_show(&ns, "qdisc", "d1");
    for step in ["over nothing", "over a clsact"] {
        let replaced = conn.replace_qdisc("d1", ClsactConfig::new()).await;
        assert!(
            replaced.is_ok() && hook().contains("qdisc clsact ffff:"),
            "replace_qdisc installs a clsact {step} (got {}): {}",
            said(&replaced),
            hook()
        );
    }
    conn.del_qdisc("d1", TcHandle::INGRESS).await?;
    conn.add_qdisc("d1", IngressConfig::new()).await?;
    let replaced = conn.replace_qdisc("d1", ClsactConfig::new()).await;
    assert!(
        replaced.is_ok() && hook().contains("qdisc clsact ffff:"),
        "replace_qdisc puts a clsact over an ingress (got {}): {}",
        said(&replaced),
        hook()
    );
    Ok(())
}

/// #955: an `ets` with no `bands` gets as many bands as its `strict` and
/// `quanta` imply, as tc-ets(8) says and tc does.
#[tokio::test]
async fn an_ets_without_bands_gets_the_bands_tc_infers() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("dummy", "sch_ets");
    let (ns, conn) = two_dummies("rg-ets")?;
    let words = [
        "strict", "3", "quanta", "3500", "3000", "2500", "priomap", "0", "1", "1", "1", "2", "3",
        "4", "5",
    ];
    let mut tc_args = vec!["qdisc", "add", "dev", "d0", "root", "ets"];
    tc_args.extend_from_slice(&words);
    ns.exec("tc", &tc_args)?;
    let by_tc = word_after(&tc_show(&ns, "qdisc", "d0"), "bands");
    assert!(
        by_tc.is_some(),
        "tc installed the line and reports its bands"
    );

    let added = conn.add_qdisc("d1", EtsConfig::parse_params(&words)?).await;

    let by_nlink = word_after(&tc_show(&ns, "qdisc", "d1"), "bands");
    assert!(
        added.is_ok() && by_nlink == by_tc,
        "the line installs with tc's band count (tc {by_tc:?}; nlink {}, bands {by_nlink:?})",
        said(&added)
    );
    Ok(())
}

/// #956: classes under a declared classful leaf are installed. Every class
/// was added before any leaf was set, so a class whose qdisc is a leaf had
/// no qdisc to go under. The second step moves the class holding the leaf,
/// which makes it again, and what is under the leaf has to come back.
#[tokio::test]
async fn classes_under_a_declared_classful_leaf_are_installed() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("dummy", "sch_htb", "cls_matchall");
    let ns = TestNamespace::new("rg-leafclass")?;
    let class = || HtbClassConfig::new(Rate::mbit(1));
    let nested = |t: nlink::netlink::config::TcBuilder, under: TcHandle| {
        t.class(under, h(1, 0x10), class())
            .leaf(h(1, 0x10), h(0x10, 0), HtbQdiscConfig::new())
            .class(h(0x10, 0), h(0x10, 1), class())
            .class(h(0x10, 1), h(0x10, 2), class())
            .filter(
                h(0x10, 0),
                FilterPriority::new(1),
                EthProto::IP,
                MatchallFilter::new().classid(h(0x10, 2)),
            )
    };
    let flat = htb_base().tc("d0", |t| nested(t, h(1, 0)));
    let moved = htb_base().tc("d0", |t| nested(t.class(h(1, 0), h(1, 1), class()), h(1, 1)));
    assert_transition(&ns, &[flat, moved], false, async |i, _conn| {
        let classes = tc_show(&ns, "class", "d0");
        let filters = ns
            .exec("tc", &["filter", "show", "dev", "d0", "parent", "10:"])
            .map_err(|e| e.to_string())?;
        let top = if i == 0 { "class htb 1:10 root " } else { "class htb 1:10 parent 1:1 " };
        for want in [top, "class htb 10:1 root ", "class htb 10:2 parent 10:1 "] {
            if !classes.contains(want) {
                return Err(format!("no `{want}`: {classes}"));
            }
        }
        if !filters.contains("matchall") {
            return Err(format!("no matchall at 10: {filters}"));
        }
        Ok(())
    })
    .await
}

/// The options of `dev`'s root qdisc as `tc -d -j` lists them.
fn root_options(ns: &TestNamespace, dev: &str) -> serde_json::Value {
    let out = ns
        .exec("tc", &["-d", "-j", "qdisc", "show", "dev", dev, "root"])
        .unwrap_or_else(|e| panic!("tc qdisc show dev {dev}: {e}"));
    let mut listed: serde_json::Value =
        serde_json::from_str(&out).unwrap_or_else(|e| panic!("tc -j: {e}: {out}"));
    listed[0]["options"].take()
}

/// #957: a cake or hhf replaced by a config that sets nothing reads as a
/// fresh one does, as the fields' docs say (`None` is the default). The
/// kernel keeps every attribute a change does not send; a fresh
/// `tc qdisc add` on `d0` says what unset is.
#[tokio::test]
async fn a_cake_replace_without_a_bandwidth_clears_the_bandwidth() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("dummy", "sch_cake", "sch_hhf");
    let (ns, conn) = two_dummies("rg-cake")?;
    ns.exec("tc", &["qdisc", "add", "dev", "d0", "root", "cake"])?;
    let fresh = root_options(&ns, "d0");
    let mut failed = Vec::new();
    for line in [
        "bandwidth 10mbit",
        "bandwidth 50mbit diffserv4 nat wash ack-filter",
        "rtt 50ms overhead 18 mpu 64 atm",
        "bandwidth 10mbit docsis ingress",
        "dual-srchost memlimit 4mb fwmark 0xff",
        "bandwidth 20mbit raw",
    ] {
        let words: Vec<&str> = line.split_whitespace().collect();
        conn.add_qdisc("d1", CakeConfig::parse_params(&words)?)
            .await?;
        let set = root_options(&ns, "d1");
        assert_ne!(set, fresh, "`{line}` reached the kernel");
        conn.replace_qdisc("d1", CakeConfig::parse_params(&[])?)
            .await?;
        let now = root_options(&ns, "d1");
        if now != fresh {
            failed.push(format!("cake {line}:\n  fresh: {fresh}\n  now:   {now}"));
        }
        // And the other way: the line over a bare cake is the line.
        conn.replace_qdisc("d1", CakeConfig::parse_params(&words)?)
            .await?;
        let again = root_options(&ns, "d1");
        if again != set {
            failed.push(format!("cake {line}, replaced back:\n  added:    {set}\n  replaced: {again}"));
        }
        conn.del_qdisc("d1", TcHandle::ROOT).await?;
    }

    // hhf, but for its quantum: the default is the device's MTU plus its
    // header, which nothing reports, so an unset quantum is left alone.
    ns.exec("tc", &["qdisc", "replace", "dev", "d0", "root", "hhf"])?;
    let fresh = root_options(&ns, "d0");
    let line = "limit 500 hh_limit 1024 reset_timeout 80ms admit_bytes 65536 evict_timeout 2s non_hh_weight 4";
    let words: Vec<&str> = line.split_whitespace().collect();
    conn.add_qdisc("d1", HhfConfig::parse_params(&words)?)
        .await?;
    assert_ne!(root_options(&ns, "d1"), fresh, "`{line}` reached the kernel");
    conn.replace_qdisc("d1", HhfConfig::parse_params(&[])?)
        .await?;
    let now = root_options(&ns, "d1");
    if now != fresh {
        failed.push(format!("hhf {line}:\n  fresh: {fresh}\n  now:   {now}"));
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
    Ok(())
}

/// Install `words` through tc on `d0` and `config` on `d1`, and return the
/// word after `key` in each one's `tc -d qdisc show`.
///
/// #958's third row, a bare netem time, has no test: tc 6.1 (CI's) reads
/// `netem delay 100` as microseconds, as nlink does, and newer tc reads
/// nanoseconds, so which answer is right depends on the tc at hand.
async fn tc_and_nlink(
    ns: &TestNamespace,
    conn: &Connection<Route>,
    words: &[&str],
    config: impl QdiscConfig,
    key: &str,
) -> nlink::Result<(Option<String>, Option<String>)> {
    let mut tc_args = vec!["qdisc", "add", "dev", "d0", "root"];
    tc_args.extend_from_slice(words);
    ns.exec("tc", &tc_args)?;
    conn.add_qdisc("d1", config).await?;
    let by_tc = word_after(&tc_show(ns, "qdisc", "d0"), key);
    let by_nlink = word_after(&tc_show(ns, "qdisc", "d1"), key);
    assert!(
        by_tc.is_some(),
        "tc reports `{key}` for `{}`",
        words.join(" ")
    );
    Ok((by_tc, by_nlink))
}

/// #958: a size written with a bit suffix is the size tc reads. iproute2's
/// `get_size` reads `kbit` as 1024/8 bytes; nlink read 1000/8.
#[tokio::test]
async fn a_size_with_a_bit_suffix_is_the_size_tc_reads() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("dummy", "sch_tbf");
    let (ns, conn) = two_dummies("rg-sizebits")?;
    let words = ["rate", "1mbit", "burst", "10kbit", "limit", "20kb"];
    let config = TbfConfig::parse_params(&words)?;
    let (by_tc, by_nlink) = tc_and_nlink(
        &ns,
        &conn,
        &["tbf", "rate", "1mbit", "burst", "10kbit", "limit", "20kb"],
        config,
        "burst",
    )
    .await?;
    known_bug!(
        958,
        by_nlink == by_tc,
        "`tbf burst 10kbit` is tc's burst (tc {by_tc:?}, nlink {by_nlink:?})"
    );
    Ok(())
}

/// #958: cake's `fwmark` is read in the base tc reads it in (base 0: `16`
/// is sixteen). nlink read it as hex whatever the prefix.
#[tokio::test]
async fn a_cake_fwmark_is_read_in_the_base_tc_reads_it_in() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("dummy", "sch_cake");
    let (ns, conn) = two_dummies("rg-cakemark")?;
    let config = CakeConfig::parse_params(&["fwmark", "16"])?;
    let (by_tc, by_nlink) =
        tc_and_nlink(&ns, &conn, &["cake", "fwmark", "16"], config, "fwmark").await?;
    known_bug!(
        958,
        by_nlink == by_tc,
        "`cake fwmark 16` is tc's mask (tc {by_tc:?}, nlink {by_nlink:?})"
    );
    Ok(())
}
