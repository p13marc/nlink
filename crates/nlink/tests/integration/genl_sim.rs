//! Generic netlink families against simulated hardware (#977, #979):
//! `mac80211_hwsim` radios for nl80211 and hwsim itself, `netdevsim`
//! devices for devlink. Each value nlink reads or sets is checked against
//! what `iw` or `devlink` reads from the same device.
//!
//! Neither module is in the privileged CI lane's kernel, so these tests skip
//! there (`CI_SKIPS.txt`). `scripts/sim-lane.sh` builds a kernel with both
//! and runs them in a VM.

use std::time::Duration;

use nlink::Rate;
use nlink::netlink::genl::devlink::{
    ConfigMode, DevlinkEvent, DevlinkPortFunctionState, DevlinkRate, DevlinkRateType, HealthState,
    ParamData,
};
use nlink::netlink::genl::hwsim::NewRadio;
use nlink::netlink::genl::nl80211::PowerSaveState;
use nlink::netlink::{Connection, Devlink, Hwsim, Nl80211};

use crate::common::TestNamespace;
use crate::common::events::expect_event;

/// What a getter that reads one reply has to answer within (#977): the
/// old dump loop waited out the 30 s operation timeout.
const PROMPT: Duration = Duration::from_secs(1);

// =============================================================================
// mac80211_hwsim: nl80211 and hwsim
// =============================================================================

/// A hwsim radio created in `ns`. It goes when the connection that made it
/// closes, so a failing test does not leave it behind.
struct Radio {
    hwsim: Connection<Hwsim>,
    id: u32,
    /// Its wiphy's name. Wiphy names are global, so it carries the pid.
    name: String,
}

async fn radio(ns: &TestNamespace, tag: &str) -> nlink::Result<Radio> {
    let hwsim: Connection<Hwsim> = Connection::new_in_async(ns.name()).await?;
    let name = format!("nl{tag}{}", std::process::id());
    let id = hwsim
        .new_radio(NewRadio::new().name(&name).channels(2).destroy_on_close())
        .await?;
    Ok(Radio { hwsim, id, name })
}

/// The name of the interface the kernel gave `radio` by default.
async fn default_interface(nl: &Connection<Nl80211>, radio: &Radio) -> nlink::Result<String> {
    let phy = nl.get_phy_by_name(&radio.name).await?;
    let phy = phy.unwrap_or_else(|| panic!("no wiphy named {}", radio.name));
    let ifaces = nl.get_interfaces().await?;
    let iface = ifaces.into_iter().find(|i| i.wiphy == phy.index);
    let iface = iface.unwrap_or_else(|| panic!("{} has no interface", radio.name));
    Ok(iface.name.expect("an interface has a name"))
}

/// The global domain as `iw reg get` prints it: `country 00: DFS-UNSET`
/// after the `global` line, then one `\t(2402 - 2472 @ 40), ...` line per
/// rule, in MHz, up to a blank line.
fn iw_global_domain(out: &str) -> (String, Vec<(u32, u32, u32)>) {
    let mut lines = out.lines().skip_while(|l| l.trim() != "global").skip(1);
    let header = lines.next().unwrap_or_else(|| panic!("no global domain in:\n{out}"));
    let country = header
        .strip_prefix("country ")
        .and_then(|rest| rest.split(':').next())
        .unwrap_or_else(|| panic!("no country in {header:?}"))
        .to_string();
    let mut rules = Vec::new();
    for line in lines.take_while(|l| !l.trim().is_empty()) {
        // "(2402 - 2472 @ 40), (6, 20), (N/A)": the first group.
        let group = line.trim().trim_start_matches('(');
        let group = group.split(')').next().unwrap_or_default();
        let numbers: Vec<u32> = group
            .split(|c: char| !c.is_ascii_digit())
            .filter(|s| !s.is_empty())
            .map(|s| s.parse().expect("a number"))
            .collect();
        let [start, end, bw] = numbers[..] else {
            panic!("unexpected rule line {line:?}");
        };
        rules.push((start, end, bw));
    }
    (country, rules)
}

#[tokio::test]
async fn nl80211_reads_the_regulatory_domain_at_once_as_iw_does() -> nlink::Result<()> {
    nlink::require_root!();
    nlink::require_module!("mac80211_hwsim");

    let ns = TestNamespace::new("sim-reg")?;
    let _radio = radio(&ns, "reg").await?;
    let nl: Connection<Nl80211> = Connection::new_in_async(ns.name()).await?;

    // A doit gets one reply and no NLMSG_DONE: the getter must not wait
    // for one (#977).
    let domain = tokio::time::timeout(PROMPT, nl.get_regulatory())
        .await
        .expect("get_regulatory answers within a second")?;

    let (country, rules) = iw_global_domain(&ns.exec("iw", &["reg", "get"])?);
    assert_eq!(domain.country, country, "the global domain's country");
    let ours: Vec<(u32, u32, u32)> = domain
        .rules
        .iter()
        .map(|r| (r.start_freq_khz / 1000, r.end_freq_khz / 1000, r.max_bandwidth_khz / 1000))
        .collect();
    assert_eq!(ours, rules, "the global domain's rules, start - end @ bandwidth in MHz");
    Ok(())
}

#[tokio::test]
async fn nl80211_reads_and_sets_power_save_as_iw_does() -> nlink::Result<()> {
    nlink::require_root!();
    nlink::require_module!("mac80211_hwsim");

    let ns = TestNamespace::new("sim-ps")?;
    let radio = radio(&ns, "ps").await?;
    let nl: Connection<Nl80211> = Connection::new_in_async(ns.name()).await?;
    let iface = default_interface(&nl, &radio).await?;

    let iw = |ns: &TestNamespace| -> nlink::Result<String> {
        let out = ns.exec("iw", &["dev", &iface, "get", "power_save"])?;
        Ok(out.trim().to_string())
    };

    // The same exchange as get_regulatory's, on an interface (#977).
    let before = tokio::time::timeout(PROMPT, nl.get_power_save(&iface))
        .await
        .expect("get_power_save answers within a second")?;
    assert_eq!(before, PowerSaveState::Disabled);
    assert_eq!(iw(&ns)?, "Power save: off");

    // A -> B -> A, each step read back by both.
    for (on, state, said) in [
        (true, PowerSaveState::Enabled, "Power save: on"),
        (false, PowerSaveState::Disabled, "Power save: off"),
    ] {
        nl.set_power_save(&iface, on).await?;
        let read = tokio::time::timeout(PROMPT, nl.get_power_save(&iface))
            .await
            .expect("get_power_save answers within a second")?;
        assert_eq!(read, state, "after set_power_save({on})");
        assert_eq!(iw(&ns)?, said, "iw, after set_power_save({on})");
    }
    Ok(())
}

#[tokio::test]
async fn hwsim_radios_are_created_listed_and_deleted() -> nlink::Result<()> {
    nlink::require_root!();
    nlink::require_module!("mac80211_hwsim");

    let ns = TestNamespace::new("sim-radio")?;
    let nl: Connection<Nl80211> = Connection::new_in_async(ns.name()).await?;
    let first = radio(&ns, "a").await?;
    let second = radio(&ns, "b").await?;
    let hwsim = &first.hwsim;

    // Both are in this namespace, under the names they were given.
    let listed = hwsim.get_radio(first.id).await?.expect("the first radio");
    assert_eq!(listed.id, first.id);
    assert_eq!(listed.name.as_deref(), Some(first.name.as_str()));
    assert_eq!(listed.channels, Some(2));
    let ids: Vec<u32> = hwsim.get_radios().await?.iter().map(|r| r.id).collect();
    assert!(ids.contains(&first.id) && ids.contains(&second.id), "{ids:?}");
    for name in [&first.name, &second.name] {
        assert!(nl.get_phy_by_name(name).await?.is_some(), "a wiphy named {name}");
    }

    // One by id, one by name; a radio that is gone reads as None.
    hwsim.del_radio(first.id).await?;
    hwsim.del_radio_by_name(&second.name).await?;
    for (id, name) in [(first.id, &first.name), (second.id, &second.name)] {
        assert!(hwsim.get_radio(id).await?.is_none(), "radio {id} is gone");
        assert!(nl.get_phy_by_name(name).await?.is_none(), "wiphy {name} is gone");
    }
    let ids: Vec<u32> = hwsim.get_radios().await?.iter().map(|r| r.id).collect();
    assert!(!ids.contains(&first.id) && !ids.contains(&second.id), "{ids:?}");
    Ok(())
}

// =============================================================================
// netdevsim: devlink
// =============================================================================

/// A netdevsim device created from inside `ns`, which is where its devlink
/// instance lives. Deleted on drop. Device ids are global, so each carries
/// the pid.
struct SimDevice {
    id: u32,
}

impl SimDevice {
    fn new(ns: &TestNamespace, k: u32) -> nlink::Result<Self> {
        let id = std::process::id() * 8 + k;
        // netdevsim puts the device in the writer's namespace.
        ns.netns()
            .run(|| std::fs::write("/sys/bus/netdevsim/new_device", format!("{id} 1")))?
            .map_err(|e| nlink::Error::from(e).with_context(format!("create netdevsim{id}")))?;
        Ok(Self { id })
    }

    fn name(&self) -> String {
        format!("netdevsim{}", self.id)
    }

    /// The same, with `vfs` VFs and its eswitch in switchdev mode: each VF
    /// is a port, with a rate leaf.
    fn with_vfs(ns: &TestNamespace, k: u32, vfs: u32) -> nlink::Result<Self> {
        let sim = Self::new(ns, k)?;
        let numvfs = format!("/sys/bus/netdevsim/devices/{}/sriov_numvfs", sim.name());
        std::fs::write(&numvfs, vfs.to_string())
            .map_err(|e| nlink::Error::from(e).with_context(format!("write {numvfs}")))?;
        let handle = format!("netdevsim/{}", sim.name());
        ns.exec("devlink", &["dev", "eswitch", "set", &handle, "mode", "switchdev"])?;
        Ok(sim)
    }

    /// netdevsim's debugfs file `file` for this device.
    fn debugfs(&self, file: &str) -> String {
        format!("/sys/kernel/debug/netdevsim/{}/{file}", self.name())
    }
}

impl Drop for SimDevice {
    fn drop(&mut self) {
        let _ = std::fs::write("/sys/bus/netdevsim/del_device", self.id.to_string());
    }
}

/// `devlink -j <args>` in `ns`, parsed.
fn devlink_json(ns: &TestNamespace, args: &[&str]) -> nlink::Result<serde_json::Value> {
    let mut all = vec!["-j"];
    all.extend_from_slice(args);
    let out = ns.exec("devlink", &all)?;
    Ok(serde_json::from_str(&out).unwrap_or_else(|e| panic!("devlink {args:?}: {e}: {out}")))
}

/// A parameter's driverinit value, as nlink reads it.
async fn driverinit(dl: &Connection<Devlink>, dev: &str, name: &str) -> nlink::Result<ParamData> {
    let param = dl.get_param("netdevsim", dev, name).await?;
    let param = param.unwrap_or_else(|| panic!("{dev} has no parameter {name}"));
    let value = param.values.into_iter().find(|v| v.cmode == ConfigMode::Driverinit);
    Ok(value.unwrap_or_else(|| panic!("{name} has no driverinit value")).data)
}

/// A parameter's driverinit value, as `devlink dev param show` reads it.
fn devlink_driverinit(ns: &TestNamespace, dev: &str, name: &str) -> nlink::Result<serde_json::Value> {
    let handle = format!("netdevsim/{dev}");
    let json = devlink_json(ns, &["dev", "param", "show", &handle, "name", name])?;
    let values = &json["param"][&handle][0]["values"];
    let values = values.as_array().unwrap_or_else(|| panic!("no values in {json}"));
    let value = values.iter().find(|v| v["cmode"] == "driverinit");
    Ok(value.unwrap_or_else(|| panic!("no driverinit value in {json}"))["value"].clone())
}

#[tokio::test]
async fn devlink_sets_a_driver_parameter_as_devlink_reads_it() -> nlink::Result<()> {
    nlink::require_root!();
    nlink::require_module!("netdevsim");

    let ns = TestNamespace::new("sim-param")?;
    let sim = SimDevice::new(&ns, 0)?;
    let dev = sim.name();
    let dl: Connection<Devlink> = Connection::new_in_async(ns.name()).await?;

    // netdevsim's two parameters: max_macs (u32, generic) and test1 (bool,
    // its own), both driverinit, 32 and true to begin with.
    assert!(matches!(driverinit(&dl, &dev, "test1").await?, ParamData::Bool(true)));
    assert!(matches!(driverinit(&dl, &dev, "max_macs").await?, ParamData::U32(32)));

    // A bool is a flag, present or absent (#979): true -> false -> true.
    for on in [false, true] {
        dl.set_param("netdevsim", &dev, "test1", ConfigMode::Driverinit, ParamData::Bool(on))
            .await?;
        let read = driverinit(&dl, &dev, "test1").await?;
        assert!(matches!(read, ParamData::Bool(b) if b == on), "test1 read {read:?}, set {on}");
        assert_eq!(devlink_driverinit(&ns, &dev, "test1")?, serde_json::json!(on));
    }

    dl.set_param("netdevsim", &dev, "max_macs", ConfigMode::Driverinit, ParamData::U32(16))
        .await?;
    assert!(matches!(driverinit(&dl, &dev, "max_macs").await?, ParamData::U32(16)));
    assert_eq!(devlink_driverinit(&ns, &dev, "max_macs")?, serde_json::json!(16));
    Ok(())
}

#[tokio::test]
async fn devlink_sets_and_recovers_a_health_reporter_as_devlink_reads_it() -> nlink::Result<()> {
    nlink::require_root!();
    nlink::require_module!("netdevsim");

    let ns = TestNamespace::new("sim-health")?;
    let sim = SimDevice::new(&ns, 1)?;
    let dev = sim.name();
    let dl: Connection<Devlink> = Connection::new_in_async(ns.name()).await?;
    let handle = format!("netdevsim/{dev}");
    let devlink_reporter = |ns: &TestNamespace| -> nlink::Result<serde_json::Value> {
        let json = devlink_json(ns, &["health", "show", &handle, "reporter", "dummy"])?;
        Ok(json["health"][&handle][0].clone())
    };

    // The settings are flat in the request (#979).
    dl.set_health_reporter("netdevsim", &dev, "dummy", Some(false), None, Some(1234))
        .await?;
    let reporter = dl.get_health_reporter("netdevsim", &dev, "dummy").await?.expect("dummy");
    assert!(!reporter.auto_recover);
    assert_eq!(reporter.graceful_period_ms, Some(1234));
    let theirs = devlink_reporter(&ns)?;
    assert_eq!(theirs["auto_recover"], false, "{theirs}");
    assert_eq!(theirs["grace_period"], 1234, "{theirs}");

    // Break it. With auto_recover off it stays broken until it is told to
    // recover, so a recover that did nothing would show.
    let file = sim.debugfs("health/break_health");
    std::fs::write(&file, "nlink").map_err(|e| {
        nlink::Error::from(e).with_context(format!("write {file} (is debugfs mounted?)"))
    })?;
    let broken = dl.get_health_reporter("netdevsim", &dev, "dummy").await?.expect("dummy");
    assert_eq!(broken.state, HealthState::Error);
    assert_eq!((broken.error_count, broken.recover_count), (1, 0));

    dl.health_reporter_recover("netdevsim", &dev, "dummy").await?;
    let recovered = dl.get_health_reporter("netdevsim", &dev, "dummy").await?.expect("dummy");
    assert_eq!(recovered.state, HealthState::Healthy);
    assert_eq!((recovered.error_count, recovered.recover_count), (1, 1));
    let theirs = devlink_reporter(&ns)?;
    assert_eq!(theirs["state"], "healthy", "{theirs}");
    assert_eq!(theirs["recover"], 1, "{theirs}");
    Ok(())
}

#[tokio::test]
async fn devlink_reports_a_device_that_comes_and_goes() -> nlink::Result<()> {
    nlink::require_root!();
    nlink::require_module!("netdevsim");

    let ns = TestNamespace::new("sim-events")?;
    let dl: Connection<Devlink> = Connection::new_in_async(ns.name()).await?;
    dl.subscribe()?;
    let mut events = dl.events().await;

    // The kernel sends DEVLINK_CMD_NEW and DEVLINK_CMD_DEL (#979).
    let sim = SimDevice::new(&ns, 2)?;
    let dev = sim.name();
    let within = Duration::from_secs(5);
    expect_event(&mut events, within, "NewDevice", |e| {
        matches!(e, DevlinkEvent::NewDevice { bus, device } if bus == "netdevsim" && *device == dev)
    })
    .await?;
    drop(sim);
    expect_event(&mut events, within, "DelDevice", |e| {
        matches!(e, DevlinkEvent::DelDevice { bus, device } if bus == "netdevsim" && *device == dev)
    })
    .await?;
    Ok(())
}

/// The rates of `dev` as nlink reads them, checked against
/// `devlink -j port function rate show`: the same objects, each with the
/// same type, tx_share, tx_max and parent. devlink leaves out a zero.
async fn rates_as_devlink_reads_them(
    dl: &Connection<Devlink>,
    ns: &TestNamespace,
    dev: &str,
) -> nlink::Result<Vec<DevlinkRate>> {
    let ours: Vec<DevlinkRate> = dl
        .get_rates()
        .await?
        .into_iter()
        .filter(|r| r.bus_name == "netdevsim" && r.device_name == dev)
        .collect();
    let json = devlink_json(ns, &["port", "function", "rate", "show"])?;
    let prefix = format!("netdevsim/{dev}/");
    let empty = serde_json::Map::new();
    let theirs: Vec<(&String, &serde_json::Value)> = json["rate"]
        .as_object()
        .unwrap_or(&empty)
        .iter()
        .filter(|(handle, _)| handle.starts_with(&prefix))
        .collect();
    assert_eq!(ours.len(), theirs.len(), "nlink {ours:?}, devlink {json}");
    for (handle, them) in theirs {
        let name = &handle[prefix.len()..];
        let us = ours
            .iter()
            .find(|r| match r.port_index {
                Some(port) => port.to_string() == name,
                None => r.node_name == name,
            })
            .unwrap_or_else(|| panic!("devlink has {handle}; nlink has {ours:?}"));
        let kind = match us.rate_type {
            DevlinkRateType::Leaf => "leaf",
            DevlinkRateType::Node => "node",
            other => panic!("{handle}: {other:?}"),
        };
        assert_eq!(them["type"], kind, "{handle}");
        assert_eq!(them["tx_share"].as_u64().unwrap_or(0), us.tx_share.unwrap_or(0), "{handle}");
        assert_eq!(them["tx_max"].as_u64().unwrap_or(0), us.tx_max.unwrap_or(0), "{handle}");
        assert_eq!(them["parent"].as_str(), us.parent_node.as_deref(), "{handle}");
    }
    Ok(ours)
}

#[tokio::test]
async fn devlink_sets_rate_nodes_and_leaves_as_devlink_reads_them() -> nlink::Result<()> {
    nlink::require_root!();
    nlink::require_module!("netdevsim");

    let ns = TestNamespace::new("sim-rate")?;
    let sim = SimDevice::with_vfs(&ns, 3, 2)?;
    let dev = sim.name();
    let dl: Connection<Devlink> = Connection::new_in_async(ns.name()).await?;

    // Each VF's port has its leaf, set to nothing.
    let rates = rates_as_devlink_reads_them(&dl, &ns, &dev).await?;
    let leaves: Vec<u32> = rates.iter().filter_map(|r| r.port_index).collect();
    assert_eq!(leaves.len(), 2, "{rates:?}");
    let vf = leaves[0];
    let find = |rates: &[DevlinkRate], node: Option<&str>, port: Option<u32>| {
        let rate = rates.iter().find(|r| match node {
            Some(name) => r.node_name == name && r.port_index.is_none(),
            None => r.port_index == port,
        });
        rate.cloned().unwrap_or_else(|| panic!("no {node:?}/{port:?} in {rates:?}"))
    };

    // A node, added, then changed A -> B.
    let grp = DevlinkRate::new("netdevsim", &dev, "grp");
    dl.add_rate(&grp.clone().tx_share(Rate::mbit(1)).tx_max(Rate::mbit(10))).await?;
    let node = find(&rates_as_devlink_reads_them(&dl, &ns, &dev).await?, Some("grp"), None);
    assert_eq!(node.rate_type, DevlinkRateType::Node);
    assert_eq!((node.tx_share, node.tx_max), (Some(125_000), Some(1_250_000)));
    dl.set_rate(&grp.clone().tx_max(Rate::mbit(20))).await?;
    let node = find(&rates_as_devlink_reads_them(&dl, &ns, &dev).await?, Some("grp"), None);
    assert_eq!(node.tx_max, Some(2_500_000));

    // A VF's leaf, found by its port (#1061), put under the node.
    let leaf = DevlinkRate::leaf("netdevsim", &dev, vf);
    dl.set_rate(&leaf.clone().tx_max(Rate::mbit(5)).parent_node("grp")).await?;
    let read = find(&rates_as_devlink_reads_them(&dl, &ns, &dev).await?, None, Some(vf));
    assert_eq!((read.tx_max, read.parent_node.as_deref()), (Some(625_000), Some("grp")));

    // Out of the node again; then the node goes, and only the leaves stay.
    dl.set_rate(&leaf.clone().parent_node("")).await?;
    let read = find(&rates_as_devlink_reads_them(&dl, &ns, &dev).await?, None, Some(vf));
    assert_eq!(read.parent_node, None);
    dl.del_rate("netdevsim", &dev, "grp").await?;
    let rates = rates_as_devlink_reads_them(&dl, &ns, &dev).await?;
    assert!(rates.iter().all(|r| r.port_index.is_some()), "{rates:?}");

    // A leaf is the driver's: it is not added.
    assert!(dl.add_rate(&leaf).await.is_err());
    Ok(())
}

#[tokio::test]
async fn devlink_port_function_state_reaches_the_driver() -> nlink::Result<()> {
    nlink::require_root!();
    nlink::require_module!("netdevsim");

    let ns = TestNamespace::new("sim-fnstate")?;
    let sim = SimDevice::with_vfs(&ns, 4, 1)?;
    let dev = sim.name();
    let dl: Connection<Devlink> = Connection::new_in_async(ns.name()).await?;
    let vf = dl.get_rates().await?.iter().find(|r| r.device_name == dev).and_then(|r| r.port_index);
    let vf = vf.expect("the VF's port");

    // netdevsim has no function state. The kernel says so only once it
    // has read the state out of the port-function nest, so its words are
    // the proof that the request is the one it reads: the attribute was
    // once sent as 174, which it never got that far with.
    let err = dl
        .set_port_function_state("netdevsim", &dev, vf, DevlinkPortFunctionState::Active)
        .await
        .expect_err("netdevsim has no port function state");
    assert!(err.is_not_supported(), "{err}");
    assert!(err.to_string().contains("Function does not support state setting"), "{err}");
    Ok(())
}
