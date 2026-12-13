//! Devlink connection implementation for `Connection<Devlink>`.

use super::{types::*, *};
use crate::macros::{GenlFamily, __rt::resolve_genl_family_with_groups};
use crate::netlink::{
    attr::AttrIter,
    builder::MessageBuilder,
    connection::Connection,
    dump_frame::{Classification, classify},
    error::{Error, Result},
    genl::{GENL_HDRLEN, GenlMsgHdr},
    message::{MessageIter, NLM_F_ACK, NLM_F_DUMP, NLM_F_REQUEST, NlMsgError},
    protocol::{AsyncProtocolInit, Devlink},
    socket::NetlinkSocket,
};

impl AsyncProtocolInit for Devlink {
    async fn resolve_async(socket: &NetlinkSocket) -> Result<Self> {
        let (family_id, mcast_groups) =
            resolve_genl_family_with_groups(socket, DEVLINK_GENL_NAME).await?;
        Ok(Self {
            family_id,
            mcast_groups,
        })
    }
}

impl GenlFamily for Devlink {
    const VERSION: u8 = DEVLINK_GENL_VERSION;
    const NAME: &'static str = DEVLINK_GENL_NAME;

    fn family_id(&self) -> u16 {
        self.family_id
    }

    fn mcast_group(&self, name: &str) -> Option<u32> {
        self.mcast_groups.get(name).copied()
    }
}

#[nlink_macros::send_futures]
impl Connection<Devlink> {
    /// Get the devlink family ID.
    pub fn family_id(&self) -> u16 {
        self.state().family_id
    }

    /// Subscribe to devlink multicast events.
    ///
    /// Convenience wrapper around
    /// [`subscribe_group`](Connection::subscribe_group) for the
    /// `"config"` group (the only one devlink ships in-tree).
    /// After subscribing, use `events()` or `into_events()` to
    /// receive events.
    pub fn subscribe(&self) -> Result<()> {
        self.subscribe_group(DEVLINK_MCGRP_NAME)
    }

    // =========================================================================
    // Device Queries
    // =========================================================================

    /// List all devlink devices.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// # use nlink::netlink::Devlink;
    /// # let conn = nlink::Connection::<nlink::netlink::Devlink>::new_async().await?;
    /// let devices = conn.get_devices().await?;
    /// for dev in &devices {
    ///     println!("{}", dev.path());
    /// }
    /// # Ok(())
    /// # }
    /// ```
    #[tracing::instrument(level = "debug", skip_all, fields(method = "get_devices"))]
    pub async fn get_devices(&self) -> Result<Vec<DevlinkDevice>> {
        let responses = self.devlink_dump(DEVLINK_CMD_GET).await?;
        let mut devices = Vec::new();

        for payload in &responses {
            if payload.len() < GENL_HDRLEN {
                continue;
            }
            if let Some(dev) = parse_device(&payload[GENL_HDRLEN..]) {
                devices.push(dev);
            }
        }

        Ok(devices)
    }

    /// Get information for a specific device (driver, firmware versions).
    ///
    /// # Example
    ///
    /// ```no_run
    /// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// # use nlink::netlink::Devlink;
    /// # let conn = nlink::Connection::<nlink::netlink::Devlink>::new_async().await?;
    /// let info = conn.get_device_info("pci", "0000:03:00.0").await?;
    /// println!("Driver: {}", info.driver);
    /// for v in &info.versions_running {
    ///     println!("  {}: {}", v.name, v.value);
    /// }
    /// # Ok(())
    /// # }
    /// ```
    #[tracing::instrument(level = "debug", skip_all, fields(method = "get_device_info"))]
    pub async fn get_device_info(&self, bus: &str, device: &str) -> Result<DevlinkInfo> {
        let response = self.devlink_get(DEVLINK_CMD_INFO_GET, bus, device).await?;

        if response.len() < GENL_HDRLEN {
            return Err(Error::invalid_message("empty info response"));
        }

        parse_info(&response[GENL_HDRLEN..])
    }

    // =========================================================================
    // Port Queries
    // =========================================================================

    /// List all ports across all devices.
    #[tracing::instrument(level = "debug", skip_all, fields(method = "get_ports"))]
    pub async fn get_ports(&self) -> Result<Vec<DevlinkPort>> {
        let responses = self.devlink_dump(DEVLINK_CMD_PORT_GET).await?;
        let mut ports = Vec::new();

        for payload in &responses {
            if payload.len() < GENL_HDRLEN {
                continue;
            }
            if let Some(port) = parse_port(&payload[GENL_HDRLEN..]) {
                ports.push(port);
            }
        }

        Ok(ports)
    }

    /// List ports for a specific device.
    #[tracing::instrument(level = "debug", skip_all, fields(method = "get_device_ports"))]
    pub async fn get_device_ports(&self, bus: &str, device: &str) -> Result<Vec<DevlinkPort>> {
        let ports = self.get_ports().await?;
        Ok(ports
            .into_iter()
            .filter(|p| p.bus == bus && p.device == device)
            .collect())
    }

    /// Get a specific port by device and index.
    #[tracing::instrument(level = "debug", skip_all, fields(method = "get_port"))]
    pub async fn get_port(
        &self,
        bus: &str,
        device: &str,
        index: u32,
    ) -> Result<Option<DevlinkPort>> {
        let ports = self.get_device_ports(bus, device).await?;
        Ok(ports.into_iter().find(|p| p.index == index))
    }

    /// Find the port associated with a network interface name.
    #[tracing::instrument(level = "debug", skip_all, fields(method = "get_port_by_netdev"))]
    pub async fn get_port_by_netdev(&self, netdev: &str) -> Result<Option<DevlinkPort>> {
        let ports = self.get_ports().await?;
        Ok(ports
            .into_iter()
            .find(|p| p.netdev_name.as_deref() == Some(netdev)))
    }

    // =========================================================================
    // Health Reporters
    // =========================================================================

    /// List all health reporters for a device: its own, and its ports'
    /// ([`HealthReporter::port`]). Only the device's: a kernel before
    /// per-instance dump filtering answers for every device (#777).
    #[tracing::instrument(level = "debug", skip_all, fields(method = "get_health_reporters"))]
    pub async fn get_health_reporters(
        &self,
        bus: &str,
        device: &str,
    ) -> Result<Vec<HealthReporter>> {
        let responses = self
            .devlink_dump_with_device(DEVLINK_CMD_HEALTH_REPORTER_GET, bus, device)
            .await?;
        let mut reporters = Vec::new();

        for payload in &responses {
            if payload.len() < GENL_HDRLEN {
                continue;
            }
            if let Some(reporter) = parse_health_response(bus, device, &payload[GENL_HDRLEN..]) {
                reporters.push(reporter);
            }
        }

        Ok(reporters)
    }

    /// Get a device's own health reporter by name; a port's of the same
    /// name is in [`get_health_reporters`](Self::get_health_reporters),
    /// with its [`port`](HealthReporter::port) (#777).
    #[tracing::instrument(level = "debug", skip_all, fields(method = "get_health_reporter"))]
    pub async fn get_health_reporter(
        &self,
        bus: &str,
        device: &str,
        name: &str,
    ) -> Result<Option<HealthReporter>> {
        let reporters = self.get_health_reporters(bus, device).await?;
        Ok(reporters.into_iter().find(|r| r.name == name && r.port.is_none()))
    }

    /// List health reporters that are in error state.
    #[tracing::instrument(level = "debug", skip_all, fields(method = "get_health_errors"))]
    pub async fn get_health_errors(&self, bus: &str, device: &str) -> Result<Vec<HealthReporter>> {
        let reporters = self.get_health_reporters(bus, device).await?;
        Ok(reporters.into_iter().filter(|r| r.is_error()).collect())
    }

    // =========================================================================
    // Parameters
    // =========================================================================

    /// List all parameters for a device: only its own, where a kernel
    /// before per-instance dump filtering answers for every device (#777).
    #[tracing::instrument(level = "debug", skip_all, fields(method = "get_params"))]
    pub async fn get_params(&self, bus: &str, device: &str) -> Result<Vec<DevlinkParam>> {
        let responses = self
            .devlink_dump_with_device(DEVLINK_CMD_PARAM_GET, bus, device)
            .await?;
        let mut params = Vec::new();

        for payload in &responses {
            if payload.len() < GENL_HDRLEN {
                continue;
            }
            if let Some(param) = parse_param_response(bus, device, &payload[GENL_HDRLEN..]) {
                params.push(param);
            }
        }

        Ok(params)
    }

    /// Get a specific parameter by name.
    #[tracing::instrument(level = "debug", skip_all, fields(method = "get_param"))]
    pub async fn get_param(
        &self,
        bus: &str,
        device: &str,
        name: &str,
    ) -> Result<Option<DevlinkParam>> {
        let params = self.get_params(bus, device).await?;
        Ok(params.into_iter().find(|p| p.name == name))
    }

    // =========================================================================
    // Health Reporter Management
    // =========================================================================

    /// Trigger recovery on a health reporter.
    ///
    /// The reporter is named by `DEVLINK_ATTR_HEALTH_REPORTER_NAME` beside
    /// the device's handle. This used to put the name in a
    /// `DEVLINK_ATTR_HEALTH_REPORTER` nest, which is the shape of a reply:
    /// the kernel looks for the name at the top level, and found none
    /// (#979).
    #[tracing::instrument(level = "debug", skip_all, fields(method = "health_reporter_recover"))]
    pub async fn health_reporter_recover(
        &self,
        bus: &str,
        device: &str,
        reporter: &str,
    ) -> Result<()> {
        let mut builder =
            self.devlink_cmd_builder(DEVLINK_CMD_HEALTH_REPORTER_RECOVER, bus, device);
        builder.append_attr_str(DEVLINK_ATTR_HEALTH_REPORTER_NAME, reporter);
        self.devlink_send_ack(builder).await
    }

    /// Configure a health reporter's settings.
    ///
    /// The name and the settings are attributes of the request itself,
    /// not of a `DEVLINK_ATTR_HEALTH_REPORTER` nest (#979).
    #[tracing::instrument(level = "debug", skip_all, fields(method = "set_health_reporter"))]
    pub async fn set_health_reporter(
        &self,
        bus: &str,
        device: &str,
        reporter: &str,
        auto_recover: Option<bool>,
        auto_dump: Option<bool>,
        graceful_period_ms: Option<u64>,
    ) -> Result<()> {
        let mut builder = self.devlink_cmd_builder(DEVLINK_CMD_HEALTH_REPORTER_SET, bus, device);
        builder.append_attr_str(DEVLINK_ATTR_HEALTH_REPORTER_NAME, reporter);
        if let Some(v) = auto_recover {
            builder.append_attr(DEVLINK_ATTR_HEALTH_REPORTER_AUTO_RECOVER, &[u8::from(v)]);
        }
        if let Some(v) = auto_dump {
            builder.append_attr(DEVLINK_ATTR_HEALTH_REPORTER_AUTO_DUMP, &[u8::from(v)]);
        }
        if let Some(ms) = graceful_period_ms {
            builder.append_attr(
                DEVLINK_ATTR_HEALTH_REPORTER_GRACEFUL_PERIOD,
                &ms.to_ne_bytes(),
            );
        }
        self.devlink_send_ack(builder).await
    }

    // =========================================================================
    // Flash Update
    // =========================================================================

    /// Flash firmware to a device.
    ///
    /// This is a long-running operation. The kernel will send progress
    /// notifications asynchronously.
    #[tracing::instrument(level = "debug", skip_all, fields(method = "flash_update"))]
    pub async fn flash_update(&self, bus: &str, device: &str, request: FlashRequest) -> Result<()> {
        let mut builder = self.devlink_cmd_builder(DEVLINK_CMD_FLASH_UPDATE, bus, device);
        builder.append_attr_str(DEVLINK_ATTR_FLASH_UPDATE_FILE_NAME, &request.file_name);
        if let Some(component) = &request.component {
            builder.append_attr_str(DEVLINK_ATTR_FLASH_UPDATE_COMPONENT, component);
        }
        self.devlink_send_ack(builder).await
    }

    // =========================================================================
    // Reload
    // =========================================================================

    /// Reload the device with the specified action.
    #[tracing::instrument(level = "debug", skip_all, fields(method = "reload"))]
    pub async fn reload(&self, bus: &str, device: &str, action: ReloadAction) -> Result<()> {
        let mut builder = self.devlink_cmd_builder(DEVLINK_CMD_RELOAD, bus, device);
        builder.append_attr(DEVLINK_ATTR_RELOAD_ACTION, &[action as u8]);
        self.devlink_send_ack(builder).await
    }

    // =========================================================================
    // Rate-object CRUD (Plan 153.2) — SR-IOV VF / scheduler-node
    // rate-limiting via devlink-rate. Reuses the existing
    // devlink_cmd_builder helper for the bus/device prefix.
    // =========================================================================

    /// Create a scheduler node (`devlink port function rate add`), with
    /// any of `tx_share`, `tx_max` and `parent_node` the builder set.
    ///
    /// Only a node can be added: a leaf belongs to its port, and the
    /// driver creates it with the port. A [`DevlinkRate::leaf`] is
    /// refused here; set it with [`set_rate`](Self::set_rate).
    ///
    /// On NICs without rate support (most non-SmartNIC hardware),
    /// the kernel returns `EOPNOTSUPP` — callers dispatch via
    /// `Error::is_not_supported()`.
    #[tracing::instrument(level = "debug", skip_all, fields(method = "add_rate"))]
    pub async fn add_rate(&self, rate: &super::types::DevlinkRate) -> Result<()> {
        if let Some(port) = rate.port_index {
            return Err(Error::invalid_message(format!(
                "devlink rate: the leaf of port {port} is created with the port; set it with \
                 set_rate (add_rate creates nodes)"
            )));
        }
        self.send_rate(DEVLINK_CMD_RATE_NEW, rate).await
    }

    /// Set a rate object's `tx_share`, `tx_max` or parent
    /// (`devlink port function rate set`): a port's leaf, found by its
    /// index, or a node, found by its name (#1061).
    #[tracing::instrument(level = "debug", skip_all, fields(method = "set_rate"))]
    pub async fn set_rate(&self, rate: &super::types::DevlinkRate) -> Result<()> {
        self.send_rate(DEVLINK_CMD_RATE_SET, rate).await
    }

    /// Every rate object in the connection's namespace
    /// (`devlink port function rate show`, #1061): each port's leaf and
    /// each node, with what the kernel reports for it. The kernel reports
    /// `tx_share` and `tx_max` always, 0 where none is set.
    #[tracing::instrument(level = "debug", skip_all, fields(method = "get_rates"))]
    pub async fn get_rates(&self) -> Result<Vec<super::types::DevlinkRate>> {
        let responses = self.devlink_dump(DEVLINK_CMD_RATE_GET).await?;
        Ok(responses
            .iter()
            .filter(|payload| payload.len() >= GENL_HDRLEN)
            .filter_map(|payload| parse_rate_object(&payload[GENL_HDRLEN..]))
            .collect())
    }

    /// Delete a devlink rate object (`Leaf` or `Node`) by
    /// (bus, device, node_name).
    #[tracing::instrument(level = "debug", skip_all, fields(method = "del_rate"))]
    pub async fn del_rate(
        &self,
        bus: &str,
        device: &str,
        node_name: &str,
    ) -> Result<()> {
        let mut builder = self.devlink_cmd_builder(DEVLINK_CMD_RATE_DEL, bus, device);
        builder.append_attr_str(DEVLINK_ATTR_RATE_NODE_NAME, node_name);
        self.devlink_send_ack(builder).await
    }

    /// Set port-function state. Used to activate/deactivate the
    /// SR-IOV VF underlying a devlink port without tearing it
    /// down — see [`super::types::DevlinkPortFunctionState`].
    #[tracing::instrument(level = "debug", skip_all, fields(method = "set_port_function_state"))]
    pub async fn set_port_function_state(
        &self,
        bus: &str,
        device: &str,
        port_index: u32,
        state: super::types::DevlinkPortFunctionState,
    ) -> Result<()> {
        // Port-function config goes through DEVLINK_CMD_PORT_SET carrying a
        // DEVLINK_ATTR_PORT_FUNCTION nest. There is no
        // DEVLINK_CMD_PORT_FUNCTION_SET — nlink invented one at 68, which is
        // the kernel's DEVLINK_CMD_TRAP_GROUP_DEL (#264).
        let mut builder = self.devlink_cmd_builder(DEVLINK_CMD_PORT_SET, bus, device);
        builder.append_attr_u32(DEVLINK_ATTR_PORT_INDEX, port_index);
        // DEVLINK_ATTR_PORT_FUNCTION is a NESTED attribute. The
        // inner attributes live in a SEPARATE namespace defined by
        // `enum devlink_port_function_attr`:
        // `DEVLINK_PORT_FN_ATTR_STATE = 2` (u8). Earlier versions
        // wrongly used 174 (an outer-namespace constant from a
        // different enum), which the kernel rejected with EINVAL.
        let nested = builder.nest_start(DEVLINK_ATTR_PORT_FUNCTION | 0x8000);
        builder.append_attr(DEVLINK_PORT_FN_ATTR_STATE, &[state.as_u8()]);
        builder.nest_end(nested);
        self.devlink_send_ack(builder).await
    }

    /// Shared implementation for `add_rate` / `set_rate` — the
    /// only difference is the command byte (NEW vs SET).
    async fn send_rate(
        &self,
        cmd: u8,
        rate: &super::types::DevlinkRate,
    ) -> Result<()> {
        let mut builder = self.devlink_cmd_builder(cmd, &rate.bus_name, &rate.device_name);
        // The kernel looks for a leaf by its port index and, without one,
        // for a node by its name (`devlink_rate_get_from_info`), so a leaf
        // named by a string found nothing (#1061). The type is not part of
        // a request: the old commands are parsed liberally, which is all
        // that let it through.
        match rate.port_index {
            Some(port) => builder.append_attr_u32(DEVLINK_ATTR_PORT_INDEX, port),
            None => builder.append_attr_str(DEVLINK_ATTR_RATE_NODE_NAME, &rate.node_name),
        }
        if let Some(share) = rate.tx_share {
            builder.append_attr_u64(DEVLINK_ATTR_RATE_TX_SHARE, share);
        }
        if let Some(max) = rate.tx_max {
            builder.append_attr_u64(DEVLINK_ATTR_RATE_TX_MAX, max);
        }
        if let Some(parent) = &rate.parent_node {
            builder.append_attr_str(DEVLINK_ATTR_RATE_PARENT_NODE_NAME, parent);
        }
        self.devlink_send_ack(builder).await
    }

    // =========================================================================
    // Port Split/Unsplit
    // =========================================================================

    /// Split a port into sub-ports.
    #[tracing::instrument(level = "debug", skip_all, fields(method = "port_split"))]
    pub async fn port_split(
        &self,
        bus: &str,
        device: &str,
        port_index: u32,
        count: u32,
    ) -> Result<()> {
        let mut builder = self.devlink_cmd_builder(DEVLINK_CMD_PORT_SPLIT, bus, device);
        builder.append_attr_u32(DEVLINK_ATTR_PORT_INDEX, port_index);
        builder.append_attr_u32(DEVLINK_ATTR_PORT_SPLIT_COUNT, count);
        self.devlink_send_ack(builder).await
    }

    /// Unsplit a previously split port.
    #[tracing::instrument(level = "debug", skip_all, fields(method = "port_unsplit"))]
    pub async fn port_unsplit(&self, bus: &str, device: &str, port_index: u32) -> Result<()> {
        let mut builder = self.devlink_cmd_builder(DEVLINK_CMD_PORT_UNSPLIT, bus, device);
        builder.append_attr_u32(DEVLINK_ATTR_PORT_INDEX, port_index);
        self.devlink_send_ack(builder).await
    }

    // =========================================================================
    // Parameter Configuration
    // =========================================================================

    /// Set a device parameter.
    ///
    /// The request carries the name, the type, the configuration mode and
    /// the value as four attributes beside the device's handle. A bool is
    /// a flag: `DEVLINK_ATTR_PARAM_VALUE_DATA` with no payload for `true`,
    /// and no such attribute for `false`.
    ///
    /// This used to put the mode and the value in a
    /// `PARAM_VALUES_LIST` / `PARAM_VALUE` nest, the shape of a reply, and
    /// a bool as one byte. The kernel reads the mode at the top level and
    /// refuses a bool that has a payload, so no parameter could be set
    /// (#979).
    #[tracing::instrument(level = "debug", skip_all, fields(method = "set_param"))]
    pub async fn set_param(
        &self,
        bus: &str,
        device: &str,
        name: &str,
        cmode: ConfigMode,
        data: ParamData,
    ) -> Result<()> {
        let mut builder = self.devlink_cmd_builder(DEVLINK_CMD_PARAM_SET, bus, device);
        builder.append_attr_str(DEVLINK_ATTR_PARAM_NAME, name);
        builder.append_attr(DEVLINK_ATTR_PARAM_TYPE, &[data.type_id()]);
        builder.append_attr(DEVLINK_ATTR_PARAM_VALUE_CMODE, &[cmode as u8]);
        if let Some(value) = data.to_bytes() {
            builder.append_attr(DEVLINK_ATTR_PARAM_VALUE_DATA, &value);
        }

        self.devlink_send_ack(builder).await
    }

    // =========================================================================
    // Internal helpers
    // =========================================================================

    /// Send a GENL dump request (no device filter).
    async fn devlink_dump(&self, cmd: u8) -> Result<Vec<Vec<u8>>> {
        let family_id = self.state().family_id;

        let mut builder = MessageBuilder::new(family_id, NLM_F_REQUEST | NLM_F_DUMP);
        let genl_hdr = GenlMsgHdr::new(cmd, DEVLINK_GENL_VERSION);
        builder.append(&genl_hdr);

        let seq = self.socket().next_seq();

        let mut session = self.recv_session_dump(seq).await?;
        builder.set_seq(seq);
        builder.set_pid(self.socket().pid());

        let msg = builder.finish();
        self.socket().send(&msg).await?;

        self.collect_dump_responses(&mut session, seq).await
    }

    /// Send a GENL dump request with device filter.
    async fn devlink_dump_with_device(
        &self,
        cmd: u8,
        bus: &str,
        device: &str,
    ) -> Result<Vec<Vec<u8>>> {
        let family_id = self.state().family_id;

        let mut builder = MessageBuilder::new(family_id, NLM_F_REQUEST | NLM_F_DUMP);
        let genl_hdr = GenlMsgHdr::new(cmd, DEVLINK_GENL_VERSION);
        builder.append(&genl_hdr);
        builder.append_attr_str(DEVLINK_ATTR_BUS_NAME, bus);
        builder.append_attr_str(DEVLINK_ATTR_DEV_NAME, device);

        let seq = self.socket().next_seq();

        let mut session = self.recv_session_dump(seq).await?;
        builder.set_seq(seq);
        builder.set_pid(self.socket().pid());

        let msg = builder.finish();
        self.socket().send(&msg).await?;

        self.collect_dump_responses(&mut session, seq).await
    }

    /// Send a GENL GET request for a specific device.
    async fn devlink_get(&self, cmd: u8, bus: &str, device: &str) -> Result<Vec<u8>> {
        self.devlink_get_with(self.devlink_cmd_builder(cmd, bus, device))
            .await
    }

    /// Send a GET request from [`devlink_cmd_builder`](Self::devlink_cmd_builder),
    /// with whatever attributes name the object, and return its one answer.
    async fn devlink_get_with(&self, mut builder: MessageBuilder) -> Result<Vec<u8>> {
        let seq = self.socket().next_seq();

        let mut session = self.recv_session(seq).await?;
        builder.set_seq(seq);
        builder.set_pid(self.socket().pid());

        let msg = builder.finish();
        self.socket().send(&msg).await?;

        // Plan 172 — wrap the recv loop in the Connection-level
        // operation timeout (Plan 171 default: 30s).
        self.with_timeout(async {
            // Collect response
            let mut result_payload: Option<Vec<u8>> = None;

            loop {
                let data: Vec<u8> = session.recv_with_timeout(self).await?;
                let mut done = false;

                for msg_result in MessageIter::new(&data) {
                    let (header, payload) = msg_result?;

                    match classify(header, payload, seq) {
                        Classification::SkipSeq => continue,
                        // This loop alone treats an ACK as the end of
                        // the response, because the command it serves
                        // is sent with NLM_F_ACK and answers with a
                        // single message followed by one. Preserved
                        // deliberately: normalising it to "keep reading"
                        // would hang here until the 30s timeout.
                        Classification::Ack => {
                            done = true;
                            continue;
                        }
                        Classification::Error(e) => return Err(e),
                        Classification::Done(result) => {
                            result?;
                            done = true;
                            break;
                        }
                        Classification::Data { payload } => {
                            if result_payload.is_none() {
                                result_payload = Some(payload.to_vec());
                            }
                        }
                    }
                }

                if done {
                    break;
                }
            }

            result_payload.ok_or_else(|| Error::invalid_message("no response received"))
        })
        .await
    }

    /// Build a GENL command message for a device.
    fn devlink_cmd_builder(&self, cmd: u8, bus: &str, device: &str) -> MessageBuilder {
        let family_id = self.state().family_id;
        let mut builder = MessageBuilder::new(family_id, NLM_F_REQUEST | NLM_F_ACK);
        let genl_hdr = GenlMsgHdr::new(cmd, DEVLINK_GENL_VERSION);
        builder.append(&genl_hdr);
        builder.append_attr_str(DEVLINK_ATTR_BUS_NAME, bus);
        builder.append_attr_str(DEVLINK_ATTR_DEV_NAME, device);
        builder
    }

    /// Send a command and wait for ACK.
    async fn devlink_send_ack(&self, mut builder: MessageBuilder) -> Result<()> {
        let seq = self.socket().next_seq();
        let mut session = self.recv_session(seq).await?;
        builder.set_seq(seq);
        builder.set_pid(self.socket().pid());

        let msg = builder.finish();
        self.socket().send(&msg).await?;

        // Plan 172 — wrap the recv loop in the Connection-level
        // operation timeout (Plan 171 default: 30s).
        self.with_timeout(async {
            loop {
                let data: Vec<u8> = session.recv_with_timeout(self).await?;

                for msg_result in MessageIter::new(&data) {
                    let (header, payload) = msg_result?;

                    if header.nlmsg_seq != seq {
                        continue;
                    }

                    if header.is_error() {
                        let err = NlMsgError::from_bytes(payload)?;
                        err.warn_if_ack_warns(header.nlmsg_flags, payload);
                        if err.is_ack() {
                            return Ok(());
                        }
                        return Err(err.to_error(header.nlmsg_flags, payload));
                    }

                    if header.is_done() {
                        return Ok(());
                    }
                }
            }
        })
        .await
    }

    /// Collect all responses from a dump request.
    async fn collect_dump_responses(
        &self,
        session: &mut crate::netlink::connection::RecvSession,
        seq: u32,
    ) -> Result<Vec<Vec<u8>>> {
        // Plan 172 — wrap the recv loop in the Connection-level
        // operation timeout (Plan 171 default: 30s).
        self.with_timeout(async {
            let mut results = Vec::new();

            loop {
                let data: Vec<u8> = session.recv_with_timeout(self).await?;
                let mut done = false;

                for msg_result in MessageIter::new(&data) {
                    let (header, payload) = msg_result?;

                    match classify(header, payload, seq) {
                        Classification::SkipSeq | Classification::Ack => continue,
                        Classification::Error(e) => return Err(e),
                        Classification::Done(result) => {
                            result?;
                            done = true;
                            break;
                        }
                        Classification::Data { payload } => results.push(payload.to_vec()),
                    }
                }

                if done {
                    break;
                }
            }

            Ok(results)
        })
        .await
    }

    // =========================================================================
    // Shared buffers / traps / resources / regions (read-only)
    // =========================================================================

    /// List shared-buffer instances across all devlink devices.
    #[tracing::instrument(level = "debug", skip_all, fields(method = "get_shared_buffers"))]
    pub async fn get_shared_buffers(&self) -> Result<Vec<SharedBuffer>> {
        let responses = self.devlink_dump(DEVLINK_CMD_SB_GET).await?;
        Ok(responses
            .iter()
            .filter(|p| p.len() >= GENL_HDRLEN)
            .filter_map(|p| parse_shared_buffer(&p[GENL_HDRLEN..]))
            .collect())
    }

    /// List packet traps across all devlink devices.
    #[tracing::instrument(level = "debug", skip_all, fields(method = "get_traps"))]
    pub async fn get_traps(&self) -> Result<Vec<DevlinkTrap>> {
        let responses = self.devlink_dump(DEVLINK_CMD_TRAP_GET).await?;
        Ok(responses
            .iter()
            .filter(|p| p.len() >= GENL_HDRLEN)
            .filter_map(|p| parse_trap(&p[GENL_HDRLEN..]))
            .collect())
    }

    /// List trap groups across all devlink devices (`devlink trap group
    /// show`, #1012).
    #[tracing::instrument(level = "debug", skip_all, fields(method = "get_trap_groups"))]
    pub async fn get_trap_groups(&self) -> Result<Vec<DevlinkTrapGroup>> {
        let responses = self.devlink_dump(DEVLINK_CMD_TRAP_GROUP_GET).await?;
        Ok(responses
            .iter()
            .filter(|p| p.len() >= GENL_HDRLEN)
            .filter_map(|p| parse_trap_group(&p[GENL_HDRLEN..]))
            .collect())
    }

    /// A device's trap group by name; `None` if the device has none of
    /// that name, or no trap groups at all. A device the kernel does not
    /// know is an error ([`Error::is_no_device`](crate::Error::is_no_device)).
    ///
    /// It asks for the one group (`DEVLINK_ATTR_TRAP_GROUP_NAME`) rather
    /// than filter a dump: a kernel before per-instance dump filtering
    /// (about 6.4) dumps every device, and a missing device read as `None`.
    ///
    /// A kernel without the command at all answers `EOPNOTSUPP` too, the
    /// same answer as a device that registered no groups, so it also reads
    /// as `None`. [`get_trap_groups`](Self::get_trap_groups) returns that
    /// error, if the difference matters.
    #[tracing::instrument(level = "debug", skip_all, fields(method = "get_trap_group"))]
    pub async fn get_trap_group(
        &self,
        bus: &str,
        device: &str,
        name: &str,
    ) -> Result<Option<DevlinkTrapGroup>> {
        let mut builder = self.devlink_cmd_builder(DEVLINK_CMD_TRAP_GROUP_GET, bus, device);
        builder.append_attr_str(DEVLINK_ATTR_TRAP_GROUP_NAME, name);
        trap_object(self.devlink_get_with(builder).await, parse_trap_group)
    }

    /// List trap policers across all devlink devices (`devlink trap
    /// policer show`, #1012).
    #[tracing::instrument(level = "debug", skip_all, fields(method = "get_trap_policers"))]
    pub async fn get_trap_policers(&self) -> Result<Vec<DevlinkTrapPolicer>> {
        let responses = self.devlink_dump(DEVLINK_CMD_TRAP_POLICER_GET).await?;
        Ok(responses
            .iter()
            .filter(|p| p.len() >= GENL_HDRLEN)
            .filter_map(|p| parse_trap_policer(&p[GENL_HDRLEN..]))
            .collect())
    }

    /// A device's trap policer by id; `None` if the device has none of
    /// that id, or no trap policers at all. A device the kernel does not
    /// know is an error ([`Error::is_no_device`](crate::Error::is_no_device)),
    /// on every kernel; a kernel without the command reads as `None`. See
    /// [`get_trap_group`](Self::get_trap_group), and
    /// [`get_trap_policers`](Self::get_trap_policers) to tell them apart.
    #[tracing::instrument(level = "debug", skip_all, fields(method = "get_trap_policer"))]
    pub async fn get_trap_policer(
        &self,
        bus: &str,
        device: &str,
        id: u32,
    ) -> Result<Option<DevlinkTrapPolicer>> {
        let mut builder = self.devlink_cmd_builder(DEVLINK_CMD_TRAP_POLICER_GET, bus, device);
        builder.append_attr_u32(DEVLINK_ATTR_TRAP_POLICER_ID, id);
        trap_object(self.devlink_get_with(builder).await, parse_trap_policer)
    }

    /// List address regions across all devlink devices.
    #[tracing::instrument(level = "debug", skip_all, fields(method = "get_regions"))]
    pub async fn get_regions(&self) -> Result<Vec<DevlinkRegion>> {
        let responses = self.devlink_dump(DEVLINK_CMD_REGION_GET).await?;
        Ok(responses
            .iter()
            .filter(|p| p.len() >= GENL_HDRLEN)
            .filter_map(|p| parse_region(&p[GENL_HDRLEN..]))
            .collect())
    }

    /// Get the hardware-resource tree for a specific device.
    ///
    /// Unlike sb/trap/region, `RESOURCE_DUMP` is a per-device `doit`
    /// (not a netlink dump), so it takes `bus`/`device` and returns
    /// the whole tree in one message, flattened here into a list with
    /// slash-joined [`DevlinkResource::name`] paths.
    #[tracing::instrument(level = "debug", skip_all, fields(method = "get_resources"))]
    pub async fn get_resources(&self, bus: &str, device: &str) -> Result<Vec<DevlinkResource>> {
        let response = self
            .devlink_get(DEVLINK_CMD_RESOURCE_DUMP, bus, device)
            .await?;
        if response.len() < GENL_HDRLEN {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for (attr_type, payload) in AttrIter::new(&response[GENL_HDRLEN..]) {
            if attr_type == DEVLINK_ATTR_RESOURCE_LIST {
                parse_resource_list(bus, device, "", payload, &mut out);
            }
        }
        Ok(out)
    }
}

// =============================================================================
// Attribute Parsing
// =============================================================================

/// The answer to a trap group or policer GET. The kernel answers `ENOENT`
/// for a name or id the device did not register, and `EOPNOTSUPP` when it
/// registered none of the kind (`devlink_nl_trap_group_get_doit`): both
/// are "no such object" here, as they were when this filtered a dump.
/// Generic netlink answers `EOPNOTSUPP` for a command the kernel lacks as
/// well, and nothing in the answer tells the two apart; the getters' docs
/// point at the dump, which returns that error.
/// `ENODEV`, a device the kernel does not know, stays an error, and is
/// matched first because [`Error::is_not_found`] counts it too.
fn trap_object<T>(
    response: Result<Vec<u8>>,
    parse: fn(&[u8]) -> Option<T>,
) -> Result<Option<T>> {
    match response {
        Ok(response) => Ok(response.get(GENL_HDRLEN..).and_then(parse)),
        Err(e) if e.is_no_device() => Err(e),
        Err(e) if e.is_not_found() || e.is_not_supported() => Ok(None),
        Err(e) => Err(e),
    }
}

/// Read a `u16` attribute payload (native endian), ignoring trailing
/// bytes the kernel may have grown the attribute by.
fn attr_u16(payload: &[u8]) -> Option<u16> {
    payload.get(0..2).map(|b| u16::from_ne_bytes([b[0], b[1]]))
}

/// Read a `u32` attribute payload (native endian).
fn attr_u32(payload: &[u8]) -> Option<u32> {
    payload
        .get(0..4)
        .map(|b| u32::from_ne_bytes([b[0], b[1], b[2], b[3]]))
}

/// Read a `u64` attribute payload (native endian).
fn attr_u64(payload: &[u8]) -> Option<u64> {
    payload.get(0..8).map(|b| {
        u64::from_ne_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
    })
}

/// A rate object from a `DEVLINK_CMD_RATE_GET` reply (#1061): a leaf
/// names its port, a node its name. One without a type nlink knows is
/// left out.
fn parse_rate_object(data: &[u8]) -> Option<DevlinkRate> {
    let mut rate = DevlinkRate::new(String::new(), String::new(), String::new());
    let mut rate_type = None;
    for (attr_type, payload) in AttrIter::new(data) {
        match attr_type {
            DEVLINK_ATTR_BUS_NAME => rate.bus_name = attr_str(payload).unwrap_or_default(),
            DEVLINK_ATTR_DEV_NAME => rate.device_name = attr_str(payload).unwrap_or_default(),
            DEVLINK_ATTR_PORT_INDEX => rate.port_index = attr_u32(payload),
            DEVLINK_ATTR_RATE_TYPE => {
                rate_type = attr_u16(payload).and_then(DevlinkRateType::from_u16);
            }
            DEVLINK_ATTR_RATE_TX_SHARE => rate.tx_share = attr_u64(payload),
            DEVLINK_ATTR_RATE_TX_MAX => rate.tx_max = attr_u64(payload),
            DEVLINK_ATTR_RATE_NODE_NAME => rate.node_name = attr_str(payload).unwrap_or_default(),
            DEVLINK_ATTR_RATE_PARENT_NODE_NAME => rate.parent_node = attr_str(payload),
            _ => {}
        }
    }
    rate.rate_type = rate_type?;
    Some(rate)
}

fn parse_shared_buffer(data: &[u8]) -> Option<SharedBuffer> {
    let mut bus = None;
    let mut device = None;
    let mut index = None;
    let mut size = 0;
    let (mut ing_pools, mut egr_pools, mut ing_tcs, mut egr_tcs) = (0, 0, 0, 0);

    for (attr_type, payload) in AttrIter::new(data) {
        match attr_type {
            DEVLINK_ATTR_BUS_NAME => bus = attr_str(payload),
            DEVLINK_ATTR_DEV_NAME => device = attr_str(payload),
            DEVLINK_ATTR_SB_INDEX => index = attr_u32(payload),
            DEVLINK_ATTR_SB_SIZE => size = attr_u32(payload).unwrap_or(0),
            DEVLINK_ATTR_SB_INGRESS_POOL_COUNT => {
                ing_pools = u32::from(attr_u16(payload).unwrap_or(0))
            }
            DEVLINK_ATTR_SB_EGRESS_POOL_COUNT => {
                egr_pools = u32::from(attr_u16(payload).unwrap_or(0))
            }
            DEVLINK_ATTR_SB_INGRESS_TC_COUNT => {
                ing_tcs = u32::from(attr_u16(payload).unwrap_or(0))
            }
            DEVLINK_ATTR_SB_EGRESS_TC_COUNT => {
                egr_tcs = u32::from(attr_u16(payload).unwrap_or(0))
            }
            _ => {}
        }
    }

    Some(SharedBuffer {
        bus: bus?,
        device: device?,
        index: index?,
        size,
        ingress_pools: ing_pools,
        egress_pools: egr_pools,
        ingress_tcs: ing_tcs,
        egress_tcs: egr_tcs,
    })
}

/// `DEVLINK_ATTR_STATS`: (rx packets, rx bytes, rx dropped), each as the
/// kernel put it. Attribute 0 is a counter here, not padding.
fn parse_trap_stats(data: &[u8]) -> (Option<u64>, Option<u64>, Option<u64>) {
    let mut stats = (None, None, None);
    for (attr_type, payload) in AttrIter::new(data) {
        match attr_type {
            DEVLINK_ATTR_STATS_RX_PACKETS => stats.0 = attr_u64(payload),
            DEVLINK_ATTR_STATS_RX_BYTES => stats.1 = attr_u64(payload),
            DEVLINK_ATTR_STATS_RX_DROPPED => stats.2 = attr_u64(payload),
            _ => {}
        }
    }
    stats
}

/// A `TRAP_GROUP_GET` reply, or a `TRAP_GROUP_NEW`/`DEL` notification.
fn parse_trap_group(data: &[u8]) -> Option<DevlinkTrapGroup> {
    let (mut bus, mut device, mut name) = (None, None, None);
    let mut generic = false;
    let mut policer = None;
    let (mut rx_packets, mut rx_bytes) = (None, None);
    for (attr_type, payload) in AttrIter::new(data) {
        match attr_type {
            DEVLINK_ATTR_BUS_NAME => bus = attr_str(payload),
            DEVLINK_ATTR_DEV_NAME => device = attr_str(payload),
            DEVLINK_ATTR_TRAP_GROUP_NAME => name = attr_str(payload),
            DEVLINK_ATTR_TRAP_GENERIC => generic = true,
            DEVLINK_ATTR_TRAP_POLICER_ID => policer = attr_u32(payload),
            DEVLINK_ATTR_STATS => (rx_packets, rx_bytes, _) = parse_trap_stats(payload),
            _ => {}
        }
    }
    Some(DevlinkTrapGroup {
        bus: bus?,
        device: device?,
        name: name?,
        generic,
        policer,
        rx_packets,
        rx_bytes,
    })
}

/// A `TRAP_POLICER_GET` reply, or a `TRAP_POLICER_NEW`/`DEL`
/// notification.
fn parse_trap_policer(data: &[u8]) -> Option<DevlinkTrapPolicer> {
    let (mut bus, mut device, mut id) = (None, None, None);
    let (mut rate, mut burst, mut dropped) = (None, None, None);
    for (attr_type, payload) in AttrIter::new(data) {
        match attr_type {
            DEVLINK_ATTR_BUS_NAME => bus = attr_str(payload),
            DEVLINK_ATTR_DEV_NAME => device = attr_str(payload),
            DEVLINK_ATTR_TRAP_POLICER_ID => id = attr_u32(payload),
            DEVLINK_ATTR_TRAP_POLICER_RATE => rate = attr_u64(payload),
            DEVLINK_ATTR_TRAP_POLICER_BURST => burst = attr_u64(payload),
            DEVLINK_ATTR_STATS => (_, _, dropped) = parse_trap_stats(payload),
            _ => {}
        }
    }
    Some(DevlinkTrapPolicer {
        bus: bus?,
        device: device?,
        id: id?,
        rate,
        burst,
        dropped,
    })
}

fn parse_trap(data: &[u8]) -> Option<DevlinkTrap> {
    let mut bus = None;
    let mut device = None;
    let mut name = None;
    let mut action = TrapAction::Unknown(u8::MAX);
    let mut trap_type = TrapType::Unknown(u8::MAX);
    let mut generic = false;
    let mut group = None;

    for (attr_type, payload) in AttrIter::new(data) {
        match attr_type {
            DEVLINK_ATTR_BUS_NAME => bus = attr_str(payload),
            DEVLINK_ATTR_DEV_NAME => device = attr_str(payload),
            DEVLINK_ATTR_TRAP_NAME => name = attr_str(payload),
            DEVLINK_ATTR_TRAP_ACTION => {
                action = match payload.first().copied() {
                    Some(DEVLINK_TRAP_ACTION_DROP) => TrapAction::Drop,
                    Some(DEVLINK_TRAP_ACTION_TRAP) => TrapAction::Trap,
                    Some(DEVLINK_TRAP_ACTION_MIRROR) => TrapAction::Mirror,
                    Some(v) => TrapAction::Unknown(v),
                    None => action,
                };
            }
            DEVLINK_ATTR_TRAP_TYPE => {
                trap_type = match payload.first().copied() {
                    Some(DEVLINK_TRAP_TYPE_DROP) => TrapType::Drop,
                    Some(DEVLINK_TRAP_TYPE_EXCEPTION) => TrapType::Exception,
                    Some(DEVLINK_TRAP_TYPE_CONTROL) => TrapType::Control,
                    Some(v) => TrapType::Unknown(v),
                    None => trap_type,
                };
            }
            DEVLINK_ATTR_TRAP_GENERIC => generic = true,
            DEVLINK_ATTR_TRAP_GROUP_NAME => group = attr_str(payload),
            _ => {}
        }
    }

    Some(DevlinkTrap {
        bus: bus?,
        device: device?,
        name: name?,
        action,
        trap_type,
        generic,
        group,
    })
}

fn parse_region(data: &[u8]) -> Option<DevlinkRegion> {
    let mut bus = None;
    let mut device = None;
    let mut name = None;
    let mut size = None;
    let mut snapshot_count = 0;

    for (attr_type, payload) in AttrIter::new(data) {
        match attr_type {
            DEVLINK_ATTR_BUS_NAME => bus = attr_str(payload),
            DEVLINK_ATTR_DEV_NAME => device = attr_str(payload),
            DEVLINK_ATTR_REGION_NAME => name = attr_str(payload),
            DEVLINK_ATTR_REGION_SIZE => size = attr_u64(payload),
            DEVLINK_ATTR_REGION_SNAPSHOTS => {
                snapshot_count = AttrIter::new(payload).count();
            }
            _ => {}
        }
    }

    Some(DevlinkRegion {
        bus: bus?,
        device: device?,
        name: name?,
        size,
        snapshot_count,
    })
}

/// Recursively flatten a `DEVLINK_ATTR_RESOURCE_LIST` nest into `out`,
/// joining nested resource names under `prefix` with `/`.
fn parse_resource_list(
    bus: &str,
    device: &str,
    prefix: &str,
    data: &[u8],
    out: &mut Vec<DevlinkResource>,
) {
    for (attr_type, payload) in AttrIter::new(data) {
        if attr_type == DEVLINK_ATTR_RESOURCE {
            parse_resource(bus, device, prefix, payload, out);
        }
    }
}

fn parse_resource(
    bus: &str,
    device: &str,
    prefix: &str,
    data: &[u8],
    out: &mut Vec<DevlinkResource>,
) {
    let mut name = String::new();
    let mut id = 0u64;
    let mut size = 0u64;
    let mut occ = None;
    let mut size_valid = false;
    let mut children: Option<&[u8]> = None;

    for (attr_type, payload) in AttrIter::new(data) {
        match attr_type {
            DEVLINK_ATTR_RESOURCE_NAME => name = attr_str(payload).unwrap_or_default(),
            DEVLINK_ATTR_RESOURCE_ID => id = attr_u64(payload).unwrap_or(0),
            DEVLINK_ATTR_RESOURCE_SIZE => size = attr_u64(payload).unwrap_or(0),
            DEVLINK_ATTR_RESOURCE_OCC => occ = attr_u64(payload),
            DEVLINK_ATTR_RESOURCE_SIZE_VALID => {
                size_valid = payload.first().copied().unwrap_or(0) != 0;
            }
            DEVLINK_ATTR_RESOURCE_LIST => children = Some(payload),
            _ => {}
        }
    }

    let full = if prefix.is_empty() {
        name.clone()
    } else {
        format!("{prefix}/{name}")
    };

    out.push(DevlinkResource {
        bus: bus.to_string(),
        device: device.to_string(),
        name: full.clone(),
        id,
        size,
        occ,
        size_valid,
    });

    if let Some(child_data) = children {
        parse_resource_list(bus, device, &full, child_data, out);
    }
}

fn parse_device(data: &[u8]) -> Option<DevlinkDevice> {
    let mut bus = None;
    let mut device = None;

    for (attr_type, payload) in AttrIter::new(data) {
        match attr_type {
            DEVLINK_ATTR_BUS_NAME => {
                bus = attr_str(payload);
            }
            DEVLINK_ATTR_DEV_NAME => {
                device = attr_str(payload);
            }
            _ => {}
        }
    }

    Some(DevlinkDevice {
        bus: bus?,
        device: device?,
    })
}

fn parse_info(data: &[u8]) -> Result<DevlinkInfo> {
    let mut info = DevlinkInfo {
        bus: String::new(),
        device: String::new(),
        driver: String::new(),
        serial: None,
        board_serial: None,
        versions_fixed: Vec::new(),
        versions_running: Vec::new(),
        versions_stored: Vec::new(),
    };

    for (attr_type, payload) in AttrIter::new(data) {
        match attr_type {
            DEVLINK_ATTR_BUS_NAME => {
                info.bus = attr_str(payload).unwrap_or_default();
            }
            DEVLINK_ATTR_DEV_NAME => {
                info.device = attr_str(payload).unwrap_or_default();
            }
            DEVLINK_ATTR_INFO_DRIVER_NAME => {
                info.driver = attr_str(payload).unwrap_or_default();
            }
            DEVLINK_ATTR_INFO_SERIAL_NUMBER => {
                info.serial = attr_str(payload);
            }
            DEVLINK_ATTR_INFO_BOARD_SERIAL_NUMBER => {
                info.board_serial = attr_str(payload);
            }
            DEVLINK_ATTR_INFO_VERSION_FIXED => {
                if let Some(v) = parse_version_nested(payload) {
                    info.versions_fixed.push(v);
                }
            }
            DEVLINK_ATTR_INFO_VERSION_RUNNING => {
                if let Some(v) = parse_version_nested(payload) {
                    info.versions_running.push(v);
                }
            }
            DEVLINK_ATTR_INFO_VERSION_STORED => {
                if let Some(v) = parse_version_nested(payload) {
                    info.versions_stored.push(v);
                }
            }
            _ => {}
        }
    }

    Ok(info)
}

fn parse_version_nested(data: &[u8]) -> Option<VersionInfo> {
    let mut name = None;
    let mut value = None;

    for (attr_type, payload) in AttrIter::new(data) {
        match attr_type {
            DEVLINK_ATTR_INFO_VERSION_NAME => {
                name = attr_str(payload);
            }
            DEVLINK_ATTR_INFO_VERSION_VALUE => {
                value = attr_str(payload);
            }
            _ => {}
        }
    }

    Some(VersionInfo {
        name: name?,
        value: value?,
    })
}

fn parse_port(data: &[u8]) -> Option<DevlinkPort> {
    let mut port = DevlinkPort {
        bus: String::new(),
        device: String::new(),
        index: 0,
        port_type: PortType::NotSet,
        netdev_ifindex: None,
        netdev_name: None,
        ibdev_name: None,
        flavour: None,
        number: None,
        split_subport: None,
        split_group: None,
        pci_pf: None,
        pci_vf: None,
        pci_sf: None,
        controller: None,
    };

    let mut has_index = false;

    for (attr_type, payload) in AttrIter::new(data) {
        match attr_type {
            DEVLINK_ATTR_BUS_NAME => {
                port.bus = attr_str(payload).unwrap_or_default();
            }
            DEVLINK_ATTR_DEV_NAME => {
                port.device = attr_str(payload).unwrap_or_default();
            }
            DEVLINK_ATTR_PORT_INDEX if payload.len() >= 4 => {
                port.index = u32::from_ne_bytes(payload[..4].try_into().unwrap());
                has_index = true;
            }
            DEVLINK_ATTR_PORT_TYPE if payload.len() >= 2 => {
                let v = u16::from_ne_bytes(payload[..2].try_into().unwrap());
                port.port_type = PortType::try_from(v).unwrap_or(PortType::NotSet);
            }
            DEVLINK_ATTR_PORT_NETDEV_IFINDEX if payload.len() >= 4 => {
                port.netdev_ifindex = Some(u32::from_ne_bytes(payload[..4].try_into().unwrap()));
            }
            DEVLINK_ATTR_PORT_NETDEV_NAME => {
                port.netdev_name = attr_str(payload);
            }
            DEVLINK_ATTR_PORT_IBDEV_NAME => {
                port.ibdev_name = attr_str(payload);
            }
            DEVLINK_ATTR_PORT_FLAVOUR if payload.len() >= 2 => {
                let v = u16::from_ne_bytes(payload[..2].try_into().unwrap());
                port.flavour = PortFlavour::try_from(v).ok();
            }
            DEVLINK_ATTR_PORT_NUMBER if payload.len() >= 4 => {
                port.number = Some(u32::from_ne_bytes(payload[..4].try_into().unwrap()));
            }
            DEVLINK_ATTR_PORT_SPLIT_SUBPORT_NUMBER if payload.len() >= 4 => {
                port.split_subport = Some(u32::from_ne_bytes(payload[..4].try_into().unwrap()));
            }
            DEVLINK_ATTR_PORT_SPLIT_GROUP if payload.len() >= 4 => {
                port.split_group = Some(u32::from_ne_bytes(payload[..4].try_into().unwrap()));
            }
            DEVLINK_ATTR_PORT_PCI_PF_NUMBER if payload.len() >= 2 => {
                port.pci_pf = Some(u16::from_ne_bytes(payload[..2].try_into().unwrap()));
            }
            DEVLINK_ATTR_PORT_PCI_VF_NUMBER if payload.len() >= 2 => {
                port.pci_vf = Some(u16::from_ne_bytes(payload[..2].try_into().unwrap()));
            }
            DEVLINK_ATTR_PORT_PCI_SF_NUMBER if payload.len() >= 4 => {
                port.pci_sf = Some(u32::from_ne_bytes(payload[..4].try_into().unwrap()));
            }
            DEVLINK_ATTR_PORT_CONTROLLER_NUMBER if payload.len() >= 4 => {
                port.controller = Some(u32::from_ne_bytes(payload[..4].try_into().unwrap()));
            }
            _ => {}
        }
    }

    if has_index { Some(port) } else { None }
}

/// The device and port a reply names (#777).
struct ReplyHandle {
    bus: Option<String>,
    device: Option<String>,
    port: Option<u32>,
}

impl ReplyHandle {
    fn of(data: &[u8]) -> Self {
        let mut h = Self { bus: None, device: None, port: None };
        for (attr_type, payload) in AttrIter::new(data) {
            match attr_type {
                DEVLINK_ATTR_BUS_NAME => h.bus = attr_str(payload),
                DEVLINK_ATTR_DEV_NAME => h.device = attr_str(payload),
                DEVLINK_ATTR_PORT_INDEX if payload.len() >= 4 => {
                    h.port = Some(u32::from_ne_bytes(payload[..4].try_into().unwrap()));
                }
                _ => {}
            }
        }
        h
    }

    /// Whether it is `bus`/`device`'s. A dump that names a device answers
    /// for every device on a kernel before per-instance filtering, and the
    /// requested names used to be stamped on each reply.
    fn is(&self, bus: &str, device: &str) -> bool {
        self.bus.as_deref().is_none_or(|b| b == bus) && self.device.as_deref().is_none_or(|d| d == device)
    }
}

fn parse_health_response(bus: &str, device: &str, data: &[u8]) -> Option<HealthReporter> {
    let handle = ReplyHandle::of(data);
    if !handle.is(bus, device) {
        return None;
    }
    for (attr_type, payload) in AttrIter::new(data) {
        if attr_type == DEVLINK_ATTR_HEALTH_REPORTER {
            let mut reporter = parse_health_reporter(bus, device, payload)?;
            reporter.port = handle.port;
            return Some(reporter);
        }
    }
    None
}

fn parse_health_reporter(bus: &str, device: &str, data: &[u8]) -> Option<HealthReporter> {
    let mut reporter = HealthReporter {
        bus: bus.to_string(),
        device: device.to_string(),
        name: String::new(),
        state: HealthState::Healthy,
        error_count: 0,
        recover_count: 0,
        auto_recover: false,
        auto_dump: false,
        graceful_period_ms: None,
        dump_ts_jiffies: None,
        port: None,
    };

    for (attr_type, payload) in AttrIter::new(data) {
        match attr_type {
            DEVLINK_ATTR_HEALTH_REPORTER_NAME => {
                reporter.name = attr_str(payload).unwrap_or_default();
            }
            DEVLINK_ATTR_HEALTH_REPORTER_STATE if !payload.is_empty() => {
                reporter.state = HealthState::try_from(payload[0]).unwrap_or(HealthState::Healthy);
            }
            DEVLINK_ATTR_HEALTH_REPORTER_ERR_COUNT if payload.len() >= 8 => {
                reporter.error_count = u64::from_ne_bytes(payload[..8].try_into().unwrap());
            }
            DEVLINK_ATTR_HEALTH_REPORTER_RECOVER_COUNT if payload.len() >= 8 => {
                reporter.recover_count = u64::from_ne_bytes(payload[..8].try_into().unwrap());
            }
            DEVLINK_ATTR_HEALTH_REPORTER_AUTO_RECOVER if !payload.is_empty() => {
                reporter.auto_recover = payload[0] != 0;
            }
            DEVLINK_ATTR_HEALTH_REPORTER_AUTO_DUMP if !payload.is_empty() => {
                reporter.auto_dump = payload[0] != 0;
            }
            DEVLINK_ATTR_HEALTH_REPORTER_GRACEFUL_PERIOD if payload.len() >= 8 => {
                reporter.graceful_period_ms =
                    Some(u64::from_ne_bytes(payload[..8].try_into().unwrap()));
            }
            DEVLINK_ATTR_HEALTH_REPORTER_DUMP_TS if payload.len() >= 8 => {
                reporter.dump_ts_jiffies =
                    Some(u64::from_ne_bytes(payload[..8].try_into().unwrap()));
            }
            _ => {}
        }
    }

    if reporter.name.is_empty() {
        None
    } else {
        Some(reporter)
    }
}

/// The param, region, trap, trap group and trap policer notifications
/// (#1012), read by the parsers
/// of the matching GET replies: the kernel fills a notification as it fills
/// the reply. `None` for any other command, and for one that does not
/// parse.
pub(crate) fn parse_object_notification(cmd: u8, attrs: &[u8]) -> Option<DevlinkEvent> {
    match cmd {
        DEVLINK_CMD_PARAM_NEW | DEVLINK_CMD_PARAM_DEL => {
            let mut bus = None;
            let mut device = None;
            for (attr_type, payload) in AttrIter::new(attrs) {
                match attr_type {
                    DEVLINK_ATTR_BUS_NAME => bus = attr_str(payload),
                    DEVLINK_ATTR_DEV_NAME => device = attr_str(payload),
                    _ => {}
                }
            }
            let param = parse_param_response(&bus?, &device?, attrs)?;
            Some(if cmd == DEVLINK_CMD_PARAM_NEW {
                DevlinkEvent::NewParam(param)
            } else {
                DevlinkEvent::DelParam(param)
            })
        }
        DEVLINK_CMD_REGION_NEW | DEVLINK_CMD_REGION_DEL => {
            let region = parse_region(attrs)?;
            let snapshot = AttrIter::new(attrs)
                .find(|(t, _)| *t == DEVLINK_ATTR_REGION_SNAPSHOT_ID)
                .and_then(|(_, p)| attr_u32(p));
            Some(if cmd == DEVLINK_CMD_REGION_NEW {
                DevlinkEvent::NewRegion { region, snapshot }
            } else {
                DevlinkEvent::DelRegion { region, snapshot }
            })
        }
        DEVLINK_CMD_TRAP_NEW => parse_trap(attrs).map(DevlinkEvent::NewTrap),
        DEVLINK_CMD_TRAP_DEL => parse_trap(attrs).map(DevlinkEvent::DelTrap),
        DEVLINK_CMD_TRAP_GROUP_NEW => parse_trap_group(attrs).map(DevlinkEvent::NewTrapGroup),
        DEVLINK_CMD_TRAP_GROUP_DEL => parse_trap_group(attrs).map(DevlinkEvent::DelTrapGroup),
        DEVLINK_CMD_TRAP_POLICER_NEW => parse_trap_policer(attrs).map(DevlinkEvent::NewTrapPolicer),
        DEVLINK_CMD_TRAP_POLICER_DEL => parse_trap_policer(attrs).map(DevlinkEvent::DelTrapPolicer),
        _ => None,
    }
}

fn parse_param_response(bus: &str, device: &str, data: &[u8]) -> Option<DevlinkParam> {
    if !ReplyHandle::of(data).is(bus, device) {
        return None;
    }
    for (attr_type, payload) in AttrIter::new(data) {
        if attr_type == DEVLINK_ATTR_PARAM {
            return parse_param(bus, device, payload);
        }
    }
    None
}

fn parse_param(bus: &str, device: &str, data: &[u8]) -> Option<DevlinkParam> {
    let mut param = DevlinkParam {
        bus: bus.to_string(),
        device: device.to_string(),
        name: String::new(),
        generic: false,
        values: Vec::new(),
    };

    let mut param_type: Option<u8> = None;

    for (attr_type, payload) in AttrIter::new(data) {
        match attr_type {
            DEVLINK_ATTR_PARAM_NAME => {
                param.name = attr_str(payload).unwrap_or_default();
            }
            DEVLINK_ATTR_PARAM_GENERIC => {
                param.generic = true; // Flag attribute — presence means true
            }
            DEVLINK_ATTR_PARAM_TYPE if !payload.is_empty() => {
                param_type = Some(payload[0]);
            }
            DEVLINK_ATTR_PARAM_VALUES_LIST => {
                // Parse nested value entries
                for (_idx, value_data) in AttrIter::new(payload) {
                    if let Some(pv) = parse_param_value(value_data, param_type) {
                        param.values.push(pv);
                    }
                }
            }
            _ => {}
        }
    }

    if param.name.is_empty() {
        None
    } else {
        Some(param)
    }
}

fn parse_param_value(data: &[u8], param_type: Option<u8>) -> Option<ParamValue> {
    let mut cmode = None;
    let mut value_data: Option<&[u8]> = None;

    for (attr_type, payload) in AttrIter::new(data) {
        match attr_type {
            DEVLINK_ATTR_PARAM_VALUE_CMODE if !payload.is_empty() => {
                cmode = ConfigMode::try_from(payload[0]).ok();
            }
            DEVLINK_ATTR_PARAM_VALUE_DATA => {
                value_data = Some(payload);
            }
            _ => {}
        }
    }

    let cmode = cmode?;
    // A bool is a flag (`DEVLINK_PARAM_TYPE_BOOL`, `NLA_FLAG`): the kernel
    // puts the data attribute, empty, for true and leaves it out for false
    // (`devlink_nl_param_value_fill_one`). Read as a byte, true came back
    // as `U32(0)` and false not at all (#1045).
    if param_type == Some(6) {
        return Some(ParamValue { cmode, data: ParamData::Bool(value_data.is_some()) });
    }
    let raw = value_data?;

    let data = match param_type {
        Some(1) if !raw.is_empty() => ParamData::U8(raw[0]),
        Some(2) if raw.len() >= 2 => {
            ParamData::U16(u16::from_ne_bytes(raw[..2].try_into().unwrap()))
        }
        Some(3) if raw.len() >= 4 => {
            ParamData::U32(u32::from_ne_bytes(raw[..4].try_into().unwrap()))
        }
        Some(5) => ParamData::String(attr_str(raw).unwrap_or_default()),
        _ => ParamData::U32(if raw.len() >= 4 {
            u32::from_ne_bytes(raw[..4].try_into().unwrap())
        } else {
            0
        }),
    };

    Some(ParamValue { cmode, data })
}

/// Extract a null-terminated string from attribute payload.
fn attr_str(payload: &[u8]) -> Option<String> {
    if payload.is_empty() {
        return None;
    }
    let s = std::str::from_utf8(payload)
        .unwrap_or("")
        .trim_end_matches('\0');
    if s.is_empty() {
        None
    } else {
        Some(s.to_string())
    }
}


#[cfg(test)]
mod read_parse_tests {
    use super::*;
    use crate::netlink::builder::MessageBuilder;

    /// A trap lookup reads `ENOENT` and `EOPNOTSUPP` as "no such object"
    /// and keeps `ENODEV` an error, though `is_not_found` counts `ENODEV`
    /// too: the first version of this mapping turned every unknown device
    /// into `Ok(None)` (review of #1057).
    #[test]
    fn a_trap_lookup_keeps_enodev_and_reads_enoent_as_none() {
        let answer = |errno| trap_object(Err(Error::from_errno(errno)), parse_trap_group);
        assert!(answer(libc::ENODEV).is_err_and(|e| e.is_no_device()));
        assert!(matches!(answer(libc::ENOENT), Ok(None)));
        assert!(matches!(answer(libc::EOPNOTSUPP), Ok(None)));
        assert!(answer(libc::EPERM).is_err_and(|e| e.is_permission_denied()));
    }

    /// Build a bare attribute region (no headers) for feeding to the
    /// free parse functions, which expect the post-GENL_HDRLEN slice.
    fn attrs(build: impl FnOnce(&mut MessageBuilder)) -> Vec<u8> {
        let mut b = MessageBuilder::new(0, 0);
        build(&mut b);
        // Strip the 16-byte nlmsghdr the builder prepends.
        b.as_bytes()[16..].to_vec()
    }

    /// #1061: a rate dump names a leaf by its port and a node by its
    /// name, with what the kernel reports for each; a type nlink does not
    /// know is left out.
    #[test]
    fn a_rate_reads_a_leaf_by_its_port_and_a_node_by_its_name() {
        let leaf = attrs(|b| {
            b.append_attr_str(DEVLINK_ATTR_BUS_NAME, "netdevsim");
            b.append_attr_str(DEVLINK_ATTR_DEV_NAME, "netdevsim1");
            b.append_attr_u16(DEVLINK_ATTR_RATE_TYPE, DEVLINK_RATE_TYPE_LEAF);
            b.append_attr_u32(DEVLINK_ATTR_PORT_INDEX, 128);
            b.append_attr_u64(DEVLINK_ATTR_RATE_TX_SHARE, 0);
            b.append_attr_u64(DEVLINK_ATTR_RATE_TX_MAX, 625_000);
            b.append_attr_str(DEVLINK_ATTR_RATE_PARENT_NODE_NAME, "grp");
        });
        let read = parse_rate_object(&leaf).expect("a leaf");
        let mut want = DevlinkRate::leaf("netdevsim", "netdevsim1", 128).parent_node("grp");
        want.tx_share = Some(0);
        want.tx_max = Some(625_000);
        assert_eq!(read, want);

        let node = attrs(|b| {
            b.append_attr_str(DEVLINK_ATTR_BUS_NAME, "netdevsim");
            b.append_attr_str(DEVLINK_ATTR_DEV_NAME, "netdevsim1");
            b.append_attr_u16(DEVLINK_ATTR_RATE_TYPE, DEVLINK_RATE_TYPE_NODE);
            b.append_attr_str(DEVLINK_ATTR_RATE_NODE_NAME, "grp");
            b.append_attr_u64(DEVLINK_ATTR_RATE_TX_SHARE, 125_000);
            b.append_attr_u64(DEVLINK_ATTR_RATE_TX_MAX, 1_250_000);
        });
        let read = parse_rate_object(&node).expect("a node");
        let mut want = DevlinkRate::new("netdevsim", "netdevsim1", "grp");
        want.tx_share = Some(125_000);
        want.tx_max = Some(1_250_000);
        assert_eq!(read, want);

        let unknown = attrs(|b| b.append_attr_u16(DEVLINK_ATTR_RATE_TYPE, 7));
        assert_eq!(parse_rate_object(&unknown), None);
    }

    /// #1045: a bool parameter's value is a flag. True is the data
    /// attribute with no payload, false is no data attribute; each read
    /// as the bool, in its configuration mode. True read as `U32(0)` and
    /// false was dropped.
    #[test]
    fn a_bool_parameter_reads_as_its_flag() {
        let value = |cmode: u8, on: bool| {
            attrs(|b| {
                b.append_attr_u8(DEVLINK_ATTR_PARAM_VALUE_CMODE, cmode);
                if on {
                    b.append_attr(DEVLINK_ATTR_PARAM_VALUE_DATA, &[]);
                }
            })
        };
        let param = attrs(|b| {
            b.append_attr_str(DEVLINK_ATTR_PARAM_NAME, "test1");
            b.append_attr_u8(DEVLINK_ATTR_PARAM_TYPE, 6);
            let list = b.nest_start(DEVLINK_ATTR_PARAM_VALUES_LIST);
            for (cmode, on) in [(0, true), (1, false)] {
                b.append_attr(DEVLINK_ATTR_PARAM_VALUE, &value(cmode, on));
            }
            b.nest_end(list);
        });
        let read = parse_param("netdevsim", "netdevsim1", &param).expect("a parameter");
        assert_eq!(read.values.len(), 2, "{:?}", read.values);
        let (runtime, driverinit) = (&read.values[0], &read.values[1]);
        assert!(runtime.cmode == ConfigMode::Runtime && matches!(runtime.data, ParamData::Bool(true)), "{runtime:?}");
        assert!(driverinit.cmode == ConfigMode::Driverinit && matches!(driverinit.data, ParamData::Bool(false)), "{driverinit:?}");
    }

    /// #777: a reply for another device is not this one's, whatever the
    /// request named, and a port's reporter says which port.
    #[test]
    fn replies_are_the_requested_devices_and_reporters_know_their_port() {
        let reply = |dev: &str, port: Option<u32>, name: &str| {
            attrs(|b| {
                b.append_attr_str(DEVLINK_ATTR_BUS_NAME, "netdevsim");
                b.append_attr_str(DEVLINK_ATTR_DEV_NAME, dev);
                if let Some(p) = port {
                    b.append_attr(DEVLINK_ATTR_PORT_INDEX, &p.to_ne_bytes());
                }
                let nest = b.nest_start(DEVLINK_ATTR_HEALTH_REPORTER);
                b.append_attr_str(DEVLINK_ATTR_HEALTH_REPORTER_NAME, name);
                b.nest_end(nest);
            })
        };
        let mine = parse_health_response("netdevsim", "netdevsim1", &reply("netdevsim1", None, "fw")).unwrap();
        assert_eq!((mine.name.as_str(), mine.port), ("fw", None));
        let port = parse_health_response("netdevsim", "netdevsim1", &reply("netdevsim1", Some(3), "tx")).unwrap();
        assert_eq!((port.name.as_str(), port.port), ("tx", Some(3)));
        assert!(parse_health_response("netdevsim", "netdevsim1", &reply("netdevsim2", None, "fw")).is_none());

        let param = |dev: &str| {
            attrs(|b| {
                b.append_attr_str(DEVLINK_ATTR_BUS_NAME, "netdevsim");
                b.append_attr_str(DEVLINK_ATTR_DEV_NAME, dev);
                let nest = b.nest_start(DEVLINK_ATTR_PARAM);
                b.append_attr_str(DEVLINK_ATTR_PARAM_NAME, "max_macs");
                b.nest_end(nest);
            })
        };
        assert!(parse_param_response("netdevsim", "netdevsim1", &param("netdevsim1")).is_some());
        assert!(parse_param_response("netdevsim", "netdevsim1", &param("netdevsim2")).is_none());
    }

    #[test]
    fn parse_shared_buffer_basic() {
        let data = attrs(|b| {
            b.append_attr_str(DEVLINK_ATTR_BUS_NAME, "pci");
            b.append_attr_str(DEVLINK_ATTR_DEV_NAME, "0000:03:00.0");
            b.append_attr(DEVLINK_ATTR_SB_INDEX, &0u32.to_ne_bytes());
            b.append_attr(DEVLINK_ATTR_SB_SIZE, &16_000_000u32.to_ne_bytes());
            b.append_attr(DEVLINK_ATTR_SB_INGRESS_POOL_COUNT, &4u16.to_ne_bytes());
            b.append_attr(DEVLINK_ATTR_SB_EGRESS_POOL_COUNT, &4u16.to_ne_bytes());
        });
        let sb = parse_shared_buffer(&data).expect("parse");
        assert_eq!(sb.bus, "pci");
        assert_eq!(sb.device, "0000:03:00.0");
        assert_eq!(sb.index, 0);
        assert_eq!(sb.size, 16_000_000);
        assert_eq!(sb.ingress_pools, 4);
        assert_eq!(sb.egress_pools, 4);
    }

    #[test]
    fn parse_trap_basic() {
        let data = attrs(|b| {
            b.append_attr_str(DEVLINK_ATTR_BUS_NAME, "pci");
            b.append_attr_str(DEVLINK_ATTR_DEV_NAME, "0000:03:00.0");
            b.append_attr_str(DEVLINK_ATTR_TRAP_NAME, "source_mac_is_multicast");
            b.append_attr(DEVLINK_ATTR_TRAP_ACTION, &[DEVLINK_TRAP_ACTION_DROP]);
            b.append_attr(DEVLINK_ATTR_TRAP_TYPE, &[DEVLINK_TRAP_TYPE_DROP]);
            b.append_attr(DEVLINK_ATTR_TRAP_GENERIC, &[]);
            b.append_attr_str(DEVLINK_ATTR_TRAP_GROUP_NAME, "l2_drops");
        });
        let t = parse_trap(&data).expect("parse");
        assert_eq!(t.name, "source_mac_is_multicast");
        assert_eq!(t.action, TrapAction::Drop);
        assert_eq!(t.trap_type, TrapType::Drop);
        assert!(t.generic);
        assert_eq!(t.group.as_deref(), Some("l2_drops"));
    }

    #[test]
    fn parse_trap_unknown_action_is_forward_compat() {
        let data = attrs(|b| {
            b.append_attr_str(DEVLINK_ATTR_BUS_NAME, "pci");
            b.append_attr_str(DEVLINK_ATTR_DEV_NAME, "d");
            b.append_attr_str(DEVLINK_ATTR_TRAP_NAME, "future");
            b.append_attr(DEVLINK_ATTR_TRAP_ACTION, &[99]);
        });
        let t = parse_trap(&data).expect("parse");
        assert_eq!(t.action, TrapAction::Unknown(99));
    }

    #[test]
    fn parse_region_counts_snapshots() {
        let data = attrs(|b| {
            b.append_attr_str(DEVLINK_ATTR_BUS_NAME, "pci");
            b.append_attr_str(DEVLINK_ATTR_DEV_NAME, "d");
            b.append_attr_str(DEVLINK_ATTR_REGION_NAME, "cr-space");
            b.append_attr(DEVLINK_ATTR_REGION_SIZE, &1024u64.to_ne_bytes());
            // Two snapshot sub-attrs nested under SNAPSHOTS.
            let tok = b.nest_start(DEVLINK_ATTR_REGION_SNAPSHOTS);
            b.append_attr(1, &0u32.to_ne_bytes());
            b.append_attr(1, &1u32.to_ne_bytes());
            b.nest_end(tok);
        });
        let r = parse_region(&data).expect("parse");
        assert_eq!(r.name, "cr-space");
        assert_eq!(r.size, Some(1024));
        assert_eq!(r.snapshot_count, 2);
    }

    #[test]
    fn parse_resource_tree_flattens_with_paths() {
        // Build RESOURCE_LIST { RESOURCE(kvd) { RESOURCE_LIST {
        //   RESOURCE(linear) } } }.
        let data = attrs(|b| {
            let list = b.nest_start(DEVLINK_ATTR_RESOURCE_LIST);
            let parent = b.nest_start(DEVLINK_ATTR_RESOURCE);
            b.append_attr_str(DEVLINK_ATTR_RESOURCE_NAME, "kvd");
            b.append_attr(DEVLINK_ATTR_RESOURCE_ID, &1u64.to_ne_bytes());
            b.append_attr(DEVLINK_ATTR_RESOURCE_SIZE, &1000u64.to_ne_bytes());
            let child_list = b.nest_start(DEVLINK_ATTR_RESOURCE_LIST);
            let child = b.nest_start(DEVLINK_ATTR_RESOURCE);
            b.append_attr_str(DEVLINK_ATTR_RESOURCE_NAME, "linear");
            b.append_attr(DEVLINK_ATTR_RESOURCE_ID, &2u64.to_ne_bytes());
            b.append_attr(DEVLINK_ATTR_RESOURCE_SIZE, &500u64.to_ne_bytes());
            b.append_attr(DEVLINK_ATTR_RESOURCE_OCC, &123u64.to_ne_bytes());
            b.nest_end(child);
            b.nest_end(child_list);
            b.nest_end(parent);
            b.nest_end(list);
        });

        let mut out = Vec::new();
        for (attr_type, payload) in AttrIter::new(&data) {
            if attr_type == DEVLINK_ATTR_RESOURCE_LIST {
                parse_resource_list("pci", "d", "", payload, &mut out);
            }
        }
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].name, "kvd");
        assert_eq!(out[0].size, 1000);
        assert_eq!(out[1].name, "kvd/linear");
        assert_eq!(out[1].size, 500);
        assert_eq!(out[1].occ, Some(123));
    }
}

/// #979, without a device: the three requests against a replayed socket
/// whose recording is written by hand, attribute numbers from
/// `devlink.h`. There is no `netdevsim` where the tests run.
#[cfg(all(test, feature = "replay"))]
mod request_shape_tests {
    use super::*;
    use crate::netlink::protocol::ProtocolState;
    use crate::replay::{Fixture, Frame, Hook};

    /// devlink's family id in these recordings.
    const FAMILY: u16 = 0x18;

    fn nla(ty: u16, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&((4 + payload.len()) as u16).to_ne_bytes());
        out.extend_from_slice(&ty.to_ne_bytes());
        out.extend_from_slice(payload);
        out.resize(out.len().next_multiple_of(4), 0);
        out
    }

    /// A request for `netdevsim/netdevsim1`: `NLM_F_REQUEST | NLM_F_ACK`
    /// (0x5), the genl header (`cmd`, version 1), the handle
    /// (`BUS_NAME` 1, `DEV_NAME` 2), then `attrs`.
    fn request(cmd: u8, attrs: &[Vec<u8>]) -> Vec<u8> {
        let body = [vec![cmd, 1, 0, 0], nla(1, b"netdevsim\0"), nla(2, b"netdevsim1\0"), attrs.concat()].concat();
        let mut out = Vec::new();
        out.extend_from_slice(&((16 + body.len()) as u32).to_ne_bytes());
        out.extend_from_slice(&FAMILY.to_ne_bytes());
        out.extend_from_slice(&0x5u16.to_ne_bytes());
        out.extend_from_slice(&1u32.to_ne_bytes());
        out.extend_from_slice(&0u32.to_ne_bytes());
        out.extend_from_slice(&body);
        out
    }

    /// The kernel's acknowledgement of `request`: `NLMSG_ERROR` (2) with
    /// error 0 and the request's header.
    fn ack(request: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&36u32.to_ne_bytes());
        out.extend_from_slice(&2u16.to_ne_bytes());
        out.extend_from_slice(&0u16.to_ne_bytes());
        out.extend_from_slice(&1u32.to_ne_bytes());
        out.extend_from_slice(&0u32.to_ne_bytes());
        out.extend_from_slice(&0i32.to_ne_bytes());
        out.extend_from_slice(&request[..16]);
        out
    }

    /// A connection that expects exactly `request` and acknowledges it.
    fn expecting(request: Vec<u8>) -> Connection<Devlink> {
        let frames = vec![Frame::Sent(request.clone()), Frame::Received(ack(&request))];
        let socket = NetlinkSocket::new(Devlink::PROTOCOL)
            .expect("a netlink socket")
            .with_hook(Hook::replay(&Fixture::new(frames)));
        let state = Devlink {
            family_id: FAMILY,
            ..Default::default()
        };
        Connection::from_parts(socket, state).timeout(std::time::Duration::from_secs(2))
    }

    /// `PARAM_SET` (39): name (81), type (83), cmode (87) and data (86),
    /// all beside the handle.
    #[tokio::test]
    async fn set_param_sends_the_value_flat() {
        let conn = expecting(request(
            39,
            &[nla(81, b"max_macs\0"), nla(83, &[3]), nla(87, &[1]), nla(86, &64u32.to_ne_bytes())],
        ));
        conn.set_param("netdevsim", "netdevsim1", "max_macs", ConfigMode::Driverinit, ParamData::U32(64))
            .await
            .expect("the request is the one the kernel reads");
    }

    /// A bool is a flag: the data attribute with no payload for `true`,
    /// no data attribute for `false`. Its type is 6 (`NLA_FLAG`).
    #[tokio::test]
    async fn set_param_sends_a_bool_as_a_flag() {
        let name = || nla(81, b"test1\0");
        let on = expecting(request(39, &[name(), nla(83, &[6]), nla(87, &[0]), nla(86, &[])]));
        on.set_param("netdevsim", "netdevsim1", "test1", ConfigMode::Runtime, ParamData::Bool(true))
            .await
            .expect("true is the flag, present and empty");
        let off = expecting(request(39, &[name(), nla(83, &[6]), nla(87, &[0])]));
        off.set_param("netdevsim", "netdevsim1", "test1", ConfigMode::Runtime, ParamData::Bool(false))
            .await
            .expect("false is the flag left out");
    }

    /// #1061: `RATE_SET` (75) finds a leaf by its port (`PORT_INDEX` 3)
    /// and a node by its name (168); `RATE_NEW` (76) creates a node. No
    /// request carries the type (165). Then tx_share (166), tx_max (167)
    /// and the parent (169).
    #[tokio::test]
    async fn rate_requests_name_a_leaf_by_its_port_and_a_node_by_its_name() {
        let conn = expecting(request(
            75,
            &[
                nla(3, &128u32.to_ne_bytes()),
                nla(167, &625_000u64.to_ne_bytes()),
                nla(169, b"grp\0"),
            ],
        ));
        let leaf = DevlinkRate::leaf("netdevsim", "netdevsim1", 128)
            .tx_max(crate::Rate::mbit(5))
            .parent_node("grp");
        conn.set_rate(&leaf).await.expect("the leaf is found by its port");

        let conn = expecting(request(
            76,
            &[
                nla(168, b"grp\0"),
                nla(166, &125_000u64.to_ne_bytes()),
                nla(167, &1_250_000u64.to_ne_bytes()),
            ],
        ));
        let node = DevlinkRate::new("netdevsim", "netdevsim1", "grp")
            .tx_share(crate::Rate::mbit(1))
            .tx_max(crate::Rate::mbit(10));
        conn.add_rate(&node).await.expect("the node is created by its name");

        // Nothing is sent for a leaf: it is the driver's to create.
        let conn = expecting(request(76, &[]));
        let err = conn.add_rate(&leaf).await.expect_err("a leaf cannot be added");
        assert!(err.to_string().contains("set_rate"), "{err}");
    }

    /// `HEALTH_REPORTER_RECOVER` (54) and `_SET` (53): the reporter's name
    /// (115) and its settings (auto-recover 121, auto-dump 141, graceful
    /// period 120) beside the handle.
    #[tokio::test]
    async fn health_reporter_requests_name_the_reporter_flat() {
        let conn = expecting(request(54, &[nla(115, b"dummy\0")]));
        conn.health_reporter_recover("netdevsim", "netdevsim1", "dummy")
            .await
            .expect("the request is the one the kernel reads");

        let conn = expecting(request(
            53,
            &[nla(115, b"dummy\0"), nla(121, &[1]), nla(141, &[0]), nla(120, &5000u64.to_ne_bytes())],
        ));
        conn.set_health_reporter("netdevsim", "netdevsim1", "dummy", Some(true), Some(false), Some(5000))
            .await
            .expect("the request is the one the kernel reads");
    }
}

/// Param, region and trap notifications (#1012), on bytes written by hand
/// from `include/uapi/linux/devlink.h` and `third_party/ynl-specs/devlink.yaml`
/// (attribute ids as numbers): there is no devlink device on the test host.
#[cfg(test)]
mod notification_tests {
    use super::*;

    fn nla(kind: u16, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&((4 + payload.len()) as u16).to_ne_bytes());
        out.extend_from_slice(&kind.to_ne_bytes());
        out.extend_from_slice(payload);
        out.resize(out.len().next_multiple_of(4), 0);
        out
    }

    /// BUS_NAME (1), DEV_NAME (2).
    fn handle() -> Vec<u8> {
        [nla(1, b"netdevsim\0"), nla(2, b"netdevsim1\0")].concat()
    }

    #[test]
    fn a_param_notification_is_the_param() {
        // PARAM (80): PARAM_NAME (81), PARAM_TYPE (83) = 3 (u32),
        // PARAM_VALUES_LIST (84) of PARAM_VALUE (85): CMODE (87) = 0
        // (runtime), DATA (86).
        let value = [nla(87, &[0]), nla(86, &1500u32.to_ne_bytes())].concat();
        let param = [
            nla(81, b"test1\0"),
            nla(83, &[3]),
            nla(84 | 1 << 15, &nla(85 | 1 << 15, &value)),
        ]
        .concat();
        let attrs = [handle(), nla(80 | 1 << 15, &param)].concat();
        let Some(DevlinkEvent::NewParam(p)) = parse_object_notification(40, &attrs) else {
            panic!("message 40 is a new param");
        };
        assert_eq!((p.bus.as_str(), p.device.as_str(), p.name.as_str()), ("netdevsim", "netdevsim1", "test1"));
        assert_eq!(p.values.len(), 1);
        assert!(matches!(p.values[0].data, ParamData::U32(1500)), "{:?}", p.values[0]);
        assert!(matches!(parse_object_notification(41, &attrs), Some(DevlinkEvent::DelParam(_))));
    }

    #[test]
    fn region_notifications_say_whether_they_are_about_a_snapshot() {
        // REGION_NAME (88), REGION_SIZE (89, u64) for the region;
        // REGION_SNAPSHOT_ID (92, u32) for a snapshot.
        let region = [handle(), nla(88, b"dummy\0"), nla(89, &32768u64.to_ne_bytes())].concat();
        let Some(DevlinkEvent::NewRegion { region: r, snapshot }) =
            parse_object_notification(44, &region)
        else {
            panic!("message 44 is a new region");
        };
        assert_eq!((r.name.as_str(), r.size, snapshot), ("dummy", Some(32768), None));
        let taken = [handle(), nla(88, b"dummy\0"), nla(92, &7u32.to_ne_bytes())].concat();
        let Some(DevlinkEvent::DelRegion { region: r, snapshot }) =
            parse_object_notification(45, &taken)
        else {
            panic!("message 45 is a deleted region or snapshot");
        };
        assert_eq!((r.name.as_str(), r.size, snapshot), ("dummy", None, Some(7)));
    }

    #[test]
    fn trap_notifications_carry_the_trap_and_others_are_not_theirs() {
        // TRAP_NAME (130), TRAP_ACTION (131) = 1 (trap), TRAP_TYPE (132) =
        // 1 (exception), TRAP_GROUP_NAME (135).
        let trap = [
            handle(),
            nla(130, b"igmp_query\0"),
            nla(131, &[1]),
            nla(132, &[1]),
            nla(135, b"mc_snooping\0"),
        ]
        .concat();
        let Some(DevlinkEvent::NewTrap(t)) = parse_object_notification(63, &trap) else {
            panic!("message 63 is a new trap");
        };
        assert_eq!((t.name.as_str(), t.action, t.trap_type), ("igmp_query", TrapAction::Trap, TrapType::Exception));
        assert_eq!(t.group.as_deref(), Some("mc_snooping"));
        assert!(matches!(parse_object_notification(64, &trap), Some(DevlinkEvent::DelTrap(_))));
        // A device notification is not one of these, and a param without a
        // name does not parse.
        assert!(parse_object_notification(3, &handle()).is_none());
        assert!(parse_object_notification(40, &handle()).is_none());
    }

    /// Ids from devlink.h's enums, as numbers: TRAP_GROUP_NEW 67, DEL 68,
    /// TRAP_POLICER_NEW 71, DEL 72; TRAP_GENERIC (133, flag),
    /// TRAP_GROUP_NAME (135), TRAP_POLICER_ID (142, u32), RATE (143, u64),
    /// BURST (144, u64), STATS (129, nest) of STATS_RX_PACKETS (0),
    /// RX_BYTES (1), RX_DROPPED (2), each u64.
    #[test]
    fn trap_group_notifications_carry_the_group_its_policer_and_counters() {
        let stats = [nla(0, &12u64.to_ne_bytes()), nla(1, &3456u64.to_ne_bytes())].concat();
        let group = [
            handle(),
            nla(135, b"l2_drops\0"),
            nla(133, &[]),
            nla(142, &1u32.to_ne_bytes()),
            nla(129 | 1 << 15, &stats),
        ]
        .concat();
        let Some(DevlinkEvent::NewTrapGroup(g)) = parse_object_notification(67, &group) else {
            panic!("message 67 is a new trap group");
        };
        assert_eq!(
            (g.bus.as_str(), g.device.as_str(), g.name.as_str()),
            ("netdevsim", "netdevsim1", "l2_drops")
        );
        assert!(g.generic);
        assert_eq!((g.policer, g.rx_packets, g.rx_bytes), (Some(1), Some(12), Some(3456)));
        let Some(DevlinkEvent::DelTrapGroup(d)) = parse_object_notification(68, &group) else {
            panic!("message 68 is a deleted trap group");
        };
        assert_eq!(d, g);
        // A group with no policer, no flag and no counters.
        let bare = [handle(), nla(135, b"acl_drops\0")].concat();
        let Some(DevlinkEvent::NewTrapGroup(b)) = parse_object_notification(67, &bare) else {
            panic!("a bare group parses");
        };
        assert_eq!((b.generic, b.policer, b.rx_packets, b.rx_bytes), (false, None, None, None));
        // A group without its name does not.
        assert!(parse_object_notification(67, &handle()).is_none());
    }

    #[test]
    fn trap_policer_notifications_carry_the_rate_burst_and_drops() {
        let policer = [
            handle(),
            nla(142, &3u32.to_ne_bytes()),
            nla(143, &1000u64.to_ne_bytes()),
            nla(144, &128u64.to_ne_bytes()),
            nla(129 | 1 << 15, &nla(2, &77u64.to_ne_bytes())),
        ]
        .concat();
        let Some(DevlinkEvent::NewTrapPolicer(p)) = parse_object_notification(71, &policer) else {
            panic!("message 71 is a new trap policer");
        };
        assert_eq!((p.id, p.rate, p.burst, p.dropped), (3, Some(1000), Some(128), Some(77)));
        assert!(matches!(
            parse_object_notification(72, &policer),
            Some(DevlinkEvent::DelTrapPolicer(d)) if d == p
        ));
        // A policer without its id does not parse.
        assert!(parse_object_notification(71, &handle()).is_none());
        // Neither is a trap's notification (63/64) or a group's.
        assert!(!matches!(parse_object_notification(67, &policer), Some(DevlinkEvent::NewTrapPolicer(_))));
    }
}
