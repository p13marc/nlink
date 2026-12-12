//! Typed request + reply structs for the DPLL family.
//!
//! Every struct in this file is declared via
//! `#[derive(GenlMessage)]` from `nlink-macros` — the wire-format
//! plumbing (`to_bytes` / `from_bytes`) is generated, leaving the
//! Rust-side declaration to read like a schema document.
//!
//! Compare with the hand-written GENL families
//! (`crates/nlink/src/netlink/genl/wireguard/`, `macsec/`, etc.)
//! where the equivalent code spans 200+ lines of manual
//! `MessageBuilder` + `AttrIter` walks.

use crate::macros::{GenlMessage, NetlinkAttrs};

use super::types::{
    DpllAttr, DpllClockQualityLevel, DpllCmd, DpllFeatureState, DpllLockStatus,
    DpllLockStatusError, DpllMode, DpllPinAttr, DpllPinCapabilities, DpllPinDirection,
    DpllPinState, DpllPinType, DpllType,
};

// ============================================================
// Device-side messages
// ============================================================

/// `DPLL_CMD_DEVICE_GET` request — single-device get or dump.
///
/// Set `id` to `Some(id)` for a single-device query (sent with
/// `NLM_F_REQUEST | NLM_F_ACK` via `Connection::send_typed`).
/// Set `id` to `None` for a full dump via
/// `Connection::dump_typed_stream` — the dump emits no
/// `DPLL_A_ID` attribute (matches the kernel's "no filter ⇒ list
/// every device" shape).
#[derive(GenlMessage, Debug, Default, Clone)]
#[genl_message(cmd = DpllCmd::DeviceGet)]
pub struct DpllDeviceGetRequest {
    /// Device ID to query. `None` = "no filter; dump all".
    #[genl_attr(DpllAttr::Id)]
    pub id: Option<u32>,
}

impl DpllDeviceGetRequest {
    /// Construct a single-device get request by ID.
    pub fn by_id(id: u32) -> Self {
        Self { id: Some(id) }
    }

    /// Construct a dump request (no ID filter).
    pub fn dump() -> Self {
        Self { id: None }
    }
}

/// `DPLL_CMD_DEVICE_GET` / `_CHANGE_NTF` reply — a device's
/// complete state.
///
/// Every field reflects an attribute the kernel may emit:
/// values present in every reply are non-`Option`; values added
/// in later kernel versions or only emitted in some configurations
/// are `Option<T>`. The macro derive defaults missing fields to
/// their type-defaults, so consumers can match on `None` to detect
/// "the kernel didn't ship this attribute" without surfacing a
/// parse error.
///
/// **Scaling fields:**
/// - `temp_mdeg` is milli-degrees Celsius. Divide by
///   [`super::DPLL_TEMP_DIVIDER`] (= 1000) for °C.
#[derive(GenlMessage, Debug, Default, Clone)]
#[genl_message(cmd = DpllCmd::DeviceGet)]
#[non_exhaustive]
pub struct DpllDeviceReply {
    /// Numeric device ID (stable across the kernel's lifetime).
    #[genl_attr(DpllAttr::Id)]
    pub id: u32,
    /// Driver module name (e.g., `"ice"`, `"mlx5"`).
    #[genl_attr(DpllAttr::ModuleName)]
    pub module_name: String,
    /// Hardware clock identifier (PCIe BDF-derived per UAPI).
    #[genl_attr(DpllAttr::ClockId)]
    pub clock_id: u64,
    /// Current mode. `None` if the kernel didn't ship the
    /// attribute (shouldn't happen on a normal `DEVICE_GET` —
    /// would indicate a kernel/binary mismatch).
    #[genl_attr(DpllAttr::Mode, repr = "u32")]
    pub mode: Option<DpllMode>,
    /// Modes the device supports. Each `DPLL_A_MODE_SUPPORTED`
    /// attr in the response is one element.
    #[genl_attr(DpllAttr::ModeSupported, repr = "u32")]
    pub mode_supported: Vec<DpllMode>,
    /// Current lock state. `None` if absent — see `mode` note.
    #[genl_attr(DpllAttr::LockStatus, repr = "u32")]
    pub lock_status: Option<DpllLockStatus>,
    /// Device temperature, milli-degrees Celsius. `None` if the
    /// driver doesn't expose temperature.
    #[genl_attr(DpllAttr::Temp)]
    pub temp_mdeg: Option<i32>,
    /// DPLL kind (PPS / EEC). `None` if absent.
    #[genl_attr(DpllAttr::Type, repr = "u32")]
    pub kind: Option<DpllType>,
    /// Reason for lock failure (kernel 6.10+). `None` on older
    /// kernels or when no error is active.
    #[genl_attr(DpllAttr::LockStatusError, repr = "u32")]
    pub lock_status_error: Option<DpllLockStatusError>,
    /// Currently-asserted ITU-T G.8264 quality levels (kernel
    /// 6.10+; may be multiple, hence Vec).
    #[genl_attr(DpllAttr::ClockQualityLevel, repr = "u32")]
    pub clock_quality_level: Vec<DpllClockQualityLevel>,
    /// Phase-offset monitor on/off (kernel 6.12+). `None` on
    /// older kernels.
    #[genl_attr(DpllAttr::PhaseOffsetMonitor, repr = "u32")]
    pub phase_offset_monitor: Option<DpllFeatureState>,
    /// Moving-average factor for phase-offset reporting
    /// (kernel 6.12+).
    #[genl_attr(DpllAttr::PhaseOffsetAvgFactor)]
    pub phase_offset_avg_factor: Option<u32>,
    /// Frequency monitor on/off (kernel 6.12+).
    #[genl_attr(DpllAttr::FrequencyMonitor, repr = "u32")]
    pub frequency_monitor: Option<DpllFeatureState>,
}

/// `DPLL_CMD_DEVICE_SET` request — mutate a device's state.
///
/// Construct with [`Self::new`] then chain setter methods for
/// the fields you want to change. Unset fields stay `None` and
/// are omitted from the wire request (`Option`-typed attrs).
#[derive(GenlMessage, Debug, Default, Clone)]
#[genl_message(cmd = DpllCmd::DeviceSet)]
pub struct DpllDeviceSetRequest {
    /// Target device ID. Always present.
    #[genl_attr(DpllAttr::Id)]
    pub id: u32,
    /// New mode, if changing.
    #[genl_attr(DpllAttr::Mode, repr = "u32")]
    pub mode: Option<DpllMode>,
    /// Toggle the kernel 6.12+ phase-offset monitor.
    #[genl_attr(DpllAttr::PhaseOffsetMonitor, repr = "u32")]
    pub phase_offset_monitor: Option<DpllFeatureState>,
    /// Set the moving-average factor for phase-offset reporting
    /// (kernel 6.12+).
    #[genl_attr(DpllAttr::PhaseOffsetAvgFactor)]
    pub phase_offset_avg_factor: Option<u32>,
    /// Toggle the kernel 6.12+ frequency monitor.
    #[genl_attr(DpllAttr::FrequencyMonitor, repr = "u32")]
    pub frequency_monitor: Option<DpllFeatureState>,
}

impl DpllDeviceSetRequest {
    /// Start a set request targeting `id`. Chain `mode(...)`,
    /// `phase_offset_monitor(...)`, etc. before sending.
    pub fn new(id: u32) -> Self {
        Self {
            id,
            ..Self::default()
        }
    }

    /// Switch the device into the given mode.
    #[must_use]
    pub fn mode(mut self, mode: DpllMode) -> Self {
        self.mode = Some(mode);
        self
    }

    /// Enable or disable the kernel 6.12+ phase-offset monitor.
    #[must_use]
    pub fn phase_offset_monitor(mut self, state: DpllFeatureState) -> Self {
        self.phase_offset_monitor = Some(state);
        self
    }

    /// Set the moving-average factor for phase-offset reporting
    /// (kernel 6.12+).
    #[must_use]
    pub fn phase_offset_avg_factor(mut self, factor: u32) -> Self {
        self.phase_offset_avg_factor = Some(factor);
        self
    }

    /// Enable or disable the kernel 6.12+ frequency monitor.
    #[must_use]
    pub fn frequency_monitor(mut self, state: DpllFeatureState) -> Self {
        self.frequency_monitor = Some(state);
        self
    }
}

impl DpllDeviceReply {
    /// Device temperature in degrees Celsius, if reported.
    /// Convenience wrapper around the raw `temp_mdeg` field.
    pub fn temp_celsius(&self) -> Option<f32> {
        self.temp_mdeg.map(|m| m as f32 / super::DPLL_TEMP_DIVIDER as f32)
    }
}

// ============================================================
// Pin-side nested attribute groups
// ============================================================

/// One `DPLL_A_PIN_PARENT_DEVICE` nest: a pin as one DPLL device sees
/// it.
///
/// A pin can be attached to several devices (an EEC and a PPS DPLL
/// sharing one input is the usual case), and its direction, priority,
/// state and phase offset are per device. The kernel sends one nest per
/// device and takes the same shape in a `pin-set`: `parent_id` names the
/// device, the other fields are what to change on it.
///
/// These were read and written at the top level of the pin message, where
/// the kernel neither puts nor looks for them (#978).
#[derive(NetlinkAttrs, Debug, Default, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DpllPinParentDevice {
    /// The device's id.
    #[genl_attr(DpllPinAttr::ParentId)]
    pub parent_id: u32,
    /// Direction (input / output) on this device.
    #[genl_attr(DpllPinAttr::Direction, repr = "u32")]
    pub direction: Option<DpllPinDirection>,
    /// Selection priority on this device (lower wins).
    #[genl_attr(DpllPinAttr::Prio)]
    pub prio: Option<u32>,
    /// State on this device.
    #[genl_attr(DpllPinAttr::State, repr = "u32")]
    pub state: Option<DpllPinState>,
    /// Measured phase offset against this device (attoseconds × 1000;
    /// [`Self::phase_offset_ns`] for nanoseconds). Kernel `s64`.
    #[genl_attr(DpllPinAttr::PhaseOffset)]
    pub phase_offset: Option<i64>,
}

impl DpllPinParentDevice {
    /// The pin on device `parent_id`, with nothing to change yet: for a
    /// [`DpllPinSetRequest`].
    pub fn new(parent_id: u32) -> Self {
        Self {
            parent_id,
            ..Self::default()
        }
    }

    /// Set the direction on this device.
    #[must_use]
    pub fn direction(mut self, direction: DpllPinDirection) -> Self {
        self.direction = Some(direction);
        self
    }

    /// Set the selection priority on this device.
    #[must_use]
    pub fn prio(mut self, prio: u32) -> Self {
        self.prio = Some(prio);
        self
    }

    /// Set the state on this device.
    #[must_use]
    pub fn state(mut self, state: DpllPinState) -> Self {
        self.state = Some(state);
        self
    }

    /// Phase offset in nanoseconds, if reported. Applies the kernel's
    /// `DPLL_PHASE_OFFSET_DIVIDER = 1000`.
    pub fn phase_offset_ns(&self) -> Option<i64> {
        self.phase_offset.map(|p| p / super::DPLL_PHASE_OFFSET_DIVIDER)
    }
}

/// One `DPLL_A_PIN_PARENT_PIN` nest: a pin's state on a parent (mux)
/// pin. One nest per parent pin; the same shape in a `pin-set`.
#[derive(NetlinkAttrs, Debug, Default, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DpllPinParentPin {
    /// Parent pin's numeric ID.
    #[genl_attr(DpllPinAttr::ParentId)]
    pub parent_id: u32,
    /// Connection state from this pin to the parent pin.
    #[genl_attr(DpllPinAttr::State, repr = "u32")]
    pub state: Option<DpllPinState>,
}

impl DpllPinParentPin {
    /// The pin on parent pin `parent_id`: for a [`DpllPinSetRequest`].
    pub fn new(parent_id: u32) -> Self {
        Self {
            parent_id,
            ..Self::default()
        }
    }

    /// Set the state on this parent pin.
    #[must_use]
    pub fn state(mut self, state: DpllPinState) -> Self {
        self.state = Some(state);
        self
    }
}

/// One `DPLL_A_PIN_FREQUENCY_SUPPORTED` (or `_ESYNC_FREQUENCY_SUPPORTED`)
/// nest: a range of frequencies the pin can be set to, in Hz. A single
/// frequency is a range whose ends are equal.
#[derive(NetlinkAttrs, Debug, Default, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct DpllFrequencyRange {
    /// Lowest frequency of the range.
    #[genl_attr(DpllPinAttr::FrequencyMin)]
    pub min: u64,
    /// Highest frequency of the range.
    #[genl_attr(DpllPinAttr::FrequencyMax)]
    pub max: u64,
}

impl DpllFrequencyRange {
    /// Whether `hz` is in the range.
    pub fn contains(&self, hz: u64) -> bool {
        (self.min..=self.max).contains(&hz)
    }
}

/// Which parent a pin's state is set on: a DPLL device, or a mux pin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DpllPinParent {
    /// A DPLL device, by id.
    Device(u32),
    /// A parent (mux) pin, by id.
    Pin(u32),
}

// ============================================================
// Pin-side messages
// ============================================================

/// `DPLL_CMD_PIN_GET` request — single-pin get or full dump.
#[derive(GenlMessage, Debug, Default, Clone)]
#[genl_message(cmd = DpllCmd::PinGet)]
pub struct DpllPinGetRequest {
    /// Pin ID to query. `None` = "no filter; dump all".
    #[genl_attr(DpllPinAttr::Id)]
    pub id: Option<u32>,
}

impl DpllPinGetRequest {
    /// Construct a single-pin get request by ID.
    pub fn by_id(id: u32) -> Self {
        Self { id: Some(id) }
    }

    /// Construct a dump request (no ID filter).
    pub fn dump() -> Self {
        Self { id: None }
    }
}

/// `DPLL_CMD_PIN_GET` / `_CHANGE_NTF` reply — a pin's complete
/// state. Every supported attribute is represented; version-gated
/// fields are `Option<T>`.
///
/// **What is per parent.** A pin's direction, priority, state and phase
/// offset belong to its attachment to one DPLL device, and the kernel
/// sends them in one `parent-device` nest per device: read them from
/// [`Self::parent_device`], or [`Self::on_device`] for one device. A pin
/// behind a mux has [`Self::parent_pin`] entries instead. The supported
/// frequencies are a list of ranges. Before #978 these were read at the
/// top level, where the kernel does not put them, so every one was `None`.
///
/// **Scaling fields:**
/// - a parent device's `phase_offset` is attoseconds × 1000 —
///   [`DpllPinParentDevice::phase_offset_ns`] gives ns.
/// - `measured_frequency` is mHz × 1000. Divide by
///   [`super::DPLL_PIN_MEASURED_FREQUENCY_DIVIDER`] (= 1000) for
///   Hz — [`Self::measured_frequency_hz`] does this.
#[derive(GenlMessage, Debug, Default, Clone)]
#[genl_message(cmd = DpllCmd::PinGet)]
#[non_exhaustive]
pub struct DpllPinReply {
    /// Pin ID.
    #[genl_attr(DpllPinAttr::Id)]
    pub id: u32,
    /// Driver module name.
    #[genl_attr(DpllPinAttr::ModuleName)]
    pub module_name: String,
    /// Hardware clock ID this pin belongs to.
    #[genl_attr(DpllPinAttr::ClockId)]
    pub clock_id: u64,
    /// Vendor-supplied board label (silkscreen).
    #[genl_attr(DpllPinAttr::BoardLabel)]
    pub board_label: Option<String>,
    /// Front-panel label.
    #[genl_attr(DpllPinAttr::PanelLabel)]
    pub panel_label: Option<String>,
    /// Package-level label.
    #[genl_attr(DpllPinAttr::PackageLabel)]
    pub package_label: Option<String>,
    /// Pin kind (mux, ext, SyncE eth port, …).
    #[genl_attr(DpllPinAttr::Type, repr = "u32")]
    pub kind: Option<DpllPinType>,
    /// Current frequency in Hz.
    #[genl_attr(DpllPinAttr::Frequency)]
    pub frequency: Option<u64>,
    /// The frequencies the pin supports: one range per repeated
    /// `DPLL_A_PIN_FREQUENCY_SUPPORTED` nest.
    #[genl_attr(DpllPinAttr::FrequencySupported, nested)]
    pub frequency_supported: Vec<DpllFrequencyRange>,
    /// Capability bitmask — decides which `set_pin_*` ops the
    /// kernel will accept.
    #[genl_attr(DpllPinAttr::Capabilities, bitflags = "u32")]
    pub capabilities: DpllPinCapabilities,
    /// The pin on each DPLL device it is attached to: direction,
    /// priority, state and phase offset, one entry per device.
    #[genl_attr(DpllPinAttr::ParentDevice, nested)]
    pub parent_device: Vec<DpllPinParentDevice>,
    /// The pin's state on each parent pin (set for a pin behind a mux).
    #[genl_attr(DpllPinAttr::ParentPin, nested)]
    pub parent_pin: Vec<DpllPinParentPin>,
    /// Phase-adjust minimum (picoseconds).
    #[genl_attr(DpllPinAttr::PhaseAdjustMin)]
    pub phase_adjust_min: Option<i32>,
    /// Phase-adjust maximum.
    #[genl_attr(DpllPinAttr::PhaseAdjustMax)]
    pub phase_adjust_max: Option<i32>,
    /// Current phase adjustment.
    #[genl_attr(DpllPinAttr::PhaseAdjust)]
    pub phase_adjust: Option<i32>,
    /// ESYNC carrier frequency (kernel 6.10+).
    #[genl_attr(DpllPinAttr::EsyncFrequency)]
    pub esync_frequency: Option<u64>,
    /// The ESYNC frequencies the pin supports, as ranges.
    #[genl_attr(DpllPinAttr::EsyncFrequencySupported, nested)]
    pub esync_frequency_supported: Vec<DpllFrequencyRange>,
    /// ESYNC pulse-width configuration (kernel 6.10+).
    #[genl_attr(DpllPinAttr::EsyncPulse)]
    pub esync_pulse: Option<u32>,
    /// Phase-adjust granularity (picoseconds, kernel 6.11+).
    #[genl_attr(DpllPinAttr::PhaseAdjustGran)]
    pub phase_adjust_gran: Option<u32>,
    /// Fractional frequency offset in parts-per-trillion
    /// (kernel 6.11+).
    ///
    /// The kernel emits this field as `sint` (variable-length signed
    /// integer per `nla_put_sint`) — 4 bytes if the value fits in
    /// `s32`, 8 bytes otherwise. The macro routes through
    /// `parse_sint_attr_as_i64`, so both widths parse correctly.
    ///
    /// **0.21 widening (BREAKING)**: type widened from `Option<i32>`
    /// to `Option<i64>`. Pre-0.21 the field silently failed the whole
    /// `DpllPinReply::from_bytes` parse when the kernel emitted an
    /// 8-byte sint that overflowed `i32`; SyncE bring-up typically
    /// emits such values. The widening removes that failure mode.
    /// Callers using `as i32` casts or `i32` arithmetic on the field
    /// must widen to `i64`.
    #[genl_attr(DpllPinAttr::FractionalFrequencyOffsetPpt, sint)]
    pub fractional_frequency_offset_ppt: Option<i64>,
    /// Measured frequency in mHz × 1000 (kernel 6.11+) — use
    /// [`Self::measured_frequency_hz`] for Hz.
    #[genl_attr(DpllPinAttr::MeasuredFrequency)]
    pub measured_frequency: Option<u64>,
}

impl DpllPinReply {
    /// The pin as device `device_id` sees it, if it is attached to it.
    pub fn on_device(&self, device_id: u32) -> Option<&DpllPinParentDevice> {
        self.parent_device.iter().find(|p| p.parent_id == device_id)
    }

    /// The pin's link to parent pin `pin_id`, if it has one.
    pub fn on_parent_pin(&self, pin_id: u32) -> Option<&DpllPinParentPin> {
        self.parent_pin.iter().find(|p| p.parent_id == pin_id)
    }

    /// Whether `hz` is in one of the supported frequency ranges.
    pub fn supports_frequency(&self, hz: u64) -> bool {
        self.frequency_supported.iter().any(|r| r.contains(hz))
    }

    /// Measured pin frequency in Hz, if reported (kernel 6.11+).
    /// Applies the kernel's
    /// `DPLL_PIN_MEASURED_FREQUENCY_DIVIDER = 1000`.
    pub fn measured_frequency_hz(&self) -> Option<u64> {
        self.measured_frequency
            .map(|m| m / super::DPLL_PIN_MEASURED_FREQUENCY_DIVIDER)
    }

    /// Fractional frequency offset as `i64`, parsed from a raw
    /// payload byte slice without going through
    /// [`Self::from_bytes`].
    ///
    /// As of 0.21 the struct field
    /// [`Self::fractional_frequency_offset_ppt`] is already `i64`,
    /// so this helper is informational — call it when you have the
    /// raw attribute bytes but not a parsed `DpllPinReply` (e.g.
    /// when extracting a single attribute from a dump frame).
    ///
    /// Returns:
    /// - `Some(value)` when the payload contains a 4- or 8-byte
    ///   `DPLL_A_PIN_FRACTIONAL_FREQUENCY_OFFSET_PPT` attribute.
    /// - `None` when the attribute is absent.
    pub fn ffo_ppt_i64_from_payload(payload: &[u8]) -> Option<i64> {
        for (attr_type, attr_payload)
            in crate::macros::__rt::attr_iter(payload)
        {
            if attr_type as u32
                == super::types::DpllPinAttr::FractionalFrequencyOffsetPpt as u32
            {
                return crate::macros::__rt::parse_sint_attr_as_i64(attr_payload).ok();
            }
        }
        None
    }
}

/// `DPLL_CMD_PIN_SET` request — mutate a pin's state.
///
/// Construct with [`Self::new`] then chain setter methods.
/// Unset fields stay `None` and are omitted from the wire request.
///
/// Priority, state and direction are set **on a parent**: the kernel's
/// handler reads them only inside a `parent-device` (or `parent-pin`)
/// nest that names the parent, and a request that carried them at the top
/// level changed nothing (#978). Frequency and phase adjustment belong to
/// the pin itself.
#[derive(GenlMessage, Debug, Default, Clone)]
#[genl_message(cmd = DpllCmd::PinSet)]
pub struct DpllPinSetRequest {
    /// Target pin ID. Always present.
    #[genl_attr(DpllPinAttr::Id)]
    pub id: u32,
    /// New frequency in Hz.
    #[genl_attr(DpllPinAttr::Frequency)]
    pub frequency: Option<u64>,
    /// What to change on each DPLL device named: one nest per entry.
    #[genl_attr(DpllPinAttr::ParentDevice, nested)]
    pub parent_device: Vec<DpllPinParentDevice>,
    /// The state to set on each parent pin named: one nest per entry.
    #[genl_attr(DpllPinAttr::ParentPin, nested)]
    pub parent_pin: Vec<DpllPinParentPin>,
    /// New phase adjustment in picoseconds.
    #[genl_attr(DpllPinAttr::PhaseAdjust)]
    pub phase_adjust: Option<i32>,
}

impl DpllPinSetRequest {
    /// Start a set request targeting `id`.
    pub fn new(id: u32) -> Self {
        Self {
            id,
            ..Self::default()
        }
    }

    /// The entry for device `device_id`, added if the request has none.
    fn device(&mut self, device_id: u32) -> &mut DpllPinParentDevice {
        let at = match self.parent_device.iter().position(|p| p.parent_id == device_id) {
            Some(at) => at,
            None => {
                self.parent_device.push(DpllPinParentDevice::new(device_id));
                self.parent_device.len() - 1
            }
        };
        &mut self.parent_device[at]
    }

    /// Set the pin's selection priority on device `device_id` (lower =
    /// higher priority).
    #[must_use]
    pub fn prio(mut self, device_id: u32, prio: u32) -> Self {
        self.device(device_id).prio = Some(prio);
        self
    }

    /// Set the pin's state on a parent: a DPLL device, or a mux pin.
    #[must_use]
    pub fn state(mut self, parent: DpllPinParent, state: DpllPinState) -> Self {
        match parent {
            DpllPinParent::Device(id) => self.device(id).state = Some(state),
            DpllPinParent::Pin(id) => match self.parent_pin.iter_mut().find(|p| p.parent_id == id) {
                Some(entry) => entry.state = Some(state),
                None => self.parent_pin.push(DpllPinParentPin::new(id).state(state)),
            },
        }
        self
    }

    /// Set the pin's frequency in Hz.
    #[must_use]
    pub fn frequency(mut self, hz: u64) -> Self {
        self.frequency = Some(hz);
        self
    }

    /// Set the pin's direction (input ↔ output) on device `device_id` —
    /// only legal if the pin's `DPLL_PIN_CAPABILITIES_DIRECTION_CAN_CHANGE`
    /// bit is set in its capabilities; the kernel rejects otherwise.
    #[must_use]
    pub fn direction(mut self, device_id: u32, direction: DpllPinDirection) -> Self {
        self.device(device_id).direction = Some(direction);
        self
    }

    /// Set the pin's phase adjustment in picoseconds.
    #[must_use]
    pub fn phase_adjust(mut self, ps: i32) -> Self {
        self.phase_adjust = Some(ps);
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::macros::__rt;
    use crate::netlink::MessageBuilder;

    #[test]
    fn device_get_request_with_id_emits_one_attr() {
        let req = DpllDeviceGetRequest::by_id(7);
        let mut b = MessageBuilder::new(0, 0);
        let start = b.len();
        req.to_bytes(&mut b).expect("emit");
        let bytes = &b.as_bytes()[start..];

        let mut attrs: Vec<u16> = Vec::new();
        for (ty, _) in __rt::attr_iter(bytes) {
            attrs.push(ty);
        }
        assert_eq!(attrs, vec![DpllAttr::Id as u16]);
    }

    #[test]
    fn device_get_dump_emits_no_attrs() {
        let req = DpllDeviceGetRequest::dump();
        let mut b = MessageBuilder::new(0, 0);
        let start = b.len();
        req.to_bytes(&mut b).expect("emit");
        let bytes = &b.as_bytes()[start..];

        let count = __rt::attr_iter(bytes).count();
        assert_eq!(count, 0, "dump request should emit zero attrs");
    }

    #[test]
    fn device_reply_round_trips_a_full_attr_set() {
        let original = DpllDeviceReply {
            id: 42,
            module_name: "ice".to_string(),
            clock_id: 0x0011_2233_4455_6677,
            mode: Some(DpllMode::Automatic),
            mode_supported: vec![DpllMode::Manual, DpllMode::Automatic],
            lock_status: Some(DpllLockStatus::LockedHoAcq),
            temp_mdeg: Some(47_500),
            kind: Some(DpllType::Eec),
            lock_status_error: None,
            clock_quality_level: vec![DpllClockQualityLevel::ItuOpt1Prc],
            phase_offset_monitor: Some(DpllFeatureState::Enable),
            phase_offset_avg_factor: Some(8),
            frequency_monitor: Some(DpllFeatureState::Disable),
        };

        let mut b = MessageBuilder::new(0, 0);
        let start = b.len();
        original.to_bytes(&mut b).expect("emit");
        let parsed = DpllDeviceReply::from_bytes(&b.as_bytes()[start..]).expect("parse");
        // Vec fields preserve order; everything else compares directly.
        assert_eq!(parsed.id, original.id);
        assert_eq!(parsed.module_name, original.module_name);
        assert_eq!(parsed.clock_id, original.clock_id);
        assert_eq!(parsed.mode, original.mode);
        assert_eq!(parsed.mode_supported, original.mode_supported);
        assert_eq!(parsed.lock_status, original.lock_status);
        assert_eq!(parsed.temp_mdeg, original.temp_mdeg);
        assert_eq!(parsed.kind, original.kind);
        assert_eq!(parsed.lock_status_error, original.lock_status_error);
        assert_eq!(parsed.clock_quality_level, original.clock_quality_level);
        assert_eq!(parsed.phase_offset_monitor, original.phase_offset_monitor);
        assert_eq!(parsed.phase_offset_avg_factor, original.phase_offset_avg_factor);
        assert_eq!(parsed.frequency_monitor, original.frequency_monitor);
    }

    /// v7.x added `DPLL_TYPE_GENERIC` (3), which `DpllType` doesn't
    /// have yet. A device of that type reads with `kind: None`; before
    /// #727 its whole reply failed to parse, and so did the dump.
    #[test]
    fn a_device_of_a_newer_type_still_parses() {
        let mut b = MessageBuilder::new(0, 0);
        let start = b.len();
        __rt::emit_u32_attr(&mut b, DpllAttr::Id as u16, 5);
        __rt::emit_str_attr(&mut b, DpllAttr::ModuleName as u16, "zl3073x");
        __rt::emit_u32_attr(&mut b, DpllAttr::Type as u16, 3);
        __rt::emit_u32_attr(&mut b, DpllAttr::Mode as u16, DpllMode::Automatic as u32);
        __rt::emit_u32_attr(&mut b, DpllAttr::ModeSupported as u16, DpllMode::Manual as u32);
        __rt::emit_u32_attr(&mut b, DpllAttr::ModeSupported as u16, 99);
        let parsed = DpllDeviceReply::from_bytes(&b.as_bytes()[start..])
            .expect("a newer enum value must not fail the reply");
        assert_eq!(parsed.id, 5);
        assert_eq!(parsed.module_name, "zl3073x");
        assert_eq!(parsed.kind, None);
        assert_eq!(parsed.mode, Some(DpllMode::Automatic));
        assert_eq!(parsed.mode_supported, vec![DpllMode::Manual]);
    }

    #[test]
    fn device_reply_missing_attrs_yield_defaults_and_nones() {
        let parsed = DpllDeviceReply::from_bytes(&[]).expect("parse");
        assert_eq!(parsed.id, 0);
        assert_eq!(parsed.module_name, "");
        assert_eq!(parsed.clock_id, 0);
        assert_eq!(parsed.mode, None);
        assert!(parsed.mode_supported.is_empty());
        assert_eq!(parsed.lock_status, None);
        assert_eq!(parsed.temp_mdeg, None);
        assert_eq!(parsed.kind, None);
        assert_eq!(parsed.lock_status_error, None);
        assert!(parsed.clock_quality_level.is_empty());
        assert_eq!(parsed.phase_offset_monitor, None);
        assert_eq!(parsed.frequency_monitor, None);
    }

    #[test]
    fn device_set_builder_emits_only_set_fields() {
        let req = DpllDeviceSetRequest::new(7)
            .mode(DpllMode::Manual)
            .frequency_monitor(DpllFeatureState::Enable);

        let mut b = MessageBuilder::new(0, 0);
        let start = b.len();
        req.to_bytes(&mut b).expect("emit");
        let bytes = &b.as_bytes()[start..];

        let mut attrs: Vec<u16> = Vec::new();
        for (ty, _) in __rt::attr_iter(bytes) {
            attrs.push(ty);
        }
        // id is always emitted; mode + frequency_monitor were set;
        // phase_offset_monitor + phase_offset_avg_factor were left None.
        assert_eq!(
            attrs,
            vec![
                DpllAttr::Id as u16,
                DpllAttr::Mode as u16,
                DpllAttr::FrequencyMonitor as u16,
            ]
        );
    }

    // ---- Pin-side tests --------------------------------------

    #[test]
    fn pin_get_request_with_id_emits_one_attr() {
        let req = DpllPinGetRequest::by_id(12);
        let mut b = MessageBuilder::new(0, 0);
        let start = b.len();
        req.to_bytes(&mut b).expect("emit");
        let bytes = &b.as_bytes()[start..];

        let mut attrs: Vec<u16> = Vec::new();
        for (ty, _) in __rt::attr_iter(bytes) {
            attrs.push(ty);
        }
        assert_eq!(attrs, vec![DpllPinAttr::Id as u16]);
    }

    // Attribute ids by number, from `dpll.yaml`'s `pin` set: id 1,
    // parent-id 2, module-name 3, clock-id 5, board-label 6, type 9,
    // direction 10, frequency 11, frequency-supported 12 (nest: min 13,
    // max 14), prio 15, state 16, capabilities 17, parent-device 18 (nest),
    // parent-pin 19 (nest), phase-adjust 22, phase-offset 23.
    fn nla(ty: u16, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&((4 + payload.len()) as u16).to_ne_bytes());
        out.extend_from_slice(&ty.to_ne_bytes());
        out.extend_from_slice(payload);
        out.resize(out.len().next_multiple_of(4), 0);
        out
    }
    fn u32_attr(ty: u16, v: u32) -> Vec<u8> {
        nla(ty, &v.to_ne_bytes())
    }
    fn u64_attr(ty: u16, v: u64) -> Vec<u8> {
        nla(ty, &v.to_ne_bytes())
    }
    const NEST: u16 = 0x8000;

    /// A `pin-get` reply as `dpll_cmd_pin_get_one` writes it for a GNSS
    /// input attached to two devices: the per-device values are in one
    /// `parent-device` nest each, the supported frequencies in one
    /// `frequency-supported` nest each.
    fn a_pin_on_two_devices() -> Vec<u8> {
        let on_device = |id: u32, prio: u32, state: u32, phase_offset: i64| {
            nla(
                18 | NEST,
                &[
                    u32_attr(2, id),
                    u32_attr(10, 1), // input
                    u32_attr(15, prio),
                    u32_attr(16, state),
                    nla(23, &phase_offset.to_ne_bytes()),
                ]
                .concat(),
            )
        };
        let range = |min: u64, max: u64| nla(12 | NEST, &[u64_attr(13, min), u64_attr(14, max)].concat());
        [
            u32_attr(1, 7),
            nla(3, b"ice\0"),
            u64_attr(5, 0xC1F0_D000),
            nla(6, b"GNSS-1PPS\0"),
            u32_attr(9, 5), // gnss
            u64_attr(11, 1),
            range(1, 1),
            range(10_000_000, 10_000_000),
            u32_attr(17, 6), // priority-can-change | state-can-change
            on_device(0, 2, 1, 123_456_000), // connected
            on_device(1, 3, 3, -5_000),      // selectable
            nla(22, &(-7i32).to_ne_bytes()),
        ]
        .concat()
    }

    /// #978: what is per device is read from the device's nest, and the
    /// supported frequencies from theirs. Read at the top level, every
    /// one of these was `None`, and only the last parent was kept.
    #[test]
    fn a_pin_reply_is_read_as_the_spec_nests_it() {
        let pin = DpllPinReply::from_bytes(&a_pin_on_two_devices()).expect("parse");
        assert_eq!((pin.id, pin.module_name.as_str(), pin.clock_id), (7, "ice", 0xC1F0_D000));
        assert_eq!(pin.board_label.as_deref(), Some("GNSS-1PPS"));
        assert_eq!(pin.kind, Some(DpllPinType::Gnss));
        assert_eq!(pin.frequency, Some(1));
        assert_eq!(pin.phase_adjust, Some(-7));
        assert_eq!(
            pin.capabilities,
            DpllPinCapabilities::PRIORITY_CAN_CHANGE | DpllPinCapabilities::STATE_CAN_CHANGE
        );

        let ranges: Vec<(u64, u64)> = pin.frequency_supported.iter().map(|r| (r.min, r.max)).collect();
        assert_eq!(ranges, [(1, 1), (10_000_000, 10_000_000)]);
        assert!(pin.supports_frequency(10_000_000) && !pin.supports_frequency(25_000_000));

        assert_eq!(pin.parent_device.len(), 2, "one entry per device: {:?}", pin.parent_device);
        let eec = pin.on_device(0).expect("attached to device 0");
        assert_eq!(
            (eec.direction, eec.prio, eec.state, eec.phase_offset),
            (Some(DpllPinDirection::Input), Some(2), Some(DpllPinState::Connected), Some(123_456_000))
        );
        assert_eq!(eec.phase_offset_ns(), Some(123_456));
        let pps = pin.on_device(1).expect("attached to device 1");
        assert_eq!((pps.prio, pps.state, pps.phase_offset), (Some(3), Some(DpllPinState::Selectable), Some(-5_000)));
        assert!(pin.on_device(2).is_none() && pin.parent_pin.is_empty());
    }

    /// A pin behind a mux: its state is per parent pin.
    #[test]
    fn a_muxed_pin_has_a_state_per_parent_pin() {
        let on_pin = |id: u32, state: u32| nla(19 | NEST, &[u32_attr(2, id), u32_attr(16, state)].concat());
        let bytes = [u32_attr(1, 12), on_pin(3, 1), on_pin(4, 2)].concat();
        let pin = DpllPinReply::from_bytes(&bytes).expect("parse");
        assert_eq!(pin.on_parent_pin(3).and_then(|p| p.state), Some(DpllPinState::Connected));
        assert_eq!(pin.on_parent_pin(4).and_then(|p| p.state), Some(DpllPinState::Disconnected));
        assert!(pin.parent_device.is_empty());
    }

    /// Plan 206: a phase offset is an `s64`, and one past `i32::MAX`
    /// (5 ns is 5e12 here) is read whole.
    #[test]
    fn a_phase_offset_above_i32_max_is_read_whole() {
        let big: i64 = 5_000_000_000_000;
        let nest = nla(18 | NEST, &[u32_attr(2, 0), nla(23, &big.to_ne_bytes())].concat());
        let pin = DpllPinReply::from_bytes(&[u32_attr(1, 7), nest].concat()).expect("parse");
        let device = pin.on_device(0).expect("attached to device 0");
        assert_eq!(device.phase_offset, Some(big));
        assert_eq!(device.phase_offset_ns(), Some(5_000_000_000));
    }

    #[test]
    fn pin_reply_helpers_apply_dividers() {
        let reply = DpllPinReply {
            measured_frequency: Some(10_000_000_000),
            ..DpllPinReply::default()
        };
        assert_eq!(reply.measured_frequency_hz(), Some(10_000_000));
        assert_eq!(DpllPinReply::default().measured_frequency_hz(), None);
        assert_eq!(DpllPinParentDevice::new(0).phase_offset_ns(), None);
    }

    /// #978: a `pin-set` names the parent it changes. The kernel's
    /// handler reads priority, state and direction only inside the nest;
    /// they went out at the top level.
    #[test]
    fn a_pin_set_puts_what_is_per_parent_in_the_parents_nest() {
        let bytes = |req: DpllPinSetRequest| {
            let mut b = MessageBuilder::new(0, 0);
            let start = b.len();
            req.to_bytes(&mut b).expect("emit");
            b.as_bytes()[start..].to_vec()
        };
        // Priority and state on device 0: one nest, the device's id first.
        let on_device = DpllPinSetRequest::new(7)
            .prio(0, 2)
            .state(DpllPinParent::Device(0), DpllPinState::Selectable);
        assert_eq!(
            bytes(on_device),
            [u32_attr(1, 7), nla(18 | NEST, &[u32_attr(2, 0), u32_attr(15, 2), u32_attr(16, 3)].concat())].concat()
        );
        // Two devices: a nest each. A direction and a frequency with them.
        let two = DpllPinSetRequest::new(7)
            .frequency(10_000_000)
            .direction(0, DpllPinDirection::Output)
            .prio(1, 4);
        assert_eq!(
            bytes(two),
            [
                u32_attr(1, 7),
                u64_attr(11, 10_000_000),
                nla(18 | NEST, &[u32_attr(2, 0), u32_attr(10, 2)].concat()),
                nla(18 | NEST, &[u32_attr(2, 1), u32_attr(15, 4)].concat()),
            ]
            .concat()
        );
        // A mux pin's input: the state goes in a parent-pin nest.
        let on_pin = DpllPinSetRequest::new(12).state(DpllPinParent::Pin(3), DpllPinState::Connected);
        assert_eq!(
            bytes(on_pin),
            [u32_attr(1, 12), nla(19 | NEST, &[u32_attr(2, 3), u32_attr(16, 1)].concat())].concat()
        );
    }

    #[test]
    fn temp_celsius_helper_applies_divider() {
        let reply = DpllDeviceReply {
            temp_mdeg: Some(47_500),
            ..DpllDeviceReply::default()
        };
        let c = reply.temp_celsius().expect("temp present");
        assert!((c - 47.5).abs() < f32::EPSILON, "expected 47.5°C, got {c}");
        assert_eq!(
            DpllDeviceReply::default().temp_celsius(),
            None,
            "missing temp_mdeg → None"
        );
    }

    // -- Plan 226 DPLL FFO sint coverage ----------------------------

    /// Plan 226 (0.20.1) — small FFO values (in i32 range) still
    /// parse correctly through the new sint path.
    #[test]
    fn plan_226_ffo_ppt_small_value_round_trips_via_sint() {
        let mut b = MessageBuilder::new(0, 0);
        let start = b.len();
        // Emit as 4-byte sint (mimics what the kernel does for
        // values that fit in s32).
        __rt::emit_sint_attr(
            &mut b,
            DpllPinAttr::FractionalFrequencyOffsetPpt as u16,
            -42_i64,
        );
        let bytes = &b.as_bytes()[start..];

        // The macro-derived parse arm uses parse_sint_attr_as_i32;
        // a 4-byte payload becomes Some(-42).
        let parsed = DpllPinReply::from_bytes(bytes).expect("parse");
        assert_eq!(parsed.fractional_frequency_offset_ppt, Some(-42));
    }

    /// Plan 226 (0.20.1) — 8-byte FFO that fits in i32 parses cleanly
    /// (pre-Plan-226 would have silently truncated to the low 32 bits).
    #[test]
    fn plan_226_ffo_ppt_8_byte_in_range_parses_correctly() {
        let mut b = MessageBuilder::new(0, 0);
        let start = b.len();
        // Force 8-byte emit by routing through the u64-attr path
        // (mimics a kernel that ships a small value via the wider
        // sint width — e.g. a future kernel taking the always-8-byte
        // path for sint emission).
        b.append_attr_u64(
            DpllPinAttr::FractionalFrequencyOffsetPpt as u16,
            1_000_000_i64 as u64,
        );
        let bytes = &b.as_bytes()[start..];

        let parsed = DpllPinReply::from_bytes(bytes).expect("parse");
        assert_eq!(
            parsed.fractional_frequency_offset_ppt,
            Some(1_000_000),
            "8-byte sint payload that fits in i32 must parse exactly \
             (Plan 226 fix; pre-fix this would silently truncate)"
        );
    }

    /// 0.21 widening — 8-byte FFO that overflows `i32` now parses
    /// cleanly into the widened `i64` field. Pre-0.21 this would have
    /// failed the entire `from_bytes` call and forced callers through
    /// `ffo_ppt_i64_from_payload`; post-0.21 the struct field holds
    /// the full-width value directly.
    #[test]
    fn ffo_ppt_8_byte_overflow_parses_into_i64_field() {
        let mut b = MessageBuilder::new(0, 0);
        let start = b.len();
        let overflow = i32::MAX as i64 + 1_000_000;
        b.append_attr_u64(
            DpllPinAttr::FractionalFrequencyOffsetPpt as u16,
            overflow as u64,
        );
        let bytes = &b.as_bytes()[start..];

        // 0.21: parse succeeds, field holds the full-width value.
        let parsed = DpllPinReply::from_bytes(bytes).expect("parse");
        assert_eq!(
            parsed.fractional_frequency_offset_ppt,
            Some(overflow),
            "0.21 widening: i32-overflowing FFO now parses cleanly into i64 field"
        );

        // The raw-payload helper still returns the same value (kept for
        // callers that have the bytes but not a parsed struct).
        let recovered = DpllPinReply::ffo_ppt_i64_from_payload(bytes);
        assert_eq!(recovered, Some(overflow));
    }

    /// Plan 226 (0.20.1) — the helper returns None when the FFO
    /// attribute is absent (rather than spuriously synthesizing a
    /// value).
    #[test]
    fn plan_226_ffo_helper_returns_none_when_attribute_absent() {
        let mut b = MessageBuilder::new(0, 0);
        let start = b.len();
        b.append_attr_u32(DpllPinAttr::Id as u16, 7);
        let bytes = &b.as_bytes()[start..];

        assert_eq!(
            DpllPinReply::ffo_ppt_i64_from_payload(bytes),
            None,
            "absent FFO attr → None"
        );
    }
}
