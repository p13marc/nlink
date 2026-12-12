- **A DPLL pin's state, priority, direction and phase offset are per
  parent, as the kernel sends them.** `DpllPinReply` read them, and the
  supported frequency range, at the top level of the message. The kernel
  puts them in one `parent-device` nest per DPLL device the pin is
  attached to, and the frequencies in one `frequency-supported` nest per
  range, so every one of those fields was `None` on a real device and only
  the last parent was kept. A set that named no parent was acknowledged
  and changed nothing. Now:
  - `DpllPinReply::{direction, prio, state, phase_offset, frequency_min,
    frequency_max}` and `phase_offset_ns()` are gone. `parent_device` is a
    `Vec<DpllPinParentDevice>`, each with `parent_id`, `direction`, `prio`,
    `state`, `phase_offset` and `phase_offset_ns()`; `parent_pin` is a
    `Vec<DpllPinParentPin>`. `on_device(id)` and `on_parent_pin(id)` find
    one. `frequency_supported` and `esync_frequency_supported` are
    `Vec<DpllFrequencyRange>`, and `supports_frequency(hz)` asks them.
  - `set_pin_priority(id, device_id, priority)` and
    `set_pin_direction(id, device_id, direction)` name the device.
    `set_pin_state(id, parent, state)` takes a `DpllPinParent`:
    `Device(id)`, or `Pin(id)` for a pin behind a mux.
  - `DpllPinSetRequest::{prio, direction}` take the device id first and
    `state` a `DpllPinParent`; its `prio`, `state` and `direction` fields
    are replaced by `parent_device` and `parent_pin`.
  - `#[derive(GenlMessage)]` and `#[derive(NetlinkAttrs)]` accept
    `Vec<T>` with `nested` for a nest the kernel repeats.

  Read against `dpll.yaml` and the kernel's handlers, and tested on
  messages written by hand from the spec: there is no DPLL hardware here
  (#978).
