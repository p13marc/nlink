//! TUN/TAP device management library.
//!
//! This crate provides a safe, strongly-typed API for creating and managing
//! TUN (network tunnel) and TAP (ethernet tunnel) devices on Linux.
//!
//! # Overview
//!
//! TUN devices operate at Layer 3 (IP) and TAP devices operate at Layer 2
//! (Ethernet). Both are virtual network interfaces that can be used for:
//!
//! - VPN implementations
//! - Network simulation
//! - Container networking
//! - Traffic capture and injection
//!
//! # Example
//!
//! ```no_run
//! # fn example() -> Result<(), Box<dyn std::error::Error>> {
//! use nlink::tuntap::{Mode, TunTap};
//!
//! // Create a persistent TUN device
//! let tun = TunTap::builder()
//!     .name("mytun0")
//!     .mode(Mode::Tun)
//!     .persistent(true)
//!     .create()?;
//!
//! println!("Created device: {}", tun.name());
//!
//! // Create a TAP device owned by a specific user
//! let tap = TunTap::builder()
//!     .name("mytap0")
//!     .mode(Mode::Tap)
//!     .owner(1000)  // uid
//!     .group(1000)  // gid
//!     .persistent(true)
//!     .create()?;
//! # Ok(())
//! # }
//! ```
//!
//! # Async I/O
//!
//! [`TunTap`] reads and writes with blocking `read_packet` /
//! `write_packet`. [`TunTap::into_async`] turns it into an
//! [`AsyncTunTap`], whose `recv` and `send` wait on the tokio runtime
//! instead (0.34, #999):
//!
//! ```no_run
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! use nlink::tuntap::{Mode, TunTap};
//!
//! let tun = TunTap::builder().name("tun0").mode(Mode::Tun).no_pi(true).create()?.into_async()?;
//! let mut buf = [0u8; 1500];
//! let len = tun.recv(&mut buf).await?;
//! tun.send(&buf[..len]).await?;
//! # Ok(())
//! # }
//! ```
//!
//! It is part of the `tuntap` feature. The `tuntap-async` feature that
//! 0.25 and earlier declared gated nothing and was removed (#276).

mod asyncio;
mod device;
mod error;

pub use asyncio::AsyncTunTap;

// `list_devices` is the feature's only enumeration API and
// `TunTapInfo` its return type; neither was re-exported, so both
// carried `#[allow(dead_code)]` — the compiler already knew they
// were unreachable (#280).
pub use device::{Mode, TunTap, TunTapBuilder, TunTapFlags, TunTapInfo, list_devices};
pub use error::{Error, Result};

/// The path to the TUN device.
pub const TUN_DEVICE_PATH: &str = "/dev/net/tun";
