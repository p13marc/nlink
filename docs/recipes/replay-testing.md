# Testing code that drives nlink, without a kernel

Code that configures networking is awkward to test: it wants root, a
namespace, and often a kernel feature the CI machine does not have. The
`replay` feature (#168) records what a connection sends and receives once,
against a real kernel, and replays it anywhere after that. A test then runs
your code against the recording, as an ordinary user, in a plain `cargo test`.

## When to use this

- Unit tests for code that calls nlink: a reconciler, a CLI, an exporter.
- Reproducing a bug report: record against the reporter's kernel, replay in
  CI.
- Pinning a kernel's answer, such as a newer kernel's attribute layout, that
  the CI kernel cannot give.

It does not replace the integration tests nlink runs against real kernels.
A replay answers only the requests that were recorded, in the order they
were recorded.

## Record

Enable the feature in your dev-dependencies:

```toml
[dev-dependencies]
nlink = { version = "0.32", features = ["replay", "lab"] }
```

Record once, as root, against the kernel whose answers you want:

```rust,no_run
use nlink::lab::LabNamespace;
use nlink::netlink::Route;
use nlink::netlink::link::DummyLink;
use nlink::replay::Recorder;

# async fn record() -> nlink::Result<()> {
let ns = LabNamespace::new("record")?;
let recorder = Recorder::new();
let conn = recorder.connection_in::<Route>(ns.netns())?;

// Whatever your code does with the connection:
conn.add_link(DummyLink::new("d0")).await?;
let links = conn.get_links().await?;
# let _ = links;

recorder.fixture().save("tests/fixtures/add-dummy.nlreplay")?;
# Ok(())
# }
```

A Generic Netlink family records its family-id resolution too:
`recorder.connection_async_in::<Wireguard>(ns.netns()).await?`.

## Secrets

**A fixture holds every byte your code sent and received, in clear hex.**
A recorded WireGuard, XFRM, MACsec or ovpn session has its private keys in
it, and a fixture is a file you commit. Give the recorder a `Mask` before
you record such a session:

```rust,no_run
use nlink::lab::LabNamespace;
use nlink::netlink::Xfrm;
use nlink::netlink::xfrm::{IpsecProtocol, XfrmSaBuilder, XfrmSaKey};
use nlink::replay::{Fixture, Mask, Recorder};

# async fn record() -> nlink::Result<()> {
let ns = LabNamespace::new("rec")?;
let (src, dst) = ("10.0.0.1".parse().unwrap(), "10.0.0.2".parse().unwrap());
let key = [0x42u8; 32];

let recorder = Recorder::new().mask(Mask::xfrm());
let xfrm = recorder.connection_in::<Xfrm>(ns.netns())?;
xfrm.add_sa(XfrmSaBuilder::new(src, dst, 0x100, IpsecProtocol::Esp).auth_hmac_sha256(&key))
    .await?;
let sa = xfrm.get_sa(XfrmSaKey::new(src, dst, 0x100, IpsecProtocol::Esp)).await?;
# let _ = sa;

let fixture = recorder.fixture();
// A mask that matched nothing leaves every key in: check before saving.
assert!(fixture.masked_bytes() > 0);
fixture.save("tests/fixtures/sa.nlreplay")?;

// The replay takes the same calls with any key.
let xfrm = Fixture::load("tests/fixtures/sa.nlreplay")?.connection::<Xfrm>()?;
xfrm.add_sa(XfrmSaBuilder::new(src, dst, 0x100, IpsecProtocol::Esp).auth_hmac_sha256(&[7; 32]))
    .await?;
# Ok(())
# }
```

The mask zeroes the payload of each attribute it names, in what was sent,
in what the kernel answered and in the copy of the request an
acknowledgement carries, and the fixture notes where. A replay zeroes the
same bytes of what your code sends before it compares, so the key in the
test need not be the one that was recorded; everything else must still
match. What the replay answers has zeros where the key was.

`Mask::wireguard()`, `Mask::xfrm()`, `Mask::macsec()` and `Mask::ovpn()`
name those families' key attributes. For anything else, say which attribute is a secret by its
path, outermost nest first:

```rust
use nlink::replay::Mask;

// What `Mask::macsec()` is: MACSEC_ATTR_SA_CONFIG (3) > MACSEC_SA_ATTR_KEY (4).
let macsec = Mask::genl(|at| at.path == [3, 4]);
// Not Generic Netlink: say where a message type's attributes start.
// Here, a made-up rtnetlink attribute 99 on RTM_NEWLINK (16), after
// the 16-byte ifinfomsg.
let other = Mask::new(|message_type| (message_type == 16).then_some(16), |at| at.path == [99]);
# let _ = (macsec, other);
```

A mask covers attributes. A secret in a fixed header, or in a message whose
type the mask does not read, is still recorded: read a new fixture before
you commit it.

## Replay

```rust,no_run
use nlink::netlink::Route;
use nlink::netlink::link::DummyLink;
use nlink::replay::Fixture;

# async fn replay() -> nlink::Result<()> {
let fixture = Fixture::load("tests/fixtures/add-dummy.nlreplay")?;
let conn = fixture.connection::<Route>()?;

conn.add_link(DummyLink::new("d0")).await?;
let links = conn.get_links().await?;
assert!(links.iter().any(|l| l.name() == Some("d0")));
# Ok(())
# }
```

No root and no namespace are needed: the connection's socket is real but
idle, and every answer comes from the file.

## How a replay matches

- Each datagram your code sends must be the next one recorded, apart from
  its sequence numbers and port id, and from the bytes a `Mask` zeroed. The replayed answers carry the live
  sequence numbers, including the copy of the request inside an
  acknowledgement. A different request is an error that says so.
- Multicast datagrams come back as they were recorded, so event streams
  replay too.
- Once the recording has ended, a receive is an error rather than a wait.
- A receive while the recording's next frame is a send waits for that send.
  This is what lets a dispatcher's receive task run ahead of its requests.

## The file

```text
nlink-replay v1
tx 2000000012000103…
rx 98050000100002000…
mc …
```

The format is one datagram per line: `tx` for a datagram sent, `rx` for one
received, `mc` for multicast, then the datagram in hex. `#` starts a comment.
The files diff well, and a recording can be trimmed by hand.

A masked recording starts `nlink-replay v2` and follows a frame with an
`ms` line, the spans zeroed in it as `<start>+<length>`:

```text
nlink-replay v2
tx 4c010000100005…
ms 244+104 352+88
```

A recording with nothing masked is still written as v1, and both are read.

## Gotchas

- One recorder or fixture is one connection. Record each connection your
  code opens separately.
- Concurrent requests replay only in the order they were recorded.
- Socket options set on a replayed connection go to its idle socket. File
  descriptors passed with a message are not recorded.

## See also

- `nlink::replay` in the API documentation.
- `scripts/regen-replay-fixtures.sh`: how nlink keeps its own recording, which
  its unit tests replay.
