//! Record a connection's traffic against a real kernel, then replay it with
//! no kernel behind it (#168): the replayed calls return what the recorded
//! ones did.

use nlink::netlink::genl::netdev::Netdev;
use nlink::netlink::link::DummyLink;
use nlink::netlink::{Connection, Route};
use nlink::netlink::xfrm::{IpsecProtocol, XfrmMode, XfrmSaBuilder, XfrmSaKey};
use nlink::netlink::Xfrm;
use nlink::replay::{Fixture, Mask, Recorder};
use tokio_stream::StreamExt;

use crate::common::TestNamespace;

/// The names and indexes of a link listing.
fn names(links: &[nlink::netlink::messages::LinkMessage]) -> Vec<(u32, String)> {
    let mut out: Vec<(u32, String)> = links
        .iter()
        .map(|l| (l.ifindex(), l.name().unwrap_or_default().to_string()))
        .collect();
    out.sort();
    out
}

/// #168: list the links, add one, list them again — recorded in a
/// namespace, saved, read back, and replayed by a connection that has no
/// kernel behind it: each call returns what it returned live, the link
/// added included. A replay that is asked for something the recording
/// does not have says so; one past its end does not hang.
#[tokio::test]
async fn a_route_session_replays_as_it_was_recorded() -> nlink::Result<()> {
    require_root!();
    nlink::require_module!("dummy");

    let ns = TestNamespace::new("replay-route")?;
    let recorder = Recorder::new();
    let live = recorder.connection_in::<Route>(ns.netns())?;
    let before = live.get_links().await?;
    live.add_link(DummyLink::new("rp0")).await?;
    let after = live.get_links().await?;
    assert_eq!(after.len(), before.len() + 1);

    // `scripts/regen-replay-fixtures.sh` keeps this recording as the
    // fixture the library's own tests replay without root.
    if std::env::var_os("NLINK_REPLAY_REGEN").is_some() {
        recorder
            .fixture()
            .save(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/route-links.nlreplay"))?;
    }
    let file = std::env::temp_dir().join(format!("nlink-replay-{}.nlreplay", std::process::id()));
    recorder.fixture().save(&file)?;
    let fixture = Fixture::load(&file);
    let _ = std::fs::remove_file(&file);
    let fixture = fixture?;
    assert_eq!(fixture, recorder.fixture());

    let replayed = fixture.connection::<Route>()?;
    // Live sequence numbers that are not the recorded ones: what comes
    // back must carry them, or the connection takes it for a stale reply.
    for _ in 0..5 {
        replayed.socket().next_seq();
    }
    assert_eq!(names(&replayed.get_links().await?), names(&before));
    replayed.add_link(DummyLink::new("rp0")).await?;
    assert_eq!(names(&replayed.get_links().await?), names(&after));
    // Past the end: an error, not a wait.
    let more = tokio::time::timeout(std::time::Duration::from_secs(5), replayed.get_links()).await;
    assert!(matches!(more, Ok(Err(_))), "{more:?}");

    // A different request than the one recorded is refused.
    let replayed = fixture.connection::<Route>()?;
    assert!(replayed.add_link(DummyLink::new("other")).await.is_err());
    Ok(())
}

/// #168: a Generic Netlink family resolves its id from the recording too,
/// and its dump replays: the netdev family's device list.
#[tokio::test]
async fn a_genl_family_replays_with_its_resolution() -> nlink::Result<()> {
    require_root!();
    if Connection::<Netdev>::new_async().await.is_err() {
        eprintln!("skipping: no netdev family (kernel < 6.3)");
        return Ok(());
    }

    let ns = TestNamespace::new("replay-genl")?;
    let recorder = Recorder::new();
    let live = recorder.connection_async_in::<Netdev>(ns.netns()).await?;
    let mut devs = live.dump_netdevs().await?;
    let mut recorded = Vec::new();
    while let Some(dev) = devs.next().await {
        recorded.push(dev?.ifindex);
    }
    drop(devs);
    assert!(!recorded.is_empty(), "lo at least");

    let replayed = recorder.fixture().connection_async::<Netdev>().await?;
    let mut devs = replayed.dump_netdevs().await?;
    let mut got = Vec::new();
    while let Some(dev) = devs.next().await {
        got.push(dev?.ifindex);
    }
    assert_eq!(got, recorded);
    Ok(())
}

/// #998: an XFRM session that installs a security association with its
/// keys and reads it back, recorded through `Mask::xfrm()`. The fixture
/// has neither key, in what was sent or in what the kernel answered; a
/// replay matches the same calls made with other keys; and a call that
/// differs outside the keys is still refused. Recorded without the mask,
/// both keys are in the file: that is what the mask is for.
#[tokio::test]
async fn a_masked_recording_has_no_key_and_still_replays() -> nlink::Result<()> {
    require_root!();
    nlink::require_module!("xfrm_user");

    const AUTH: [u8; 32] = [0x42; 32];
    const ENCR: [u8; 16] = [0x55; 16];
    let (src, dst) = ("10.9.0.1".parse().unwrap(), "10.9.0.2".parse().unwrap());
    let sa = |spi: u32, auth: &[u8; 32], encr: &[u8; 16]| {
        XfrmSaBuilder::new(src, dst, spi, IpsecProtocol::Esp)
            .mode(XfrmMode::Tunnel)
            .reqid(7)
            .auth_hmac_sha256(auth)
            .encr_aes_cbc(encr)
    };
    let key = |spi: u32| XfrmSaKey::new(src, dst, spi, IpsecProtocol::Esp);
    let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();

    let ns = TestNamespace::new("replay-mask")?;
    let record = |recorder: Recorder, spi: u32| {
        let ns = &ns;
        async move {
            let live = recorder.connection_in::<Xfrm>(ns.netns())?;
            live.add_sa(sa(spi, &AUTH, &ENCR)).await?;
            let got = live.get_sa(key(spi)).await?.expect("the SA just added");
            // Live, the kernel answers with the keys.
            assert_eq!(got.auth_alg.as_ref().map(|a| a.key.as_slice()), Some(&AUTH[..]));
            assert_eq!(got.enc_alg.as_ref().map(|a| a.key.as_slice()), Some(&ENCR[..]));
            Ok::<_, nlink::Error>(recorder.fixture())
        }
    };

    // Without a mask, the recording is the keys in clear.
    let plain = record(Recorder::new(), 0x100).await?;
    assert_eq!(plain.masked_bytes(), 0);
    assert!(plain.to_text().contains(&hex(&AUTH)) && plain.to_text().contains(&hex(&ENCR)));

    let fixture = record(Recorder::new().mask(Mask::xfrm()), 0x200).await?;
    let text = fixture.to_text();
    assert!(fixture.masked_bytes() >= 2 * (AUTH.len() + ENCR.len()), "{}", fixture.masked_bytes());
    assert!(!text.contains(&hex(&AUTH[..8])), "the auth key is in the fixture");
    assert!(!text.contains(&hex(&ENCR[..8])), "the encryption key is in the fixture");
    let fixture = Fixture::parse(&text)?;

    // The same calls with other keys: the replay takes them, and answers
    // with the SA, its keys zeroed.
    let replayed = fixture.connection::<Xfrm>()?;
    replayed.add_sa(sa(0x200, &[0x99; 32], &[0x77; 16])).await?;
    let got = replayed.get_sa(key(0x200)).await?.expect("the recorded SA");
    assert_eq!(got.reqid, 7);
    let auth = got.auth_alg.expect("an auth algorithm, its payload masked");
    assert!(auth.key.iter().all(|b| *b == 0), "a masked key reads as zeros");

    // With the recorded keys too.
    let replayed = fixture.connection::<Xfrm>()?;
    replayed.add_sa(sa(0x200, &AUTH, &ENCR)).await?;

    // Another SPI is another request: the mask hides the keys only.
    let replayed = fixture.connection::<Xfrm>()?;
    assert!(replayed.add_sa(sa(0x201, &AUTH, &ENCR)).await.is_err());
    Ok(())
}
