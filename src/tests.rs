use std::time::Duration;

use md5::{Digest, Md5};

use crate::config::{Dhcp, Timing};
use crate::profile::Profile;
use crate::protocol::{self, Encoder, Mac, Mode, Network, PAE, RUIJIE};
use crate::session::{Effect, Session};

const LOCAL: Mac = [2, 0, 0, 0, 0, 1];
const PEER: Mac = [2, 0, 0, 0, 0, 2];
const SEED: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
const ZERO: Duration = Duration::ZERO;

fn profile(version: Option<[u8; 2]>, wired: bool) -> Profile {
    let dir = tempfile::tempdir().unwrap();
    Profile::load(
        Some(dir.path()),
        version,
        wired,
        crate::profile::Verification::Auto,
    )
    .unwrap()
}

fn encoder(profile: &Profile, mode: Mode) -> Encoder<'_> {
    Encoder {
        net: Network {
            mac: LOCAL,
            ip: [192, 0, 2, 10].into(),
            ipv6: Default::default(),
            mask: [255, 255, 255, 0].into(),
            gateway: [192, 0, 2, 1].into(),
            dns: [192, 0, 2, 53].into(),
            dhcp: false,
        },
        profile,
        mode,
        first_dhcp: false,
        username: "alice",
        password: b"secret",
    }
}

fn session(profile: &Profile, mode: Mode, dhcp: Dhcp) -> Session<'_> {
    let mut wire = encoder(profile, mode);
    wire.net.dhcp = dhcp != Dhcp::Off;
    wire.first_dhcp = dhcp == Dhcp::Reauthenticate;
    Session::new(
        wire,
        Timing {
            timeout: secs(8),
            echo: secs(30),
            restart: secs(15),
            max_fail: 2,
        },
        dhcp,
    )
}

fn secs(count: u64) -> Duration {
    Duration::from_secs(count)
}

fn incoming(code: u8, id: u8, payload: &[u8]) -> Vec<u8> {
    let mut frame = LOCAL.to_vec();
    frame.extend(PEER);
    let len = (payload.len() + 4) as u8;
    frame.extend([0x88, 0x8e, 1, 0, 0, len, code, id, 0, len]);
    frame.extend_from_slice(payload);
    frame
}

fn challenge() -> Vec<u8> {
    let mut payload = vec![4, 16];
    payload.extend(SEED);
    incoming(1, 7, &payload)
}

fn sent(actions: Vec<Effect>) -> Vec<u8> {
    let mut frames = actions.into_iter().filter_map(|action| match action {
        Effect::Send(bytes) => Some(bytes),
        _ => None,
    });
    let frame = frames.next().expect("expected a response");
    assert!(frames.next().is_none());
    frame
}

#[test]
fn reference_start_templates_and_md5_responses() {
    // Independently assembled 1000-byte frames, including zeroed IPv6 fields in the extended layout.
    for (version, expected) in [
        (None, "dcef277217ecb8a4ebfb2275087bbe0b"),
        (Some([4, 10]), "71a826586d687baadd255bfad2b7d2c7"),
    ] {
        let profile =
            Profile::load(None, version, false, crate::profile::Verification::Legacy).unwrap();
        let wire = encoder(&profile, Mode::Standard);
        let start = wire.start();
        assert_eq!(
            hex::encode(&start[18..41]),
            "ffff3777fffcffbfaf000000fffcffbf7ffcffbf533c67"
        );
        assert_eq!(hex::encode(Md5::digest(&start)), expected);
        let response = wire.challenge(PEER, 7, &SEED);
        assert_eq!(&response[16..24], &[0, 27, 2, 7, 0, 27, 4, 16]);
        assert_eq!(
            hex::encode(&response[24..40]),
            "821643665b430359e52ac524d29c8f95"
        );
        assert_eq!(&response[40..45], b"alice");
        assert_eq!(&response[45..45 + 128], &start[18..18 + 128]);
    }
}

#[test]
fn service_selects_extended_template_and_preserves_mac() {
    let p = profile(None, true);
    let wire = encoder(&p, Mode::Ruijie);
    let start = wire.start();
    assert_eq!(&start[..6], &RUIJIE);
    for (frame, offset) in [
        (start, 41),
        (wire.identity(PEER, 6), 51),
        (wire.challenge(PEER, 7, &SEED), 68),
    ] {
        assert_eq!(&frame[offset + 107..offset + 113], &LOCAL);
        assert_eq!(
            hex::encode(&frame[offset + 344..offset + 356]),
            "3922d3d0cfdf3178c9cfcdf8"
        );
    }
}

fn attribute(frame: &[u8], kind: u8) -> &[u8] {
    let start = 18 + usize::from(u16::from_be_bytes([frame[16], frame[17]])) + 23;
    let header = &frame[start..start + 47];
    let length = usize::from(u16::from_be_bytes([header[45], header[46]]));
    let mut attributes = &frame[start + 47..start + 47 + length];
    assert!(frame[start + 47 + length..].iter().all(|b| *b == 0));
    let mut result = None;
    while !attributes.is_empty() {
        let (item, next) = attributes.split_at(usize::from(attributes[1]));
        assert_eq!(item[0], 0x1a);
        assert_eq!(&item[2..6], &[0, 0, 0x13, 0x11]);
        assert_eq!(item[7] + 6, item[1]);
        if item[6] == kind {
            assert!(result.replace(&item[8..]).is_none());
        }
        attributes = next;
    }
    result.expect("missing vendor attribute")
}

#[test]
fn ipv6_selection_and_network_refresh_reach_the_wire() {
    let p = profile(Some([4, 10]), false);
    let mut net = encoder(&p, Mode::Standard).net;
    for ip in ["::", "::1", "ff02::1", "::ffff:192.0.2.1"] {
        net.ipv6.insert(ip.parse().unwrap());
    }
    assert_eq!(net.ipv6, Default::default());
    let mut s = session(&p, Mode::Standard, Dhcp::Off);
    assert_eq!(attribute(&sent(s.start(ZERO)), 0x38), [0; 16]);
    for ip in [
        "fd01::2",
        "2001:db8::5",
        "2001:db8::9",
        "fe80::ff:fe00:1",
        "fe80::12",
    ] {
        net.ipv6.insert(ip.parse().unwrap());
    }
    s.update_network(net);
    for frame in [
        sent(s.receive(&incoming(1, 5, &[1]), ZERO)),
        sent(s.receive(&challenge(), ZERO)),
        sent(s.start(secs(2))),
    ] {
        for (kind, ip) in [
            (0x36, "fe80::ff:fe00:1"),
            (0x38, "fe80::12"),
            (0x4e, "2001:db8::5"),
        ] {
            assert_eq!(
                attribute(&frame, kind),
                ip.parse::<std::net::Ipv6Addr>().unwrap().octets()
            );
        }
    }
}

#[test]
fn v3_v4_uses_the_server_challenge_and_tracks_retransmissions() {
    let p = profile(None, false);
    let mut s = session(&p, Mode::Standard, Dhcp::Off);
    let zero = b"b464896d8135ee1da7dd2926bcbb65ae4eb77df681012a8e52ce8bf566125194ed197bcfda8f729f582a1d330d5f03ba48245a8325f1215ebbe4cf9c1ca25b0b";
    assert_eq!(attribute(&sent(s.start(ZERO)), 0x4d), zero);
    let id = sent(s.receive(&incoming(1, 5, &[1]), ZERO));
    assert_eq!(attribute(&id, 0x4d), zero);
    let explicit = Profile::load(None, None, false, crate::profile::Verification::V3V4).unwrap();
    let mut pinned = session(&explicit, Mode::Standard, Dhcp::Off);
    pinned.start(ZERO);
    let prompt = incoming(1, 5, b"\x01User name");
    assert_eq!(sent(pinned.receive(&prompt, ZERO)), id);
    assert_eq!(sent(s.receive(&prompt, ZERO)), id);
    let reply = sent(s.receive(&challenge(), ZERO));
    assert_eq!(attribute(&reply, 0x4d), b"017a6384bd68659a0ac3f9094e91a1fd2dfe7075fcb880dbf44e687575ec593690ba5f172fcb37a45a360845569acb341c3cdd8380158a4a32b28b059945f239");
    assert_eq!(sent(s.receive(&challenge(), secs(1))), reply);
    let mut changed = challenge();
    changed[24..].fill(0);
    assert_eq!(attribute(&sent(s.receive(&changed, secs(2))), 0x4d), zero);
}

#[test]
fn decoder_rejects_truncation_inconsistent_lengths_and_unrelated_traffic() {
    let frame = challenge();
    for n in 0..frame.len() {
        assert!(protocol::decode(&frame[..n], LOCAL).is_none());
    }
    for (i, value) in [
        (0, 5),
        (6, 1),
        (12, 8),
        (14, 0),
        (15, 1),
        (17, 21),
        (19 + 2, 23),
        (23, 17),
        (23, 0),
    ] {
        let mut corrupt = frame.clone();
        corrupt[i] = value;
        assert!(protocol::decode(&corrupt, LOCAL).is_none(), "offset {i}");
    }
    let mut success = incoming(3, 7, &[]);
    success.resize(512, 255);
    for n in 22..success.len() {
        assert!(protocol::decode(&success[..n], LOCAL).is_some());
    }
}

#[test]
fn handshake_pins_the_peer_updates_ids_and_obeys_the_echo_timer() {
    let p = profile(None, false);
    let mut s = session(&p, Mode::Standard, Dhcp::Off);
    s.start(ZERO);
    assert!(s.receive(&challenge(), ZERO).is_empty());
    assert!(s.receive(&incoming(3, 7, &[]), ZERO).is_empty());
    let id = sent(s.receive(&incoming(1, 5, &[1]), ZERO));
    assert_eq!(&id[..6], &PEER);
    assert_eq!(&id[18..28], b"\x02\x05\x00\x0a\x01alice");
    assert_eq!(sent(s.receive(&incoming(1, 6, &[1]), ZERO))[19], 6);
    let mut wrong = challenge();
    wrong[11] = 9;
    assert!(s.receive(&wrong, ZERO).is_empty());
    let response = sent(s.receive(&challenge(), ZERO));
    assert_eq!(sent(s.tick(secs(8))), response);
    let mut changed = challenge();
    changed[24..].reverse();
    assert_eq!(
        hex::encode(&sent(s.receive(&changed, secs(9)))[24..40]),
        "9d7aefadc77d4e831bc30c5afdd9eb6a"
    );
    assert!(s.receive(&incoming(3, 6, &[]), secs(10)).is_empty());
    let mut success = incoming(3, 7, &[]);
    success.resize(180, 0);
    success[27..31].copy_from_slice(b"\x03OK!");
    success[160..164].copy_from_slice(&[0xb7, 0xd3, 0x95, 0xe1]);
    success[174..180].copy_from_slice(b"\x07bill!");
    let actions = s.receive(&success, secs(10));
    let messages: Vec<_> = actions
        .iter()
        .filter_map(|a| match a {
            Effect::Message(s) => Some(s.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(messages, ["OK!", "bill!"]);
    let echo = sent(actions);
    assert_eq!(echo.len(), 45);
    assert_eq!(hex::encode(&echo[24..28]), "b7d3993a");
    assert_eq!(hex::encode(&echo[34..38]), "fffff72b");
    assert!(s.online());
    assert!(s.tick(secs(39)).is_empty());
    assert_ne!(sent(s.tick(secs(40))), echo);
    assert_eq!(s.logoff().unwrap()[15], 2);
    assert_eq!(sent(s.receive(&incoming(4, 0, &[]), secs(42)))[15], 1);
    assert!(!s.online());
}

#[test]
fn cernet_detection_challenge_notification_and_keepalive() {
    let p = profile(None, false);
    let mut s = session(&p, Mode::Standard, Dhcp::Off);
    s.start(ZERO);
    let identity = sent(s.receive(&incoming(1, 6, b"\x01User name"), ZERO));
    assert_eq!(&identity[..6], &PAE);
    assert_eq!(&identity[40..], b"03.02.05alice");
    assert_eq!(sent(s.receive(&incoming(1, 6, &[1]), ZERO)), identity);
    let note = s.receive(&incoming(1, 8, b"\x02\xd6\xd0\xce\xc4\x1b\n"), ZERO);
    assert!(matches!(&note[1], Effect::Message(s) if s == "中文"));
    assert_eq!(sent(note)[22], 2);
    let response = sent(s.receive(&challenge(), ZERO));
    assert_eq!(
        hex::encode(&response[24..40]),
        "0b138c69f83f15d42696637d73e23fef"
    );
    s.receive(&incoming(3, 7, &[]), ZERO);
    assert!(s.tick(secs(89)).is_empty());
    let echo = sent(s.tick(secs(90)));
    assert_eq!(echo[15], 6);
    assert_eq!(&echo[18..], &[0xa5; 42]);
    let mut request = echo.clone();
    request[6..12].copy_from_slice(&PEER);
    request[15] = 5;
    assert_eq!(sent(s.receive(&request, secs(92))), echo);
}

#[test]
fn retries_back_off_and_rejections_stop_at_the_configured_limit() {
    let p = profile(None, false);
    let mut s = session(&p, Mode::Ruijie, Dhcp::Off);
    let initial = sent(s.start(ZERO));
    for at in [8, 16] {
        assert_eq!(sent(s.tick(secs(at))), initial);
    }
    assert!(matches!(s.tick(secs(24)).as_slice(), [Effect::Status(_)]));
    assert!(s.receive(&incoming(1, 6, &[1]), secs(25)).is_empty());
    assert_eq!(sent(s.tick(secs(39))), initial);
    s.receive(&incoming(1, 6, &[1]), secs(40));
    s.receive(&incoming(4, 6, &[]), secs(41));
    assert_eq!(sent(s.tick(secs(56))), initial);
    s.receive(&incoming(1, 6, &[1]), secs(57));
    assert!(matches!(
        s.receive(&incoming(4, 6, &[]), secs(58)).last(),
        Some(Effect::Rejected(2))
    ));
}

#[test]
fn duplicate_requests_share_the_retry_limit_and_reschedule_the_timer() {
    let p = profile(None, false);
    let identity = incoming(1, 6, &[1]);
    for request in [&identity, &challenge()] {
        let mut s = session(&p, Mode::Standard, Dhcp::Off);
        s.start(ZERO);
        if request != &identity {
            s.receive(&identity, ZERO);
        }
        let response = sent(s.receive(request, ZERO));
        assert_eq!(sent(s.receive(request, secs(7))), response);
        assert!(s.tick(secs(8)).is_empty());
        assert_eq!(sent(s.tick(secs(15))), response);
        assert!(s.receive(request, secs(19)).is_empty());
        assert!(matches!(s.tick(secs(23)).as_slice(), [Effect::Status(_)]));
        assert!(s.receive(request, secs(24)).is_empty());
        assert_eq!(sent(s.tick(secs(38)))[15], 1);
    }
}

#[test]
fn dhcp_reauthenticates_once_and_preserves_the_lease() {
    let p = profile(Some([4, 10]), false);
    for mode in [Dhcp::Reauthenticate, Dhcp::After] {
        let mut s = session(&p, Mode::Standard, mode);
        let before = sent(s.start(ZERO));
        s.receive(&incoming(1, 6, &[1]), ZERO);
        s.receive(&challenge(), ZERO);
        assert!(matches!(
            s.receive(&incoming(3, 7, &[]), ZERO).as_slice(),
            [Effect::Renew]
        ));
        let mut net = encoder(&p, Mode::Standard).net;
        net.dhcp = true;
        net.ip = [192, 0, 2, 73].into();
        let actions = s.renewed(net, secs(1));
        if mode == Dhcp::Reauthenticate {
            let after = sent(actions);
            assert_eq!(before[41 + 98], 1);
            assert_eq!(after[41 + 98], 0);
            assert_ne!(&before[23..27], &after[23..27]);
            s.receive(&incoming(1, 6, &[1]), secs(2));
            s.receive(&challenge(), secs(2));
            s.receive(&incoming(3, 7, &[]), secs(2));
        }
        assert!(s.online());
        assert!(s.tick(secs(120)).is_empty());

        let restart = sent(s.start_link(net, mode, secs(121)));
        assert!(!s.online());
        assert!(s.logoff().is_none());
        if mode == Dhcp::Reauthenticate {
            assert_eq!(restart[41 + 98], 1);
        }
        s.receive(&incoming(1, 6, &[1]), secs(122));
        s.receive(&challenge(), secs(122));
        assert!(matches!(
            s.receive(&incoming(3, 7, &[]), secs(122)).as_slice(),
            [Effect::Renew]
        ));
    }
}
