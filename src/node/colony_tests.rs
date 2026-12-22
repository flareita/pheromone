//! Whole colonies of nodes on this machine. Only the public API is used,
//! apart from a look at the address book and at raw links.

use super::*;
use crate::cipher::Kind as Cipher;
use crate::testing::{NET, node, node_flags, start_in, wait_for};

const CHAT: Service = Service::new(1);
const ROOM: Service = Service::new(2);

fn app(text: &str) -> Msg {
    Msg::App { kind: 0x10, data: text.as_bytes().to_vec() }
}

/// What a room host does with the calls of `rx`: accepts those for `ROOM`
/// and declines the others. The sessions come out of the receiver.
fn host_rooms(rx: mpsc::Receiver<Incoming>) -> mpsc::Receiver<Session> {
    let (tx, out) = mpsc::channel();
    thread::spawn(move || {
        for call in rx {
            let Incoming::Ring(r) = call else { continue };
            if r.service != ROOM {
                r.decline();
                continue;
            }
            let tx = tx.clone();
            thread::spawn(move || {
                if let Ok(s) = r.accept() {
                    let _ = tx.send(s);
                }
            });
        }
    });
    out
}

/// Calls `to` by name, which accepts: the two connect directly.
fn chat_through(from: &Node, to: &str, to_calls: &mpsc::Receiver<Incoming>, text: &str) -> Session {
    thread::scope(|sc| {
        let calling = sc.spawn(|| from.open(to, CHAT, |_| false).unwrap());
        let Incoming::Ring(r) = to_calls.recv_timeout(Duration::from_secs(10)).unwrap() else {
            panic!("expected a ring")
        };
        assert_eq!(r.service, CHAT);
        assert_eq!(r.peer.name, from.name());
        let mut s = r.accept().unwrap();
        let mut c = calling.join().unwrap();
        // name@digits finds the node by its digits, whatever its name now.
        if crate::identity::parse_fingerprint(to).is_none() && !to.contains('@') {
            assert_eq!(c.peer.name, to);
        }
        assert_eq!(s.peer.name, from.name());
        assert_eq!((c.service, s.service), (CHAT, CHAT));
        c.tx.send(&app(text)).unwrap();
        assert_eq!(s.rx.recv().unwrap(), app(text));
        s.tx.send(&app("back")).unwrap();
        assert_eq!(c.rx.recv().unwrap(), app("back"));
        c
    })
}

/// A fresh folder for a node, named apart from the node's own name.
fn fresh_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("pheromone-colony-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Two ants with one name both work: each is reached by name@digits and
/// by fingerprint. A bare name asks which one, until we talked with one.
/// A new name reaches the colony and the digits still find the node.
#[test]
fn two_ants_of_one_name_are_both_reached() {
    let (seed, _s0) = node("twins-seed", Mode::Direct, None);
    let p = seed.port();
    let (a, ra) = start_in(fresh_dir("twin-a"), "twin", Mode::Nat, Some(p), 0);
    let (b, rb) = start_in(fresh_dir("twin-b"), "twin", Mode::Nat, Some(p), 0);
    let (caller, _rc) = node("caller", Mode::Nat, Some(p));
    for _ in 0..3 {
        for n in [&a, &b, &caller] {
            n.tick();
        }
    }
    let err = caller.open("twin", CHAT, |_| false).err().expect("no call");
    let amb = err.downcast_ref::<Ambiguous>().expect("a bare name of two ants asks");
    let mut both = vec![a.handle(), b.handle()];
    both.sort();
    assert_eq!(amb.choices, both);
    let shown: Vec<String> =
        caller.colony().into_iter().filter(|x| x.name == "twin").map(|x| x.handle).collect();
    assert_eq!(shown.len(), 2, "{shown:?}");

    let s = chat_through(&caller, &a.handle(), &ra, "hello a");
    assert_eq!(s.peer.key.as_bytes(), &a.key());
    assert_eq!(caller.display(&s.peer), a.handle());
    drop(s);
    // Only a is known: the bare name reaches it.
    let s = chat_through(&caller, "twin", &ra, "the one I know");
    assert_eq!(s.peer.key.as_bytes(), &a.key());
    drop(s);
    let s = chat_through(&caller, &b.fingerprint(), &rb, "hello b");
    assert_eq!(s.peer.key.as_bytes(), &b.key());
    drop(s);
    // Both are known now: a bare name still asks.
    assert!(caller.open("twin", CHAT, |_| false).err().expect("no call").is::<Ambiguous>());

    let old = b.handle();
    b.set_name("blaze").unwrap();
    assert_eq!(b.name(), "blaze");
    let name_of_b = || caller.colony().into_iter().find(|x| x.fingerprint == b.fingerprint()).unwrap().name;
    wait_for("the new name", Duration::from_secs(10), || {
        b.tick();
        caller.tick();
        name_of_b() == "blaze"
    });
    // The digits find the node by its old handle and its new one.
    let s = chat_through(&caller, &old, &rb, "still you");
    assert_eq!(s.peer.name, "blaze");
    drop(s);
    let s = chat_through(&caller, "twin", &ra, "only a is twin now");
    assert_eq!(s.peer.key.as_bytes(), &a.key());
}

/// A router whose colony is full refuses the link of a new node, which
/// says so. The nodes already in stay.
#[test]
fn a_full_colony_refuses_newcomers() {
    let dir = fresh_dir("full-seed");
    let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let mut s = Settings::new(NET, "full-seed");
    s.port = port;
    s.mode = Mode::Direct;
    s.upnp = false;
    s.max_ants = 2;
    let id = Identity::load_or_create(&dir.join("identity.key"), crate::testing::BITS).unwrap();
    let (seed, _s) = Node::start(s, id, dir, false).unwrap();
    let (a, _a) = node("full-a", Mode::Nat, Some(port));
    let (b, _b) = node("full-b", Mode::Nat, Some(port));
    for _ in 0..3 {
        for n in [&a, &b] {
            n.tick();
        }
    }
    assert_eq!(seed.colony_size(), (2, 2), "{}", seed.status());
    let (c, _c) = node("full-c", Mode::Nat, Some(port));
    for _ in 0..2 {
        c.tick();
    }
    assert!(c.shut_out(), "{}", c.status());
    assert_eq!(c.reach(), Reach::NotYet);
    assert!(!a.shut_out());
    // Who is in still talks.
    a.tick();
    assert_eq!(seed.colony_size(), (2, 2));
}

#[test]
fn calls_through_routers_and_hole_punching() {
    let (seed, _s0) = node("seed", Mode::Direct, None);
    let p = seed.port();
    let (alpha, _sa) = node("alpha", Mode::Auto, Some(p));
    let (bravo, sb) = node("bravo", Mode::Nat, Some(p));
    let (charlie, _sc) = node("charlie", Mode::Nat, Some(p));
    assert_eq!(charlie.reach(), Reach::NotYet);
    for _ in 0..3 {
        for n in [&alpha, &bravo, &charlie] {
            n.tick();
        }
    }
    assert!(alpha.status().starts_with("a router, reachable directly"), "{}", alpha.status());
    assert!(alpha.is_router() && !bravo.is_router());
    assert_eq!((alpha.reach(), bravo.reach()), (Reach::Direct, Reach::ThroughRouters));
    assert!(bravo.status().starts_with("behind NAT, reachable through"), "{}", bravo.status());
    // bravo and charlie each hold at least one link to a public node.
    assert!(seed.linked() + alpha.linked() >= 2, "{} {}", seed.status(), alpha.status());
    assert!(seed.status().contains("linked now"), "{}", seed.status());
    let names: Vec<String> = alpha.colony().into_iter().map(|c| c.name).collect();
    assert!(names.contains(&"bravo".to_string()) && names.contains(&"charlie".to_string()), "{names:?}");

    // alpha is a router, bravo a user: alpha calls bravo's router, which
    // rings bravo. They connect directly, never through the router.
    let c = chat_through(&alpha, "bravo", &sb, "hello from alpha");
    assert_ne!(c.tx.addrs().1.port(), seed.port());
    // Both users: charlie's router passes the call to bravo's, the two
    // punch through. No listening port is involved on either side.
    let c = chat_through(&charlie, "bravo", &sb, "hello from charlie");
    let ports = [seed.port(), alpha.port(), bravo.port(), charlie.port()];
    let (local, remote) = c.tx.addrs();
    assert!(!ports.contains(&local.port()) && !ports.contains(&remote.port()));
}

/// Every call reaches the application, which answers it: here a room host
/// that lets visitors in and turns chats away. Its flags are what it
/// announced. A fingerprint calls the same node as its name.
#[test]
fn the_application_answers_every_call() {
    let (host, host_calls) = node_flags("roomy", Mode::Direct, None, 1);
    let visits = host_rooms(host_calls);
    let (guest, _g) = node("visiting", Mode::Direct, Some(host.port()));
    guest.tick();
    let roomy = guest.colony().into_iter().find(|a| a.name == "roomy").unwrap();
    assert_eq!(roomy.flags, 1, "{roomy:?}");
    assert_eq!(roomy.fingerprint, host.fingerprint());

    let mut c = guest.open("roomy", ROOM, |_| false).unwrap();
    let mut s = visits.recv_timeout(Duration::from_secs(10)).unwrap();
    assert_eq!((s.service, c.service), (ROOM, ROOM));
    assert_eq!(s.peer.name, "visiting");
    s.tx.send(&app("welcome")).unwrap();
    assert_eq!(c.rx.recv().unwrap(), app("welcome"));
    c.tx.send(&app("q")).unwrap();
    assert_eq!(s.rx.recv().unwrap(), app("q"));

    let e = guest.open("roomy", CHAT, |_| false).err().expect("roomy takes no chats");
    assert!(format!("{e:#}").contains(NOT_AVAILABLE), "{e:#}");

    // The fingerprint calls the same node, with or without its spaces.
    for fp in [host.fingerprint(), host.fingerprint().replace(' ', "")] {
        let c = guest.open(&fp, ROOM, |_| false).unwrap();
        assert_eq!(c.peer.name, "roomy");
        let s = visits.recv_timeout(Duration::from_secs(10)).unwrap();
        assert_eq!(s.peer.name, "visiting");
    }
    let unknown = crate::testing::ident(77).fingerprint();
    let e = guest.open(&unknown, ROOM, |_| false).err().unwrap();
    assert!(format!("{e:#}").contains("no ant with the fingerprint"), "{e:#}");
}

/// Whatever the reason of a no, the caller only learns `not available`:
/// declined, a node whose application takes no calls, or a caller that
/// gives up.
#[test]
fn every_no_looks_the_same() {
    let (callee, calls) = node("asked", Mode::Direct, None);
    let (deaf, deaf_calls) = node("deaf", Mode::Direct, Some(callee.port()));
    let (caller, _c) = node("asking", Mode::Direct, Some(callee.port()));
    deaf.tick();
    caller.tick();
    let no = |r: Result<Session>| {
        let e = format!("{:#}", r.err().expect("the call went through"));
        assert!(e.contains(NOT_AVAILABLE), "{e}");
    };

    // Nobody takes calls there: every one is declined.
    drop(deaf_calls);
    no(caller.open("deaf", CHAT, |_| false));

    let r = thread::scope(|sc| {
        let calling = sc.spawn(|| caller.open("asked", CHAT, |_| false));
        let Incoming::Ring(r) = calls.recv_timeout(Duration::from_secs(10)).unwrap() else {
            panic!("expected a ring")
        };
        assert_eq!(callee.seen(&r.peer), Seen::New);
        assert!(!r.gone());
        r.decline();
        calling.join().unwrap()
    });
    no(r);

    // The caller gives up while it rings: the ring sees it.
    let cancel = AtomicBool::new(false);
    thread::scope(|sc| {
        let calling = sc.spawn(|| caller.open_until("asked", CHAT, |_| false, &cancel));
        let Incoming::Ring(r) = calls.recv_timeout(Duration::from_secs(10)).unwrap() else {
            panic!("expected a ring")
        };
        cancel.store(true, Ordering::Relaxed);
        assert!(calling.join().unwrap().is_err());
        wait_for("the ring to notice", Duration::from_secs(10), || r.gone());
    });
}

/// A name that answers with another key is refused with a warning, and
/// first contacts by bare address are asked about.
#[test]
fn keys_are_trusted_on_first_use() {
    let (host, sessions) = node("tofu", Mode::Direct, None);
    let (guest, _g) = node("eater", Mode::Direct, Some(host.port()));
    let addr = format!("127.0.0.1:{}", host.port());

    // Refused at the question: nothing opens.
    let asked = AtomicBool::new(false);
    let r = guest.open(&addr, CHAT, |p| {
        asked.store(true, Ordering::Relaxed);
        p.name == "nobody"
    });
    assert!(asked.load(Ordering::Relaxed) && r.is_err());

    // Trusted: a session by address arrives open, the application decides.
    let c = guest.open(&addr, CHAT, |p| p.name == "tofu").unwrap();
    let Incoming::Session(s) = sessions.recv_timeout(Duration::from_secs(10)).unwrap() else {
        panic!("a session by address does not ring")
    };
    assert_eq!(s.service, CHAT);
    assert!(s.rx.quiet(), "the caller waits in silence");
    host.remember_caller(&s.peer);
    assert_eq!(host.seen(&s.peer), Seen::Same);
    drop(c);

    // Known now: no second question.
    let _again = guest.open(&addr, CHAT, |_| panic!("asked twice")).unwrap();
}

/// Two applications on one machine, each with its network: their nodes
/// never meet, even when one names the other as its seed.
#[test]
fn networks_stay_apart() {
    let (ours, _o) = node("lobby", Mode::Direct, None);
    let dir = std::env::temp_dir().join(format!("pheromone-colony-{}-elsewhere", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut s = Settings::new("elsewhere", "stranger");
    (s.port, s.mode, s.upnp) = (0, Mode::Direct, false);
    s.seeds = vec![format!("127.0.0.1:{}", ours.port())];
    let id = Identity::load_or_create(&dir.join("identity.key"), crate::testing::BITS).unwrap();
    let (theirs, _t) = Node::start(s, id, dir, false).unwrap();
    theirs.tick();
    assert!(theirs.colony().is_empty() && ours.colony().is_empty());
    let e = theirs.open(&format!("127.0.0.1:{}", ours.port()), CHAT, |_| true).err().unwrap();
    assert!(format!("{e:#}").contains("another network"), "{e:#}");
}

#[test]
fn a_new_public_node_is_visible_after_one_round() {
    let (seed, _s) = node("hub", Mode::Direct, None);
    let (x, _x) = node("xenia", Mode::Direct, Some(seed.port()));
    let (y, _y) = node("yuri", Mode::Direct, Some(seed.port()));
    x.tick();
    y.tick();
    let names: Vec<String> = y.colony().into_iter().map(|c| c.name).collect();
    assert!(names.contains(&"xenia".to_string()), "{names:?}");
}

/// A record that came through a third node, so unconfirmed, is confirmed
/// when its owner announces it again in a session of its own. The record is
/// held already: no signature is checked, the confirmation still counts.
#[test]
fn a_held_record_is_confirmed_by_its_owner() {
    let (hub, _h) = node("square", Mode::Direct, None);
    let (owner, _o) = node("owner", Mode::Direct, Some(hub.port()));
    let (learner, _l) = node("learner", Mode::Direct, Some(hub.port()));
    owner.tick();
    hub.tick();
    let key = owner.me_key();
    let held = |n: &Node| n.ants.lock().unwrap().get(&key).map(|e| (e.bytes.clone(), e.verified));
    assert!(held(&hub).is_some_and(|(_, v)| v > 0), "the hub confirmed the owner");
    learner.gossip_with(SocketAddr::from(([127, 0, 0, 1], hub.port())), None).unwrap();
    let (bytes, verified) = held(&learner).expect("the hub shares the owner");
    assert_eq!(verified, 0, "heard from a third node");
    learner.gossip_with(SocketAddr::from(([127, 0, 0, 1], owner.port())), Some(key)).unwrap();
    let (again, verified) = held(&learner).unwrap();
    assert_eq!(again, bytes, "the same record, already held");
    assert!(verified > 0, "confirmed by its owner");
}

#[test]
fn a_node_that_dials_itself_sees_no_copy() {
    let (n, _n) = node("mirror", Mode::Direct, None);
    let own = SocketAddr::from(([127, 0, 0, 1], n.port()));
    let e = n.gossip_with(own, None).unwrap_err();
    assert!(e.is::<DialledItself>(), "{e:#}");
    assert!(!n.identity_conflict(), "{}", n.status());
    assert!(n.own_addrs.lock().unwrap().contains(&own));
    // The address is not dialled again.
    let start = Instant::now();
    assert!(n.gossip_with(own, None).unwrap_err().is::<DialledItself>());
    assert!(start.elapsed() < Duration::from_millis(50));
    // Nor is it a copy for a node that has itself among its seeds.
    n.tick();
    assert!(!n.identity_conflict(), "{}", n.status());
}

/// The first router of a colony whose only seed is its own address: a
/// server that names itself in its seeds. Nobody else can probe it, yet it
/// must become a router that the others see online.
fn the_only_router_with_itself_as_seed_is_online(mode: Mode, name: &str) {
    let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let dir = std::env::temp_dir().join(format!("pheromone-colony-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut s = Settings::new(NET, name);
    s.port = port;
    s.country = "IT".into();
    s.mode = mode;
    s.upnp = false;
    s.seeds = vec![format!("127.0.0.1:{port}")];
    let id = Identity::load_or_create(&dir.join("identity.key"), crate::testing::BITS).unwrap();
    let (lonely, _l) = Node::start(s, id, dir, false).unwrap();
    assert_eq!(lonely.port(), port);

    lonely.tick();
    assert!(!lonely.identity_conflict(), "{}", lonely.status());
    assert!(lonely.is_router(), "{}", lonely.status());
    assert_eq!(lonely.reach(), Reach::Direct, "{}", lonely.status());
    assert!(lonely.status().starts_with("a router, reachable directly"), "{}", lonely.status());
    // Later rounds do not dial it again and it stays a router.
    lonely.tick();
    assert!(lonely.is_router(), "{}", lonely.status());

    // A user who knows only this seed finds it online and links to it.
    let (user, _u) = node(&format!("{name}-u"), Mode::Nat, Some(port));
    for _ in 0..3 {
        user.tick();
        lonely.tick();
    }
    let seen = user.colony().into_iter().find(|a| a.name == name);
    assert!(seen.as_ref().is_some_and(|a| a.online), "{seen:?}");
    assert!(user.status().starts_with(&format!("behind NAT, reachable through {name}")), "{}", user.status());
    assert!(lonely.linked() >= 1, "{}", lonely.status());
}

#[test]
fn the_only_router_in_auto_mode_with_itself_as_seed_is_online() {
    the_only_router_with_itself_as_seed_is_online(Mode::Auto, "lonely");
}

/// A server in direct mode, as `vps-install.sh` writes it.
#[test]
fn the_only_router_in_direct_mode_with_itself_as_seed_is_online() {
    the_only_router_with_itself_as_seed_is_online(Mode::Direct, "lonely-d");
}

#[test]
fn dialling_itself_proves_nothing_on_another_port_or_privately() {
    let (n, _n) = node("mirror2", Mode::Auto, None);
    // Another port is not the one others come in on.
    n.reached_itself(SocketAddr::new([203, 0, 113, 7].into(), n.port().wrapping_add(1)));
    // A private address is not on the internet.
    n.reached_itself(SocketAddr::new([192, 168, 1, 7].into(), n.port()));
    assert!(!n.is_router());
    n.reached_itself(SocketAddr::new([203, 0, 113, 7].into(), n.port()));
    assert!(n.is_router());
}

#[test]
fn a_failed_probe_from_outside_wins_over_dialling_itself() {
    let (n, _n) = node("walled", Mode::Auto, None);
    let public: IpAddr = [203, 0, 113, 8].into();
    n.me.lock().unwrap().reach[0] = Probe { observed: Some(public), ok: Some(false), at: now() };
    n.reached_itself(SocketAddr::new(public, n.port()));
    assert!(!n.is_router());
    // Once that probe is old, reaching itself counts again.
    n.me.lock().unwrap().reach[0].at = now() - PROBE_EVERY - 1;
    n.reached_itself(SocketAddr::new(public, n.port()));
    assert!(n.is_router());
}

#[test]
fn a_nat_node_learns_nothing_from_dialling_itself() {
    let (n, _n) = node("hidden", Mode::Nat, None);
    n.reached_itself(SocketAddr::new([203, 0, 113, 9].into(), n.port()));
    assert!(!n.is_router());
}

/// A second folder holding the identity of `of`.
fn copy_of(of: &Node, name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("pheromone-colony-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::copy(of.dir.join("identity.key"), dir.join("identity.key")).unwrap();
    dir
}

#[test]
fn copies_of_one_identity_see_each_other() {
    let (a, _a) = node("twin", Mode::Direct, None);
    let (b, _b) = start_in(copy_of(&a, "twin-copy"), "twin", Mode::Direct, None, 0);
    assert_eq!(a.me_key(), b.me_key());
    assert!(!a.identity_conflict() && !b.identity_conflict());
    a.gossip_with(SocketAddr::from(([127, 0, 0, 1], b.port())), None).unwrap();
    assert!(a.identity_conflict(), "{}", a.status());
    wait_for("the copy that answered sees it", Duration::from_secs(5), || b.identity_conflict());
    assert!(b.status().starts_with("SAME IDENTITY ONLINE ELSEWHERE"));
}

#[test]
fn a_conflict_is_forgotten_once_the_copy_is_gone() {
    assert!(!conflict_now(0, 1000), "never seen");
    assert!(conflict_now(1000, 1000));
    assert!(conflict_now(1000, 1000 + CONFLICT_HOLD - 1));
    assert!(!conflict_now(1000, 1000 + CONFLICT_HOLD));
}

/// A record of `n`'s own identity with an address it does not have.
fn own_record_elsewhere(n: &Node, issued: u64) -> Vec<u8> {
    Record {
        key: n.id.public().clone(),
        name: n.name().to_string(),
        country: "IT".into(),
        flags: 0,
        endpoints: vec![Endpoint::Direct("192.0.2.1:11011".parse().unwrap())],
        linked: vec![],
        issued,
        expires: issued + 3600,
        extensions: vec![],
    }
    .sign(NET, &n.id)
}

#[test]
fn records_of_an_earlier_run_are_no_copy() {
    // Not listed: it never signs a record, so any of its own is old.
    let dir = std::env::temp_dir().join(format!("pheromone-colony-{}-hidden", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut s = Settings::new(NET, "hidden");
    (s.port, s.country, s.mode, s.upnp, s.listed) = (0, "IT".into(), Mode::Direct, false, false);
    let id = Identity::load_or_create(&dir.join("identity.key"), crate::testing::BITS).unwrap();
    let (hidden, _h) = Node::start(s, id, dir, false).unwrap();
    hidden.take_peers([9; 32], 0, vec![own_record_elsewhere(&hidden, now())]);
    assert!(!hidden.identity_conflict(), "{}", hidden.status());
    // A listed node that signed its record: a newer one with another
    // address comes from a copy.
    let (listed, _l) = node("shown", Mode::Direct, None);
    listed.take_peers([9; 32], 0, vec![own_record_elsewhere(&listed, now() + 5)]);
    assert!(!listed.identity_conflict(), "nothing signed yet: {}", listed.status());
    listed.refresh_record();
    listed.take_peers([9; 32], 0, vec![own_record_elsewhere(&listed, now() + 5)]);
    assert!(listed.identity_conflict(), "{}", listed.status());
}

#[test]
fn a_node_off_for_days_finds_the_colony_without_seeds() {
    let (hub, _h) = node("plaza", Mode::Direct, None);
    let (z, _z) = node("zelda", Mode::Direct, Some(hub.port()));
    z.tick();
    assert!(z.colony().iter().any(|c| c.name == "plaza"));
    let dir = z.dir.clone();
    assert_eq!(
        cached_colony(NET, crate::testing::BITS, &dir, &z.id).len(),
        1,
        "the cache is readable without a node"
    );
    assert!(
        cached_colony("elsewhere", crate::testing::BITS, &dir, &z.id).is_empty(),
        "records of another network"
    );
    drop(z);
    // Every record expired while it was off and the seed is gone.
    std::fs::remove_file(dir.join("ants.cache")).unwrap();
    let (back, _b) = start_in(dir, "zelda", Mode::Direct, None, 0);
    assert!(back.colony().is_empty());
    back.tick();
    let names: Vec<String> = back.colony().into_iter().map(|c| c.name).collect();
    assert_eq!(names, vec!["plaza".to_string()]);
}

#[test]
fn a_node_that_quits_is_shown_offline() {
    let (hub, _h) = node("tavern", Mode::Direct, None);
    let (amber, _a) = node("amber", Mode::Direct, Some(hub.port()));
    let (basil, _b) = node("basil", Mode::Direct, Some(hub.port()));
    // The bit of the protocol is left out.
    amber.set_flags(0xff);
    assert_eq!(amber.flags(), !FLAG_OFFLINE);
    amber.set_flags(2);
    amber.tick();
    basil.tick();
    let seen = |n: &Node| n.colony().into_iter().find(|x| x.name == "amber").expect("amber is known");
    let a = seen(&basil);
    assert!(a.online && a.flags == 2, "{a:?}");
    assert_eq!(seen(&hub).flags, 2);

    // amber quits: the hub hears it at once, basil at its next round.
    amber.goodbye(Duration::from_secs(5));
    assert!(!seen(&hub).online);
    basil.tick();
    assert!(!seen(&basil).online);
    // Offline nodes stay in the list, after the online ones.
    let names: Vec<String> = basil.colony().into_iter().map(|c| c.name).collect();
    assert_eq!(names.last().map(String::as_str), Some("amber"), "{names:?}");
}

/// Users behind NAT gossip over their links, never with a session of their
/// own once linked. Each sees the other through the router, which vouches
/// for both. A user that quits tells its router over the link.
#[test]
fn users_behind_nat_meet_through_their_router() {
    let (hub, _h) = node("crossing", Mode::Direct, None);
    let (u1, _a) = node("ulla", Mode::Nat, Some(hub.port()));
    let (u2, _b) = node("ugo", Mode::Nat, Some(hub.port()));
    for n in [&u1, &u2] {
        n.tick();
        assert!(n.status().starts_with("behind NAT, reachable through crossing"), "{}", n.status());
    }
    wait_for("the hub sees both users", Duration::from_secs(10), || hub.linked() == 2);
    hub.tick();
    let online = |n: &Node, who: &str| n.colony().iter().any(|a| a.name == who && a.online);
    assert!(online(&hub, "ulla") && online(&hub, "ugo"), "{:?}", hub.colony());

    // Linked now: the next rounds go over the links.
    for n in [&u1, &u2] {
        n.tick();
    }
    wait_for("ugo sees ulla online", Duration::from_secs(10), || online(&u2, "ulla"));
    wait_for("ulla sees ugo online", Duration::from_secs(10), || online(&u1, "ugo"));
    assert!(online(&u2, "crossing"));
    assert_ne!(u2.hosts.lock().unwrap().cursor(&hub.key()), 0);

    u1.goodbye(Duration::from_secs(5));
    wait_for("the hub hears ulla left", Duration::from_secs(10), || !online(&hub, "ulla"));
    u2.tick();
    wait_for("ugo sees ulla offline", Duration::from_secs(10), || !online(&u2, "ulla"));
}

/// A node started with `local_only` in a fresh folder.
fn local_node(name: &str, mode: Mode, seed: Option<u16>) -> (Arc<Node>, mpsc::Receiver<Incoming>) {
    let dir = std::env::temp_dir().join(format!("pheromone-colony-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut s = Settings::new(NET, name);
    (s.port, s.mode, s.upnp, s.local_only) = (0, mode, false, true);
    s.seeds = seed.map(|p| vec![format!("127.0.0.1:{p}")]).unwrap_or_default();
    let id = Identity::load_or_create(&dir.join("identity.key"), crate::testing::BITS).unwrap();
    Node::start(s, id, dir, false).unwrap()
}

/// A classroom: everything works among local addresses, nothing reaches
/// the internet and no record of an internet address is kept.
#[test]
fn local_nodes_stay_on_the_local_network() {
    let (teacher, _st) = local_node("teacher", Mode::Direct, None);
    let (kid, _sk) = local_node("kid", Mode::Nat, Some(teacher.port()));
    for n in [&teacher, &kid, &teacher] {
        n.tick();
    }
    wait_for("the kid's link", Duration::from_secs(10), || teacher.linked() == 1);
    assert_eq!(teacher.reach(), Reach::Direct);
    assert_eq!(kid.reach(), Reach::ThroughRouters);

    let started = Instant::now();
    let e = teacher.open("8.8.8.8:11011", CHAT, |_| true).err().unwrap();
    assert!(format!("{e:#}").contains("not a local address"), "{e:#}");
    assert!(started.elapsed() < Duration::from_secs(1), "refused without dialing");

    let outsider = crate::testing::ident(9);
    let record = |addr: &str| {
        Record {
            key: outsider.public().clone(),
            name: "outsider".into(),
            country: "IT".into(),
            flags: 0,
            endpoints: vec![Endpoint::Direct(addr.parse().unwrap())],
            linked: Vec::new(),
            issued: now(),
            expires: now() + 3600,
            extensions: Vec::new(),
        }
        .sign(NET, &outsider)
    };
    assert!(teacher.checked_record(&record("203.0.113.5:11011")).is_err());
    assert!(teacher.checked_record(&record("[2001:db8::5]:11011")).is_err());
    assert!(teacher.checked_record(&record("192.168.1.20:11011")).is_ok());
    assert!(teacher.checked_record(&record("[fd00::20]:11011")).is_ok());
}

#[test]
fn bad_settings_are_refused() {
    let dir = std::env::temp_dir().join(format!("pheromone-settings-{}", std::process::id()));
    let id = crate::testing::ident(9);
    let start = |s: Settings| Node::start(s, id.clone(), dir.clone(), false).map(|_| ());
    assert!(start(Settings::new(NET, "Bad Name")).is_err());
    assert!(start(Settings::new("Bad Net", "fine")).is_err());
    let mut s = Settings::new(NET, "fine");
    s.country = "XX".into();
    assert!(start(s).is_err());
    let mut s = Settings::new(NET, "fine");
    s.ciphers.clear();
    assert!(start(s).is_err());
    let _ = std::fs::remove_dir_all(dir);
}

/// Talks to the real antwire colony, whose network is `antwire`:
/// `ANTWIRE_LIVE=www.flare.it:11011 cargo test -p pheromone live_probe -- --ignored --nocapture`.
/// It visits the room of `ANTWIRE_TARGET` (service 2) and reports what
/// arrives. The keys are antwire's BbsKey messages: type 0x31, a string.
#[test]
#[ignore]
fn live_probe() {
    let seed = std::env::var("ANTWIRE_LIVE").expect("ANTWIRE_LIVE=host:port");
    let target = std::env::var("ANTWIRE_TARGET").unwrap_or_else(|_| "flare".into());
    let secs: u64 = std::env::var("ANTWIRE_SECS").ok().and_then(|s| s.parse().ok()).unwrap_or(30);
    let dir = std::env::temp_dir().join(format!("pheromone-live-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut s = Settings::new("antwire", &format!("probe-{}", std::process::id() % 10000));
    s.port = 0;
    s.listed = false;
    s.log = Log::new(|_, m| eprintln!("· {m}"));
    s.seeds = vec![seed];
    let id = Identity::load_or_create(&dir.join("identity.key"), crate::testing::BITS).unwrap();
    let (n, _s) = Node::start(s, id, dir.clone(), false).unwrap();
    n.tick();
    for a in n.colony() {
        eprintln!("ant {:<16} flags {} online {}", a.name, a.flags, a.online);
    }
    let start = Instant::now();
    let c = n.open(&target, ROOM, |_| true).unwrap();
    eprintln!("open after {:?}, cipher {}", start.elapsed(), c.cipher.name());
    let Session { tx, mut rx, .. } = c;
    rx.set_timeout(Some(Duration::from_secs(secs))).unwrap();
    let key = |k: &str| {
        let mut data = (k.len() as u16).to_be_bytes().to_vec();
        data.extend_from_slice(k.as_bytes());
        Msg::App { kind: 0x31, data }
    };
    tx.send(&key("enter")).unwrap();
    let mut shown = String::new();
    while let Ok(m) = rx.recv() {
        match m {
            Msg::Ping => drop(tx.send(&Msg::Pong)),
            // BbsOut: a blob with a u32 length.
            Msg::App { kind: 0x30, data } if data.len() >= 4 => {
                shown.push_str(&clean(&String::from_utf8_lossy(&data[4..])));
            }
            Msg::Close(r) => {
                eprintln!("Close({r:?})");
                break;
            }
            m => eprintln!("{m:?}"),
        }
    }
    let tail: String = shown.chars().rev().take(2000).collect::<Vec<_>>().into_iter().rev().collect();
    eprintln!("text at the end, escapes removed:\n{tail}");
    let _ = tx.send(&Msg::Close("probe done".into()));
    let _ = std::fs::remove_dir_all(dir);
}

/// Opens `n` links to `router` from identities `first..first + n`, as
/// users do: Open, then a Ping answered by a Pong. Each with the number
/// of its identity.
fn open_links(router: SocketAddr, first: usize, n: usize) -> Vec<(usize, Conn)> {
    let ciphers = Cipher::ALL;
    thread::scope(|sc| {
        let workers: Vec<_> = (0..8)
            .map(|w| {
                sc.spawn(move || {
                    let mut mine = Vec::new();
                    for i in (first + w..first + n).step_by(8) {
                        mine.push((i, open_link(router, i, &ciphers)));
                    }
                    mine
                })
            })
            .collect();
        workers.into_iter().flat_map(|w| w.join().unwrap()).collect()
    })
}

fn open_link(router: SocketAddr, i: usize, ciphers: &[Cipher]) -> Conn {
    let mut seed = [0u8; 32];
    seed[..8].copy_from_slice(&(i as u64 + 1000).to_be_bytes());
    let id = Identity::worked(&seed, &seed, crate::testing::BITS);
    let me = Me { net: NET, id: &id, name: "load", ciphers, key_bits: crate::testing::BITS };
    let s = TcpStream::connect(router).unwrap();
    let mut c = handshake::initiate(s.try_clone().unwrap(), s, &me, |_| Ok(())).unwrap();
    c.tx.send(&Frame::Open { kind: SessionKind::Link, token: 0 }).unwrap();
    c.tx.send(&Msg::Ping).unwrap();
    let Frame::Msg(Msg::Pong) = c.rx.recv().unwrap() else { panic!("no Pong") };
    c
}

/// One thread reads every link of a router: each answers, closes are
/// noticed and a second link from the same user replaces the first. The
/// thread count is measured from outside with `router_load`: here other
/// tests run threads in the same process.
#[test]
fn one_thread_reads_every_link() {
    let (hub, _h) = node("junction", Mode::Direct, None);
    let at = SocketAddr::from(([127, 0, 0, 1], hub.port()));
    let mut links = open_links(at, 0, 64);
    wait_for("all the links", Duration::from_secs(10), || hub.linked() == 64);

    // Every link is read: each Ping gets its Pong.
    for (_, c) in &mut links {
        c.tx.send(&Msg::Ping).unwrap();
    }
    for (_, c) in &mut links {
        c.rx.get_ref().set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        assert!(matches!(c.rx.recv().unwrap(), Frame::Msg(Msg::Pong)));
    }
    // A record announced over a link reaches the router.
    let (_, rec) = crate::record::tests::make(77, "linked-ant", vec![], now());
    let mut announcer = open_link(at, 77_000, &Cipher::ALL);
    announcer.tx.send(&Frame::Announce(rec)).unwrap();
    wait_for("the announced record", Duration::from_secs(10), || {
        hub.colony().iter().any(|a| a.name == "linked-ant")
    });
    drop(announcer);

    // Half of them close, one way or another.
    for (_, c) in links.drain(..16) {
        let _ = c.tx.get_ref().shutdown(std::net::Shutdown::Both);
    }
    for (_, mut c) in links.drain(..16) {
        c.tx.send(&Msg::Close("bye".into())).unwrap();
    }
    wait_for("the closed links to go", Duration::from_secs(10), || hub.linked() == 32);

    // A user still linked links again: the new link takes the place of
    // the old one, it does not add a second.
    let mut again = open_link(at, links.last().unwrap().0, &Cipher::ALL);
    thread::sleep(Duration::from_millis(500));
    assert_eq!(hub.linked(), 32);
    again.tx.send(&Msg::Ping).unwrap();
    assert!(matches!(again.rx.recv().unwrap(), Frame::Msg(Msg::Pong)));
}

/// A gossip session ends after `MAX_GOSSIP_FRAMES` frames, however the
/// other side goes on.
#[test]
fn a_gossip_session_cannot_last_for_ever() {
    let (hub, _h) = node("chatty", Mode::Direct, None);
    let id = crate::testing::ident(42);
    let me = Me { net: NET, id: &id, name: "talker", ciphers: &Cipher::ALL, key_bits: crate::testing::BITS };
    let s = TcpStream::connect(("127.0.0.1", hub.port())).unwrap();
    let mut c = handshake::initiate(s.try_clone().unwrap(), s, &me, |_| Ok(())).unwrap();
    c.tx.send(&Frame::Open { kind: SessionKind::Gossip, token: 0 }).unwrap();
    let mut answered = 0;
    c.rx.get_ref().set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    for _ in 0..MAX_GOSSIP_FRAMES + 10 {
        if c.tx.send(&Msg::Ping).is_err() {
            break;
        }
        match c.rx.recv() {
            Ok(Frame::Msg(Msg::Pong)) => answered += 1,
            _ => break,
        }
    }
    assert_eq!(answered, MAX_GOSSIP_FRAMES);
}

/// Load for a router: opens many links to it from distinct identities and
/// keeps them alive, as users behind NAT do. Measure the router from
/// outside while it runs:
/// `ANTWIRE_ROUTER=127.0.0.1:21011 ANTWIRE_LINKS=1000 ANTWIRE_HOLD=120 \
/// cargo test -p pheromone --release router_load -- --ignored --nocapture`.
#[test]
#[ignore]
fn router_load() {
    let env = |k: &str, d: &str| std::env::var(k).unwrap_or_else(|_| d.into());
    let router: SocketAddr = env("ANTWIRE_ROUTER", "127.0.0.1:21011").parse().unwrap();
    let n: usize = env("ANTWIRE_LINKS", "1000").parse().unwrap();
    let hold = Duration::from_secs(env("ANTWIRE_HOLD", "120").parse().unwrap());
    raise_open_files();
    let start = Instant::now();
    let links: Vec<Conn> = open_links(router, 0, n).into_iter().map(|(_, c)| c).collect();
    eprintln!("{} links open after {:.1} s", links.len(), start.elapsed().as_secs_f32());
    let mut links = links;
    let end = Instant::now() + hold;
    while Instant::now() < end {
        thread::sleep(LINK_PING.min(end.saturating_duration_since(Instant::now())));
        for c in &mut links {
            let _ = c.tx.send(&Msg::Ping);
        }
    }
    eprintln!("held for {hold:?}, closing");
}
