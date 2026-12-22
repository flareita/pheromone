//! Helpers for tests: whole colonies of nodes on this machine and session
//! pairs over localhost. Built only for tests or with the `test-util`
//! feature, whose short timings and easy name claim real nodes refuse.

use crate::handshake::{Me, initiate, respond};
use crate::{Cipher, Identity, Incoming, Mode, Node, Service, Session, Settings};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};

/// The network of every test node.
pub const NET: &str = "test";

/// The proof of work of every test key.
pub const BITS: u32 = crate::identity::DEFAULT_KEY_BITS;
/// The service of `pair`.
pub const SERVICE: Service = Service::new(1);

/// A node in a fresh folder, on a free port, seeded by `seed` when given.
pub fn node(name: &str, mode: Mode, seed: Option<u16>) -> (Arc<Node>, Receiver<Incoming>) {
    node_flags(name, mode, seed, 0)
}

/// Like `node`, announcing the application flags `flags`.
pub fn node_flags(name: &str, mode: Mode, seed: Option<u16>, flags: u8) -> (Arc<Node>, Receiver<Incoming>) {
    let dir = std::env::temp_dir().join(format!("pheromone-colony-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    start_in(dir, name, mode, seed, flags)
}

/// Starts a node in `dir`, keeping the identity and caches found there.
pub fn start_in(
    dir: PathBuf,
    name: &str,
    mode: Mode,
    seed: Option<u16>,
    flags: u8,
) -> (Arc<Node>, Receiver<Incoming>) {
    let mut s = Settings::new(NET, name);
    s.port = 0;
    s.country = "IT".into();
    s.mode = mode;
    s.upnp = false;
    s.flags = flags;
    s.seeds = seed.map(|p| vec![format!("127.0.0.1:{p}")]).unwrap_or_default();
    let id = Identity::load_or_create(&dir.join("identity.key"), crate::identity::DEFAULT_KEY_BITS).unwrap();
    Node::start(s, id, dir, false).unwrap()
}

/// Two ends of one session of `SERVICE` over localhost: alice's, whose
/// peer is bob, and bob's.
pub fn pair() -> (Session, Session) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let ciphers = Cipher::ALL;
    let bob = std::thread::spawn(move || {
        let (s, _) = l.accept().unwrap();
        let id = ident(2);
        let me = Me { net: NET, id: &id, name: "bob", ciphers: &ciphers, key_bits: crate::testing::BITS };
        respond(s.try_clone().unwrap(), s, &me).unwrap()
    });
    let s = TcpStream::connect(addr).unwrap();
    let id = ident(1);
    let me = Me { net: NET, id: &id, name: "alice", ciphers: &ciphers, key_bits: crate::testing::BITS };
    let alice = initiate(s.try_clone().unwrap(), s, &me, |_| Ok(())).unwrap();
    (Session::new(alice, SERVICE), Session::new(bob.join().unwrap(), SERVICE))
}

/// A fixed identity, with the little work test networks ask.
pub fn ident(b: u8) -> Identity {
    Identity::worked(&[b; 32], &[b; 32], crate::identity::DEFAULT_KEY_BITS)
}

/// Waits until `ok`, failing the test after `limit`.
pub fn wait_for(what: &str, limit: Duration, ok: impl Fn() -> bool) {
    let start = Instant::now();
    while !ok() {
        assert!(start.elapsed() < limit, "{what} after {limit:?}");
        std::thread::sleep(Duration::from_millis(50));
    }
}
