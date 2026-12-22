//! A running node: listening, gossip, reachability, links to routers and
//! calls through them (SPEC.md 6).

use crate::ants::{Ants, COLONY_FULL};
use crate::cipher::Kind as Cipher;
use crate::handshake::{self, DialledItself, Established, Hellos, Me, Peer};
use crate::hosts::Hosts;
use crate::identity::{Identity, fingerprint};
use crate::known::{Known, Seen};
use crate::log::{Level, Log};
use crate::names::{self, Target};
use crate::record::{APP_FLAGS, Endpoint, FLAG_OFFLINE, Record, now};
use crate::session::Session;
use crate::wire::{Frame, Msg, Sender, Service, SessionKind};
use anyhow::{Context, Result, anyhow, bail};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::thread;
use std::time::{Duration, Instant};

mod calls;
mod gossip;
mod links;
mod net;
mod poll;
mod reach;

#[cfg(test)]
mod colony_tests;

pub use calls::{NO_DIRECT, NOT_AVAILABLE, RING_TIMEOUT, Ring};
pub(crate) use net::quiet_and_open;
use net::*;

/// A connection right after the handshake, before it is handed out.
pub(crate) type Conn = Established<TcpStream, TcpStream>;
type SharedTx = Arc<Mutex<Sender<TcpStream>>>;

/// Unassigned by IANA, above 1024 so no root is needed, below the ports
/// systems hand out for outgoing connections.
pub const DEFAULT_PORT: u16 = 11011;

/// How the node decides whether others can reach it. Real nodes use
/// `Auto`: a probe decides and every node that passes is a router. Tests
/// force the others to build a colony on one machine, where every node
/// could reach every other.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Ask other nodes to try.
    Auto,
    /// Trust that the observed address is reachable.
    Direct,
    /// Always behave as a node behind NAT.
    Nat,
}

/// How others reach a node, as the old peer-to-peer networks showed it
/// with a green or a yellow light.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reach {
    /// A router: others connect to its own address.
    Direct,
    /// Behind NAT: calls arrive through its routers and the two sides
    /// still connect directly, punching through when they must.
    ThroughRouters,
    /// Not reachable yet: just started, or without links.
    NotYet,
}

/// Everything the protocol needs to know about this node.
#[derive(Clone, Debug)]
pub struct Settings {
    /// The network, one word like a name. Nodes of different networks
    /// never talk: each application picks its own.
    pub network: String,
    /// One word, see `valid_name`.
    pub name: String,
    /// 0 picks a free port.
    pub port: u16,
    /// ISO code or empty.
    pub country: String,
    /// Announce this node. Unlisted nodes still connect and gossip.
    pub listed: bool,
    /// Ask the gateway to forward our port with UPnP, NAT-PMP or PCP.
    pub upnp: bool,
    /// Talk only to local addresses (a classroom or a home network):
    /// nothing from the internet comes in and nothing goes out to it.
    pub local_only: bool,
    /// Preferred first.
    pub ciphers: Vec<Cipher>,
    /// Public nodes, `host:port`, asked for the colony on the first start.
    pub seeds: Vec<String>,
    /// What the application announces in the record, bit 4 aside: see
    /// `Node::set_flags`.
    pub flags: u8,
    /// Zero bits every key of the network must end with, the same for
    /// every node of a network. `DEFAULT_KEY_BITS` by default.
    pub key_bits: u32,
    /// Seconds between two records of one node: newer ones that come
    /// sooner are refused. 60 by default.
    pub record_gap: u64,
    /// Active nodes the colony holds, `MAX_ANTS` by default. Past them a
    /// router refuses the links of new nodes with "colony is full".
    pub max_ants: usize,
    /// Links a router takes from one IPv4 address or one IPv6 /64,
    /// `LINKS_PER_IP` by default. Loopback addresses are not counted.
    pub links_per_ip: usize,
    pub mode: Mode,
    /// Where the node reports what happens. Nothing by default.
    pub log: Log,
}

impl Settings {
    /// The defaults for a node called `name` in the network `network`.
    pub fn new(network: &str, name: &str) -> Settings {
        Settings {
            network: network.into(),
            name: name.into(),
            port: DEFAULT_PORT,
            country: String::new(),
            listed: true,
            upnp: true,
            local_only: false,
            ciphers: Cipher::ALL.to_vec(),
            seeds: Vec::new(),
            flags: 0,
            key_bits: crate::identity::DEFAULT_KEY_BITS,
            record_gap: crate::ants::RECORD_GAP,
            max_ants: crate::ants::MAX_ANTS,
            links_per_ip: LINKS_PER_IP,
            mode: Mode::Auto,
            log: Log::default(),
        }
    }
}

/// Time allowed for connecting and for the whole handshake.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const DIAL_TIMEOUT: Duration = Duration::from_secs(5);
/// A link is dropped when nothing arrives for this long.
const LINK_TIMEOUT: Duration = Duration::from_secs(150);
const LINK_PING: Duration = Duration::from_secs(60);
const PUNCH_TIME: Duration = Duration::from_secs(10);
const TICK: Duration = Duration::from_secs(60);
const PROBE_EVERY: u64 = 30 * 60;
/// Seconds we ask the gateway to keep a port mapping, renewed at half.
const MAP_LIFETIME: u32 = 2 * 3600;
/// How long to wait after the gateway refused or did not answer.
const MAP_RETRY: Duration = Duration::from_secs(10 * 60);
/// A router signs a new record this often, so others see it is still
/// there and which users it vouches for.
const RECORD_REFRESH: u64 = 5 * 60;
/// A user signs a new record only when something changes, or when its
/// record has this long left to live.
const USER_REFRESH_LEFT: u64 = 3600;
/// A router signs a new record at most this often when its links change.
#[cfg(not(any(test, feature = "test-util")))]
const LINKED_REFRESH: u64 = 60;
#[cfg(any(test, feature = "test-util"))]
const LINKED_REFRESH: u64 = 0;
/// How long quitting waits to tell others that this node leaves.
pub const GOODBYE_WAIT: Duration = Duration::from_secs(3);
const RECORD_LIFE: u64 = 6 * 3600;
const WANTED_LINKS: usize = 3;
const MAX_LINKS_IN: usize = 1000;
/// What a router full of links answers, and how long it is left aside.
const TOO_MANY_LINKS: &str = "too many links";
/// What a router answers to one address past `links_per_ip`.
const TOO_MANY_FROM_HERE: &str = "too many links from this address";
/// Links a router takes from one address by default. Enough for an office
/// or a carrier grade NAT behind one IPv4 address.
pub const LINKS_PER_IP: usize = 64;
const REFUSED_HOLD: u64 = 10 * 60;
const GOSSIP_FANOUT: usize = 3;
/// Connections accepted and still being served, links aside: more wait
/// for the next free place. Each costs a thread and a handshake.
const MAX_INCOMING: usize = 256;
/// Frames one gossip session may carry.
const MAX_GOSSIP_FRAMES: usize = 64;
/// A copy of this identity seen online is reported for this long after the
/// last sign of it: a copy that was stopped is forgotten. A router copy
/// signs a record every 5 minutes and is shown online for 20.
const CONFLICT_HOLD: u64 = 30 * 60;
/// Calls ringing here at once. More are dropped.
const MAX_RINGS: usize = 32;

/// A known node, without its addresses.
#[derive(Clone, Debug)]
pub struct Ant {
    pub name: String,
    /// `name@digits`, with more digits when two nodes of the same name
    /// start with the same ones.
    pub handle: String,
    pub fingerprint: String,
    pub country: String,
    /// What its application announced, see `Node::set_flags`.
    pub flags: u8,
    /// Its record is recent, it did not say goodbye and it can be reached.
    pub online: bool,
}

impl Ant {
    /// `online` comes from `Ants::online`: a router says it itself, a user
    /// through its routers.
    pub(crate) fn of(rec: &Record, handle: String, online: bool) -> Ant {
        Ant {
            name: rec.name.clone(),
            handle,
            fingerprint: fingerprint(&rec.key),
            country: rec.country.clone(),
            flags: rec.flags & APP_FLAGS,
            online,
        }
    }
}

/// The known nodes saved by a node of `network` that ran in `dir`, read
/// without starting one: online ones first, then by name.
pub fn cached_colony(network: &str, key_bits: u32, dir: &std::path::Path, id: &Identity) -> Vec<Ant> {
    let mut ants = Ants::new(*id.public().as_bytes(), network, key_bits);
    let t = now();
    ants.load(&dir.join("ants.cache"), t);
    shown(&ants, t, &Default::default())
}

/// The nodes of `ants` as they are shown: online ones first, then by name.
/// `here` are the users linked to us, which we vouch for ourselves.
fn shown(ants: &Ants, t: u64, here: &std::collections::HashSet<[u8; 16]>) -> Vec<Ant> {
    let handles = ants.handles(t);
    let mut v: Vec<Ant> = ants
        .list(t)
        .into_iter()
        .map(|e| {
            Ant::of(
                &e.rec,
                handles.get(e.rec.key.as_bytes()).cloned().unwrap_or_default(),
                ants.online(&e.rec, t, here),
            )
        })
        .collect();
    v.sort_by(|a, b| b.online.cmp(&a.online).then_with(|| a.handle.cmp(&b.handle)));
    v
}

/// More than one node answers to what was typed. The application shows
/// the choices, each in a form that reaches one node only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ambiguous {
    pub typed: String,
    pub choices: Vec<String>,
}

impl std::fmt::Display for Ambiguous {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "more than one ant answers to {}: {}", self.typed, self.choices.join(", "))
    }
}

impl std::error::Error for Ambiguous {}

/// A call we connect for: the key expected and where its connections go.
type Pending = ([u8; 32], mpsc::Sender<Conn>);

/// A linked user's answer to a ring: yes or no, and its candidates.
type RingAnswer = (bool, Vec<SocketAddr>);

/// What reaches the application: a call still ringing, which it accepts
/// or declines, or a session opened by address, which it keeps or closes.
pub enum Incoming {
    Session(Session),
    Ring(Ring),
}

#[derive(Default)]
struct Probe {
    observed: Option<IpAddr>,
    /// Result of the last probe and when it ran.
    ok: Option<bool>,
    at: u64,
}

#[derive(Default)]
struct MeState {
    /// Reachability per address family: index 0 IPv4, 1 IPv6.
    reach: [Probe; 2],
    record: Option<Vec<u8>>,
    endpoints: Vec<Endpoint>,
    flags: u8,
    name: String,
    /// Node IDs of the users linked to us, as last signed.
    linked: Vec<[u8; 16]>,
    issued: u64,
}

/// A node behind NAT that keeps a link open to us.
struct LinkIn {
    tx: SharedTx,
    addr: SocketAddr,
}

/// A link we keep open to a router while we are behind NAT.
struct LinkOut {
    alive: Arc<AtomicBool>,
    tx: SharedTx,
    /// The port our side of the link uses, for hole punching.
    local_port: u16,
    v6: bool,
    /// `issued` of the last record we gave this router.
    announced: AtomicU64,
}

pub struct Node {
    cfg: Settings,
    id: Identity,
    dir: PathBuf,
    port: u16,
    /// The name, which `set_name` changes while the node runs.
    name: Mutex<String>,
    ants: Mutex<Ants>,
    /// Public nodes reached before, tried before the seeds.
    hosts: Mutex<Hosts>,
    me: Mutex<MeState>,
    links_in: Mutex<HashMap<[u8; 32], LinkIn>>,
    /// New links for the thread that reads them all, which waits on
    /// `new_link` while it has none. `reading_links` once it started.
    new_links: Mutex<Vec<poll::LinkIo>>,
    new_link: Condvar,
    reading_links: AtomicBool,
    links_out: Mutex<HashMap<[u8; 32], LinkOut>>,
    /// Routers that refused a link, until when they are left aside.
    refused: Mutex<HashMap<[u8; 32], u64>>,
    /// Which link the next gossip goes over.
    pull_next: AtomicUsize,
    /// Calls we connect for: token to the key expected and where the
    /// connections it brings go.
    pending: Mutex<HashMap<u64, Pending>>,
    /// Calls waiting for Connect or CallFailed over a link, by token.
    replies: Mutex<HashMap<u64, mpsc::Sender<calls::Reply>>>,
    /// As a router: rings waiting for the answer of a linked user.
    answers: Mutex<HashMap<u64, mpsc::Sender<RingAnswer>>>,
    /// Calls ringing or passed on, set when the caller gives up.
    rings: Mutex<HashMap<u64, Arc<AtomicBool>>>,
    /// As a router: when each caller called, for the limit.
    calls: Mutex<HashMap<[u8; 32], Vec<Instant>>>,
    incoming: Mutex<mpsc::Sender<Incoming>>,
    /// Connections being served now, links aside.
    serving: AtomicUsize,
    /// What the application announces in our record.
    flags: AtomicU8,
    /// Keeps a load of `known_nodes` and its write together.
    known: Mutex<()>,
    /// The node quits: its record says offline.
    leaving: AtomicBool,
    /// The port our gateway forwards to us, if it does.
    mapping: Mutex<Option<crate::portmap::Mapping>>,
    /// Set on goodbye: no more mappings.
    unmapped: AtomicBool,
    /// The Arc this node lives in, for threads started from `&self`.
    weak: Weak<Node>,
    /// When another copy of this identity was last seen online, 0 never.
    conflict: AtomicU64,
    /// When a router last said the colony is full, 0 when a link came
    /// after.
    shut_out: AtomicU64,
    /// The hellos of the handshakes we start, to tell a connection to
    /// ourselves from a copy of the identity.
    hellos: Hellos,
    /// Addresses that turned out to be our own, such as a seed that names
    /// this very node. They are never dialled again.
    own_addrs: Mutex<HashSet<SocketAddr>>,
}

/// Whether a copy last seen at `seen` (0 never) still counts at `t`.
fn conflict_now(seen: u64, t: u64) -> bool {
    seen > 0 && t.saturating_sub(seen) < CONFLICT_HOLD
}

fn family(ip: &IpAddr) -> usize {
    usize::from(ip.is_ipv6())
}

impl Node {
    /// Starts listening and, with `background`, the maintenance loop:
    /// gossip, probes, links and the port mapping. Without it the owner
    /// calls `tick`. `dir` keeps the caches.
    /// Sessions opened by others arrive on the receiver: drop it to refuse
    /// them all.
    pub fn start(
        cfg: Settings,
        id: Identity,
        dir: PathBuf,
        background: bool,
    ) -> Result<(Arc<Node>, mpsc::Receiver<Incoming>)> {
        if !names::valid_name(&cfg.network) {
            bail!("network '{}' must be one word of 3 to 16 a-z, 0-9 or -", cfg.network);
        }
        if !names::valid_name(&cfg.name) {
            bail!("name '{}' must be one word of 3 to 16 a-z, 0-9 or -", cfg.name);
        }
        if !names::valid_country(&cfg.country) {
            bail!("country '{}' is not an ISO code such as IT or US", cfg.country);
        }
        if cfg.ciphers.is_empty() {
            bail!("no cipher to offer");
        }
        if id.public().work() < cfg.key_bits {
            bail!("the identity has {} bits of work, the network asks {}", id.public().work(), cfg.key_bits);
        }
        std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
        // The name claim of 1.x: names belong to nobody now.
        let _ = std::fs::remove_file(dir.join("name.claim"));
        let mut ants = Ants::new(*id.public().as_bytes(), &cfg.network, cfg.key_bits);
        ants.record_gap = cfg.record_gap;
        ants.max_ants = cfg.max_ants;
        ants.load(&dir.join("ants.cache"), now());
        let mut hosts = Hosts::default();
        hosts.load(&dir.join("hosts.cache"), now());

        raise_open_files();
        let listeners = listen(cfg.port);
        let port = match listeners.first() {
            Some(l) => l.local_addr()?.port(),
            None => {
                cfg.log.write(
                    Level::Info,
                    &format!(
                        "not listening on port {}, maybe another node uses it: you can still reach others",
                        cfg.port
                    ),
                );
                cfg.port
            }
        };
        let (tx, rx) = mpsc::channel();
        let flags = cfg.flags & APP_FLAGS;
        let name = cfg.name.clone();
        let node = Arc::new_cyclic(|weak| Node {
            cfg,
            id,
            dir,
            port,
            name: Mutex::new(name),
            ants: Mutex::new(ants),
            hosts: Mutex::new(hosts),
            me: Mutex::new(MeState::default()),
            links_in: Mutex::new(HashMap::new()),
            new_links: Mutex::new(Vec::new()),
            new_link: Condvar::new(),
            reading_links: AtomicBool::new(false),
            links_out: Mutex::new(HashMap::new()),
            refused: Mutex::new(HashMap::new()),
            pull_next: AtomicUsize::new(0),
            pending: Mutex::new(HashMap::new()),
            replies: Mutex::new(HashMap::new()),
            answers: Mutex::new(HashMap::new()),
            rings: Mutex::new(HashMap::new()),
            calls: Mutex::new(HashMap::new()),
            incoming: Mutex::new(tx),
            serving: AtomicUsize::new(0),
            flags: AtomicU8::new(flags),
            known: Mutex::new(()),
            leaving: AtomicBool::new(false),
            mapping: Mutex::new(None),
            unmapped: AtomicBool::new(false),
            weak: weak.clone(),
            conflict: AtomicU64::new(0),
            shut_out: AtomicU64::new(0),
            hellos: Hellos::default(),
            own_addrs: Mutex::new(HashSet::new()),
        });
        for l in listeners {
            let n = Arc::clone(&node);
            thread::spawn(move || n.accept_loop(l));
        }
        if background && node.cfg.mode == Mode::Auto && node.cfg.upnp && !node.cfg.local_only {
            let n = Arc::clone(&node);
            thread::spawn(move || n.keep_port_mapped());
        }
        if background {
            let n = Arc::clone(&node);
            thread::spawn(move || {
                loop {
                    n.tick();
                    thread::sleep(TICK);
                }
            });
        }
        Ok((node, rx))
    }

    /// Reports something whoever runs the node wants to know.
    pub fn log(&self, msg: &str) {
        self.cfg.log.write(Level::Info, msg);
    }

    /// Reports noise that only helps finding a problem.
    pub(crate) fn debug(&self, msg: &str) {
        self.cfg.log.write(Level::Debug, msg);
    }

    /// Whether this node may talk to `ip`.
    pub(crate) fn allowed(&self, ip: &IpAddr) -> bool {
        !self.cfg.local_only || is_local(ip)
    }

    /// How others reach this node right now.
    pub fn reach(&self) -> Reach {
        let me = self.me.lock().unwrap();
        if me.endpoints.iter().any(|e| matches!(e, Endpoint::Direct(_))) {
            Reach::Direct
        } else if me.endpoints.iter().any(|e| matches!(e, Endpoint::Via(_))) {
            Reach::ThroughRouters
        } else {
            Reach::NotYet
        }
    }

    /// The port this node listens on.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// The name, without the digits.
    pub fn name(&self) -> String {
        self.name.lock().unwrap().clone()
    }

    /// How others see this node: `name@digits`.
    pub fn handle(&self) -> String {
        names::handle(&self.name(), &self.me_key())
    }

    /// Changes the name while the node runs. The new record goes out at
    /// once, or after `record_gap` when the last one is more recent.
    pub fn set_name(&self, name: &str) -> Result<()> {
        if !names::valid_name(name) {
            bail!("name '{name}' must be one word of 3 to 16 a-z, 0-9 or -");
        }
        *self.name.lock().unwrap() = name.to_string();
        self.announce_over_links();
        Ok(())
    }

    pub fn country(&self) -> &str {
        &self.cfg.country
    }

    pub fn fingerprint(&self) -> String {
        self.id.fingerprint()
    }

    /// The key that names this node.
    pub fn key(&self) -> [u8; 32] {
        self.me_key()
    }

    fn me_key(&self) -> [u8; 32] {
        *self.id.public().as_bytes()
    }

    /// How to show a peer: `name@digits`, with more digits when another
    /// node of that name starts with the same ones.
    pub fn display(&self, peer: &Peer) -> String {
        self.ants.lock().unwrap().handle(&peer.name, peer.key.as_bytes(), now())
    }

    /// Whether we talked with the key of `peer` before (TOFU). `Changed`
    /// when it only looks like a node we know: the same name and digits,
    /// another key. New when `known_nodes` is unreadable.
    pub fn seen(&self, peer: &Peer) -> Seen {
        Known::load(&self.dir.join("known_nodes")).map_or(Seen::New, |k| k.check(&peer.name, &peer.key))
    }

    /// After a call was accepted, remember a caller seen for the first
    /// time. A look-alike is never remembered here.
    pub fn remember_caller(&self, peer: &Peer) {
        let _ = self.remember_key(&peer.name, &peer.key);
    }

    /// Remembers the key of a peer, under the name it has now, unless it
    /// only looks like a node we know. What `known_nodes` said before, read
    /// again under the lock: two sessions that end at once must not lose
    /// each other's line.
    fn remember_key(&self, name: &str, key: &crate::identity::PublicId) -> Result<Seen> {
        let _one = self.known.lock().unwrap();
        let mut known = Known::load(&self.dir.join("known_nodes"))?;
        let seen = known.check(name, key);
        if seen != Seen::Changed {
            known.remember(name, key)?;
        }
        Ok(seen)
    }

    /// The keys we talked with before.
    fn known_keys(&self) -> Known {
        Known::load(&self.dir.join("known_nodes"))
            .unwrap_or_else(|_| Known::load(std::path::Path::new("")).expect("an empty list"))
    }

    /// Country a node announced, or empty when unknown.
    pub fn country_of(&self, key: &[u8; 32]) -> String {
        self.ants.lock().unwrap().get(key).map(|e| e.rec.country.clone()).unwrap_or_default()
    }

    /// Known nodes, without addresses: online ones first, then by name.
    pub fn colony(&self) -> Vec<Ant> {
        let t = now();
        let here: std::collections::HashSet<[u8; 16]> =
            self.links_in.lock().unwrap().keys().map(crate::identity::id_of).collect();
        shown(&self.ants.lock().unwrap(), t, &here)
    }

    /// What the application announces in our record, such as what it
    /// offers. Others see it in `Ant::flags` from the next round. Bit 4
    /// belongs to the protocol and is left out.
    pub fn set_flags(&self, flags: u8) {
        self.flags.store(flags & APP_FLAGS, Ordering::Relaxed);
    }

    pub fn flags(&self) -> u8 {
        self.flags.load(Ordering::Relaxed)
    }

    /// The nodes holding a seat in the colony, as far as this node knows,
    /// and how many seats there are.
    pub fn colony_size(&self) -> (usize, usize) {
        (self.ants.lock().unwrap().active_count(now()), self.cfg.max_ants)
    }

    /// True when a router refused us because the colony is full and no
    /// link came since. The node keeps trying.
    pub fn shut_out(&self) -> bool {
        let at = self.shut_out.load(Ordering::Relaxed);
        at > 0 && now().saturating_sub(at) < REFUSED_HOLD
    }

    /// Why a router refuses a link of `key` from `addr`, if it does. The
    /// limit counts one IPv4 address, or one IPv6 /64: a home gets a whole
    /// /64 and could take a new address for each link.
    pub(super) fn refuse_link(&self, key: &[u8; 32], addr: &SocketAddr) -> Option<&'static str> {
        let links = self.links_in.lock().unwrap();
        if links.contains_key(key) {
            return None;
        }
        if links.len() >= MAX_LINKS_IN {
            return Some(TOO_MANY_LINKS);
        }
        let ip = addr.ip();
        let here = place(ip);
        if !ip.is_loopback()
            && links.values().filter(|l| place(l.addr.ip()) == here).count() >= self.cfg.links_per_ip
        {
            return Some(TOO_MANY_FROM_HERE);
        }
        let ants = self.ants.lock().unwrap();
        if ants.get(key).is_none() && ants.full(now()) {
            return Some(COLONY_FULL);
        }
        None
    }

    /// Nodes behind NAT holding a link to us right now. A link silent for
    /// `LINK_TIMEOUT` is dropped, so these are alive.
    pub fn linked(&self) -> usize {
        self.links_in.lock().unwrap().len()
    }

    /// True when another copy of this identity was seen online in the last
    /// `CONFLICT_HOLD` seconds.
    pub fn identity_conflict(&self) -> bool {
        conflict_now(self.conflict.load(Ordering::Relaxed), now())
    }

    pub(super) fn note_conflict(&self, why: &str) {
        let t = now();
        if !conflict_now(self.conflict.swap(t, Ordering::Relaxed), t) {
            self.log(&format!("WARNING: the same identity is online elsewhere ({why}). Stop one copy."));
        }
    }

    /// True when others can reach us and we serve as a router.
    pub fn is_router(&self) -> bool {
        self.me.lock().unwrap().reach.iter().any(|r| r.ok == Some(true))
    }

    /// True once every address family we have was probed.
    pub fn probed(&self) -> bool {
        let me = self.me.lock().unwrap();
        me.reach.iter().any(|r| r.observed.is_some())
            && me.reach.iter().all(|r| r.observed.is_none() || r.ok.is_some())
    }

    /// One line describing how others reach us, without addresses, and who
    /// is connected now. Known ants are records seen in the last hours,
    /// not connections.
    pub fn status(&self) -> String {
        let me = self.me.lock().unwrap();
        let direct = me.endpoints.iter().filter(|e| matches!(e, Endpoint::Direct(_))).count();
        let via: Vec<String> = me
            .endpoints
            .iter()
            .filter_map(|e| match e {
                Endpoint::Via(k) => {
                    let ants = self.ants.lock().unwrap();
                    ants.get(k).map(|e| ants.handle(&e.rec.name, k, now()))
                }
                Endpoint::Direct(_) => None,
            })
            .collect();
        let n = self.ants.lock().unwrap().list(now()).len();
        let reach = if direct > 0 {
            "a router, reachable directly".to_string()
        } else if !via.is_empty() {
            format!("behind NAT, reachable through {}", via.join(", "))
        } else {
            "not reachable yet".to_string()
        };
        let linked = self.linked();
        let ants = if n == 1 { "ant" } else { "ants" };
        let state = format!("{reach}, {linked} linked now, {n} {ants} known");
        if self.identity_conflict() { format!("SAME IDENTITY ONLINE ELSEWHERE · {state}") } else { state }
    }

    // ------------------------------------------------------------ handshakes

    fn me<'a>(&'a self, name: &'a str) -> Me<'a> {
        Me {
            net: &self.cfg.network,
            id: &self.id,
            name,
            ciphers: &self.cfg.ciphers,
            key_bits: self.cfg.key_bits,
        }
    }

    fn hs_out(&self, s: TcpStream, expect: Option<[u8; 32]>) -> Result<Conn> {
        s.set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
        s.set_nodelay(true)?;
        let addr = s.peer_addr().ok();
        let hellos = Some(&self.hellos);
        let name = self.name();
        let done = handshake::initiate_with(s.try_clone()?, s.try_clone()?, &self.me(&name), hellos, |p| {
            if p.key.as_bytes() == &self.me_key() {
                self.note_conflict("this node's key answered at another address");
            }
            match expect {
                Some(k) if p.key.as_bytes() != &k => bail!("a different node answered"),
                _ => Ok(()),
            }
        });
        if let (Err(e), Some(a)) = (&done, addr)
            && e.is::<DialledItself>()
        {
            self.own_addrs.lock().unwrap().insert(a);
            self.reached_itself(a);
        }
        let conn = done?;
        s.set_read_timeout(None)?;
        Ok(conn)
    }

    fn hs_in(&self, s: TcpStream) -> Result<Conn> {
        s.set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
        s.set_nodelay(true)?;
        let name = self.name();
        let conn =
            handshake::respond_with(s.try_clone()?, s.try_clone()?, &self.me(&name), Some(&self.hellos))?;
        s.set_read_timeout(None)?;
        Ok(conn)
    }

    /// Connects to `addr` and expects the node `key`.
    fn reach_addr(&self, addr: SocketAddr, key: Option<[u8; 32]>) -> Result<Conn> {
        if !self.allowed(&addr.ip()) {
            bail!("{addr} is not a local address and this node talks only to local ones");
        }
        if self.own_addrs.lock().unwrap().contains(&addr) {
            // Still our own address: keeps the probe it stands for fresh.
            self.reached_itself(addr);
            return Err(DialledItself.into());
        }
        self.hs_out(dial(addr, None, DIAL_TIMEOUT)?, key)
    }

    // ------------------------------------------------------------ incoming

    fn accept_loop(self: Arc<Self>, l: TcpListener) {
        for s in l.incoming() {
            let Ok(s) = s else { continue };
            if !s.peer_addr().is_ok_and(|a| self.allowed(&a.ip())) {
                continue;
            }
            // Full: the connection closes at once. Without a limit a flood
            // of connections would start a thread and a handshake each.
            if self.serving.fetch_add(1, Ordering::Relaxed) >= MAX_INCOMING {
                self.serving.fetch_sub(1, Ordering::Relaxed);
                continue;
            }
            let n = Arc::clone(&self);
            thread::spawn(move || {
                let _served = Served(&n.serving);
                let addr = s.peer_addr().ok();
                let local = s.local_addr().ok();
                match n.hs_in(s) {
                    Ok(conn) => {
                        if conn.peer.key.as_bytes() == &n.me_key() {
                            n.note_conflict("a connection arrived with this node's key");
                        }
                        if let Some(l) = local {
                            n.saw_local(l.ip());
                        }
                        if let Err(e) = Arc::clone(&n).dispatch(conn, addr) {
                            n.debug(&format!("session ended: {e:#}"));
                        }
                    }
                    Err(e) => n.debug(&format!("handshake failed: {e:#}")),
                }
            });
        }
    }

    /// Reads the Open message of a connection the other side started.
    fn dispatch(self: Arc<Self>, mut conn: Conn, addr: Option<SocketAddr>) -> Result<()> {
        conn.rx.get_ref().set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
        let Frame::Open { kind, token, .. } = conn.rx.recv()? else { bail!("expected Open") };
        conn.rx.get_ref().set_read_timeout(None)?;
        match kind {
            SessionKind::Gossip => self.serve_gossip(conn, addr),
            SessionKind::Link => self.serve_link(conn, addr),
            SessionKind::Call => self.serve_call(conn, addr),
            SessionKind::App(service) => {
                if token != 0 {
                    // A direct connection for a call that was accepted.
                    let waiting = self.pending.lock().unwrap().get(&token).cloned();
                    match waiting {
                        Some((key, w)) if conn.peer.key.as_bytes() == &key => {
                            let _ = w.send(conn);
                        }
                        _ => conn.tx.send(&Msg::Close("unknown call".into()))?,
                    }
                } else {
                    let s = Session::new(conn, service);
                    if let Err(e) = self.incoming.lock().unwrap().send(Incoming::Session(s)) {
                        // The application takes no sessions.
                        if let Incoming::Session(s) = e.0 {
                            let _ = s.tx.send(&Msg::Close(NOT_AVAILABLE.into()));
                        }
                    }
                }
                Ok(())
            }
        }
    }

    pub(crate) fn self_arc(&self) -> Arc<Node> {
        self.weak.upgrade().expect("node is alive")
    }
}

// ---------------------------------------------------------------- helpers

/// Counts a connection being served until it is dropped.
struct Served<'a>(&'a AtomicUsize);

impl Drop for Served<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Adds the configured port when `addr` has none. `[::1]` style IPv6 works.
pub(crate) fn with_port(addr: &str, port: u16) -> String {
    if addr.parse::<std::net::Ipv6Addr>().is_ok() {
        return format!("[{addr}]:{port}");
    }
    let has_port = if addr.starts_with('[') { addr.contains("]:") } else { addr.matches(':').count() == 1 };
    if has_port { addr.to_string() } else { format!("{addr}:{port}") }
}

/// Removes from text coming from the network what could hide or reorder
/// what is shown: control characters, the marks that change the writing
/// direction and the invisible ones.
pub fn clean(s: &str) -> String {
    s.chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}')
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adds_port_only_when_missing() {
        assert_eq!(with_port("host", 11), "host:11");
        assert_eq!(with_port("host:2011", 11), "host:2011");
        assert_eq!(with_port("1.2.3.4", 11), "1.2.3.4:11");
        assert_eq!(with_port("[::1]", 11), "[::1]:11");
        assert_eq!(with_port("[::1]:5", 11), "[::1]:5");
        assert_eq!(with_port("::1", 11), "[::1]:11");
    }

    #[test]
    fn ants_show_the_flags_of_the_application_only() {
        let (_, bytes) = crate::record::tests::make(1, "flare", vec![], 10_000);
        let mut rec = Record::decode(&bytes, crate::testing::NET, crate::testing::BITS).unwrap();
        rec.flags = 0xff;
        let a = Ant::of(&rec, "flare@00000".into(), false);
        assert_eq!(a.flags, !FLAG_OFFLINE);
        assert_eq!(a.fingerprint, fingerprint(&rec.key));
    }

    #[test]
    fn clean_strips_escapes() {
        assert_eq!(clean("hi\x1b]0;pwned\x07\n"), "hi]0;pwned");
        assert_eq!(clean("evil\u{202e}txt.exe\u{200b}"), "eviltxt.exe");
        assert_eq!(clean("caffè 🐜"), "caffè 🐜");
    }
}

/// What `links_per_ip` counts: the IPv4 address, or the /64 of an IPv6 one.
fn place(ip: std::net::IpAddr) -> std::net::IpAddr {
    use std::net::{IpAddr, Ipv6Addr};
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(Ipv6Addr::from(u128::from(v6) & !((1u128 << 64) - 1))),
        },
        v4 => v4,
    }
}

#[cfg(test)]
mod place_tests {
    use super::place;

    #[test]
    fn ipv6_counts_by_64() {
        let p = |s: &str| place(s.parse().unwrap());
        assert_eq!(p("2001:db8:1:2:aaaa::1"), p("2001:db8:1:2:bbbb::9"));
        assert_ne!(p("2001:db8:1:2::1"), p("2001:db8:1:3::1"));
        assert_eq!(p("::ffff:192.0.2.7"), p("192.0.2.7"));
        assert_ne!(p("192.0.2.7"), p("192.0.2.8"));
    }
}
