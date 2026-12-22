//! pheromone: post-quantum sessions between nodes that find each other by
//! gossip, also behind NAT.
//!
//! A [`Node`] joins its network through a few seeds, keeps itself
//! reachable behind NAT through routers and opens encrypted [`Session`]s
//! with other nodes by name or fingerprint. Nobody connects before the
//! other side said yes, and the routers never carry the data of a session.
//! Everything between the handshake and the routers stays inside:
//! applications see names, keys, their [`Service`]s and their messages,
//! never a socket or a control frame.
//!
//! ```no_run
//! use pheromone::{Identity, Incoming, Msg, Node, Service, Settings};
//! # fn main() -> anyhow::Result<()> {
//! const ECHO: Service = Service::new(1);
//! let dir = std::path::PathBuf::from("/tmp/ant");
//! let id = Identity::load_or_create(&dir.join("identity.key"), pheromone::DEFAULT_KEY_BITS)?;
//! let mut settings = Settings::new("echo-net", "ant-1234");
//! settings.seeds = vec!["seed.example.org:11011".into()];
//! let (node, incoming) = Node::start(settings, id, dir, true)?;
//!
//! // Call someone...
//! let mut s = node.open("flare", ECHO, |_| false)?;
//! s.tx.send(&Msg::App { kind: 0x10, data: b"hello".to_vec() })?;
//! println!("{:?}", s.rx.recv()?);
//!
//! // ...or answer who calls.
//! for call in incoming {
//!     if let Incoming::Ring(ring) = call {
//!         let mut s = ring.accept()?;
//!         while let Ok(m) = s.rx.recv() {
//!             if let Msg::App { .. } = m {
//!                 s.tx.send(&m)?;
//!             }
//!         }
//!     }
//! }
//! # Ok(()) }
//! ```

mod ants;
mod cipher;
mod handshake;
mod hosts;
mod identity;
mod known;
mod log;
mod names;
mod node;
mod portmap;
mod record;
mod session;
mod wire;

#[cfg(any(test, feature = "test-util"))]
pub mod testing;

pub use ants::{COLONY_FULL, MAX_ANTS};
pub use cipher::{Kind as Cipher, parse_list as parse_ciphers};
pub use handshake::Peer;
pub use identity::{DEFAULT_KEY_BITS, Identity, PublicId, fingerprint, parse_fingerprint};
pub use known::Seen;
pub use log::{Level, Log};
pub use names::{DIGITS, Target, handle, handle_with, parse_target, valid_country, valid_name};
pub use node::{
    Ambiguous, Ant, DEFAULT_PORT, GOODBYE_WAIT, Incoming, LINKS_PER_IP, Mode, NO_DIRECT, NOT_AVAILABLE, Node,
    RING_TIMEOUT, Reach, Ring, Settings, cached_colony, clean,
};
pub use session::{Rx, Session, Tx};
pub use wire::{MAX_DATA, Msg, Service, is_app_type};
