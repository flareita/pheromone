//! Hybrid X25519 + ML-KEM-768 handshake and key schedule (SPEC.md 3).

use crate::cipher::{self, Cipher, Kind};
use crate::identity::{Identity, PublicId, SIG_LEN};
use crate::wire::{Buf, MAX_HANDSHAKE, Rd, Receiver, Sender, read_plain, write_plain};
use anyhow::{Result, anyhow, bail};
use hkdf::Hkdf;
use ml_kem::kem::{Decapsulate, Encapsulate, Kem, TryKeyInit};
use ml_kem::{KeyExport, MlKem768};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use x25519_dalek::{PublicKey, StaticSecret};

const MAGIC: &[u8; 4] = b"AWIR";
/// 1 was the drafts before 1.0, which cannot talk to this one.
const VERSION: u8 = 2;
const EK_LEN: usize = 1184;
const CT_LEN: usize = 1088;

/// Who we are during a handshake. `net` is the network: two nodes of
/// different networks fail the handshake (see `label`).
pub struct Me<'a> {
    pub net: &'a str,
    pub id: &'a Identity,
    pub name: &'a str,
    pub ciphers: &'a [Kind],
}

/// The label that keeps networks apart: every key and signature of a
/// network depends on its name. For the network `antwire` the labels are
/// those of antwire 1.0, which keeps it compatible.
pub fn label(net: &str, what: &str) -> Vec<u8> {
    format!("{net} v1 {what}").into_bytes()
}

/// The authenticated node at the other end.
#[derive(Clone, Debug)]
pub struct Peer {
    pub key: PublicId,
    pub name: String,
}

pub struct Established<R: Read, W: Write> {
    pub tx: Sender<W>,
    pub rx: Receiver<R>,
    pub peer: Peer,
    pub cipher: Kind,
}

/// Runs the initiator side. `check` sees the responder's identity before
/// ours is sent and can refuse it (TOFU, expected key).
pub fn initiate<R: Read, W: Write>(
    mut r: R,
    mut w: W,
    me: &Me,
    check: impl FnOnce(&Peer) -> Result<()>,
) -> Result<Established<R, W>> {
    let x_secret = StaticSecret::from(rand::random::<[u8; 32]>());
    let (dk, ek) = MlKem768::generate_keypair_from_rng(&mut rand::rng());
    let ciphers: Vec<&str> = me.ciphers.iter().map(|k| k.name()).collect();

    let mut hello = Buf::default();
    hello
        .raw(MAGIC)
        .u8(VERSION)
        .raw(PublicKey::from(&x_secret).as_bytes())
        .raw(&ek.to_bytes())
        .raw(&rand::random::<[u8; 32]>())
        .str(&ciphers.join(","));
    write_plain(&mut w, &hello.0)?;

    let reply = read_plain(&mut r, MAX_HANDSHAKE)?;
    let mut rd = Rd(&reply);
    header(&mut rd)?;
    let x_peer = PublicKey::from(rd.array::<32>()?);
    let ct = rd.take(CT_LEN)?;
    rd.take(32)?; // nonce
    let chosen = rd.str()?;
    let kind = Kind::from_name(&chosen)
        .filter(|k| me.ciphers.contains(k))
        .ok_or_else(|| anyhow!("peer chose a cipher we did not offer: {chosen}"))?;

    let ss_x = x_secret.diffie_hellman(&x_peer);
    if !ss_x.was_contributory() {
        bail!("invalid X25519 key from peer");
    }
    let ss_k = dk.decapsulate_slice(ct).map_err(|_| anyhow!("invalid ML-KEM ciphertext"))?;

    let t = transcript(&hello.0, &reply);
    let (k_i, k_r) = schedule(me.net, &t, ss_x.as_bytes(), &ss_k);
    let mut tx = Sender::new(w, Cipher::new(kind, &k_i));
    let mut rx = Receiver::new(r, Cipher::new(kind, &k_r));

    let peer = verify_auth(me.net, &rx.recv_raw().map_err(|_| other_network())?, b'r', &t)?;
    check(&peer)?;
    tx.send_raw(&auth(me, b'i', &t))?;
    Ok(Established { tx, rx, peer, cipher: kind })
}

/// Runs the responder side.
pub fn respond<R: Read, W: Write>(mut r: R, mut w: W, me: &Me) -> Result<Established<R, W>> {
    let hello = read_plain(&mut r, MAX_HANDSHAKE)?;
    let mut rd = Rd(&hello);
    header(&mut rd)?;
    let x_peer = PublicKey::from(rd.array::<32>()?);
    let ek = ml_kem::ml_kem_768::EncapsulationKey::new_from_slice(rd.take(EK_LEN)?)
        .map_err(|_| anyhow!("invalid ML-KEM key"))?;
    rd.take(32)?; // nonce
    // Unknown names are skipped so newer nodes can offer more ciphers.
    let offered: Vec<Kind> = rd.str()?.split(',').filter_map(Kind::from_name).collect();
    let Some(kind) = cipher::negotiate(&offered, me.ciphers) else {
        bail!("no common cipher");
    };

    let x_secret = StaticSecret::from(rand::random::<[u8; 32]>());
    let ss_x = x_secret.diffie_hellman(&x_peer);
    if !ss_x.was_contributory() {
        bail!("invalid X25519 key from peer");
    }
    let (ct, ss_k) = ek.encapsulate_with_rng(&mut rand::rng());

    let mut reply = Buf::default();
    reply
        .raw(MAGIC)
        .u8(VERSION)
        .raw(PublicKey::from(&x_secret).as_bytes())
        .raw(&ct)
        .raw(&rand::random::<[u8; 32]>())
        .str(kind.name());
    write_plain(&mut w, &reply.0)?;

    let t = transcript(&hello, &reply.0);
    let (k_i, k_r) = schedule(me.net, &t, ss_x.as_bytes(), &ss_k);
    let mut tx = Sender::new(w, Cipher::new(kind, &k_r));
    let mut rx = Receiver::new(r, Cipher::new(kind, &k_i));

    tx.send_raw(&auth(me, b'r', &t))?;
    let peer = verify_auth(me.net, &rx.recv_raw().map_err(|_| other_network())?, b'i', &t)?;
    Ok(Established { tx, rx, peer, cipher: kind })
}

/// The keys of another network differ: its first frame does not open.
fn other_network() -> anyhow::Error {
    anyhow!("the peer belongs to another network, or the connection was changed on the way")
}

fn header(rd: &mut Rd) -> Result<()> {
    if rd.take(4)? != MAGIC {
        bail!("not a pheromone node");
    }
    let v = rd.u8()?;
    if v != VERSION {
        bail!("unsupported protocol version {v}");
    }
    Ok(())
}

fn transcript(hello: &[u8], reply: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(hello);
    h.update(reply);
    h.finalize().into()
}

/// Both shared secrets feed the key: breaking one of them is not enough.
fn schedule(net: &str, t: &[u8; 32], ss_x: &[u8], ss_k: &[u8]) -> ([u8; 32], [u8; 32]) {
    let mut ikm = Vec::with_capacity(64);
    ikm.extend_from_slice(ss_x);
    ikm.extend_from_slice(ss_k);
    let hk = Hkdf::<Sha256>::new(Some(t), &ikm);
    let (mut k_i, mut k_r) = ([0u8; 32], [0u8; 32]);
    hk.expand(&label(net, "i2r"), &mut k_i).expect("32 bytes");
    hk.expand(&label(net, "r2i"), &mut k_r).expect("32 bytes");
    (k_i, k_r)
}

fn signed_data(net: &str, role: u8, t: &[u8; 32]) -> Vec<u8> {
    let mut d = label(net, "auth ");
    d.push(role);
    d.extend_from_slice(t);
    d
}

fn auth(me: &Me, role: u8, t: &[u8; 32]) -> Vec<u8> {
    let sig = me.id.sign(&signed_data(me.net, role, t));
    let mut b = Buf::default();
    me.id.public().write(&mut b);
    b.str(me.name).raw(&sig);
    b.0
}

fn verify_auth(net: &str, bytes: &[u8], role: u8, t: &[u8; 32]) -> Result<Peer> {
    let mut rd = Rd(bytes);
    let key = PublicId::read(&mut rd).map_err(|_| anyhow!("invalid identity key"))?;
    let name = rd.str()?;
    // Every node starts with a valid name. Any other text could pass for
    // someone else's name on a screen, or break a known_nodes line.
    if !crate::names::valid_name(&name) {
        bail!("peer name is not a valid name");
    }
    let sig = rd.take(SIG_LEN)?;
    // Another network signs with other labels too.
    key.verify(&signed_data(net, role, t), sig).map_err(|_| anyhow!("peer failed to prove its identity"))?;
    Ok(Peer { key, name })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::ident;
    use crate::wire::Msg;
    use std::net::{TcpListener, TcpStream};
    use std::thread;

    type TcpConn = Established<TcpStream, TcpStream>;

    /// Runs both sides over a real TCP connection on localhost.
    fn pair(
        ci: Vec<Kind>,
        cr: Vec<Kind>,
        check: impl FnOnce(&Peer) -> Result<()> + Send + 'static,
    ) -> (Result<TcpConn>, Result<TcpConn>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (s, _) = l.accept().unwrap();
            let id = ident(2);
            let me = Me { net: "test", id: &id, name: "bob", ciphers: &cr };
            respond(s.try_clone().unwrap(), s, &me)
        });
        let s = TcpStream::connect(addr).unwrap();
        let id = ident(1);
        let me = Me { net: "test", id: &id, name: "alice", ciphers: &ci };
        let a = initiate(s.try_clone().unwrap(), s, &me, check);
        (a, server.join().unwrap())
    }

    #[test]
    fn handshake_and_chat() {
        let (a, b) = pair(Kind::ALL.to_vec(), vec![Kind::SerpentGcm, Kind::Aes256Gcm], |_| Ok(()));
        let (mut a, mut b) = (a.unwrap(), b.unwrap());
        assert_eq!(a.cipher, Kind::Aes256Gcm, "initiator preference wins");
        assert_eq!(a.peer.name, "bob");
        assert_eq!(b.peer.name, "alice");
        assert_eq!(&a.peer.key, ident(2).public());
        assert_eq!(&b.peer.key, ident(1).public());
        let hello = Msg::App { kind: 0x10, data: b"hello".to_vec() };
        a.tx.send(&hello).unwrap();
        assert_eq!(b.rx.recv().unwrap(), hello.into());
        b.tx.send(&Msg::Close("ehi".into())).unwrap();
        assert_eq!(a.rx.recv().unwrap(), Msg::Close("ehi".into()).into());
    }

    /// The labels of the network `antwire` are the strings antwire 1.0
    /// used, so 1.0 nodes and pheromone nodes of that network talk.
    #[test]
    fn antwire_keeps_the_labels_of_1_0() {
        assert_eq!(label("antwire", "i2r"), b"antwire v1 i2r");
        assert_eq!(label("antwire", "r2i"), b"antwire v1 r2i");
        assert_eq!(signed_data("antwire", b'r', &[7; 32])[..17], *b"antwire v1 auth r");
    }

    /// Runs a handshake between two networks, or with a peer that claims
    /// `name`.
    fn between(net_i: &'static str, net_r: &'static str, name_r: &'static str) -> (bool, bool) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (s, _) = l.accept().unwrap();
            let id = ident(2);
            let me = Me { net: net_r, id: &id, name: name_r, ciphers: &Kind::ALL };
            respond(s.try_clone().unwrap(), s, &me).is_ok()
        });
        let s = TcpStream::connect(addr).unwrap();
        let id = ident(1);
        let me = Me { net: net_i, id: &id, name: "alice", ciphers: &Kind::ALL };
        let a = initiate(s.try_clone().unwrap(), s, &me, |_| Ok(())).is_ok();
        (a, server.join().unwrap())
    }

    #[test]
    fn networks_do_not_mix() {
        assert_eq!(between("antwire", "antwire", "bob"), (true, true));
        assert_eq!(between("antwire", "other", "bob"), (false, false));
    }

    #[test]
    fn peers_must_use_a_valid_name() {
        for bad in ["flare bad", "Flare", "fl\u{430}re", "x"] {
            assert!(!between("test", "test", bad).0, "{bad}");
        }
    }

    #[test]
    fn every_cipher_works() {
        for k in Kind::ALL {
            let (a, b) = pair(vec![k], Kind::ALL.to_vec(), |_| Ok(()));
            let (mut a, mut b) = (a.unwrap(), b.unwrap());
            assert_eq!(b.cipher, k);
            a.tx.send(&Msg::Ping).unwrap();
            assert_eq!(b.rx.recv().unwrap(), Msg::Ping.into());
        }
    }

    #[test]
    fn no_common_cipher() {
        let (a, b) = pair(vec![Kind::TwofishGcm], vec![Kind::SerpentGcm], |_| Ok(()));
        assert!(a.is_err());
        let Err(e) = b else { panic!("responder accepted") };
        assert!(e.to_string().contains("no common cipher"));
    }

    #[test]
    fn initiator_can_refuse_before_revealing() {
        let (a, b) = pair(Kind::ALL.to_vec(), Kind::ALL.to_vec(), |p| {
            if p.name == "bob" { bail!("not trusted") } else { Ok(()) }
        });
        assert!(a.is_err());
        // The responder never learns who called.
        assert!(b.is_err());
    }

    #[test]
    fn downgrade_by_man_in_the_middle_fails() {
        // A proxy rewrites the initiator's cipher list to force Serpent. The
        // transcripts no longer match so the handshake fails on both sides.
        let server_l = TcpListener::bind("127.0.0.1:0").unwrap();
        let server_addr = server_l.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (s, _) = server_l.accept().unwrap();
            let id = ident(2);
            let me = Me { net: "test", id: &id, name: "bob", ciphers: &Kind::ALL };
            respond(s.try_clone().unwrap(), s, &me).map(|e| e.cipher)
        });
        let proxy_l = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_addr = proxy_l.local_addr().unwrap();
        thread::spawn(move || {
            let (mut c, _) = proxy_l.accept().unwrap();
            let mut s = TcpStream::connect(server_addr).unwrap();
            let mut hello = read_plain(&mut c, MAX_HANDSHAKE).unwrap();
            let list = b"aes256-gcm,twofish-gcm,serpent-gcm";
            let forged = b"serpent-gcm,twofish-gcm,aes256-gcm";
            let at = hello.len() - list.len();
            assert_eq!(&hello[at..], list);
            hello[at..].copy_from_slice(forged);
            write_plain(&mut s, &hello).unwrap();
            let (mut c2, mut s2) = (c.try_clone().unwrap(), s.try_clone().unwrap());
            // Close both sides when either one ends, like a real relay.
            thread::spawn(move || {
                let _ = std::io::copy(&mut s2, &mut c2);
                let _ = c2.shutdown(std::net::Shutdown::Both);
            });
            let _ = std::io::copy(&mut c, &mut s);
            let _ = s.shutdown(std::net::Shutdown::Both);
        });
        let s = TcpStream::connect(proxy_addr).unwrap();
        let id = ident(1);
        let me = Me { net: "test", id: &id, name: "alice", ciphers: &Kind::ALL };
        assert!(initiate(s.try_clone().unwrap(), s, &me, |_| Ok(())).is_err());
        assert!(server.join().unwrap().is_err());
    }
}
