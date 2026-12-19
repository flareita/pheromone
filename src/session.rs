//! A session as the application sees it: the authenticated peer and two
//! halves that carry application messages only. Sockets, locks and the
//! control frames of the protocol stay inside.

use crate::cipher::Kind as Cipher;
use crate::handshake::{Established, Peer};
use crate::wire::{Frame, Msg, Receiver, Sender, Service, is_app_type};
use anyhow::{Result, bail};
use std::net::{Shutdown, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// An open session with another node.
pub struct Session {
    /// Who is at the other end, proven by the handshake. Its name is a
    /// valid name, see `valid_name`.
    pub peer: Peer,
    pub service: Service,
    /// The cipher both sides agreed on.
    pub cipher: Cipher,
    pub tx: Tx,
    pub rx: Rx,
}

impl Session {
    pub(crate) fn new(conn: Established<TcpStream, TcpStream>, service: Service) -> Session {
        let Established { tx, rx, peer, cipher } = conn;
        Session { peer, service, cipher, tx: Tx(Arc::new(Mutex::new(tx))), rx: Rx(rx) }
    }
}

/// The sending half. Clones share the connection, so a pinger, a file
/// transfer and the person typing can all send at once.
#[derive(Clone)]
pub struct Tx(Arc<Mutex<Sender<TcpStream>>>);

impl Tx {
    /// Sends a message. An application message must use a type of its
    /// own, see `is_app_type`, and at most `MAX_DATA` bytes.
    pub fn send(&self, m: &Msg) -> Result<()> {
        if let Msg::App { kind, .. } = m
            && !is_app_type(*kind)
        {
            bail!("the type {kind:#04x} belongs to the protocol");
        }
        self.0.lock().unwrap().send(m)
    }

    /// Closes the connection in both directions. A reader blocked on the
    /// other half wakes up with an error.
    pub fn shutdown(&self) {
        let _ = self.0.lock().unwrap().get_ref().shutdown(Shutdown::Both);
    }

    /// Whether two halves belong to the same session.
    pub fn same(&self, other: &Tx) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    /// Local and remote socket address, for tests that check where a
    /// session really goes.
    #[cfg(test)]
    pub(crate) fn addrs(&self) -> (std::net::SocketAddr, std::net::SocketAddr) {
        let s = self.0.lock().unwrap();
        (s.get_ref().local_addr().unwrap(), s.get_ref().peer_addr().unwrap())
    }
}

/// The receiving half.
pub struct Rx(Receiver<TcpStream>);

impl Rx {
    /// The next message. Control frames, which the other side has no
    /// reason to send here, are skipped, and so are types this version
    /// does not know.
    pub fn recv(&mut self) -> Result<Msg> {
        loop {
            if let Frame::Msg(m) = self.0.recv()? {
                return Ok(m);
            }
        }
    }

    /// How long `recv` waits before it fails. `None` waits for ever.
    pub fn set_timeout(&self, t: Option<Duration>) -> Result<()> {
        Ok(self.0.get_ref().set_read_timeout(t)?)
    }

    /// Nothing waits to be read and the other side did not close. Only
    /// peeks: a frame is never half read. A caller whose chat still rings
    /// sends nothing, so anything else means it gave up.
    pub fn quiet(&self) -> bool {
        crate::node::quiet_and_open(self.0.get_ref())
    }
}

#[cfg(test)]
mod tests {
    use crate::Msg;
    use crate::testing::pair;

    fn app(data: &[u8]) -> Msg {
        Msg::App { kind: 0x10, data: data.to_vec() }
    }
    use std::time::Duration;

    #[test]
    fn halves_carry_messages_both_ways() {
        let (a, mut b) = pair();
        let tx2 = a.tx.clone();
        assert!(tx2.same(&a.tx) && !tx2.same(&b.tx));
        a.tx.send(&app(b"one")).unwrap();
        tx2.send(&app(b"two")).unwrap();
        assert_eq!(b.rx.recv().unwrap(), app(b"one"));
        assert_eq!(b.rx.recv().unwrap(), app(b"two"));
        assert_eq!(a.peer.name, "bob");
        assert_eq!(b.peer.name, "alice");
    }

    #[test]
    fn quiet_sees_data_and_hang_ups_without_reading() {
        let (a, mut b) = pair();
        assert!(b.rx.quiet());
        a.tx.send(&Msg::Ping).unwrap();
        crate::testing::wait_for("data to arrive", Duration::from_secs(5), || !b.rx.quiet());
        assert_eq!(b.rx.recv().unwrap(), Msg::Ping, "peeking took nothing");
        a.tx.shutdown();
        crate::testing::wait_for("the close to arrive", Duration::from_secs(5), || !b.rx.quiet());
        assert!(b.rx.recv().is_err());
    }

    #[test]
    fn control_frames_never_reach_the_application() {
        let (a, mut b) = pair();
        // The other side sends a control frame inside the session: the
        // application only sees the message after it.
        a.tx.0.lock().unwrap().send(&crate::wire::Frame::PeersRequest(0)).unwrap();
        a.tx.0.lock().unwrap().send(&crate::wire::Frame::Unknown(0x4f)).unwrap();
        a.tx.send(&app(b"after")).unwrap();
        assert_eq!(b.rx.recv().unwrap(), app(b"after"));
    }

    #[test]
    fn protocol_types_cannot_be_sent_as_application_messages() {
        let (a, _b) = pair();
        for t in [0x00, 0x01, 0x02, 0x41, 0x50, 0x5f] {
            let e = a.tx.send(&Msg::App { kind: t, data: vec![] }).err().unwrap();
            assert!(e.to_string().contains("belongs to the protocol"), "{t:#04x}");
        }
        assert!(a.tx.send(&Msg::App { kind: 0x10, data: vec![0; crate::MAX_DATA] }).is_ok());
        assert!(a.tx.send(&Msg::App { kind: 0x10, data: vec![0; crate::MAX_DATA + 1] }).is_err());
    }

    #[test]
    fn timeouts_end_a_silent_wait() {
        let (_a, mut b) = pair();
        b.rx.set_timeout(Some(Duration::from_millis(100))).unwrap();
        assert!(b.rx.recv().is_err());
    }
}
