//! Byte encoding, protocol messages and encrypted frames (SPEC.md 4 and 5).

use crate::cipher::Cipher;
use anyhow::{Result, anyhow, bail};
use std::io::{Read, Write};
use std::net::SocketAddr;

/// Largest plaintext in one frame.
pub const MAX_PLAIN: usize = 65_536;
/// GCM tag length.
const TAG: usize = 16;
/// Largest plaintext handshake message.
pub const MAX_HANDSHAKE: usize = 4096;
/// Largest `data` of an application message: a frame less its type byte.
pub const MAX_DATA: usize = MAX_PLAIN - 1;
/// Most addresses in Call, RingAnswer and Connect.
pub const MAX_ADDRS: usize = 8;

// ---------------------------------------------------------------- encoding

#[derive(Default)]
pub struct Buf(pub Vec<u8>);

impl Buf {
    pub fn u8(&mut self, v: u8) -> &mut Self {
        self.0.push(v);
        self
    }
    pub fn u16(&mut self, v: u16) -> &mut Self {
        self.raw(&v.to_be_bytes())
    }
    pub fn u32(&mut self, v: u32) -> &mut Self {
        self.raw(&v.to_be_bytes())
    }
    pub fn u64(&mut self, v: u64) -> &mut Self {
        self.raw(&v.to_be_bytes())
    }
    pub fn raw(&mut self, b: &[u8]) -> &mut Self {
        self.0.extend_from_slice(b);
        self
    }
    /// String with a u16 length. Longer strings are cut at a char boundary.
    pub fn str(&mut self, s: &str) -> &mut Self {
        let mut end = s.len().min(u16::MAX as usize);
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        self.u16(end as u16).raw(&s.as_bytes()[..end])
    }
    /// Byte string with a u32 length.
    /// At most `MAX_ADDRS` addresses, as `ip:port` strings.
    pub fn addrs(&mut self, a: &[SocketAddr]) -> &mut Self {
        let a = &a[..a.len().min(MAX_ADDRS)];
        self.u8(a.len() as u8);
        for x in a {
            self.str(&x.to_string());
        }
        self
    }

    pub fn blob(&mut self, b: &[u8]) -> &mut Self {
        self.u32(b.len() as u32).raw(b)
    }
}

pub struct Rd<'a>(pub &'a [u8]);

impl<'a> Rd<'a> {
    pub fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.0.len() < n {
            bail!("message too short");
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Ok(head)
    }
    pub fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        Ok(self.take(N)?.try_into().expect("length checked"))
    }
    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    pub fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.array()?))
    }
    pub fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.array()?))
    }
    pub fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.array()?))
    }
    pub fn str(&mut self) -> Result<String> {
        let n = self.u16()? as usize;
        let b = self.take(n)?;
        String::from_utf8(b.to_vec()).map_err(|_| anyhow!("invalid UTF-8"))
    }
    pub fn addrs(&mut self) -> Result<Vec<SocketAddr>> {
        let n = self.u8()? as usize;
        if n > MAX_ADDRS {
            bail!("too many addresses");
        }
        (0..n).map(|_| self.str()?.parse().map_err(|_| anyhow!("bad address"))).collect()
    }

    pub fn blob(&mut self) -> Result<&'a [u8]> {
        let n = self.u32()? as usize;
        self.take(n)
    }
}

// ---------------------------------------------------------------- messages

/// What a session is for: a number the application picks, the same on
/// both sides. 0, 3, 4 and 5 belong to the protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Service(u8);

impl Service {
    /// Fails to compile in a `const` and panics elsewhere for a number the
    /// protocol keeps.
    pub const fn new(n: u8) -> Service {
        assert!(!matches!(n, 0 | 3 | 4 | 5), "services 0, 3, 4 and 5 belong to the protocol");
        Service(n)
    }

    pub const fn number(self) -> u8 {
        self.0
    }
}

/// Every kind of session on the wire. Gossip, links and calls belong to the
/// protocol and never reach the application.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionKind {
    App(Service),
    Gossip,
    /// A node behind NAT keeping a line open to a router.
    Link,
    /// A one-shot request to a router to reach a node.
    Call,
}

impl SessionKind {
    fn byte(self) -> u8 {
        match self {
            SessionKind::App(s) => s.0,
            SessionKind::Gossip => 3,
            SessionKind::Link => 4,
            SessionKind::Call => 5,
        }
    }

    fn from_u8(k: u8) -> Result<SessionKind> {
        Ok(match k {
            0 => bail!("session kind 0"),
            3 => SessionKind::Gossip,
            4 => SessionKind::Link,
            5 => SessionKind::Call,
            n => SessionKind::App(Service(n)),
        })
    }

    /// The service, for the sessions of the application.
    pub fn service(self) -> Option<Service> {
        match self {
            SessionKind::App(s) => Some(s),
            _ => None,
        }
    }
}

/// Whether the type byte `t` is free for application messages:
/// 0x10 to 0x3f and 0x60 to 0xff. The others belong to the protocol.
pub const fn is_app_type(t: u8) -> bool {
    matches!(t, 0x10..=0x3f | 0x60..=0xff)
}

/// The messages an application sends and receives in a session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Msg {
    /// The session ends, and why.
    Close(String),
    Ping,
    Pong,
    /// A message of the application: its type byte, see `is_app_type`,
    /// and up to `MAX_DATA` bytes the protocol does not look into.
    App {
        kind: u8,
        data: Vec<u8>,
    },
}

/// A frame of the protocol: an application message or a control message
/// the node handles itself. Debug only in tests: nothing prints one.
#[derive(Clone, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
pub enum Frame {
    Msg(Msg),
    /// A protocol type this version does not know: skipped, so newer
    /// nodes can add some.
    Unknown(u8),
    /// `token` is 0, or the one from a Call when answering it. `cols` and
    /// `rows` are what 1.0 sent for room visits, and nothing reads them.
    Open {
        kind: SessionKind,
        cols: u16,
        rows: u16,
        token: u64,
    },
    /// Records that arrived after `cursor`, from the last Peers of the
    /// same node. 0 asks for everything.
    PeersRequest(u64),
    /// Address the asker was seen from, encoded records, the cursor for the
    /// next request and whether more follow at once.
    Peers {
        observed: String,
        cursor: u64,
        more: bool,
        records: Vec<Vec<u8>>,
    },
    Announce(Vec<u8>),
    /// Please try to connect to my observed address at this port.
    Probe {
        port: u16,
    },
    ProbeResult {
        ok: bool,
    },
    /// Ring the node `target` for us. `record` is the caller's, `candidates`
    /// the addresses where it may be reached, passed on only after a yes.
    Call {
        target: [u8; 32],
        kind: SessionKind,
        token: u64,
        record: Vec<u8>,
        candidates: Vec<SocketAddr>,
    },
    /// From the target's router to the target: someone calls. No address.
    Ring {
        kind: SessionKind,
        token: u64,
        record: Vec<u8>,
    },
    /// From the target to its router. On yes, where it may be reached.
    RingAnswer {
        token: u64,
        yes: bool,
        candidates: Vec<SocketAddr>,
    },
    /// The caller gave up.
    RingCancel(u64),
    /// From a router to each side after a yes: connect to `key` at `addrs`.
    Connect {
        token: u64,
        key: [u8; 32],
        addrs: Vec<SocketAddr>,
    },
    CallFailed {
        token: u64,
        reason: String,
    },
}

impl From<Msg> for Frame {
    fn from(m: Msg) -> Frame {
        Frame::Msg(m)
    }
}

/// Anything that travels as the plaintext of a frame.
pub trait Encode {
    fn encode(&self) -> Vec<u8>;
}

impl Encode for Msg {
    fn encode(&self) -> Vec<u8> {
        let mut b = Buf::default();
        match self {
            Msg::Close(r) => b.u8(0x02).str(r),
            Msg::Ping => b.u8(0x03),
            Msg::Pong => b.u8(0x04),
            Msg::App { kind, data } => b.u8(*kind).raw(data),
        };
        b.0
    }
}

impl Msg {
    fn decode(bytes: &[u8]) -> Result<Frame> {
        let mut r = Rd(bytes);
        let t = r.u8()?;
        Ok(Frame::Msg(match t {
            0x02 => Msg::Close(r.str()?),
            0x03 => Msg::Ping,
            0x04 => Msg::Pong,
            t if is_app_type(t) => Msg::App { kind: t, data: r.0.to_vec() },
            t => return Ok(Frame::Unknown(t)),
        }))
    }
}

impl Encode for Frame {
    fn encode(&self) -> Vec<u8> {
        let mut b = Buf::default();
        match self {
            Frame::Msg(m) => return m.encode(),
            Frame::Unknown(t) => b.u8(*t),
            Frame::Open { kind, cols, rows, token } => {
                b.u8(0x01).u8(kind.byte()).u16(*cols).u16(*rows).u64(*token)
            }
            Frame::PeersRequest(cursor) => b.u8(0x40).u64(*cursor),
            Frame::Peers { observed, cursor, more, records } => {
                b.u8(0x41).str(observed).u64(*cursor).u8(*more as u8).u16(records.len() as u16);
                for r in records {
                    b.blob(r);
                }
                &mut b
            }
            Frame::Announce(r) => b.u8(0x42).blob(r),
            Frame::Probe { port } => b.u8(0x43).u16(*port),
            Frame::ProbeResult { ok } => b.u8(0x44).u8(*ok as u8),
            Frame::Call { target, kind, token, record, candidates } => {
                b.u8(0x50).raw(target).u8(kind.byte()).u64(*token).blob(record).addrs(candidates)
            }
            Frame::Ring { kind, token, record } => b.u8(0x51).u8(kind.byte()).u64(*token).blob(record),
            Frame::RingAnswer { token, yes, candidates } => {
                b.u8(0x52).u64(*token).u8(*yes as u8).addrs(candidates)
            }
            Frame::RingCancel(token) => b.u8(0x53).u64(*token),
            Frame::Connect { token, key, addrs } => b.u8(0x54).u64(*token).raw(key).addrs(addrs),
            Frame::CallFailed { token, reason } => b.u8(0x55).u64(*token).str(reason),
        };
        b.0
    }
}

impl Frame {
    pub fn decode(bytes: &[u8]) -> Result<Frame> {
        let mut r = Rd(bytes);
        let t = r.u8()?;
        Ok(match t {
            0x01 => Frame::Open {
                kind: SessionKind::from_u8(r.u8()?)?,
                cols: r.u16()?,
                rows: r.u16()?,
                token: r.u64()?,
            },
            0x40 => Frame::PeersRequest(r.u64()?),
            0x41 => {
                let observed = r.str()?;
                let cursor = r.u64()?;
                let more = r.u8()? != 0;
                let n = r.u16()? as usize;
                if n > 64 {
                    bail!("too many records");
                }
                let records = (0..n).map(|_| r.blob().map(<[u8]>::to_vec)).collect::<Result<_>>()?;
                Frame::Peers { observed, cursor, more, records }
            }
            0x42 => Frame::Announce(r.blob()?.to_vec()),
            0x43 => Frame::Probe { port: r.u16()? },
            0x44 => Frame::ProbeResult { ok: r.u8()? != 0 },
            0x50 => Frame::Call {
                target: r.array()?,
                kind: SessionKind::from_u8(r.u8()?)?,
                token: r.u64()?,
                record: r.blob()?.to_vec(),
                candidates: r.addrs()?,
            },
            0x51 => Frame::Ring {
                kind: SessionKind::from_u8(r.u8()?)?,
                token: r.u64()?,
                record: r.blob()?.to_vec(),
            },
            0x52 => Frame::RingAnswer { token: r.u64()?, yes: r.u8()? != 0, candidates: r.addrs()? },
            0x53 => Frame::RingCancel(r.u64()?),
            0x54 => Frame::Connect { token: r.u64()?, key: r.array()?, addrs: r.addrs()? },
            0x55 => Frame::CallFailed { token: r.u64()?, reason: r.str()? },
            _ => Msg::decode(bytes)?,
        })
    }
}

// ---------------------------------------------------------------- framing

/// Writes a plaintext handshake message with a u32 length.
pub fn write_plain(w: &mut impl Write, msg: &[u8]) -> Result<()> {
    w.write_all(&(msg.len() as u32).to_be_bytes())?;
    w.write_all(msg)?;
    w.flush()?;
    Ok(())
}

/// Reads a plaintext handshake message of at most `max` bytes.
pub fn read_plain(r: &mut impl Read, max: usize) -> Result<Vec<u8>> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len)?;
    let len = u32::from_be_bytes(len) as usize;
    if len > max {
        bail!("handshake message too large");
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    Ok(buf)
}

/// Sending half of an encrypted connection.
pub struct Sender<W: Write> {
    w: W,
    cipher: Cipher,
}

impl<W: Write> Sender<W> {
    pub fn new(w: W, cipher: Cipher) -> Self {
        Sender { w, cipher }
    }

    pub fn send_raw(&mut self, plain: &[u8]) -> Result<()> {
        if plain.len() > MAX_PLAIN {
            bail!("frame too large");
        }
        let len = ((plain.len() + TAG) as u32).to_be_bytes();
        let ct = self.cipher.seal(&len, plain)?;
        // One write: with Nagle off, two would send the length alone in a
        // packet of its own.
        let mut out = Vec::with_capacity(len.len() + ct.len());
        out.extend_from_slice(&len);
        out.extend_from_slice(&ct);
        self.w.write_all(&out)?;
        self.w.flush()?;
        Ok(())
    }

    /// One function for messages and frames alike: `dyn` keeps a single
    /// copy in the program.
    pub fn send(&mut self, msg: &dyn Encode) -> Result<()> {
        self.send_raw(&msg.encode())
    }

    pub fn get_ref(&self) -> &W {
        &self.w
    }
}

/// Receiving half of an encrypted connection.
pub struct Receiver<R: Read> {
    r: R,
    cipher: Cipher,
}

impl<R: Read> Receiver<R> {
    pub fn new(r: R, cipher: Cipher) -> Self {
        Receiver { r, cipher }
    }

    pub fn recv_raw(&mut self) -> Result<Vec<u8>> {
        let mut len = [0u8; 4];
        self.r.read_exact(&mut len)?;
        let n = frame_len(len)?;
        let mut ct = vec![0u8; n];
        self.r.read_exact(&mut ct)?;
        self.cipher.open(&len, &ct)
    }

    pub fn recv(&mut self) -> Result<Frame> {
        Frame::decode(&self.recv_raw()?)
    }

    pub fn get_ref(&self) -> &R {
        &self.r
    }

    /// The stream and an unframer that goes on where this receiver
    /// stopped. Nothing is lost: the receiver never reads ahead.
    pub fn into_unframer(self) -> (R, Unframer) {
        (self.r, Unframer { cipher: self.cipher, buf: Vec::new() })
    }
}

/// The ciphertext length of a frame, from its 4 length bytes.
fn frame_len(len: [u8; 4]) -> Result<usize> {
    let n = u32::from_be_bytes(len) as usize;
    if !(TAG..=MAX_PLAIN + TAG).contains(&n) {
        bail!("bad frame length");
    }
    Ok(n)
}

/// Receives frames from bytes that arrive in pieces, for a thread that
/// reads many connections. It holds at most one frame and a piece of the
/// next.
pub struct Unframer {
    cipher: Cipher,
    buf: Vec<u8>,
}

impl Unframer {
    pub fn push(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }

    /// The next whole frame, or None until more bytes arrive. Any error
    /// means the connection must close.
    pub fn next(&mut self) -> Result<Option<Frame>> {
        let Some(len) = self.buf.first_chunk::<4>().copied() else { return Ok(None) };
        let n = frame_len(len)?;
        if self.buf.len() < 4 + n {
            return Ok(None);
        }
        let plain = self.cipher.open(&len, &self.buf[4..4 + n])?;
        self.buf.drain(..4 + n);
        Frame::decode(&plain).map(Some)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cipher::Kind;

    fn all_messages() -> Vec<Frame> {
        let ctl = vec![
            Frame::Open { kind: SessionKind::App(Service::new(2)), cols: 80, rows: 25, token: 0 },
            Frame::Open { kind: SessionKind::Link, cols: 0, rows: 0, token: 42 },
            Frame::Probe { port: 11 },
            Frame::ProbeResult { ok: true },
            Frame::Call {
                target: [1; 32],
                kind: SessionKind::App(Service::new(1)),
                token: 9,
                record: vec![5],
                candidates: vec!["1.2.3.4:5".parse().unwrap(), "[2001:db8::1]:6".parse().unwrap()],
            },
            Frame::Ring { kind: SessionKind::App(Service::new(200)), token: 9, record: vec![6] },
            Frame::RingAnswer { token: 9, yes: true, candidates: vec!["1.2.3.4:5".parse().unwrap()] },
            Frame::RingAnswer { token: 9, yes: false, candidates: vec![] },
            Frame::RingCancel(9),
            Frame::Connect { token: 9, key: [2; 32], addrs: vec!["[::1]:7".parse().unwrap()] },
            Frame::CallFailed { token: 9, reason: "no".into() },
            Frame::PeersRequest(7),
            Frame::Peers {
                observed: "1.2.3.4:11".into(),
                cursor: 8,
                more: true,
                records: vec![vec![1], vec![2, 3]],
            },
            Frame::Announce(vec![4, 5]),
            Frame::Unknown(0x45),
        ];
        ctl.into_iter().chain(app_messages().into_iter().map(Frame::Msg)).collect()
    }

    fn app_messages() -> Vec<Msg> {
        vec![
            Msg::Close("bye".into()),
            Msg::Ping,
            Msg::Pong,
            Msg::App { kind: 0x10, data: b"\x00\x05hello".to_vec() },
            Msg::App { kind: 0x3f, data: vec![] },
            Msg::App { kind: 0x60, data: vec![1, 2, 3] },
            Msg::App { kind: 0xff, data: vec![0; 300] },
        ]
    }

    #[test]
    fn messages_round_trip() {
        for m in all_messages() {
            assert_eq!(Frame::decode(&m.encode()).unwrap(), m);
        }
    }

    /// The split into application messages and control frames changed no
    /// byte on the wire: these are the type bytes of SPEC.md 5.
    #[test]
    fn type_bytes_follow_the_spec() {
        let types: Vec<u8> = all_messages().iter().map(|m| m.encode()[0]).collect();
        assert_eq!(
            types,
            [
                0x01, 0x01, 0x43, 0x44, 0x50, 0x51, 0x52, 0x52, 0x53, 0x54, 0x55, 0x40, 0x41, 0x42, 0x45,
                0x02, 0x03, 0x04, 0x10, 0x3f, 0x60, 0xff
            ]
        );
        // The session kinds of 1.0 keep their numbers.
        let kinds = [SessionKind::Gossip, SessionKind::Link, SessionKind::Call];
        assert_eq!(kinds.map(SessionKind::byte), [3, 4, 5]);
        assert_eq!(SessionKind::from_u8(1).unwrap(), SessionKind::App(Service::new(1)));
        assert!(SessionKind::from_u8(0).is_err());
        // A control type is never read as an application message.
        for m in all_messages() {
            let e = m.encode();
            let is_ctl = !matches!(m, Frame::Msg(_));
            assert_eq!(!matches!(Frame::decode(&e).unwrap(), Frame::Msg(_)), is_ctl, "{m:?}");
        }
    }

    #[test]
    fn truncated_messages_fail() {
        for m in all_messages() {
            let e = m.encode();
            for cut in 1..e.len() {
                // Must never panic. Most cuts are errors.
                let _ = Frame::decode(&e[..cut]);
            }
        }
        assert!(Frame::decode(&[0x02, 0, 5, b'a']).is_err());
    }

    #[test]
    fn every_type_byte_has_one_owner() {
        let protocol =
            [0x01, 0x02, 0x03, 0x04, 0x40, 0x41, 0x42, 0x43, 0x44, 0x50, 0x51, 0x52, 0x53, 0x54, 0x55];
        for t in 0..=255u8 {
            assert!(!(is_app_type(t) && protocol.contains(&t)), "{t:#04x}");
            let ignored = !is_app_type(t) && !protocol.contains(&t);
            if ignored {
                assert_eq!(Frame::decode(&[t]).unwrap(), Frame::Unknown(t), "{t:#04x}");
            }
        }
    }

    #[test]
    #[should_panic(expected = "belong to the protocol")]
    fn protocol_services_are_refused() {
        Service::new(4);
    }

    #[test]
    fn frames_round_trip() {
        let key = [4u8; 32];
        let mut tx = Sender::new(Vec::new(), Cipher::new(Kind::TwofishGcm, &key));
        for m in all_messages() {
            tx.send(&m).unwrap();
        }
        let mut rx = Receiver::new(&tx.w[..], Cipher::new(Kind::TwofishGcm, &key));
        for m in all_messages() {
            assert_eq!(rx.recv().unwrap(), m);
        }
        assert!(rx.recv().is_err(), "end of stream");
    }

    #[test]
    fn unframer_takes_bytes_in_any_pieces() {
        let key = [6u8; 32];
        let mut tx = Sender::new(Vec::new(), Cipher::new(Kind::SerpentGcm, &key));
        for m in all_messages() {
            tx.send(&m).unwrap();
        }
        let bytes = tx.w;
        for piece in [1, 3, 7, 4096, bytes.len()] {
            let mut u = Receiver::new(&[][..], Cipher::new(Kind::SerpentGcm, &key)).into_unframer().1;
            let mut got = Vec::new();
            for c in bytes.chunks(piece) {
                u.push(c);
                while let Some(f) = u.next().unwrap() {
                    got.push(f);
                }
            }
            assert_eq!(got, all_messages(), "pieces of {piece}");
            assert!(u.buf.is_empty());
        }
    }

    #[test]
    fn unframer_goes_on_where_the_receiver_stopped() {
        let key = [8u8; 32];
        let mut tx = Sender::new(Vec::new(), Cipher::new(Kind::Aes256Gcm, &key));
        for i in 0..4u8 {
            tx.send(&Msg::Close(i.to_string())).unwrap();
        }
        let mut rx = Receiver::new(&tx.w[..], Cipher::new(Kind::Aes256Gcm, &key));
        assert_eq!(rx.recv().unwrap(), Msg::Close("0".into()).into());
        let (rest, mut u) = rx.into_unframer();
        u.push(rest);
        for i in 1..4u8 {
            assert_eq!(u.next().unwrap(), Some(Msg::Close(i.to_string()).into()));
        }
        assert_eq!(u.next().unwrap(), None);
    }

    #[test]
    fn unframer_refuses_bad_frames() {
        let key = [2u8; 32];
        let fresh = || Receiver::new(&[][..], Cipher::new(Kind::Aes256Gcm, &key)).into_unframer().1;
        // A length no frame can have is refused before its bytes arrive.
        let mut u = fresh();
        u.push(&u32::MAX.to_be_bytes());
        assert!(u.next().is_err());
        // A changed byte fails the tag.
        let mut tx = Sender::new(Vec::new(), Cipher::new(Kind::Aes256Gcm, &key));
        tx.send(&Msg::Ping).unwrap();
        let mut bad = tx.w.clone();
        *bad.last_mut().unwrap() ^= 1;
        let mut u = fresh();
        u.push(&bad);
        assert!(u.next().is_err());
    }

    #[test]
    fn frames_rekey() {
        let key = [4u8; 32];
        let mut tx = Sender::new(Vec::new(), Cipher::new(Kind::Aes256Gcm, &key).rekey_every(3));
        for i in 0..10u8 {
            tx.send_raw(&[i]).unwrap();
        }
        let mut rx = Receiver::new(&tx.w[..], Cipher::new(Kind::Aes256Gcm, &key).rekey_every(3));
        for i in 0..10u8 {
            assert_eq!(rx.recv_raw().unwrap(), [i]);
        }
        // A receiver that does not rekey loses step at frame 4.
        let mut bad = Receiver::new(&tx.w[..], Cipher::new(Kind::Aes256Gcm, &key));
        for _ in 0..3 {
            bad.recv_raw().unwrap();
        }
        assert!(bad.recv_raw().is_err());
    }

    /// A writer that keeps each write apart.
    #[derive(Default)]
    struct Writes(Vec<Vec<u8>>);

    impl Write for Writes {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.push(b.to_vec());
            Ok(b.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_frame_is_one_write() {
        let key = [5u8; 32];
        let mut tx = Sender::new(Writes::default(), Cipher::new(Kind::Aes256Gcm, &key));
        tx.send(&Msg::Ping).unwrap();
        tx.send_raw(&vec![7; MAX_PLAIN]).unwrap();
        assert_eq!(tx.w.0.len(), 2);
        let all = tx.w.0.concat();
        let mut rx = Receiver::new(&all[..], Cipher::new(Kind::Aes256Gcm, &key));
        assert_eq!(rx.recv().unwrap(), Frame::Msg(Msg::Ping));
        assert_eq!(rx.recv_raw().unwrap(), vec![7; MAX_PLAIN]);
    }

    #[test]
    fn oversize_frames_are_refused() {
        let mut tx = Sender::new(Vec::new(), Cipher::new(Kind::Aes256Gcm, &[0; 32]));
        assert!(tx.send_raw(&vec![0; MAX_PLAIN + 1]).is_err());
        let fake = (u32::MAX).to_be_bytes();
        let mut rx = Receiver::new(&fake[..], Cipher::new(Kind::Aes256Gcm, &[0; 32]));
        assert!(rx.recv_raw().is_err());
    }
}
