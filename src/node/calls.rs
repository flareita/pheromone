//! Opening sessions by name through routers (SPEC.md 6). The caller's
//! router passes a Call to the target's router, which rings the target.
//! Only after a yes does each side learn where the other is, and the two
//! connect directly. Routers pass these short messages, never session data.

use super::*;

/// What every no looks like to the caller, whatever the reason.
pub const NOT_AVAILABLE: &str = "not available";
/// How long a chat request waits for the person called to answer.
pub const RING_TIMEOUT: Duration =
    if cfg!(any(test, feature = "test-util")) { Duration::from_secs(2) } else { Duration::from_secs(60) };
/// A no waits a random time in this range so a decline looks like an
/// absence.
#[cfg(not(any(test, feature = "test-util")))]
const DECLINE_DELAY: (u64, u64) = (5_000, 60_000);
#[cfg(any(test, feature = "test-util"))]
const DECLINE_DELAY: (u64, u64) = (20, 100);
/// How long a router waits for the target's answer.
const RING_WAIT: Duration = Duration::from_millis(RING_TIMEOUT.as_millis() as u64 + DECLINE_DELAY.1 + 15_000);
/// How long a caller waits for its router.
const CALL_WAIT: Duration = Duration::from_millis(RING_WAIT.as_millis() as u64 + 15_000);
/// Calls a router passes from one key in a minute.
const MAX_CALLS: usize = 10;

/// What a router tells the side it serves.
pub(super) enum Reply {
    Connect { key: [u8; 32], addrs: Vec<SocketAddr> },
    Failed(String),
}

impl Reply {
    fn msg(self, token: u64) -> Frame {
        match self {
            Reply::Connect { key, addrs } => Frame::Connect { token, key, addrs },
            Reply::Failed(reason) => Frame::CallFailed { token, reason },
        }
    }
}

/// Who asked a router to ring: a node over a call session, or one of its
/// users over the link.
pub(super) enum Requester {
    Session(Box<Conn>),
    Link(SharedTx),
}

impl Requester {
    fn send(&mut self, m: &dyn crate::wire::Encode) -> Result<()> {
        match self {
            Requester::Session(c) => c.tx.send(m),
            Requester::Link(tx) => tx.lock().unwrap().send(m),
        }
    }
}

enum RingPath {
    /// We are a user and our router rang us over this link.
    Router { tx: SharedTx, local_port: u16 },
    /// We are a router: the Call reached us and we answer it ourselves.
    Here { to: Requester, caller_addrs: Vec<SocketAddr> },
}

/// A call ringing here. Nothing is connected and the caller knows no
/// address until `accept`.
pub struct Ring {
    /// The caller, as its signed record names it.
    pub peer: Peer,
    pub service: Service,
    token: u64,
    path: RingPath,
    gone: Arc<AtomicBool>,
    node: Arc<Node>,
}

impl Ring {
    /// The caller gave up, or the way back to it closed.
    pub fn gone(&self) -> bool {
        if self.gone.load(Ordering::Relaxed) {
            return true;
        }
        match &self.path {
            RingPath::Here { to: Requester::Session(c), .. } => !quiet_and_open(c.rx.get_ref()),
            _ => false,
        }
    }

    /// Says yes, connects directly to the caller and returns the session.
    /// It may take a few seconds: the two sides connect, punching through
    /// NAT when they must.
    pub fn accept(self) -> Result<Session> {
        let Ring { peer, service, token, path, node, .. } = self;
        let kind = SessionKind::App(service);
        node.rings.lock().unwrap().remove(&token);
        let key = *peer.key.as_bytes();
        let conn = match path {
            RingPath::Router { tx, local_port } => {
                // Ready for the caller before it can learn where we are.
                let found = node.expect(token, key);
                let (reply_tx, reply) = mpsc::channel();
                node.replies.lock().unwrap().insert(token, reply_tx);
                let sent = tx.lock().unwrap().send(&Frame::RingAnswer {
                    token,
                    yes: true,
                    candidates: node.candidates(),
                });
                let got = sent
                    .and_then(|_| reply.recv_timeout(HANDSHAKE_TIMEOUT).map_err(|_| anyhow!("no answer")));
                node.replies.lock().unwrap().remove(&token);
                let addrs = match got {
                    Ok(Reply::Connect { key: k, addrs }) if k == key => addrs,
                    other => {
                        node.forget(token);
                        match other {
                            Ok(Reply::Failed(r)) => bail!("{}", clean(&r)),
                            Ok(_) => bail!("the router named another node"),
                            Err(e) => return Err(e),
                        }
                    }
                };
                node.direct(token, kind, key, addrs, Some(local_port), false, found)?
            }
            RingPath::Here { mut to, caller_addrs } => {
                let found = node.expect(token, key);
                if let Err(e) =
                    to.send(&Frame::Connect { token, key: node.me_key(), addrs: node.candidates() })
                {
                    node.forget(token);
                    return Err(e);
                }
                let local_port = match &to {
                    Requester::Session(c) => c.tx.get_ref().local_addr().ok().map(|a| a.port()),
                    Requester::Link(_) => None,
                };
                let conn = node.direct(token, kind, key, caller_addrs, local_port, false, found);
                if let Requester::Session(mut c) = to {
                    let _ = c.tx.send(&Msg::Close("done".into()));
                }
                conn?
            }
        };
        Ok(Session::new(conn, service))
    }

    /// Says no after a random delay, so a no looks like an absence. The
    /// caller only learns `not available`.
    pub fn decline(self) {
        let Ring { token, path, node, .. } = self;
        say_no(&node, token, path);
    }
}

/// Declines a ring after a random delay, so a no looks like an absence.
fn say_no(node: &Node, token: u64, path: RingPath) {
    node.rings.lock().unwrap().remove(&token);
    thread::spawn(move || {
        thread::sleep(Duration::from_millis(rand::random_range(DECLINE_DELAY.0..DECLINE_DELAY.1)));
        match path {
            RingPath::Router { tx, .. } => {
                let _ = tx.lock().unwrap().send(&Frame::RingAnswer { token, yes: false, candidates: vec![] });
            }
            RingPath::Here { mut to, .. } => {
                let _ = to.send(&Frame::CallFailed { token, reason: NOT_AVAILABLE.into() });
            }
        }
    });
}

impl Node {
    // ------------------------------------------------------------ routers

    /// A call session: from a router that calls, from a user without links
    /// or from the caller's router passing a Call on.
    pub(super) fn serve_call(self: Arc<Self>, mut conn: Conn, addr: Option<SocketAddr>) -> Result<()> {
        conn.rx.get_ref().set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
        let Frame::Call { target, kind, token, record, mut candidates } = conn.rx.recv()? else {
            bail!("expected Call")
        };
        let rec = Record::decode(&record, &self.cfg.network, self.cfg.key_bits)?;
        let from = *conn.peer.key.as_bytes();
        let caller = *rec.key.as_bytes();
        // The caller itself, or a router it named in its own signed record.
        // Anyone else could pose as the caller and learn the target's
        // address.
        let ok =
            rec.fresh(now()) && (caller == from || rec.via().any(|k| k == from)) && self.allow_call(caller);
        if !ok {
            conn.tx.send(&Frame::CallFailed { token, reason: NOT_AVAILABLE.into() })?;
            return Ok(());
        }
        if caller == from
            && let Some(a) = addr
        {
            candidates.push(a);
        }
        if target == self.me_key() {
            self.ring_me(
                kind,
                token,
                rec,
                RingPath::Here { to: Requester::Session(Box::new(conn)), caller_addrs: candidates },
            );
            return Ok(());
        }
        let reply = if self.links_in.lock().unwrap().contains_key(&target) {
            let c = &conn;
            self.ring_linked(target, kind, token, &record, caller, candidates, || {
                quiet_and_open(c.rx.get_ref())
            })
        } else {
            Reply::Failed(NOT_AVAILABLE.into())
        };
        conn.tx.send(&reply.msg(token))?;
        Ok(())
    }

    /// A Call from one of our users, over its link: we are the caller's
    /// router. We ring the target when it is linked here or is us, and
    /// pass the Call to the target's router otherwise.
    pub(super) fn link_call(self: Arc<Self>, user: Peer, user_addr: SocketAddr, link: SharedTx, call: Frame) {
        let Frame::Call { target, kind, token, record, mut candidates } = call else { return };
        let fail = |link: &SharedTx| {
            let _ = link.lock().unwrap().send(&Frame::CallFailed { token, reason: NOT_AVAILABLE.into() });
        };
        let Ok(rec) = Record::decode(&record, &self.cfg.network, self.cfg.key_bits) else {
            return fail(&link);
        };
        // The link counted this call against the limit already.
        if rec.key != user.key || !rec.fresh(now()) {
            return fail(&link);
        }
        candidates.push(user_addr);
        let cancel = Arc::new(AtomicBool::new(false));
        self.rings.lock().unwrap().insert(token, Arc::clone(&cancel));
        let alive = || !cancel.load(Ordering::Relaxed);
        let reply = if target == self.me_key() {
            self.rings.lock().unwrap().remove(&token);
            let path = RingPath::Here { to: Requester::Link(link), caller_addrs: candidates };
            return self.ring_me(kind, token, rec, path);
        } else if self.links_in.lock().unwrap().contains_key(&target) {
            self.ring_linked(target, kind, token, &record, *rec.key.as_bytes(), candidates, alive)
        } else {
            let call = Frame::Call { target, kind, token, record, candidates };
            self.pass_call(target, call, &alive).unwrap_or_else(|e| {
                self.debug(&format!("passing a call failed: {e:#}"));
                Reply::Failed(NOT_AVAILABLE.into())
            })
        };
        self.rings.lock().unwrap().remove(&token);
        let _ = link.lock().unwrap().send(&reply.msg(token));
    }

    /// Passes a Call to the target's router, or to the target when it is a
    /// router, and waits for its answer.
    fn pass_call(&self, target: [u8; 32], call: Frame, alive: &dyn Fn() -> bool) -> Result<Reply> {
        let rec = self
            .ants
            .lock()
            .unwrap()
            .get(&target)
            .map(|e| e.rec.clone())
            .ok_or_else(|| anyhow!("unknown"))?;
        for (addr, key) in self.routers_of(&rec) {
            let Ok(mut c) = self.reach_addr(addr, Some(key)) else { continue };
            c.tx.send(&Frame::Open { kind: SessionKind::Call, token: 0 })?;
            c.tx.send(&call)?;
            return wait_reply(&mut c, alive);
        }
        bail!("no router of the target answered")
    }

    /// Rings a user linked here and waits for its answer. On yes both sides
    /// get the other's addresses: the target over its link, the caller in
    /// the returned Connect.
    #[allow(clippy::too_many_arguments)]
    fn ring_linked(
        &self,
        target: [u8; 32],
        kind: SessionKind,
        token: u64,
        record: &[u8],
        caller: [u8; 32],
        caller_addrs: Vec<SocketAddr>,
        alive: impl Fn() -> bool,
    ) -> Reply {
        let link = self.links_in.lock().unwrap().get(&target).map(|l| (Arc::clone(&l.tx), l.addr));
        let Some((link, seen)) = link else { return Reply::Failed(NOT_AVAILABLE.into()) };
        let (answer_tx, answer) = mpsc::channel();
        self.answers.lock().unwrap().insert(token, answer_tx);
        let rang = link.lock().unwrap().send(&Frame::Ring { kind, token, record: record.to_vec() });
        let start = Instant::now();
        let result = loop {
            if rang.is_err() {
                break None;
            }
            match answer.recv_timeout(Duration::from_millis(200)) {
                Ok(a) => break Some(a),
                Err(_) if !alive() || start.elapsed() > RING_WAIT => {
                    let _ = link.lock().unwrap().send(&Frame::RingCancel(token));
                    break None;
                }
                Err(_) => {}
            }
        };
        self.answers.lock().unwrap().remove(&token);
        match result {
            Some((true, mut addrs)) => {
                let _ = link.lock().unwrap().send(&Frame::Connect {
                    token,
                    key: caller,
                    addrs: ipv6_first(caller_addrs),
                });
                addrs.push(seen);
                Reply::Connect { key: target, addrs: ipv6_first(addrs) }
            }
            _ => Reply::Failed(NOT_AVAILABLE.into()),
        }
    }

    /// At most `MAX_CALLS` a minute from one caller.
    pub(super) fn allow_call(&self, caller: [u8; 32]) -> bool {
        let now = Instant::now();
        let mut calls = self.calls.lock().unwrap();
        calls.retain(|_, v| {
            v.retain(|t| now.duration_since(*t) < Duration::from_secs(60));
            !v.is_empty()
        });
        let v = calls.entry(caller).or_default();
        if v.len() >= MAX_CALLS {
            return false;
        }
        v.push(now);
        true
    }

    // ------------------------------------------------------------ targets

    /// Our router rang us over the link.
    pub(super) fn link_ring(
        self: Arc<Self>,
        kind: SessionKind,
        token: u64,
        record: Vec<u8>,
        tx: SharedTx,
        local_port: u16,
    ) {
        let Ok(rec) = Record::decode(&record, &self.cfg.network, self.cfg.key_bits) else { return };
        if !rec.fresh(now()) {
            return;
        }
        self.ring_me(kind, token, rec, RingPath::Router { tx, local_port });
    }

    /// Someone calls us: the application answers. A call for a session of
    /// the protocol is declined, and one too many is dropped.
    fn ring_me(self: Arc<Self>, kind: SessionKind, token: u64, caller: Record, path: RingPath) {
        let Some(service) = kind.service() else { return say_no(&self, token, path) };
        let gone = Arc::new(AtomicBool::new(false));
        {
            let mut rings = self.rings.lock().unwrap();
            if rings.len() >= MAX_RINGS {
                return;
            }
            rings.insert(token, Arc::clone(&gone));
        }
        let peer = Peer { key: caller.key, name: caller.name };
        let ring = Ring { peer, service, token, path, gone, node: Arc::clone(&self) };
        if let Err(e) = self.incoming.lock().unwrap().send(Incoming::Ring(ring)) {
            // The application takes no calls.
            if let Incoming::Ring(r) = e.0 {
                r.decline();
            }
        }
    }

    // ------------------------------------------------------------ callers

    /// Opens a session of `service` with a node by name, by fingerprint or
    /// by address. Only after the other side said yes. `confirm` is asked
    /// only about unknown keys reached by address.
    pub fn open(
        &self,
        target: &str,
        service: Service,
        confirm: impl FnOnce(&Peer) -> bool,
    ) -> Result<Session> {
        self.open_until(target, service, confirm, &AtomicBool::new(false))
    }

    /// Like `open`. Setting `cancel` gives up while the call rings.
    pub fn open_until(
        &self,
        target: &str,
        service: Service,
        confirm: impl FnOnce(&Peer) -> bool,
        cancel: &AtomicBool,
    ) -> Result<Session> {
        let kind = SessionKind::App(service);
        let rec = match names::parse_target(target)? {
            Target::Address(addr) => {
                let addr = with_port(&addr, self.cfg.port);
                let a = addr.to_socket_addrs()?.next().ok_or_else(|| anyhow!("no address for {target}"))?;
                let mut c = self.reach_addr(a, None)?;
                self.confirm_first(&c.peer, confirm)?;
                c.tx.send(&Frame::Open { kind, token: 0 })?;
                return Ok(Session::new(c, service));
            }
            t => self.resolve(&t, target)?,
        };
        let shown = self.ants.lock().unwrap().handle(&rec.name, rec.key.as_bytes(), now());
        let lookalike = || {
            anyhow!(
                "WARNING: {shown} only looks like the {} you talked with before: same name and digits, \
                 another key ({}). It may be an attack.",
                rec.name,
                fingerprint(&rec.key)
            )
        };
        let peer = Peer { key: rec.key.clone(), name: rec.name.clone() };
        if self.seen(&peer) == Seen::Changed {
            return Err(lookalike());
        }
        let c = self.call(&rec, kind, cancel).with_context(|| format!("cannot reach {shown}"))?;
        if c.peer.key != rec.key {
            bail!("{shown} answered with another key");
        }
        // The name may have changed since the record: the key is the node.
        if self.remember_key(&c.peer.name, &rec.key)? == Seen::Changed {
            return Err(lookalike());
        }
        Ok(Session::new(c, service))
    }

    /// The record of the node `target` names. A node we talked with before
    /// wins over the others that match. When more than one is left the
    /// error is `Ambiguous`, never a guess.
    pub(crate) fn resolve(&self, target: &Target, typed: &str) -> Result<Record> {
        let t = now();
        let known = self.known_keys();
        let ants = self.ants.lock().unwrap();
        let pick = |found: Vec<&crate::ants::Entry>, none: String| -> Result<Record> {
            let mine: Vec<_> = found.iter().filter(|e| known.knows(e.rec.key.as_bytes())).collect();
            match (found.len(), mine.len()) {
                (0, _) => Err(anyhow!(none)),
                (1, _) => Ok(found[0].rec.clone()),
                (_, 1) => Ok(mine[0].rec.clone()),
                _ => {
                    let mut choices: Vec<String> =
                        found.iter().map(|e| ants.handle(&e.rec.name, e.rec.key.as_bytes(), t)).collect();
                    choices.sort();
                    Err(Ambiguous { typed: typed.to_string(), choices }.into())
                }
            }
        };
        match target {
            Target::Fingerprint(id) => ants
                .by_id(id)
                .map(|e| e.rec.clone())
                .ok_or_else(|| anyhow!("no ant with the fingerprint {typed} is known yet")),
            Target::Handle { name, digits } => {
                let found = ants.starting(digits, t);
                // One node with these digits: it, whatever its name now.
                if found.len() == 1 {
                    return Ok(found[0].rec.clone());
                }
                let named: Vec<_> = found.into_iter().filter(|e| &e.rec.name == name).collect();
                pick(named, format!("no ant {name}@{digits} is known yet"))
            }
            Target::Name(name) => pick(ants.named(name, t), format!("no ant called {name} is known yet")),
            Target::Address(_) => bail!("an address names no record"),
        }
    }

    /// Calls the node of `rec`: through our own router over a link when we
    /// are a user, else through its router or itself when it is a router.
    fn call(&self, rec: &Record, kind: SessionKind, cancel: &AtomicBool) -> Result<Conn> {
        let key = *rec.key.as_bytes();
        let token = rand::random::<u64>() | 1;
        // The target may reach us as soon as it said yes, even before our
        // router tells us: be ready from the start.
        let found = self.expect(token, key);
        let r = self.call_with(rec, kind, cancel, token, found);
        self.forget(token);
        r
    }

    fn call_with(
        &self,
        rec: &Record,
        kind: SessionKind,
        cancel: &AtomicBool,
        token: u64,
        found: mpsc::Receiver<Conn>,
    ) -> Result<Conn> {
        let key = *rec.key.as_bytes();
        let call = || Frame::Call {
            target: key,
            kind,
            token,
            record: self.refresh_record(),
            candidates: self.candidates(),
        };
        let alive = || !cancel.load(Ordering::Relaxed);
        let links: Vec<(SharedTx, u16)> = self
            .links_out
            .lock()
            .unwrap()
            .values()
            .filter(|l| l.alive.load(Ordering::Relaxed))
            .map(|l| (Arc::clone(&l.tx), l.local_port))
            .collect();
        let mut last = anyhow!("no way to reach it");
        for (tx, local_port) in links {
            let (reply_tx, reply) = mpsc::channel();
            self.replies.lock().unwrap().insert(token, reply_tx);
            let got = tx.lock().unwrap().send(&call()).and_then(|_| wait_channel(&reply, &alive));
            self.replies.lock().unwrap().remove(&token);
            match got {
                Ok(Reply::Connect { key: k, addrs }) if k == key => {
                    return self.direct(token, kind, key, addrs, Some(local_port), true, found);
                }
                Ok(Reply::Failed(r)) if r == NOT_AVAILABLE => bail!("{NOT_AVAILABLE}"),
                Ok(Reply::Failed(r)) => last = anyhow!("{}", clean(&r)),
                Ok(_) => last = anyhow!("the router named another node"),
                Err(e) => {
                    if !alive() {
                        let _ = tx.lock().unwrap().send(&Frame::RingCancel(token));
                        bail!("gave up");
                    }
                    last = e;
                }
            }
        }
        for (addr, rkey) in self.routers_of(rec) {
            let mut c = match self.reach_addr(addr, Some(rkey)) {
                Ok(c) => c,
                Err(e) => {
                    last = e;
                    continue;
                }
            };
            c.tx.send(&Frame::Open { kind: SessionKind::Call, token: 0 })?;
            c.tx.send(&call())?;
            let local_port = c.tx.get_ref().local_addr()?.port();
            match wait_reply(&mut c, &alive) {
                Ok(Reply::Connect { key: k, addrs }) if k == key => {
                    // The session stays open while we connect, so does its
                    // NAT mapping for hole punching.
                    let conn = self.direct(token, kind, key, addrs, Some(local_port), true, found);
                    let _ = c.tx.send(&Msg::Close("done".into()));
                    return conn;
                }
                Ok(Reply::Failed(r)) => bail!("{}", clean(&r)),
                Ok(_) => last = anyhow!("the router named another node"),
                Err(e) if !alive() => {
                    let _ = c.tx.send(&Msg::Close("gave up".into()));
                    bail!("gave up: {e}");
                }
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    /// Where to send a Call for the node of `rec`: itself when it is a
    /// router, otherwise the routers it named. IPv6 first.
    fn routers_of(&self, rec: &Record) -> Vec<(SocketAddr, [u8; 32])> {
        let mut out: Vec<(SocketAddr, [u8; 32])> = rec.direct().map(|a| (a, *rec.key.as_bytes())).collect();
        if out.is_empty() {
            let ants = self.ants.lock().unwrap();
            for k in rec.via() {
                if let Some(e) = ants.get(&k) {
                    out.extend(e.rec.direct().map(|a| (a, k)));
                }
            }
        }
        out.sort_by_key(|(a, _)| !a.is_ipv6());
        out
    }

    /// Where others may reach us once we said yes: our router addresses,
    /// and for a user its own addresses on the port it listens to. A user
    /// behind NAT often cannot be reached there, the hole punching from
    /// the router connection covers that.
    pub(super) fn candidates(&self) -> Vec<SocketAddr> {
        let mut v: Vec<SocketAddr> = self
            .wanted_endpoints()
            .iter()
            .filter_map(|e| match e {
                Endpoint::Direct(a) => Some(*a),
                Endpoint::Via(_) => None,
            })
            .collect();
        if let Some(a) = self.mapped_addr()
            && !v.contains(&a)
        {
            v.push(a);
        }
        if self.cfg.mode == Mode::Auto {
            for ip in local_ips() {
                let a = SocketAddr::new(ip, self.port);
                if !v.contains(&a) {
                    v.push(a);
                }
            }
        }
        ipv6_first(v)
    }

    // ------------------------------------------------------------ connecting

    /// Connections for the call `token` from `key` will arrive on the
    /// receiver, from `dispatch` and from `direct`.
    pub(super) fn expect(&self, token: u64, key: [u8; 32]) -> mpsc::Receiver<Conn> {
        let (tx, rx) = mpsc::channel();
        self.pending.lock().unwrap().insert(token, (key, tx));
        rx
    }

    pub(super) fn forget(&self, token: u64) {
        self.pending.lock().unwrap().remove(&token);
    }

    /// Connects directly to `key` at `addrs` for the call `token`: dials
    /// each address and punches from `punch_from`, the local port of our
    /// connection to the router, while the other side does the same. The
    /// caller sends Open on the first connection it gets, the target takes
    /// the connection the caller sent Open on: both end up with the same
    /// one. `found` comes from `expect`, called before the other side could
    /// know where we are.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn direct(
        &self,
        token: u64,
        kind: SessionKind,
        key: [u8; 32],
        addrs: Vec<SocketAddr>,
        punch_from: Option<u16>,
        caller: bool,
        found: mpsc::Receiver<Conn>,
    ) -> Result<Conn> {
        let Some(found_tx) = self.pending.lock().unwrap().get(&token).map(|(_, t)| t.clone()) else {
            bail!("the call ended");
        };
        let open = Frame::Open { kind, token };
        let done = Arc::new(AtomicBool::new(false));
        let end = Instant::now() + PUNCH_TIME;
        let mut tried = Vec::new();
        for addr in addrs {
            if tried.contains(&addr) || !self.allowed(&addr.ip()) {
                continue;
            }
            tried.push(addr);
            let ways: Vec<Option<u16>> = std::iter::once(None).chain(punch_from.map(Some)).collect();
            for port in ways {
                let (node, found_tx, open, done) =
                    (self.self_arc(), found_tx.clone(), open.clone(), Arc::clone(&done));
                thread::spawn(move || {
                    let got = match port {
                        // Dial until it works, the other side may not be
                        // ready yet.
                        None => loop {
                            if done.load(Ordering::Relaxed) || Instant::now() > end {
                                return;
                            }
                            if let Ok(c) = dial(addr, None, Duration::from_secs(1))
                                .and_then(|s| node.hs_out(s, Some(key)))
                            {
                                break c;
                            }
                            thread::sleep(Duration::from_millis(200));
                        },
                        Some(p) => match node.punched(p, addr, key) {
                            Ok(c) => c,
                            Err(_) => return,
                        },
                    };
                    let mut conn = got;
                    if caller {
                        let _ = found_tx.send(conn);
                        return;
                    }
                    // The target opened this one: it greets with Open and
                    // keeps it only if the caller answers with its own.
                    if port.is_none() && conn.tx.send(&open).is_err() {
                        return;
                    }
                    let _ = conn.rx.get_ref().set_read_timeout(Some(HANDSHAKE_TIMEOUT));
                    if let Ok(Frame::Open { token: t, .. }) = conn.rx.recv()
                        && t == token
                    {
                        let _ = conn.rx.get_ref().set_read_timeout(None);
                        let _ = found_tx.send(conn);
                    }
                });
            }
        }
        drop(found_tx);
        let got = found.recv_timeout(PUNCH_TIME + HANDSHAKE_TIMEOUT);
        done.store(true, Ordering::Relaxed);
        self.forget(token);
        // Late connections are closed: the other side did not pick them.
        thread::spawn(move || {
            for mut c in found.iter() {
                let _ = c.tx.send(&Msg::Close("another connection won".into()));
            }
        });
        let mut conn = got.map_err(|_| anyhow!("{NO_DIRECT}"))?;
        if caller {
            conn.tx.send(&open)?;
        }
        Ok(conn)
    }

    /// Simultaneous connect from `local_port`. The smaller key runs the
    /// handshake as initiator.
    pub(super) fn punched(&self, local_port: u16, remote: SocketAddr, key: [u8; 32]) -> Result<Conn> {
        let s = punch(local_port, remote)?;
        if self.me_key() < key { self.hs_out(s, Some(key)) } else { self.check_key(self.hs_in(s)?, key) }
    }

    pub(super) fn check_key(&self, conn: Conn, key: [u8; 32]) -> Result<Conn> {
        if conn.peer.key.as_bytes() != &key {
            bail!("a different node answered");
        }
        Ok(conn)
    }

    pub(super) fn confirm_first(&self, peer: &Peer, confirm: impl FnOnce(&Peer) -> bool) -> Result<()> {
        let changed = || {
            anyhow!(
                "WARNING: {} only looks like the {} you talked with before: same name and digits, \
                 another key ({}). It may be an attack.",
                self.display(peer),
                peer.name,
                fingerprint(&peer.key)
            )
        };
        match self.seen(peer) {
            Seen::Same => Ok(()),
            Seen::Changed => Err(changed()),
            Seen::New if confirm(peer) => match self.remember_key(&peer.name, &peer.key)? {
                Seen::Changed => Err(changed()),
                _ => Ok(()),
            },
            Seen::New => bail!("not trusted"),
        }
    }
}

/// What the caller is told when no direct connection gets through.
pub const NO_DIRECT: &str = "no direct connection possible";

fn ipv6_first(mut v: Vec<SocketAddr>) -> Vec<SocketAddr> {
    v.sort_by_key(|a| !a.is_ipv6());
    v.truncate(crate::wire::MAX_ADDRS);
    v
}

/// Waits for a router's answer on a call session, giving up when `alive`
/// turns false. Only peeks until the answer arrives: a frame is never cut.
fn wait_reply(c: &mut Conn, alive: &dyn Fn() -> bool) -> Result<Reply> {
    let start = Instant::now();
    loop {
        if !alive() {
            bail!("gave up");
        }
        if start.elapsed() > CALL_WAIT {
            bail!("no answer from the router");
        }
        match peek(c.rx.get_ref()) {
            Peek::Quiet => thread::sleep(Duration::from_millis(200)),
            Peek::Closed => bail!("the router closed the call"),
            Peek::Data => break,
        }
    }
    c.rx.get_ref().set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
    Ok(match c.rx.recv()? {
        Frame::Connect { key, addrs, .. } => Reply::Connect { key, addrs },
        Frame::CallFailed { reason, .. } => Reply::Failed(reason),
        _ => bail!("unexpected answer from the router"),
    })
}

/// Waits for the reply a link thread passes on.
fn wait_channel(reply: &mpsc::Receiver<Reply>, alive: &dyn Fn() -> bool) -> Result<Reply> {
    let start = Instant::now();
    loop {
        match reply.recv_timeout(Duration::from_millis(200)) {
            Ok(r) => return Ok(r),
            Err(mpsc::RecvTimeoutError::Disconnected) => bail!("the link closed"),
            Err(_) if !alive() => bail!("gave up"),
            Err(_) if start.elapsed() > CALL_WAIT => bail!("no answer from the router"),
            Err(_) => {}
        }
    }
}
