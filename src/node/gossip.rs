//! Gossip sessions, reachability probes and the maintenance round (SPEC.md 6).

use super::*;

impl Node {
    /// A record we may keep, decoded once: its signature is the costly
    /// part. In local mode every address in it must be local.
    pub(super) fn checked_record(&self, bytes: &[u8]) -> Result<Record> {
        let rec = Record::decode(bytes, &self.cfg.network)?;
        if self.cfg.local_only && !rec.direct().all(|a| is_local(&a.ip())) {
            bail!("it has an address outside the local network");
        }
        Ok(rec)
    }

    /// Another copy of this identity online signs a newer record with
    /// different addresses. Only once we signed one: before, or in a node
    /// that is not listed, a record of ours is one of an earlier run.
    fn check_own_record(&self, rec: &Record) {
        if rec.key.as_bytes() == &self.me_key() {
            let other = {
                let me = self.me.lock().unwrap();
                me.record.is_some() && rec.issued > me.issued && rec.endpoints != me.endpoints
            };
            if other {
                self.note_conflict("a newer signed record of this node names other addresses");
            }
        }
    }

    /// Adds a record. It is marked as confirmed when it belongs to the node
    /// at the other end and its addresses match what we saw.
    pub(super) fn learn(
        &self,
        bytes: &[u8],
        peer: &Peer,
        seen: Option<SocketAddr>,
        dialed: Option<SocketAddr>,
    ) {
        let t = now();
        let confirms = |rec: &Record| {
            rec.key == peer.key
                && (rec.via().next().is_some()
                    || rec.direct().any(|a| Some(a) == dialed || seen.is_some_and(|s| s.ip() == a.ip())))
        };
        // The record we already hold, as a peer announces it at every
        // session: it may confirm it, nothing else to check.
        {
            let mut ants = self.ants.lock().unwrap();
            if let Some(e) = ants.holding(bytes) {
                let (key, confirmed) = (*e.rec.key.as_bytes(), confirms(&e.rec));
                if confirmed && e.rec.fresh(t) {
                    ants.verify(&key, t);
                }
                return;
            }
        }
        let rec = match self.checked_record(bytes) {
            Ok(r) => r,
            Err(e) => return self.debug(&format!("record refused: {e:#}")),
        };
        self.check_own_record(&rec);
        let (key, confirmed) = (*rec.key.as_bytes(), confirms(&rec));
        let mut ants = self.ants.lock().unwrap();
        if let Err(e) = ants.add_decoded(rec, bytes, t) {
            drop(ants);
            return self.debug(&format!("record refused: {e:#}"));
        }
        if confirmed {
            ants.verify(&key, t);
        }
    }

    pub(super) fn serve_gossip(&self, mut conn: Conn, addr: Option<SocketAddr>) -> Result<()> {
        conn.rx.get_ref().set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
        let mut probed = false;
        // A peer that keeps asking cannot hold the thread for ever.
        for _ in 0..MAX_GOSSIP_FRAMES {
            match conn.rx.recv()? {
                Frame::Announce(b) => self.learn(&b, &conn.peer, addr, None),
                Frame::PeersRequest(cursor) => self.answer_peers(&mut conn.tx, cursor, addr)?,
                Frame::Probe { port } if !probed => {
                    probed = true;
                    let ok = match addr {
                        Some(a) => self.probe_back(SocketAddr::new(a.ip(), port), *conn.peer.key.as_bytes()),
                        None => false,
                    };
                    conn.tx.send(&Frame::ProbeResult { ok })?;
                }
                Frame::Msg(Msg::Ping) => conn.tx.send(&Msg::Pong)?,
                Frame::Msg(Msg::Close(_)) => return Ok(()),
                _ => {}
            }
        }
        Ok(())
    }

    /// Our record, then the records the asker misses since `cursor`.
    pub(super) fn answer_peers(
        &self,
        tx: &mut Sender<TcpStream>,
        cursor: u64,
        addr: Option<SocketAddr>,
    ) -> Result<()> {
        if let Some(r) = self.public_record() {
            tx.send(&Frame::Announce(r))?;
        }
        let b = self.ants.lock().unwrap().since(cursor, now());
        let observed = addr.map(|a| a.to_string()).unwrap_or_default();
        tx.send(&Frame::Peers { observed, cursor: b.cursor, more: b.more, records: b.records })
    }

    /// Takes the records of a Peers answer from `from` and keeps its cursor.
    pub(super) fn take_peers(&self, from: [u8; 32], cursor: u64, records: Vec<Vec<u8>>) {
        let t = now();
        // Records we hold already need nothing. The others are checked
        // before the lock: the signatures take time.
        let new: Vec<&Vec<u8>> = {
            let ants = self.ants.lock().unwrap();
            records.iter().filter(|r| ants.holding(r).is_none()).collect()
        };
        let good: Vec<(Record, &Vec<u8>)> =
            new.into_iter().filter_map(|r| self.checked_record(r).ok().map(|rec| (rec, r))).collect();
        let mut ants = self.ants.lock().unwrap();
        for (rec, bytes) in good {
            self.check_own_record(&rec);
            let _ = ants.add_decoded(rec, bytes, t);
        }
        drop(ants);
        self.hosts.lock().unwrap().set_cursor(&from, cursor);
    }

    /// Tries to reach the asker at its own address only, never elsewhere.
    pub(super) fn probe_back(&self, addr: SocketAddr, key: [u8; 32]) -> bool {
        let Ok(mut c) = self.reach_addr(addr, Some(key)) else { return false };
        let ok = c.tx.send(&Frame::Open { kind: SessionKind::Gossip, cols: 0, rows: 0, token: 0 }).is_ok();
        let _ = c.tx.send(&Msg::Close("probe".into()));
        ok
    }

    /// One gossip round with a node, plus a reachability probe when due.
    pub(super) fn gossip_with(&self, addr: SocketAddr, expect: Option<[u8; 32]>) -> Result<()> {
        let mut c = self.reach_addr(addr, expect)?;
        c.rx.get_ref().set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
        c.tx.send(&Frame::Open { kind: SessionKind::Gossip, cols: 0, rows: 0, token: 0 })?;
        if let Some(r) = self.public_record() {
            c.tx.send(&Frame::Announce(r))?;
        }
        let key = *c.peer.key.as_bytes();
        if key != self.me_key() {
            self.hosts.lock().unwrap().remember(key, addr, now());
        }
        c.tx.send(&Frame::PeersRequest(self.hosts.lock().unwrap().cursor(&key)))?;
        let observed = loop {
            match c.rx.recv()? {
                Frame::Announce(b) => self.learn(&b, &c.peer, Some(addr), Some(addr)),
                Frame::Peers { observed, cursor, more, records } => {
                    self.take_peers(key, cursor, records);
                    if more {
                        c.tx.send(&Frame::PeersRequest(cursor))?;
                        continue;
                    }
                    break observed.parse::<SocketAddr>().ok().map(|a| a.ip());
                }
                _ => {}
            }
        };
        if let Some(ip) = observed
            && self.needs_probe(ip)
        {
            c.tx.send(&Frame::Probe { port: self.public_port(&ip) })?;
            let ok = loop {
                match c.rx.recv()? {
                    Frame::ProbeResult { ok } => break ok,
                    _ => continue,
                }
            };
            let mut me = self.me.lock().unwrap();
            me.reach[family(&ip)] = Probe { observed: Some(ip), ok: Some(ok), at: now() };
            drop(me);
            self.log(&format!("{} reachability: {}", if ip.is_ipv6() { "IPv6" } else { "IPv4" }, ok));
        }
        let _ = c.tx.send(&Msg::Close("done".into()));
        Ok(())
    }

    /// Gives our record to one node. Its answer to PeersRequest shows that
    /// the record arrived, the records in it are not needed.
    fn announce_to(&self, addr: SocketAddr, key: Option<[u8; 32]>, record: Vec<u8>) -> Result<()> {
        let mut c = self.reach_addr(addr, key)?;
        c.rx.get_ref().set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
        c.tx.send(&Frame::Open { kind: SessionKind::Gossip, cols: 0, rows: 0, token: 0 })?;
        c.tx.send(&Frame::Announce(record))?;
        // Only the answer matters. The cursor we keep for this node asks
        // for the fewest records.
        let cursor = key.map_or(0, |k| self.hosts.lock().unwrap().cursor(&k));
        c.tx.send(&Frame::PeersRequest(cursor))?;
        while !matches!(c.rx.recv()?, Frame::Peers { .. }) {}
        let _ = c.tx.send(&Msg::Close("done".into()));
        Ok(())
    }

    /// Quitting: signs a record that says offline and gives it to our
    /// neighbours, a few public nodes and the address book, so others stop offering us at
    /// once instead of after `ONLINE`. Waits at most `wait`.
    pub fn goodbye(&self, wait: Duration) {
        self.unmap_port();
        if !self.cfg.listed {
            return;
        }
        self.leaving.store(true, Ordering::Relaxed);
        let record = self.refresh_record();
        self.announce_over_links();
        let t = now();
        let mut targets: Vec<(SocketAddr, Option<[u8; 32]>)> = Vec::new();
        {
            let ants = self.ants.lock().unwrap();
            let near = self.links_out.lock().unwrap().keys().copied().collect::<Vec<_>>();
            for k in near {
                if let Some(a) = ants.get(&k).and_then(|e| e.rec.direct().next()) {
                    targets.push((a, Some(k)));
                }
            }
            for rec in ants.sample_direct(GOSSIP_FANOUT * 2, true, t) {
                let k = *rec.key.as_bytes();
                if let Some(a) = rec.direct().next()
                    && !targets.iter().any(|(_, x)| *x == Some(k))
                {
                    targets.push((a, Some(k)));
                }
            }
        }
        for (k, a) in self.hosts.lock().unwrap().sample(GOSSIP_FANOUT, t) {
            if !targets.iter().any(|(_, x)| *x == Some(k)) {
                targets.push((a, Some(k)));
            }
        }
        let (done_tx, done) = mpsc::channel();
        let n = targets.len();
        for (addr, key) in targets {
            let (node, record, done_tx) = (self.self_arc(), record.clone(), done_tx.clone());
            thread::spawn(move || {
                let _ = node.announce_to(addr, key, record);
                let _ = done_tx.send(());
            });
        }
        let end = Instant::now() + wait;
        for _ in 0..n {
            let left = end.saturating_duration_since(Instant::now());
            if done.recv_timeout(left).is_err() {
                break;
            }
        }
    }

    /// One round: gossip, probes, links and saving. Runs every minute.
    pub fn tick(&self) {
        let t = now();
        self.ants.lock().unwrap().prune(t);

        // A user with links gossips over one of them, in turn. It opens a
        // gossip session only when a probe is due.
        let mut reached = Vec::new();
        if self.probe_due() || !self.pull_over_link() {
            reached = self.gossip_round();
        }

        let before = self.me.lock().unwrap().endpoints.clone();
        self.maintain_links();
        self.refresh_record();
        self.announce_over_links();
        if self.cfg.listed && self.me.lock().unwrap().endpoints != before {
            // The endpoints changed, often because this round taught us
            // our address. Tell the nodes we just met now instead of at the
            // next round, so the new way to reach us spreads at once. Our
            // routers heard it over the links.
            let mut told = Vec::new();
            for (addr, key) in reached {
                if !told.contains(&addr) {
                    told.push(addr);
                    let _ = self.gossip_with(addr, key);
                }
            }
        }
        let t = now();
        let _ = self.ants.lock().unwrap().save(&self.dir.join("ants.cache"), t);
        let mut hosts = self.hosts.lock().unwrap();
        hosts.prune(t);
        let _ = hosts.save(&self.dir.join("hosts.cache"), t);
    }

    /// Gossip sessions with up to `GOSSIP_FANOUT` routers: known ones first,
    /// then the address book. The seeds only when fewer than
    /// `GOSSIP_FANOUT` of those answered, so a node that was off for days
    /// does not need them. Returns the nodes reached.
    pub(super) fn gossip_round(&self) -> Vec<(SocketAddr, Option<[u8; 32]>)> {
        let t = now();
        let mut targets: Vec<(SocketAddr, Option<[u8; 32]>)> = Vec::new();
        let known = self.ants.lock().unwrap().sample_direct(GOSSIP_FANOUT, false, t);
        for rec in &known {
            if let Some(a) = rec.direct().next() {
                targets.push((a, Some(*rec.key.as_bytes())));
            }
        }
        if targets.len() < GOSSIP_FANOUT {
            let book = self.hosts.lock().unwrap().sample(GOSSIP_FANOUT, t);
            for (key, addr) in book {
                if targets.len() < GOSSIP_FANOUT && !targets.iter().any(|(_, k)| *k == Some(key)) {
                    targets.push((addr, Some(key)));
                }
            }
        }
        let mut reached = Vec::new();
        for (addr, key) in targets {
            if key == Some(self.me_key()) {
                continue;
            }
            match self.gossip_with(addr, key) {
                Ok(()) => reached.push((addr, key)),
                Err(e) => self.debug(&format!("gossip failed: {e:#}")),
            }
        }
        if reached.len() < GOSSIP_FANOUT {
            for seed in &self.cfg.seeds {
                let addr = with_port(seed, DEFAULT_PORT);
                let Some(a) = addr.to_socket_addrs().ok().and_then(|mut i| i.next()) else {
                    self.log(&format!("seed {seed} has no address"));
                    continue;
                };
                if reached.iter().any(|(r, _)| *r == a) {
                    continue;
                }
                match self.gossip_with(a, None) {
                    Ok(()) => reached.push((a, None)),
                    // A seed that names this very node.
                    Err(e) if e.is::<DialledItself>() => self.debug(&format!("seed {seed} is this node")),
                    Err(e) => self.log(&format!("gossip with seed {seed} failed: {e:#}")),
                }
            }
        }
        reached
    }

    /// Asks one of our links, in turn, for the records we miss. The answer
    /// arrives in the link's own thread. False when we hold no link.
    fn pull_over_link(&self) -> bool {
        let live: Vec<([u8; 32], SharedTx)> = self
            .links_out
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, l)| l.alive.load(Ordering::Relaxed))
            .map(|(k, l)| (*k, Arc::clone(&l.tx)))
            .collect();
        if live.is_empty() {
            return false;
        }
        let (key, tx) = &live[self.pull_next.fetch_add(1, Ordering::Relaxed) % live.len()];
        let cursor = self.hosts.lock().unwrap().cursor(key);
        tx.lock().unwrap().send(&Frame::PeersRequest(cursor)).is_ok()
    }

    /// Gives our record to every router we are linked to when it changed
    /// since we last gave it.
    pub(super) fn announce_over_links(&self) {
        let Some(record) = self.public_record() else { return };
        let issued = self.me.lock().unwrap().issued;
        for l in self.links_out.lock().unwrap().values() {
            if l.alive.load(Ordering::Relaxed)
                && l.announced.swap(issued, Ordering::Relaxed) != issued
                && l.tx.lock().unwrap().send(&Frame::Announce(record.clone())).is_err()
            {
                l.announced.store(0, Ordering::Relaxed);
            }
        }
    }
}
