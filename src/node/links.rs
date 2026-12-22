//! Links kept open by nodes behind NAT to routers. Gossip, presence and
//! calls travel over them (SPEC.md 6).

use super::*;

impl Node {
    /// A user keeps `WANTED_LINKS` links, at least one in each address
    /// family it has when such a router is known. A router reachable in one
    /// family only keeps one link in the other, so nodes of that family can
    /// still reach it.
    pub(super) fn maintain_links(&self) {
        let (have, direct) = {
            let me = self.me.lock().unwrap();
            let have = [0, 1].map(|f| me.reach[f].observed.is_some());
            let direct = [0, 1].map(|f| me.reach[f].ok == Some(true));
            (have, direct)
        };
        let router = self.cfg.mode == Mode::Direct || direct.iter().any(|d| *d);
        // Families we need links in, and how many links in all.
        let (need, wanted) = if self.cfg.mode == Mode::Direct {
            ([false, false], 0)
        } else if router {
            let need = [0, 1].map(|f| have[f] && !direct[f]);
            (need, need.iter().filter(|n| **n).count())
        } else {
            (have, WANTED_LINKS)
        };
        {
            let mut links = self.links_out.lock().unwrap();
            links.retain(|_, l| {
                let keep = !router || need[usize::from(l.v6)];
                if !keep {
                    l.alive.store(false, Ordering::Relaxed);
                }
                keep
            });
        }
        let t = now();
        self.refused.lock().unwrap().retain(|_, until| *until > t);
        let candidates = self.ants.lock().unwrap().sample_direct(WANTED_LINKS * 4, true, t);
        for pass_missing_family in [true, false] {
            for rec in &candidates {
                let (count, fams) = {
                    let links = self.links_out.lock().unwrap();
                    let mut fams = [false; 2];
                    for l in links.values() {
                        fams[usize::from(l.v6)] = true;
                    }
                    (links.len(), fams)
                };
                if count >= wanted {
                    return;
                }
                let key = *rec.key.as_bytes();
                if key == self.me_key()
                    || self.links_out.lock().unwrap().contains_key(&key)
                    || self.refused.lock().unwrap().contains_key(&key)
                {
                    continue;
                }
                // First a router in a family we need and miss, then any.
                let addr = if pass_missing_family {
                    rec.direct().find(|a| need[usize::from(a.is_ipv6())] && !fams[usize::from(a.is_ipv6())])
                } else if router {
                    rec.direct().find(|a| need[usize::from(a.is_ipv6())])
                } else {
                    rec.direct().next()
                };
                let Some(addr) = addr else { continue };
                if let Err(e) = self.link_to(rec, addr) {
                    self.debug(&format!("link to {} failed: {e:#}", rec.name));
                }
            }
        }
    }

    /// Opens a link to a router. It counts only once the router answered
    /// the first Ping. Then two threads keep it: one pings, one reads.
    pub(super) fn link_to(&self, rec: &Record, addr: SocketAddr) -> Result<()> {
        let key = *rec.key.as_bytes();
        let mut c = self.reach_addr(addr, Some(key))?;
        c.tx.send(&Frame::Open { kind: SessionKind::Link, token: 0 })?;
        c.tx.send(&Msg::Ping)?;
        c.rx.get_ref().set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
        match c.rx.recv()? {
            Frame::Msg(Msg::Pong) => {}
            Frame::Msg(Msg::Close(why)) => {
                if why == TOO_MANY_LINKS || why == COLONY_FULL || why == TOO_MANY_FROM_HERE {
                    self.refused.lock().unwrap().insert(key, now() + REFUSED_HOLD);
                }
                if why == COLONY_FULL {
                    self.shut_out.store(now(), Ordering::Relaxed);
                }
                bail!("refused: {why}");
            }
            _ => bail!("expected Pong"),
        }
        let local_port = c.tx.get_ref().local_addr()?.port();
        self.hosts.lock().unwrap().remember(key, addr, now());
        let alive = Arc::new(AtomicBool::new(true));
        let Established { tx, mut rx, peer, .. } = c;
        let tx: SharedTx = Arc::new(Mutex::new(tx));
        self.links_out.lock().unwrap().insert(
            key,
            LinkOut {
                alive: Arc::clone(&alive),
                tx: Arc::clone(&tx),
                local_port,
                v6: addr.is_ipv6(),
                announced: AtomicU64::new(0),
            },
        );
        self.shut_out.store(0, Ordering::Relaxed);
        self.log(&format!("linked to {}", rec.name));

        let ping_tx = Arc::clone(&tx);
        let ping_alive = Arc::clone(&alive);
        thread::spawn(move || {
            while ping_alive.load(Ordering::Relaxed) {
                thread::sleep(LINK_PING);
                if ping_tx.lock().unwrap().send(&Msg::Ping).is_err() {
                    break;
                }
            }
            let _ = ping_tx.lock().unwrap().get_ref().shutdown(std::net::Shutdown::Both);
        });

        let node = self.self_arc();
        let name = rec.name.clone();
        thread::spawn(move || {
            let _ = rx.get_ref().set_read_timeout(Some(LINK_TIMEOUT));
            while alive.load(Ordering::Relaxed) {
                match rx.recv() {
                    Ok(Frame::Msg(Msg::Ping)) => {
                        let _ = tx.lock().unwrap().send(&Msg::Pong);
                    }
                    Ok(Frame::Announce(b)) => node.learn(&b, &peer, Some(addr), Some(addr)),
                    Ok(Frame::Peers { cursor, more, records, .. }) => {
                        node.take_peers(key, cursor, records);
                        if more {
                            let _ = tx.lock().unwrap().send(&Frame::PeersRequest(cursor));
                        }
                    }
                    // Checked before the thread: a router that rings without
                    // end cannot start one each time.
                    Ok(Frame::Ring { kind, token, record })
                        if node.rings.lock().unwrap().len() < MAX_RINGS =>
                    {
                        let (n, tx) = (Arc::clone(&node), Arc::clone(&tx));
                        thread::spawn(move || n.link_ring(kind, token, record, tx, local_port));
                    }
                    Ok(Frame::RingCancel(token)) => {
                        if let Some(g) = node.rings.lock().unwrap().get(&token) {
                            g.store(true, Ordering::Relaxed);
                        }
                    }
                    Ok(Frame::Connect { token, key, addrs }) => {
                        if let Some(r) = node.replies.lock().unwrap().get(&token) {
                            let _ = r.send(calls::Reply::Connect { key, addrs });
                        }
                    }
                    Ok(Frame::CallFailed { token, reason }) => {
                        if let Some(r) = node.replies.lock().unwrap().get(&token) {
                            let _ = r.send(calls::Reply::Failed(reason));
                        }
                    }
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
            alive.store(false, Ordering::Relaxed);
            let mut links = node.links_out.lock().unwrap();
            if links.get(&key).is_some_and(|l| !l.alive.load(Ordering::Relaxed)) {
                links.remove(&key);
            }
            drop(links);
            node.log(&format!("link to {name} closed"));
        });
        Ok(())
    }
}
