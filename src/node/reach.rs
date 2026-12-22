//! How others reach this node: probe results and its own signed record.

use super::*;

impl Node {
    pub(super) fn needs_probe(&self, ip: IpAddr) -> bool {
        let mut me = self.me.lock().unwrap();
        let r = &mut me.reach[family(&ip)];
        match self.cfg.mode {
            Mode::Nat => false,
            Mode::Direct => {
                *r = Probe { observed: Some(ip), ok: Some(true), at: now() };
                false
            }
            Mode::Auto => {
                r.observed != Some(ip) || r.ok.is_none() || now().saturating_sub(r.at) > PROBE_EVERY
            }
        }
    }

    /// A user with links gossips over them and opens a gossip session, which
    /// carries the probe, only when a probe is due.
    pub(super) fn probe_due(&self) -> bool {
        if self.cfg.mode != Mode::Auto {
            return false;
        }
        let t = now();
        let me = self.me.lock().unwrap();
        me.reach.iter().all(|r| r.observed.is_none())
            || me
                .reach
                .iter()
                .any(|r| r.observed.is_some() && (r.ok.is_none() || t.saturating_sub(r.at) > PROBE_EVERY))
    }

    /// A handshake we started came back to us at `addr`, as when a seed
    /// names this very node. A public address and the port we are reached
    /// at count as a probe that passed: a lone router with itself as seed
    /// has nobody else to probe it. A probe by another node that failed in
    /// the last `PROBE_EVERY` wins, since it saw the way in from outside.
    pub(super) fn reached_itself(&self, addr: SocketAddr) {
        let ip = addr.ip();
        // A seed such as localhost names this machine, not the way in from
        // the internet. Test colonies live on loopback, so there it counts.
        let loopback = ip.is_loopback() && !cfg!(test);
        if self.cfg.mode == Mode::Nat || is_private(&ip) || loopback || addr.port() != self.public_port(&ip) {
            return;
        }
        let t = now();
        let mut me = self.me.lock().unwrap();
        let r = &mut me.reach[family(&ip)];
        let refused = r.observed == Some(ip) && r.ok == Some(false) && t.saturating_sub(r.at) <= PROBE_EVERY;
        if refused {
            return;
        }
        let new = r.observed != Some(ip) || r.ok != Some(true);
        *r = Probe { observed: Some(ip), ok: Some(true), at: t };
        drop(me);
        if new {
            let fam = if ip.is_ipv6() { "IPv6" } else { "IPv4" };
            self.log(&format!("{fam} reachability: true (this node answered at its own address)"));
        }
    }

    /// A node with a public address on its interface learns it from the
    /// connections it accepts. Only trusted without a probe in direct mode.
    pub(super) fn saw_local(&self, ip: IpAddr) {
        if self.cfg.mode != Mode::Direct || is_private(&ip) {
            return;
        }
        let mut me = self.me.lock().unwrap();
        let r = &mut me.reach[family(&ip)];
        if r.observed.is_none() {
            *r = Probe { observed: Some(ip), ok: Some(true), at: now() };
        }
    }

    pub(super) fn wanted_endpoints(&self) -> Vec<Endpoint> {
        let me = self.me.lock().unwrap();
        let direct: Vec<Endpoint> = me
            .reach
            .iter()
            .filter(|r| r.ok == Some(true))
            .filter_map(|r| r.observed.map(|ip| Endpoint::Direct(SocketAddr::new(ip, self.public_port(&ip)))))
            .collect();
        drop(me);
        // A router lists its addresses, and a link only for a family it
        // cannot be reached in. A user lists only its links.
        let via = self
            .links_out
            .lock()
            .unwrap()
            .keys()
            .take(WANTED_LINKS)
            .map(|k| Endpoint::Via(*k))
            .collect::<Vec<_>>();
        direct.into_iter().chain(via).take(crate::record::MAX_ENDPOINTS).collect()
    }

    /// Signs a new record when the endpoints change or it gets old.
    pub(super) fn refresh_record(&self) -> Vec<u8> {
        let endpoints = self.wanted_endpoints();
        let mut flags = self.flags();
        if self.leaving.load(Ordering::Relaxed) {
            flags |= FLAG_OFFLINE;
        }
        // A router vouches for the users linked to it (SPEC.md 6, Presence).
        let mut linked: Vec<[u8; 16]> = if endpoints.iter().any(|e| matches!(e, Endpoint::Direct(_))) {
            self.links_in.lock().unwrap().keys().map(crate::identity::id_of).collect()
        } else {
            Vec::new()
        };
        linked.sort_unstable();
        linked.truncate(crate::record::MAX_LINKED);
        // A router refreshes to show it is there. A user's presence comes
        // from its routers: it signs again only on a change or before its
        // record expires.
        let router = endpoints.iter().any(|e| matches!(e, Endpoint::Direct(_)));
        let every = if router { RECORD_REFRESH } else { RECORD_LIFE - USER_REFRESH_LEFT };
        let t = now();
        let mut me = self.me.lock().unwrap();
        let age = t.saturating_sub(me.issued);
        // Tests sign at once, LINKED_REFRESH is 0 there.
        #[allow(clippy::absurd_extreme_comparisons)]
        let links_wait = age < LINKED_REFRESH;
        let name = self.name();
        if let Some(r) = &me.record
            && me.endpoints == endpoints
            && me.flags == flags
            && me.name == name
            && (me.linked == linked || links_wait)
            && age < every
        {
            return r.clone();
        }
        // Others refuse a second record within the gap: a change waits for
        // it, a goodbye does not.
        if let Some(r) = &me.record
            && age < self.cfg.record_gap
            && flags & FLAG_OFFLINE == 0
        {
            return r.clone();
        }
        // Strictly newer than the last one, or others would keep the old.
        let t = t.max(me.issued + 1);
        let rec = Record {
            key: self.id.public().clone(),
            name: name.clone(),
            country: self.cfg.country.clone(),
            flags,
            endpoints: endpoints.clone(),
            linked: linked.clone(),
            issued: t,
            expires: t + RECORD_LIFE,
            extensions: Vec::new(),
        };
        let bytes = rec.sign(&self.cfg.network, &self.id);
        me.record = Some(bytes.clone());
        me.endpoints = endpoints;
        me.flags = flags;
        me.name = name;
        me.linked = linked;
        me.issued = t;
        bytes
    }

    /// Our record for gossip, unless this node is unlisted.
    pub(super) fn public_record(&self) -> Option<Vec<u8>> {
        self.cfg.listed.then(|| self.refresh_record())
    }

    /// The port others reach us at in the family of `ip`: the one our
    /// gateway forwards, or the one we listen to.
    pub(super) fn public_port(&self, ip: &IpAddr) -> u16 {
        match (ip, &*self.mapping.lock().unwrap()) {
            (IpAddr::V4(_), Some(m)) => m.external_port,
            _ => self.port,
        }
    }

    /// The address our gateway forwards to us, when it told it.
    pub(super) fn mapped_addr(&self) -> Option<SocketAddr> {
        self.mapping.lock().unwrap().as_ref().and_then(crate::portmap::public_addr).map(SocketAddr::V4)
    }

    /// Asks the gateway to forward our port and keeps the mapping alive
    /// (SPEC.md 6, Reachability). A new port sends the next gossip round
    /// to probe again.
    pub(super) fn keep_port_mapped(self: Arc<Self>) {
        let mut next = Instant::now();
        let mut failed_before = false;
        loop {
            while Instant::now() < next {
                if self.unmapped.load(Ordering::Relaxed) {
                    return;
                }
                thread::sleep(Duration::from_secs(1));
            }
            let old = self.mapping.lock().unwrap().clone();
            let got = match &old {
                Some(m) => crate::portmap::renew(m, MAP_LIFETIME)
                    .or_else(|_| crate::portmap::map(self.port, MAP_LIFETIME)),
                None => crate::portmap::map(self.port, MAP_LIFETIME),
            };
            if self.unmapped.load(Ordering::Relaxed) {
                if let Ok(m) = got {
                    crate::portmap::unmap(&m);
                }
                return;
            }
            match got {
                Ok(m) => {
                    failed_before = false;
                    let changed = old
                        .as_ref()
                        .is_none_or(|o| o.external_port != m.external_port || o.external_ip != m.external_ip);
                    if changed {
                        let shown = crate::portmap::public_addr(&m)
                            .map_or_else(|| format!("port {}", m.external_port), |a| a.to_string());
                        self.log(&format!("{} forwards {} to port {}", m.how.name(), shown, self.port));
                        self.me.lock().unwrap().reach[0].ok = None;
                        *self.mapping.lock().unwrap() = Some(m.clone());
                        // Probe the new port now rather than at the next tick.
                        let n = Arc::clone(&self);
                        thread::spawn(move || n.gossip_round());
                    }
                    // Renew at half the lifetime, a permanent one every hour.
                    let half = if m.lifetime == 0 { 3600 } else { u64::from(m.lifetime / 2).max(60) };
                    next = Instant::now() + Duration::from_secs(half);
                    *self.mapping.lock().unwrap() = Some(m);
                }
                Err(e) => {
                    if old.is_some() || !failed_before {
                        self.log(&format!("the gateway does not forward our port: {e:#}"));
                    }
                    failed_before = true;
                    if old.is_some() {
                        *self.mapping.lock().unwrap() = None;
                        self.me.lock().unwrap().reach[0].ok = None;
                    }
                    next = Instant::now() + MAP_RETRY;
                }
            }
        }
    }

    /// Removes the port mapping, on the way out.
    pub(super) fn unmap_port(&self) {
        self.unmapped.store(true, Ordering::Relaxed);
        if let Some(m) = self.mapping.lock().unwrap().take() {
            crate::portmap::unmap(&m);
        }
    }
}
