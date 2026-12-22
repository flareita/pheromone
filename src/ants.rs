//! The colony: records of known nodes. Names are labels: two nodes may
//! share one, the key tells them apart.

use crate::identity::id_of;
use crate::record::{FLAG_OFFLINE, Record, hex};
use anyhow::Result;
use std::collections::{HashMap, HashSet};
use std::path::Path;

/// Active nodes a colony holds by default. Past them a new node waits for
/// a seat, those already in stay.
pub const MAX_ANTS: usize = 1000;
/// Why a router refuses a new node, and what it tells it.
pub const COLONY_FULL: &str = "colony is full";

/// Seconds between two records of one node, by their `issued`: a newer
/// record that comes sooner is refused, unless it says goodbye. One node
/// cannot flood the colony with records.
#[cfg(not(any(test, feature = "test-util")))]
pub const RECORD_GAP: u64 = 60;
#[cfg(any(test, feature = "test-util"))]
pub const RECORD_GAP: u64 = 0;
pub const MAX_SHARED: usize = 64;
/// Bytes of records that fit in one Peers message with room to spare.
const PEERS_BUDGET: usize = crate::wire::MAX_PLAIN - 1024;
/// A router whose newest record is older than this is shown offline, and
/// so are the users only it vouched for.
pub const ONLINE: u64 = 20 * 60;
/// A cursor is the table's epoch in the high bits and a sequence number in
/// the low ones. A new epoch, after a restart, tells askers to start over.
const SEQ_BITS: u32 = 40;
const SEQ_MASK: u64 = (1 << SEQ_BITS) - 1;
/// How far the sequence jumps when a saved table is loaded. Cursors handed
/// out between the last save and the stop stay below it: far more than
/// the changes of the minute between two saves.
const SEQ_GAP: u64 = 1 << 24;
/// When only times changed, such as the last confirmation of a node or
/// announcement of a name, the table is saved at most this often.
const RESAVE: u64 = 3600;

pub struct Entry {
    pub rec: Record,
    pub bytes: Vec<u8>,
    /// Last time we completed a handshake that confirms this record, 0 never.
    pub verified: u64,
    /// When the record became shareable here, in arrival order: what an
    /// incremental Peers answer is cut on.
    seq: u64,
}

impl Entry {
    /// A record with addresses spreads only once we confirmed it ourselves.
    /// One with only `via` endpoints holds no address and spreads at once.
    fn shareable(&self) -> bool {
        self.verified > 0 || self.rec.direct().next().is_none()
    }
}

/// An answer to PeersRequest.
pub struct Batch {
    pub records: Vec<Vec<u8>>,
    pub cursor: u64,
    pub more: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Added {
    New,
    Updated,
    Old,
    Mine,
}

pub struct Ants {
    me: [u8; 32],
    /// The network the records must belong to.
    net: String,
    /// The work their keys must have.
    bits: u32,
    entries: HashMap<[u8; 32], Entry>,
    /// Seconds a node waits between two records, see `RECORD_GAP`.
    pub(crate) record_gap: u64,
    /// Active nodes the colony holds, see `MAX_ANTS`.
    pub(crate) max_ants: usize,
    epoch: u64,
    /// The last sequence number given to an entry.
    seq: u64,
    /// Something changed that must be saved at the next chance.
    dirty: bool,
    /// Only times changed since the last save: saved after `RESAVE`.
    touched: bool,
    /// When the table was last saved or loaded.
    saved_at: u64,
}

impl Ants {
    pub fn new(me: [u8; 32], net: &str, bits: u32) -> Ants {
        Ants {
            me,
            net: net.into(),
            bits,
            entries: HashMap::new(),
            record_gap: RECORD_GAP,
            max_ants: MAX_ANTS,
            epoch: new_epoch(),
            seq: 0,
            dirty: false,
            touched: false,
            saved_at: 0,
        }
    }

    fn next_seq(&mut self) -> u64 {
        self.seq += 1;
        self.seq
    }

    /// The entry holding exactly these record bytes. It needs no check
    /// again: decoding verifies a signature, the costly part.
    pub fn holding(&self, bytes: &[u8]) -> Option<&Entry> {
        self.entries.get(&crate::record::key_of(bytes)?).filter(|e| e.bytes == bytes)
    }

    /// Adds a record. Errors explain why it was refused.
    #[cfg(test)]
    pub fn add(&mut self, bytes: &[u8], now: u64) -> Result<Added> {
        self.add_decoded(Record::decode(bytes, &self.net, self.bits)?, bytes, now)
    }

    /// Like `add`, for a record the caller decoded with `decode`.
    pub fn add_decoded(&mut self, rec: Record, bytes: &[u8], now: u64) -> Result<Added> {
        let key = *rec.key.as_bytes();
        if key == self.me {
            return Ok(Added::Mine);
        }
        if !rec.fresh(now) {
            anyhow::bail!("expired record");
        }
        if let Some(e) = self.entries.get(&key) {
            if rec.issued <= e.rec.issued {
                return Ok(Added::Old);
            }
            if rec.issued < e.rec.issued + self.record_gap && rec.flags & FLAG_OFFLINE == 0 {
                anyhow::bail!("record too soon after the last one of {}", rec.name);
            }
        }
        // Full: a new node takes the seat of one that is not active, or
        // waits. The nodes already in stay.
        if !self.entries.contains_key(&key) && self.entries.len() >= self.max_ants {
            let idle = self.entries.iter().find(|(_, e)| !self.active(&e.rec, now)).map(|(k, _)| *k);
            match idle {
                Some(k) => {
                    self.entries.remove(&k);
                }
                None => anyhow::bail!("{COLONY_FULL}"),
            }
        }
        self.dirty = true;
        let seq = self.next_seq();
        let added = match self.entries.get_mut(&key) {
            Some(e) => {
                e.rec = rec;
                e.bytes = bytes.to_vec();
                e.seq = seq;
                Added::Updated
            }
            None => {
                self.entries.insert(key, Entry { rec, bytes: bytes.to_vec(), verified: 0, seq });
                Added::New
            }
        };
        Ok(added)
    }

    pub fn verify(&mut self, key: &[u8; 32], now: u64) {
        let Some(e) = self.entries.get(key) else { return };
        // Shareable from now on: askers past its old place must get it.
        let seq = if e.shareable() { e.seq } else { self.next_seq() };
        let e = self.entries.get_mut(key).expect("checked above");
        if e.verified == 0 {
            self.dirty = true;
        }
        self.touched = true;
        e.seq = seq;
        e.verified = now;
    }

    pub fn get(&self, key: &[u8; 32]) -> Option<&Entry> {
        self.entries.get(key)
    }

    /// The node whose fingerprint is `id`.
    pub fn by_id(&self, id: &[u8; 16]) -> Option<&Entry> {
        self.entries.iter().find(|(k, _)| k[..16] == id[..]).map(|(_, e)| e)
    }

    /// The fresh nodes called `name`.
    pub fn named(&self, name: &str, now: u64) -> Vec<&Entry> {
        self.entries.values().filter(|e| e.rec.name == name && e.rec.fresh(now)).collect()
    }

    /// The fresh nodes whose fingerprint starts with the hex digits
    /// `prefix`, in lower case.
    pub fn starting(&self, prefix: &str, now: u64) -> Vec<&Entry> {
        self.entries
            .iter()
            .filter(|(k, e)| e.rec.fresh(now) && hex(&k[..16]).starts_with(prefix))
            .map(|(_, e)| e)
            .collect()
    }

    /// How to show a node: `name@digits`, with more than `DIGITS` digits
    /// when another fresh node of that name starts with the same ones.
    pub fn handle(&self, name: &str, key: &[u8; 32], now: u64) -> String {
        let others: Vec<String> = self
            .entries
            .iter()
            .filter(|(k, e)| *k != key && e.rec.name == name && e.rec.fresh(now))
            .map(|(k, _)| hex(&k[..16]))
            .collect();
        crate::names::handle_with(name, key, digits_apart(&hex(&key[..16]), &others))
    }

    /// `handle` for every fresh node at once.
    pub fn handles(&self, now: u64) -> HashMap<[u8; 32], String> {
        let mut by_name: HashMap<&str, Vec<([u8; 32], String)>> = HashMap::new();
        for (k, e) in self.entries.iter().filter(|(_, e)| e.rec.fresh(now)) {
            by_name.entry(e.rec.name.as_str()).or_default().push((*k, hex(&k[..16])));
        }
        let mut out = HashMap::new();
        for (name, keys) in by_name {
            for (k, h) in &keys {
                let others: Vec<String> =
                    keys.iter().filter(|(o, _)| o != k).map(|(_, h)| h.clone()).collect();
                out.insert(*k, crate::names::handle_with(name, k, digits_apart(h, &others)));
            }
        }
        out
    }

    /// The shareable records that arrived after `cursor`, oldest first, as
    /// many as fit in one Peers message. An unknown cursor, such as 0 or
    /// one from before a restart, gets everything.
    pub fn since(&self, cursor: u64, now: u64) -> Batch {
        // A cursor past our last change comes from a table we lost.
        let from = match cursor & SEQ_MASK {
            s if cursor >> SEQ_BITS == self.epoch && s <= self.seq => s,
            _ => 0,
        };
        let mut v: Vec<&Entry> =
            self.entries.values().filter(|e| e.seq > from && e.shareable() && e.rec.fresh(now)).collect();
        v.sort_by_key(|e| e.seq);
        let (mut used, mut last, mut records) = (0, self.seq, Vec::new());
        let mut more = false;
        for e in v {
            used += e.bytes.len() + 4;
            if used > PEERS_BUDGET || records.len() == MAX_SHARED {
                more = true;
                break;
            }
            records.push(e.bytes.clone());
            last = e.seq;
        }
        if !more {
            last = self.seq;
        }
        Batch { records, cursor: self.epoch << SEQ_BITS | last, more }
    }

    /// Whether a node is online. A router says so itself with a record less
    /// than `ONLINE` old. A user is online while one of the routers it named
    /// is online and lists it as linked. `linked_here` holds the users
    /// linked to this node, for users that named us.
    pub fn online(&self, rec: &Record, t: u64, linked_here: &HashSet<[u8; 16]>) -> bool {
        if rec.flags & FLAG_OFFLINE != 0 || !rec.fresh(t) {
            return false;
        }
        if rec.direct().next().is_some() {
            return t.saturating_sub(rec.issued) < ONLINE;
        }
        let id = id_of(rec.key.as_bytes());
        rec.via().any(|k| {
            if k == self.me {
                return linked_here.contains(&id);
            }
            self.entries.get(&k).is_some_and(|r| {
                r.rec.flags & FLAG_OFFLINE == 0
                    && r.rec.direct().next().is_some()
                    && t.saturating_sub(r.rec.issued) < ONLINE
                    && r.rec.linked.contains(&id)
            })
        })
    }

    /// Whether a node holds a seat: online, or a user that names us as
    /// its router, which we vouch for ourselves.
    pub fn active(&self, rec: &Record, t: u64) -> bool {
        if rec.flags & FLAG_OFFLINE != 0 || !rec.fresh(t) {
            return false;
        }
        rec.via().any(|k| k == self.me) || self.online(rec, t, &HashSet::new())
    }

    /// The nodes holding a seat now.
    pub fn active_count(&self, t: u64) -> usize {
        self.entries.values().filter(|e| self.active(&e.rec, t)).count()
    }

    /// Whether every seat is taken.
    pub fn full(&self, t: u64) -> bool {
        self.active_count(t) >= self.max_ants
    }

    /// Random fresh nodes with a direct address, optionally only confirmed
    /// ones. Only the chosen records are copied: a router's can be large.
    pub fn sample_direct(&self, n: usize, verified_only: bool, now: u64) -> Vec<Record> {
        let candidates = self
            .entries
            .values()
            .filter(|e| e.rec.fresh(now) && e.rec.direct().next().is_some())
            .filter(|e| !verified_only || e.verified > 0);
        rand::seq::IteratorRandom::sample(candidates, &mut rand::rng(), n)
            .into_iter()
            .map(|e| e.rec.clone())
            .collect()
    }

    pub fn list(&self, now: u64) -> Vec<&Entry> {
        let mut v: Vec<_> = self.entries.values().filter(|e| e.rec.fresh(now)).collect();
        v.sort_by(|a, b| a.rec.name.cmp(&b.rec.name));
        v
    }

    pub fn prune(&mut self, now: u64) {
        let before = self.entries.len();
        self.entries.retain(|_, e| e.rec.fresh(now));
        if before != self.entries.len() {
            self.dirty = true;
        }
    }

    /// Saves the table when something changed since the last save, or
    /// only times did and the last save is `RESAVE` old. The epoch and the
    /// place of each record go with it so the cursors we gave out still
    /// hold after a restart.
    pub fn save(&mut self, path: &Path, now: u64) -> Result<()> {
        if !self.dirty && !(self.touched && now >= self.saved_at + RESAVE) {
            return Ok(());
        }
        let mut out = format!("e {} {}\n", self.epoch, self.seq);
        for e in self.entries.values() {
            out += &format!("r {} {} {}\n", hex(&e.bytes), e.verified, e.seq);
        }
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, out)?;
        std::fs::rename(tmp, path)?;
        (self.dirty, self.touched, self.saved_at) = (false, false, now);
        Ok(())
    }

    /// Loads a saved colony. Bad lines are skipped. A file that keeps the
    /// epoch keeps the cursors: the sequence goes on past `SEQ_GAP`, so the
    /// changes made after the last save, now lost, are never skipped. A file
    /// from before 1.2 holds no epoch and askers start over.
    pub fn load(&mut self, path: &Path, now: u64) {
        let Ok(text) = std::fs::read_to_string(path) else { return };
        self.saved_at = now;
        let mut kept: Option<(u64, u64)> = None;
        let mut placed = Vec::new();
        for line in text.lines() {
            let p: Vec<&str> = line.split(' ').collect();
            match p.as_slice() {
                ["e", epoch, seq] => {
                    if let (Ok(e), Ok(s)) = (epoch.parse::<u64>(), seq.parse::<u64>())
                        && e != 0
                        && e >> (64 - SEQ_BITS) == 0
                    {
                        kept = Some((e, s & SEQ_MASK));
                    }
                }
                ["r", bytes, verified, rest @ ..] if rest.len() <= 1 => {
                    let Some(b) = hexbytes(bytes) else { continue };
                    // A record of our own, from when this identity ran
                    // elsewhere, is not a node of the colony.
                    if let Ok(rec) = Record::decode(&b, &self.net, self.bits)
                        && rec.fresh(now)
                        && rec.key.as_bytes() != &self.me
                    {
                        let v = verified.parse().unwrap_or(0);
                        let saved = rest.first().and_then(|s| s.parse::<u64>().ok());
                        let seq = self.next_seq();
                        let key = *rec.key.as_bytes();
                        self.entries.insert(key, Entry { rec, bytes: b, verified: v, seq });
                        placed.push((key, saved));
                    }
                }
                _ => {}
            }
        }
        let Some((epoch, seq)) = kept else { return };
        let places = placed.iter().map(|(k, s)| s.filter(|s| *s <= seq).map(|s| (*k, s)));
        let Some(places) = places.collect::<Option<Vec<_>>>() else {
            return;
        };
        // Near the end of the sequence a new epoch starts, once.
        if seq + 2 * SEQ_GAP > SEQ_MASK {
            return;
        }
        for (k, s) in places {
            if let Some(e) = self.entries.get_mut(&k) {
                e.seq = s;
            }
        }
        self.epoch = epoch;
        self.seq = seq + SEQ_GAP;
    }
}

/// The digits that tell the fingerprint `mine` from `others`: `DIGITS`,
/// or more when one of them starts the same way.
fn digits_apart(mine: &str, others: &[String]) -> usize {
    let mut d = crate::names::DIGITS;
    while d < mine.len() && others.iter().any(|o| o[..d] == mine[..d]) {
        d += 1;
    }
    d
}

/// A random epoch: nonzero and below the bits a cursor keeps for it.
fn new_epoch() -> u64 {
    rand::random::<u64>() >> (SEQ_BITS + 1) | 1
}

fn hexbytes(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::Endpoint;
    use crate::record::tests::make;
    use crate::testing::NET;

    fn direct() -> Vec<Endpoint> {
        vec![Endpoint::Direct("1.2.3.4:11".parse().unwrap())]
    }

    #[test]
    fn two_nodes_may_share_a_name() {
        let mut ants = Ants::new([0; 32], NET, crate::testing::BITS);
        let (ida, a) = make(1, "flare", direct(), 1000);
        let (idb, b) = make(2, "flare", direct(), 1000);
        assert_eq!(ants.add(&a, 1000).unwrap(), Added::New);
        assert_eq!(ants.add(&b, 1000).unwrap(), Added::New);
        assert_eq!(ants.named("flare", 1000).len(), 2);
        assert!(ants.named("blaze", 1000).is_empty());
        for id in [&ida, &idb] {
            let fp = hex(&id.public().as_bytes()[..16]);
            let found = ants.starting(&fp[..5], 1000);
            assert!(found.iter().any(|e| &e.rec.key == id.public()));
            assert_eq!(ants.starting(&fp, 1000).len(), 1);
        }
        assert_eq!(ants.starting("", 1000).len(), 2);
    }

    #[test]
    fn digits_grow_until_they_tell_two_apart() {
        let o = |s: &str| s.to_string();
        assert_eq!(digits_apart("3f9a1c00", &[]), 5);
        assert_eq!(digits_apart("3f9a1c00", &[o("77c10000")]), 5);
        assert_eq!(digits_apart("3f9a1c00", &[o("3f9a1700")]), 6);
        assert_eq!(digits_apart("3f9a1c00", &[o("3f9a1c70"), o("3f9a1000")]), 7);
        let mut ants = Ants::new([0; 32], NET, crate::testing::BITS);
        let (ida, a) = make(1, "flare", direct(), 1000);
        ants.add(&a, 1000).unwrap();
        let key = *ida.public().as_bytes();
        assert_eq!(ants.handle("flare", &key, 1000), crate::names::handle("flare", &key));
        assert_eq!(ants.handles(1000)[&key], crate::names::handle("flare", &key));
    }

    #[test]
    fn a_full_colony_keeps_who_is_in() {
        let mut ants = Ants::new([0; 32], NET, crate::testing::BITS);
        ants.max_ants = 2;
        let (_, a) = make(1, "alpha", direct(), 1000);
        let (_, b) = make(2, "bravo", direct(), 1000);
        let (_, c) = make(3, "charlie", direct(), 1000);
        ants.add(&a, 1000).unwrap();
        ants.add(&b, 1000).unwrap();
        assert!(ants.full(1000));
        let err = ants.add(&c, 1000).unwrap_err();
        assert_eq!(err.to_string(), COLONY_FULL);
        assert_eq!(ants.list(1000).len(), 2);
        // A router silent for ONLINE leaves its seat to a newcomer.
        let later = 1000 + ONLINE + 1;
        let (_, a2) = make(1, "alpha", direct(), later);
        ants.add(&a2, later).unwrap();
        assert_eq!(ants.active_count(later), 1);
        let (_, c2) = make(3, "charlie", direct(), later);
        assert_eq!(ants.add(&c2, later).unwrap(), Added::New);
        let names: Vec<_> = ants.list(later).iter().map(|e| e.rec.name.clone()).collect();
        assert_eq!(names, vec!["alpha", "charlie"]);
        // Who is in may always send a newer record.
        let (_, a3) = make(1, "alpha", direct(), later + 1);
        assert_eq!(ants.add(&a3, later + 1).unwrap(), Added::Updated);
    }

    #[test]
    fn one_record_a_minute() {
        let mut ants = Ants::new([0; 32], NET, crate::testing::BITS);
        ants.record_gap = 60;
        let (id, a) = make(1, "flare", direct(), 1000);
        ants.add(&a, 1000).unwrap();
        let (_, soon) = make(1, "blaze", direct(), 1030);
        assert!(ants.add(&soon, 1030).is_err());
        assert_eq!(ants.get(id.public().as_bytes()).unwrap().rec.name, "flare");
        let (_, later) = make(1, "blaze", direct(), 1060);
        assert_eq!(ants.add(&later, 1060).unwrap(), Added::Updated);
        // Goodbye always passes.
        let mut rec = Record::decode(&later, NET, crate::testing::BITS).unwrap();
        rec.issued = 1061;
        rec.flags |= FLAG_OFFLINE;
        let bye = rec.sign(NET, &id);
        assert_eq!(ants.add(&bye, 1061).unwrap(), Added::Updated);
    }

    #[test]
    fn newer_records_replace_older() {
        let mut ants = Ants::new([0; 32], NET, crate::testing::BITS);
        let (_, a1) = make(1, "flare", direct(), 1000);
        let (_, a2) = make(1, "flare", direct(), 2000);
        assert_eq!(ants.add(&a2, 2000).unwrap(), Added::New);
        assert_eq!(ants.add(&a1, 2000).unwrap(), Added::Old);
        let (_, a3) = make(1, "flare", direct(), 3000);
        assert_eq!(ants.add(&a3, 3000).unwrap(), Added::Updated);
    }

    #[test]
    fn addresses_spread_only_once_confirmed() {
        let mut ants = Ants::new([0; 32], NET, crate::testing::BITS);
        let (id, a) = make(1, "flare", direct(), 1000);
        ants.add(&a, 1000).unwrap();
        // A user record holds no address: it spreads at once.
        let (_, u) = make(2, "user", vec![Endpoint::Via([9; 32])], 1000);
        ants.add(&u, 1000).unwrap();
        let b = ants.since(0, 1000);
        assert_eq!(b.records, vec![u.clone()]);
        assert!(!b.more);
        // Nothing new after that cursor, until the router is confirmed.
        assert!(ants.since(b.cursor, 1000).records.is_empty());
        ants.verify(id.public().as_bytes(), 1000);
        let c = ants.since(b.cursor, 1000);
        assert_eq!(c.records, vec![a.clone()]);
        assert!(ants.since(c.cursor, 1000).records.is_empty());
        // A newer record comes again, the rest does not.
        let (_, u2) = make(2, "user", vec![Endpoint::Via([8; 32])], 1100);
        ants.add(&u2, 1100).unwrap();
        assert_eq!(ants.since(c.cursor, 1100).records, vec![u2]);
        // A cursor from another table, as after a restart, gets everything.
        let other = Ants::new([0; 32], NET, crate::testing::BITS).since(0, 1000).cursor | 1 << 63;
        assert_eq!(ants.since(other, 1100).records.len(), 2);
    }

    #[test]
    fn big_answers_continue() {
        let mut ants = Ants::new([0; 32], NET, crate::testing::BITS);
        for i in 0..30u8 {
            let (_, u) = make(10 + i, &format!("user{i}"), vec![Endpoint::Via([9; 32])], 1000);
            ants.add(&u, 1000).unwrap();
        }
        let (mut cursor, mut got) = (0, 0);
        loop {
            let b = ants.since(cursor, 1000);
            assert!(b.records.iter().map(|r| r.len() + 4).sum::<usize>() <= PEERS_BUDGET);
            got += b.records.len();
            cursor = b.cursor;
            if !b.more {
                break;
            }
        }
        assert_eq!(got, 30);
    }

    #[test]
    fn users_are_online_through_their_routers() {
        let mut ants = Ants::new([0; 32], NET, crate::testing::BITS);
        let (rid, _) = make(1, "router", direct(), 1000);
        let rkey = *rid.public().as_bytes();
        let (uid, u) = make(2, "user", vec![Endpoint::Via(rkey)], 1000);
        let urec = Record::decode(&u, NET, crate::testing::BITS).unwrap();
        let uid16 = id_of(uid.public().as_bytes());
        let none = HashSet::new();
        let router = |linked: Vec<[u8; 16]>, issued: u64, flags: u8| {
            let mut r =
                Record::decode(&make(1, "router", direct(), issued).1, NET, crate::testing::BITS).unwrap();
            r.linked = linked;
            r.flags = flags;
            r.sign(NET, &rid)
        };
        // Unknown router: offline.
        assert!(!ants.online(&urec, 1000, &none));
        // The router does not list the user.
        ants.add(&router(vec![], 1000, 0), 1000).unwrap();
        assert!(!ants.online(&urec, 1000, &none));
        // It does.
        ants.add(&router(vec![uid16], 1001, 0), 1001).unwrap();
        assert!(ants.online(&urec, 1001, &none));
        let rrec = ants.get(&rkey).unwrap().rec.clone();
        assert!(ants.online(&rrec, 1001, &none));
        // The router went silent: both offline.
        assert!(!ants.online(&urec, 1001 + ONLINE, &none));
        assert!(!ants.online(&rrec, 1001 + ONLINE, &none));
        // The router quit.
        ants.add(&router(vec![uid16], 1002, FLAG_OFFLINE), 1002).unwrap();
        assert!(!ants.online(&urec, 1002, &none));
        // A user linked to this very node.
        let mut here = Ants::new(rkey, NET, crate::testing::BITS);
        assert!(!here.online(&urec, 1000, &none));
        assert!(here.online(&urec, 1000, &HashSet::from([uid16])));
        here.add(&u, 1000).unwrap();
    }

    #[test]
    fn expired_and_own_records() {
        let mut ants = Ants::new([0; 32], NET, crate::testing::BITS);
        let (id, a) = make(1, "flare", direct(), 1000);
        assert!(ants.add(&a, 1000 + 7200).is_err());
        let mut mine = Ants::new(*id.public().as_bytes(), NET, crate::testing::BITS);
        assert_eq!(mine.add(&a, 1000).unwrap(), Added::Mine);
    }

    fn temp(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("antwire-ants-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn samples_copy_only_what_they_return() {
        let mut ants = Ants::new([0; 32], NET, crate::testing::BITS);
        for i in 0..6u8 {
            let (id, r) = make(20 + i, &format!("router{i}"), direct(), 1000);
            ants.add(&r, 1000).unwrap();
            if i < 2 {
                ants.verify(id.public().as_bytes(), 1000);
            }
        }
        let (_, u) = make(30, "user", vec![Endpoint::Via([9; 32])], 1000);
        ants.add(&u, 1000).unwrap();
        let some = ants.sample_direct(3, false, 1000);
        assert_eq!(some.len(), 3);
        let keys: HashSet<_> = some.iter().map(|r| *r.key.as_bytes()).collect();
        assert_eq!(keys.len(), 3, "no node twice");
        assert!(some.iter().all(|r| r.direct().next().is_some()), "users have no address");
        assert_eq!(ants.sample_direct(10, false, 1000).len(), 6);
        let confirmed = ants.sample_direct(10, true, 1000);
        assert_eq!(confirmed.len(), 2);
        assert!(confirmed.iter().all(|r| ants.get(r.key.as_bytes()).unwrap().verified > 0));
        assert!(ants.sample_direct(3, false, 1000 + 7200).is_empty(), "expired");
    }

    #[test]
    fn holding_finds_the_same_bytes_only() {
        let mut ants = Ants::new([0; 32], NET, crate::testing::BITS);
        let (_, a1) = make(1, "flare", direct(), 1000);
        let (_, a2) = make(1, "flare", direct(), 2000);
        assert!(ants.holding(&a1).is_none());
        ants.add(&a1, 1000).unwrap();
        assert_eq!(ants.holding(&a1).unwrap().bytes, a1);
        assert!(ants.holding(&a2).is_none(), "a newer record of the same node");
        assert!(ants.holding(&a1[..100]).is_none(), "too short for a key");
        let mut bad = a1.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(ants.holding(&bad).is_none(), "another signature");
    }

    #[test]
    fn saves_only_changes() {
        let dir = temp("dirty");
        let path = dir.join("ants.cache");
        let mut ants = Ants::new([0; 32], NET, crate::testing::BITS);
        let saved = |ants: &mut Ants, t| {
            ants.save(&path, t).unwrap();
            std::fs::remove_file(&path).is_ok()
        };
        assert!(!saved(&mut ants, 1000), "nothing to save");
        let (id, a) = make(1, "flare", direct(), 1000);
        ants.add(&a, 1000).unwrap();
        assert!(saved(&mut ants, 1000));
        // The same record again and an empty prune change only times.
        ants.add(&a, 1010).unwrap();
        ants.prune(1010);
        assert!(!saved(&mut ants, 1010));
        // A first confirmation is a change.
        ants.verify(id.public().as_bytes(), 1020);
        assert!(saved(&mut ants, 1020));
        // Confirmations every minute are saved once an hour.
        for m in 1..60 {
            ants.verify(id.public().as_bytes(), 1020 + 60 * m);
            assert!(!saved(&mut ants, 1020 + 60 * m), "minute {m}");
        }
        ants.verify(id.public().as_bytes(), 1020 + RESAVE);
        assert!(saved(&mut ants, 1020 + RESAVE));
        assert!(!saved(&mut ants, 1020 + 2 * RESAVE), "nothing touched since");
        // A newer record and an expiry are changes.
        let (_, a2) = make(1, "flare", direct(), 2000);
        ants.add(&a2, 2000).unwrap();
        assert!(saved(&mut ants, 2000));
        ants.prune(2000 + 7200);
        assert!(saved(&mut ants, 2000 + 7200));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn cursors_survive_a_restart() {
        let dir = temp("epoch");
        let path = dir.join("ants.cache");
        let mut ants = Ants::new([0; 32], NET, crate::testing::BITS);
        for i in 0..5u8 {
            let (_, u) = make(10 + i, &format!("user{i}"), vec![Endpoint::Via([9; 32])], 1000);
            ants.add(&u, 1000).unwrap();
        }
        let cursor = ants.since(0, 1000).cursor;
        ants.save(&path, 1000).unwrap();
        // A change after the save, lost with the stop: the asker that got
        // it has a cursor past the saved sequence.
        let (_, lost) = make(20, "lost", vec![Endpoint::Via([9; 32])], 1000);
        ants.add(&lost, 1000).unwrap();
        let late = ants.since(cursor, 1000);
        assert_eq!(late.records, vec![lost]);

        let mut back = Ants::new([0; 32], NET, crate::testing::BITS);
        back.load(&path, 1100);
        assert_eq!(back.list(1100).len(), 5);
        assert!(back.since(cursor, 1100).records.is_empty(), "the asker has them all");
        assert!(back.since(late.cursor, 1100).records.is_empty());
        let (_, u) = make(21, "after", vec![Endpoint::Via([9; 32])], 1100);
        back.add(&u, 1100).unwrap();
        assert_eq!(back.since(cursor, 1100).records, vec![u.clone()]);
        assert_eq!(back.since(late.cursor, 1100).records, vec![u], "nothing skipped");
        // A cursor past our last change comes from a lost table: all of it.
        let ahead = back.since(0, 1100).cursor + SEQ_GAP;
        assert_eq!(back.since(ahead, 1100).records.len(), 6);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn old_and_odd_caches_start_a_new_epoch() {
        let dir = temp("old");
        let path = dir.join("ants.cache");
        let (_, u) = make(10, "user", vec![Endpoint::Via([9; 32])], 1000);
        let mut ants = Ants::new([0; 32], NET, crate::testing::BITS);
        ants.add(&u, 1000).unwrap();
        let cursor = ants.since(0, 1000).cursor;
        ants.save(&path, 1000).unwrap();
        let saved = std::fs::read_to_string(&path).unwrap();
        let reload = |text: String| {
            std::fs::write(&path, text).unwrap();
            let mut back = Ants::new([0; 32], NET, crate::testing::BITS);
            back.load(&path, 1000);
            assert_eq!(back.list(1000).len(), 1, "the records load all the same");
            back.since(cursor, 1000).records.len()
        };
        assert_eq!(reload(saved.clone()), 0);
        // Before 1.2: no epoch and no place for the records.
        let old: String = saved
            .lines()
            .filter(|l| !l.starts_with("e "))
            .map(|l| match l.strip_prefix("r ") {
                Some(r) => format!("r {}\n", r.rsplit_once(' ').unwrap().0),
                None => format!("{l}\n"),
            })
            .collect();
        assert_eq!(reload(old), 1);
        // A record placed after the saved sequence.
        let (epoch_line, rest) = saved.split_once('\n').unwrap();
        let low = epoch_line.rsplit_once(' ').unwrap().0.to_string() + " 0";
        assert_eq!(reload(format!("{low}\n{rest}")), 1);
        // A sequence near its end.
        let end = epoch_line.rsplit_once(' ').unwrap().0.to_string() + &format!(" {}", SEQ_MASK - SEQ_GAP);
        assert_eq!(reload(format!("{end}\n{rest}")), 1);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn our_own_record_is_not_loaded() {
        let dir = temp("own");
        let path = dir.join("ants.cache");
        let (id, a) = make(1, "flare", direct(), 1000);
        let (_, b) = make(2, "other", direct(), 1000);
        // Saved by a node that knew flare, which now imports its identity.
        let mut there = Ants::new([0; 32], NET, crate::testing::BITS);
        there.add(&a, 1000).unwrap();
        there.add(&b, 1000).unwrap();
        there.save(&path, 1000).unwrap();
        let mut here = Ants::new(*id.public().as_bytes(), NET, crate::testing::BITS);
        here.load(&path, 1000);
        let names: Vec<_> = here.list(1000).iter().map(|e| e.rec.name.clone()).collect();
        assert_eq!(names, vec!["other"]);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn save_and_load() {
        let dir = std::env::temp_dir().join(format!("antwire-ants-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("ants.cache");
        let mut ants = Ants::new([0; 32], NET, crate::testing::BITS);
        let (id, a) = make(1, "flare", direct(), 1000);
        ants.add(&a, 1000).unwrap();
        ants.verify(id.public().as_bytes(), 1100);
        ants.save(&path, 1100).unwrap();
        let mut back = Ants::new([0; 32], NET, crate::testing::BITS);
        back.load(&path, 1200);
        assert_eq!(back.get(id.public().as_bytes()).unwrap().verified, 1100);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
