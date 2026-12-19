//! The colony: records of known nodes and who owns which name.

use crate::identity::id_of;
use crate::record::{FLAG_OFFLINE, Record, hex, unhex};
use anyhow::Result;
use std::collections::{HashMap, HashSet};
use std::path::Path;

pub const MAX_ANTS: usize = 1000;
/// A name nobody announced for this long is free again.
pub const NAME_HOLD: u64 = 30 * 24 * 3600;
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
    entries: HashMap<[u8; 32], Entry>,
    /// Name to owner key and last time the owner announced it.
    names: HashMap<String, ([u8; 32], u64)>,
    epoch: u64,
    /// The last sequence number given to an entry.
    seq: u64,
}

impl Ants {
    pub fn new(me: [u8; 32], net: &str) -> Ants {
        let epoch = rand::random::<u64>() >> (SEQ_BITS + 1) | 1;
        Ants { me, net: net.into(), entries: HashMap::new(), names: HashMap::new(), epoch, seq: 0 }
    }

    fn next_seq(&mut self) -> u64 {
        self.seq += 1;
        self.seq
    }

    /// Adds a record. Errors explain why it was refused.
    #[cfg(test)]
    pub fn add(&mut self, bytes: &[u8], now: u64) -> Result<Added> {
        self.add_decoded(Record::decode(bytes, &self.net)?, bytes, now)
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
        match self.names.get(&rec.name) {
            Some((owner, seen)) if *owner != key && now.saturating_sub(*seen) < NAME_HOLD => {
                anyhow::bail!("name {} belongs to another node", rec.name);
            }
            _ => {}
        }
        // A node that changed name frees the old one.
        self.names.retain(|n, (k, _)| *k != key || *n == rec.name);
        self.names.insert(rec.name.clone(), (key, now));

        let seq = self.next_seq();
        let added = match self.entries.get_mut(&key) {
            Some(e) if rec.issued <= e.rec.issued => return Ok(Added::Old),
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
        if self.entries.len() > MAX_ANTS {
            let oldest = self.entries.iter().min_by_key(|(_, e)| e.rec.expires).map(|(k, _)| *k);
            if let Some(k) = oldest {
                self.entries.remove(&k);
            }
        }
        Ok(added)
    }

    pub fn verify(&mut self, key: &[u8; 32], now: u64) {
        let seq = self.next_seq();
        if let Some(e) = self.entries.get_mut(key) {
            // Shareable from now on: askers past its old place must get it.
            if !e.shareable() {
                e.seq = seq;
            }
            e.verified = now;
        }
    }

    pub fn get(&self, key: &[u8; 32]) -> Option<&Entry> {
        self.entries.get(key)
    }

    /// The node whose fingerprint is `id`.
    pub fn by_id(&self, id: &[u8; 16]) -> Option<&Entry> {
        self.entries.iter().find(|(k, _)| k[..16] == id[..]).map(|(_, e)| e)
    }

    pub fn by_name(&self, name: &str) -> Option<&Entry> {
        let (key, _) = self.names.get(name)?;
        self.entries.get(key)
    }

    /// Whether `key` is the owner of `name` as far as we know.
    pub fn owns(&self, name: &str, key: &[u8; 32]) -> bool {
        self.names.get(name).is_some_and(|(k, _)| k == key)
    }

    /// The shareable records that arrived after `cursor`, oldest first, as
    /// many as fit in one Peers message. An unknown cursor, such as 0 or
    /// one from before a restart, gets everything.
    pub fn since(&self, cursor: u64, now: u64) -> Batch {
        let from = if cursor >> SEQ_BITS == self.epoch { cursor & SEQ_MASK } else { 0 };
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

    /// Random fresh nodes with a direct address, optionally only confirmed ones.
    pub fn sample_direct(&self, n: usize, verified_only: bool, now: u64) -> Vec<Record> {
        let mut v: Vec<_> = self
            .entries
            .values()
            .filter(|e| e.rec.fresh(now) && e.rec.direct().next().is_some())
            .filter(|e| !verified_only || e.verified > 0)
            .map(|e| e.rec.clone())
            .collect();
        rand::seq::SliceRandom::shuffle(&mut v[..], &mut rand::rng());
        v.truncate(n);
        v
    }

    pub fn list(&self, now: u64) -> Vec<&Entry> {
        let mut v: Vec<_> = self.entries.values().filter(|e| e.rec.fresh(now)).collect();
        v.sort_by(|a, b| a.rec.name.cmp(&b.rec.name));
        v
    }

    pub fn prune(&mut self, now: u64) {
        self.entries.retain(|_, e| e.rec.fresh(now));
        self.names.retain(|_, (_, seen)| now.saturating_sub(*seen) < NAME_HOLD);
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let mut out = String::new();
        for e in self.entries.values() {
            out += &format!("r {} {}\n", hex(&e.bytes), e.verified);
        }
        for (n, (k, seen)) in &self.names {
            out += &format!("n {n} {} {seen}\n", hex(k));
        }
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, out)?;
        std::fs::rename(tmp, path)?;
        Ok(())
    }

    /// Loads a saved colony. Bad lines are skipped.
    pub fn load(&mut self, path: &Path, now: u64) {
        let Ok(text) = std::fs::read_to_string(path) else { return };
        for line in text.lines() {
            let p: Vec<&str> = line.split(' ').collect();
            match p.as_slice() {
                ["n", name, key, seen] => {
                    if let (Some(k), Ok(s)) = (unhex::<32>(key), seen.parse()) {
                        self.names.insert(name.to_string(), (k, s));
                    }
                }
                ["r", bytes, verified] => {
                    let Some(b) = hexbytes(bytes) else { continue };
                    // Restore without touching the name table loaded above.
                    if let Ok(rec) = Record::decode(&b, &self.net)
                        && rec.fresh(now)
                    {
                        let v = verified.parse().unwrap_or(0);
                        let seq = self.next_seq();
                        self.entries.insert(*rec.key.as_bytes(), Entry { rec, bytes: b, verified: v, seq });
                    }
                }
                _ => {}
            }
        }
    }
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
    fn first_owner_keeps_the_name() {
        let mut ants = Ants::new([0; 32], NET);
        let (ida, a) = make(1, "flare", direct(), 1000);
        let (_, b) = make(2, "flare", direct(), 1000);
        assert_eq!(ants.add(&a, 1000).unwrap(), Added::New);
        assert!(ants.add(&b, 1000).is_err());
        assert_eq!(&ants.by_name("flare").unwrap().rec.key, ida.public());
        // After the hold time the name is free.
        let later = 1000 + NAME_HOLD + 1;
        ants.prune(later);
        let (_, b2) = make(2, "flare", direct(), later);
        assert_eq!(ants.add(&b2, later).unwrap(), Added::New);
    }

    #[test]
    fn newer_records_replace_older() {
        let mut ants = Ants::new([0; 32], NET);
        let (_, a1) = make(1, "flare", direct(), 1000);
        let (_, a2) = make(1, "flare", direct(), 2000);
        assert_eq!(ants.add(&a2, 2000).unwrap(), Added::New);
        assert_eq!(ants.add(&a1, 2000).unwrap(), Added::Old);
        let (_, a3) = make(1, "flare", direct(), 3000);
        assert_eq!(ants.add(&a3, 3000).unwrap(), Added::Updated);
    }

    #[test]
    fn renaming_frees_the_old_name() {
        let mut ants = Ants::new([0; 32], NET);
        let (_, a) = make(1, "flare", direct(), 1000);
        let (_, a2) = make(1, "blaze", direct(), 2000);
        ants.add(&a, 1000).unwrap();
        ants.add(&a2, 2000).unwrap();
        let (_, b) = make(2, "flare", direct(), 2000);
        assert_eq!(ants.add(&b, 2000).unwrap(), Added::New);
    }

    #[test]
    fn addresses_spread_only_once_confirmed() {
        let mut ants = Ants::new([0; 32], NET);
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
        let other = Ants::new([0; 32], NET).since(0, 1000).cursor | 1 << 63;
        assert_eq!(ants.since(other, 1100).records.len(), 2);
    }

    #[test]
    fn big_answers_continue() {
        let mut ants = Ants::new([0; 32], NET);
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
        let mut ants = Ants::new([0; 32], NET);
        let (rid, _) = make(1, "router", direct(), 1000);
        let rkey = *rid.public().as_bytes();
        let (uid, u) = make(2, "user", vec![Endpoint::Via(rkey)], 1000);
        let urec = Record::decode(&u, NET).unwrap();
        let uid16 = id_of(uid.public().as_bytes());
        let none = HashSet::new();
        let router = |linked: Vec<[u8; 16]>, issued: u64, flags: u8| {
            let mut r = Record::decode(&make(1, "router", direct(), issued).1, NET).unwrap();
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
        let mut here = Ants::new(rkey, NET);
        assert!(!here.online(&urec, 1000, &none));
        assert!(here.online(&urec, 1000, &HashSet::from([uid16])));
        here.add(&u, 1000).unwrap();
    }

    #[test]
    fn expired_and_own_records() {
        let mut ants = Ants::new([0; 32], NET);
        let (id, a) = make(1, "flare", direct(), 1000);
        assert!(ants.add(&a, 1000 + 7200).is_err());
        let mut mine = Ants::new(*id.public().as_bytes(), NET);
        assert_eq!(mine.add(&a, 1000).unwrap(), Added::Mine);
    }

    #[test]
    fn save_and_load() {
        let dir = std::env::temp_dir().join(format!("antwire-ants-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("ants.cache");
        let mut ants = Ants::new([0; 32], NET);
        let (id, a) = make(1, "flare", direct(), 1000);
        ants.add(&a, 1000).unwrap();
        ants.verify(id.public().as_bytes(), 1100);
        ants.save(&path).unwrap();
        let mut back = Ants::new([0; 32], NET);
        back.load(&path, 1200);
        assert_eq!(back.by_name("flare").unwrap().verified, 1100);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
