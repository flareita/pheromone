//! The address book: public nodes this node reached itself, kept for weeks
//! after their records expire. A node that was off for longer than a record
//! lives finds the colony again through them instead of the seeds. With
//! each host goes the cursor of its last Peers, so after a restart a node
//! asks only for what it missed.

use crate::record::{hex, unhex};
use anyhow::Result;
use rand::seq::SliceRandom;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::Path;

/// A host not reached for this long is forgotten.
pub const HOST_HOLD: u64 = 30 * 24 * 3600;
pub const MAX_HOSTS: usize = 256;
/// When only the times hosts answered changed, the book is saved at most
/// this often.
const RESAVE: u64 = 3600;

#[derive(Default)]
pub struct Hosts {
    /// Node key to the address we dialled, the last time it answered and
    /// the cursor of its last Peers.
    entries: HashMap<[u8; 32], (SocketAddr, u64, u64)>,
    /// Something changed that must be saved at the next chance.
    dirty: bool,
    /// Only times changed since the last save: saved after `RESAVE`.
    touched: bool,
    /// When the book was last saved or loaded.
    saved_at: u64,
}

impl Hosts {
    /// Notes that the node `key` answered at `addr`, which we dialled.
    pub fn remember(&mut self, key: [u8; 32], addr: SocketAddr, now: u64) {
        let cursor = self.cursor(&key);
        let old = self.entries.insert(key, (addr, now, cursor));
        if old.is_none_or(|(a, _, _)| a != addr) {
            self.dirty = true;
        }
        self.touched = true;
        if self.entries.len() > MAX_HOSTS {
            let oldest = self.entries.iter().min_by_key(|(_, (_, seen, _))| *seen).map(|(k, _)| *k);
            if let Some(k) = oldest {
                self.entries.remove(&k);
            }
        }
    }

    /// Where the next PeersRequest to `key` starts: 0 for everything.
    pub fn cursor(&self, key: &[u8; 32]) -> u64 {
        self.entries.get(key).map_or(0, |e| e.2)
    }

    pub fn set_cursor(&mut self, key: &[u8; 32], cursor: u64) {
        if let Some(e) = self.entries.get_mut(key)
            && e.2 != cursor
        {
            e.2 = cursor;
            self.dirty = true;
        }
    }

    /// Up to `n` random hosts reached in the last `HOST_HOLD` seconds.
    pub fn sample(&self, n: usize, now: u64) -> Vec<([u8; 32], SocketAddr)> {
        let mut v: Vec<_> = self
            .entries
            .iter()
            .filter(|(_, (_, seen, _))| now.saturating_sub(*seen) < HOST_HOLD)
            .map(|(k, (a, _, _))| (*k, *a))
            .collect();
        v.shuffle(&mut rand::rng());
        v.truncate(n);
        v
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn prune(&mut self, now: u64) {
        let before = self.entries.len();
        self.entries.retain(|_, (_, seen, _)| now.saturating_sub(*seen) < HOST_HOLD);
        if self.entries.len() != before {
            self.dirty = true;
        }
    }

    /// Saves the address book when something changed since the last save,
    /// or only times did and the last save is `RESAVE` old.
    pub fn save(&mut self, path: &Path, now: u64) -> Result<()> {
        if !self.dirty && !(self.touched && now >= self.saved_at + RESAVE) {
            return Ok(());
        }
        let mut out = String::new();
        for (k, (a, seen, cursor)) in &self.entries {
            out += &format!("h {} {a} {seen} {cursor}\n", hex(k));
        }
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, out)?;
        std::fs::rename(tmp, path)?;
        (self.dirty, self.touched, self.saved_at) = (false, false, now);
        Ok(())
    }

    /// Loads a saved address book. Bad lines are skipped.
    pub fn load(&mut self, path: &Path, now: u64) {
        let Ok(text) = std::fs::read_to_string(path) else { return };
        self.saved_at = now;
        for line in text.lines() {
            let p = line.split(' ').collect::<Vec<_>>();
            let (["h", key, addr, seen] | ["h", key, addr, seen, _]) = p.as_slice() else { continue };
            // Files from before 1.0 have no cursor.
            let cursor = p.get(4).and_then(|c| c.parse().ok());
            if let (Some(k), Ok(a), Ok(s)) = (unhex::<32>(key), addr.parse(), seen.parse::<u64>())
                && now.saturating_sub(s) < HOST_HOLD
            {
                self.entries.insert(k, (a, s, cursor.unwrap_or(0)));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(i: u16) -> SocketAddr {
        SocketAddr::from(([192, 0, 2, 1], i))
    }

    #[test]
    fn keeps_the_last_address_of_a_node() {
        let mut h = Hosts::default();
        h.remember([1; 32], addr(1), 100);
        h.remember([1; 32], addr(2), 200);
        assert_eq!(h.sample(10, 300), vec![([1; 32], addr(2))]);
    }

    #[test]
    fn forgets_hosts_after_the_hold() {
        let mut h = Hosts::default();
        h.remember([1; 32], addr(1), 0);
        h.remember([2; 32], addr(2), HOST_HOLD);
        assert_eq!(h.sample(10, HOST_HOLD + 1), vec![([2; 32], addr(2))]);
        h.prune(HOST_HOLD + 1);
        assert_eq!(h.len(), 1);
    }

    #[test]
    fn drops_the_oldest_when_full() {
        let mut h = Hosts::default();
        for i in 0..=MAX_HOSTS as u16 {
            let mut k = [0; 32];
            k[..2].copy_from_slice(&i.to_be_bytes());
            h.remember(k, addr(i), 1000 + u64::from(i));
        }
        assert_eq!(h.len(), MAX_HOSTS);
        assert!(h.sample(MAX_HOSTS, 2000).iter().all(|(_, a)| a.port() != 0));
    }

    #[test]
    fn saves_only_changes() {
        let path = std::env::temp_dir().join(format!("antwire-hosts-dirty-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let mut h = Hosts::default();
        let saved = |h: &mut Hosts, t| {
            h.save(&path, t).unwrap();
            std::fs::remove_file(&path).is_ok()
        };
        assert!(!saved(&mut h, 100));
        h.remember([1; 32], addr(1), 100);
        assert!(saved(&mut h, 100));
        // Answering again soon at the same address, the same cursor.
        h.remember([1; 32], addr(1), 160);
        h.set_cursor(&[1; 32], 0);
        h.prune(160);
        assert!(!saved(&mut h, 160));
        h.set_cursor(&[1; 32], 5);
        assert!(saved(&mut h, 170));
        h.remember([1; 32], addr(2), 180);
        assert!(saved(&mut h, 180));
        // Answers every minute are saved once an hour.
        h.remember([1; 32], addr(2), 240);
        assert!(!saved(&mut h, 240));
        assert!(saved(&mut h, 180 + RESAVE));
        h.prune(180 + RESAVE + HOST_HOLD);
        assert!(saved(&mut h, 180 + RESAVE + HOST_HOLD));
    }

    #[test]
    fn survives_a_save_and_load() {
        let path = std::env::temp_dir().join(format!("antwire-hosts-{}", std::process::id()));
        let mut h = Hosts::default();
        h.remember([7; 32], "[2001:db8::1]:11011".parse().unwrap(), 50);
        h.set_cursor(&[7; 32], 1234);
        h.save(&path, 50).unwrap();
        std::fs::write(&path, std::fs::read_to_string(&path).unwrap() + "garbage line\n").unwrap();
        let mut back = Hosts::default();
        back.load(&path, 60);
        let _ = std::fs::remove_file(&path);
        assert_eq!(back.sample(10, 60), vec![([7; 32], "[2001:db8::1]:11011".parse().unwrap())]);
        assert_eq!(back.cursor(&[7; 32]), 1234);
        // Remembering an address again keeps the cursor.
        back.remember([7; 32], "[2001:db8::1]:11011".parse().unwrap(), 70);
        assert_eq!(back.cursor(&[7; 32]), 1234);
    }
}
