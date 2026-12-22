//! `known_nodes`: the keys we talked with, and the name each had then
//! (TOFU, SPEC.md 2).
//!
//! One line per node: `key-hex name`, the key being the hash of both public
//! keys and the nonce. Addresses are never stored. Names are not unique,
//! the key is what we remember. Lines of 1.x, `name key-hex`, are skipped.

use crate::identity::PublicId;
use crate::names::DIGITS;
use crate::record::{hex, unhex};
use anyhow::{Context, Result};
use std::path::{Path, PathBuf};

pub struct Known {
    path: PathBuf,
    entries: Vec<([u8; 32], String)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Seen {
    New,
    Same,
    /// Another key with the same name and the same first digits: it looks
    /// like a node we talked with, and it is not that node.
    Changed,
}

impl Known {
    pub fn load(path: &Path) -> Result<Known> {
        let mut entries = Vec::new();
        if path.exists() {
            let text =
                std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
            for line in text.lines() {
                if let Some((h, name)) = line.split_once(' ')
                    && let Some(key) = unhex::<32>(h)
                {
                    entries.push((key, name.trim().to_string()));
                }
            }
        }
        Ok(Known { path: path.to_path_buf(), entries })
    }

    pub fn check(&self, name: &str, key: &PublicId) -> Seen {
        let key = key.as_bytes();
        if self.knows(key) {
            return Seen::Same;
        }
        if self.entries.iter().any(|(k, n)| n == name && same_digits(k, key)) {
            return Seen::Changed;
        }
        Seen::New
    }

    pub fn knows(&self, key: &[u8; 32]) -> bool {
        self.entries.iter().any(|(k, _)| k == key)
    }

    /// Remembers `key` under `name`, the name it has now.
    pub fn remember(&mut self, name: &str, key: &PublicId) -> Result<()> {
        let key = *key.as_bytes();
        if self.entries.iter().any(|(k, n)| *k == key && n == name) {
            return Ok(());
        }
        self.entries.retain(|(k, _)| *k != key);
        self.entries.push((key, name.to_string()));
        let text: String = self.entries.iter().map(|(k, n)| format!("{} {n}\n", hex(k))).collect();
        std::fs::write(&self.path, text).with_context(|| format!("writing {}", self.path.display()))
    }
}

/// Whether two keys show the same digits after `@`.
fn same_digits(a: &[u8; 32], b: &[u8; 32]) -> bool {
    hex(&a[..16])[..DIGITS] == hex(&b[..16])[..DIGITS]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::ident;

    #[test]
    fn remembers_keys_not_names() {
        let dir = std::env::temp_dir().join(format!("pheromone-known-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("known_nodes");
        let _ = std::fs::remove_file(&path);
        let (ia, ib) = (ident(1), ident(2));
        let (a, b) = (ia.public(), ib.public());
        let mut k = Known::load(&path).unwrap();
        assert_eq!(k.check("bob", a), Seen::New);
        k.remember("bob", a).unwrap();
        let mut k = Known::load(&path).unwrap();
        assert_eq!(k.check("bob", a), Seen::Same);
        // Another bob with other digits is just another node.
        assert_eq!(k.check("bob", b), Seen::New);
        // A new name for the same key is still the same node.
        assert_eq!(k.check("robert", a), Seen::Same);
        k.remember("robert", a).unwrap();
        let k = Known::load(&path).unwrap();
        assert_eq!(k.entries, vec![(*a.as_bytes(), "robert".to_string())]);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_look_alike_is_caught_and_old_lines_skipped() {
        let dir = std::env::temp_dir().join(format!("pheromone-known2-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("known_nodes");
        let a = ident(1);
        let mut fake = *a.public().as_bytes();
        fake[31] ^= 1;
        let line = format!("bob {}\n{} bob\n", hex(&[7; 32]), hex(&fake));
        std::fs::write(&path, line).unwrap();
        let k = Known::load(&path).unwrap();
        assert_eq!(k.entries.len(), 1, "the 1.x line is skipped");
        // Same name, same first digits, another key.
        assert_eq!(k.check("bob", a.public()), Seen::Changed);
        assert_eq!(k.check("alice", a.public()), Seen::New);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
