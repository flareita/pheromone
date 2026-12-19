//! `known_nodes`: the key each name had when we first talked (TOFU, SPEC.md 2).
//!
//! One line per node: `name key-hex`, the key being the hash of both public keys. Addresses are never stored.

use crate::identity::PublicId;
use crate::record::{hex, unhex};
use anyhow::{Context, Result};
use std::path::{Path, PathBuf};

pub struct Known {
    path: PathBuf,
    entries: Vec<(String, [u8; 32])>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Seen {
    New,
    Same,
    /// The name belonged to another key before.
    Changed,
}

impl Known {
    pub fn load(path: &Path) -> Result<Known> {
        let mut entries = Vec::new();
        if path.exists() {
            let text =
                std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
            for line in text.lines() {
                if let Some((name, h)) = line.split_once(' ')
                    && let Some(key) = unhex::<32>(h.trim())
                {
                    entries.push((name.to_string(), key));
                }
            }
        }
        Ok(Known { path: path.to_path_buf(), entries })
    }

    pub fn check(&self, name: &str, key: &PublicId) -> Seen {
        match self.entries.iter().find(|(n, _)| n == name) {
            None => Seen::New,
            Some((_, k)) if k == key.as_bytes() => Seen::Same,
            Some(_) => Seen::Changed,
        }
    }

    pub fn remember(&mut self, name: &str, key: &PublicId) -> Result<()> {
        self.entries.retain(|(n, _)| n != name);
        self.entries.push((name.to_string(), *key.as_bytes()));
        let text: String = self.entries.iter().map(|(n, k)| format!("{n} {}\n", hex(k))).collect();
        std::fs::write(&self.path, text).with_context(|| format!("writing {}", self.path.display()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::ident;

    #[test]
    fn remembers_and_detects_changes() {
        let dir = std::env::temp_dir().join(format!("antwire-known-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("known_nodes");
        let (ia, ib) = (ident(1), ident(2));
        let (a, b) = (ia.public(), ib.public());
        let mut k = Known::load(&path).unwrap();
        assert!(matches!(k.check("bob", a), Seen::New));
        k.remember("bob", a).unwrap();
        let k = Known::load(&path).unwrap();
        assert!(matches!(k.check("bob", a), Seen::Same));
        assert!(matches!(k.check("bob", b), Seen::Changed));
        std::fs::remove_dir_all(dir).unwrap();
    }
}
