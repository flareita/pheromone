//! The three negotiable AEAD ciphers. All are 128-bit block ciphers in GCM.

use aes_gcm::aead::consts::U12;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{AesGcm, Nonce};
use anyhow::{Result, anyhow};
use hkdf::Hkdf;
use sha2::Sha256;

type Aes = AesGcm<aes_gcm::aes::Aes256, U12>;
type Twofish = AesGcm<twofish::Twofish, U12>;
type Serpent = AesGcm<serpent::Serpent, U12>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(clippy::enum_variant_names)]
pub enum Kind {
    Aes256Gcm,
    TwofishGcm,
    SerpentGcm,
}

impl Kind {
    pub const ALL: [Kind; 3] = [Kind::Aes256Gcm, Kind::TwofishGcm, Kind::SerpentGcm];

    pub fn name(self) -> &'static str {
        match self {
            Kind::Aes256Gcm => "aes256-gcm",
            Kind::TwofishGcm => "twofish-gcm",
            Kind::SerpentGcm => "serpent-gcm",
        }
    }

    pub fn from_name(name: &str) -> Option<Kind> {
        Kind::ALL.into_iter().find(|k| k.name() == name.trim())
    }
}

/// Parses a comma separated list such as `aes256-gcm, serpent-gcm`.
pub fn parse_list(list: &str) -> Result<Vec<Kind>> {
    list.split(',')
        .filter(|s| !s.trim().is_empty())
        .map(|s| Kind::from_name(s).ok_or_else(|| anyhow!("unknown cipher '{}'", s.trim())))
        .collect()
}

/// The responder's choice: the first cipher of the initiator's list that it
/// also accepts.
pub fn negotiate(offered: &[Kind], accepted: &[Kind]) -> Option<Kind> {
    offered.iter().copied().find(|k| accepted.contains(k))
}

enum Inner {
    Aes(Box<Aes>),
    Twofish(Box<Twofish>),
    Serpent(Box<Serpent>),
}

/// Frames sent with one key before it is replaced (SPEC.md 4).
pub const REKEY_EVERY: u64 = 1 << 20;

/// One direction of a connection: a key and a frame counter.
pub struct Cipher {
    kind: Kind,
    key: [u8; 32],
    inner: Inner,
    counter: u64,
    rekey_every: u64,
}

impl Cipher {
    pub fn new(kind: Kind, key: &[u8; 32]) -> Cipher {
        Cipher { kind, key: *key, inner: Self::inner(kind, key), counter: 0, rekey_every: REKEY_EVERY }
    }

    /// Shorter rekey interval, for tests.
    #[cfg(test)]
    pub fn rekey_every(mut self, frames: u64) -> Cipher {
        self.rekey_every = frames;
        self
    }

    fn inner(kind: Kind, key: &[u8; 32]) -> Inner {
        // Build the block cipher first: Serpent declares a 16-byte key size
        // but accepts 32 bytes, and GCM would otherwise enforce the former.
        let bad = "32-byte key";
        match kind {
            Kind::Aes256Gcm => {
                Inner::Aes(Box::new(aes_gcm::aes::Aes256::new_from_slice(key).expect(bad).into()))
            }
            Kind::TwofishGcm => {
                Inner::Twofish(Box::new(twofish::Twofish::new_from_slice(key).expect(bad).into()))
            }
            Kind::SerpentGcm => {
                Inner::Serpent(Box::new(serpent::Serpent::new_from_slice(key).expect(bad).into()))
            }
        }
    }

    fn nonce(&mut self) -> Result<[u8; 12]> {
        if self.counter == self.rekey_every {
            let hk = Hkdf::<Sha256>::from_prk(&self.key).expect("32-byte key");
            let mut next = [0u8; 32];
            hk.expand(b"pheromone v2 rekey", &mut next).expect("32 bytes");
            self.key = next;
            self.inner = Self::inner(self.kind, &next);
            self.counter = 0;
        }
        let mut n = [0u8; 12];
        n[4..].copy_from_slice(&self.counter.to_be_bytes());
        self.counter = self.counter.checked_add(1).ok_or_else(|| anyhow!("counter exhausted"))?;
        Ok(n)
    }

    pub fn seal(&mut self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        let n: Nonce<U12> = self.nonce()?.into();
        let p = Payload { msg: plaintext, aad };
        let out = match &self.inner {
            Inner::Aes(c) => c.encrypt(&n, p),
            Inner::Twofish(c) => c.encrypt(&n, p),
            Inner::Serpent(c) => c.encrypt(&n, p),
        };
        out.map_err(|_| anyhow!("encryption failed"))
    }

    pub fn open(&mut self, aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
        let n: Nonce<U12> = self.nonce()?.into();
        let p = Payload { msg: ciphertext, aad };
        let out = match &self.inner {
            Inner::Aes(c) => c.decrypt(&n, p),
            Inner::Twofish(c) => c.decrypt(&n, p),
            Inner::Serpent(c) => c.decrypt(&n, p),
        };
        out.map_err(|_| anyhow!("bad frame"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_all_ciphers() {
        let key = [7u8; 32];
        for kind in Kind::ALL {
            let mut tx = Cipher::new(kind, &key);
            let mut rx = Cipher::new(kind, &key);
            for msg in [&b"hello"[..], b"", &[0u8; 5000]] {
                let ct = tx.seal(b"len", msg).unwrap();
                assert_eq!(rx.open(b"len", &ct).unwrap(), msg, "{}", kind.name());
            }
        }
    }

    #[test]
    fn tamper_and_replay_fail() {
        let key = [1u8; 32];
        let mut tx = Cipher::new(Kind::SerpentGcm, &key);
        let mut rx = Cipher::new(Kind::SerpentGcm, &key);
        let mut ct = tx.seal(b"", b"hello").unwrap();
        ct[0] ^= 1;
        assert!(rx.open(b"", &ct).is_err());
        let ct = tx.seal(b"", b"again").unwrap();
        // rx counter is now 1, tx used 1: in step again.
        assert!(rx.open(b"", &ct).is_ok());
        assert!(rx.open(b"", &ct).is_err(), "replay must fail");
    }

    #[test]
    fn ciphers_differ() {
        let key = [9u8; 32];
        let a = Cipher::new(Kind::Aes256Gcm, &key).seal(b"", b"same").unwrap();
        let t = Cipher::new(Kind::TwofishGcm, &key).seal(b"", b"same").unwrap();
        let s = Cipher::new(Kind::SerpentGcm, &key).seal(b"", b"same").unwrap();
        assert!(a != t && t != s && a != s);
    }

    #[test]
    fn whole_key_is_used() {
        // A change in the last key byte must change the output, so no cipher
        // silently truncates the key to 128 bits.
        let mut other = [5u8; 32];
        other[31] = 6;
        for kind in Kind::ALL {
            let a = Cipher::new(kind, &[5u8; 32]).seal(b"", b"same").unwrap();
            let b = Cipher::new(kind, &other).seal(b"", b"same").unwrap();
            assert_ne!(a, b, "{}", kind.name());
        }
    }

    #[test]
    fn negotiation_follows_initiator() {
        let offered = parse_list("serpent-gcm, aes256-gcm").unwrap();
        let accepted = parse_list("aes256-gcm,serpent-gcm").unwrap();
        assert_eq!(negotiate(&offered, &accepted), Some(Kind::SerpentGcm));
        assert_eq!(negotiate(&[Kind::TwofishGcm], &accepted), None);
        assert!(parse_list("rot13").is_err());
    }
}
