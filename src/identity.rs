//! The node's hybrid identity: Ed25519 and ML-DSA-65, stored in
//! `identity.key` as their two seeds and the nonce of its proof of work
//! (SPEC.md 2).

use crate::wire::{Buf, Rd};
use anyhow::{Context, Result, anyhow, bail};
use ed25519_dalek::Signer;
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65, Signature};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::sync::Arc;

pub const ED_PUB_LEN: usize = 32;
pub const PQ_PUB_LEN: usize = 1952;
pub const ED_SIG_LEN: usize = 64;
pub const PQ_SIG_LEN: usize = 3309;
/// A hybrid signature: Ed25519 then ML-DSA-65.
pub const SIG_LEN: usize = ED_SIG_LEN + PQ_SIG_LEN;
/// Context string of every ML-DSA signature.
const PQ_CONTEXT: &[u8] = b"pheromone";
/// Zero bits at the end of a key, by default: a few seconds of CPU, once
/// per identity. Without them anyone could make in a second a key whose
/// fingerprint starts with chosen digits.
#[cfg(not(any(test, feature = "test-util")))]
pub const DEFAULT_KEY_BITS: u32 = 24;
#[cfg(any(test, feature = "test-util"))]
pub const DEFAULT_KEY_BITS: u32 = 4;
/// `identity.key`: both seeds and the nonce.
const FILE_LEN: usize = 72;

/// The public half of an identity. Everything that names a node uses `key`,
/// the SHA-256 of both public keys and the nonce.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicId {
    ed: [u8; ED_PUB_LEN],
    pq: Arc<[u8]>,
    nonce: u64,
    key: [u8; 32],
}

impl std::fmt::Debug for PublicId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PublicId({})", fingerprint(self))
    }
}

impl PublicId {
    pub fn new(ed: [u8; ED_PUB_LEN], pq: &[u8], nonce: u64) -> Result<PublicId> {
        if pq.len() != PQ_PUB_LEN {
            bail!("bad ML-DSA key length");
        }
        ed25519_dalek::VerifyingKey::from_bytes(&ed).map_err(|_| anyhow!("bad Ed25519 key"))?;
        let key = key_hash(&public_hasher(&ed, pq), nonce);
        Ok(PublicId { ed, pq: pq.into(), nonce, key })
    }

    /// The key that names this node: SHA-256 of both public keys and the
    /// nonce.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.key
    }

    /// The zero bits at the end of the key: the work it took.
    pub fn work(&self) -> u32 {
        key_work(&self.key)
    }

    pub fn write(&self, b: &mut Buf) {
        b.raw(&self.ed).raw(&self.pq).u64(self.nonce);
    }

    pub fn read(rd: &mut Rd) -> Result<PublicId> {
        let ed = rd.array::<ED_PUB_LEN>()?;
        let pq = rd.take(PQ_PUB_LEN)?;
        let nonce = rd.u64()?;
        PublicId::new(ed, pq, nonce)
    }

    /// Like `read`, refusing a key with less than `bits` of work.
    pub fn read_worked(rd: &mut Rd, bits: u32) -> Result<PublicId> {
        let id = PublicId::read(rd)?;
        if id.work() < bits {
            bail!("the key lacks its proof of work");
        }
        Ok(id)
    }

    /// Checks a hybrid signature: both halves must hold.
    pub fn verify(&self, msg: &[u8], sig: &[u8]) -> Result<()> {
        if sig.len() != SIG_LEN {
            bail!("bad signature length");
        }
        let (es, ps) = sig.split_at(ED_SIG_LEN);
        let ed = ed25519_dalek::VerifyingKey::from_bytes(&self.ed).map_err(|_| anyhow!("bad Ed25519 key"))?;
        let es = ed25519_dalek::Signature::from_bytes(es.try_into().expect("64 bytes"));
        ed.verify_strict(msg, &es).map_err(|_| anyhow!("bad Ed25519 signature"))?;
        let vk_enc =
            EncodedVerifyingKey::<MlDsa65>::try_from(&self.pq[..]).map_err(|_| anyhow!("bad ML-DSA key"))?;
        let vk = ml_dsa::VerifyingKey::<MlDsa65>::decode(&vk_enc);
        let ps_enc =
            EncodedSignature::<MlDsa65>::try_from(ps).map_err(|_| anyhow!("bad ML-DSA signature"))?;
        let ps = Signature::<MlDsa65>::decode(&ps_enc).ok_or_else(|| anyhow!("bad ML-DSA signature"))?;
        if !vk.verify_with_context(msg, PQ_CONTEXT, &ps) {
            bail!("bad ML-DSA signature");
        }
        Ok(())
    }
}

#[derive(Clone)]
pub struct Identity {
    ed: ed25519_dalek::SigningKey,
    pq: Arc<ml_dsa::SigningKey<MlDsa65>>,
    public: PublicId,
}

impl Identity {
    /// The identity of both seeds with `nonce`, whatever work it gives.
    pub fn from_seeds(ed_seed: &[u8; 32], pq_seed: &[u8; 32], nonce: u64) -> Identity {
        let (ed, pq, pq_pub) = keys(ed_seed, pq_seed);
        let public = PublicId::new(ed.verifying_key().to_bytes(), &pq_pub, nonce).expect("valid keys");
        Identity { ed, pq: Arc::new(pq), public }
    }

    /// The identity of both seeds with the first nonce worth `bits`. Takes
    /// a few seconds for 24 bits, on every core.
    pub fn worked(ed_seed: &[u8; 32], pq_seed: &[u8; 32], bits: u32) -> Identity {
        let (ed, _, pq_pub) = keys(ed_seed, pq_seed);
        let nonce = find_nonce(&ed.verifying_key().to_bytes(), &pq_pub, bits);
        Identity::from_seeds(ed_seed, pq_seed, nonce)
    }

    /// Loads the identity, or creates and saves a new one when the file is
    /// missing. Its key needs `bits` of work. A file from 1.x holds only
    /// the two seeds and one from before 1.0 only the Ed25519 seed: they
    /// keep their seeds, get the nonce and the node a new key. So does a
    /// file whose nonce is worth fewer bits.
    pub fn load_or_create(path: &Path, bits: u32) -> Result<Identity> {
        if !path.exists() {
            let id = Identity::worked(&rand::random(), &rand::random(), bits);
            write_private(path, &id.file())?;
            return Ok(id);
        }
        let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        let seed = |at: usize| -> [u8; 32] { bytes[at..at + 32].try_into().expect("32 bytes") };
        let (ed, pq, nonce) = match bytes.len() {
            FILE_LEN => {
                (seed(0), seed(32), Some(u64::from_be_bytes(bytes[64..].try_into().expect("8 bytes"))))
            }
            64 => (seed(0), seed(32), None),
            32 => (seed(0), rand::random(), None),
            _ => bail!("{} is not a valid identity file", path.display()),
        };
        if let Some(n) = nonce {
            let id = Identity::from_seeds(&ed, &pq, n);
            if id.public.work() >= bits {
                return Ok(id);
            }
        }
        let id = Identity::worked(&ed, &pq, bits);
        let tmp = path.with_extension("new");
        let _ = std::fs::remove_file(&tmp);
        write_private(&tmp, &id.file())?;
        std::fs::rename(&tmp, path).with_context(|| format!("updating {}", path.display()))?;
        Ok(id)
    }

    /// The bytes of `identity.key`: both seeds, then the nonce.
    fn file(&self) -> Vec<u8> {
        let mut out = self.ed.to_bytes().to_vec();
        out.extend_from_slice(&self.pq_seed());
        out.extend_from_slice(&self.public.nonce.to_be_bytes());
        out
    }

    fn pq_seed(&self) -> [u8; 32] {
        self.pq.to_seed().into()
    }

    /// Both seeds and the nonce, for a copy of the identity elsewhere.
    pub fn secrets(&self) -> ([u8; 32], [u8; 32], u64) {
        (self.ed.to_bytes(), self.pq_seed(), self.public.nonce)
    }

    pub fn public(&self) -> &PublicId {
        &self.public
    }

    pub fn fingerprint(&self) -> String {
        fingerprint(&self.public)
    }

    /// A hybrid signature over `msg`, `SIG_LEN` bytes.
    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        let mut out = self.ed.sign(msg).to_bytes().to_vec();
        let ps = self.pq.expanded_key().sign_deterministic(msg, PQ_CONTEXT).expect("short context");
        out.extend_from_slice(&ps.encode());
        out
    }
}

fn keys(
    ed_seed: &[u8; 32],
    pq_seed: &[u8; 32],
) -> (ed25519_dalek::SigningKey, ml_dsa::SigningKey<MlDsa65>, Vec<u8>) {
    let ed = ed25519_dalek::SigningKey::from_bytes(ed_seed);
    let pq = ml_dsa::SigningKey::<MlDsa65>::from_seed(&(*pq_seed).into());
    let pq_pub = pq.expanded_key().verifying_key().encode().to_vec();
    (ed, pq, pq_pub)
}

/// SHA-256 after both public keys. The nonce comes last, so the search for
/// it hashes only the last block again.
fn public_hasher(ed: &[u8], pq: &[u8]) -> Sha256 {
    let mut h = Sha256::new();
    h.update(ed);
    h.update(pq);
    h
}

fn key_hash(h: &Sha256, nonce: u64) -> [u8; 32] {
    let mut h = h.clone();
    h.update(nonce.to_be_bytes());
    h.finalize().into()
}

/// The zero bits at the end of a key. The end is outside the fingerprint,
/// which stays random.
pub fn key_work(key: &[u8; 32]) -> u32 {
    let mut n = 0;
    for b in key.iter().rev() {
        if *b == 0 {
            n += 8;
        } else {
            return n + b.trailing_zeros();
        }
    }
    n
}

/// The smallest nonce that gives a key worth `bits`, so the same seeds
/// always give the same key, on any computer. Every core searches its own
/// part of each round.
fn find_nonce(ed: &[u8], pq: &[u8], bits: u32) -> u64 {
    const CHUNK: u64 = 1 << 16;
    let base = public_hasher(ed, pq);
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get()) as u64;
    let mut round = 0u64;
    loop {
        let found = std::thread::scope(|s| {
            let workers: Vec<_> = (0..threads)
                .map(|t| {
                    let base = &base;
                    let from = (round * threads + t) * CHUNK;
                    s.spawn(move || (from..from + CHUNK).find(|n| key_work(&key_hash(base, *n)) >= bits))
                })
                .collect();
            workers.into_iter().filter_map(|w| w.join().expect("search thread")).min()
        });
        if let Some(n) = found {
            return n;
        }
        round += 1;
    }
}

/// First 16 bytes of the node's key.
pub fn node_id(key: &PublicId) -> [u8; 16] {
    id_of(key.as_bytes())
}

/// First 16 bytes of a key.
pub fn id_of(key: &[u8; 32]) -> [u8; 16] {
    key[..16].try_into().expect("16 bytes")
}

/// The node ID that a fingerprint spells, written as `fingerprint` shows
/// it or without spaces, in upper or lower case.
pub fn parse_fingerprint(s: &str) -> Option<[u8; 16]> {
    let hex: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if hex.len() != 32 {
        return None;
    }
    let mut id = [0u8; 16];
    for (i, pair) in hex.chunks(2).enumerate() {
        id[i] = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(id)
}

/// The node ID in hex, in groups of four.
pub fn fingerprint(key: &PublicId) -> String {
    node_id(key).chunks(2).map(|c| format!("{:02x}{:02x}", c[0], c[1])).collect::<Vec<_>>().join(" ")
}

fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .with_context(|| format!("creating {}", path.display()))?;
        f.write_all(data)?;
    }
    #[cfg(not(unix))]
    std::fs::write(path, data).with_context(|| format!("creating {}", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::ident;

    #[test]
    fn fingerprints_read_back() {
        let id = ident(3);
        let fp = id.fingerprint();
        let want = Some(node_id(id.public()));
        assert_eq!(parse_fingerprint(&fp), want);
        assert_eq!(parse_fingerprint(&fp.replace(' ', "")), want);
        assert_eq!(parse_fingerprint(&format!("  {}  ", fp.to_uppercase())), want);
        for bad in [
            "",
            "flare",
            &fp[..fp.len() - 1],
            &format!("{fp}0"),
            &fp.replacen(|c: char| c.is_ascii_hexdigit(), "g", 1),
        ] {
            assert_eq!(parse_fingerprint(bad), None, "{bad}");
        }
    }

    #[test]
    fn fingerprint_shape() {
        let fp = ident(3).fingerprint();
        assert_eq!(fp.len(), 8 * 4 + 7);
        assert_eq!(fp.split(' ').count(), 8);
    }

    #[test]
    fn hybrid_signature_needs_both_halves() {
        let (a, b) = (ident(1), ident(2));
        let sig = a.sign(b"hello");
        assert_eq!(sig.len(), SIG_LEN);
        assert!(a.public().verify(b"hello", &sig).is_ok());
        assert!(a.public().verify(b"hellO", &sig).is_err());
        assert!(b.public().verify(b"hello", &sig).is_err());
        // A valid Ed25519 half with a broken ML-DSA half fails, and the
        // other way round.
        let mut s = sig.clone();
        s[ED_SIG_LEN + 100] ^= 1;
        assert!(a.public().verify(b"hello", &s).is_err());
        let mut s = sig.clone();
        s[10] ^= 1;
        assert!(a.public().verify(b"hello", &s).is_err());
        // Halves from two different keys do not combine.
        let other = b.sign(b"hello");
        let mut mixed = sig[..ED_SIG_LEN].to_vec();
        mixed.extend_from_slice(&other[ED_SIG_LEN..]);
        assert!(a.public().verify(b"hello", &mixed).is_err());
    }

    #[test]
    fn old_identity_files_are_upgraded() {
        let dir = std::env::temp_dir().join(format!("pheromone-id-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("identity.key");
        // Before 1.0: the Ed25519 seed only.
        std::fs::write(&path, [9u8; 32]).unwrap();
        let a = Identity::load_or_create(&path, 8).unwrap();
        assert_eq!(std::fs::read(&path).unwrap().len(), FILE_LEN);
        assert_eq!(a.ed.to_bytes(), [9u8; 32], "the Ed25519 seed is kept");
        assert!(a.public().work() >= 8);
        let b = Identity::load_or_create(&path, 8).unwrap();
        assert_eq!(a.public(), b.public(), "the nonce is kept");
        // 1.x: both seeds, no nonce. The seeds stay, the key changes.
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, [[3u8; 32], [4u8; 32]].concat()).unwrap();
        let c = Identity::load_or_create(&path, 8).unwrap();
        assert_eq!(c.secrets().0, [3u8; 32]);
        assert_eq!(c.secrets().1, [4u8; 32]);
        assert!(c.public().work() >= 8);
        // More bits asked than the file has: a new nonce, same seeds.
        let d = Identity::load_or_create(&path, 12).unwrap();
        assert!(d.public().work() >= 12);
        assert_eq!(d.secrets().0, [3u8; 32]);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn work_is_at_the_end_of_the_key() {
        let mut k = [0xffu8; 32];
        assert_eq!(key_work(&k), 0);
        k[31] = 0;
        k[30] = 0b1111_1000;
        assert_eq!(key_work(&k), 11);
        assert_eq!(key_work(&[0; 32]), 256);
        let id = Identity::worked(&[5; 32], &[6; 32], 10);
        assert!(id.public().work() >= 10);
        // The nonce travels with the key and gives the same key back.
        let mut b = Buf::default();
        id.public().write(&mut b);
        assert_eq!(&PublicId::read(&mut Rd(&b.0)).unwrap(), id.public());
        assert!(PublicId::read_worked(&mut Rd(&b.0), 10).is_ok());
        let lazy = Identity::from_seeds(&[5; 32], &[6; 32], id.secrets().2 + 1);
        let mut b = Buf::default();
        lazy.public().write(&mut b);
        if lazy.public().work() < 10 {
            assert!(PublicId::read_worked(&mut Rd(&b.0), 10).is_err());
        }
    }
}
