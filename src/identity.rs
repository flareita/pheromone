//! The node's hybrid identity: Ed25519 and ML-DSA-65, stored in
//! `identity.key` as their two seeds (SPEC.md 2).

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

/// The public half of an identity. Everything that names a node uses `key`,
/// the SHA-256 of both public keys.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicId {
    ed: [u8; ED_PUB_LEN],
    pq: Arc<[u8]>,
    key: [u8; 32],
}

impl std::fmt::Debug for PublicId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PublicId({})", fingerprint(self))
    }
}

impl PublicId {
    pub fn new(ed: [u8; ED_PUB_LEN], pq: &[u8]) -> Result<PublicId> {
        if pq.len() != PQ_PUB_LEN {
            bail!("bad ML-DSA key length");
        }
        ed25519_dalek::VerifyingKey::from_bytes(&ed).map_err(|_| anyhow!("bad Ed25519 key"))?;
        let mut h = Sha256::new();
        h.update(ed);
        h.update(pq);
        Ok(PublicId { ed, pq: pq.into(), key: h.finalize().into() })
    }

    /// The key that names this node: SHA-256 of both public keys.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.key
    }

    pub fn write(&self, b: &mut Buf) {
        b.raw(&self.ed).raw(&self.pq);
    }

    pub fn read(rd: &mut Rd) -> Result<PublicId> {
        let ed = rd.array::<ED_PUB_LEN>()?;
        let pq = rd.take(PQ_PUB_LEN)?;
        PublicId::new(ed, pq)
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
    pub fn from_seeds(ed_seed: &[u8; 32], pq_seed: &[u8; 32]) -> Identity {
        let ed = ed25519_dalek::SigningKey::from_bytes(ed_seed);
        let pq = ml_dsa::SigningKey::<MlDsa65>::from_seed(&(*pq_seed).into());
        let pq_pub = pq.expanded_key().verifying_key().encode();
        let public = PublicId::new(ed.verifying_key().to_bytes(), &pq_pub).expect("valid keys");
        Identity { ed, pq: Arc::new(pq), public }
    }

    /// Loads the key, or creates and saves a new one when the file is missing.
    /// A file from before 1.0 holds only the Ed25519 seed: it gets an ML-DSA
    /// seed added and the node a new key.
    pub fn load_or_create(path: &Path) -> Result<Identity> {
        if path.exists() {
            let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
            return match bytes.len() {
                64 => {
                    let ed: [u8; 32] = bytes[..32].try_into().expect("32 bytes");
                    let pq: [u8; 32] = bytes[32..].try_into().expect("32 bytes");
                    Ok(Identity::from_seeds(&ed, &pq))
                }
                32 => {
                    let ed: [u8; 32] = bytes[..].try_into().expect("32 bytes");
                    let pq: [u8; 32] = rand::random();
                    let mut both = ed.to_vec();
                    both.extend_from_slice(&pq);
                    let tmp = path.with_extension("new");
                    let _ = std::fs::remove_file(&tmp);
                    write_private(&tmp, &both)?;
                    std::fs::rename(&tmp, path).with_context(|| format!("updating {}", path.display()))?;
                    Ok(Identity::from_seeds(&ed, &pq))
                }
                _ => bail!("{} is not a valid identity file", path.display()),
            };
        }
        let (ed, pq): ([u8; 32], [u8; 32]) = (rand::random(), rand::random());
        let mut both = ed.to_vec();
        both.extend_from_slice(&pq);
        write_private(path, &both)?;
        Ok(Identity::from_seeds(&ed, &pq))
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
        let dir = std::env::temp_dir().join(format!("antwire-id-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("identity.key");
        std::fs::write(&path, [9u8; 32]).unwrap();
        let a = Identity::load_or_create(&path).unwrap();
        assert_eq!(std::fs::read(&path).unwrap().len(), 64);
        assert_eq!(a.ed.to_bytes(), [9u8; 32], "the Ed25519 seed is kept");
        let b = Identity::load_or_create(&path).unwrap();
        assert_eq!(a.public(), b.public());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
