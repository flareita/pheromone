//! Signed node records spread by gossip, in binary (SPEC.md 6).

use crate::identity::{Identity, PublicId, SIG_LEN};
use crate::names;
use crate::wire::{Buf, Rd};
use anyhow::{Result, bail};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// Longest a record may live.
pub const MAX_LIFE: u64 = 6 * 3600;
/// Clock difference tolerated for records from the future.
pub const SKEW: u64 = 600;
pub const MAX_ENDPOINTS: usize = 4;
/// Most users a router vouches for in one record.
pub const MAX_LINKED: usize = 1000;
/// Largest encoded record: a router with every link listed.
pub const MAX_RECORD: usize = 4096 + SIG_LEN + MAX_LINKED * 16;
/// The node left: its last record, sent when it quits. The only flag of
/// the protocol: the other bits belong to the application.
pub const FLAG_OFFLINE: u8 = 4;
/// The flags an application may set in its record.
pub const APP_FLAGS: u8 = !FLAG_OFFLINE;

const EP_VIA: u8 = 1;
const EP_V4: u8 = 4;
const EP_V6: u8 = 6;

/// How to reach a node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Endpoint {
    /// A router's address.
    Direct(SocketAddr),
    /// Linked to the router with this key.
    Via([u8; 32]),
}

impl Endpoint {
    /// A type byte, a length byte and the data, so a node can skip a type
    /// it does not know.
    fn write(&self, b: &mut Buf) {
        match self {
            Endpoint::Direct(SocketAddr::V4(a)) => b.u8(EP_V4).u8(6).raw(&a.ip().octets()).u16(a.port()),
            Endpoint::Direct(SocketAddr::V6(a)) => b.u8(EP_V6).u8(18).raw(&a.ip().octets()).u16(a.port()),
            Endpoint::Via(k) => b.u8(EP_VIA).u8(32).raw(k),
        };
    }

    /// `None` for a type this version does not know.
    fn read(r: &mut Rd) -> Result<Option<Endpoint>> {
        let t = r.u8()?;
        let len = r.u8()? as usize;
        let data = r.take(len)?;
        let mut d = Rd(data);
        let e = match t {
            EP_V4 => {
                let ip = Ipv4Addr::from(d.array::<4>()?);
                Endpoint::Direct(SocketAddr::new(IpAddr::V4(ip), d.u16()?))
            }
            EP_V6 => {
                let ip = Ipv6Addr::from(d.array::<16>()?);
                Endpoint::Direct(SocketAddr::new(IpAddr::V6(ip), d.u16()?))
            }
            EP_VIA => Endpoint::Via(d.array::<32>()?),
            _ => return Ok(None),
        };
        if !d.0.is_empty() {
            bail!("endpoint of type {t} too long");
        }
        Ok(Some(e))
    }
}

/// Something a later version adds to a record: a type and its data. A
/// node keeps the record and skips the types it does not know. The
/// signature covers them all.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Extension {
    pub kind: u16,
    pub data: Vec<u8>,
}

/// Most extensions in one record.
pub const MAX_EXTENSIONS: usize = 16;

#[derive(Clone, Debug)]
pub struct Record {
    pub key: PublicId,
    pub name: String,
    pub country: String,
    pub flags: u8,
    pub endpoints: Vec<Endpoint>,
    /// Routers only: node IDs of the users with a live link.
    pub linked: Vec<[u8; 16]>,
    pub issued: u64,
    pub expires: u64,
    pub extensions: Vec<Extension>,
}

impl Record {
    fn body(&self) -> Vec<u8> {
        let mut b = Buf::default();
        self.key.write(&mut b);
        b.str(&self.name);
        let c = self.country.as_bytes();
        b.raw(if c.len() == 2 { c } else { &[0, 0] }).u8(self.flags);
        b.u8(self.endpoints.len() as u8);
        for e in &self.endpoints {
            e.write(&mut b);
        }
        b.u16(self.linked.len() as u16);
        for id in &self.linked {
            b.raw(id);
        }
        b.u64(self.issued).u64(self.expires);
        b.u8(self.extensions.len() as u8);
        for x in &self.extensions {
            b.u16(x.kind).u16(x.data.len() as u16).raw(&x.data);
        }
        b.0
    }

    /// Signs the record for the network `net`.
    pub fn sign(&self, net: &str, id: &Identity) -> Vec<u8> {
        let body = self.body();
        let sig = id.sign(&signed(net, &body));
        let mut out = body;
        out.extend_from_slice(&sig);
        out
    }

    /// Decodes and checks everything that does not depend on the time. A
    /// record of another network fails the signature.
    pub fn decode(bytes: &[u8], net: &str, bits: u32) -> Result<Record> {
        if bytes.len() > MAX_RECORD {
            bail!("record too large");
        }
        let mut r = Rd(bytes);
        let key = PublicId::read_worked(&mut r, bits)?;
        let name = r.str()?;
        let country = match r.array::<2>()? {
            [0, 0] => String::new(),
            c => String::from_utf8(c.to_vec()).unwrap_or_default(),
        };
        let flags = r.u8()?;
        let n = r.u8()? as usize;
        if n > MAX_ENDPOINTS {
            bail!("too many endpoints");
        }
        let endpoints: Vec<Endpoint> = (0..n)
            .map(|_| Endpoint::read(&mut r))
            .collect::<Result<Vec<_>>>()?
            .into_iter()
            .flatten()
            .collect();
        let n = r.u16()? as usize;
        if n > MAX_LINKED {
            bail!("too many linked users");
        }
        let linked = (0..n).map(|_| r.array::<16>()).collect::<Result<Vec<_>>>()?;
        let (issued, expires) = (r.u64()?, r.u64()?);
        let n = r.u8()? as usize;
        if n > MAX_EXTENSIONS {
            bail!("too many extensions");
        }
        let mut extensions = Vec::with_capacity(n);
        for _ in 0..n {
            let kind = r.u16()?;
            let len = r.u16()? as usize;
            extensions.push(Extension { kind, data: r.take(len)?.to_vec() });
        }
        let body_len = bytes.len() - r.0.len();
        let sig = r.take(SIG_LEN)?;
        if !r.0.is_empty() {
            bail!("trailing bytes");
        }
        if !names::valid_name(&name) {
            bail!("bad name");
        }
        if !names::valid_country(&country) {
            bail!("bad country");
        }
        if expires < issued || expires - issued > MAX_LIFE {
            bail!("bad lifetime");
        }
        // Last: the signature is the expensive check.
        key.verify(&signed(net, &bytes[..body_len]), sig)
            .map_err(|_| anyhow::anyhow!("bad record signature"))?;
        Ok(Record { key, name, country, flags, endpoints, linked, issued, expires, extensions })
    }

    pub fn fresh(&self, now: u64) -> bool {
        self.issued <= now + SKEW && self.expires > now
    }

    pub fn direct(&self) -> impl Iterator<Item = SocketAddr> + '_ {
        self.endpoints.iter().filter_map(|e| match e {
            Endpoint::Direct(a) => Some(*a),
            Endpoint::Via(_) => None,
        })
    }

    pub fn via(&self) -> impl Iterator<Item = [u8; 32]> + '_ {
        self.endpoints.iter().filter_map(|e| match e {
            Endpoint::Via(k) => Some(*k),
            Endpoint::Direct(_) => None,
        })
    }
}

/// The key a record's bytes claim, without checking anything: what to look
/// the record up by before paying for its signature.
pub fn key_of(bytes: &[u8]) -> Option<[u8; 32]> {
    use crate::identity::{ED_PUB_LEN, PQ_PUB_LEN};
    use sha2::Digest;
    Some(sha2::Sha256::digest(bytes.get(..ED_PUB_LEN + PQ_PUB_LEN + 8)?).into())
}

fn signed(net: &str, body: &[u8]) -> Vec<u8> {
    let mut data = crate::handshake::label(net, "record ");
    data.extend_from_slice(body);
    data
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn unhex<const N: usize>(s: &str) -> Option<[u8; N]> {
    if s.len() != 2 * N {
        return None;
    }
    let mut out = [0u8; N];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

pub fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::testing::{NET, ident};

    pub fn make(seed: u8, name: &str, endpoints: Vec<Endpoint>, issued: u64) -> (Identity, Vec<u8>) {
        let id = ident(seed);
        let rec = Record {
            key: id.public().clone(),
            name: name.into(),
            country: "IT".into(),
            flags: 1,
            endpoints,
            linked: vec![],
            issued,
            expires: issued + 3600,
            extensions: vec![],
        };
        let bytes = rec.sign(NET, &id);
        (id, bytes)
    }

    #[test]
    fn round_trip() {
        let eps = vec![
            Endpoint::Direct("1.2.3.4:11".parse().unwrap()),
            Endpoint::Direct("[2001:db8::1]:11".parse().unwrap()),
            Endpoint::Via([7; 32]),
        ];
        let (id, bytes) = make(1, "flare", eps.clone(), 1000);
        let r = Record::decode(&bytes, NET, crate::testing::BITS).unwrap();
        assert_eq!(&r.key, id.public());
        assert_eq!(r.name, "flare");
        assert_eq!(r.endpoints, eps);
        assert!(r.fresh(2000) && !r.fresh(5000) && !r.fresh(0));
        assert_eq!(r.direct().count(), 2);
        assert_eq!(r.via().count(), 1);
    }

    /// What a later version adds is kept and signed, and what this one
    /// does not know is skipped, not refused.
    #[test]
    fn records_can_grow() {
        let id = ident(4);
        let rec = Record {
            key: id.public().clone(),
            name: "flare".into(),
            country: String::new(),
            flags: 0,
            endpoints: vec![Endpoint::Via([7; 32])],
            linked: vec![],
            issued: 1000,
            expires: 2000,
            extensions: vec![Extension { kind: 9, data: b"later".to_vec() }],
        };
        let bytes = rec.sign(NET, &id);
        let back = Record::decode(&bytes, NET, crate::testing::BITS).unwrap();
        assert_eq!(back.extensions, rec.extensions);
        let mut tampered = bytes.clone();
        let at = bytes.len() - SIG_LEN - 2;
        tampered[at] ^= 1;
        assert!(Record::decode(&tampered, NET, crate::testing::BITS).is_err(), "signed");
        // An endpoint of an unknown type, 0x33 with 3 bytes, among the
        // known ones: the record is kept without it.
        let mut b = Buf::default();
        id.public().write(&mut b);
        b.str("flare").raw(&[0, 0]).u8(0).u8(2);
        b.u8(0x33).u8(3).raw(b"new");
        Endpoint::Via([7; 32]).write(&mut b);
        b.u16(0).u64(1000).u64(2000).u8(0);
        let body = b.0;
        let mut bytes = body.clone();
        bytes.extend_from_slice(&id.sign(&signed(NET, &body)));
        let back = Record::decode(&bytes, NET, crate::testing::BITS).unwrap();
        assert_eq!(back.endpoints, vec![Endpoint::Via([7; 32])]);
    }

    #[test]
    fn tampering_is_caught() {
        let (_, bytes) = make(1, "flare", vec![], 1000);
        for i in [0, 40, 2000, bytes.len() - SIG_LEN - 1, bytes.len() - SIG_LEN + 3, bytes.len() - 1] {
            let mut b = bytes.clone();
            b[i] ^= 1;
            assert!(Record::decode(&b, NET, crate::testing::BITS).is_err(), "byte {i}");
        }
    }

    #[test]
    fn rules_are_enforced() {
        let id = ident(3);
        let good = Record {
            key: id.public().clone(),
            name: "flare".into(),
            country: "IT".into(),
            flags: 0,
            endpoints: vec![],
            linked: vec![[5; 16], [6; 16]],
            issued: 1000,
            expires: 2000,
            extensions: vec![],
        };
        assert!(Record::decode(&good.sign(NET, &id), NET, crate::testing::BITS).is_ok());
        assert!(
            Record::decode(&good.sign(NET, &id), "other", crate::testing::BITS).is_err(),
            "another network"
        );
        let mut r = good.clone();
        r.name = "Flare".into();
        assert!(Record::decode(&r.sign(NET, &id), NET, crate::testing::BITS).is_err());
        let mut r = good.clone();
        r.country = "XX".into();
        assert!(Record::decode(&r.sign(NET, &id), NET, crate::testing::BITS).is_err());
        let mut r = good.clone();
        r.expires = r.issued + MAX_LIFE + 1;
        assert!(Record::decode(&r.sign(NET, &id), NET, crate::testing::BITS).is_err());
    }
}
