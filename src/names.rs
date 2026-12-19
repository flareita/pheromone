//! Node names, country codes and the proof of work that claims a name.

use sha2::{Digest, Sha256};

pub const MIN_NAME: usize = 3;
pub const MAX_NAME: usize = 16;

/// Leading zero bits needed to claim a name: a few seconds of CPU, once.
#[cfg(not(any(test, feature = "test-util")))]
pub const POW_BITS: u32 = 24;
#[cfg(any(test, feature = "test-util"))]
pub const POW_BITS: u32 = 6;

/// One word: 3 to 16 of `a-z`, `0-9` and `-`, not starting or ending with `-`.
pub fn valid_name(n: &str) -> bool {
    (MIN_NAME..=MAX_NAME).contains(&n.len())
        && n.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !n.starts_with('-')
        && !n.ends_with('-')
}

/// ISO 3166-1 alpha-2 codes.
const COUNTRIES: &str = "AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI \
BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ \
DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ \
GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN \
KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS \
MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT \
PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF \
TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW";

/// An ISO code, or empty for "not said".
pub fn valid_country(c: &str) -> bool {
    c.is_empty() || (c.len() == 2 && COUNTRIES.split_ascii_whitespace().any(|x| x == c))
}

fn pow_hash(net: &str, key: &[u8; 32], name: &str, nonce: u64) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(crate::handshake::label(net, "name "));
    h.update(key);
    h.update(name.as_bytes());
    h.update(nonce.to_be_bytes());
    h.finalize().into()
}

fn zero_bits(h: &[u8; 32]) -> u32 {
    let mut n = 0;
    for b in h {
        if *b == 0 {
            n += 8;
        } else {
            return n + b.leading_zeros();
        }
    }
    n
}

/// Whether `nonce` claims `name` for `key` in the network `net`. A claim
/// holds in its own network only.
pub fn check_claim(net: &str, key: &[u8; 32], name: &str, nonce: u64) -> bool {
    zero_bits(&pow_hash(net, key, name, nonce)) >= POW_BITS
}

/// Finds a nonce that claims `name` for `key` in the network `net`.
pub fn claim(net: &str, key: &[u8; 32], name: &str) -> u64 {
    let mut nonce: u64 = rand::random::<u32>() as u64;
    while !check_claim(net, key, name, nonce) {
        nonce = nonce.wrapping_add(1);
    }
    nonce
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        for ok in ["flare", "ant", "night-owl", "x99", "abcdefghijklmnop"] {
            assert!(valid_name(ok), "{ok}");
        }
        for bad in
            ["", "ab", "Flare", "fla re", "flare.it", "-ant", "ant-", "аnt", "abcdefghijklmnopq", "a@b"]
        {
            assert!(!valid_name(bad), "{bad}");
        }
    }

    #[test]
    fn countries() {
        assert_eq!(COUNTRIES.split_ascii_whitespace().count(), 249);
        assert!(valid_country("IT") && valid_country("US") && valid_country(""));
        assert!(!valid_country("XX") && !valid_country("it") && !valid_country("ITA"));
    }

    #[test]
    fn claims() {
        let key = [1u8; 32];
        let n = claim("test", &key, "flare");
        assert!(check_claim("test", &key, "flare", n));
        // The nonce is bound to the network, the key and the name. One in
        // 2^6 random checks passes by chance, so try a few.
        let other = (0..8).filter(|i| check_claim("test", &[*i as u8 + 2; 32], "flare", n)).count();
        assert!(other < 8);
        let nets = ["one", "two", "three", "four", "five", "six", "seven", "eight"];
        assert!(nets.iter().filter(|net| check_claim(net, &key, "flare", n)).count() < 8);
    }
}
