//! Node names, country codes and the `name@digits` form that tells two
//! nodes of the same name apart.

use anyhow::{Result, bail};

pub const MIN_NAME: usize = 3;
pub const MAX_NAME: usize = 16;
/// Hex digits of the fingerprint shown after `@`.
pub const DIGITS: usize = 5;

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

/// How a node is shown: its name, `@` and the first `DIGITS` hex digits
/// of its fingerprint, such as `flare@3f9a1`.
pub fn handle(name: &str, key: &[u8; 32]) -> String {
    handle_with(name, key, DIGITS)
}

/// Like `handle`, with `digits` hex digits, at most 32.
pub fn handle_with(name: &str, key: &[u8; 32], digits: usize) -> String {
    let hex = crate::record::hex(&key[..16]);
    format!("{name}@{}", &hex[..digits.min(32)])
}

/// What someone typed to reach a node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    /// All 32 hex digits of a fingerprint, with or without spaces.
    Fingerprint([u8; 16]),
    /// `name@digits`: the node whose fingerprint starts with the digits.
    /// The name only checks.
    Handle { name: String, digits: String },
    /// A bare name.
    Name(String),
    /// Anything else: a host, with or without a port.
    Address(String),
}

/// Reads a target. Names and digits are taken in lower case, so
/// `Flare@3F9A1` is `flare@3f9a1`.
pub fn parse_target(s: &str) -> Result<Target> {
    let s = s.trim();
    if let Some(id) = crate::identity::parse_fingerprint(s) {
        return Ok(Target::Fingerprint(id));
    }
    let lower = s.to_ascii_lowercase();
    if let Some((name, digits)) = lower.split_once('@') {
        if !valid_name(name) {
            bail!("'{name}' is not a name: 3 to 16 of a-z, 0-9 or -");
        }
        if digits.is_empty() || digits.len() > 32 || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
            bail!("after @ come the first hex digits of the fingerprint, such as {name}@3f9a1");
        }
        return Ok(Target::Handle { name: name.into(), digits: digits.into() });
    }
    if valid_name(&lower) {
        return Ok(Target::Name(lower));
    }
    Ok(Target::Address(s.to_string()))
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
    fn handles() {
        let mut key = [0u8; 32];
        key[..3].copy_from_slice(&[0x3f, 0x9a, 0x1c]);
        assert_eq!(handle("flare", &key), "flare@3f9a1");
        assert_eq!(handle_with("flare", &key, 6), "flare@3f9a1c");
        assert_eq!(handle_with("flare", &key, 99).len(), "flare@".len() + 32);
    }

    #[test]
    fn targets() {
        let handle = |n: &str, d: &str| Target::Handle { name: n.into(), digits: d.into() };
        assert_eq!(parse_target("flare@3f9a1").unwrap(), handle("flare", "3f9a1"));
        assert_eq!(parse_target(" Flare@3F9A1 ").unwrap(), handle("flare", "3f9a1"));
        assert_eq!(parse_target("flare@3").unwrap(), handle("flare", "3"));
        assert_eq!(parse_target("Flare").unwrap(), Target::Name("flare".into()));
        assert_eq!(parse_target("www.flare.it:11011").unwrap(), Target::Address("www.flare.it:11011".into()));
        assert_eq!(parse_target("[::1]:5").unwrap(), Target::Address("[::1]:5".into()));
        let fp = "3f9a 12bc 0d4e 77a1 9b20 c3f5 6e18 a0d2";
        assert!(matches!(parse_target(fp).unwrap(), Target::Fingerprint(_)));
        assert!(matches!(parse_target(&fp.to_uppercase()).unwrap(), Target::Fingerprint(_)));
        for bad in ["flare@", "flare@xyz", "fl@3f9a1", "flare@3f9a1@2", "@3f9a1"] {
            assert!(parse_target(bad).is_err(), "{bad}");
        }
    }
}
