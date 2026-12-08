//! What two peers must agree on about WireGuard without a word crossing
//! the wire: what a key looks like, the overlay address a key derives,
//! and the `wg://` URI that names a peer.
//!
//! Nothing here touches an interface or a socket. An overlay address is a
//! pure function of a public key under one well-known prefix, so both
//! ends of a tunnel compute each other's with no registry and no state.
//! Anyone can compute anyone's address; it is useless without the
//! matching private key, because the kernel drops packets from a key it
//! has not been told about before any handshake.

use std::net::Ipv6Addr;

use data_encoding::BASE64;
use sha2::{Digest, Sha256};
use thiserror::Error;

/// The overlay every FastATP peer lives on: one IPv6 unique-local /64,
/// chosen once at random (RFC 4193) and fixed here. It names no service
/// and is not a registry: it is a protocol constant, like a port number.
/// Peers built with another prefix can never reach peers at large.
pub const OVERLAY_PREFIX: [u8; 8] = [0xfd, 0x5a, 0x7a, 0x7f, 0x9c, 0x3e, 0x00, 0x00];

/// A key, or a URI naming one, that is not what WireGuard takes.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{0}")]
pub struct WireGuardError(String);

fn fail<T>(message: impl Into<String>) -> Result<T, WireGuardError> {
    Err(WireGuardError(message.into()))
}

/// The 32 bytes of a WireGuard static key, written in standard base64
/// (44 characters, padded).
pub fn key_bytes(key: &str) -> Result<[u8; 32], WireGuardError> {
    // the spare bits of the last character are not checked: a key is the
    // 32 bytes it decodes to
    let mut spec = BASE64.specification();
    spec.check_trailing_bits = false;
    let lenient = spec.encoding().expect("the base64 alphabet");
    let Ok(raw) = lenient.decode(key.as_bytes()) else {
        return fail(format!("not a valid WireGuard key: '{key}'"));
    };
    match <[u8; 32]>::try_from(raw.as_slice()) {
        Ok(raw) => Ok(raw),
        Err(_) => fail(format!("WireGuard keys are 32 bytes, got {}", raw.len())),
    }
}

/// The overlay address a WireGuard public key derives: the prefix, then
/// the first 64 bits of SHA-256 over the raw 32-byte key. Every peer
/// computes the same one, which is why no address is ever assigned or
/// published.
pub fn overlay_address(key: &str) -> Result<Ipv6Addr, WireGuardError> {
    overlay_address_under(OVERLAY_PREFIX, key)
}

/// As [`overlay_address`], under a /64 of the caller's own: a network
/// built on another prefix is one whose peers never meet peers at large.
pub fn overlay_address_under(prefix: [u8; 8], key: &str) -> Result<Ipv6Addr, WireGuardError> {
    let digest = Sha256::digest(key_bytes(key)?);
    let mut address = [0u8; 16];
    address[..8].copy_from_slice(&prefix);
    address[8..].copy_from_slice(&digest[..8]);
    Ok(Ipv6Addr::from(address))
}

/// What a peer's tunnel is allowed to carry: its one overlay address.
pub fn allowed_ips(key: &str) -> Result<String, WireGuardError> {
    Ok(format!("{}/128", overlay_address(key)?))
}

/// 32 random bytes written as a key: the public key of an interface that
/// shakes no hands, such as one held in memory for a test. Nothing holds
/// its private half, because it has none.
#[cfg(feature = "rand")]
pub fn stand_in_key() -> String {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).expect("the OS gives randomness");
    BASE64.encode(&bytes)
}

/// A `host:port` fit to hand to WireGuard as the address a peer is sent
/// to. It comes out of a record somebody else signed, so anything that is
/// not a host and a port is refused: a name, or an address (an IPv6 one
/// in brackets), and a port from 1 to 65535.
pub fn check_endpoint(endpoint: &str) -> Result<&str, WireGuardError> {
    let refused = || {
        fail(format!(
            "not a WireGuard endpoint (host:port): {endpoint:?}"
        ))
    };
    let Some((host, port)) = endpoint.rsplit_once(':') else {
        return refused();
    };
    // an IPv6 address in brackets, or a name or an IPv4 address: labels of
    // letters, digits and hyphens between dots
    let host_ok = match host.strip_prefix('[') {
        Some(inside) => inside
            .strip_suffix(']')
            .is_some_and(|address| address.parse::<Ipv6Addr>().is_ok()),
        None => host.split('.').all(|label| {
            let plain = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'-';
            !label.is_empty()
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.bytes().all(plain)
        }),
    };
    let numbered = !port.is_empty() && port.len() <= 5 && port.bytes().all(|b| b.is_ascii_digit());
    let in_range = numbered && matches!(port.parse::<u32>(), Ok(1..=65535));
    if !host_ok || !in_range {
        return refused();
    }
    Ok(endpoint)
}

/// A `wg://[host]?pubkey=..` URI: a peer's static public key and, when it
/// has one, the host it can be reached at. The overlay address is not
/// carried; it is derived from the key.
pub fn build_uri(key: &str, host: Option<&str>) -> Result<String, WireGuardError> {
    key_bytes(key)?;
    let mut escaped = String::with_capacity(key.len() + 6);
    for byte in key.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b'-' | b'~' => {
                escaped.push(byte as char)
            }
            other => escaped.push_str(&format!("%{other:02X}")),
        }
    }
    Ok(format!(
        "wg://{}?pubkey={escaped}",
        host.unwrap_or_default()
    ))
}

/// One query value, with `+` and `%XX` read back.
fn unescape(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        let hex = |i: usize| bytes.get(i).and_then(|b| (*b as char).to_digit(16));
        match bytes[at] {
            b'+' => out.push(b' '),
            b'%' => {
                if let (Some(high), Some(low)) = (hex(at + 1), hex(at + 2)) {
                    out.push((high * 16 + low) as u8);
                    at += 2;
                } else {
                    out.push(b'%');
                }
            }
            other => out.push(other),
        }
        at += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Read a `wg://` URI back: the public key and the host, if it names
/// one. `context` says what the URI is, for the error.
///
/// A URI carrying an `ip` (the form before 0.3) is refused, not passed
/// over: the address it names is not the one the key derives, and a peer
/// acting on it would configure the wrong address and never connect.
pub fn parse_uri(uri: &str, context: &str) -> Result<(String, Option<String>), WireGuardError> {
    let (scheme, rest) = uri.split_once(':').unwrap_or(("", uri));
    if !scheme.eq_ignore_ascii_case("wg") {
        return fail(format!("{context} must be a wg:// URI"));
    }
    let rest = rest.split('#').next().unwrap_or_default();
    let (before_query, query) = rest.split_once('?').unwrap_or((rest, ""));
    let host = before_query
        .strip_prefix("//")
        .map(|authority| authority.split('/').next().unwrap_or_default())
        .filter(|host| !host.is_empty());
    // the first value given for a name, and a name given no value is absent
    let value_of = |name: &str| {
        query
            .split('&')
            .filter_map(|pair| pair.split_once('='))
            .map(|(key, value)| (unescape(key), unescape(value)))
            .find(|(key, value)| key == name && !value.is_empty())
            .map(|(_, value)| value)
    };
    let Some(key) = value_of("pubkey") else {
        return fail(format!("{context} is missing pubkey"));
    };
    if value_of("ip").is_some() {
        return fail(format!(
            "{context} carries an ip; overlay addresses are derived from the key since 0.3 \
             and never published — republish the entry without it"
        ));
    }
    key_bytes(&key)?;
    Ok((key, host.map(str::to_owned)))
}

#[cfg(test)]
mod tests {
    use super::*;

    // 32 bytes of 0x01, 0x02 ... 0x20
    const KEY: &str = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=";

    #[test]
    fn a_key_is_thirty_two_bytes_in_padded_base64() {
        assert_eq!(key_bytes(KEY).unwrap()[..3], [1, 2, 3]);
        assert!(key_bytes("not base64!").is_err());
        assert!(key_bytes(KEY.trim_end_matches('=')).is_err());
        let short = key_bytes("AQID").unwrap_err();
        assert_eq!(short.to_string(), "WireGuard keys are 32 bytes, got 3");
    }

    #[test]
    fn an_address_is_the_prefix_and_the_keys_hash() {
        let address = overlay_address(KEY).unwrap();
        assert_eq!(address.octets()[..8], OVERLAY_PREFIX);
        // as every release since 0.3 has derived it
        assert_eq!(address.to_string(), "fd5a:7a7f:9c3e:0:ae21:6c2e:f524:7a37");
        let digest = Sha256::digest(key_bytes(KEY).unwrap());
        assert_eq!(address.octets()[8..], digest[..8]);
        assert_eq!(allowed_ips(KEY).unwrap(), format!("{address}/128"));
        // another prefix, another network
        let apart = overlay_address_under([0xfd, 1, 2, 3, 4, 5, 6, 7], KEY).unwrap();
        assert_eq!(apart.octets()[..8], [0xfd, 1, 2, 3, 4, 5, 6, 7]);
        assert_eq!(apart.octets()[8..], address.octets()[8..]);
        // another key, another address
        let other = "IB8eHRwbGhkYFxYVFBMSERAPDg0MCwoJCAcGBQQDAgE=";
        assert_ne!(overlay_address(other).unwrap(), address);
    }

    #[test]
    fn an_endpoint_is_a_host_and_a_port_and_nothing_else() {
        for good in ["host.example:51820", "10.0.0.1:1", "[fd00::1]:65535"] {
            assert_eq!(check_endpoint(good), Ok(good));
        }
        for junk in [
            "",
            "host.example",
            "host.example:",
            "host.example:0",
            "host.example:65536",
            "host.example:999999",
            ":51820",
            "a b:1",
            "-x:1 y",
            "host.example:+80",
            "[fd00::1:1",
            "fd00::1]:1",
            "fd00::1:1",
            "[not-an-address]:1",
            "[fd00::1]x:1",
            "a[b]:1",
            "host..example:1",
            "-host.example:1",
            "h\u{f6}st.example:1",
        ] {
            assert!(check_endpoint(junk).is_err(), "{junk:?}");
        }
        let (one, other) = (stand_in_key(), stand_in_key());
        assert!(key_bytes(&one).is_ok() && one != other);
    }

    #[test]
    fn a_uri_carries_the_key_and_the_host_and_comes_back() {
        let bare = build_uri(KEY, None).unwrap();
        assert_eq!(
            bare,
            "wg://?pubkey=AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA%3D"
        );
        assert_eq!(
            parse_uri(&bare, "endpoint").unwrap(),
            (KEY.to_owned(), None)
        );

        // a key with the characters a query must escape
        let key = "+/+/+/+/+/+/+/+/+/+/+/+/+/+/+/+/+/+/+/+/+/8=";
        let hosted = build_uri(key, Some("peer.example:51820")).unwrap();
        assert!(hosted.starts_with("wg://peer.example:51820?pubkey=%2B%2F"));
        assert_eq!(
            parse_uri(&hosted, "endpoint").unwrap(),
            (key.to_owned(), Some("peer.example:51820".to_owned()))
        );
        assert!(build_uri("short", None).is_err());
    }

    #[test]
    fn a_uri_that_is_not_one_is_refused_and_says_what_it_was() {
        let refused = |uri: &str| parse_uri(uri, "the entry").unwrap_err().to_string();
        assert_eq!(
            refused("https://x?pubkey=a"),
            "the entry must be a wg:// URI"
        );
        assert_eq!(refused("wg://host"), "the entry is missing pubkey");
        assert_eq!(refused("wg://host?pubkey="), "the entry is missing pubkey");
        assert!(refused("wg://?pubkey=AQID").contains("32 bytes"));
        let with_ip = format!("{}&ip=10.0.0.1", build_uri(KEY, None).unwrap());
        assert!(refused(&with_ip).contains("carries an ip"));
    }
}
