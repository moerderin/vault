//! Small helpers shared by the auth, share and audit code: randomness from /dev/urandom,
//! base64url (no padding), unix time and RFC 3339 formatting, and client IP extraction.

use std::{
    fs,
    io::Read,
    net::{IpAddr, SocketAddr},
    time::{SystemTime, UNIX_EPOCH},
};

use axum::http::{header, HeaderMap};

/// `N` random bytes from the OS. Panics only if /dev/urandom is unreadable, which means the
/// host is unusable for secrets.
pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut buf = [0u8; N];
    fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut buf))
        .expect("cannot read /dev/urandom");
    buf
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// base64url without padding.
pub fn b64url(bytes: &[u8]) -> String {
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(B64[(n >> 18) as usize & 63] as char);
        out.push(B64[(n >> 12) as usize & 63] as char);
        if chunk.len() > 1 {
            out.push(B64[(n >> 6) as usize & 63] as char);
        }
        if chunk.len() > 2 {
            out.push(B64[n as usize & 63] as char);
        }
    }
    out
}

/// Seconds since the unix epoch.
pub fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// RFC 3339 UTC timestamp (`2026-12-13T10:00:00Z`) for unix seconds.
pub fn rfc3339(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    // Civil date from day count (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

/// One trusted proxy range: an address plus a prefix length (`10.0.0.0/8`, `::1`, `192.0.2.5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    pub addr: IpAddr,
    pub prefix: u8,
}

/// IPv4-mapped IPv6 addresses (`::ffff:1.2.3.4`) are treated as their IPv4 form.
pub fn unmap(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    }
}

impl Cidr {
    pub fn parse(text: &str) -> std::result::Result<Cidr, String> {
        let t = text.trim();
        let (addr, prefix) = match t.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (t, None),
        };
        let addr: IpAddr = addr.parse().map_err(|_| format!("'{t}' is not an IP address or CIDR range"))?;
        let addr = unmap(addr);
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            Some(p) => p.parse::<u8>().ok().filter(|p| *p <= max).ok_or_else(|| format!("'{t}' has a bad prefix length"))?,
            None => max,
        };
        Ok(Cidr { addr, prefix })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, unmap(ip)) {
            (IpAddr::V4(n), IpAddr::V4(i)) => {
                let mask = if self.prefix == 0 { 0 } else { u32::MAX << (32 - u32::from(self.prefix)) };
                u32::from(n) & mask == u32::from(i) & mask
            }
            (IpAddr::V6(n), IpAddr::V6(i)) => {
                let mask = if self.prefix == 0 { 0 } else { u128::MAX << (128 - u32::from(self.prefix)) };
                u128::from(n) & mask == u128::from(i) & mask
            }
            _ => false,
        }
    }
}

impl std::fmt::Display for Cidr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

fn is_trusted(trusted: &[Cidr], ip: IpAddr) -> bool {
    trusted.iter().any(|c| c.contains(ip))
}

/// True when the TCP peer is one of the configured trusted proxies. No peer, or an empty list,
/// means not trusted.
pub fn peer_trusted(trusted: &[Cidr], peer: Option<SocketAddr>) -> bool {
    peer.is_some_and(|p| is_trusted(trusted, p.ip()))
}

fn parse_ip(text: &str) -> Option<IpAddr> {
    let t = text.trim().trim_matches('"');
    if let Ok(ip) = t.parse::<IpAddr>() {
        return Some(unmap(ip));
    }
    if let Ok(sa) = t.parse::<SocketAddr>() {
        return Some(unmap(sa.ip()));
    }
    // "[::1]" without a port.
    t.strip_prefix('[').and_then(|r| r.strip_suffix(']')).and_then(|r| r.parse::<IpAddr>().ok()).map(unmap)
}

/// Client IP for audit and rate limits.
///
/// Forwarded headers count only when the TCP peer is in `trusted` (default: empty list, trust
/// nothing). Then `CF-Connecting-IP` wins; otherwise `X-Forwarded-For` is read from the right:
/// each trusted proxy appends the address it saw, so the right-most entry that is not itself a
/// trusted proxy is the client, and anything further left is client-controlled and ignored.
/// Unparseable header values fall back to the peer address. "unknown" when there is no peer.
pub fn client_ip(trusted: &[Cidr], headers: &HeaderMap, peer: Option<SocketAddr>) -> String {
    let Some(peer) = peer else { return "unknown".to_string() };
    let peer_ip = unmap(peer.ip());
    if is_trusted(trusted, peer_ip) {
        if let Some(ip) = headers
            .get("cf-connecting-ip")
            .and_then(|v| v.to_str().ok())
            .and_then(parse_ip)
        {
            return ip.to_string();
        }
        for value in headers.get_all("x-forwarded-for").iter().rev() {
            let Ok(text) = value.to_str() else { continue };
            for hop in text.rsplit(',') {
                match parse_ip(hop) {
                    Some(ip) if is_trusted(trusted, ip) => continue,
                    Some(ip) => return ip.to_string(),
                    None => return peer_ip.to_string(),
                }
            }
        }
    }
    peer_ip.to_string()
}

/// Rate-limit bucket for an IP string: IPv6 addresses share a bucket per /64 (a host owns
/// the whole range), IPv4 addresses are their own bucket.
pub fn ip_bucket(ip: &str) -> String {
    match ip.parse::<IpAddr>() {
        Ok(IpAddr::V6(v6)) => {
            let seg = v6.segments();
            format!("{:x}:{:x}:{:x}:{:x}::/64", seg[0], seg[1], seg[2], seg[3])
        }
        _ => ip.chars().take(64).collect(),
    }
}

/// Make attacker-controlled text safe for a log line: control characters removed, at most
/// `max` characters.
pub fn clean_field(s: &str, max: usize) -> String {
    s.chars().filter(|c| !c.is_control()).take(max).collect()
}

/// Value of one cookie from the `Cookie` header.
pub fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v.to_string())
}

/// True when the request says it arrived over https (behind a TLS-terminating proxy).
pub fn is_https(headers: &HeaderMap) -> bool {
    headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.trim().eq_ignore_ascii_case("https"))
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339_known_values() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(1_786_579_200), "2026-08-13T00:00:00Z");
        assert_eq!(rfc3339(951_782_400), "2000-02-29T00:00:00Z");
    }

    fn cidrs(list: &[&str]) -> Vec<Cidr> {
        list.iter().map(|c| Cidr::parse(c).unwrap()).collect()
    }

    fn hdr(pairs: &[(&'static str, &str)]) -> HeaderMap {
        use axum::http::HeaderValue;
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.append(*k, HeaderValue::from_str(v).unwrap());
        }
        h
    }

    #[test]
    fn forwarded_headers_count_only_from_a_trusted_peer() {
        let h = hdr(&[("x-forwarded-for", "203.0.113.7")]);
        let proxy: SocketAddr = "10.0.0.1:5555".parse().unwrap();
        let other: SocketAddr = "192.0.2.1:5555".parse().unwrap();
        // Default: trust nothing.
        assert_eq!(client_ip(&[], &h, Some(proxy)), "10.0.0.1");
        let t = cidrs(&["10.0.0.0/8"]);
        assert_eq!(client_ip(&t, &h, Some(proxy)), "203.0.113.7");
        // Spoofed header from an untrusted peer is ignored.
        assert_eq!(client_ip(&t, &h, Some(other)), "192.0.2.1");
        assert_eq!(client_ip(&t, &HeaderMap::new(), None), "unknown");
    }

    #[test]
    fn cf_connecting_ip_wins_and_xff_is_read_from_the_right() {
        let t = cidrs(&["10.0.0.1/32"]);
        let proxy: SocketAddr = "10.0.0.1:1".parse().unwrap();
        let h = hdr(&[("cf-connecting-ip", "198.51.100.9"), ("x-forwarded-for", "1.1.1.1")]);
        assert_eq!(client_ip(&t, &h, Some(proxy)), "198.51.100.9");
        // A client-forged first hop is ignored; the hop the proxy appended wins.
        let h = hdr(&[("x-forwarded-for", "6.6.6.6, 203.0.113.7")]);
        assert_eq!(client_ip(&t, &h, Some(proxy)), "203.0.113.7");
        // Trusted hops on the right are skipped.
        let h = hdr(&[("x-forwarded-for", "203.0.113.7, 10.0.0.1")]);
        assert_eq!(client_ip(&t, &h, Some(proxy)), "203.0.113.7");
        // Garbage falls back to the peer.
        let h = hdr(&[("x-forwarded-for", "not-an-ip")]);
        assert_eq!(client_ip(&t, &h, Some(proxy)), "10.0.0.1");
    }

    #[test]
    fn ipv6_peers_ranges_and_buckets() {
        let t = cidrs(&["fd00::/8", "::1"]);
        let proxy: SocketAddr = "[fd00::5]:1".parse().unwrap();
        let h = hdr(&[("x-forwarded-for", "2001:db8::1234")]);
        assert_eq!(client_ip(&t, &h, Some(proxy)), "2001:db8::1234");
        let lo: SocketAddr = "[::1]:1".parse().unwrap();
        assert_eq!(client_ip(&t, &h, Some(lo)), "2001:db8::1234");
        let mapped: SocketAddr = "[::ffff:10.0.0.1]:1".parse().unwrap();
        assert_eq!(client_ip(&cidrs(&["10.0.0.0/8"]), &h, Some(mapped)), "2001:db8::1234");
        assert_eq!(ip_bucket("2001:db8:1:2:aaaa::1"), ip_bucket("2001:db8:1:2:bbbb::9"));
        assert_ne!(ip_bucket("2001:db8:1:3::1"), ip_bucket("2001:db8:1:2::1"));
        assert_eq!(ip_bucket("10.1.2.3"), "10.1.2.3");
        assert!(Cidr::parse("10.0.0.0/33").is_err());
        assert!(Cidr::parse("nope").is_err());
    }

    #[test]
    fn b64url_matches_known_vectors() {
        assert_eq!(b64url(b""), "");
        assert_eq!(b64url(b"f"), "Zg");
        assert_eq!(b64url(b"fo"), "Zm8");
        assert_eq!(b64url(b"foo"), "Zm9v");
        assert_eq!(b64url(&[0xfb, 0xff]), "-_8");
    }
}

/// Identity of a file's current state: used to cache a parsed file and notice that it changed
/// (X6a, SR6 #2). Includes ctime and inode, so an atomic replace is always seen.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FileStamp {
    pub mtime: (i64, i64),
    pub ctime: (i64, i64),
    pub size: u64,
    pub ino: u64,
}

/// Stamp of `path`, `None` when it does not exist or cannot be read.
pub fn file_stamp(path: &std::path::Path) -> Option<FileStamp> {
    use std::os::unix::fs::MetadataExt;
    let m = fs::metadata(path).ok()?;
    Some(FileStamp { mtime: (m.mtime(), m.mtime_nsec()), ctime: (m.ctime(), m.ctime_nsec()), size: m.size(), ino: m.ino() })
}

/// Seconds after a modification during which a cached parse is not trusted (file timestamps
/// are coarse, so a second write in the same tick would keep the same stamp).
pub const STAMP_RACY_SECS: u64 = 2;

/// True when a value parsed at `loaded_at` (unix seconds) from a file stamped `cached` is still
/// the current content of a file now stamped `current`.
pub fn stamp_trusted(cached: Option<FileStamp>, current: Option<FileStamp>, loaded_at: u64) -> bool {
    if cached != current {
        return false;
    }
    match cached {
        None => true,
        Some(s) => (s.mtime.0.max(s.ctime.0).max(0) as u64).saturating_add(STAMP_RACY_SECS) <= loaded_at,
    }
}

// ---- test fault injection ----------------------------------------------------------------------

static FAULTS: std::sync::Mutex<Vec<(std::path::PathBuf, &'static str, u32)>> = std::sync::Mutex::new(Vec::new());

/// Test hook: make the next `times` saves of `what` (`"invites"` or `"config"`) in `dir` fail.
/// Keyed by directory, so tests running in parallel in one process do not disturb each other.
/// Never armed outside tests; the check costs one uncontended mutex lock per save.
#[doc(hidden)]
pub fn fault_arm(dir: &std::path::Path, what: &'static str, times: u32) {
    let mut f = FAULTS.lock().unwrap_or_else(|e| e.into_inner());
    f.retain(|(d, w, _)| !(d == dir && *w == what));
    if times > 0 {
        f.push((dir.to_path_buf(), what, times));
    }
}

/// True (and counts one use) when a fault is armed for this save.
pub(crate) fn fault_hit(dir: &std::path::Path, what: &str) -> bool {
    let mut f = FAULTS.lock().unwrap_or_else(|e| e.into_inner());
    match f.iter_mut().find(|(d, w, n)| d == dir && *w == what && *n > 0) {
        Some(e) => {
            e.2 -= 1;
            true
        }
        None => false,
    }
}
