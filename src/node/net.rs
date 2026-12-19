//! Sockets: listening on both address families, dialling and hole punching.

use super::*;

/// Listens on IPv4 and, when available, IPv6 on the same port.
pub(super) fn listen(port: u16) -> Vec<TcpListener> {
    let mut out = Vec::new();
    let mut port = port;
    for v6 in [false, true] {
        let addr: SocketAddr = if v6 {
            (std::net::Ipv6Addr::UNSPECIFIED, port).into()
        } else {
            (std::net::Ipv4Addr::UNSPECIFIED, port).into()
        };
        let bound = (|| -> std::io::Result<TcpListener> {
            let s = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
            if v6 {
                s.set_only_v6(true)?;
            }
            s.set_reuse_address(true)?;
            s.bind(&addr.into())?;
            s.listen(64)?;
            Ok(s.into())
        })();
        if let Ok(l) = bound {
            if port == 0 {
                port = l.local_addr().map(|a| a.port()).unwrap_or(0);
            }
            out.push(l);
        }
    }
    out
}

/// Outgoing connection whose local port can be reused for hole punching.
pub(super) fn dial(addr: SocketAddr, local_port: Option<u16>, timeout: Duration) -> Result<TcpStream> {
    let s = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    s.set_reuse_address(true)?;
    #[cfg(all(unix, not(any(target_os = "solaris", target_os = "illumos"))))]
    s.set_reuse_port(true)?;
    if let Some(p) = local_port {
        let local: SocketAddr = if addr.is_ipv6() {
            (std::net::Ipv6Addr::UNSPECIFIED, p).into()
        } else {
            (std::net::Ipv4Addr::UNSPECIFIED, p).into()
        };
        s.bind(&SockAddr::from(local))?;
    }
    s.connect_timeout(&addr.into(), timeout)?;
    Ok(s.into())
}

/// Both sides call this at the same time: the first SYNs open the NAT
/// mappings, a later attempt gets through.
pub(super) fn punch(local_port: u16, remote: SocketAddr) -> Result<TcpStream> {
    let end = Instant::now() + PUNCH_TIME;
    let mut last = anyhow!("timed out");
    while Instant::now() < end {
        match dial(remote, Some(local_port), Duration::from_secs(1)) {
            Ok(s) => return Ok(s),
            Err(e) => last = e,
        }
        thread::sleep(Duration::from_millis(100));
    }
    Err(last.context("hole punching did not get through, the NAT may not allow it"))
}

pub(super) fn is_private(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => v.is_private() || v.is_link_local() || v.is_unspecified(),
        IpAddr::V6(v) => (v.segments()[0] & 0xfe00) == 0xfc00 || (v.segments()[0] & 0xffc0) == 0xfe80,
    }
}

/// An address of this machine or of its local network.
pub(super) fn is_local(ip: &IpAddr) -> bool {
    let ip = match ip {
        IpAddr::V6(v) => v.to_ipv4_mapped().map_or(*ip, IpAddr::V4),
        _ => *ip,
    };
    ip.is_loopback() || (!ip.is_unspecified() && is_private(&ip))
}

#[cfg(test)]
#[test]
fn local_addresses() {
    for (ip, local) in [
        ("127.0.0.1", true),
        ("10.1.2.3", true),
        ("172.16.0.9", true),
        ("192.168.1.20", true),
        ("169.254.3.4", true),
        ("::1", true),
        ("fd12::1", true),
        ("fe80::1", true),
        ("::ffff:192.168.1.20", true),
        ("0.0.0.0", false),
        ("8.8.8.8", false),
        ("100.64.0.1", false),
        ("2001:db8::1", false),
        ("::ffff:8.8.8.8", false),
    ] {
        assert_eq!(is_local(&ip.parse().unwrap()), local, "{ip}");
    }
}

/// What a socket holds for us, seen without reading.
pub(super) enum Peek {
    Data,
    Quiet,
    Closed,
}

pub(super) fn peek(s: &TcpStream) -> Peek {
    if s.set_nonblocking(true).is_err() {
        return Peek::Closed;
    }
    let r = s.peek(&mut [0u8; 1]);
    let _ = s.set_nonblocking(false);
    match r {
        Ok(0) => Peek::Closed,
        Ok(_) => Peek::Data,
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => Peek::Quiet,
        Err(_) => Peek::Closed,
    }
}

/// Nothing arrived and the other side did not close: a ringing caller
/// sends nothing, so anything else means it gave up.
pub fn quiet_and_open(s: &TcpStream) -> bool {
    matches!(peek(s), Peek::Quiet)
}

/// The addresses of our own interfaces that lead out, one per family. No
/// packet is sent: connecting a UDP socket only picks the route.
pub(super) fn local_ips() -> Vec<IpAddr> {
    let mut out = Vec::new();
    for (bind, to) in [("0.0.0.0:0", "192.0.2.1:9"), ("[::]:0", "[2001:db8::1]:9")] {
        let Ok(u) = std::net::UdpSocket::bind(bind) else { continue };
        if u.connect(to).is_err() {
            continue;
        }
        if let Ok(a) = u.local_addr()
            && !a.ip().is_loopback()
            && !a.ip().is_unspecified()
        {
            out.push(a.ip());
        }
    }
    out
}

/// A router holds a socket for every link: raise the limit of open files
/// to the most the system allows.
#[cfg(unix)]
pub(super) fn raise_open_files() {
    // SAFETY: getrlimit and setrlimit only read and write the struct given.
    unsafe {
        let mut l = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut l) != 0 {
            return;
        }
        // macOS refuses more than OPEN_MAX even when the hard limit says
        // unlimited.
        let cap: libc::rlim_t = if cfg!(target_os = "macos") { 10_240 } else { 65_536 };
        let want = l.rlim_max.min(cap);
        if l.rlim_cur < want {
            l.rlim_cur = want;
            libc::setrlimit(libc::RLIMIT_NOFILE, &l);
        }
    }
}

#[cfg(not(unix))]
pub(super) fn raise_open_files() {}
