//! Asks the home gateway to forward our TCP port: PCP (RFC 6887), then
//! NAT-PMP (RFC 6886), then UPnP IGD. IPv4 only: on IPv6 there is no NAT
//! and the probe tells whether a firewall is in the way (SPEC.md 6).

use anyhow::{Context, Result, anyhow, bail};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

/// Port of PCP and NAT-PMP servers on the gateway.
const PMP_PORT: u16 = 5351;
const SSDP: &str = "239.255.255.250:1900";
const HTTP_TIMEOUT: Duration = Duration::from_secs(3);
const NAME: &str = "pheromone";

/// A port the gateway forwards to us.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mapping {
    pub how: How,
    pub internal: u16,
    /// The address others reach us at, when the gateway told us.
    pub external_ip: Option<Ipv4Addr>,
    pub external_port: u16,
    /// Seconds the gateway keeps it, 0 for as long as it runs.
    pub lifetime: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum How {
    Pcp { gateway: SocketAddr, nonce: [u8; 12], client: Ipv4Addr },
    NatPmp { gateway: SocketAddr },
    Upnp { control: String, service: String, client: Ipv4Addr },
}

impl How {
    pub fn name(&self) -> &'static str {
        match self {
            How::Pcp { .. } => "PCP",
            How::NatPmp { .. } => "NAT-PMP",
            How::Upnp { .. } => "UPnP",
        }
    }
}

/// Asks the gateway to forward `port`, trying each protocol in turn.
pub fn map(port: u16, lifetime: u32) -> Result<Mapping> {
    let mut why = Vec::new();
    if let Some(gw) = gateway() {
        let gateway = SocketAddr::new(IpAddr::V4(gw), PMP_PORT);
        let client = local_ip_towards(gw).unwrap_or(Ipv4Addr::UNSPECIFIED);
        match pcp_map(gateway, client, rand::random(), port, port, lifetime) {
            Ok(m) => return Ok(m),
            Err(e) => why.push(format!("PCP: {e:#}")),
        }
        match natpmp_map(gateway, port, port, lifetime) {
            Ok(m) => return Ok(m),
            Err(e) => why.push(format!("NAT-PMP: {e:#}")),
        }
    } else {
        why.push("no default gateway found".into());
    }
    match upnp_map(port, lifetime) {
        Ok(m) => Ok(m),
        Err(e) => {
            why.push(format!("UPnP: {e:#}"));
            bail!("{}", why.join(", "))
        }
    }
}

/// Asks again for the same mapping before it expires.
pub fn renew(m: &Mapping, lifetime: u32) -> Result<Mapping> {
    match &m.how {
        How::Pcp { gateway, nonce, client } => {
            pcp_map(*gateway, *client, *nonce, m.internal, m.external_port, lifetime)
        }
        How::NatPmp { gateway } => natpmp_map(*gateway, m.internal, m.external_port, lifetime),
        How::Upnp { control, service, client } => {
            upnp_add(control, service, *client, m.internal, m.external_port, lifetime)
        }
    }
}

/// Removes the mapping. Errors are ignored: it expires anyway.
pub fn unmap(m: &Mapping) {
    let _ = match &m.how {
        How::Pcp { gateway, nonce, client } => {
            pcp_map(*gateway, *client, *nonce, m.internal, 0, 0).map(|_| ())
        }
        How::NatPmp { gateway } => natpmp_map(*gateway, m.internal, 0, 0).map(|_| ()),
        How::Upnp { control, service, .. } => {
            let args = format!(
                "<NewRemoteHost></NewRemoteHost><NewExternalPort>{}</NewExternalPort><NewProtocol>TCP</NewProtocol>",
                m.external_port
            );
            soap(control, service, "DeletePortMapping", &args).map(|_| ())
        }
    };
}

// ------------------------------------------------------------ gateway

/// The IPv4 default gateway, from the routing table.
fn gateway() -> Option<Ipv4Addr> {
    system_gateway().or_else(|| {
        // Most home networks put the gateway at .1.
        let o = local_ip_towards(Ipv4Addr::new(192, 0, 2, 1))?.octets();
        Some(Ipv4Addr::new(o[0], o[1], o[2], 1))
    })
}

#[cfg(target_os = "linux")]
fn system_gateway() -> Option<Ipv4Addr> {
    parse_proc_route(&std::fs::read_to_string("/proc/net/route").ok()?)
}

#[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd"))]
fn system_gateway() -> Option<Ipv4Addr> {
    let out = std::process::Command::new("route").args(["-n", "get", "default"]).output().ok()?;
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .find_map(|l| l.trim().strip_prefix("gateway:").and_then(|g| g.trim().parse().ok()))
}

#[cfg(windows)]
fn system_gateway() -> Option<Ipv4Addr> {
    let out = std::process::Command::new("route").args(["print", "-4", "0.0.0.0"]).output().ok()?;
    // Rows read: destination, mask, gateway, interface, metric.
    String::from_utf8_lossy(&out.stdout).lines().find_map(|l| {
        let w: Vec<&str> = l.split_whitespace().collect();
        (w.len() >= 4 && w[0] == "0.0.0.0" && w[1] == "0.0.0.0").then(|| w[2].parse().ok()).flatten()
    })
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    windows
)))]
fn system_gateway() -> Option<Ipv4Addr> {
    None
}

/// The default route in /proc/net/route: destination 0, flags with the
/// gateway bit, addresses in hex in host byte order.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_proc_route(table: &str) -> Option<Ipv4Addr> {
    table.lines().skip(1).find_map(|l| {
        let w: Vec<&str> = l.split_whitespace().collect();
        let flags = u16::from_str_radix(w.get(3)?, 16).ok()?;
        if *w.get(1)? != "00000000" || flags & 2 == 0 {
            return None;
        }
        let g = u32::from_str_radix(w.get(2)?, 16).ok()?;
        Some(Ipv4Addr::from(g.to_le_bytes()))
    })
}

/// Our address on the interface that leads to `to`. Sends nothing.
fn local_ip_towards(to: Ipv4Addr) -> Option<Ipv4Addr> {
    let u = UdpSocket::bind("0.0.0.0:0").ok()?;
    u.connect((to, 9)).ok()?;
    match u.local_addr().ok()?.ip() {
        IpAddr::V4(ip) if !ip.is_unspecified() => Some(ip),
        _ => None,
    }
}

/// Sends `req` and waits for an answer that `ok` accepts, retrying after
/// 250, 500 and 1000 ms as the RFCs ask.
fn exchange(to: SocketAddr, req: &[u8], ok: impl Fn(&[u8]) -> bool) -> Result<Vec<u8>> {
    let u = UdpSocket::bind("0.0.0.0:0")?;
    u.connect(to)?;
    let mut buf = [0u8; 1100];
    for wait in [250, 500, 1000] {
        u.send(req)?;
        let end = Instant::now() + Duration::from_millis(wait);
        while let Some(left) = end.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()) {
            u.set_read_timeout(Some(left))?;
            match u.recv(&mut buf) {
                Ok(n) if ok(&buf[..n]) => return Ok(buf[..n].to_vec()),
                Ok(_) => {}
                Err(e)
                    if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) =>
                {
                    break;
                }
                // ICMP port unreachable: nobody listens there.
                Err(e) => return Err(e).context("no answer"),
            }
        }
    }
    bail!("no answer")
}

// ------------------------------------------------------------ PCP

fn mapped_v6(ip: Ipv4Addr) -> [u8; 16] {
    ip.to_ipv6_mapped().octets()
}

fn pcp_request(client: Ipv4Addr, nonce: [u8; 12], internal: u16, external: u16, lifetime: u32) -> Vec<u8> {
    let mut b = Vec::with_capacity(60);
    b.extend_from_slice(&[2, 1, 0, 0]);
    b.extend_from_slice(&lifetime.to_be_bytes());
    b.extend_from_slice(&mapped_v6(client));
    b.extend_from_slice(&nonce);
    b.extend_from_slice(&[6, 0, 0, 0]);
    b.extend_from_slice(&internal.to_be_bytes());
    b.extend_from_slice(&external.to_be_bytes());
    b.extend_from_slice(&mapped_v6(Ipv4Addr::UNSPECIFIED));
    b
}

fn pcp_map(
    gateway: SocketAddr,
    client: Ipv4Addr,
    nonce: [u8; 12],
    internal: u16,
    external: u16,
    lifetime: u32,
) -> Result<Mapping> {
    let req = pcp_request(client, nonce, internal, external, lifetime);
    // A NAT-PMP server answers a PCP request with version 0.
    let r = exchange(gateway, &req, |r| {
        r.len() >= 4 && (r[0] == 0 || (r[1] == 0x81 && r.len() >= 60 && r[24..36] == nonce))
    })?;
    if r[0] != 2 {
        bail!("the gateway speaks only NAT-PMP");
    }
    if r[3] != 0 {
        bail!("refused with code {}", r[3]);
    }
    let lifetime = u32::from_be_bytes(r[4..8].try_into()?);
    let port = u16::from_be_bytes(r[42..44].try_into()?);
    let ip: [u8; 16] = r[44..60].try_into()?;
    let external_ip = std::net::Ipv6Addr::from(ip).to_ipv4_mapped().filter(|i| !i.is_unspecified());
    Ok(Mapping {
        how: How::Pcp { gateway, nonce, client },
        internal,
        external_ip,
        external_port: port,
        lifetime,
    })
}

// ------------------------------------------------------------ NAT-PMP

fn natpmp_map(gateway: SocketAddr, internal: u16, external: u16, lifetime: u32) -> Result<Mapping> {
    let mut req = vec![0, 2, 0, 0];
    req.extend_from_slice(&internal.to_be_bytes());
    req.extend_from_slice(&external.to_be_bytes());
    req.extend_from_slice(&lifetime.to_be_bytes());
    let r = exchange(gateway, &req, |r| r.len() >= 16 && r[0] == 0 && r[1] == 130)?;
    let code = u16::from_be_bytes(r[2..4].try_into()?);
    if code != 0 {
        bail!("refused with code {code}");
    }
    let port = u16::from_be_bytes(r[10..12].try_into()?);
    let lifetime = u32::from_be_bytes(r[12..16].try_into()?);
    let external_ip = if lifetime > 0 {
        exchange(gateway, &[0, 0], |r| r.len() >= 12 && r[0] == 0 && r[1] == 128)
            .ok()
            .filter(|r| r[2..4] == [0, 0])
            .map(|r| Ipv4Addr::new(r[8], r[9], r[10], r[11]))
            .filter(|i| !i.is_unspecified())
    } else {
        None
    };
    Ok(Mapping { how: How::NatPmp { gateway }, internal, external_ip, external_port: port, lifetime })
}

// ------------------------------------------------------------ UPnP

fn upnp_map(port: u16, lifetime: u32) -> Result<Mapping> {
    let location = ssdp_search()?;
    let (host, _) = split_url(&location)?;
    let desc = http("GET", &location, &[], "")?;
    let (control, service) =
        find_service(&desc, &location).ok_or_else(|| anyhow!("no WAN connection service"))?;
    let gw_ip: Ipv4Addr = host.split(':').next().unwrap_or("").parse().context("gateway address")?;
    let client = local_ip_towards(gw_ip).ok_or_else(|| anyhow!("no local address"))?;
    upnp_add(&control, &service, client, port, port, lifetime)
}

fn upnp_add(
    control: &str,
    service: &str,
    client: Ipv4Addr,
    internal: u16,
    external: u16,
    lifetime: u32,
) -> Result<Mapping> {
    let add = |lease: u32| {
        let args = format!(
            "<NewRemoteHost></NewRemoteHost><NewExternalPort>{external}</NewExternalPort>\
             <NewProtocol>TCP</NewProtocol><NewInternalPort>{internal}</NewInternalPort>\
             <NewInternalClient>{client}</NewInternalClient><NewEnabled>1</NewEnabled>\
             <NewPortMappingDescription>{NAME}</NewPortMappingDescription>\
             <NewLeaseDuration>{lease}</NewLeaseDuration>"
        );
        soap(control, service, "AddPortMapping", &args)
    };
    // Some gateways take only permanent mappings (error 725).
    let lifetime = match add(lifetime) {
        Ok(_) => lifetime,
        Err(e) if format!("{e:#}").contains("725") => add(0).map(|_| 0)?,
        Err(e) => return Err(e),
    };
    let external_ip = soap(control, service, "GetExternalIPAddress", "")
        .ok()
        .and_then(|r| tag(&r, "NewExternalIPAddress").and_then(|t| t.trim().parse().ok()))
        .filter(|i: &Ipv4Addr| !i.is_unspecified());
    Ok(Mapping {
        how: How::Upnp { control: control.into(), service: service.into(), client },
        internal,
        external_ip,
        external_port: external,
        lifetime,
    })
}

/// Looks for an Internet gateway on the local network. Only a device on a
/// private address is believed.
fn ssdp_search() -> Result<String> {
    let u = UdpSocket::bind("0.0.0.0:0")?;
    for st in [
        "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
        "urn:schemas-upnp-org:device:InternetGatewayDevice:2",
    ] {
        let m = format!(
            "M-SEARCH * HTTP/1.1\r\nHOST: {SSDP}\r\nST: {st}\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\n\r\n"
        );
        u.send_to(m.as_bytes(), SSDP)?;
    }
    let end = Instant::now() + Duration::from_millis(2500);
    let mut buf = [0u8; 2048];
    while let Some(left) = end.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()) {
        u.set_read_timeout(Some(left))?;
        let Ok((n, from)) = u.recv_from(&mut buf) else { break };
        let IpAddr::V4(from) = from.ip() else { continue };
        if !from.is_private() {
            continue;
        }
        let text = String::from_utf8_lossy(&buf[..n]);
        if let Some(loc) = header(&text, "location")
            && split_url(loc).is_ok_and(|(h, _)| h.split(':').next() == Some(&from.to_string()))
        {
            return Ok(loc.to_string());
        }
    }
    bail!("no gateway answered")
}

fn header<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    text.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim().eq_ignore_ascii_case(name).then(|| v.trim())
    })
}

/// Splits `http://host:port/path` into `host:port` and `/path`.
fn split_url(url: &str) -> Result<(&str, &str)> {
    let rest = url.strip_prefix("http://").ok_or_else(|| anyhow!("not an http URL: {url}"))?;
    Ok(match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    })
}

/// The control URL and type of the WAN connection service in a device
/// description, made absolute against `base`.
fn find_service(desc: &str, base: &str) -> Option<(String, String)> {
    for kind in ["WANIPConnection:2", "WANIPConnection:1", "WANPPPConnection:1"] {
        let service = format!("urn:schemas-upnp-org:service:{kind}");
        let Some(at) = desc.find(&format!("<serviceType>{service}</serviceType>")) else { continue };
        let block = &desc[at..desc[at..].find("</service>").map_or(desc.len(), |e| at + e)];
        let Some(control) = tag(block, "controlURL") else { continue };
        let control = control.trim();
        let url = if control.starts_with("http://") {
            control.to_string()
        } else {
            let root = tag(desc, "URLBase")
                .map(|b| b.trim().trim_end_matches('/').to_string())
                .unwrap_or_else(|| {
                    let (host, _) = split_url(base).unwrap_or(("", ""));
                    format!("http://{host}")
                });
            format!("{root}/{}", control.trim_start_matches('/'))
        };
        return Some((url, service));
    }
    None
}

/// The text inside the first `<name>` element, with or without a prefix.
fn tag<'a>(xml: &'a str, name: &str) -> Option<&'a str> {
    let open = xml.find(&format!("<{name}>")).map(|i| i + name.len() + 2).or_else(|| {
        let i = xml.find(&format!(":{name}>"))?;
        Some(i + name.len() + 2)
    })?;
    let end = xml[open..].find("</")? + open;
    Some(&xml[open..end])
}

fn soap(control: &str, service: &str, action: &str, args: &str) -> Result<String> {
    let body = format!(
        "<?xml version=\"1.0\"?>\r\n<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" \
         s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body>\
         <u:{action} xmlns:u=\"{service}\">{args}</u:{action}></s:Body></s:Envelope>\r\n"
    );
    let action_header = format!("\"{service}#{action}\"");
    http(
        "POST",
        control,
        &[("Content-Type", "text/xml; charset=\"utf-8\""), ("SOAPAction", &action_header)],
        &body,
    )
}

/// A small HTTP/1.1 request on the local network. Only 200 is success, an
/// error answer carries the UPnP error code in its text.
fn http(method: &str, url: &str, headers: &[(&str, &str)], body: &str) -> Result<String> {
    let (host, path) = split_url(url)?;
    let addr: SocketAddr = if host.contains(':') { host.parse()? } else { format!("{host}:80").parse()? };
    if !matches!(addr.ip(), IpAddr::V4(ip) if ip.is_private() || ip.is_loopback()) {
        bail!("{host} is not on the local network");
    }
    let mut s = TcpStream::connect_timeout(&addr, HTTP_TIMEOUT)?;
    s.set_read_timeout(Some(HTTP_TIMEOUT))?;
    s.set_write_timeout(Some(HTTP_TIMEOUT))?;
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str(&format!("Content-Length: {}\r\n\r\n{body}", body.len()));
    s.write_all(req.as_bytes())?;
    let mut raw = Vec::new();
    s.take(256 * 1024).read_to_end(&mut raw)?;
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, rest) = text.split_once("\r\n\r\n").ok_or_else(|| anyhow!("bad answer"))?;
    let rest = if header(head, "transfer-encoding").is_some_and(|v| v.eq_ignore_ascii_case("chunked")) {
        unchunk(rest)
    } else {
        rest.to_string()
    };
    let status = head.split_whitespace().nth(1).unwrap_or("");
    if status != "200" {
        let code = tag(&rest, "errorCode").unwrap_or("?");
        bail!("{method} answered {status}, error {code}");
    }
    Ok(rest)
}

fn unchunk(mut s: &str) -> String {
    let mut out = String::new();
    while let Some((size, rest)) = s.split_once("\r\n") {
        let Ok(n) = usize::from_str_radix(size.split(';').next().unwrap_or("").trim(), 16) else { break };
        // `get` and not an index: a size that ends inside a character would
        // panic, and a panic stops the whole program.
        let (Some(chunk), Some(after)) = (rest.get(..n), rest.get(n..)) else { break };
        if n == 0 {
            break;
        }
        out.push_str(chunk);
        s = after.trim_start_matches("\r\n");
    }
    out
}

/// The address a mapping is reached at, when the gateway told it.
pub fn public_addr(m: &Mapping) -> Option<SocketAddrV4> {
    m.external_ip.map(|ip| SocketAddrV4::new(ip, m.external_port))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn reads_the_default_route() {
        let table = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\n\
                     eth0\t0000A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\n\
                     eth0\t00000000\t0101A8C0\t0003\t0\t0\t0\t00000000\n";
        assert_eq!(parse_proc_route(table), Some(Ipv4Addr::new(192, 168, 1, 1)));
        assert_eq!(parse_proc_route("Iface\tDestination\n"), None);
    }

    /// A gateway on loopback that answers one request with `answer`.
    fn fake_gateway(answer: impl Fn(&[u8]) -> Vec<u8> + Send + 'static) -> SocketAddr {
        let u = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = u.local_addr().unwrap();
        thread::spawn(move || {
            let mut buf = [0u8; 1100];
            while let Ok((n, from)) = u.recv_from(&mut buf) {
                let _ = u.send_to(&answer(&buf[..n]), from);
            }
        });
        addr
    }

    #[test]
    fn pcp_maps_and_reports_the_address() {
        let gw = fake_gateway(|req| {
            assert_eq!((req[0], req[1], req.len()), (2, 1, 60));
            let mut r = req.to_vec();
            r[1] = 0x81;
            r[3] = 0;
            r[42..44].copy_from_slice(&40000u16.to_be_bytes());
            r[44..60].copy_from_slice(&mapped_v6(Ipv4Addr::new(203, 0, 113, 7)));
            r
        });
        let m = pcp_map(gw, Ipv4Addr::new(192, 168, 1, 20), [7; 12], 11011, 11011, 7200).unwrap();
        assert_eq!(m.external_port, 40000);
        assert_eq!(public_addr(&m), Some("203.0.113.7:40000".parse().unwrap()));
        assert_eq!(m.how.name(), "PCP");
    }

    #[test]
    fn pcp_notices_a_natpmp_gateway() {
        let gw = fake_gateway(|_| vec![0, 0x80, 0, 1]);
        let e = pcp_map(gw, Ipv4Addr::LOCALHOST, [1; 12], 11011, 11011, 7200).unwrap_err();
        assert!(format!("{e}").contains("NAT-PMP"), "{e}");
    }

    #[test]
    fn natpmp_maps_and_asks_the_address() {
        let gw = fake_gateway(|req| match req[1] {
            0 => vec![0, 128, 0, 0, 0, 0, 0, 1, 198, 51, 100, 4],
            2 => {
                let mut r = vec![0, 130, 0, 0, 0, 0, 0, 1];
                r.extend_from_slice(&req[4..6]);
                r.extend_from_slice(&11012u16.to_be_bytes());
                r.extend_from_slice(&req[8..12]);
                r
            }
            _ => vec![],
        });
        let m = natpmp_map(gw, 11011, 11011, 7200).unwrap();
        assert_eq!((m.external_port, m.lifetime), (11012, 7200));
        assert_eq!(m.external_ip, Some(Ipv4Addr::new(198, 51, 100, 4)));
    }

    #[test]
    fn finds_the_wan_service() {
        let desc = "<root><URLBase>http://192.168.1.1:5000/</URLBase><device><serviceList>\
            <service><serviceType>urn:schemas-upnp-org:service:Layer3Forwarding:1</serviceType>\
            <controlURL>/l3f</controlURL></service>\
            <service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>\
            <controlURL>/ctl/IPConn</controlURL></service></serviceList></device></root>";
        let (url, service) = find_service(desc, "http://192.168.1.1:5000/rootDesc.xml").unwrap();
        assert_eq!(url, "http://192.168.1.1:5000/ctl/IPConn");
        assert_eq!(service, "urn:schemas-upnp-org:service:WANIPConnection:1");
        let no_base = desc.replace("<URLBase>http://192.168.1.1:5000/</URLBase>", "");
        let (url, _) = find_service(&no_base, "http://192.168.1.1:5000/rootDesc.xml").unwrap();
        assert_eq!(url, "http://192.168.1.1:5000/ctl/IPConn");
        assert_eq!(unchunk("4\r\nabcd\r\n2\r\nef\r\n0\r\n\r\n"), "abcdef");
        // A size that ends inside a character stops there, without a panic.
        assert_eq!(unchunk("2\r\nab\r\n1\r\nè\r\n0\r\n\r\n"), "ab");
        assert_eq!(unchunk("ff\r\nshort"), "");
    }

    /// A gateway that takes only permanent mappings: the lease is retried
    /// as 0 and the external address read.
    #[test]
    fn upnp_falls_back_to_a_permanent_mapping() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let control = format!("http://{}/ctl", l.local_addr().unwrap());
        thread::spawn(move || {
            for s in l.incoming() {
                let mut s = s.unwrap();
                let mut buf = vec![0u8; 8192];
                let n = s.read(&mut buf).unwrap();
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                let (status, body) =
                    if req.contains("#AddPortMapping") && !req.contains("<NewLeaseDuration>0<") {
                        ("500 Internal Server Error", "<errorCode>725</errorCode>".to_string())
                    } else if req.contains("#GetExternalIPAddress") {
                        ("200 OK", "<NewExternalIPAddress>192.0.2.9</NewExternalIPAddress>".to_string())
                    } else {
                        ("200 OK", String::new())
                    };
                let _ = write!(s, "HTTP/1.1 {status}\r\nContent-Length: {}\r\n\r\n{body}", body.len());
            }
        });
        let m = upnp_add(
            &control,
            "urn:schemas-upnp-org:service:WANIPConnection:1",
            Ipv4Addr::LOCALHOST,
            11011,
            11011,
            7200,
        )
        .unwrap();
        assert_eq!(m.lifetime, 0);
        assert_eq!(public_addr(&m), Some("192.0.2.9:11011".parse().unwrap()));
    }

    /// Asks the real gateway: `cargo test live_map -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn live_map() {
        println!("gateway {:?}", gateway());
        match map(11011, 120) {
            Ok(m) => {
                println!("{m:?}");
                unmap(&m);
            }
            Err(e) => println!("{e:#}"),
        }
    }

    #[test]
    fn talks_http_only_on_the_local_network() {
        assert!(http("GET", "http://8.8.8.8/", &[], "").is_err());
        assert!(split_url("https://192.168.1.1/").is_err());
    }
}
