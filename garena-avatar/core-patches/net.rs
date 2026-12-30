use std::io;
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

/// Hardcoded host allowlist (added by our iOS build, not in upstream).
///
/// Every TCP connection the core makes goes through `connect_tcp`, so this
/// is the single choke point. The protocol backend proposes
/// the GXX and upload hosts; if it ever proposes anything other than the
/// three official Garena endpoints below, the connection is refused before
/// any byte (including the login packet) leaves the device.
const ALLOWED_ENDPOINTS: [(&str, u16); 3] = [
    ("mconnect.gxx.garenanow.com", 19000),
    ("f.gxx.garenanow.com", 80),
    ("captcha.garena.com", 80),
];

fn endpoint_allowed(host: &str, port: u16) -> bool {
    // Tests use a loopback listener; loopback can never exfiltrate data to
    // a third party, and release builds never dial it in normal flow.
    if cfg!(test) && host == "127.0.0.1" {
        return true;
    }
    ALLOWED_ENDPOINTS
        .iter()
        .any(|(allowed_host, allowed_port)| *allowed_host == host && *allowed_port == port)
}

/// Resolves a host and connects to the first reachable address.
/// Refuses any host/port outside the Garena allowlist.
pub fn connect_tcp(host: &str, port: u16, timeout: Duration) -> io::Result<TcpStream> {
    if !endpoint_allowed(host, port) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "endpoint not in Garena allowlist",
        ));
    }
    let mut addrs: Vec<_> = (host, port)
        .to_socket_addrs()
        .map_err(|err| io::Error::new(err.kind(), format!("dns {host}: {err}")))?
        .collect();
    // iOS often returns IPv6 first on networks without working IPv6;
    // trying each address for the full timeout looks like a hang and
    // then a generic network error. Prefer IPv4, cap each attempt.
    addrs.sort_by_key(|addr| if addr.is_ipv4() { 0 } else { 1 });
    if addrs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            format!("dns {host}: no address"),
        ));
    }
    let per_addr = timeout.min(Duration::from_secs(6));
    let mut errors = Vec::new();
    for addr in &addrs {
        match TcpStream::connect_timeout(addr, per_addr) {
            Ok(stream) => {
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Err(err) => errors.push(format!("{addr} {err}")),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        format!("connect {host}:{port} failed: {}", errors.join("; ")),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowlist_accepts_only_garena_endpoints() {
        assert!(endpoint_allowed("mconnect.gxx.garenanow.com", 19000));
        assert!(endpoint_allowed("f.gxx.garenanow.com", 80));
        assert!(endpoint_allowed("captcha.garena.com", 80));
        // Wrong port, lookalike hosts and anything else are refused.
        assert!(!endpoint_allowed("mconnect.gxx.garenanow.com", 80));
        assert!(!endpoint_allowed("f.gxx.garenanow.com", 19000));
        assert!(!endpoint_allowed("mconnect.gxx.garenanow.com.evil.example", 19000));
        assert!(!endpoint_allowed("evil.example", 19000));
        assert!(!endpoint_allowed("sha-mod.online", 80));
    }
}
