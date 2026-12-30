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
            format!("endpoint {host}:{port} not in Garena allowlist"),
        ));
    }
    // Two full DNS+connect rounds: a transient DNS answer or a dead
    // first address on iOS must not fail the whole login. Every error
    // carries the addresses actually tried, for the on-screen detail.
    let mut last_error = String::new();
    for round in 1..=2 {
        let mut addrs: Vec<_> = match (host, port).to_socket_addrs() {
            Ok(iter) => iter.collect(),
            Err(err) => {
                last_error = format!("round {round} dns {host}: {err}");
                continue;
            }
        };
        // iOS often returns IPv6 first on networks without working IPv6;
        // trying each address for the full timeout looks like a hang and
        // then a generic network error. Prefer IPv4, cap each attempt.
        addrs.sort_by_key(|addr| if addr.is_ipv4() { 0 } else { 1 });
        addrs.dedup();
        if addrs.is_empty() {
            last_error = format!("round {round} dns {host}: no address");
            continue;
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
        last_error = format!(
            "round {round} connect {host}:{port} tried [{}]: {}",
            addrs
                .iter()
                .map(|addr| addr.to_string())
                .collect::<Vec<_>>()
                .join(", "),
            errors.join("; ")
        );
    }
    Err(io::Error::new(io::ErrorKind::TimedOut, last_error))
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
