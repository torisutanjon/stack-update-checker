use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use ureq::config::Config;
use ureq::http::Uri;
use ureq::unversioned::resolver::{ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::{DefaultConnector, NextTimeout};
use ureq::{Agent, Error};

const BLOCKED_V4: &[(Ipv4Addr, u32)] = &[
    (Ipv4Addr::new(0, 0, 0, 0), 8),
    (Ipv4Addr::new(10, 0, 0, 0), 8),
    (Ipv4Addr::new(100, 64, 0, 0), 10),
    (Ipv4Addr::new(127, 0, 0, 0), 8),
    (Ipv4Addr::new(169, 254, 0, 0), 16),
    (Ipv4Addr::new(172, 16, 0, 0), 12),
    (Ipv4Addr::new(192, 0, 0, 0), 24),
    (Ipv4Addr::new(192, 0, 2, 0), 24),
    (Ipv4Addr::new(192, 88, 99, 0), 24),
    (Ipv4Addr::new(192, 168, 0, 0), 16),
    (Ipv4Addr::new(198, 18, 0, 0), 15),
    (Ipv4Addr::new(198, 51, 100, 0), 24),
    (Ipv4Addr::new(203, 0, 113, 0), 24),
    (Ipv4Addr::new(224, 0, 0, 0), 4),
    (Ipv4Addr::new(240, 0, 0, 0), 4),
    (Ipv4Addr::new(168, 63, 129, 16), 32),
];

/// IPv4-mapped and NAT64 prefixes: the low 32 bits are the real destination.
const EMBEDDED_V4: &[(Ipv6Addr, u32)] = &[
    (Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0, 0), 96),
    (Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, 0, 0), 96),
];

const GLOBAL_V6: (Ipv6Addr, u32) = (Ipv6Addr::new(0x2000, 0, 0, 0, 0, 0, 0, 0), 3);

const BLOCKED_V6: &[(Ipv6Addr, u32)] = &[
    (Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0), 23),
    (Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0), 32),
    (Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0), 16),
    (Ipv6Addr::new(0x3fff, 0, 0, 0, 0, 0, 0, 0), 20),
];

// Prefix lengths in the tables are all >= 1, so the shifts never overflow.
fn in_v4(ip: Ipv4Addr, (base, prefix): (Ipv4Addr, u32)) -> bool {
    (ip.to_bits() ^ base.to_bits()) >> (32 - prefix) == 0
}

fn in_v6(ip: Ipv6Addr, (base, prefix): (Ipv6Addr, u32)) -> bool {
    (ip.to_bits() ^ base.to_bits()) >> (128 - prefix) == 0
}

pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !BLOCKED_V4.iter().any(|&net| in_v4(v4, net)),
        IpAddr::V6(v6) if EMBEDDED_V4.iter().any(|&net| in_v6(v6, net)) => {
            // Truncating cast keeps the low 32 bits.
            is_public(IpAddr::V4(Ipv4Addr::from_bits(v6.to_bits() as u32)))
        }
        IpAddr::V6(v6) => in_v6(v6, GLOBAL_V6) && !BLOCKED_V6.iter().any(|&net| in_v6(v6, net)),
    }
}

#[derive(Debug)]
pub struct PublicOnly<R> {
    inner: R,
    #[cfg(test)]
    allow: Vec<SocketAddr>,
}

impl<R: Resolver> Resolver for PublicOnly<R> {
    fn resolve(
        &self,
        uri: &Uri,
        config: &Config,
        timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, Error> {
        let blocked = || Error::Other("blocked destination".into());
        if uri.port_u16().is_some_and(|p| p != 443)
            || uri.authority().is_some_and(|a| a.as_str().contains('@'))
        {
            return Err(blocked());
        }
        let addrs = self.inner.resolve(uri, config, timeout)?;
        let permitted = |addr: &SocketAddr| {
            #[cfg(test)]
            if self.allow.contains(addr) {
                return true;
            }
            is_public(addr.ip())
        };
        if !addrs.iter().all(permitted) {
            return Err(blocked());
        }
        Ok(addrs)
    }
}

// Only the tests build an agent so far.
#[cfg_attr(not(test), allow(dead_code))]
fn agent<R: Resolver>(guard: PublicOnly<R>, https_only: bool) -> Agent {
    let config = Agent::config_builder()
        .https_only(https_only)
        .proxy(None)
        .max_redirects(3)
        .timeout_global(Some(Duration::from_secs(5)))
        .build();
    Agent::with_parts(config, DefaultConnector::default(), guard)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;
    use ureq::unversioned::resolver::DefaultResolver;

    /// Maps host -> one answer per lookup; the last answer repeats.
    #[derive(Debug)]
    struct Fake {
        hosts: HashMap<&'static str, Vec<Vec<SocketAddr>>>,
        calls: Arc<AtomicUsize>,
    }

    impl Resolver for Fake {
        fn resolve(
            &self,
            uri: &Uri,
            _: &Config,
            _: NextTimeout,
        ) -> Result<ResolvedSocketAddrs, Error> {
            let call = self.calls.fetch_add(1, Ordering::SeqCst);
            let answers = self
                .hosts
                .get(uri.host().unwrap_or_default())
                .ok_or(Error::HostNotFound)?;
            let mut out = self.empty();
            for addr in &answers[call.min(answers.len() - 1)] {
                out.push(*addr);
            }
            Ok(out)
        }
    }

    fn fake(hosts: &[(&'static str, Vec<Vec<SocketAddr>>)]) -> (Fake, Arc<AtomicUsize>) {
        let calls = Arc::new(AtomicUsize::new(0));
        let fake = Fake {
            hosts: hosts.iter().cloned().collect(),
            calls: calls.clone(),
        };
        (fake, calls)
    }

    fn guard<R>(inner: R, allow: &[SocketAddr]) -> PublicOnly<R> {
        PublicOnly {
            inner,
            allow: allow.to_vec(),
        }
    }

    fn listener() -> (TcpListener, SocketAddr) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        (l, addr)
    }

    fn serve(l: TcpListener, response: String) -> Arc<AtomicUsize> {
        let hits = Arc::new(AtomicUsize::new(0));
        let count = hits.clone();
        thread::spawn(move || {
            for stream in l.incoming() {
                let mut stream = stream.unwrap();
                count.fetch_add(1, Ordering::SeqCst);
                let mut request = Vec::new();
                let mut buf = [0; 1024];
                while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => request.extend_from_slice(&buf[..n]),
                    }
                }
                let _ = stream.write_all(response.as_bytes());
            }
        });
        hits
    }

    fn ok_server() -> (SocketAddr, Arc<AtomicUsize>) {
        let (l, addr) = listener();
        let response = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        (addr, serve(l, response.to_string()))
    }

    fn assert_blocked<T: std::fmt::Debug>(result: Result<T, Error>) {
        match result {
            Err(Error::Other(e)) => assert_eq!(e.to_string(), "blocked destination"),
            other => panic!("expected blocked destination, got {other:?}"),
        }
    }

    #[test]
    fn address_table() {
        let blocked = [
            "127.0.0.1",
            "10.0.0.1",
            "100.100.100.200",
            "169.254.169.254",
            "168.63.129.16",
            "198.18.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "::1",
            "::",
            "::ffff:127.0.0.1",
            "64:ff9b::7f00:1",
            "fd00:ec2::254",
            "fe80::1",
            "2002:7f00:1::",
            "2001:db8::1",
        ];
        let public = [
            "1.1.1.1",
            "2606:4700:4700::1111",
            "::ffff:1.1.1.1",
            "64:ff9b::101:101",
        ];
        for ip in blocked {
            assert!(!is_public(ip.parse().unwrap()), "{ip} must be blocked");
        }
        for ip in public {
            assert!(is_public(ip.parse().unwrap()), "{ip} must be public");
        }
    }

    #[test]
    fn blocked_host_is_never_dialled() {
        let (addr, hits) = ok_server();
        let (inner, _) = fake(&[("a.test", vec![vec![addr]])]);
        let agent = agent(guard(inner, &[]), false);
        assert_blocked(agent.get("http://a.test/").call());
        assert_eq!(hits.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn mixed_answers_rejected() {
        let (addr, hits) = ok_server();
        let public: SocketAddr = "1.1.1.1:80".parse().unwrap();
        let (inner, _) = fake(&[("a.test", vec![vec![public, addr]])]);
        let agent = agent(guard(inner, &[]), false);
        assert_blocked(agent.get("http://a.test/").call());
        assert_eq!(hits.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn redirect_to_private_rejected() {
        let (b, b_hits) = ok_server();
        let (listener_a, a) = listener();
        let a_hits = serve(
            listener_a,
            "HTTP/1.1 302 Found\r\nLocation: http://b.test/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .to_string(),
        );
        let (inner, _) = fake(&[("a.test", vec![vec![a]]), ("b.test", vec![vec![b]])]);
        // The fake's call index is shared, but each host has a single repeating answer.
        let agent = agent(guard(inner, &[a]), false);
        assert_blocked(agent.get("http://a.test/").call());
        assert_eq!(a_hits.load(Ordering::SeqCst), 1);
        assert_eq!(b_hits.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn one_lookup_per_connection() {
        let (a, a_hits) = ok_server();
        let (b, b_hits) = ok_server();
        let (inner, calls) = fake(&[("a.test", vec![vec![a], vec![b]])]);
        let agent = agent(guard(inner, &[a]), false);
        agent.get("http://a.test/").call().unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(a_hits.load(Ordering::SeqCst), 1);
        assert_eq!(b_hits.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn numeric_host_rejected() {
        let agent = agent(guard(DefaultResolver::default(), &[]), false);
        assert_blocked(agent.get("http://2130706433/").call());
    }

    #[test]
    fn non_443_port_rejected() {
        let (addr, hits) = ok_server();
        let (inner, _) = fake(&[("a.test", vec![vec![addr]])]);
        let agent = agent(guard(inner, &[addr]), false);
        assert_blocked(agent.get("http://a.test:8443/").call());
        assert_eq!(hits.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn redirect_to_non_443_port_rejected() {
        let (b, b_hits) = ok_server();
        let (listener_a, a) = listener();
        let a_hits = serve(
            listener_a,
            "HTTP/1.1 302 Found\r\nLocation: http://b.test:8443/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .to_string(),
        );
        let (inner, _) = fake(&[("a.test", vec![vec![a]]), ("b.test", vec![vec![b]])]);
        let agent = agent(guard(inner, &[a, b]), false);
        assert_blocked(agent.get("http://a.test/").call());
        assert_eq!(a_hits.load(Ordering::SeqCst), 1);
        assert_eq!(b_hits.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn userinfo_rejected() {
        let (addr, hits) = ok_server();
        let (inner, _) = fake(&[("a.test", vec![vec![addr]])]);
        let agent = agent(guard(inner, &[addr]), false);
        assert_blocked(agent.get("http://user:pass@a.test/").call());
        assert_eq!(hits.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn https_only_rejects_http() {
        let (addr, hits) = ok_server();
        let (inner, _) = fake(&[("a.test", vec![vec![addr]])]);
        let agent = agent(guard(inner, &[addr]), true);
        let result = agent.get("http://a.test/").call();
        assert!(matches!(result, Err(Error::RequireHttpsOnly(_))));
        assert_eq!(hits.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn proxy_env_ignored() {
        let (inner, _) = fake(&[]);
        let agent = agent(guard(inner, &[]), true);
        assert!(agent.config().proxy().is_none());
    }
}
