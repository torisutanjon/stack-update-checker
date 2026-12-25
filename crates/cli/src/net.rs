//! The only way to the network. The Agent stays private: per-request config could undo https_only and proxy(None).

use crate::config::Config as Settings;
use crate::robots::Robots;
use std::collections::HashMap;
use std::ffi::OsString;
use std::io::{self, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use ureq::config::Config;
use ureq::http::{self, HeaderMap, HeaderValue, Uri};
use ureq::unversioned::resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::{DefaultConnector, NextTimeout};
use ureq::{Agent, AsSendBody, Body};

const MAX_REQUESTS: u32 = 150;
const MAX_SCAN: Duration = Duration::from_secs(60);
const WAIT: Duration = Duration::from_secs(5);
const MAX_WAIT: Duration = Duration::from_secs(30);
const MAX_API: Duration = Duration::from_secs(30);
const PER_HOST: u32 = 2;
const MAX_REDIRECTS: u32 = 3;
const RETRY_DELAY: Duration = Duration::from_millis(250);
const MAX_ROBOTS: u64 = 512 * 1024;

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
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        let blocked = || ureq::Error::Other("blocked destination".into());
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// Fixed host, same-host redirects, no robots.
    Api,
    /// Any public host, robots on every hop.
    Crawl,
}

pub struct Request<'a> {
    pub url: &'a str,
    pub access: Access,
    pub accept: &'a str,
    /// Decompressed bytes.
    pub limit: u64,
    pub etag: Option<&'a str>,
    pub modified: Option<&'a str>,
    /// Some: POST.
    pub json: Option<&'a [u8]>,
}

#[derive(Debug)]
pub struct Reply<T> {
    pub url: Uri,
    pub headers: HeaderMap,
    /// None: 304.
    pub value: Option<T>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    Status(u16),
    /// Seconds, 0 if unstated.
    RateLimited(u64),
    Blocked,
    Disallowed,
    Budget,
    /// Unparsable or over the limit.
    Invalid,
    /// Transport or 5xx: the only one retried.
    Unavailable,
}

#[derive(Default)]
struct Host {
    active: u32,
    last: Option<Instant>,
    paused: Option<u64>,
}

enum Step<T> {
    Done(Reply<T>),
    Redirect(u16, String),
}

/// Err: why robots.txt could not be asked; no page is requested then.
type RobotsCell = OnceLock<Result<Robots, Error>>;

pub struct Client {
    agent: Agent,
    left: AtomicU32,
    deadline: Instant,
    wait: Duration, // WAIT unless configured; tests shorten it
    hosts: Mutex<HashMap<String, Host>>,
    freed: Condvar,
    robots: Mutex<HashMap<String, Arc<RobotsCell>>>,
}

impl Client {
    /// None when a proxy is configured: the caller must skip the network and report coverage.
    /// `settings` can only lower the budgets, and set the timeout up to 30s.
    pub fn new(
        env: impl IntoIterator<Item = (OsString, OsString)>,
        settings: &Settings,
    ) -> Option<Self> {
        let proxied = env.into_iter().any(|(key, value)| {
            let proxies = [
                "proxy",
                "all_proxy",
                "https_proxy",
                "http_proxy",
                "npm_config_proxy",
                "npm_config_https_proxy",
            ];
            !value.is_empty() && proxies.iter().any(|proxy| key.eq_ignore_ascii_case(proxy))
        });
        (!proxied).then(|| {
            let guard = PublicOnly {
                inner: DefaultResolver::default(),
                #[cfg(test)]
                allow: Vec::new(),
            };
            let mut client = Self::build(guard, true);
            client.left = AtomicU32::new(settings.requests.min(MAX_REQUESTS));
            client.deadline = Instant::now() + settings.scan.min(MAX_SCAN);
            client.wait = settings.timeout.min(MAX_WAIT);
            client
        })
    }

    fn build(resolver: impl Resolver, https_only: bool) -> Self {
        let config = Agent::config_builder()
            .https_only(https_only)
            .proxy(None)
            .max_redirects(0)
            .http_status_as_error(false)
            .user_agent(concat!("stack-update-checker/", env!("CARGO_PKG_VERSION")))
            .build();
        Self {
            agent: Agent::with_parts(config, DefaultConnector::default(), resolver),
            left: AtomicU32::new(MAX_REQUESTS),
            deadline: Instant::now() + MAX_SCAN,
            wait: WAIT,
            hosts: Mutex::default(),
            freed: Condvar::new(),
            robots: Mutex::default(),
        }
    }

    /// `read` may run twice. io InvalidData = bad content, not bad transport.
    pub fn send<T>(
        &self,
        request: &Request,
        read: impl Fn(&mut dyn Read) -> io::Result<T>,
    ) -> Result<Reply<T>, Error> {
        self.retry(request, request.access == Access::Crawl, &read)
    }

    fn retry<T>(
        &self,
        request: &Request,
        check_robots: bool,
        read: &impl Fn(&mut dyn Read) -> io::Result<T>,
    ) -> Result<Reply<T>, Error> {
        match self.follow(request, check_robots, read) {
            Err(Error::Unavailable) => {
                thread::sleep(RETRY_DELAY);
                self.follow(request, check_robots, read)
            }
            result => result,
        }
    }

    fn follow<T>(
        &self,
        request: &Request,
        check_robots: bool,
        read: &impl Fn(&mut dyn Read) -> io::Result<T>,
    ) -> Result<Reply<T>, Error> {
        let mut uri: Uri = request.url.parse().map_err(|_| Error::Blocked)?;
        for _ in 0..=MAX_REDIRECTS {
            let delay = if check_robots {
                let cell = self.rules(&uri);
                let rules = cell.get_or_init(|| Ok(Robots::closed()));
                let rules = rules.as_ref().map_err(Error::clone)?;
                let path = uri.path_and_query().map_or("/", |path| path.as_str());
                if !rules.allows(path) {
                    return Err(Error::Disallowed);
                }
                // waiting it out would spend the scan
                if rules.delay >= MAX_SCAN / 2 {
                    return Err(Error::Disallowed);
                }
                rules.delay
            } else {
                Duration::ZERO
            };
            match self.hop(request, &uri, delay, read)? {
                Step::Done(reply) => return Ok(reply),
                Step::Redirect(status, location) => {
                    if request.json.is_some() {
                        return Err(Error::Status(status));
                    }
                    let next = join(&uri, &location).ok_or(Error::Blocked)?;
                    if request.access == Access::Api
                        && (next.scheme() != uri.scheme() || next.authority() != uri.authority())
                    {
                        return Err(Error::Blocked);
                    }
                    uri = next;
                }
            }
        }
        Err(Error::Blocked)
    }

    fn hop<T>(
        &self,
        request: &Request,
        uri: &Uri,
        delay: Duration,
        read: &impl Fn(&mut dyn Read) -> io::Result<T>,
    ) -> Result<Step<T>, Error> {
        let host = uri.host().ok_or(Error::Blocked)?.to_ascii_lowercase();
        let _permit = self.acquire(&host, delay)?; // held until the body is read

        let mut builder = http::Request::builder()
            .uri(uri.clone())
            .header("accept", request.accept);
        let mut validated = false;
        for (name, value) in [
            ("if-none-match", request.etag),
            ("if-modified-since", request.modified),
        ] {
            if let Some(value) = value.and_then(|value| HeaderValue::from_str(value).ok()) {
                builder = builder.header(name, value);
                validated = true;
            }
        }
        let result = match request.json {
            None => {
                let get = builder.body(()).map_err(|_| Error::Blocked)?;
                self.run(get, request.access)
            }
            Some(json) => {
                let post = builder
                    .method(http::Method::POST)
                    .header("content-type", "application/json")
                    .body(json)
                    .map_err(|_| Error::Blocked)?;
                self.run(post, request.access)
            }
        };
        let mut response = result.map_err(|error| match error {
            ureq::Error::Other(_)
            | ureq::Error::RequireHttpsOnly(_)
            | ureq::Error::BadUri(_)
            | ureq::Error::Http(_) => Error::Blocked,
            _ => Error::Unavailable,
        })?;

        let status = response.status().as_u16();
        let headers = response.headers().clone();
        if let Some(secs) = limited(status, &headers) {
            self.hosts.lock().unwrap().entry(host).or_default().paused = Some(secs);
            return Err(Error::RateLimited(secs));
        }
        let location = headers
            .get("location")
            .and_then(|location| location.to_str().ok());
        let value = match (status, location) {
            (200, _) => {
                let body = response.body_mut().with_config().limit(request.limit);
                let value = read(&mut body.reader()).map_err(|error| {
                    if error.kind() == io::ErrorKind::InvalidData {
                        return Error::Invalid;
                    }
                    match ureq::Error::from(error) {
                        ureq::Error::BodyExceedsLimit(_) | ureq::Error::Decompress(..) => {
                            Error::Invalid
                        }
                        _ => Error::Unavailable,
                    }
                })?;
                Some(value)
            }
            (304, _) if validated => None,
            (301 | 302 | 303 | 307 | 308, Some(location)) => {
                return Ok(Step::Redirect(status, location.to_owned()));
            }
            (500..=599, _) => return Err(Error::Unavailable),
            _ => return Err(Error::Status(status)),
        };
        Ok(Step::Done(Reply {
            url: uri.clone(),
            headers,
            value,
        }))
    }

    /// Crawl: `wait` for the whole request. Api: `wait` per step and per read, so a large body can arrive.
    fn run(
        &self,
        request: http::Request<impl AsSendBody>,
        access: Access,
    ) -> Result<http::Response<Body>, ureq::Error> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        let config = self.agent.configure_request(request);
        let wait = Some(self.wait);
        let config = match access {
            Access::Crawl => config.timeout_global(Some(self.wait.min(left))),
            Access::Api => config
                .timeout_resolve(wait)
                .timeout_connect(wait)
                .timeout_send_request(wait)
                .timeout_send_body(wait)
                .timeout_recv_response(wait)
                .timeout_per_read(wait)
                .timeout_global(Some(MAX_API.min(left))),
        };
        self.agent.run(config.build())
    }

    /// Waits for a free slot on `host` and takes one request from the budget.
    fn acquire(&self, host: &str, delay: Duration) -> Result<Permit<'_>, Error> {
        let mut hosts = self.hosts.lock().unwrap();
        loop {
            let now = Instant::now();
            if now >= self.deadline {
                return Err(Error::Budget);
            }
            let state = hosts.entry(host.to_owned()).or_default();
            if let Some(secs) = state.paused {
                return Err(Error::RateLimited(secs));
            }
            let next = state
                .last
                .filter(|_| !delay.is_zero())
                .map(|last| last + delay)
                .filter(|&next| next > now);
            let slots = if delay.is_zero() && host != "api.github.com" {
                PER_HOST
            } else {
                1
            };
            if state.active < slots && next.is_none() {
                self.left
                    .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                        left.checked_sub(1)
                    })
                    .map_err(|_| Error::Budget)?;
                state.active += 1;
                state.last = Some(now);
                return Ok(Permit {
                    client: self,
                    host: host.to_owned(),
                });
            }
            let until = next.map_or(self.deadline, |next| next.min(self.deadline));
            hosts = self.freed.wait_timeout(hosts, until - now).unwrap().0;
        }
    }

    /// The cell for the origin of `uri`, filled on first use.
    fn rules(&self, uri: &Uri) -> Arc<RobotsCell> {
        let origin = format!(
            "{}://{}",
            uri.scheme_str().unwrap_or_default(),
            uri.authority().map_or("", |authority| authority.as_str())
        )
        .to_ascii_lowercase();
        // the map lock is released here: filling the cell uses the network
        let cell = self
            .robots
            .lock()
            .unwrap()
            .entry(origin.clone())
            .or_default()
            .clone();
        cell.get_or_init(|| {
            let url = format!("{origin}/robots.txt");
            let request = Request {
                url: &url,
                access: Access::Crawl,
                accept: "text/plain",
                limit: u64::MAX,
                etag: None,
                modified: None,
                json: None,
            };
            // truncated, not refused, past MAX_ROBOTS
            let reply = self.retry(&request, false, &|body: &mut dyn Read| {
                let mut bytes = Vec::new();
                body.take(MAX_ROBOTS).read_to_end(&mut bytes)?;
                Ok(String::from_utf8_lossy(&bytes).into_owned())
            });
            match reply {
                Ok(reply) => Ok(reply
                    .value
                    .map_or_else(Robots::closed, |text| Robots::parse(&text))),
                Err(Error::Status(400..=499)) => Ok(Robots::open()),
                Err(error @ (Error::Budget | Error::RateLimited(_) | Error::Blocked)) => Err(error),
                // 5xx and transport failures look alike (Unavailable): both closed
                Err(_) => Ok(Robots::closed()),
            }
        });
        cell
    }
}

struct Permit<'a> {
    client: &'a Client,
    host: String,
}

impl Drop for Permit<'_> {
    fn drop(&mut self) {
        if let Some(state) = self.client.hosts.lock().unwrap().get_mut(&self.host) {
            state.active -= 1;
        }
        self.client.freed.notify_all();
    }
}

/// Seconds to stay away, when the reply says we are rate limited.
fn limited(status: u16, headers: &HeaderMap) -> Option<u64> {
    let number = |name: &str| headers.get(name)?.to_str().ok()?.trim().parse::<u64>().ok();
    // ponytail: HTTP dates count as 1h
    let retry = headers
        .contains_key("retry-after")
        .then(|| number("retry-after").unwrap_or(3600));
    let spent = number("x-ratelimit-remaining") == Some(0);
    let limited = status == 429
        || (status == 503 && retry.is_some())
        || (status == 403 && (retry.is_some() || spent));
    limited.then(|| {
        let reset = || {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.as_secs());
            number("x-ratelimit-reset").map(|reset| reset.saturating_sub(now))
        };
        retry.or_else(reset).unwrap_or(0)
    })
}

/// A Location against the URL that sent it. `../` is not folded.
pub(crate) fn join(base: &Uri, location: &str) -> Option<Uri> {
    let scheme = base.scheme_str()?;
    let authority = base.authority()?;
    let start = location.split(['/', '?', '#']).next().unwrap_or_default();
    let next = if location.starts_with("//") {
        format!("{scheme}:{location}")
    } else if location.starts_with('/') {
        format!("{scheme}://{authority}{location}")
    } else if location.starts_with('?') {
        format!("{scheme}://{authority}{}{location}", base.path())
    } else if start.contains(':') {
        location.to_owned()
    } else {
        let path = base.path();
        let dir = &path[..path.rfind('/').map_or(0, |at| at + 1)];
        let dir = if dir.is_empty() { "/" } else { dir };
        format!("{scheme}://{authority}{dir}{location}")
    };
    next.parse()
        .ok()
        .filter(|next: &Uri| next.scheme().is_some() && next.host().is_some())
}

#[cfg(test)]
pub(crate) mod testing {
    use super::*;
    use std::io::Write;
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::AtomicUsize;

    /// Maps host -> one answer per lookup; the last answer repeats.
    #[derive(Debug)]
    pub(crate) struct Fake {
        hosts: HashMap<&'static str, Vec<Vec<SocketAddr>>>,
        calls: Arc<AtomicUsize>,
    }

    impl Resolver for Fake {
        fn resolve(
            &self,
            uri: &Uri,
            _: &Config,
            _: NextTimeout,
        ) -> Result<ResolvedSocketAddrs, ureq::Error> {
            let call = self.calls.fetch_add(1, Ordering::SeqCst);
            let answers = self
                .hosts
                .get(uri.host().unwrap_or_default())
                .ok_or(ureq::Error::HostNotFound)?;
            let mut out = self.empty();
            for addr in &answers[call.min(answers.len() - 1)] {
                out.push(*addr);
            }
            Ok(out)
        }
    }

    pub(crate) fn fake(hosts: &[(&'static str, Vec<Vec<SocketAddr>>)]) -> (Fake, Arc<AtomicUsize>) {
        let calls = Arc::new(AtomicUsize::new(0));
        let fake = Fake {
            hosts: hosts.iter().cloned().collect(),
            calls: calls.clone(),
        };
        (fake, calls)
    }

    /// Plain http to the listed hosts only, each allowed despite being loopback.
    pub(crate) fn client(hosts: &[(&'static str, SocketAddr)]) -> Client {
        let answers: Vec<_> = hosts
            .iter()
            .map(|&(host, addr)| (host, vec![vec![addr]]))
            .collect();
        let guard = PublicOnly {
            inner: fake(&answers).0,
            allow: hosts.iter().map(|&(_, addr)| addr).collect(),
        };
        Client::build(guard, false)
    }

    /// One entry per connection, holding the request text.
    pub(crate) type Requests = Arc<Mutex<Vec<String>>>;

    pub(crate) fn listener() -> (TcpListener, SocketAddr) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        (l, addr)
    }

    /// Head, then as much body as Content-Length promises.
    pub(crate) fn read_request(stream: &mut TcpStream) -> String {
        let mut request = Vec::new();
        let mut buf = [0; 1024];
        loop {
            let text = String::from_utf8_lossy(&request).to_ascii_lowercase();
            if let Some((head, body)) = text.split_once("\r\n\r\n") {
                let length = head
                    .lines()
                    .find_map(|line| line.strip_prefix("content-length: "))
                    .map_or(0, |n| n.parse().unwrap());
                if body.len() >= length {
                    break;
                }
            }
            match stream.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => request.extend_from_slice(&buf[..n]),
            }
        }
        String::from_utf8_lossy(&request).into_owned()
    }

    /// `respond` gets the request and the connection's index.
    pub(crate) fn serve(
        l: TcpListener,
        respond: impl Fn(&str, usize) -> String + Send + Sync + 'static,
    ) -> Requests {
        let requests = Requests::default();
        let seen = requests.clone();
        let respond = Arc::new(respond);
        thread::spawn(move || {
            for stream in l.incoming() {
                let mut stream = stream.unwrap();
                let (seen, respond) = (seen.clone(), respond.clone());
                thread::spawn(move || {
                    let request = read_request(&mut stream);
                    let index = {
                        let mut seen = seen.lock().unwrap();
                        seen.push(request.clone());
                        seen.len() - 1
                    };
                    let _ = stream.write_all(respond(&request, index).as_bytes());
                });
            }
        });
        requests
    }

    pub(crate) fn response(status: &str, headers: &str, body: &str) -> String {
        format!(
            "HTTP/1.1 {status}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::testing::*;
    use super::*;
    use std::io::Write;
    use std::sync::atomic::AtomicUsize;

    const TRUNCATED: &str =
        "HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\nhalf";

    fn request(url: &str, access: Access) -> Request<'_> {
        Request {
            url,
            access,
            accept: "*/*",
            limit: 1024,
            etag: None,
            modified: None,
            json: None,
        }
    }

    fn text(body: &mut dyn Read) -> io::Result<String> {
        let mut text = String::new();
        body.read_to_string(&mut text)?;
        Ok(text)
    }

    fn get(client: &Client, url: &str, access: Access) -> Result<Reply<String>, Error> {
        client.send(&request(url, access), text)
    }

    fn ok() -> String {
        response("200 OK", "", "hi")
    }

    fn redirect(location: &str) -> String {
        response("302 Found", &format!("Location: {location}\r\n"), "")
    }

    fn server(
        respond: impl Fn(&str, usize) -> String + Send + Sync + 'static,
    ) -> (SocketAddr, Requests) {
        let (l, addr) = listener();
        (addr, serve(l, respond))
    }

    /// Answers /robots.txt with `robots`, everything else with `page`.
    fn site(
        robots: String,
        page: impl Fn(&str) -> String + Send + Sync + 'static,
    ) -> (SocketAddr, Requests) {
        server(move |request, _| {
            if request.starts_with("GET /robots.txt ") {
                robots.clone()
            } else {
                page(request)
            }
        })
    }

    fn no_robots() -> String {
        response("404 Not Found", "", "")
    }

    fn count(requests: &Requests) -> usize {
        requests.lock().unwrap().len()
    }

    fn guarded<R: Resolver>(inner: R, allow: &[SocketAddr], https_only: bool) -> Client {
        let guard = PublicOnly {
            inner,
            allow: allow.to_vec(),
        };
        Client::build(guard, https_only)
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
        let (addr, hits) = server(|_, _| ok());
        let client = guarded(fake(&[("a.test", vec![vec![addr]])]).0, &[], false);
        let result = get(&client, "http://a.test/", Access::Api);
        assert_eq!(result.unwrap_err(), Error::Blocked);
        assert_eq!(count(&hits), 0);
    }

    #[test]
    fn mixed_answers_rejected() {
        let (addr, hits) = server(|_, _| ok());
        let public: SocketAddr = "1.1.1.1:80".parse().unwrap();
        let inner = fake(&[("a.test", vec![vec![public, addr]])]).0;
        let client = guarded(inner, &[], false);
        let result = get(&client, "http://a.test/", Access::Api);
        assert_eq!(result.unwrap_err(), Error::Blocked);
        assert_eq!(count(&hits), 0);
    }

    // the refused hop fails on its robots.txt
    #[test]
    fn redirect_to_private_rejected() {
        let (b, b_hits) = server(|_, _| ok());
        let (a, a_hits) = site(no_robots(), |_| redirect("http://b.test/"));
        let inner = fake(&[("a.test", vec![vec![a]]), ("b.test", vec![vec![b]])]).0;
        let client = guarded(inner, &[a], false);
        let result = get(&client, "http://a.test/", Access::Crawl);
        assert_eq!(result.unwrap_err(), Error::Blocked);
        assert_eq!(count(&a_hits), 2);
        assert_eq!(count(&b_hits), 0);
    }

    #[test]
    fn one_lookup_per_connection() {
        let (a, a_hits) = server(|_, _| ok());
        let (b, b_hits) = server(|_, _| ok());
        let (inner, calls) = fake(&[("a.test", vec![vec![a], vec![b]])]);
        let client = guarded(inner, &[a], false);
        get(&client, "http://a.test/", Access::Api).unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(count(&a_hits), 1);
        assert_eq!(count(&b_hits), 0);
    }

    #[test]
    fn numeric_host_rejected() {
        let client = guarded(DefaultResolver::default(), &[], false);
        let error = get(&client, "http://2130706433/", Access::Api).unwrap_err();
        // on Windows, Unavailable means resolution failed, so nothing was dialled
        assert!(
            error == Error::Blocked || (cfg!(windows) && error == Error::Unavailable),
            "{error:?}"
        );
    }

    #[test]
    fn non_443_port_rejected() {
        let (addr, hits) = server(|_, _| ok());
        let client = client(&[("a.test", addr)]);
        let result = get(&client, "http://a.test:8443/", Access::Api);
        assert_eq!(result.unwrap_err(), Error::Blocked);
        assert_eq!(count(&hits), 0);
    }

    #[test]
    fn redirect_to_non_443_port_rejected() {
        let (b, b_hits) = server(|_, _| ok());
        let (a, a_hits) = site(no_robots(), |_| redirect("http://b.test:8443/"));
        let client = client(&[("a.test", a), ("b.test", b)]);
        let result = get(&client, "http://a.test/", Access::Crawl);
        assert_eq!(result.unwrap_err(), Error::Blocked);
        assert_eq!(count(&a_hits), 2);
        assert_eq!(count(&b_hits), 0);
    }

    #[test]
    fn userinfo_rejected() {
        let (addr, hits) = server(|_, _| ok());
        let client = client(&[("a.test", addr)]);
        let result = get(&client, "http://user:pass@a.test/", Access::Api);
        assert_eq!(result.unwrap_err(), Error::Blocked);
        assert_eq!(count(&hits), 0);
    }

    #[test]
    fn https_only_rejects_http() {
        let (addr, hits) = server(|_, _| ok());
        let inner = fake(&[("a.test", vec![vec![addr]])]).0;
        let client = guarded(inner, &[addr], true);
        let result = get(&client, "http://a.test/", Access::Api);
        assert_eq!(result.unwrap_err(), Error::Blocked);
        assert_eq!(count(&hits), 0);
    }

    #[test]
    fn proxy_env_disables_client() {
        let env = |key: &str, value: &str| [(OsString::from(key), OsString::from(value))];
        for key in [
            "proxy",
            "all_proxy",
            "https_proxy",
            "http_proxy",
            "npm_config_proxy",
            "npm_config_https_proxy",
        ] {
            for key in [key.to_owned(), key.to_ascii_uppercase()] {
                assert!(
                    Client::new(env(&key, "http://p:1"), &Default::default()).is_none(),
                    "{key}"
                );
                assert!(
                    Client::new(env(&key, ""), &Default::default()).is_some(),
                    "{key}"
                );
            }
        }
    }

    #[test]
    fn config_sets_the_budget_under_the_ceilings() {
        let seconds = Duration::from_secs;
        let mut settings = crate::config::Config {
            requests: 3,
            timeout: seconds(2),
            scan: seconds(10),
            ..Default::default()
        };
        let client = Client::new([], &settings).unwrap();
        assert_eq!(client.left.load(Ordering::SeqCst), 3);
        assert_eq!(client.wait, seconds(2));
        assert!(client.deadline <= Instant::now() + seconds(10));
        (settings.requests, settings.timeout, settings.scan) = (999, seconds(999), seconds(999));
        let client = Client::new([], &settings).unwrap();
        assert_eq!(client.left.load(Ordering::SeqCst), 150);
        assert_eq!(client.wait, seconds(30));
        assert!(client.deadline <= Instant::now() + seconds(60));
    }

    #[test]
    fn production_client_is_locked_down() {
        let client = Client::new([], &Default::default()).unwrap();
        let config = client.agent.config();
        assert!(config.https_only());
        assert!(config.proxy().is_none());
        assert_eq!(config.max_redirects(), 0);
        assert_eq!(client.left.load(Ordering::SeqCst), 150);
        let result = get(&client, "https://127.0.0.1/", Access::Api);
        assert_eq!(result.unwrap_err(), Error::Blocked);
    }

    #[test]
    fn api_redirect_leaves_host_is_blocked() {
        let (b, b_hits) = server(|_, _| ok());
        let (a, _) = server(|_, _| redirect("http://b.test/"));
        let client = client(&[("a.test", a), ("b.test", b)]);
        let result = get(&client, "http://a.test/", Access::Api);
        assert_eq!(result.unwrap_err(), Error::Blocked);
        assert_eq!(count(&b_hits), 0);
    }

    #[test]
    fn api_same_host_redirect_followed() {
        let (a, hits) = server(|_, n| if n == 0 { redirect("x") } else { ok() });
        let client = client(&[("a.test", a)]);
        let reply = get(&client, "http://a.test/d/start", Access::Api).unwrap();
        assert_eq!(reply.url, "http://a.test/d/x");
        assert_eq!(reply.value.as_deref(), Some("hi"));
        assert!(hits.lock().unwrap()[1].starts_with("GET /d/x "));
    }

    #[test]
    fn fourth_redirect_fails() {
        for (redirects, expected) in [(3, Ok(())), (4, Err(Error::Blocked))] {
            let (a, hits) = server(move |_, n| {
                if n < redirects {
                    redirect("/next")
                } else {
                    ok()
                }
            });
            let client = client(&[("a.test", a)]);
            let result = get(&client, "http://a.test/", Access::Api);
            assert_eq!(result.map(drop), expected);
            assert_eq!(count(&hits), 4);
        }
    }

    #[test]
    fn post_is_not_redirected() {
        let (a, hits) = server(|_, _| response("307 Temporary Redirect", "Location: /x\r\n", ""));
        let client = client(&[("a.test", a)]);
        let post = Request {
            json: Some(b"{}"),
            ..request("http://a.test/", Access::Api)
        };
        assert_eq!(client.send(&post, text).unwrap_err(), Error::Status(307));
        assert_eq!(count(&hits), 1);
    }

    #[test]
    fn retries_once_on_5xx_and_truncation() {
        for (reply, expected, tries) in [
            (response("500 Oops", "", ""), Error::Unavailable, 2),
            (TRUNCATED.to_owned(), Error::Unavailable, 2),
            (response("404 Not Found", "", ""), Error::Status(404), 1),
        ] {
            let (a, hits) = server(move |_, _| reply.clone());
            let client = client(&[("a.test", a)]);
            let result = get(&client, "http://a.test/", Access::Api);
            assert_eq!(result.unwrap_err(), expected);
            assert_eq!(count(&hits), tries, "{expected:?}");
        }
        let (a, hits) = server(|_, _| ok());
        let client = client(&[("a.test", a)]);
        let result = client.send(&request("http://a.test/", Access::Api), |_| {
            Err::<(), _>(io::ErrorKind::InvalidData.into())
        });
        assert_eq!(result.unwrap_err(), Error::Invalid);
        assert_eq!(count(&hits), 1);
    }

    #[test]
    fn budget_counts_redirects_retries_and_robots() {
        let (a, hits) = server(|_, n| match n {
            0 => no_robots(),
            1 | 3 => redirect("/x"),
            2 => response("500 Oops", "", ""),
            _ => ok(),
        });
        let client = client(&[("a.test", a)]);
        get(&client, "http://a.test/", Access::Crawl).unwrap();
        assert_eq!(count(&hits), 5);
        assert_eq!(client.left.load(Ordering::SeqCst), MAX_REQUESTS - 5);
        client.left.store(0, Ordering::SeqCst);
        let result = get(&client, "http://a.test/", Access::Api);
        assert_eq!(result.unwrap_err(), Error::Budget);
        assert_eq!(count(&hits), 5);
    }

    #[test]
    fn past_deadline_sends_nothing() {
        let (a, hits) = server(|_, _| ok());
        let mut client = client(&[("a.test", a)]);
        client.deadline = Instant::now();
        let result = get(&client, "http://a.test/", Access::Api);
        assert_eq!(result.unwrap_err(), Error::Budget);
        assert_eq!(count(&hits), 0);
    }

    #[test]
    fn rate_limit_pauses_only_that_host() {
        let (a, a_hits) =
            server(|_, _| response("429 Too Many Requests", "Retry-After: 7\r\n", ""));
        let (b, _) = server(|_, _| ok());
        let client = client(&[("a.test", a), ("b.test", b)]);
        for url in ["http://a.test/", "http://A.test/other"] {
            let result = get(&client, url, Access::Api);
            assert_eq!(result.unwrap_err(), Error::RateLimited(7), "{url}");
        }
        assert_eq!(count(&a_hits), 1);
        get(&client, "http://b.test/", Access::Api).unwrap();
    }

    #[test]
    fn limited_table() {
        let check = |status, headers: &[(&'static str, &str)]| {
            let mut map = HeaderMap::new();
            for &(name, value) in headers {
                map.insert(name, value.parse().unwrap());
            }
            limited(status, &map)
        };
        assert_eq!(check(429, &[]), Some(0));
        assert_eq!(check(429, &[("retry-after", "7200")]), Some(7200));
        assert_eq!(check(503, &[]), None);
        assert_eq!(check(503, &[("retry-after", "5")]), Some(5));
        assert_eq!(check(403, &[]), None);
        assert_eq!(check(403, &[("x-ratelimit-remaining", "1")]), None);
        assert_eq!(check(403, &[("retry-after", "5")]), Some(5));
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let reset = (now + 600).to_string();
        let spent = [
            ("x-ratelimit-remaining", "0"),
            ("x-ratelimit-reset", reset.as_str()),
        ];
        let wait = check(403, &spent).unwrap();
        assert!((590..=600).contains(&wait), "{wait}");
        let date = [("retry-after", "Wed, 21 Oct 2026 07:28:00 GMT")];
        assert_eq!(check(429, &date), Some(3600));
        assert_eq!(check(200, &[("retry-after", "5")]), None);
    }

    #[test]
    fn join_forms() {
        let base: Uri = "http://a.test/d/e?q".parse().unwrap();
        for (location, expected) in [
            ("https://b.test/x", "https://b.test/x"),
            ("//b.test/x", "http://b.test/x"),
            ("/x?u=http://c", "http://a.test/x?u=http://c"),
            ("x", "http://a.test/d/x"),
            ("?page=2", "http://a.test/d/e?page=2"),
        ] {
            assert_eq!(join(&base, location).unwrap(), expected, "{location}");
        }
        assert_eq!(join(&base, "mailto:x@y"), None);
    }

    #[test]
    fn github_api_is_serial() {
        let active = Arc::new(AtomicUsize::new(0));
        let most = Arc::new(AtomicUsize::new(0));
        let (now, peak) = (active.clone(), most.clone());
        let (addr, _) = server(move |_, _| {
            peak.fetch_max(now.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
            thread::sleep(Duration::from_millis(100));
            now.fetch_sub(1, Ordering::SeqCst);
            ok()
        });
        let client = client(&[("api.github.com", addr)]);
        thread::scope(|scope| {
            for _ in 0..2 {
                scope.spawn(|| get(&client, "http://api.github.com/", Access::Api).unwrap());
            }
        });
        assert_eq!(most.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn two_per_host() {
        let (active, peak) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let (inside, seen) = (active.clone(), peak.clone());
        let (a, hits) = server(move |_, _| {
            seen.fetch_max(inside.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
            thread::sleep(Duration::from_millis(200));
            inside.fetch_sub(1, Ordering::SeqCst);
            ok()
        });
        let client = client(&[("a.test", a)]);
        thread::scope(|scope| {
            for _ in 0..6 {
                scope.spawn(|| get(&client, "http://a.test/", Access::Api).unwrap());
            }
        });
        assert_eq!(count(&hits), 6);
        assert_eq!(peak.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn conditional_304() {
        let (a, hits) = server(|_, _| response("304 Not Modified", "", ""));
        let client = client(&[("a.test", a)]);
        let url = "http://a.test/";
        let conditional = Request {
            etag: Some("\"v1\""),
            modified: Some("yesterday"),
            ..request(url, Access::Api)
        };
        assert_eq!(client.send(&conditional, text).unwrap().value, None);
        let sent = hits.lock().unwrap()[0].to_ascii_lowercase();
        assert!(sent.contains("\r\nif-none-match: \"v1\"\r\n"), "{sent}");
        assert!(
            sent.contains("\r\nif-modified-since: yesterday\r\n"),
            "{sent}"
        );
        let result = get(&client, url, Access::Api);
        assert_eq!(result.unwrap_err(), Error::Status(304));
        let invalid = Request {
            etag: Some("a\r\nb"),
            ..request(url, Access::Api)
        };
        assert_eq!(client.send(&invalid, text).unwrap_err(), Error::Status(304));
        let sent = hits.lock().unwrap()[2].to_ascii_lowercase();
        assert!(!sent.contains("if-none-match"), "{sent}");
    }

    #[test]
    fn post_sends_json() {
        let (a, hits) = server(|_, _| ok());
        let client = client(&[("a.test", a)]);
        let post = Request {
            json: Some(br#"{"a":1}"#),
            ..request("http://a.test/q", Access::Api)
        };
        client.send(&post, text).unwrap();
        let sent = hits.lock().unwrap()[0].clone();
        assert!(sent.starts_with("POST /q HTTP/1.1\r\n"), "{sent}");
        assert!(
            sent.to_ascii_lowercase()
                .contains("\r\ncontent-type: application/json\r\n")
        );
        assert!(sent.ends_with("\r\n\r\n{\"a\":1}"), "{sent}");
    }

    #[test]
    fn limit_applies_after_gzip() {
        // 1000 times 'a'
        const GZIP: &[u8] = &[
            31, 139, 8, 0, 0, 0, 0, 0, 2, 255, 75, 76, 28, 5, 163, 96, 20, 12, 119, 0, 0, 3, 218,
            56, 154, 232, 3, 0, 0,
        ];
        let (l, addr) = listener();
        thread::spawn(move || {
            for stream in l.incoming() {
                let mut stream = stream.unwrap();
                read_request(&mut stream);
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    GZIP.len()
                );
                let _ = stream.write_all(&[head.as_bytes(), GZIP].concat());
            }
        });
        let client = client(&[("a.test", addr)]);
        for (limit, expected) in [(1000, Ok(Some(1000))), (999, Err(Error::Invalid))] {
            let request = Request {
                limit,
                ..request("http://a.test/", Access::Api)
            };
            let result = client.send(&request, text);
            assert_eq!(
                result.map(|r| r.value.map(|v| v.len())),
                expected,
                "{limit}"
            );
        }
    }

    #[test]
    fn slow_body_ok_for_api_not_for_crawl() {
        let (l, addr) = listener();
        thread::spawn(move || {
            for stream in l.incoming() {
                let mut stream = stream.unwrap();
                thread::spawn(move || {
                    if read_request(&mut stream).starts_with("GET /robots.txt ") {
                        let _ = stream.write_all(no_robots().as_bytes());
                        return;
                    }
                    let _ = stream.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\n",
                    );
                    for _ in 0..5 {
                        thread::sleep(Duration::from_millis(300));
                        let _ = stream.write_all(b"a");
                    }
                });
            }
        });
        let mut client = client(&[("a.test", addr)]);
        client.wait = Duration::from_secs(1);
        let reply = get(&client, "http://a.test/", Access::Api).unwrap();
        assert_eq!(reply.value.as_deref(), Some("aaaaa"));
        let result = get(&client, "http://a.test/", Access::Crawl);
        assert_eq!(result.unwrap_err(), Error::Unavailable);
    }

    #[test]
    fn robots_checked_on_every_hop() {
        let robots = response("200 OK", "", "User-agent: *\nDisallow: /private\n");
        let (b, b_hits) = site(robots, |_| ok());
        let (a, _) = site(no_robots(), |_| redirect("http://b.test/private"));
        let client = client(&[("a.test", a), ("b.test", b)]);
        let result = get(&client, "http://a.test/ok", Access::Crawl);
        assert_eq!(result.unwrap_err(), Error::Disallowed);
        assert_eq!(count(&b_hits), 1);
        assert!(b_hits.lock().unwrap()[0].starts_with("GET /robots.txt "));
    }

    #[test]
    fn robots_fetched_once_per_host() {
        let (a, hits) = site(no_robots(), |_| ok());
        let client = client(&[("a.test", a)]);
        thread::scope(|scope| {
            for _ in 0..3 {
                scope.spawn(|| get(&client, "http://a.test/", Access::Crawl).unwrap());
            }
        });
        assert_eq!(count(&hits), 4);
    }

    #[test]
    fn robots_status_rules() {
        let (private, private_hits) = server(|_, _| ok());
        for (robots, expected) in [
            (no_robots(), Ok(())),
            (response("500 Oops", "", ""), Err(Error::Disallowed)),
            (redirect("http://private.test/"), Err(Error::Blocked)),
            (
                response("429 Too Many Requests", "Retry-After: 7\r\n", ""),
                Err(Error::RateLimited(7)),
            ),
        ] {
            let (a, hits) = site(robots, |_| ok());
            let hosts = [
                ("a.test", vec![vec![a]]),
                ("private.test", vec![vec![private]]),
            ];
            let client = guarded(fake(&hosts).0, &[a], false);
            let result = get(&client, "http://a.test/", Access::Crawl);
            let pages = hits.lock().unwrap();
            let pages = pages.iter().filter(|r| r.starts_with("GET / ")).count();
            assert_eq!(pages, usize::from(expected.is_ok()), "{expected:?}");
            assert_eq!(result.map(drop), expected);
        }
        assert_eq!(count(&private_hits), 0);
    }

    #[test]
    fn robots_budget_is_reported() {
        let (a, hits) = server(|_, _| ok());
        let client = client(&[("a.test", a)]);
        client.left.store(0, Ordering::SeqCst);
        let result = get(&client, "http://a.test/", Access::Crawl);
        assert_eq!(result.unwrap_err(), Error::Budget);
        assert_eq!(count(&hits), 0);
    }

    #[test]
    fn api_never_asks_robots() {
        let (a, hits) = server(|_, _| ok());
        let client = client(&[("a.test", a)]);
        get(&client, "http://a.test/", Access::Api).unwrap();
        assert_eq!(count(&hits), 1);
        assert!(hits.lock().unwrap()[0].starts_with("GET / "));
    }

    #[test]
    fn crawl_delay_of_half_a_scan_disallows() {
        let robots = response("200 OK", "", "User-agent: *\nCrawl-delay: 30\n");
        let (a, hits) = site(robots, |_| ok());
        let client = client(&[("a.test", a)]);
        let result = get(&client, "http://a.test/", Access::Crawl);
        assert_eq!(result.unwrap_err(), Error::Disallowed);
        assert_eq!(count(&hits), 1);
    }

    #[test]
    fn crawl_delay_spaces_requests() {
        let robots = response("200 OK", "", "User-agent: *\nCrawl-delay: 0.3\n");
        let (a, _) = site(robots, |_| ok());
        let client = client(&[("a.test", a)]);
        // the first page waits out the delay after robots.txt
        let start = Instant::now();
        get(&client, "http://a.test/", Access::Crawl).unwrap();
        assert!(start.elapsed() >= Duration::from_millis(300));
        // measured from before the previous request: its permit is taken after this
        let start = Instant::now();
        get(&client, "http://a.test/", Access::Crawl).unwrap();
        get(&client, "http://a.test/", Access::Crawl).unwrap();
        assert!(start.elapsed() >= Duration::from_millis(300));
    }
}
