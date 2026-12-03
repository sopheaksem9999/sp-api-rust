//! SSRF guard for outgoing requests to client-chosen URLs (PHP `UrlSecurityValidator`).
//!
//! Stricter than PHP:
//!
//! - the URL is parsed with the WHATWG parser (the `url` crate, the same one the HTTP client
//!   uses), so decimal / octal / hex / short IPv4 forms (`2130706433`, `0177.0.0.1`,
//!   `0x7f.1`, `127.1`) are normalised to the address the client would really connect to
//!   before the range check;
//! - user info (`http://good@127.0.0.1`) is refused outright;
//! - IPv4-mapped / compatible / NAT64 / 6to4 IPv6 forms are judged by the IPv4 address they
//!   embed, and only global unicast IPv6 (`2000::/3`, minus documentation and protocol
//!   assignment blocks) is public;
//! - single-label and local-only names (`localhost`, `*.localhost`, `*.local`, `*.internal`,
//!   `*.lan`, ...) are refused;
//! - [`UrlSecurityValidator::validate`] resolves the host ONCE, checks EVERY returned
//!   address and hands back the validated addresses ([`ValidatedTarget`]); the sender must
//!   connect to those (pinned), never re-resolve (DNS rebinding).
//!
//! Ports are not restricted by default (PHP does not either); [`UrlSecurityValidator::with_allowed_ports`]
//! restricts them (`80,443`) for deployments that want it.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use url::{Host, Url};

use crate::auth::BoxFuture;

const MAX_URL_LEN: usize = 2048;
const RESOLVE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Why a URL was refused. The text never echoes the URL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum UrlRejection {
    #[error("the URL is malformed")]
    Malformed,
    #[error("only http and https URLs are allowed")]
    Scheme,
    #[error("URLs with user info are not allowed")]
    UserInfo,
    #[error("the host name is not publicly routable")]
    BlockedHost,
    #[error("the address is private, reserved or loopback")]
    PrivateAddress,
    #[error("the host could not be resolved")]
    Unresolvable,
    #[error("the port is not allowed")]
    Port,
}

/// A URL that passed validation together with the addresses it may be connected to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedTarget {
    pub url: Url,
    pub host: String,
    pub port: u16,
    /// Every resolved address, all validated. Connect to these only.
    pub addrs: Vec<SocketAddr>,
}

/// Resolves a host name (injectable so tests never touch DNS).
pub trait HostResolver: Send + Sync {
    fn resolve<'a>(&'a self, host: &'a str, port: u16) -> BoxFuture<'a, Result<Vec<IpAddr>, ()>>;
}

/// The system resolver (`getaddrinfo` through tokio), bounded by a timeout.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemResolver;

impl HostResolver for SystemResolver {
    fn resolve<'a>(&'a self, host: &'a str, port: u16) -> BoxFuture<'a, Result<Vec<IpAddr>, ()>> {
        Box::pin(async move {
            let lookup = tokio::net::lookup_host((host, port));
            let addrs = tokio::time::timeout(RESOLVE_TIMEOUT, lookup)
                .await
                .map_err(|_| ())?
                .map_err(|_| ())?;
            Ok(addrs.map(|addr| addr.ip()).collect())
        })
    }
}

/// A fixed host => addresses table (tests, DNS-rebinding simulations). Entries can be
/// replaced between calls to model a rebinding attacker.
#[derive(Debug, Clone, Default)]
pub struct StaticResolver {
    table: Arc<std::sync::Mutex<std::collections::BTreeMap<String, Vec<IpAddr>>>>,
    lookups: Arc<std::sync::atomic::AtomicUsize>,
}

impl StaticResolver {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set(&self, host: &str, addrs: &[&str]) -> &Self {
        let parsed = addrs.iter().filter_map(|a| a.parse().ok()).collect();
        self.table
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(host.to_ascii_lowercase(), parsed);
        self
    }

    /// How many lookups were made.
    pub fn lookups(&self) -> usize {
        self.lookups.load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl HostResolver for StaticResolver {
    fn resolve<'a>(&'a self, host: &'a str, _port: u16) -> BoxFuture<'a, Result<Vec<IpAddr>, ()>> {
        Box::pin(async move {
            self.lookups
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.table
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&host.to_ascii_lowercase())
                .cloned()
                .ok_or(())
        })
    }
}

/// The SSRF guard. `allow_private` is PHP `webhooks.allow_private_ips` (development only):
/// it skips the name and range checks but never the scheme / user info checks.
#[derive(Clone)]
pub struct UrlSecurityValidator {
    allow_private: bool,
    resolver: Arc<dyn HostResolver>,
    /// Empty: every port (PHP). Otherwise only these.
    allowed_ports: Arc<[u16]>,
}

impl std::fmt::Debug for UrlSecurityValidator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UrlSecurityValidator")
            .field("allow_private", &self.allow_private)
            .finish_non_exhaustive()
    }
}

impl Default for UrlSecurityValidator {
    fn default() -> Self {
        Self::new(false)
    }
}

/// Result of the static (no DNS) check.
enum StaticTarget {
    Ip(Url, IpAddr, u16),
    Name(Url, String, u16),
}

const BLOCKED_SUFFIXES: [&str; 8] = [
    ".localhost",
    ".local",
    ".internal",
    ".localdomain",
    ".lan",
    ".home.arpa",
    ".intranet",
    ".corp",
];

impl UrlSecurityValidator {
    pub fn new(allow_private: bool) -> Self {
        Self {
            allow_private,
            resolver: Arc::new(SystemResolver),
            allowed_ports: Arc::from([]),
        }
    }

    /// Restricts destination ports to `ports` (an empty list allows every port, as PHP does).
    #[must_use]
    pub fn with_allowed_ports(mut self, ports: &[u16]) -> Self {
        self.allowed_ports = Arc::from(ports);
        self
    }

    #[must_use]
    pub fn with_resolver(mut self, resolver: Arc<dyn HostResolver>) -> Self {
        self.resolver = resolver;
        self
    }

    /// PHP `isPublicHttpUrl` without DNS: scheme, user info, host name and literal-IP
    /// checks. Used when an endpoint is created or updated; delivery uses
    /// [`Self::validate`].
    pub fn check_static(&self, url: &str) -> Result<(), UrlRejection> {
        self.static_target(url).map(|_| ())
    }

    /// Convenience: [`Self::check_static`] as a bool for the default (strict) policy.
    pub fn is_public_http_url(url: &str) -> bool {
        Self::new(false).check_static(url).is_ok()
    }

    fn static_target(&self, raw: &str) -> Result<StaticTarget, UrlRejection> {
        if raw.len() > MAX_URL_LEN || raw.trim() != raw || raw.is_empty() {
            return Err(UrlRejection::Malformed);
        }
        let url = Url::parse(raw).map_err(|_| UrlRejection::Malformed)?;
        if !matches!(url.scheme(), "http" | "https") {
            return Err(UrlRejection::Scheme);
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(UrlRejection::UserInfo);
        }
        let port = url.port_or_known_default().ok_or(UrlRejection::Malformed)?;
        // Port 0 is never a destination (it is also the fail-closed marker of a bad list).
        if port == 0 || (!self.allowed_ports.is_empty() && !self.allowed_ports.contains(&port)) {
            return Err(UrlRejection::Port);
        }
        match url.host().ok_or(UrlRejection::Malformed)? {
            Host::Ipv4(ip) => {
                self.check_ip(IpAddr::V4(ip))?;
                Ok(StaticTarget::Ip(url, IpAddr::V4(ip), port))
            }
            Host::Ipv6(ip) => {
                self.check_ip(IpAddr::V6(ip))?;
                Ok(StaticTarget::Ip(url, IpAddr::V6(ip), port))
            }
            Host::Domain(domain) => {
                // A trailing dot names the same host but is a different string to every
                // resolver override: refuse it so the URL host always equals the pinned name.
                if domain.is_empty() || domain.ends_with('.') {
                    return Err(UrlRejection::Malformed);
                }
                let name = domain.to_ascii_lowercase();
                if !self.allow_private
                    && (name == "localhost"
                        || !name.contains('.')
                        || BLOCKED_SUFFIXES.iter().any(|s| name.ends_with(s)))
                {
                    return Err(UrlRejection::BlockedHost);
                }
                Ok(StaticTarget::Name(url, name, port))
            }
        }
    }

    fn check_ip(&self, ip: IpAddr) -> Result<(), UrlRejection> {
        if self.allow_private || Self::is_public_ip(ip) {
            Ok(())
        } else {
            Err(UrlRejection::PrivateAddress)
        }
    }

    /// Validates `url` for sending: the static checks, then (for a name) one resolution
    /// whose EVERY address must be public. The returned addresses are the only ones the
    /// sender may connect to.
    pub async fn validate(&self, url: &str) -> Result<ValidatedTarget, UrlRejection> {
        match self.static_target(url)? {
            StaticTarget::Ip(url, ip, port) => Ok(ValidatedTarget {
                host: ip.to_string(),
                port,
                addrs: vec![SocketAddr::new(ip, port)],
                url,
            }),
            StaticTarget::Name(url, name, port) => {
                let ips = self
                    .resolver
                    .resolve(&name, port)
                    .await
                    .map_err(|()| UrlRejection::Unresolvable)?;
                if ips.is_empty() {
                    return Err(UrlRejection::Unresolvable);
                }
                for ip in &ips {
                    self.check_ip(*ip)?;
                }
                Ok(ValidatedTarget {
                    host: name,
                    port,
                    addrs: ips
                        .into_iter()
                        .map(|ip| SocketAddr::new(ip, port))
                        .collect(),
                    url,
                })
            }
        }
    }

    /// Whether `ip` is publicly routable (PHP `isPublicIp`, stricter).
    pub fn is_public_ip(ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => ipv4_public(v4),
            IpAddr::V6(v6) => ipv6_public(v6),
        }
    }

    /// Parses `ip` text and applies [`Self::is_public_ip`] (unparsable is not public).
    pub fn is_public_ip_str(ip: &str) -> bool {
        ip.parse().is_ok_and(Self::is_public_ip)
    }
}

fn ipv4_public(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(a == 0
        || a == 10
        || a == 127
        || (a == 100 && (b & 0xC0) == 64)
        || (a == 169 && b == 254)
        || (a == 172 && (b & 0xF0) == 16)
        || (a == 192 && b == 0 && c == 0)
        || (a == 192 && b == 0 && c == 2)
        // AS112 (RFC 7535 / RFC 7534): 192.31.196.0/24, 192.52.193.0/24, 192.175.48.0/24.
        || (a == 192 && b == 31 && c == 196)
        || (a == 192 && b == 52 && c == 193)
        || (a == 192 && b == 175 && c == 48)
        || (a == 192 && b == 88 && c == 99)
        || (a == 192 && b == 168)
        || (a == 198 && (b & 0xFE) == 18)
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
        || a >= 224)
}

fn embedded_v4(hi: u16, lo: u16) -> Ipv4Addr {
    let [a, b] = hi.to_be_bytes();
    let [c, d] = lo.to_be_bytes();
    Ipv4Addr::new(a, b, c, d)
}

fn ipv6_public(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return ipv4_public(v4);
    }
    let s = ip.segments();
    // ::/96 (unspecified, loopback, IPv4-compatible).
    if s[..6].iter().all(|&x| x == 0) {
        return false;
    }
    // 64:ff9b::/96 NAT64 judged by the embedded address; 64:ff9b:1::/48 is local-use.
    if s[0] == 0x64 && s[1] == 0xff9b {
        return s[2..6].iter().all(|&x| x == 0) && ipv4_public(embedded_v4(s[6], s[7]));
    }
    // 6to4 embeds the IPv4 address in bits 16..48.
    if s[0] == 0x2002 {
        return ipv4_public(embedded_v4(s[1], s[2]));
    }
    // Only global unicast 2000::/3 is public; everything else (ULA fc00::/7, link-local
    // fe80::/10, site-local, multicast ff00::/8, ...) is not.
    if (s[0] & 0xE000) != 0x2000 {
        return false;
    }
    // 2620:4f:8000::/48 AS112 direct delegation (RFC 7534).
    if s[0] == 0x2620 && s[1] == 0x004f && s[2] == 0x8000 {
        return false;
    }
    // 2001::/23 protocol assignments (Teredo, ORCHID, ...), 2001:db8::/32 and 3fff::/20
    // documentation.
    if s[0] == 0x2001 && (s[1] < 0x0200 || s[1] == 0x0db8) {
        return false;
    }
    !(s[0] == 0x3fff && (s[1] & 0xF000) == 0)
}
