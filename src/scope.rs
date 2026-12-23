//! Scope guard. Every doubt is a refusal: unknown keys, odd syntax, bad hosts.

use std::net::{IpAddr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const DEFAULT_RATE: u64 = 5;
pub const MAX_RATE: u64 = 50;
const KEYS: [&str; 8] = [
    "type",
    "program",
    "authorized",
    "allow",
    "deny",
    "rate_limit",
    "hours",
    "notes",
];

pub type Result<T> = std::result::Result<T, String>;

fn is_space(c: char) -> bool {
    c.is_whitespace() || ('\x1c'..='\x1f').contains(&c)
}

fn trim(text: &str) -> &str {
    text.trim_matches(is_space)
}

/// Return a canonical hostname or IP address, or an error.
pub fn normalize_host(host: &str) -> Result<String> {
    let lower = trim(host).to_lowercase();
    let host = lower.strip_suffix('.').unwrap_or(&lower);
    if let Ok(address) = host.parse::<IpAddr>() {
        return Ok(address.to_string());
    }
    let label_ok = |label: &str| {
        let bytes = label.as_bytes();
        let edge = |b: &u8| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_';
        (1..=63).contains(&bytes.len())
            && edge(&bytes[0])
            && edge(&bytes[bytes.len() - 1])
            && bytes.iter().all(|b| edge(b) || *b == b'-')
    };
    let last = host.rsplit('.').next().unwrap_or("");
    // A numeric or hex last label is an alternative IPv4 spelling (127.1, 0x7f000001).
    let numeric = !last.is_empty() && last.bytes().all(|b| b.is_ascii_digit());
    let hex = last
        .strip_prefix("0x")
        .is_some_and(|rest| rest.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
    if host.len() > 253 || !host.split('.').all(label_ok) || numeric || hex {
        return Err(format!("not a valid hostname or IP address: {host:?}"));
    }
    Ok(host.to_string())
}

#[derive(Debug, PartialEq)]
pub struct Target {
    pub host: String,
    pub port: Option<u16>,
    pub scheme: String,
}

/// Split "host", "host:port" or an http(s) URL.
pub fn parse_target(value: &str) -> Result<Target> {
    let value = trim(value);
    if value.chars().any(|c| c <= ' ' || c > '~' || c == '\\') {
        return Err(format!("illegal characters in target: {value:?}"));
    }
    let bad = |why: &str| format!("{why}: {value:?}");
    let has_scheme = value.contains("://");
    let (scheme, rest) = if has_scheme {
        let (scheme, rest) = value.split_once(':').unwrap_or(("", ""));
        let scheme = scheme.to_ascii_lowercase();
        if scheme != "http" && scheme != "https" {
            return Err(bad("only http and https are supported"));
        }
        let rest = rest
            .strip_prefix("//")
            .ok_or_else(|| bad("cannot parse target"))?;
        (scheme, rest)
    } else {
        (String::new(), value)
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (netloc, tail) = rest.split_at(end);
    if netloc.contains('@') {
        return Err(bad("credentials in a target are not allowed"));
    }
    if !has_scheme {
        let (before_fragment, fragment) = tail.split_once('#').unwrap_or((tail, ""));
        let (path, query) = before_fragment
            .split_once('?')
            .unwrap_or((before_fragment, ""));
        if !path.is_empty() || !query.is_empty() || !fragment.is_empty() {
            return Err(bad("give a path only as part of a full URL"));
        }
    }
    let (host, port) = if netloc.contains(['[', ']']) {
        let (host, after) = netloc
            .strip_prefix('[')
            .and_then(|inner| inner.split_once(']'))
            .filter(|(host, _)| host.parse::<Ipv6Addr>().is_ok())
            .ok_or_else(|| bad("cannot parse target"))?;
        let port = match after.strip_prefix(':') {
            Some(port) => port,
            None if after.is_empty() => "",
            None => return Err(bad("cannot parse target")),
        };
        (host, port)
    } else {
        netloc.split_once(':').unwrap_or((netloc, ""))
    };
    let port = if port.is_empty() {
        None
    } else if port.bytes().all(|b| b.is_ascii_digit()) {
        Some(port.parse::<u16>().map_err(|_| bad("port out of range"))?)
    } else {
        return Err(bad("cannot parse the port"));
    };
    Ok(Target {
        host: normalize_host(host)?,
        port: port.filter(|p| *p != 0),
        scheme,
    })
}

#[derive(Debug)]
enum Rule {
    /// A suffix such as ".example.com".
    Wildcard(String),
    Host(String),
    Network(IpAddr, u32),
}

fn bits(address: IpAddr) -> (u128, u32) {
    match address {
        IpAddr::V4(a) => (u32::from(a) as u128, 32),
        IpAddr::V6(a) => (u128::from(a), 128),
    }
}

fn masked(value: u128, width: u32, prefix: u32) -> u128 {
    let host_bits = width - prefix;
    if host_bits >= 128 {
        0
    } else {
        value >> host_bits << host_bits
    }
}

impl Rule {
    fn parse(text: &str) -> Result<Rule> {
        let text = trim(text).to_lowercase();
        if text.contains('/') {
            let unsupported = || {
                format!(
                    "unsupported scope entry {text:?}: URL paths cannot be enforced, \
                     list hosts, IPs or CIDR ranges only"
                )
            };
            let (address, prefix) = text.split_once('/').ok_or_else(unsupported)?;
            let address: IpAddr = address.parse().map_err(|_| unsupported())?;
            let (value, width) = bits(address);
            if prefix.is_empty() || !prefix.bytes().all(|b| b.is_ascii_digit()) {
                return Err(unsupported());
            }
            let prefix: u32 = prefix.parse().map_err(|_| unsupported())?;
            if prefix > width || masked(value, width, prefix) != value {
                return Err(unsupported());
            }
            return Ok(Rule::Network(address, prefix));
        }
        if let Some(domain) = text.strip_prefix("*.") {
            return Ok(Rule::Wildcard(format!(".{}", normalize_host(domain)?)));
        }
        Ok(Rule::Host(normalize_host(&text)?))
    }

    fn matches(&self, host: &str, include_apex: bool) -> bool {
        match self {
            Rule::Network(network, prefix) => host.parse::<IpAddr>().is_ok_and(|address| {
                let (value, width) = bits(address);
                let (base, base_width) = bits(*network);
                width == base_width && masked(value, width, *prefix) == base
            }),
            Rule::Wildcard(suffix) => {
                host.ends_with(suffix.as_str()) || (include_apex && host == &suffix[1..])
            }
            Rule::Host(name) => host == name,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Kind {
    Bounty,
    Ctf,
}

impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Kind::Bounty => "bounty",
            Kind::Ctf => "ctf",
        }
    }
}

#[derive(Debug)]
pub struct Scope {
    pub authorized: bool,
    allow: Vec<Rule>,
    deny: Vec<Rule>,
    pub rate: u64,
    /// (start, end) in minutes after midnight UTC.
    window: Option<(u64, u64)>,
    pub notes: String,
    pub kind: Kind,
}

fn split_lines(text: &str) -> impl Iterator<Item = &str> {
    text.split([
        '\n', '\r', '\x0b', '\x0c', '\x1c', '\x1d', '\x1e', '\u{85}', '\u{2028}', '\u{2029}',
    ])
}

fn strip_comment(line: &str) -> &str {
    let mut previous = None;
    for (index, c) in line.char_indices() {
        if c == '#' && previous.is_none_or(is_space) {
            return &line[..index];
        }
        previous = Some(c);
    }
    line
}

impl Scope {
    pub fn parse(text: &str) -> Result<Scope> {
        let (mut allow, mut deny) = (Vec::new(), Vec::new());
        let mut values = std::collections::HashMap::<String, String>::new();
        for (number, line) in split_lines(text).enumerate() {
            let line = trim(strip_comment(line));
            if line.is_empty() {
                continue;
            }
            let number = number + 1;
            let parts = line
                .split_once(':')
                .map(|(k, v)| (trim(k).to_lowercase(), trim(v)));
            let Some((key, value)) = parts.filter(|(k, _)| KEYS.contains(&k.as_str())) else {
                return Err(format!("scope.txt line {number} not understood: {line:?}"));
            };
            match key.as_str() {
                "allow" => allow.push(Rule::parse(value)?),
                "deny" => deny.push(Rule::parse(value)?),
                "notes" => {
                    let notes = values.entry(key).or_default();
                    *notes = trim(&format!("{notes} {value}")).to_string();
                }
                _ => {
                    if values.insert(key.clone(), value.to_string()).is_some() {
                        return Err(format!("scope.txt line {number}: duplicate {key:?}"));
                    }
                }
            }
        }
        let get = |key: &str| values.get(key).map(String::as_str);
        let rate = parse_rate(get("rate_limit"))?;
        let window = parse_hours(get("hours").unwrap_or("any"))?;
        let kind = match get("type").unwrap_or("bounty").to_lowercase().as_str() {
            "bounty" => Kind::Bounty,
            "ctf" => Kind::Ctf,
            other => return Err(format!("type must be bounty or ctf: {other:?}")),
        };
        Ok(Scope {
            authorized: get("authorized").is_some_and(|v| v.to_lowercase() == "yes"),
            allow,
            deny,
            rate,
            window,
            notes: get("notes").unwrap_or("").to_string(),
            kind,
        })
    }

    /// (allowed, reason) for a normalized host.
    pub fn check_host(&self, host: &str) -> (bool, String) {
        // A wildcard deny also covers its apex: over-denying is the safe side.
        if self.deny.iter().any(|r| r.matches(host, true)) {
            (false, format!("{host} matches a deny line"))
        } else if self.allow.iter().any(|r| r.matches(host, false)) {
            (true, format!("{host} matches an allow line"))
        } else {
            (false, format!("{host} matches no allow line"))
        }
    }

    /// Passive enumeration needs a wildcard covering subdomains of the domain.
    pub fn check_enumeration(&self, domain: &str) -> (bool, String) {
        let suffix = format!(".{domain}");
        if self.deny.iter().any(|r| r.matches(domain, true)) {
            (false, format!("{domain} matches a deny line"))
        } else if self
            .allow
            .iter()
            .any(|r| matches!(r, Rule::Wildcard(w) if suffix.ends_with(w.as_str())))
        {
            (true, format!("a wildcard allow line covers *.{domain}"))
        } else {
            (false, format!("no wildcard allow line covers *.{domain}"))
        }
    }

    /// Seconds left in the testing window at `now` (seconds after midnight UTC):
    /// None if unrestricted, Some(0) if closed.
    pub fn seconds_left_at(&self, now: u64) -> Option<u64> {
        let (start, end) = self.window?;
        let (start, end, day) = (start * 60, end * 60, 86_400);
        if (now + day - start) % day >= (end + day - start) % day {
            Some(0)
        } else {
            Some((end + day - now) % day)
        }
    }

    pub fn seconds_left(&self) -> Option<u64> {
        let since = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        self.seconds_left_at(since.as_secs() % 86_400)
    }
}

fn parse_rate(value: Option<&str>) -> Result<u64> {
    let Some(value) = value else {
        return Ok(DEFAULT_RATE);
    };
    let bad = || format!("rate_limit not understood: {value:?} (use e.g. '5 req/s')");
    let lower = value.to_lowercase();
    let digits = lower.len() - lower.trim_start_matches(|c: char| c.is_ascii_digit()).len();
    let (number, rest) = lower.split_at(digits);
    let (word, unit) = rest.split_once('/').ok_or_else(bad)?;
    let (word, unit) = (trim(word), unit.trim_start_matches(is_space));
    if number.is_empty()
        || !matches!(word, "" | "req" | "requests")
        || !matches!(unit, "s" | "sec" | "second" | "m" | "min" | "minute")
    {
        return Err(bad());
    }
    let mut number = number.parse::<u64>().unwrap_or(u64::MAX);
    if unit.starts_with('m') {
        number /= 60;
    }
    if number < 1 {
        return Err(format!(
            "rate_limit {value:?} is below 1 req/s, which is unsupported"
        ));
    }
    Ok(number.min(MAX_RATE))
}

fn parse_hours(value: &str) -> Result<Option<(u64, u64)>> {
    if trim(value).to_lowercase() == "any" {
        return Ok(None);
    }
    let bad = || format!("hours not understood: {value:?} (use 'any' or '02:00-06:00 UTC')");
    let lower = trim(value).to_lowercase();
    let times = lower.strip_suffix("utc").ok_or_else(bad)?;
    let (start, end) = times.split_once('-').ok_or_else(bad)?;
    let minutes = |text: &str| -> Option<u64> {
        let b = text.as_bytes();
        if b.len() != 5 || b[2] != b':' || ![0, 1, 3, 4].iter().all(|&i| b[i].is_ascii_digit()) {
            return None;
        }
        let two = |i: usize| u64::from(b[i] - b'0') * 10 + u64::from(b[i + 1] - b'0');
        (two(0) < 24 && two(3) < 60).then(|| two(0) * 60 + two(3))
    };
    let start = minutes(start.trim_end_matches(is_space)).ok_or_else(bad)?;
    let end = minutes(trim(end)).ok_or_else(bad)?;
    if start == end {
        return Err(bad());
    }
    Ok(Some((start, end)))
}

pub fn engagement_dir(root: &Path, target: &str) -> Result<PathBuf> {
    let valid = target.starts_with(|c: char| c.is_ascii_alphanumeric())
        && target
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c));
    if !valid {
        return Err(format!("invalid engagement name: {target:?}"));
    }
    Ok(root.join(target))
}

pub fn load(root: &Path, target: &str) -> Result<Scope> {
    let path = engagement_dir(root, target)?.join("scope.txt");
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read engagements/{target}/scope.txt: {e}"))?;
    Scope::parse(&text)
}
