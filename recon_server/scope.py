"""Scope guard. Every doubt is a refusal: unknown keys, odd syntax, bad hosts."""

import ipaddress
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

DEFAULT_RATE = 5
MAX_RATE = 50

_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
_LABEL = r"[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?"
_HOSTNAME = re.compile(rf"{_LABEL}(\.{_LABEL})*")
_RATE = re.compile(r"(\d+)\s*(?:req(?:uests)?)?\s*/\s*(s|sec|second|m|min|minute)")
_HOURS = re.compile(r"(\d\d):(\d\d)\s*-\s*(\d\d):(\d\d)\s*UTC", re.I)
TYPES = ("bounty", "ctf")
_KEYS = {"type", "program", "authorized", "allow", "deny", "rate_limit", "hours", "notes"}


class ScopeError(Exception):
    pass


def normalize_host(host):
    """Return a canonical hostname or IP address, or raise ScopeError."""
    host = host.strip().lower().removesuffix(".")
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    last = host.rsplit(".", 1)[-1]
    # A numeric or hex last label is an alternative IPv4 spelling (127.1, 0x7f000001).
    if (len(host) > 253 or not _HOSTNAME.fullmatch(host)
            or re.fullmatch(r"\d+|0x[0-9a-f]*", last)):
        raise ScopeError(f"not a valid hostname or IP address: {host!r}")
    return host


def parse_target(value):
    """Split 'host', 'host:port' or an http(s) URL into (host, port, scheme)."""
    value = value.strip()
    if any(c <= " " or c > "~" or c == "\\" for c in value):
        raise ScopeError(f"illegal characters in target: {value!r}")
    has_scheme = "://" in value
    try:
        parts = urlsplit(value if has_scheme else "//" + value)
        port = parts.port
    except ValueError as exc:
        raise ScopeError(f"cannot parse target {value!r}: {exc}") from None
    if has_scheme and parts.scheme not in ("http", "https"):
        raise ScopeError(f"only http and https are supported: {value!r}")
    if "@" in parts.netloc:
        raise ScopeError(f"credentials in a target are not allowed: {value!r}")
    if not has_scheme and (parts.path or parts.query or parts.fragment):
        raise ScopeError(f"give a path only as part of a full URL: {value!r}")
    return normalize_host(parts.hostname or ""), port, parts.scheme


@dataclass(frozen=True)
class Rule:
    wildcard: str = ""  # suffix such as ".example.com"
    host: str = ""
    network: object = None

    @classmethod
    def parse(cls, text):
        text = text.strip().lower()
        if "/" in text:
            try:
                return cls(network=ipaddress.ip_network(text))
            except ValueError:
                raise ScopeError(
                    f"unsupported scope entry {text!r}: URL paths cannot be "
                    "enforced, list hosts, IPs or CIDR ranges only") from None
        if text.startswith("*."):
            return cls(wildcard="." + normalize_host(text[2:]))
        return cls(host=normalize_host(text))

    def matches(self, host, include_apex=False):
        if self.network is not None:
            try:
                return ipaddress.ip_address(host) in self.network
            except ValueError:
                return False
        if self.wildcard:
            return host.endswith(self.wildcard) or (
                include_apex and host == self.wildcard[1:])
        return host == self.host


@dataclass(frozen=True)
class Scope:
    authorized: bool
    allow: tuple
    deny: tuple
    rate: int
    window: tuple | None  # (start, end) in minutes after midnight UTC
    notes: str
    kind: str = "bounty"

    @classmethod
    def parse(cls, text):
        values = {}
        allow, deny = [], []
        for number, line in enumerate(text.splitlines(), 1):
            line = re.sub(r"(^|\s)#.*", "", line).strip()
            if not line:
                continue
            key, sep, value = line.partition(":")
            key, value = key.strip().lower(), value.strip()
            if not sep or key not in _KEYS:
                raise ScopeError(f"scope.txt line {number} not understood: {line!r}")
            if key == "allow":
                allow.append(Rule.parse(value))
            elif key == "deny":
                deny.append(Rule.parse(value))
            elif key == "notes":
                values[key] = f"{values.get(key, '')} {value}".strip()
            elif key in values:
                raise ScopeError(f"scope.txt line {number}: duplicate {key!r}")
            else:
                values[key] = value
        kind = values.get("type", "bounty").lower()
        if kind not in TYPES:
            raise ScopeError(f"type must be one of {TYPES}: {kind!r}")
        return cls(
            kind=kind,
            authorized=values.get("authorized", "").lower() == "yes",
            allow=tuple(allow),
            deny=tuple(deny),
            rate=_parse_rate(values.get("rate_limit")),
            window=_parse_hours(values.get("hours", "any")),
            notes=values.get("notes", ""),
        )

    def check_host(self, host):
        """Return (allowed, reason) for a normalized host."""
        # A wildcard deny also covers its apex: over-denying is the safe side.
        if any(rule.matches(host, include_apex=True) for rule in self.deny):
            return False, f"{host} matches a deny line"
        if any(rule.matches(host) for rule in self.allow):
            return True, f"{host} matches an allow line"
        return False, f"{host} matches no allow line"

    def check_enumeration(self, domain):
        """Passive enumeration needs a wildcard covering subdomains of domain."""
        suffix = "." + domain
        if any(r.matches(domain, include_apex=True) for r in self.deny):
            return False, f"{domain} matches a deny line"
        if any(r.wildcard and suffix.endswith(r.wildcard) for r in self.allow):
            return True, f"a wildcard allow line covers *.{domain}"
        return False, f"no wildcard allow line covers *.{domain}"

    def seconds_left(self, now=None):
        """Seconds left in the testing window: None if unrestricted, 0 if closed."""
        if self.window is None:
            return None
        now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
        current = now.hour * 3600 + now.minute * 60 + now.second
        start, end = (m * 60 for m in self.window)
        day = 86400
        if (current - start) % day >= (end - start) % day:
            return 0
        return (end - current) % day


def _parse_rate(value):
    if value is None:
        return DEFAULT_RATE
    match = _RATE.fullmatch(value.lower())
    if not match:
        raise ScopeError(f"rate_limit not understood: {value!r} (use e.g. '5 req/s')")
    number = int(match[1])
    if match[2].startswith("m"):
        number //= 60
    if number < 1:
        raise ScopeError(f"rate_limit {value!r} is below 1 req/s, which is unsupported")
    return min(number, MAX_RATE)


def _parse_hours(value):
    if value.strip().lower() == "any":
        return None
    match = _HOURS.fullmatch(value.strip())
    if match:
        h1, m1, h2, m2 = map(int, match.groups())
        if h1 < 24 and h2 < 24 and m1 < 60 and m2 < 60 and (h1, m1) != (h2, m2):
            return h1 * 60 + m1, h2 * 60 + m2
    raise ScopeError(f"hours not understood: {value!r} (use 'any' or '02:00-06:00 UTC')")


def engagement_dir(root, target):
    if not _NAME.fullmatch(target):
        raise ScopeError(f"invalid engagement name: {target!r}")
    return Path(root) / target


def load(root, target):
    path = engagement_dir(root, target) / "scope.txt"
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ScopeError(f"cannot read engagements/{target}/scope.txt: {exc}") from None
    return Scope.parse(text)
