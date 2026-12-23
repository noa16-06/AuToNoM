// Package scope is the scope guard. Every doubt is a refusal: unknown keys,
// odd syntax, bad hosts.
package scope

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	DefaultRate = 5
	MaxRate     = 50
)

// Kind is the workspace type.
type Kind string

const (
	Bounty Kind = "bounty"
	CTF    Kind = "ctf"
)

var keys = map[string]bool{
	"type": true, "program": true, "authorized": true, "allow": true,
	"deny": true, "rate_limit": true, "hours": true, "notes": true,
}

func isSpace(r rune) bool { return unicode.IsSpace(r) || (r >= 0x1c && r <= 0x1f) }

func trim(s string) string { return strings.TrimFunc(s, isSpace) }

// asciiLower leaves non-ASCII alone. strings.ToLower would turn some non-ASCII
// letters into ASCII ones, and so turn a bad host or key into a good one.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

func isDigits(s string) bool {
	return s != "" && strings.Trim(s, "0123456789") == ""
}

func parseIP(s string) (netip.Addr, bool) {
	address, err := netip.ParseAddr(s)
	// A zone ("%eth0") is free text, so it is not accepted.
	return address, err == nil && address.Zone() == ""
}

func labelOK(label string) bool {
	edge := func(c byte) bool { return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' }
	if len(label) < 1 || len(label) > 63 || !edge(label[0]) || !edge(label[len(label)-1]) {
		return false
	}
	for i := 0; i < len(label); i++ {
		if !edge(label[i]) && label[i] != '-' {
			return false
		}
	}
	return true
}

// NormalizeHost returns a canonical hostname or IP address, or an error.
func NormalizeHost(input string) (string, error) {
	host := strings.TrimSuffix(asciiLower(trim(input)), ".")
	if address, ok := parseIP(host); ok {
		return address.String(), nil
	}
	bad := fmt.Errorf("not a valid hostname or IP address: %q", host)
	if len(host) > 253 {
		return "", bad
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if !labelOK(label) {
			return "", bad
		}
	}
	// A numeric or hex last label is an alternative IPv4 spelling (127.1, 0x7f000001).
	last := labels[len(labels)-1]
	hex, isHex := strings.CutPrefix(last, "0x")
	if isDigits(last) || isHex && strings.Trim(hex, "0123456789abcdef") == "" {
		return "", bad
	}
	return host, nil
}

// Target is a parsed "host", "host:port" or http(s) URL. Port 0 means none.
type Target struct {
	Host   string
	Port   uint16
	Scheme string
}

// ParseTarget splits a target and validates its host.
func ParseTarget(input string) (Target, error) {
	value := trim(input)
	for _, r := range value {
		if r <= ' ' || r > '~' || r == '\\' {
			return Target{}, fmt.Errorf("illegal characters in target: %q", value)
		}
	}
	bad := func(why string) (Target, error) { return Target{}, fmt.Errorf("%s: %q", why, value) }
	scheme, rest, hasScheme := "", value, strings.Contains(value, "://")
	if hasScheme {
		before, after, _ := strings.Cut(value, ":")
		scheme = asciiLower(before)
		if scheme != "http" && scheme != "https" {
			return bad("only http and https are supported")
		}
		var ok bool
		if rest, ok = strings.CutPrefix(after, "//"); !ok {
			return bad("cannot parse target")
		}
	}
	netloc, tail := rest, ""
	if end := strings.IndexAny(rest, "/?#"); end >= 0 {
		netloc, tail = rest[:end], rest[end:]
	}
	if strings.Contains(netloc, "@") {
		return bad("credentials in a target are not allowed")
	}
	if !hasScheme {
		before, fragment, _ := strings.Cut(tail, "#")
		path, query, _ := strings.Cut(before, "?")
		if path != "" || query != "" || fragment != "" {
			return bad("give a path only as part of a full URL")
		}
	}
	var host, port string
	if strings.ContainsAny(netloc, "[]") {
		inner, opened := strings.CutPrefix(netloc, "[")
		address, after, closed := strings.Cut(inner, "]")
		ip, ok := parseIP(address)
		if !opened || !closed || !ok || !ip.Is6() {
			return bad("cannot parse target")
		}
		if after != "" {
			var colon bool
			if port, colon = strings.CutPrefix(after, ":"); !colon {
				return bad("cannot parse target")
			}
		}
		host = address
	} else {
		host, port, _ = strings.Cut(netloc, ":")
	}
	var number uint64
	if port != "" {
		if !isDigits(port) {
			return bad("cannot parse the port")
		}
		var err error
		if number, err = strconv.ParseUint(port, 10, 16); err != nil {
			return bad("port out of range")
		}
	}
	host, err := NormalizeHost(host)
	if err != nil {
		return Target{}, err
	}
	return Target{Host: host, Port: uint16(number), Scheme: scheme}, nil
}

// rule is one allow or deny line: a wildcard suffix, a network or a host.
type rule struct {
	suffix  string // such as ".example.com"
	host    string
	network netip.Prefix
}

func parseRule(input string) (rule, error) {
	text := asciiLower(trim(input))
	if strings.Contains(text, "/") {
		unsupported := fmt.Errorf("unsupported scope entry %q: URL paths cannot be enforced, "+
			"list hosts, IPs or CIDR ranges only", text)
		address, length, _ := strings.Cut(text, "/")
		ip, ok := parseIP(address)
		if !ok || !isDigits(length) {
			return rule{}, unsupported
		}
		n, err := strconv.ParseUint(length, 10, 32)
		if err != nil || int(n) > ip.BitLen() {
			return rule{}, unsupported
		}
		network := netip.PrefixFrom(ip, int(n))
		if network.Masked() != network {
			return rule{}, unsupported
		}
		return rule{network: network}, nil
	}
	if domain, ok := strings.CutPrefix(text, "*."); ok {
		host, err := NormalizeHost(domain)
		return rule{suffix: "." + host}, err
	}
	host, err := NormalizeHost(text)
	return rule{host: host}, err
}

func (r rule) matches(host string, includeApex bool) bool {
	switch {
	case r.suffix != "":
		return strings.HasSuffix(host, r.suffix) || includeApex && host == r.suffix[1:]
	case r.network.IsValid():
		address, ok := parseIP(host)
		return ok && r.network.Contains(address)
	default:
		return host == r.host
	}
}

// Scope is a parsed scope.txt.
type Scope struct {
	Authorized  bool
	Rate        uint64
	Notes       string
	Kind        Kind
	allow, deny []rule
	// window is the testing window in minutes after midnight UTC.
	window *[2]int
}

// IsLineBreak reports whether r ends a line in scope.txt.
func IsLineBreak(r rune) bool {
	switch r {
	case '\n', '\r', '\v', '\f', 0x1c, 0x1d, 0x1e, 0x85, 0x2028, 0x2029:
		return true
	}
	return false
}

func splitLines(text string) []string {
	var lines []string
	start := 0
	for i, r := range text {
		if IsLineBreak(r) {
			lines = append(lines, text[start:i])
			start = i + utf8.RuneLen(r)
		}
	}
	return append(lines, text[start:])
}

// stripComment cuts at a '#' that starts the line or follows a space.
func stripComment(line string) string {
	previous := ' '
	for i, r := range line {
		if r == '#' && isSpace(previous) {
			return line[:i]
		}
		previous = r
	}
	return line
}

// Parse reads the text of a scope.txt.
func Parse(text string) (*Scope, error) {
	if !utf8.ValidString(text) {
		return nil, errors.New("scope.txt is not valid UTF-8")
	}
	s := &Scope{}
	values := map[string]string{}
	for index, raw := range splitLines(text) {
		line := trim(stripComment(raw))
		if line == "" {
			continue
		}
		number := index + 1
		key, value, found := strings.Cut(line, ":")
		key, value = asciiLower(trim(key)), trim(value)
		if !found || !keys[key] {
			return nil, fmt.Errorf("scope.txt line %d not understood: %q", number, line)
		}
		switch key {
		case "allow", "deny":
			parsed, err := parseRule(value)
			if err != nil {
				return nil, err
			}
			if key == "allow" {
				s.allow = append(s.allow, parsed)
			} else {
				s.deny = append(s.deny, parsed)
			}
		case "notes":
			values[key] = trim(values[key] + " " + value)
		default:
			if _, seen := values[key]; seen {
				return nil, fmt.Errorf("scope.txt line %d: duplicate %q", number, key)
			}
			values[key] = value
		}
	}
	get := func(key, fallback string) string {
		if value, ok := values[key]; ok {
			return value
		}
		return fallback
	}
	var err error
	s.Rate = DefaultRate
	if value, ok := values["rate_limit"]; ok {
		if s.Rate, err = parseRate(value); err != nil {
			return nil, err
		}
	}
	if s.window, err = parseHours(get("hours", "any")); err != nil {
		return nil, err
	}
	switch kind := asciiLower(get("type", "bounty")); Kind(kind) {
	case Bounty, CTF:
		s.Kind = Kind(kind)
	default:
		return nil, fmt.Errorf("type must be bounty or ctf: %q", kind)
	}
	s.Authorized = asciiLower(get("authorized", "")) == "yes"
	s.Notes = get("notes", "")
	return s, nil
}

func matchesAny(rules []rule, host string, includeApex bool) bool {
	for _, r := range rules {
		if r.matches(host, includeApex) {
			return true
		}
	}
	return false
}

// CheckHost says whether a normalized host is allowed, and why.
func (s *Scope) CheckHost(host string) (bool, string) {
	switch {
	// A wildcard deny also covers its apex: over-denying is the safe side.
	case matchesAny(s.deny, host, true):
		return false, host + " matches a deny line"
	case matchesAny(s.allow, host, false):
		return true, host + " matches an allow line"
	default:
		return false, host + " matches no allow line"
	}
}

// CheckEnumeration requires a wildcard covering subdomains of the domain.
func (s *Scope) CheckEnumeration(domain string) (bool, string) {
	if matchesAny(s.deny, domain, true) {
		return false, domain + " matches a deny line"
	}
	for _, r := range s.allow {
		if r.suffix != "" && strings.HasSuffix("."+domain, r.suffix) {
			return true, "a wildcard allow line covers *." + domain
		}
	}
	return false, "no wildcard allow line covers *." + domain
}

// SecondsLeftAt returns the seconds left in the testing window at now (seconds
// after midnight UTC), 0 if it is closed. restricted is false without a window.
func (s *Scope) SecondsLeftAt(now int) (left int, restricted bool) {
	if s.window == nil {
		return 0, false
	}
	const day = 86_400
	start, end := s.window[0]*60, s.window[1]*60
	if (now+day-start)%day >= (end+day-start)%day {
		return 0, true
	}
	return (end + day - now) % day, true
}

// SecondsLeft is SecondsLeftAt for the current time.
func (s *Scope) SecondsLeft() (int, bool) {
	return s.SecondsLeftAt(int(time.Now().Unix() % 86_400))
}

// WindowOpen reports whether testing is allowed right now.
func (s *Scope) WindowOpen() bool {
	left, restricted := s.SecondsLeft()
	return !restricted || left > 0
}

func parseRate(value string) (uint64, error) {
	bad := fmt.Errorf("rate_limit not understood: %q (use e.g. '5 req/s')", value)
	lower := asciiLower(value)
	rest := strings.TrimLeft(lower, "0123456789")
	digits := lower[:len(lower)-len(rest)]
	word, unit, found := strings.Cut(rest, "/")
	word, unit = trim(word), strings.TrimLeftFunc(unit, isSpace)
	if !found || digits == "" || word != "" && word != "req" && word != "requests" {
		return 0, bad
	}
	perMinute := false
	switch unit {
	case "s", "sec", "second":
	case "m", "min", "minute":
		perMinute = true
	default:
		return 0, bad
	}
	// Out of range gives the largest value, which the cap below lowers.
	number, _ := strconv.ParseUint(digits, 10, 64)
	if perMinute {
		number /= 60
	}
	if number < 1 {
		return 0, fmt.Errorf("rate_limit %q is below 1 req/s, which is unsupported", value)
	}
	return min(number, MaxRate), nil
}

func parseHours(value string) (*[2]int, error) {
	lower := asciiLower(trim(value))
	if lower == "any" {
		return nil, nil
	}
	bad := fmt.Errorf("hours not understood: %q (use 'any' or '02:00-06:00 UTC')", value)
	times, utc := strings.CutSuffix(lower, "utc")
	from, to, dash := strings.Cut(times, "-")
	if !utc || !dash {
		return nil, bad
	}
	minutes := func(text string) (int, bool) {
		if len(text) != 5 || text[2] != ':' || !isDigits(text[:2]) || !isDigits(text[3:]) {
			return 0, false
		}
		hour, _ := strconv.Atoi(text[:2])
		minute, _ := strconv.Atoi(text[3:])
		return hour*60 + minute, hour < 24 && minute < 60
	}
	start, startOK := minutes(strings.TrimRightFunc(from, isSpace))
	end, endOK := minutes(trim(to))
	if !startOK || !endOK || start == end {
		return nil, bad
	}
	return &[2]int{start, end}, nil
}

// EngagementDir is the folder of a workspace, if the name is a plain one.
func EngagementDir(root, target string) (string, error) {
	alnum := func(r rune) bool {
		return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9'
	}
	bad := fmt.Errorf("invalid engagement name: %q", target)
	for i, r := range target {
		if !alnum(r) && (i == 0 || !strings.ContainsRune("._-", r)) {
			return "", bad
		}
	}
	if target == "" {
		return "", bad
	}
	return filepath.Join(root, target), nil
}

// Load reads and parses a workspace's scope.txt.
func Load(root, target string) (*Scope, error) {
	dir, err := EngagementDir(root, target)
	if err != nil {
		return nil, err
	}
	text, err := os.ReadFile(filepath.Join(dir, "scope.txt"))
	if err != nil {
		return nil, fmt.Errorf("cannot read engagements/%s/scope.txt: %w", target, err)
	}
	return Parse(string(text))
}
