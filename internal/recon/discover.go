package recon

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/noa16-06/autonome/internal/scope"
)

const (
	maxPages = 500
	maxURL   = 300
	// Paths a crawler should not visit even with GET: some sites act on them.
	// katana splits this option at commas, so the pattern must not hold one.
	sideEffects = `(?i)^[a-z]+://[^/]+/.*(log|sign)[-_]?(out|off)|` +
		`(?i)^[a-z]+://[^/]+/.*(delete|remove|destroy|deactivate|revoke|unsubscribe)`
)

func shorten(text string) string {
	runes := []rune(text)
	if len(runes) <= maxURL {
		return text
	}
	return string(runes[:maxURL]) + "..."
}

// Crawl follows the links of one site and the paths named in its JavaScript.
func (r *Recon) Crawl(target, url string) (map[string]any, error) {
	s, err := r.load(target)
	if err != nil {
		return nil, err
	}
	limit, err := limitFor(s)
	if err != nil {
		return nil, err
	}
	netloc, scheme, err := checked(s, url)
	if err != nil {
		return nil, err
	}
	if scheme == "" {
		scheme = "https"
	}
	origin := scheme + "://" + netloc
	data, note, err := r.run([]string{
		"katana", "-u", origin, "-jsonl", "-silent", "-duc", "-nc",
		// Stay on this scheme, host and port. katana's own host scope would
		// also crawl other ports, and drops what it finds in robots.txt.
		"-ns", "-cs", "^" + regexp.QuoteMeta(origin) + `(/|\?|#|$)`, "-cos", sideEffects,
		// Report links that leave the site, without visiting them.
		"-do", "-dr",
		"-jc", "-kf", "robotstxt", "-d", "3",
		"-mdp", strconv.Itoa(maxPages), "-ct", strconv.Itoa(int(limit/time.Second)) + "s",
		// Not -omit-body: that also hides the JavaScript from katana's parser.
		"-eof", "body,raw",
		"-retry", "0", "-p", "1",
		"-rl", strconv.FormatUint(s.Rate, 10),
		"-c", strconv.FormatUint(min(s.Rate, 10), 10),
	}, limit)
	if err != nil {
		return nil, err
	}
	file, err := r.save(target, "katana", "jsonl", data)
	if err != nil {
		return nil, err
	}
	visited := []map[string]any{}
	skipped, outside := []string{}, []string{}
	for _, line := range jsonLines(data) {
		var record struct {
			Request struct {
				Endpoint string `json:"endpoint"`
			} `json:"request"`
			Response *struct {
				Status int `json:"status_code"`
			} `json:"response"`
			Error string `json:"error"`
		}
		if json.Unmarshal(line, &record) != nil || record.Request.Endpoint == "" {
			continue
		}
		found := shorten(record.Request.Endpoint)
		if record.Response != nil {
			visited = append(visited, map[string]any{"url": found, "status": record.Response.Status})
			continue
		}
		link, err := scope.ParseTarget(record.Request.Endpoint)
		if err != nil {
			continue
		}
		if allowed, _ := s.CheckHost(link.Host); allowed {
			skipped = append(skipped, found)
		} else {
			outside = append(outside, link.Host)
		}
	}
	slices.Sort(skipped)
	slices.Sort(outside)
	skipped, outside = slices.Compact(skipped), slices.Compact(outside)
	return map[string]any{
		"raw_file":                file,
		"total":                   len(visited),
		"results":                 visited[:min(len(visited), maxResults)],
		"found_not_visited":       skipped[:min(len(skipped), maxResults)],
		"out_of_scope_discovered": outside[:min(len(outside), maxResults)],
		"warning":                 note,
		"program_notes":           s.Notes,
		"untrusted":               untrusted,
	}, nil
}

// openPorts reads nmap's XML and returns the open ports and how many hosts were
// scanned.
func openPorts(data []byte) ([]map[string]any, int, error) {
	var report struct {
		Hosts []struct {
			Address struct {
				IP string `xml:"addr,attr"`
			} `xml:"address"`
			Ports []struct {
				Protocol string `xml:"protocol,attr"`
				Number   int    `xml:"portid,attr"`
				State    struct {
					Value string `xml:"state,attr"`
				} `xml:"state"`
				Service struct {
					Name string `xml:"name,attr"`
				} `xml:"service"`
			} `xml:"ports>port"`
		} `xml:"host"`
	}
	if err := xml.NewDecoder(bytes.NewReader(data)).Decode(&report); err != nil {
		return nil, 0, err
	}
	open := []map[string]any{}
	for _, host := range report.Hosts {
		for _, port := range host.Ports {
			if port.State.Value == "open" {
				open = append(open, map[string]any{
					"ip": host.Address.IP, "port": port.Number, "protocol": port.Protocol,
					"usual_service": port.Service.Name,
				})
			}
		}
	}
	return open, len(report.Hosts), nil
}

// Ports finds open TCP ports on one host.
func (r *Recon) Ports(target, host string) (map[string]any, error) {
	s, err := r.load(target)
	if err != nil {
		return nil, err
	}
	limit, err := limitFor(s)
	if err != nil {
		return nil, err
	}
	parsed, err := inScope(s, host)
	if err != nil {
		return nil, err
	}
	command := []string{
		// A connect scan needs no privileges, and only finds what a client could.
		"nmap", "-sT", "-Pn", "-n", "--unprivileged", "--open", "--top-ports", "1000",
		"--max-rate", strconv.FormatUint(s.Rate, 10), "--max-retries", "1", "-oX", "-",
	}
	if strings.Contains(parsed.Host, ":") {
		command = append(command, "-6")
	}
	data, note, err := r.run(append(command, parsed.Host), limit)
	if err != nil {
		return nil, err
	}
	file, err := r.save(target, "nmap", "xml", data)
	if err != nil {
		return nil, err
	}
	open, hosts, err := openPorts(data)
	if err != nil {
		// nmap writes a host only once it is done with it.
		return nil, errors.New(strings.TrimPrefix(
			fmt.Sprintf("%s; no result: nmap did not finish, see %s", note, file), "; "))
	}
	if hosts == 0 {
		// nmap exits with 0 when it cannot resolve the name.
		return nil, fmt.Errorf("nothing was scanned: nmap could not resolve or reach %s", parsed.Host)
	}
	return map[string]any{
		"raw_file":      file,
		"host":          parsed.Host,
		"total":         len(open),
		"results":       open[:min(len(open), maxResults)],
		"warning":       note,
		"program_notes": s.Notes,
		"untrusted":     untrusted,
	}, nil
}
