package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"sort"
	"strings"
	"sync"

	"github.com/xtls/xray-core/common/platform/filesystem"
)

// Xray refuses a whole config when one rule names a geosite/geoip category the installed file
// lacks, and which file set is installed (runetfreedom, roscomvpn, v2fly, ...) is the user's
// choice. So before a config is loaded, filterGeoConfig drops the entries that name missing
// categories, and the rules and DNS servers those entries leave without a match.

// geoCodesFunc returns the category codes in an asset file. A file that doesn't exist is reported
// with an error wrapping fs.ErrNotExist.
type geoCodesFunc func(file string) (map[string]bool, error)

// geoCodeCache holds each asset file's codes, read at most once per process.
var geoCodeCache = struct {
	mu    sync.Mutex
	files map[string]*geoCodeEntry
}{files: map[string]*geoCodeEntry{}}

type geoCodeEntry struct {
	once  sync.Once
	codes map[string]bool
	err   error
}

// geoFileCodes is the geoCodesFunc of a real run: it finds file where Xray looks for assets and
// reads its codes once.
func geoFileCodes(file string) (map[string]bool, error) {
	path, err := filesystem.ResolveAsset(file)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("%s: %w", file, fs.ErrNotExist)
		}
		return nil, fmt.Errorf("%s: %v", file, err)
	}
	geoCodeCache.mu.Lock()
	e := geoCodeCache.files[path]
	if e == nil {
		e = &geoCodeEntry{}
		geoCodeCache.files[path] = e
	}
	geoCodeCache.mu.Unlock()
	e.once.Do(func() {
		f, err := os.Open(path)
		if err != nil {
			e.err = err
			return
		}
		defer f.Close()
		e.codes, e.err = readGeoCodes(f)
	})
	if e.err != nil {
		return nil, fmt.Errorf("reading %s: %v", file, e.err)
	}
	return e.codes, nil
}

// maxGeoCodeLen bounds the code read from one entry; longer ones are skipped.
const maxGeoCodeLen = 1 << 10

// readGeoCodes streams a GeoSiteList/GeoIPList file and returns the code of each top-level entry
// without keeping the domain and CIDR lists: they are skipped by length. Like Xray's own lookup,
// it only takes the code from an entry whose first field is the code.
func readGeoCodes(r io.Reader) (map[string]bool, error) {
	br := bufio.NewReaderSize(r, 64<<10)
	codes := map[string]bool{}
	for {
		tag, _, err := readUvarint(br)
		if err == io.EOF {
			return codes, nil
		}
		if err != nil {
			return nil, geoCorrupt(err)
		}
		if tag != 0x0a { // not field 1 (entry), length-delimited
			if err := skipProtoField(br, tag); err != nil {
				return nil, geoCorrupt(err)
			}
			continue
		}
		size, _, err := readUvarint(br)
		if err != nil {
			return nil, geoCorrupt(err)
		}
		left := size
		if left > 0 {
			sub, n, err := readUvarint(br)
			if err != nil {
				return nil, geoCorrupt(err)
			}
			if uint64(n) > left {
				return nil, geoCorrupt(errors.New("entry overrun"))
			}
			left -= uint64(n)
			if sub == 0x0a { // code: field 1, length-delimited
				l, n, err := readUvarint(br)
				if err != nil {
					return nil, geoCorrupt(err)
				}
				if uint64(n) > left || l > left-uint64(n) {
					return nil, geoCorrupt(errors.New("entry overrun"))
				}
				left -= uint64(n)
				if l <= maxGeoCodeLen {
					code := make([]byte, l)
					if _, err := io.ReadFull(br, code); err != nil {
						return nil, geoCorrupt(err)
					}
					codes[string(code)] = true
					left -= l
				}
			}
		}
		if err := discard(br, left); err != nil {
			return nil, geoCorrupt(err)
		}
	}
}

func geoCorrupt(err error) error {
	if err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	return fmt.Errorf("corrupt geo file: %v", err)
}

// readUvarint reads a protobuf varint and returns it with the number of bytes it took. io.EOF
// means the input ended before its first byte.
func readUvarint(br *bufio.Reader) (v uint64, n int, err error) {
	for shift := uint(0); shift < 64; shift += 7 {
		b, err := br.ReadByte()
		if err != nil {
			if n > 0 && err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return 0, n, err
		}
		n++
		v |= uint64(b&0x7f) << shift
		if b < 0x80 {
			return v, n, nil
		}
	}
	return 0, n, errors.New("varint overflow")
}

func skipProtoField(br *bufio.Reader, tag uint64) error {
	switch tag & 7 {
	case 0:
		_, _, err := readUvarint(br)
		return err
	case 1:
		return discard(br, 8)
	case 2:
		l, _, err := readUvarint(br)
		if err != nil {
			return err
		}
		return discard(br, l)
	case 5:
		return discard(br, 4)
	}
	return fmt.Errorf("unexpected wire type %d", tag&7)
}

func discard(br *bufio.Reader, n uint64) error {
	for n > 0 {
		step := min(n, 1<<30)
		if _, err := br.Discard(int(step)); err != nil {
			return err
		}
		n -= step
	}
	return nil
}

// geoContext is the kind of matcher list an entry is in: Xray reads geosite:/ext-domain: in
// domain lists and geoip:/ext-ip: (with "!" negation) in IP lists, and nothing geo elsewhere.
type geoContext int

const (
	geoDomains geoContext = iota
	geoIPs
)

// geoRef is an entry that names a category of an asset file.
type geoRef struct {
	file, code string // code as Xray looks it up (upper case)
	name       string // the entry in the "geo: missing" line
}

// parseGeoRef reports which file and category s names, the way Xray parses it in ctx.
func parseGeoRef(s string, ctx geoContext) (geoRef, bool) {
	var file, code string
	var ext bool
	m := s
	if ctx == geoIPs {
		m = strings.TrimLeft(m, "!")
	}
	switch {
	case ctx == geoDomains && strings.HasPrefix(m, "geosite:"):
		file, code = "geosite.dat", m[len("geosite:"):]
	case ctx == geoIPs && strings.HasPrefix(m, "geoip:"):
		file, code = "geoip.dat", m[len("geoip:"):]
	default:
		prefixes := []string{"ext:", "ext-domain:", "ext-site:"}
		if ctx == geoIPs {
			prefixes = []string{"ext:", "ext-ip:"}
		}
		for _, p := range prefixes {
			if rest, ok := strings.CutPrefix(m, p); ok {
				var found bool
				file, code, found = strings.Cut(rest, ":")
				if !found {
					return geoRef{}, false // Xray reports the syntax error
				}
				ext = true
				break
			}
		}
		if !ext {
			return geoRef{}, false
		}
	}
	if ctx == geoDomains {
		code, _, _ = strings.Cut(code, "@")
	} else {
		code = strings.TrimLeft(code, "!")
	}
	if file == "" || code == "" {
		return geoRef{}, false
	}
	ref := geoRef{file: file, code: strings.ToUpper(code)}
	lower := strings.ToLower(code)
	switch {
	case ext:
		ref.name = "ext:" + file + ":" + lower
	case ctx == geoDomains:
		ref.name = "geosite:" + lower
	default:
		ref.name = "geoip:" + lower
	}
	return ref, true
}

// geoFileStats counts what one file's missing categories cost.
type geoFileStats struct {
	codes                    map[string]bool // missing codes, lower case
	rules, rulesRemoved      int
	servers, serversGone     int
	expectEmptied, hostsGone int
}

// geoFilterReport is what filterGeoConfig dropped.
type geoFilterReport struct {
	missing map[string]bool // "geo: missing" entries
	files   map[string]*geoFileStats
}

// empty reports whether nothing was dropped.
func (r *geoFilterReport) empty() bool { return len(r.missing) == 0 }

// appLine is the one machine-readable line for the app, or "" if nothing was dropped:
// "geo: missing geoip:bar,geosite:foo" (sorted, lower case).
func (r *geoFilterReport) appLine() string {
	if r.empty() {
		return ""
	}
	names := make([]string, 0, len(r.missing))
	for n := range r.missing {
		names = append(names, n)
	}
	sort.Strings(names)
	return "geo: missing " + strings.Join(names, ",")
}

// warnings are the lines for a human, one per file.
func (r *geoFilterReport) warnings() []string {
	files := make([]string, 0, len(r.files))
	for f := range r.files {
		files = append(files, f)
	}
	sort.Strings(files)
	var lines []string
	for _, f := range files {
		st := r.files[f]
		codes := make([]string, 0, len(st.codes))
		for c := range st.codes {
			codes = append(codes, c)
		}
		sort.Strings(codes)
		var parts []string
		if st.rules > 0 {
			p := "dropped from " + plural(st.rules, "rule")
			if st.rulesRemoved > 0 {
				p += fmt.Sprintf(" (%s removed)", plural(st.rulesRemoved, "rule"))
			}
			parts = append(parts, p)
		}
		if st.servers > 0 {
			p := "dropped from " + plural(st.servers, "DNS server")
			if st.serversGone > 0 {
				p += fmt.Sprintf(" (%s removed)", plural(st.serversGone, "DNS server"))
			}
			if st.expectEmptied > 0 {
				p += fmt.Sprintf(" (expectIPs removed from %s, which now accept any answer)", plural(st.expectEmptied, "DNS server"))
			}
			parts = append(parts, p)
		}
		if st.hostsGone > 0 {
			parts = append(parts, plural(st.hostsGone, "dns.hosts entry")+" removed")
		}
		lines = append(lines, fmt.Sprintf("geo: %s has no %s: %s", f, strings.Join(codes, ", "), strings.Join(parts, ", ")))
	}
	return lines
}

func plural(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	if strings.HasSuffix(what, "entry") {
		return fmt.Sprintf("%d %sentries", n, strings.TrimSuffix(what, "entry"))
	}
	return fmt.Sprintf("%d %ss", n, what)
}

// geoFilter is one filterGeoConfig pass.
type geoFilter struct {
	codes        geoCodesFunc
	report       *geoFilterReport
	missingFiles map[string]bool
}

// keep reports whether entry s stays: it doesn't name a category, or its file has it. Dropped
// entries are recorded under their file in hit.
func (g *geoFilter) keep(s string, ctx geoContext, hit map[string]bool) (bool, error) {
	ref, ok := parseGeoRef(s, ctx)
	if !ok {
		return true, nil
	}
	if strings.ContainsAny(ref.file, `/\`) || strings.Contains(ref.file, "..") {
		return false, fmt.Errorf("invalid geo file reference %q: only a bare file name in the assets directory is allowed", s)
	}
	codes, err := g.codes(ref.file)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			g.missingFiles[ref.file] = true
			return true, nil
		}
		return false, err
	}
	if codes[ref.code] {
		return true, nil
	}
	g.report.missing[ref.name] = true
	st := g.report.files[ref.file]
	if st == nil {
		st = &geoFileStats{codes: map[string]bool{}}
		g.report.files[ref.file] = st
	}
	st.codes[strings.ToLower(ref.code)] = true
	hit[ref.file] = true
	return false, nil
}

// filterList filters a matcher list (a JSON list, or Xray's comma-separated string form). It
// returns the list to use (v itself when nothing was dropped), whether it was non-empty before
// and is empty now, and whether anything was dropped.
func (g *geoFilter) filterList(v any, ctx geoContext, hit map[string]bool) (out any, emptied, changed bool, err error) {
	var items []string
	switch v := v.(type) {
	case string:
		items = strings.Split(v, ",")
	case []string:
		items = v
	case []any:
		for _, e := range v {
			s, ok := e.(string)
			if !ok {
				return v, false, false, nil // Xray reports it
			}
			items = append(items, s)
		}
	default:
		return v, false, false, nil
	}
	kept := []any{}
	for _, s := range items {
		ok, err := g.keep(s, ctx, hit)
		if err != nil {
			return nil, false, false, err
		}
		if ok {
			kept = append(kept, s)
		}
	}
	if len(kept) == len(items) {
		return v, false, false, nil
	}
	return kept, len(items) > 0 && len(kept) == 0, true, nil
}

func (g *geoFilter) stats(file string) *geoFileStats { return g.report.files[file] }

// filterGeoConfig drops, in place, the geosite:/geoip:/ext: entries of cfg's routing rules and
// DNS that name a category missing from its file:
//   - an entry is removed from its list, the rest keep their order;
//   - a rule whose domain/ip (or source/localIP) list is left empty is removed: Xray ANDs a
//     rule's conditions, so dropping the empty condition would widen the rule instead;
//   - a DNS server whose domains are left empty is removed; emptied expectIPs/expectedIPs and
//     unexpectedIPs fields are removed, the server stays;
//   - a dns.hosts key naming a missing category is removed.
//
// cfg is not touched when nothing is missing. A geo file that doesn't exist at all is an error
// (nothing is dropped for it), as is one that can't be read.
func filterGeoConfig(cfg map[string]any, codes geoCodesFunc) (*geoFilterReport, error) {
	g := &geoFilter{
		codes:        codes,
		report:       &geoFilterReport{missing: map[string]bool{}, files: map[string]*geoFileStats{}},
		missingFiles: map[string]bool{},
	}
	if err := g.filterRouting(cfg); err != nil {
		return nil, err
	}
	if err := g.filterDNS(cfg); err != nil {
		return nil, err
	}
	if len(g.missingFiles) > 0 {
		var files []string
		for f := range g.missingFiles {
			files = append(files, f)
		}
		sort.Strings(files)
		return nil, fmt.Errorf("geosite:/geoip:/ext: entries are used, but geo files are missing: %s (put them in the -assets-path directory)", strings.Join(files, ", "))
	}
	return g.report, nil
}

// ruleMatcherContext tells which rule keys hold matcher lists.
func ruleMatcherContext(key string) (geoContext, bool) {
	for _, k := range []string{"domain", "domains"} {
		if strings.EqualFold(key, k) {
			return geoDomains, true
		}
	}
	for _, k := range []string{"ip", "source", "sourceIP", "localIP"} {
		if strings.EqualFold(key, k) {
			return geoIPs, true
		}
	}
	return 0, false
}

func findKey(m map[string]any, name string) (string, bool) {
	if _, ok := m[name]; ok {
		return name, true
	}
	for k := range m {
		if strings.EqualFold(k, name) {
			return k, true
		}
	}
	return "", false
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func (g *geoFilter) filterRouting(cfg map[string]any) error {
	rk, ok := findKey(cfg, "routing")
	if !ok {
		return nil
	}
	routing, ok := cfg[rk].(map[string]any)
	if !ok {
		return nil
	}
	key, ok := findKey(routing, "rules")
	if !ok {
		return nil
	}
	rules, ok := routing[key].([]any)
	if !ok {
		return nil
	}
	var kept []any
	changed := false
	for _, r := range rules {
		rule, ok := r.(map[string]any)
		if !ok {
			kept = append(kept, r)
			continue
		}
		hit := map[string]bool{}
		replace := map[string]any{}
		remove := false
		for _, k := range sortedKeys(rule) {
			ctx, ok := ruleMatcherContext(k)
			if !ok {
				continue
			}
			out, emptied, ch, err := g.filterList(rule[k], ctx, hit)
			if err != nil {
				return err
			}
			if emptied {
				remove = true
			} else if ch {
				replace[k] = out
			}
		}
		for f := range hit {
			st := g.stats(f)
			st.rules++
			if remove {
				st.rulesRemoved++
			}
		}
		if remove {
			changed = true
			continue
		}
		for k, v := range replace {
			rule[k] = v
		}
		kept = append(kept, rule)
	}
	if changed {
		if kept == nil {
			kept = []any{}
		}
		routing[key] = kept
	}
	return nil
}

func (g *geoFilter) filterDNS(cfg map[string]any) error {
	dk, ok := findKey(cfg, "dns")
	if !ok {
		return nil
	}
	dns, ok := cfg[dk].(map[string]any)
	if !ok {
		return nil
	}
	if key, ok := findKey(dns, "servers"); ok {
		if servers, ok := dns[key].([]any); ok {
			var kept []any
			changed := false
			for _, s := range servers {
				srv, ok := s.(map[string]any)
				if !ok {
					kept = append(kept, s) // "1.1.1.1": nothing to filter
					continue
				}
				hit := map[string]bool{}
				remove := false
				var expectEmptied []string
				replace := map[string]any{}
				var drop []string
				for _, k := range sortedKeys(srv) {
					var ctx geoContext
					switch {
					case strings.EqualFold(k, "domains"):
						ctx = geoDomains
					case strings.EqualFold(k, "expectIPs"), strings.EqualFold(k, "expectedIPs"), strings.EqualFold(k, "unexpectedIPs"):
						ctx = geoIPs
					default:
						continue
					}
					out, emptied, ch, err := g.filterList(srv[k], ctx, hit)
					if err != nil {
						return err
					}
					switch {
					case emptied && ctx == geoDomains:
						// The server was only for these domains; without them it would
						// answer everything.
						remove = true
					case emptied:
						drop = append(drop, k)
						if !strings.EqualFold(k, "unexpectedIPs") {
							expectEmptied = append(expectEmptied, k)
						}
					case ch:
						replace[k] = out
					}
				}
				for f := range hit {
					st := g.stats(f)
					st.servers++
					if remove {
						st.serversGone++
					} else if len(expectEmptied) > 0 {
						st.expectEmptied++
					}
				}
				if remove {
					changed = true
					continue
				}
				for k, v := range replace {
					srv[k] = v
				}
				for _, k := range drop {
					delete(srv, k)
				}
				kept = append(kept, srv)
			}
			if changed {
				if kept == nil {
					kept = []any{}
				}
				dns[key] = kept
			}
		}
	}
	if key, ok := findKey(dns, "hosts"); ok {
		if hosts, ok := dns[key].(map[string]any); ok {
			for _, k := range sortedKeys(hosts) {
				hit := map[string]bool{}
				ok, err := g.keep(k, geoDomains, hit)
				if err != nil {
					return err
				}
				if !ok {
					delete(hosts, k)
					for f := range hit {
						g.stats(f).hostsGone++
					}
				}
			}
		}
	}
	return nil
}

// applyGeoFilter runs filterGeoConfig on a serialized config. With nothing dropped it returns
// jsonConfig itself, unchanged.
func applyGeoFilter(jsonConfig []byte, codes geoCodesFunc) ([]byte, *geoFilterReport, error) {
	dec := json.NewDecoder(bytes.NewReader(jsonConfig))
	dec.UseNumber()
	var cfg map[string]any
	if err := dec.Decode(&cfg); err != nil {
		return nil, nil, err
	}
	report, err := filterGeoConfig(cfg, codes)
	if err != nil {
		return nil, nil, err
	}
	if report.empty() {
		return jsonConfig, report, nil
	}
	out, err := json.Marshal(cfg)
	if err != nil {
		return nil, nil, err
	}
	return out, report, nil
}
