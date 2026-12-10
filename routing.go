package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// -routing: ordered routing rules from a JSON file, the counterpart of a rule list in v2rayNG or
// NekoBox. It replaces -route-direct/-route-block/-route-dpi, which keep working as they are.
//
// The rules go, in file order, between the DNS hijack rule (dnsHijack) and the final rule, which
// sends whatever no rule matched to "default". Conditions of a rule are ANDed, the values of one
// condition ORed, except that "domain" and "ip" together mean "domain OR ip", like the -route-*
// lists: such a rule becomes two Xray rules with the same action, one with only "domain" and one
// with only "ip", in that order, both with the rule's port/network/protocol.

// Rule actions.
const (
	routeActionProxy  = "proxy"
	routeActionDirect = "direct"
	routeActionBlock  = "block"
	routeActionDPI    = "dpi"
)

// routingDNSTag is the inbound tag of Xray's own DNS queries (dns.tag) with "default": "direct".
// Without dns.tag they carry a random "xray.system.<uuid>" tag, match no rule and end up at the
// final rule, which then would take them out directly, past the tunnel. With the tag, a rule ahead
// of the file's own sends them where they go without -routing: to the proxy (or the balancer).
// It is not an inbound's tag, so the DNS hijack rule (socks-in only) still doesn't catch them.
const routingDNSTag = "dns-query"

// dpiRouteTagPrefix starts the ruleTag of every rule watchDPIRoute switches: the -route-dpi ones
// (dpi-route, dpi-route-ip, dpi-route-quic, dpi-route-quic-ip) and the -routing "dpi" ones
// (dpi-route-<n>, dpi-route-<n>-ip, dpi-route-<n>-quic, dpi-route-<n>-ip-quic, n being the rule's
// number in the file).
const dpiRouteTagPrefix = dpiRuleTag + "-"

// routingConfig is a validated -routing file.
type routingConfig struct {
	defaultDirect bool
	rules         []routeRule // the enabled rules, in file order
}

// routeRule is one enabled rule of a -routing file. Empty fields are conditions it doesn't have.
type routeRule struct {
	num      int // position in the file, from 1
	name     string
	action   string
	domain   []string
	ip       []string
	port     string // canonical: "443", "80,443", "1000-2000,8443"
	network  string // "tcp", "udp" or "tcp,udp"
	protocol []string
}

// label names r in log lines and errors: `rule 3 ("Block QUIC")`, or `rule 3` without a name.
func (r routeRule) label() string {
	return ruleLabel(r.num, r.name)
}

func ruleLabel(num int, name string) string {
	if name != "" {
		return fmt.Sprintf("rule %d (%q)", num, name)
	}
	return fmt.Sprintf("rule %d", num)
}

// hasConditions reports whether r has any condition at all.
func (r routeRule) hasConditions() bool {
	return len(r.domain) > 0 || len(r.ip) > 0 || r.port != "" || r.network != "" || len(r.protocol) > 0
}

// dpiRules returns the "dpi" rules of c.
func (c *routingConfig) dpiRules() []routeRule {
	var out []routeRule
	for _, r := range c.rules {
		if r.action == routeActionDPI {
			out = append(out, r)
		}
	}
	return out
}

// loadRoutingFile reads and validates the -routing file at path.
func loadRoutingFile(path string) (*routingConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return parseRoutingConfig(data)
}

// routingFileJSON and routeRuleJSON are the file's JSON shape.
type routingFileJSON struct {
	Default *string           `json:"default"`
	Rules   []json.RawMessage `json:"rules"`
}

type routeRuleJSON struct {
	Name     string    `json:"name"`
	Enabled  *bool     `json:"enabled"`
	Action   string    `json:"action"`
	Domain   []string  `json:"domain"`
	IP       []string  `json:"ip"`
	Port     routePort `json:"port"`
	Network  string    `json:"network"`
	Protocol []string  `json:"protocol"`
}

// routePort is "port": a string in Xray's syntax, or a plain number.
type routePort string

func (p *routePort) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err == nil {
		*p = routePort(s)
		return nil
	}
	var n json.Number
	if err := json.Unmarshal(data, &n); err == nil {
		*p = routePort(n.String())
		return nil
	}
	return &json.UnmarshalTypeError{Value: string(data), Type: reflect.TypeFor[string](), Field: "port"}
}

// strictDecode decodes data into v, refusing unknown fields and anything after the value.
func strictDecode(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return describeJSONError(err)
	}
	if dec.More() {
		return errors.New("unexpected data after the JSON object")
	}
	return nil
}

// fieldTypes says what each field takes, for type errors.
var fieldTypes = map[string]string{
	"default":  "a string",
	"rules":    "a list of rule objects",
	"name":     "a string",
	"enabled":  "true or false",
	"action":   "a string",
	"domain":   "a list of strings",
	"ip":       "a list of strings",
	"port":     `a string like "443" or "1000-2000,8443"`,
	"network":  "a string",
	"protocol": "a list of strings",
}

// describeJSONError turns encoding/json's errors into messages naming the field.
func describeJSONError(err error) error {
	var te *json.UnmarshalTypeError
	if errors.As(err, &te) {
		field, _, _ := strings.Cut(te.Field, ".")
		if want, ok := fieldTypes[field]; ok {
			return fmt.Errorf("%q must be %s", field, want)
		}
		if field == "" {
			return errors.New("must be a JSON object")
		}
		return fmt.Errorf("%q has the wrong type", field)
	}
	var se *json.SyntaxError
	if errors.As(err, &se) {
		return fmt.Errorf("invalid JSON at byte %d: %v", se.Offset, se)
	}
	msg := strings.TrimPrefix(err.Error(), "json: ")
	if strings.HasPrefix(msg, "unknown field") {
		return errors.New(msg + " (fields: name, enabled, action, domain, ip, port, network, protocol)")
	}
	return errors.New(msg)
}

// parseRoutingConfig parses and validates a -routing file. Unknown fields are errors: a misspelt
// condition would otherwise silently widen its rule to everything. Disabled rules are skipped
// without further checks, but must still be well-formed JSON with known fields.
func parseRoutingConfig(data []byte) (*routingConfig, error) {
	var f routingFileJSON
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		msg := describeJSONError(err).Error()
		if strings.HasPrefix(msg, "unknown field") {
			msg = strings.Split(msg, " (fields:")[0] + ` (top-level fields: "default", "rules")`
		}
		return nil, errors.New(msg)
	}
	if dec.More() {
		return nil, errors.New("unexpected data after the JSON object")
	}

	c := &routingConfig{}
	if f.Default != nil {
		switch d := strings.ToLower(strings.TrimSpace(*f.Default)); d {
		case "", routeActionProxy:
		case routeActionDirect:
			c.defaultDirect = true
		default:
			return nil, fmt.Errorf(`invalid "default" %q (want "proxy" or "direct")`, *f.Default)
		}
	}

	for i, raw := range f.Rules {
		num := i + 1
		var rj routeRuleJSON
		if err := strictDecode(raw, &rj); err != nil {
			// Name the rule if its name at least can be read.
			var named struct {
				Name string `json:"name"`
			}
			_ = json.Unmarshal(raw, &named)
			return nil, fmt.Errorf("%s: %v", ruleLabel(num, named.Name), err)
		}
		if rj.Enabled != nil && !*rj.Enabled {
			continue
		}
		r, err := validateRouteRule(num, rj)
		if err != nil {
			return nil, fmt.Errorf("%s: %v", ruleLabel(num, rj.Name), err)
		}
		c.rules = append(c.rules, r)
	}
	return c, nil
}

// validateRouteRule checks one enabled rule and returns it with canonical values.
func validateRouteRule(num int, rj routeRuleJSON) (routeRule, error) {
	r := routeRule{num: num, name: rj.Name}

	switch a := strings.ToLower(strings.TrimSpace(rj.Action)); a {
	case routeActionProxy, routeActionDirect, routeActionBlock, routeActionDPI:
		r.action = a
	case "":
		return r, errors.New(`"action" is required ("proxy", "direct", "block" or "dpi")`)
	default:
		return r, fmt.Errorf(`invalid "action" %q (want "proxy", "direct", "block" or "dpi")`, rj.Action)
	}

	for _, d := range rj.Domain {
		d = strings.TrimSpace(d)
		if err := validateDomainEntry(d); err != nil {
			return r, fmt.Errorf(`invalid "domain" entry %q: %v`, d, err)
		}
		r.domain = append(r.domain, d)
	}
	for _, ip := range rj.IP {
		ip = strings.TrimSpace(ip)
		if err := validateIPEntry(ip); err != nil {
			return r, fmt.Errorf(`invalid "ip" entry %q: %v`, ip, err)
		}
		r.ip = append(r.ip, ip)
	}

	if p := strings.TrimSpace(string(rj.Port)); p != "" {
		canon, err := canonicalPortList(p)
		if err != nil {
			return r, fmt.Errorf(`invalid "port" %q: %v`, string(rj.Port), err)
		}
		r.port = canon
	}

	if n := strings.TrimSpace(rj.Network); n != "" {
		canon, err := canonicalNetwork(n)
		if err != nil {
			return r, fmt.Errorf(`invalid "network" %q: %v`, rj.Network, err)
		}
		r.network = canon
	}

	for _, p := range rj.Protocol {
		switch v := strings.ToLower(strings.TrimSpace(p)); v {
		case "http", "tls", "quic", "bittorrent":
			if !slices.Contains(r.protocol, v) {
				r.protocol = append(r.protocol, v)
			}
		default:
			return r, fmt.Errorf(`invalid "protocol" entry %q (want "http", "tls", "quic" or "bittorrent")`, p)
		}
	}

	if !r.hasConditions() && r.action != routeActionDPI {
		return r, errors.New(`the rule has no conditions: set at least one of "domain", "ip", "port", "network", "protocol"`)
	}
	return r, nil
}

// validateDomainEntry checks one "domain" entry in Xray's syntax.
func validateDomainEntry(d string) error {
	if d == "" {
		return errors.New("empty entry")
	}
	if strings.ContainsAny(d, " \t\r\n") {
		return errors.New("contains whitespace")
	}
	value := func(prefix string) (string, error) {
		v := d[len(prefix):]
		if v == "" {
			return "", fmt.Errorf("nothing after %q", prefix)
		}
		return v, nil
	}
	switch {
	case strings.HasPrefix(d, "geosite:"):
		v, err := value("geosite:")
		if err != nil {
			return err
		}
		if code, _, _ := strings.Cut(v, "@"); code == "" {
			return errors.New("empty geosite category")
		}
	case strings.HasPrefix(d, "ext:"):
		return validateExt(d)
	case strings.HasPrefix(d, "regexp:"):
		v, err := value("regexp:")
		if err != nil {
			return err
		}
		if _, err := regexp.Compile(v); err != nil {
			return fmt.Errorf("invalid regular expression: %v", err)
		}
	case strings.HasPrefix(d, "domain:"), strings.HasPrefix(d, "full:"), strings.HasPrefix(d, "keyword:"):
		prefix, _, _ := strings.Cut(d, ":")
		if _, err := value(prefix + ":"); err != nil {
			return err
		}
	case strings.HasPrefix(d, "dotless:"):
		if strings.Contains(d[len("dotless:"):], ".") {
			return errors.New(`a "dotless:" substring can't contain a dot`)
		}
	case strings.HasPrefix(d, "geoip:"):
		return errors.New(`"geoip:" entries go in "ip"`)
	default:
		if isIPOrCIDR(d) {
			return errors.New(`IP addresses and CIDRs go in "ip"`)
		}
	}
	return nil
}

// validateIPEntry checks one "ip" entry: geoip:, ext:, an IP or a CIDR.
func validateIPEntry(ip string) error {
	switch {
	case ip == "":
		return errors.New("empty entry")
	case strings.HasPrefix(ip, "geoip:"):
		if strings.TrimLeft(ip[len("geoip:"):], "!") == "" {
			return errors.New("empty geoip category")
		}
		return nil
	case strings.HasPrefix(ip, "ext:"):
		return validateExt(ip)
	case strings.HasPrefix(ip, "geosite:"):
		return errors.New(`"geosite:" entries go in "domain"`)
	case isIPOrCIDR(ip):
		return nil
	}
	return errors.New("not an IP address, CIDR, geoip: or ext: entry")
}

// validateExt checks "ext:<file>:<category>".
func validateExt(s string) error {
	file, code, ok := strings.Cut(s[len("ext:"):], ":")
	if !ok || file == "" || strings.TrimLeft(code, "!") == "" {
		return errors.New(`want "ext:<file>:<category>"`)
	}
	if strings.ContainsAny(file, `/\`) || strings.Contains(file, "..") {
		return errors.New("only a bare file name in the assets directory is allowed")
	}
	return nil
}

func isIPOrCIDR(s string) bool {
	if net.ParseIP(s) != nil {
		return true
	}
	_, _, err := net.ParseCIDR(s)
	return err == nil
}

// canonicalPortList checks a port list like "80,443,1000-2000" and returns it without spaces.
func canonicalPortList(s string) (string, error) {
	var parts []string
	for item := range strings.SplitSeq(s, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			return "", errors.New("empty item")
		}
		from, to, isRange := strings.Cut(item, "-")
		lo, err := parsePortNumber(from)
		if err != nil {
			return "", err
		}
		if !isRange {
			parts = append(parts, strconv.Itoa(lo))
			continue
		}
		hi, err := parsePortNumber(to)
		if err != nil {
			return "", err
		}
		if lo > hi {
			return "", fmt.Errorf("range %d-%d starts after it ends", lo, hi)
		}
		parts = append(parts, fmt.Sprintf("%d-%d", lo, hi))
	}
	return strings.Join(parts, ","), nil
}

func parsePortNumber(s string) (int, error) {
	s = strings.TrimSpace(s)
	n, err := strconv.Atoi(s)
	if err != nil {
		return 0, fmt.Errorf("%q is not a port number", s)
	}
	if n < 1 || n > 65535 {
		return 0, fmt.Errorf("port %d is out of range 1-65535", n)
	}
	return n, nil
}

// portListHas reports whether the canonical port list contains port.
func portListHas(list string, port int) bool {
	for item := range strings.SplitSeq(list, ",") {
		from, to, isRange := strings.Cut(item, "-")
		lo, _ := strconv.Atoi(from)
		hi := lo
		if isRange {
			hi, _ = strconv.Atoi(to)
		}
		if port >= lo && port <= hi {
			return true
		}
	}
	return false
}

// canonicalNetwork checks "tcp", "udp" or both (any order, spaces allowed).
func canonicalNetwork(s string) (string, error) {
	var tcp, udp bool
	for item := range strings.SplitSeq(s, ",") {
		switch strings.ToLower(strings.TrimSpace(item)) {
		case "tcp":
			tcp = true
		case "udp":
			udp = true
		default:
			return "", errors.New(`want "tcp", "udp" or "tcp,udp"`)
		}
	}
	switch {
	case tcp && udp:
		return "tcp,udp", nil
	case tcp:
		return "tcp", nil
	}
	return "udp", nil
}

// routeSpec is what a generated config's routing is built from: the -route-* flags, or a -routing
// file (file set; the -route-* fields are then empty). dpiSocks is -dpi-socks, empty when off.
type routeSpec struct {
	direct, block, dpiSocks, dpi string
	file                         *routingConfig
}

// builtRouting is the routing of a generated config, apart from the DNS hijack rule.
type builtRouting struct {
	outbounds      []any
	rules          []any          // the rules after the DNS hijack rule
	final          map[string]any // the last rule, for what no rule matched
	domainStrategy string
	dnsTag         string // dns.tag to set, if any
}

// build builds the routing of s. proxy is where the tunnel's traffic goes: {"outboundTag":
// "proxy"}, or {"balancerTag": "balancer"} with a dual route.
func (s routeSpec) build(proxy map[string]any) builtRouting {
	if s.file != nil {
		return buildRoutingFile(s.file, defaultGeoTags, proxy, s.dpiSocks)
	}
	outbounds, rules, domainStrategy := buildGeoRouting(s.direct, s.block, s.dpiSocks, s.dpi)
	return builtRouting{
		outbounds:      outbounds,
		rules:          rules,
		final:          withTarget(map[string]any{"type": "field", "network": "tcp,udp"}, proxy),
		domainStrategy: domainStrategy,
	}
}

// withTarget copies target's outboundTag/balancerTag into rule and returns rule.
func withTarget(rule, target map[string]any) map[string]any {
	maps.Copy(rule, target)
	return rule
}

// buildRoutingFile builds the routing of a -routing file:
//   - with "default": "direct", first a rule that keeps Xray's own DNS queries going to proxy
//     (see routingDNSTag), and the final rule goes to tags.bypass instead of proxy;
//   - each rule in order, split into its domain half and ip half (see the top of this file);
//   - "dpi" rules only with dpiSocks set. Each half is preceded by a copy limited to UDP 443 that
//     goes to tags.block, so QUIC can't slip past the DPI bypass (as with -route-dpi), and all of
//     them carry ruleTags starting with dpiRouteTagPrefix so watchDPIRoute can switch them. A "dpi"
//     rule without conditions takes the built-in defaultRouteDPI domains.
//
// Outbounds are added only for actions some rule uses.
func buildRoutingFile(c *routingConfig, tags geoRoutingTags, proxy map[string]any, dpiSocks string) builtRouting {
	b := builtRouting{domainStrategy: "AsIs"}
	var useBlock, useDPI, useBypass bool

	if c.defaultDirect {
		useBypass = true
		b.dnsTag = routingDNSTag
		b.rules = append(b.rules, withTarget(map[string]any{
			"type":       "field",
			"inboundTag": []string{routingDNSTag},
		}, proxy))
	}

	for _, r := range c.rules {
		if r.action == routeActionDPI && dpiSocks == "" {
			continue
		}
		domain := r.domain
		if r.action == routeActionDPI && !r.hasConditions() {
			domain, _ = parseRouteSpec(defaultRouteDPI)
		}

		// The halves: domain, then ip; a rule with neither is one rule without them.
		type half struct {
			key    string // "domain", "ip" or ""
			values []string
			suffix string // ruleTag suffix of a "dpi" half
		}
		var halves []half
		if len(domain) > 0 {
			halves = append(halves, half{"domain", domain, ""})
		}
		if len(r.ip) > 0 {
			halves = append(halves, half{"ip", r.ip, "-ip"})
		}
		if len(halves) == 0 {
			halves = append(halves, half{})
		}

		base := func(h half) map[string]any {
			rule := map[string]any{"type": "field"}
			if h.key != "" {
				rule[h.key] = slices.Clone(h.values)
			}
			if r.port != "" {
				rule["port"] = r.port
			}
			if r.network != "" {
				rule["network"] = r.network
			}
			if len(r.protocol) > 0 {
				rule["protocol"] = slices.Clone(r.protocol)
			}
			return rule
		}

		var quics, plains []any
		for _, h := range halves {
			rule := base(h)
			if h.key == "ip" {
				b.domainStrategy = "IPIfNonMatch"
			}
			switch r.action {
			case routeActionProxy:
				withTarget(rule, proxy)
			case routeActionDirect:
				rule["outboundTag"] = tags.bypass
				useBypass = true
			case routeActionBlock:
				rule["outboundTag"] = tags.block
				useBlock = true
			case routeActionDPI:
				tag := fmt.Sprintf("%s%d%s", dpiRouteTagPrefix, r.num, h.suffix)
				// The QUIC copy only if the rule can match UDP 443 at all.
				if (r.network == "" || strings.Contains(r.network, "udp")) && (r.port == "" || portListHas(r.port, 443)) {
					quic := base(h)
					quic["network"] = "udp"
					quic["port"] = "443"
					quic["outboundTag"] = tags.block
					quic["ruleTag"] = tag + "-quic"
					quics = append(quics, quic)
					useBlock = true
				}
				rule["outboundTag"] = tags.dpi
				rule["ruleTag"] = tag
				useDPI = true
			}
			plains = append(plains, rule)
		}
		b.rules = append(b.rules, quics...)
		b.rules = append(b.rules, plains...)
	}

	simple := func(tag, protocol string) map[string]any {
		return map[string]any{"tag": tag, "protocol": protocol, "settings": map[string]any{}}
	}
	if useBlock {
		b.outbounds = append(b.outbounds, simple(tags.block, "blackhole"))
	}
	if useDPI {
		b.outbounds = append(b.outbounds, buildSocks5Outbound(tags.dpi, dpiSocks, "", ""))
	}
	if useBypass {
		b.outbounds = append(b.outbounds, simple(tags.bypass, "freedom"))
	}

	b.final = map[string]any{"type": "field", "network": "tcp,udp"}
	if c.defaultDirect {
		b.final["outboundTag"] = tags.bypass
	} else {
		withTarget(b.final, proxy)
	}
	return b
}

// routingConflicts returns the -route-* flags given together with -routing, which replaces them.
func routingConflicts(routeDirect, routeBlock, routeDPI string) []string {
	var names []string
	for _, f := range []namedFlag{
		{"-route-direct", routeDirect != ""},
		{"-route-block", routeBlock != ""},
		{"-route-dpi", routeDPI != ""},
	} {
		if f.set {
			names = append(names, f.name)
		}
	}
	return names
}

// loadRoutingFlag checks -routing against the flags it replaces and loads it. It returns nil
// without -routing, and with -xray-json, which ignores it (the file isn't read then), and the
// lines to log.
func loadRoutingFlag(path string, xrayJSON bool, routeDirect, routeBlock, routeDPI string) (*routingConfig, []string, error) {
	if path == "" {
		return nil, nil, nil
	}
	if names := routingConflicts(routeDirect, routeBlock, routeDPI); len(names) > 0 {
		return nil, nil, fmt.Errorf("-routing replaces -route-direct/-route-block/-route-dpi: remove %s (or move its entries into the -routing file)", strings.Join(names, ", "))
	}
	if xrayJSON {
		return nil, []string{"warning: -routing is ignored with -xray-json (the config brings its own)"}, nil
	}
	c, err := loadRoutingFile(path)
	if err != nil {
		return nil, nil, fmt.Errorf("Invalid -routing file %s: %v", path, err)
	}
	def := routeActionProxy
	if c.defaultDirect {
		def = routeActionDirect
	}
	return c, []string{fmt.Sprintf("Routing: %s from %s, default %s", plural(len(c.rules), "rule"), path, def)}, nil
}

// routingDPILabel names the "dpi" rules of c for the "DPI route:" log line, "" if there are none.
func routingDPILabel(c *routingConfig) string {
	var parts []string
	for _, r := range c.dpiRules() {
		l := r.label()
		if !r.hasConditions() {
			l += ": YouTube, Discord (built-in list)"
		}
		parts = append(parts, l)
	}
	if len(parts) == 0 {
		return ""
	}
	return "-routing " + strings.Join(parts, ", ")
}
