package xrayconf

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	core "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/transport/internet"
)

// -server-resolve-doh / -server-resolve-ip: the proxy server's domain is looked up through a
// DNS-over-HTTPS server instead of the system resolver, by Xray itself at dial time:
//
//   - the proxy outbound gets streamSettings.sockopt.domainStrategy (see ServerResolveStrategy).
//     internet.DialSystem then resolves the server's domain through Xray's DNS right before the
//     socket is opened. Only the socket's address changes: TLS/REALITY serverName, the WS/XHTTP
//     Host and every other transport setting are built from the outbound's own (domain) address
//     before that, so they stay exactly as without the flag. Hysteria2, mKCP and XHTTP/3 dial
//     through DialSystem too, also when finalmask masks wrap the socket.
//   - Xray's DNS gets one extra server for "full:<server domain>" only: skipFallback keeps it out
//     of the lookups of every other domain, finalQuery keeps the -dns servers (which are queried
//     through the tunnel, the very thing being dialed) out of the server domain's lookup.
//   - If the DoH server doesn't answer in time (see ServerResolveTimeoutMs), the lookup fails,
//     and since the strategy is a UseIP* one, not ForceIP*, DialSystem goes on with the domain
//     itself, which the system resolver looks up: the same as without the flag.
//   - In -link mode the lookup is warmed up as soon as Xray has started (see serverWarmup): the
//     very first DoH query has to open the TCP, TLS and HTTP/2 connection, which a mobile network
//     often can't do within the ordinary timeout, and that first connection to the server is the
//     one that matters most.
//
// Without a bootstrap IP the server is "https+local://...": Xray's DoH client dials it directly
// (not through the tunnel), looking its name up with the system resolver. "dns.hosts" doesn't
// apply there (DialSystem is called without sockopt), so with -server-resolve-ip the server is a
// remote-mode "https://..." one instead, with a tag that a routing rule sends to a freedom
// outbound whose "redirect" points at the IP. The DoH client still does TLS itself, with the
// URL's host name as SNI, so the certificate is checked against that name.

const (
	// serverResolveDNSTag is the -server-resolve-doh DNS server's tag (inbound tag of its queries
	// in routing). serverResolveOutTag is the freedom outbound they go out of with
	// -server-resolve-ip. Neither starts with "direct", "local" or "proxy" (balancer selectors
	// match by prefix).
	serverResolveDNSTag = "server-resolve-dns"
	serverResolveOutTag = "server-resolve-out"

	// ServerResolveTimeoutMs is how long a connection to the proxy server waits for the DoH
	// lookup of its address before the system resolver takes over. It's meant for warm queries,
	// which reuse the open DoH connection (one round trip; answers are cached for their TTL): the
	// cold first query, which also needs the TCP, TLS and HTTP/2 round trips, is the warm-up's
	// (serverResolveWarmupMs). A failed lookup isn't cached; while the DoH server doesn't answer
	// at all, new connections wait this long once (in -link mode, then not at all until it
	// answers again, see ServerResolveDNS), a refused connection fails over at once.
	//
	// In -test-links, which has no warm-up, it's the DoH server's own timeout in Xray's config.
	ServerResolveTimeoutMs = 1500

	// serverResolveWarmupMs bounds the warm-up (see serverWarmup), the cold query included. In
	// -link mode it's also the DoH server's timeoutMs in Xray's config, so any query to it,
	// including one that has to reconnect after the DoH connection was closed, gets this long to
	// fill the cache, while the connection that asked stops waiting after ServerResolveTimeoutMs.
	serverResolveWarmupMs = 4500
)

// ServerResolve is a validated -server-resolve-doh/-server-resolve-ip pair.
type ServerResolve struct {
	url *url.URL // the DoH URL, scheme https
	ip  string   // bootstrap IP of the DoH server, "" if none
}

// ParseServerResolve validates -server-resolve-doh and -server-resolve-ip. It returns nil if
// dohURL is empty (the feature is off; ip is then ignored by the caller with a warning).
func ParseServerResolve(dohURL, ip string) (*ServerResolve, error) {
	dohURL, ip = strings.TrimSpace(dohURL), strings.TrimSpace(ip)
	if dohURL == "" {
		return nil, nil
	}
	u, err := url.Parse(dohURL)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return nil, fmt.Errorf("invalid -server-resolve-doh %q: want an https:// DNS-over-HTTPS URL, e.g. https://dns.example.com/dns-query", dohURL)
	}
	if p := u.Port(); p != "" {
		if _, err := net.LookupPort("tcp", p); err != nil || p == "0" {
			return nil, fmt.Errorf("invalid port in -server-resolve-doh %q", dohURL)
		}
	}
	u.Scheme = "https"
	r := &ServerResolve{url: u}
	if ip != "" {
		parsed := net.ParseIP(strings.TrimSuffix(strings.TrimPrefix(ip, "["), "]"))
		if parsed == nil || parsed.IsUnspecified() {
			return nil, fmt.Errorf("invalid -server-resolve-ip %q: want the IP address of the -server-resolve-doh server", ip)
		}
		r.ip = parsed.String()
	}
	return r, nil
}

// port is the DoH server's port: the URL's, or 443.
func (r *ServerResolve) port() string {
	if p := r.url.Port(); p != "" {
		return p
	}
	return "443"
}

// describe is r for the log: the DoH host and bootstrap IP are public resolver addresses.
func (r *ServerResolve) describe() string {
	s := r.url.Host
	if r.ip != "" {
		s += " via " + net.JoinHostPort(r.ip, r.port())
	}
	return s
}

// ServerResolveStrategy is the sockopt.domainStrategy the proxy outbound dials with. Without
// -dns-query-strategy (or with UseIP) it's UseIPv4v6, not UseIP: DialSystem picks one address at
// random out of everything the lookup returned, so with UseIP an AAAA record could be dialed on a
// network without working IPv6. UseIPv4v6 asks for A records, and for AAAA only if there are none.
func ServerResolveStrategy(queryStrategy string) string {
	switch queryStrategy {
	case "UseIPv4", "UseIPv6":
		return queryStrategy
	}
	return "UseIPv4v6"
}

// serverAddressResolvable reports whether the proxy server address host gets resolved through
// -server-resolve-doh: only a domain, and not the local kernel's own address (-local-address).
func serverAddressResolvable(host string) bool {
	return net.ParseIP(host) == nil && !IsLocalHost(host)
}

// applyResolveStrategy sets streamSettings.sockopt.domainStrategy from cfg.ResolveStrategy.
func applyResolveStrategy(streamSettings map[string]any, cfg *ProxyConfig) {
	if cfg.ResolveStrategy == "" {
		return
	}
	sockopt, _ := streamSettings["sockopt"].(map[string]any)
	if sockopt == nil {
		sockopt = map[string]any{}
		streamSettings["sockopt"] = sockopt
	}
	sockopt["domainStrategy"] = cfg.ResolveStrategy
}

// ResolveDomains returns the distinct server addresses of cfgs that dial with a ResolveStrategy.
func ResolveDomains(cfgs []*ProxyConfig) []string {
	var domains []string
	seen := map[string]bool{}
	for _, c := range cfgs {
		if c.ResolveStrategy == "" || seen[strings.ToLower(c.Address)] {
			continue
		}
		seen[strings.ToLower(c.Address)] = true
		domains = append(domains, c.Address)
	}
	return domains
}

// ApplyServerResolve adds r's DNS server for domains to xcfg's "dns" section (after the servers
// already there, so the first one stays Xray's default for domains no server matches), with
// timeoutMs as its query timeout, and, with a bootstrap IP, the freedom outbound and the routing
// rule (first, so nothing else catches the queries) that take the DoH connection to that IP. It
// does nothing if domains is empty.
func ApplyServerResolve(xcfg map[string]any, r *ServerResolve, domains []string, timeoutMs int) {
	if r == nil || len(domains) == 0 {
		return
	}
	full := make([]string, len(domains))
	for i, d := range domains {
		full[i] = "full:" + d
	}
	u := *r.url
	server := map[string]any{
		"domains":      full,
		"skipFallback": true,
		"finalQuery":   true,
		"timeoutMs":    timeoutMs,
	}
	if r.ip == "" {
		u.Scheme = "https+local"
	} else {
		server["tag"] = serverResolveDNSTag
	}
	server["address"] = u.String()

	dns, _ := xcfg["dns"].(map[string]any)
	if dns == nil {
		dns = map[string]any{}
		xcfg["dns"] = dns
	}
	var servers []any
	switch s := dns["servers"].(type) {
	case []string:
		for _, v := range s {
			servers = append(servers, v)
		}
	case []any:
		servers = append(servers, s...)
	}
	dns["servers"] = append(servers, server)

	if r.ip == "" {
		return
	}
	outbounds, _ := xcfg["outbounds"].([]any)
	xcfg["outbounds"] = append(outbounds, map[string]any{
		"tag":      serverResolveOutTag,
		"protocol": "freedom",
		"settings": map[string]any{"redirect": net.JoinHostPort(r.ip, r.port())},
	})
	routing, _ := xcfg["routing"].(map[string]any)
	if routing == nil {
		routing = map[string]any{}
		xcfg["routing"] = routing
	}
	rules, _ := routing["rules"].([]any)
	routing["rules"] = append([]any{map[string]any{
		"type":        "field",
		"inboundTag":  []string{serverResolveDNSTag},
		"outboundTag": serverResolveOutTag,
	}}, rules...)
}

// Warm-up (-link mode).
//
// The DoH server's timeoutMs in Xray's config is serverResolveWarmupMs: Xray's DNS has no way to
// give one query more time than another, and its HTTP/2 client dials with the context of the
// query that started the dial, so a cold dial is cut off when that query times out. The shorter
// wait of an ordinary connection is ServerResolveDNS's instead: it stands in for Xray's DNS client
// in xray-core's dialer (internet.InitSystemDialer, the same process-wide hook core.New sets) and
// passes every lookup through, except those of the proxy server's domains, which it bounds.
//
// Xray's DNS runs one query per domain and address family at a time (a singleflight) and caches
// the answer, so a connection that comes while the warm-up's query is under way doesn't start a
// query of its own: it waits for the warm-up's answer.

// errServerResolveTimeout is the lookup error of a connection that stopped waiting for DoH; the
// dialer logs it (no address in it) and goes on with the system resolver.
var errServerResolveTimeout = errors.New("server address: no DoH answer in time, using the system resolver")

// ServerResolveDNS is Xray's DNS client as xray-core's dialer sees it with -server-resolve-doh in
// -link mode (see above).
type ServerResolveDNS struct {
	dns.Client // the instance's own (Xray's DNS app)

	domains  map[string]*serverDomain // lower case, no trailing dot
	deadline time.Time                // end of the warm-up
	done     chan struct{}            // closed when the warm-up is over
}

// serverDomain is the state of one proxy server domain resolved through DoH.
type serverDomain struct {
	name     string
	strategy string // sockopt.domainStrategy, see ServerResolveStrategy

	mu sync.Mutex
	// stalled: the last lookup didn't get an answer in time, so connections don't wait for DoH
	// until it answers again. probing: a lookup is under way to find out (one at a time).
	stalled, probing bool
}

func (d *serverDomain) setStalled(v bool) {
	d.mu.Lock()
	d.stalled = v
	d.mu.Unlock()
}

// NewServerWarmup installs ServerResolveDNS for the server domains of cfgs (those with a
// ResolveStrategy) into xray-core's dialer, for server, a new instance (core.New) not yet started.
// The warm-up's time starts now; run it with start once the instance has started. It returns nil,
// and changes nothing, if no domain is resolved through DoH.
func NewServerWarmup(server *core.Instance, cfgs []*ProxyConfig) *ServerResolveDNS {
	client, _ := server.GetFeature(dns.ClientType()).(dns.Client)
	if client == nil {
		return nil
	}
	w := &ServerResolveDNS{
		Client:   client,
		domains:  map[string]*serverDomain{},
		deadline: time.Now().Add(serverResolveWarmupMs * time.Millisecond),
		done:     make(chan struct{}),
	}
	for _, c := range cfgs {
		key := strings.ToLower(strings.TrimSuffix(c.Address, "."))
		if c.ResolveStrategy == "" || w.domains[key] != nil {
			continue
		}
		w.domains[key] = &serverDomain{name: c.Address, strategy: c.ResolveStrategy}
	}
	if len(w.domains) == 0 {
		return nil
	}
	obm, _ := server.GetFeature(outbound.ManagerType()).(outbound.Manager)
	internet.InitSystemDialer(w, obm)
	return w
}

// LookupIP implements dns.Client. A proxy server domain's lookup waits ServerResolveTimeoutMs, or
// while the warm-up is under way, until it's over (its answer is this lookup's, see above). When a
// lookup has timed out, the following ones don't wait at all until DoH answers again: one of them
// at a time still asks, in the background, and its answer, cached, ends that.
func (w *ServerResolveDNS) LookupIP(domain string, option dns.IPOption) ([]net.IP, uint32, error) {
	d := w.domains[strings.ToLower(strings.TrimSuffix(domain, "."))]
	if d == nil {
		return w.Client.LookupIP(domain, option)
	}
	wait := ServerResolveTimeoutMs * time.Millisecond
	select {
	case <-w.done:
	default:
		if left := time.Until(w.deadline); left > wait {
			wait = left
		}
	}
	d.mu.Lock()
	probe := d.stalled
	if probe && d.probing {
		d.mu.Unlock()
		return nil, 0, errServerResolveTimeout
	}
	d.probing = d.probing || probe
	d.mu.Unlock()

	type answer struct {
		ips []net.IP
		ttl uint32
		err error
	}
	ch := make(chan answer, 1)
	start := time.Now()
	go func() {
		ips, ttl, err := w.Client.LookupIP(domain, option)
		d.mu.Lock()
		// An answer, or an error that came quickly (DoH refused, no such record): DoH responds.
		if err == nil || time.Since(start) < ServerResolveTimeoutMs*time.Millisecond {
			d.stalled = false
		}
		if probe {
			d.probing = false
		}
		d.mu.Unlock()
		ch <- answer{ips, ttl, err}
	}()
	if probe {
		return nil, 0, errServerResolveTimeout
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case a := <-ch:
		return a.ips, a.ttl, a.err
	case <-timer.C:
		d.setStalled(true)
		return nil, 0, errServerResolveTimeout
	}
}

// warmUpOptions are the queries xray-core's dialer makes for strategy (internet.LookupForIP),
// in its order: the warm-up asks the same, so they share the query and its cached answer.
func warmUpOptions(strategy string) []dns.IPOption {
	v4, v6 := dns.IPOption{IPv4Enable: true}, dns.IPOption{IPv6Enable: true}
	switch strategy {
	case "UseIPv4":
		return []dns.IPOption{v4}
	case "UseIPv6":
		return []dns.IPOption{v6}
	}
	return []dns.IPOption{v4, v6}
}

// StartWarmUp runs the warm-up in the background: each server domain is looked up through Xray's DNS,
// as a connection to it would be, so the DoH connection is open and the answer cached when the
// first one comes. When it's over (all answered, or serverResolveWarmupMs is up) one line goes to
// logf: serverWarmupOK or serverWarmupFailed, never with an address that was looked up.
func (w *ServerResolveDNS) StartWarmUp(logf func(format string, args ...any)) {
	if w == nil {
		return
	}
	go w.warmUp(logf)
}

// The warm-up's log line, the one the app may parse: the time in ms, and for a failure the reason
// ("<domain>: <error>", several joined by "; "). The domain is the -link server's.
const (
	serverWarmupOK     = "Server address: DoH warm-up done in %d ms"
	serverWarmupFailed = "Server address: DoH warm-up failed in %d ms, falling back to system DNS: %s"
)

func (w *ServerResolveDNS) warmUp(logf func(format string, args ...any)) {
	start := time.Now()
	type result struct {
		d   *serverDomain
		err error
	}
	results := make(chan result, len(w.domains))
	pending := map[*serverDomain]bool{}
	for _, d := range w.domains {
		pending[d] = true
		go func() {
			var err error
			for _, opt := range warmUpOptions(d.strategy) {
				if _, _, err = w.Client.LookupIP(d.name, opt); err == nil {
					break
				}
			}
			results <- result{d, err}
		}()
	}

	var failed []string
	timer := time.NewTimer(time.Until(w.deadline))
	defer timer.Stop()
wait:
	for len(pending) > 0 {
		select {
		case r := <-results:
			delete(pending, r.d)
			if r.err != nil {
				failed = append(failed, r.d.name+": "+warmUpError(r.err))
			}
		case <-timer.C:
			for d := range pending {
				d.setStalled(true)
				failed = append(failed, fmt.Sprintf("%s: no answer in %d ms", d.name, serverResolveWarmupMs))
			}
			break wait
		}
	}
	close(w.done)

	ms := time.Since(start).Milliseconds()
	if len(failed) == 0 {
		logf(serverWarmupOK, ms)
		return
	}
	sort.Strings(failed)
	logf(serverWarmupFailed, ms, strings.Join(failed, "; "))
}

// warmUpError is err, a failed lookup's, for the log line: its innermost cause, which is the
// telling part of Xray's nested "app/dns: ... > ..." errors (they don't carry answers).
func warmUpError(err error) string {
	s := err.Error()
	if i := strings.LastIndex(s, " > "); i >= 0 {
		s = s[i+3:]
	}
	return s
}
