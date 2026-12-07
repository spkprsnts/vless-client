package main

import (
	"fmt"
	"net"
	"net/url"
	"strings"
)

// -server-resolve-doh / -server-resolve-ip: the proxy server's domain is looked up through a
// DNS-over-HTTPS server instead of the system resolver, by Xray itself at dial time:
//
//   - the proxy outbound gets streamSettings.sockopt.domainStrategy (see serverResolveStrategy).
//     internet.DialSystem then resolves the server's domain through Xray's DNS right before the
//     socket is opened. Only the socket's address changes: TLS/REALITY serverName, the WS/XHTTP
//     Host and every other transport setting are built from the outbound's own (domain) address
//     before that, so they stay exactly as without the flag. Hysteria2, mKCP and XHTTP/3 dial
//     through DialSystem too, also when finalmask masks wrap the socket.
//   - Xray's DNS gets one extra server for "full:<server domain>" only: skipFallback keeps it out
//     of the lookups of every other domain, finalQuery keeps the -dns servers (which are queried
//     through the tunnel, the very thing being dialed) out of the server domain's lookup.
//   - If the DoH server doesn't answer (it's tried for serverResolveTimeoutMs, see below), the
//     lookup fails, and since the strategy is a UseIP* one, not ForceIP*, DialSystem goes on
//     with the domain itself, which the system resolver looks up: the same as without the flag.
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

	// serverResolveTimeoutMs bounds one query to the DoH server (Xray's default is 4000). A failed
	// lookup isn't cached, so while the DoH server doesn't answer at all every new connection to
	// the proxy server waits this long (twice with UseIPv4v6, which asks for AAAA after A fails)
	// before the system resolver takes over; a refused connection fails at once. A first query
	// needs the TCP, TLS and HTTP/2 round trips, later ones reuse the connection, and answers are
	// cached for their TTL.
	serverResolveTimeoutMs = 1500
)

// serverResolve is a validated -server-resolve-doh/-server-resolve-ip pair.
type serverResolve struct {
	url *url.URL // the DoH URL, scheme https
	ip  string   // bootstrap IP of the DoH server, "" if none
}

// parseServerResolve validates -server-resolve-doh and -server-resolve-ip. It returns nil if
// dohURL is empty (the feature is off; ip is then ignored by the caller with a warning).
func parseServerResolve(dohURL, ip string) (*serverResolve, error) {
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
	r := &serverResolve{url: u}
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
func (r *serverResolve) port() string {
	if p := r.url.Port(); p != "" {
		return p
	}
	return "443"
}

// describe is r for the log: the DoH host and bootstrap IP are public resolver addresses.
func (r *serverResolve) describe() string {
	s := r.url.Host
	if r.ip != "" {
		s += " via " + net.JoinHostPort(r.ip, r.port())
	}
	return s
}

// serverResolveStrategy is the sockopt.domainStrategy the proxy outbound dials with. Without
// -dns-query-strategy (or with UseIP) it's UseIPv4v6, not UseIP: DialSystem picks one address at
// random out of everything the lookup returned, so with UseIP an AAAA record could be dialed on a
// network without working IPv6. UseIPv4v6 asks for A records, and for AAAA only if there are none.
func serverResolveStrategy(queryStrategy string) string {
	switch queryStrategy {
	case "UseIPv4", "UseIPv6":
		return queryStrategy
	}
	return "UseIPv4v6"
}

// serverAddressResolvable reports whether the proxy server address host gets resolved through
// -server-resolve-doh: only a domain, and not the local kernel's own address (-local-address).
func serverAddressResolvable(host string) bool {
	return net.ParseIP(host) == nil && !isLocalHost(host)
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

// resolveDomains returns the distinct server addresses of cfgs that dial with a ResolveStrategy.
func resolveDomains(cfgs []*ProxyConfig) []string {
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

// applyServerResolve adds r's DNS server for domains to xcfg's "dns" section (after the servers
// already there, so the first one stays Xray's default for domains no server matches) and, with a
// bootstrap IP, the freedom outbound and the routing rule (first, so nothing else catches the
// queries) that take the DoH connection to that IP. It does nothing if domains is empty.
func applyServerResolve(xcfg map[string]any, r *serverResolve, domains []string) {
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
		"timeoutMs":    serverResolveTimeoutMs,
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
