package main

import (
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"context"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/xtls/xray-core/app/observatory"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/extension"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/infra/conf/serial"

	"vless-client/internal/geofilter"
	"vless-client/internal/linktest"
	"vless-client/internal/stats"
	"vless-client/internal/xrayconf"
)

// FileConfig mirrors the CLI flags for use in an optional YAML config file.
// Any flag explicitly passed on the command line overrides the corresponding value here.
type FileConfig struct {
	Link           string `yaml:"link"`
	WG             string `yaml:"wg"`
	WGPrivateKey   string `yaml:"wg_private_key"`
	WGPublicKey    string `yaml:"wg_public_key"`
	WGPresharedKey string `yaml:"wg_preshared_key"`
	WGEndpoint     string `yaml:"wg_endpoint"`
	WGAddress      string `yaml:"wg_address"`
	WGMTU          *int   `yaml:"wg_mtu"`
	WGKeepAlive    *int   `yaml:"wg_keepalive"`
	Listen         string `yaml:"listen"`
	HTTP           string `yaml:"http"`
	DNS            string `yaml:"dns"`
	DNSQuery       string `yaml:"dns_query_strategy"`
	LocalAddress   string `yaml:"local_address"`
	DirectAddress  string `yaml:"direct_address"`
	LocalSocks5    string `yaml:"local_socks5"`
	Socks5Chain    *bool  `yaml:"socks5_chain"`
	HCInterval     *int   `yaml:"hc_interval"`
	HCDestination  string `yaml:"hc_destination"`
	Mux            *int   `yaml:"mux"`
	Debug          *bool  `yaml:"debug"`
	StatsSocket    string `yaml:"stats_socket"`
	ProxyUser      string `yaml:"proxy_user"`
	ProxyPass      string `yaml:"proxy_pass"`
	AssetsPath     string `yaml:"assets_path"`
	RouteDirect    string `yaml:"route_direct"`
	RouteBlock     string `yaml:"route_block"`
	DPISocks       string `yaml:"dpi_socks"`
	RouteDPI       string `yaml:"route_dpi"`
	Routing        string `yaml:"routing"`
	DPICheck       string `yaml:"dpi_check"`
	DPIInterval    *int   `yaml:"dpi_check_interval"`
	FakeDNS        *bool  `yaml:"fakedns"`
	Fragment       string `yaml:"fragment"`
	Noise          string `yaml:"noise"`
	ResolveDoH     string `yaml:"server_resolve_doh"`
	ResolveIP      string `yaml:"server_resolve_ip"`
	TCPUserTimeout *int   `yaml:"tcp_user_timeout"`
	XrayJSON       string `yaml:"xray_json"`
	// XrayJSONAlt accepts the flag's own spelling as the key too.
	XrayJSONAlt string `yaml:"xray-json"`
}

// loadFileConfig reads and parses the YAML config at path. If the file is missing and
// explicit is false (i.e. the caller didn't ask for it via -config), that's not an error —
// it just means no config file is in use.
func loadFileConfig(path string, explicit bool) (*FileConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) && !explicit {
			return nil, nil
		}
		return nil, err
	}
	var cfg FileConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", path, err)
	}
	return &cfg, nil
}

// applyFileConfig fills flag values from the file config, skipping any flag the user
// explicitly set on the command line (those always win).
func applyFileConfig(fc *FileConfig, setFlags map[string]bool, link, wgConfigPath, wgPrivateKey, wgPublicKey, wgPresharedKey, wgEndpoint, wgAddress, listen, httpSep, dnsServers, dnsQueryStrategy, localAddress, directAddress, localSocks5, statsSocket, proxyUser, proxyPass, assetsPath, routeDirect, routeBlock, hcDestination, fragment, dpiSocks, routeDPI, dpiCheck *string, wgMTU, wgKeepAlive, hcInterval, muxConcurrency, dpiCheckInterval, tcpUserTimeout *int, debug, fakeDNS, socks5Chain *bool, xrayJSON, noise, serverResolveDoH, serverResolveIP, routing *string) {
	str := func(name string, dst *string, src string) {
		if !setFlags[name] && src != "" {
			*dst = src
		}
	}
	intp := func(name string, dst *int, src *int) {
		if !setFlags[name] && src != nil {
			*dst = *src
		}
	}
	boolp := func(name string, dst *bool, src *bool) {
		if !setFlags[name] && src != nil {
			*dst = *src
		}
	}

	str("link", link, fc.Link)
	str("wg", wgConfigPath, fc.WG)
	str("wg-private-key", wgPrivateKey, fc.WGPrivateKey)
	str("wg-public-key", wgPublicKey, fc.WGPublicKey)
	str("wg-preshared-key", wgPresharedKey, fc.WGPresharedKey)
	str("wg-endpoint", wgEndpoint, fc.WGEndpoint)
	str("wg-address", wgAddress, fc.WGAddress)
	intp("wg-mtu", wgMTU, fc.WGMTU)
	intp("wg-keepalive", wgKeepAlive, fc.WGKeepAlive)
	str("listen", listen, fc.Listen)
	str("http", httpSep, fc.HTTP)
	str("dns", dnsServers, fc.DNS)
	str("dns-query-strategy", dnsQueryStrategy, fc.DNSQuery)
	str("local-address", localAddress, fc.LocalAddress)
	str("direct-address", directAddress, fc.DirectAddress)
	str("local-socks5", localSocks5, fc.LocalSocks5)
	intp("hc-interval", hcInterval, fc.HCInterval)
	str("hc-destination", hcDestination, fc.HCDestination)
	intp("mux", muxConcurrency, fc.Mux)
	boolp("debug", debug, fc.Debug)
	str("stats-socket", statsSocket, fc.StatsSocket)
	str("proxy-user", proxyUser, fc.ProxyUser)
	str("proxy-pass", proxyPass, fc.ProxyPass)
	str("assets-path", assetsPath, fc.AssetsPath)
	str("route-direct", routeDirect, fc.RouteDirect)
	str("route-block", routeBlock, fc.RouteBlock)
	str("dpi-socks", dpiSocks, fc.DPISocks)
	str("route-dpi", routeDPI, fc.RouteDPI)
	str("routing", routing, fc.Routing)
	str("dpi-check", dpiCheck, fc.DPICheck)
	intp("dpi-check-interval", dpiCheckInterval, fc.DPIInterval)
	boolp("fakedns", fakeDNS, fc.FakeDNS)
	str("fragment", fragment, fc.Fragment)
	intp("tcp-user-timeout", tcpUserTimeout, fc.TCPUserTimeout)
	boolp("socks5-chain", socks5Chain, fc.Socks5Chain)
	str("xray-json", xrayJSON, fc.XrayJSON)
	str("xray-json", xrayJSON, fc.XrayJSONAlt)
	str("noise", noise, fc.Noise)
	str("server-resolve-doh", serverResolveDoH, fc.ResolveDoH)
	str("server-resolve-ip", serverResolveIP, fc.ResolveIP)
}

// namedFlag is a flag's name and whether it was given.
type namedFlag struct {
	name string
	set  bool
}

// xrayJSONIgnored returns the names of the flags in flags that are set: with -xray-json they are
// ignored with a warning.
func xrayJSONIgnored(flags []namedFlag) []string {
	var names []string
	for _, f := range flags {
		if f.set {
			names = append(names, f.name)
		}
	}
	return names
}

// runTestLinksMode validates the -test-* flags, opens the input of flagName (-test-links or
// -test-configs) and runs run (linktest.RunLinks or linktest.RunConfigs) until it's done or SIGINT/SIGTERM
// arrives. Every other mode flag is ignored.
func runTestLinksMode(flagName, path, testURL string, timeoutSec, concurrency, rounds int, opts linktest.Options, debug bool, run func(context.Context, io.Reader, int, linktest.Options, bool) error) {
	if err := validateTestFlags(testURL, timeoutSec, concurrency, rounds); err != nil {
		log.Fatal(err)
	}
	opts.URL = testURL
	opts.Timeout = time.Duration(timeoutSec) * time.Second
	opts.Rounds = rounds

	input := io.Reader(os.Stdin)
	if path != "-" {
		f, err := os.Open(path)
		if err != nil {
			log.Fatalf("Failed to open %s file: %v", flagName, err)
		}
		defer f.Close()
		input = f
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, input, concurrency, opts, debug); err != nil {
		log.Fatal(err)
	}
}

// validateTestFlags checks the -test-* flags shared by -test-links and -test-configs.
func validateTestFlags(testURL string, timeoutSec, concurrency, rounds int) error {
	if u, err := url.Parse(testURL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("Invalid -test-url %q: want an http:// or https:// URL", testURL)
	}
	if timeoutSec <= 0 {
		return fmt.Errorf("Invalid -test-timeout %d: must be positive", timeoutSec)
	}
	if concurrency <= 0 {
		return fmt.Errorf("Invalid -test-concurrency %d: must be positive", concurrency)
	}
	if rounds < linktest.MinRounds || rounds > linktest.MaxRounds {
		return fmt.Errorf("Invalid -test-rounds %d: must be %d to %d", rounds, linktest.MinRounds, linktest.MaxRounds)
	}
	return nil
}

// parseHostPort splits addr into a host and numeric port, exiting with a fatal error that
// names flagName if addr isn't a valid "host:port" or the port isn't numeric.
func parseHostPort(flagName, addr string) (string, int) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		log.Fatalf("Invalid %s %q: %v", flagName, addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		log.Fatalf("Invalid port in %s %q: %v", flagName, addr, err)
	}
	return host, port
}

func main() {
	link := flag.String("link", "", "Proxy link: vless://, trojan://, or hysteria2:// (hy2://)")
	wgConfigPath := flag.String("wg", "", "Path to WireGuard .conf file (overridden by wg-* flags)")
	wgPrivateKey := flag.String("wg-private-key", "", "WireGuard private key")
	wgPublicKey := flag.String("wg-public-key", "", "WireGuard peer public key")
	wgPresharedKey := flag.String("wg-preshared-key", "", "WireGuard preshared key (optional)")
	wgEndpoint := flag.String("wg-endpoint", "", "WireGuard peer endpoint host:port")
	wgAddress := flag.String("wg-address", "", "WireGuard interface addresses, comma-separated (e.g. 10.0.0.2/32)")
	wgMTU := flag.Int("wg-mtu", 0, "WireGuard MTU (optional)")
	wgKeepAlive := flag.Int("wg-keepalive", 0, "WireGuard persistent keepalive in seconds (optional)")
	listen := flag.String("listen", "", "SOCKS5 proxy listen address ip:port (required)")
	httpSep := flag.String("http", "", "HTTP proxy listen address ip:port (optional)")
	dnsServers := flag.String("dns", "8.8.8.8,1.1.1.1", "Comma-separated DNS servers")
	dnsQueryStrategy := flag.String("dns-query-strategy", "", "Xray DNS query strategy: UseIP, UseIPv4 or UseIPv6 (empty = Xray's default, UseIP). Also applies to DNS answered through the SOCKS5 proxy, e.g. UseIPv4 returns no AAAA records")
	localAddress := flag.String("local-address", "", "Override proxy destination to this host:port (local/CDN route)")
	directAddress := flag.String("direct-address", "", "Direct server host:port; enables load balancing between local and direct routes")
	localSocks5 := flag.String("local-socks5", "", "Local SOCKS5 proxy ([user:pass@]host:port). Used as standalone upstream, or instead of the local route if -link and -direct-address are set")
	socks5Chain := flag.Bool("socks5-chain", false, "With -link and -local-socks5: dial the proxy link's own connection through -local-socks5 (VLESS/Trojan-over-SOCKS5) instead of treating it as an alternate route. Add -direct-address for a dual-route version (same server, direct preferred, chained fallback). Not supported for hysteria2")
	hcInterval := flag.Int("hc-interval", 30, "Load balancer health check interval in seconds")
	hcDestination := flag.String("hc-destination", "http://connectivitycheck.gstatic.com/generate_204", "URL probed by the load balancer's health check")
	muxConcurrency := flag.Int("mux", 0, "Enable Mux multiplexing with given concurrency (e.g. 8); 0 disables")
	debug := flag.Bool("debug", false, "Enable xray-core debug logging")
	statsSocket := flag.String("stats-socket", "", "Abstract Unix socket name for stats/status/check (Android/Linux only, e.g. vless-client)")
	proxyUser := flag.String("proxy-user", "", "SOCKS5/HTTP proxy username (optional)")
	proxyPass := flag.String("proxy-pass", "", "SOCKS5/HTTP proxy password (optional)")
	assetsPath := flag.String("assets-path", "", "Directory containing geoip.dat/geosite.dat, required for geosite:/geoip: entries in -route-direct/-route-block (sets XRAY_LOCATION_ASSET)")
	routeDirect := flag.String("route-direct", "", "Comma-separated match entries (geosite:name, geoip:name, plain domain, or CIDR) routed directly, bypassing the tunnel")
	routeBlock := flag.String("route-block", "", "Comma-separated match entries (geosite:name, geoip:name, plain domain, or CIDR) that are blocked entirely")
	dpiSocks := flag.String("dpi-socks", "", "Local SOCKS5 DPI-bypass proxy host:port (e.g. ByeDPI) that -route-dpi traffic is sent through while it can reach -dpi-check; otherwise that traffic goes through the tunnel. Empty = off")
	routeDPI := flag.String("route-dpi", "", "Comma-separated match entries (same syntax as -route-direct) sent through -dpi-socks; empty = built-in YouTube and Discord domain list")
	routingPath := flag.String("routing", "", `Path to a JSON file of ordered routing rules ({"default":"proxy"|"direct","rules":[{"action":"proxy"|"direct"|"block"|"dpi","domain":[...],"ip":[...],"port":"443","network":"udp","protocol":["bittorrent"]}]}), first match wins; replaces -route-direct/-route-block/-route-dpi`)
	dpiCheck := flag.String("dpi-check", "https://www.youtube.com/generate_204", "URL fetched through -dpi-socks to tell whether the DPI-bypass path works; must be a site outside mobile whitelists")
	dpiCheckInterval := flag.Int("dpi-check-interval", 30, "Seconds between -dpi-check probes")
	fakeDNS := flag.Bool("fakedns", false, "Serve synthetic IPs for DNS lookups instead of resolving for real, recovering the domain via sniffing for routing (useful for apps/protocols that resolve via IP before connecting)")
	fragment := flag.String("fragment", "", "Split the TLS ClientHello of direct connections to the server (security=tls/reality): packets,length,delay (e.g. tlshello,100-200,10-20); empty = off")
	noise := flag.String("noise", "", `Send junk UDP packets before the first packet to the server, against DPI of UDP protocols (hysteria2, mKCP, XHTTP over HTTP/3, WireGuard): a JSON array of Xray finalmask noise items, e.g. [{"rand":"10-20","delay":"10-16"}]; empty = off`)
	serverResolveDoH := flag.String("server-resolve-doh", "", "Resolve the -link server's domain through this DNS-over-HTTPS server (https://host/dns-query) instead of the system resolver, falling back to the system resolver if it doesn't answer; SNI and Host are not changed. Empty = off")
	serverResolveIP := flag.String("server-resolve-ip", "", "IP address of the -server-resolve-doh server, so its own name isn't looked up through the system resolver (optional)")
	tcpUserTimeout := flag.Int("tcp-user-timeout", 30, "Seconds without an ACK after which a TCP connection to the server is dropped (TCP_USER_TIMEOUT), so connections left on a dead network fail fast; applies to vless/trojan links, 0 = off")
	xrayJSON := flag.String("xray-json", "", "Path to a ready-made Xray client config (one JSON object, as in Remnawave/Marzban JSON subscriptions) run nearly as is: its outbounds, routing, DNS, observatory and mux are kept, its inbounds, log, api, reverse and metrics are replaced or removed")
	testLinks := flag.String("test-links", "", "Measure the real delay of each proxy link in this file (one per line, - for stdin), print one JSON line per link to stdout and exit")
	testConfigs := flag.String("test-configs", "", "Measure the real delay of the proxy outbound of each Xray config in this JSON array file (- for stdin), print one JSON line per config to stdout and exit")
	testURL := flag.String("test-url", "http://connectivitycheck.gstatic.com/generate_204", "URL requested through each server by -test-links/-test-configs")
	testTimeout := flag.Int("test-timeout", 5, "Timeout of each request of a -test-links/-test-configs check in seconds")
	testRounds := flag.Int("test-rounds", 2, "Timed requests per -test-links/-test-configs check after an untimed warm-up one (1-5); the lowest time is reported")
	testConcurrency := flag.Int("test-concurrency", 8, "Number of -test-links/-test-configs checks run at once")
	configPath := flag.String("config", "config.yaml", "Path to YAML config file (loaded if present; explicit CLI flags override its values)")
	flag.Parse()

	setFlags := map[string]bool{}
	flag.Visit(func(f *flag.Flag) { setFlags[f.Name] = true })

	fileCfg, err := loadFileConfig(*configPath, setFlags["config"])
	if err != nil {
		log.Fatalf("Failed to load config file %s: %v", *configPath, err)
	}
	if fileCfg != nil {
		applyFileConfig(fileCfg, setFlags,
			link, wgConfigPath, wgPrivateKey, wgPublicKey, wgPresharedKey, wgEndpoint, wgAddress,
			listen, httpSep, dnsServers, dnsQueryStrategy, localAddress, directAddress, localSocks5, statsSocket, proxyUser, proxyPass,
			assetsPath, routeDirect, routeBlock, hcDestination, fragment, dpiSocks, routeDPI, dpiCheck,
			wgMTU, wgKeepAlive, hcInterval, muxConcurrency, dpiCheckInterval, tcpUserTimeout, debug, fakeDNS, socks5Chain, xrayJSON,
			noise, serverResolveDoH, serverResolveIP, routingPath)
		log.Printf("Loaded config file %s", *configPath)
	}

	if *testLinks != "" && *testConfigs != "" {
		log.Fatal("-test-links and -test-configs cannot be used together")
	}
	testMode := *testLinks != "" || *testConfigs != ""
	if *listen == "" && !testMode {
		log.Fatal("-listen is required")
	}

	if *assetsPath != "" {
		if err := os.Setenv("XRAY_LOCATION_ASSET", *assetsPath); err != nil {
			log.Fatalf("Failed to set XRAY_LOCATION_ASSET: %v", err)
		}
	}

	queryStrategy, err := xrayconf.NormalizeQueryStrategy(*dnsQueryStrategy)
	if err != nil {
		log.Fatal(err)
	}
	fragmentMask, err := xrayconf.ParseFragment(*fragment)
	if err != nil {
		log.Fatal(err)
	}
	if fragmentMask != nil && *link == "" && !testMode && *xrayJSON == "" {
		log.Println("warning: -fragment only applies to -link (vless/trojan) and will be ignored")
	}
	noiseMask, err := xrayconf.ParseNoise(*noise)
	if err != nil {
		log.Fatal(err)
	}
	wgMode := *wgConfigPath != "" || (*wgPrivateKey != "" && *wgPublicKey != "" && *wgEndpoint != "")
	if noiseMask != nil && *link == "" && !wgMode && !testMode && *xrayJSON == "" {
		log.Println("warning: -noise only applies to -link and -wg and will be ignored")
	}
	resolve, err := xrayconf.ParseServerResolve(*serverResolveDoH, *serverResolveIP)
	if err != nil {
		log.Fatal(err)
	}
	if resolve == nil && strings.TrimSpace(*serverResolveIP) != "" {
		log.Println("warning: -server-resolve-ip has no effect without -server-resolve-doh and will be ignored")
	}
	if resolve != nil && *link == "" && !testMode && *xrayJSON == "" {
		log.Println("warning: -server-resolve-doh only applies to -link and will be ignored")
	}

	var dnsList []string
	for s := range strings.SplitSeq(*dnsServers, ",") {
		if s = strings.TrimSpace(s); s != "" {
			dnsList = append(dnsList, s)
		}
	}

	if testMode {
		opts := linktest.Options{
			DNS:           dnsList,
			QueryStrategy: queryStrategy,
			Fragment:      fragmentMask,
			Noise:         noiseMask,
			ServerResolve: resolve,
		}
		if *testConfigs != "" {
			// A config brings its own transport and DNS settings: -fragment, -noise and
			// -server-resolve-doh are not added to it.
			opts.Fragment, opts.Noise, opts.ServerResolve = nil, nil, nil
			runTestLinksMode("-test-configs", *testConfigs, *testURL, *testTimeout, *testConcurrency, *testRounds, opts, *debug, linktest.RunConfigs)
		} else {
			runTestLinksMode("-test-links", *testLinks, *testURL, *testTimeout, *testConcurrency, *testRounds, opts, *debug, linktest.RunLinks)
		}
		return
	}

	routingCfg, routingNotes, err := loadRoutingFlag(*routingPath, *xrayJSON != "", *routeDirect, *routeBlock, *routeDPI)
	if err != nil {
		log.Fatal(err)
	}
	for _, n := range routingNotes {
		log.Println(n)
	}

	if *xrayJSON != "" {
		// The config brings its own outbounds, so every flag that builds one conflicts with it.
		conflicts := []struct {
			name string
			set  bool
		}{
			{"-link", *link != ""},
			{"-wg", *wgConfigPath != ""},
			{"-wg-private-key", *wgPrivateKey != ""},
			{"-wg-public-key", *wgPublicKey != ""},
			{"-wg-preshared-key", *wgPresharedKey != ""},
			{"-wg-endpoint", *wgEndpoint != ""},
			{"-wg-address", *wgAddress != ""},
			{"-wg-mtu", *wgMTU != 0},
			{"-wg-keepalive", *wgKeepAlive != 0},
			{"-local-socks5", *localSocks5 != ""},
			{"-local-address", *localAddress != ""},
			{"-direct-address", *directAddress != ""},
			{"-socks5-chain", *socks5Chain},
		}
		for _, c := range conflicts {
			if c.set {
				log.Fatalf("-xray-json cannot be used together with %s", c.name)
			}
		}
		// The config's own routing, transport, DNS and balancers take their place.
		for _, name := range xrayJSONIgnored([]namedFlag{
			{"-route-direct", *routeDirect != ""},
			{"-route-block", *routeBlock != ""},
			{"-fragment", fragmentMask != nil},
			{"-noise", noiseMask != nil},
			{"-server-resolve-doh", resolve != nil},
			{"-mux", *muxConcurrency != 0},
			{"-hc-interval", *hcInterval != 30},
			{"-hc-destination", *hcDestination != "http://connectivitycheck.gstatic.com/generate_204"},
		}) {
			log.Printf("warning: %s is ignored with -xray-json (the config brings its own)", name)
		}
		if *tcpUserTimeout < 0 {
			log.Fatalf("Invalid -tcp-user-timeout %d: must not be negative", *tcpUserTimeout)
		}
	}

	// dpiSocksAddr stays empty (and the generated config unchanged) unless -dpi-socks is set.
	var dpiSocksAddr, routeDPIList string
	if *dpiSocks != "" {
		parseHostPort("-dpi-socks", *dpiSocks)
		if u, err := url.Parse(*dpiCheck); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			log.Fatalf("Invalid -dpi-check %q: want an http:// or https:// URL", *dpiCheck)
		}
		if *dpiCheckInterval <= 0 {
			log.Fatalf("Invalid -dpi-check-interval %d: must be positive", *dpiCheckInterval)
		}
		dpiSocksAddr = *dpiSocks
		routeDPIList = *routeDPI
		label := routeDPIList
		if domains, ips := xrayconf.ParseRouteSpec(routeDPIList); len(domains) == 0 && len(ips) == 0 {
			routeDPIList, label = xrayconf.DefaultRouteDPI, "YouTube, Discord (built-in list)"
		}
		if routingCfg != nil {
			routeDPIList = ""
			if label = xrayconf.RoutingDPILabel(routingCfg); label == "" {
				// Nothing to send through it: no dpi-out, no checks.
				dpiSocksAddr = ""
				log.Println(`warning: -dpi-socks has no effect: the -routing file has no enabled "dpi" rules`)
			}
		}
		if dpiSocksAddr != "" {
			log.Printf("DPI route: %s for %s (check %s every %ds)", dpiSocksAddr, label, *dpiCheck, *dpiCheckInterval)
		}
	} else if *routeDPI != "" {
		log.Println("warning: -route-dpi has no effect without -dpi-socks and will be ignored")
	} else if routingCfg != nil && len(routingCfg.DPIRules()) > 0 {
		log.Println(`warning: the -routing file's "dpi" rules have no effect without -dpi-socks and are skipped`)
	}
	route := xrayconf.RouteSpec{Direct: *routeDirect, Block: *routeBlock, DPISocks: dpiSocksAddr, DPI: routeDPIList, File: routingCfg}

	var parsedLocalSocks5, localSocks5User, localSocks5Pass string
	if *localSocks5 != "" {
		parsedLocalSocks5 = *localSocks5
		if parts := strings.SplitN(parsedLocalSocks5, "@", 2); len(parts) == 2 {
			parsedLocalSocks5 = parts[1]
			creds := strings.SplitN(parts[0], ":", 2)
			localSocks5User = creds[0]
			if len(creds) == 2 {
				localSocks5Pass = creds[1]
			}
		}
	}

	var jsonConfig []byte
	// resolveCfgs are the -link configs, for the -server-resolve-doh warm-up.
	var resolveCfgs []*xrayconf.ProxyConfig
	// dualOutbound is true whenever the generated config ends up with a "local"/"direct"
	// balancer topology (any dual-route mode below), so the observatory-status goroutine and
	// the stats socket's outbound list can be driven by the same decision instead of each
	// re-deriving it from flags on their own.
	var dualOutbound bool

	// proxyTags are the outbounds whose traffic the stats socket counts.
	proxyTags := []string{"proxy"}

	// Determine mode based on flags (flags > file > link)
	useWgFlags := *wgPrivateKey != "" && *wgPublicKey != "" && *wgEndpoint != ""

	if *xrayJSON != "" {
		// Mode 0: a ready-made Xray config (conflicting flags were rejected above)
		raw, err := os.ReadFile(*xrayJSON)
		if err != nil {
			log.Fatalf("Failed to read -xray-json file: %v", err)
		}
		res, err := xrayconf.PrepareXrayJSONConfig(raw, xrayconf.XrayJSONOptions{
			Listen:         *listen,
			HTTP:           *httpSep,
			User:           *proxyUser,
			Pass:           *proxyPass,
			FakeDNS:        *fakeDNS,
			Debug:          *debug,
			DNS:            dnsList,
			QueryStrategy:  queryStrategy,
			DPISocks:       dpiSocksAddr,
			RouteDPI:       routeDPIList,
			TCPUserTimeout: *tcpUserTimeout,
		})
		if err != nil {
			log.Fatalf("xray-json: %v", err)
		}
		for _, w := range res.Warnings {
			log.Printf("xray-json: warning: %s", w)
		}
		dnsExplicit := setFlags["dns"] || (fileCfg != nil && fileCfg.DNS != "")
		if res.DNSFromConfig && dnsExplicit {
			log.Println("xray-json: the config has its own \"dns\" section, -dns is ignored")
		}
		if res.QueryStrategyFromConfig && queryStrategy != "" {
			log.Println("xray-json: the config sets its own dns.queryStrategy, -dns-query-strategy is ignored")
		}
		// Only a summary: the config itself carries keys and passwords.
		balancers := "no"
		if res.Balancers > 0 {
			balancers = fmt.Sprintf("yes (%d)", res.Balancers)
		}
		log.Printf("Using Xray config from %s: %d outbounds, default %q, balancers: %s", *xrayJSON, res.Outbounds, res.DefaultTag, balancers)
		jsonConfig = res.Config
		proxyTags = res.ProxyTags
	} else if useWgFlags {
		// Mode 1: WireGuard from flags (highest priority)
		log.Println("Using WireGuard config from flags")

		var addrs []string
		if *wgAddress != "" {
			for addr := range strings.SplitSeq(*wgAddress, ",") {
				addrs = append(addrs, strings.TrimSpace(addr))
			}
		}

		iface := &xrayconf.WireGuardInterfaceConfig{
			PrivateKey: *wgPrivateKey,
			Address:    addrs,
			MTU:        *wgMTU,
		}
		peer := &xrayconf.WireGuardPeerConfig{
			PublicKey:    *wgPublicKey,
			PresharedKey: *wgPresharedKey,
			Endpoint:     *wgEndpoint,
			KeepAlive:    *wgKeepAlive,
		}
		jsonConfig, err = xrayconf.BuildWireGuardXrayConfig(iface, peer, *listen, *httpSep, dnsList, queryStrategy, *debug, *proxyUser, *proxyPass, route, *fakeDNS, noiseMask)
		if err != nil {
			log.Fatal("Failed to build WireGuard Xray configuration from flags:", err)
		}
	} else if *wgConfigPath != "" {
		// Mode 2: WireGuard from config file
		log.Printf("Using WireGuard config from %s", *wgConfigPath)
		iface, peer, err := xrayconf.ParseWireGuardConfig(*wgConfigPath)
		if err != nil {
			log.Fatalf("Failed to parse WireGuard config %s: %v", *wgConfigPath, err)
		}
		jsonConfig, err = xrayconf.BuildWireGuardXrayConfig(iface, peer, *listen, *httpSep, dnsList, queryStrategy, *debug, *proxyUser, *proxyPass, route, *fakeDNS, noiseMask)
		if err != nil {
			log.Fatal("Failed to build WireGuard Xray configuration from file:", err)
		}
	} else if *link != "" {
		// Mode 3: vless/trojan/hysteria2 from link
		cfg, err := xrayconf.ParseProxyLink(*link)
		if err != nil {
			log.Fatal("Failed to parse proxy link:", err)
		}
		if cfg.Protocol == "hysteria2" && *muxConcurrency > 0 {
			log.Println("warning: -mux is not applicable to hysteria2 and will be ignored")
		}
		if cfg.Params["allowInsecure"] != "" || cfg.Params["insecure"] != "" {
			log.Println(`warning: "allowInsecure"/"insecure" is no longer supported by this xray-core build and is ignored; use "pinnedPeerCertSha256" instead`)
		}
		// Lock in the TLS SNI from the link's own address before -local-address/-direct-address
		// can override cfg.Address for routing. Otherwise, a link with no explicit sni= param
		// would end up sending the tunnel/CDN address as SNI instead of the real server's,
		// breaking the TLS handshake against the real server's certificate.
		if cfg.Params["sni"] == "" {
			cfg.Params["sni"] = cfg.Address
		}
		var cfgs []*xrayconf.ProxyConfig
		var chainDualRoute bool

		if *socks5Chain {
			if cfg.Protocol == "hysteria2" {
				log.Fatal("-socks5-chain is not supported for hysteria2 (its QUIC dialer can't chain through a SOCKS5 hop)")
			}
			if parsedLocalSocks5 == "" {
				log.Fatal("-socks5-chain requires -local-socks5 to be set")
			}
			if _, _, err := net.SplitHostPort(parsedLocalSocks5); err != nil {
				log.Fatalf("Invalid -local-socks5 %q: %v", *localSocks5, err)
			}
			if *directAddress != "" {
				// Dual route: always reach the same server, preferring a direct connection
				// and falling back to the same address dialed through -local-socks5 (chained)
				// if the direct path is unreachable.
				chainDualRoute = true
				dualOutbound = true
				if *localAddress != "" {
					log.Fatal("-local-address cannot be used together with -socks5-chain and -direct-address")
				}
				host, port := parseHostPort("-direct-address", *directAddress)
				cfg.Address = host
				cfg.Port = port
				cfgs = []*xrayconf.ProxyConfig{cfg}
				log.Printf("Using load balancer: direct route to %s:%d, SOCKS5-chained (%s) route to the same address", host, port, parsedLocalSocks5)
			} else {
				if *localAddress != "" {
					host, port := parseHostPort("-local-address", *localAddress)
					cfg.Address = host
					cfg.Port = port
				}
				cfgs = []*xrayconf.ProxyConfig{cfg}
				log.Printf("Using %s chained through local SOCKS5 %s", cfg.Protocol, parsedLocalSocks5)
			}
		} else if parsedLocalSocks5 != "" {
			if *directAddress == "" {
				log.Fatal("When used with -link, -local-socks5 requires -direct-address to be specified for load balancing")
			}
			if *localAddress != "" {
				log.Fatal("-local-socks5 and -local-address cannot be used together")
			}
			if _, _, err := net.SplitHostPort(parsedLocalSocks5); err != nil {
				log.Fatalf("Invalid -local-socks5 %q: %v", *localSocks5, err)
			}
			host, port := parseHostPort("-direct-address", *directAddress)
			cfg.Address = host
			cfg.Port = port
			cfgs = []*xrayconf.ProxyConfig{cfg}
			dualOutbound = true
			log.Printf("Using load balancer: SOCKS5 local route %s, %s direct route %s:%d", parsedLocalSocks5, cfg.Protocol, host, port)
		} else {
			if *localAddress != "" {
				host, port := parseHostPort("-local-address", *localAddress)
				cfg.Address = host
				cfg.Port = port
			}

			cfgs = []*xrayconf.ProxyConfig{cfg}

			if *directAddress != "" {
				host, port := parseHostPort("-direct-address", *directAddress)
				cfg2, err := xrayconf.ParseProxyLink(*link)
				if err != nil {
					log.Fatal("Failed to parse proxy link for direct config:", err)
				}
				if cfg2.Params["sni"] == "" {
					cfg2.Params["sni"] = cfg2.Address
				}
				cfg2.Address = host
				cfg2.Port = port
				cfgs = append(cfgs, cfg2)
				dualOutbound = true
				log.Printf("Using %s with load balancer: local route %s:%d, direct route %s:%d", cfg.Protocol, cfg.Address, cfg.Port, host, port)
			} else {
				log.Printf("Using %s config from link", cfg.Protocol)
			}
		}

		if *tcpUserTimeout < 0 {
			log.Fatalf("Invalid -tcp-user-timeout %d: must not be negative", *tcpUserTimeout)
		}
		// Same rule as -fragment below, minus the socks5-chain exclusion: the dialerProxy
		// outbound still carries the setting alongside dialerProxy.
		for _, c := range cfgs {
			if !xrayconf.IsLocalHost(c.Address) {
				c.TCPUserTimeout = *tcpUserTimeout
			}
		}

		for _, w := range xrayconf.ApplyDirectDialOptions(cfgs, *socks5Chain && !chainDualRoute, xrayconf.DirectDialOptions{
			Fragment:      fragmentMask,
			Noise:         noiseMask,
			Resolve:       resolve,
			QueryStrategy: queryStrategy,
		}) {
			log.Println(w)
		}

		resolveCfgs = cfgs
		jsonConfig, err = xrayconf.BuildXrayConfig(cfgs, parsedLocalSocks5, localSocks5User, localSocks5Pass, *listen, *httpSep, dnsList, queryStrategy, *debug, *hcInterval, *muxConcurrency, *proxyUser, *proxyPass, route, *hcDestination, *fakeDNS, *socks5Chain, chainDualRoute, resolve)
		if err != nil {
			log.Fatal("Failed to build Xray configuration:", err)
		}
	} else if parsedLocalSocks5 != "" {
		// Mode 4: Standalone SOCKS5 proxy
		log.Printf("Using standalone SOCKS5 upstream from %s", parsedLocalSocks5)
		_, _, err := net.SplitHostPort(parsedLocalSocks5)
		if err != nil {
			log.Fatalf("Invalid -local-socks5 %q: %v", *localSocks5, err)
		}
		jsonConfig, err = xrayconf.BuildSocks5XrayConfig(parsedLocalSocks5, localSocks5User, localSocks5Pass, *listen, *httpSep, dnsList, queryStrategy, *debug, *proxyUser, *proxyPass, route, *fakeDNS)
		if err != nil {
			log.Fatal("Failed to build SOCKS5 Xray configuration:", err)
		}
	} else {
		log.Fatal("No configuration provided. Use -link (vless/trojan/hysteria2), -wg (for WireGuard file), wg-* flags, -local-socks5 or -xray-json.")
	}

	// Drop geo entries naming categories the installed geo files lack, so one such rule doesn't
	// keep the whole config from loading. Nothing changes when every category is there.
	jsonConfig, geoReport, err := geofilter.Apply(jsonConfig, geofilter.FileCodes)
	if err != nil {
		log.Fatal(err)
	}
	for _, w := range geoReport.Warnings() {
		log.Println(w)
	}
	// The one machine-readable line for the app.
	if line := geoReport.AppLine(); line != "" {
		log.Println(line)
	}

	// Load config using serial.LoadJSONConfig (requires io.Reader)
	config, err := serial.LoadJSONConfig(strings.NewReader(string(jsonConfig)))
	if err != nil {
		log.Fatal("Failed to load configuration:", err)
	}

	server, err := core.New(config)
	if err != nil {
		log.Fatal("Failed to create Xray instance:", err)
	}
	// -server-resolve-doh: from here on the first connections to the server wait for the warm-up
	// (at most serverResolveWarmupMs) instead of falling back to the system resolver early.
	var warmup *xrayconf.ServerResolveDNS
	if resolve != nil {
		warmup = xrayconf.NewServerWarmup(server, resolveCfgs)
	}

	if err := server.Start(); err != nil {
		log.Fatal("Failed to start Xray:", err)
	}
	warmup.StartWarmUp(log.Printf)

	if *httpSep != "" {
		log.Printf("Xray started -> SOCKS5 on %s, HTTP on %s", *listen, *httpSep)
	} else {
		log.Printf("Xray started -> proxy on %s", *listen)
	}

	if dualOutbound {
		go func() {
			prev := ""
			ticker := time.NewTicker(5 * time.Second)
			defer ticker.Stop()
			for range ticker.C {
				feat := server.GetFeature(extension.ObservatoryType())
				obs, ok := feat.(extension.Observatory)
				if !ok {
					continue
				}
				result, err := obs.GetObservation(context.Background())
				if err != nil {
					continue
				}
				or, ok := result.(*observatory.ObservationResult)
				if !ok {
					continue
				}
				statuses := or.GetStatus()
				if len(statuses) == 0 {
					if prev != "pending" {
						log.Println("active route: pending (waiting for first check)")
						prev = "pending"
					}
					continue
				}

				// Mirror balancer logic: direct if alive, else fallback to local.
				alive := make(map[string]int64) // tag → delay
				for _, s := range statuses {
					if s.GetAlive() {
						alive[s.GetOutboundTag()] = s.GetDelay()
					}
				}
				active := "local" // fallback
				if d, ok := alive["direct"]; ok {
					_ = d
					active = "direct"
				}

				if active != prev {
					switch active {
					case "direct":
						log.Printf("active route: direct (delay %dms)", alive["direct"])
					case "local":
						if d, ok := alive["local"]; ok {
							log.Printf("active route: local (delay %dms, direct unreachable)", d)
						} else {
							log.Println("active route: local (fallback, both unreachable)")
						}
					}
					prev = active
				}
			}
		}()
	}

	if dpiSocksAddr != "" {
		on, off, err := xrayconf.DPIRouterConfigs(config)
		if err != nil {
			log.Fatal("DPI route: ", err)
		}
		r, ok := server.GetFeature(routing.RouterType()).(routing.Router)
		if !ok {
			log.Fatal("DPI route: Xray router is not available")
		}
		go xrayconf.WatchDPIRoute(r, dpiSocksAddr, *dpiCheck, time.Duration(*dpiCheckInterval)*time.Second, on, off)
	}

	// dpi-out is left out on purpose: it never carries tunnel traffic.
	outboundTags := proxyTags
	if dualOutbound {
		outboundTags = []string{"local", "direct"}
	}
	stats.Start(*statsSocket, server, outboundTags, dualOutbound)

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
	<-sigChan

	server.Close()
	log.Println("Xray stopped")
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
func loadRoutingFlag(path string, xrayJSON bool, routeDirect, routeBlock, routeDPI string) (*xrayconf.RoutingConfig, []string, error) {
	if path == "" {
		return nil, nil, nil
	}
	if names := routingConflicts(routeDirect, routeBlock, routeDPI); len(names) > 0 {
		return nil, nil, fmt.Errorf("-routing replaces -route-direct/-route-block/-route-dpi: remove %s (or move its entries into the -routing file)", strings.Join(names, ", "))
	}
	if xrayJSON {
		return nil, []string{"warning: -routing is ignored with -xray-json (the config brings its own)"}, nil
	}
	c, err := xrayconf.LoadRoutingFile(path)
	if err != nil {
		return nil, nil, fmt.Errorf("Invalid -routing file %s: %v", path, err)
	}
	def, rules := "proxy", fmt.Sprintf("%d rules", len(c.Rules))
	if c.DefaultDirect {
		def = "direct"
	}
	if len(c.Rules) == 1 {
		rules = "1 rule"
	}
	return c, []string{fmt.Sprintf("Routing: %s from %s, default %s", rules, path, def)}, nil
}
