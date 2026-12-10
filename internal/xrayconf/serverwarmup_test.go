package xrayconf

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	core "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/infra/conf/serial"

	"vless-client/internal/testutil"
)

// answeringDoH is a DNS-over-HTTPS server without TLS (h2c, which Xray's "h2c+local://" client
// speaks), so a test can get a real answer through it: A queries get answer, AAAA ones nothing.
// The first request is answered after firstDelay, as a cold DoH connection over a slow network
// would be.
type answeringDoH struct {
	port     int
	aQueries atomic.Int32
}

func startAnsweringDoH(t *testing.T, answer net.IP, firstDelay time.Duration) *answeringDoH {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &answeringDoH{port: ln.Addr().(*net.TCPAddr).Port}
	var first sync.Once
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		first.Do(func() { time.Sleep(firstDelay) })
		query, err := io.ReadAll(r.Body)
		resp, isA, ok := dnsAnswer(query, answer)
		if err != nil || !ok {
			http.Error(w, "bad query", http.StatusBadRequest)
			return
		}
		if isA {
			f.aQueries.Add(1)
		}
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(resp)
	})}
	srv.Protocols = new(http.Protocols)
	srv.Protocols.SetUnencryptedHTTP2(true)
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return f
}

// dnsAnswer builds the response to query, a DNS message with one question: for type A one
// record with ip (TTL 300), otherwise no records.
func dnsAnswer(query []byte, ip net.IP) (resp []byte, isA, ok bool) {
	if len(query) < 12 || binary.BigEndian.Uint16(query[4:]) != 1 {
		return nil, false, false
	}
	end := 12
	for end < len(query) && query[end] != 0 {
		end += int(query[end]) + 1
	}
	end += 5 // the root label, QTYPE, QCLASS
	if end > len(query) {
		return nil, false, false
	}
	isA = binary.BigEndian.Uint16(query[end-4:]) == 1
	resp = append([]byte{}, query[:2]...) // ID
	resp = append(resp, 0x81, 0x80, 0, 1) // response, RD, RA, NOERROR; QDCOUNT 1
	if isA {
		resp = append(resp, 0, 1)
	} else {
		resp = append(resp, 0, 0)
	}
	resp = append(resp, 0, 0, 0, 0) // NSCOUNT, ARCOUNT
	resp = append(resp, query[12:end]...)
	if isA {
		resp = append(resp, 0xc0, 12, 0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4) // name at 12, A, IN, TTL 300
		resp = append(resp, ip.To4()...)
	}
	return resp, isA, true
}

// warmupInstance is an Xray instance as -link mode runs one with -server-resolve-doh: one
// outbound to the VLESS server on 127.0.0.1:port under the name host, the warm-up installed
// before Start and started after it (started: when; lines: its log line).
type warmupInstance struct {
	server  *core.Instance
	warmup  *ServerResolveDNS
	started time.Time
	lines   chan string
}

// startWarmupInstance starts a warmupInstance. dohAddress, if set, replaces the DoH server's
// address in Xray's config (for h2c).
func startWarmupInstance(t *testing.T, uuid, host string, port int, r *ServerResolve, dohAddress string) *warmupInstance {
	t.Helper()
	cfg, err := ParseProxyLink(fmt.Sprintf("vless://%s@%s:%d?security=none&type=tcp&encryption=none", uuid, host, port))
	if err != nil {
		t.Fatal(err)
	}
	// Set directly: main leaves -local-address ("localhost") alone, the hanging test uses it.
	cfg.ResolveStrategy = ServerResolveStrategy("")
	// -dns is never asked for the server's domain (finalQuery), so this one isn't either.
	xcfg := map[string]any{"dns": BuildDNS([]string{"192.0.2.1"}, ""), "outbounds": []any{BuildOutbound(cfg, "proxy", 0)}}
	ApplyServerResolve(xcfg, r, ResolveDomains([]*ProxyConfig{cfg}), serverResolveWarmupMs)
	if dohAddress != "" {
		servers := xcfg["dns"].(map[string]any)["servers"].([]any)
		servers[len(servers)-1].(map[string]any)["address"] = dohAddress
	}
	xcfg["log"] = map[string]any{"loglevel": "none", "access": "none"}
	config, err := serial.LoadJSONConfig(strings.NewReader(testutil.MustJSON(t, xcfg)))
	if err != nil {
		t.Fatal(err)
	}
	config.App = WithoutLogApp(config.App)

	// The warm-up sets xray-core's process-wide dialer. Nothing else in this package's tests runs
	// alongside (no -test-links checks here, which take linktest's instance lock for that).
	server, err := core.New(config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	w := NewServerWarmup(server, []*ProxyConfig{cfg})
	if w == nil {
		t.Fatal("no warm-up for a domain resolved through DoH")
	}
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	inst := &warmupInstance{server: server, warmup: w, lines: make(chan string, 4)}
	inst.started = time.Now()
	w.StartWarmUp(func(format string, args ...any) { inst.lines <- fmt.Sprintf(format, args...) })
	if d := time.Since(inst.started); d > 100*time.Millisecond {
		t.Errorf("starting the warm-up took %v: it must not hold up the start", d)
	}
	return inst
}

// get makes one HTTP request to url through the instance's proxy outbound, on a new connection.
func (inst *warmupInstance) get(url string) error {
	client := &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dest, err := xnet.ParseDestination(network + ":" + addr)
			if err != nil {
				return nil, err
			}
			return core.Dial(ctx, inst.server, dest)
		},
	}}
	resp, err := client.Get(url)
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}

// line waits for the warm-up's log line.
func (inst *warmupInstance) line(t *testing.T) string {
	t.Helper()
	select {
	case l := <-inst.lines:
		return l
	case <-time.After(serverResolveWarmupMs*time.Millisecond + 5*time.Second):
		t.Fatal("no warm-up log line")
		return ""
	}
}

// TestServerWarmupColdDoH: the DoH server takes longer to answer its first query than the
// ordinary timeout, as a cold connection over a mobile network does. The warm-up gets the answer,
// the first connection waits for it instead of going to the system resolver (which can't resolve
// the server's .invalid domain, so a fallback would fail the request), and the next one is
// answered from the cache.
func TestServerWarmupColdDoH(t *testing.T) {
	const uuid = "b831381d-6324-4d53-ad4f-8cda48b30811"
	const host = "vpn.warmup.invalid"
	port := testutil.StartVLESSServer(t, uuid)
	target, _ := testutil.DelayServer(t, testutil.MeasurableDelay)
	cold := ServerResolveTimeoutMs*time.Millisecond + time.Second
	doh := startAnsweringDoH(t, net.IPv4(127, 0, 0, 1), cold)

	systemDNS := recordSystemDNS(t)

	r := mustResolve(t, fmt.Sprintf("https://127.0.0.1:%d/dns-query", doh.port), "")
	inst := startWarmupInstance(t, uuid, host, port, r, fmt.Sprintf("h2c+local://127.0.0.1:%d/dns-query", doh.port))

	// Right away, as an app's first connection through the just started proxy.
	if err := inst.get(target.URL); err != nil {
		t.Fatalf("first connection: %v; want it to wait for the warm-up's DoH answer", err)
	}
	first := time.Since(inst.started)
	if first < cold-100*time.Millisecond {
		t.Errorf("first connection after %v, before the DoH server answered (%v)", first, cold)
	}

	line := inst.line(t)
	m := regexp.MustCompile(`^Server address: DoH warm-up done in (\d+) ms$`).FindStringSubmatch(line)
	if m == nil {
		t.Fatalf("log line %q, want %q", line, serverWarmupOK)
	}
	if ms, _ := strconv.Atoi(m[1]); ms < int(cold.Milliseconds())-100 || ms > serverResolveWarmupMs {
		t.Errorf("warm-up took %s ms, want about %d", m[1], cold.Milliseconds())
	}
	if strings.Contains(line, "127.0.0.1") {
		t.Errorf("log line %q has the server's IP", line)
	}

	start := time.Now()
	if err := inst.get(target.URL); err != nil {
		t.Fatalf("second connection: %v", err)
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("second connection took %v, want the cached answer", d)
	}
	// Xray's outbound retries a failed dial, so a request can still succeed after its first try
	// went to the system resolver: that's checked here.
	if n := systemDNS.Load(); n != 0 {
		t.Errorf("the system resolver was asked %d times, want 0", n)
	}
	if n := doh.aQueries.Load(); n != 1 {
		t.Errorf("DoH server got %d A queries, want 1 (the warm-up's, shared and then cached)", n)
	}
}

// recordSystemDNS replaces the system resolver Xray's dialer falls back to (net.DefaultResolver)
// for the test with one that counts its DNS queries and fails them.
func recordSystemDNS(t *testing.T) *atomic.Int32 {
	t.Helper()
	var n atomic.Int32
	saved := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		n.Add(1)
		return nil, errors.New("system resolver used")
	}}
	t.Cleanup(func() { net.DefaultResolver = saved })
	return &n
}

// TestServerWarmupHangingDoH: a DoH server that never answers. Starting the warm-up doesn't wait,
// the first connection waits no longer than the warm-up and then goes through the system resolver
// (the server is "localhost"), and the next ones don't wait for DoH at all.
func TestServerWarmupHangingDoH(t *testing.T) {
	const uuid = "b831381d-6324-4d53-ad4f-8cda48b30811"
	port := testutil.StartVLESSServer(t, uuid)
	target, _ := testutil.DelayServer(t, testutil.MeasurableDelay)
	hanging := testutil.StartFakeDoH(t, true)

	r := mustResolve(t, fmt.Sprintf("https://127.0.0.1:%d/dns-query", hanging.Port), "")
	inst := startWarmupInstance(t, uuid, "localhost", port, r, "")

	if err := inst.get(target.URL); err != nil {
		t.Fatalf("first connection: %v; want it to work through the system resolver", err)
	}
	limit := serverResolveWarmupMs*time.Millisecond + time.Second
	if d := time.Since(inst.started); d > limit {
		t.Errorf("first connection after %v, want at most the warm-up's %v (+1s)", d, serverResolveWarmupMs*time.Millisecond)
	}

	line := inst.line(t)
	want := fmt.Sprintf(serverWarmupFailed, 0, fmt.Sprintf("localhost: no answer in %d ms", serverResolveWarmupMs))
	if re := regexp.MustCompile(`^Server address: DoH warm-up failed in \d+ ms, falling back to system DNS: `); !re.MatchString(line) ||
		!strings.HasSuffix(line, strings.SplitN(want, ": ", 3)[2]) {
		t.Errorf("log line %q, want like %q", line, want)
	}

	for i := range 2 {
		start := time.Now()
		if err := inst.get(target.URL); err != nil {
			t.Fatalf("connection %d: %v", i+2, err)
		}
		if d := time.Since(start); d > ServerResolveTimeoutMs*time.Millisecond/2 {
			t.Errorf("connection %d took %v: with DoH not answering it shouldn't wait for it", i+2, d)
		}
	}
	if hanging.Conns.Load() == 0 {
		t.Error("the DoH server was never asked")
	}
}

// TestServerWarmupLookupBounds checks ServerResolveDNS's waits after the warm-up with a stub DNS:
// other domains pass through, a slow answer is given up on after the ordinary timeout, then
// lookups don't wait while DoH doesn't answer, and wait again once it does.
func TestServerWarmupLookupBounds(t *testing.T) {
	inner := &stubDNS{delay: map[string]time.Duration{}}
	w := &ServerResolveDNS{
		Client:   inner,
		domains:  map[string]*serverDomain{"vpn.example.com": {name: "vpn.example.com", strategy: "UseIPv4v6"}},
		deadline: time.Now(),
		done:     make(chan struct{}),
	}
	close(w.done)
	v4 := dns.IPOption{IPv4Enable: true}

	// Other domains pass through untouched, however long they take.
	inner.set("other.example.com", 2*ServerResolveTimeoutMs*time.Millisecond)
	if _, _, err := w.LookupIP("other.example.com", v4); err != nil {
		t.Fatalf("other domain: %v", err)
	}

	// The server's domain: a slow answer is given up on after the ordinary timeout.
	inner.set("vpn.example.com", 3*time.Second)
	start := time.Now()
	if _, _, err := w.LookupIP("VPN.example.com.", v4); err != errServerResolveTimeout {
		t.Fatalf("slow DoH: err %v, want errServerResolveTimeout", err)
	}
	if d := time.Since(start); d < ServerResolveTimeoutMs*time.Millisecond-50*time.Millisecond || d > ServerResolveTimeoutMs*time.Millisecond+500*time.Millisecond {
		t.Errorf("slow DoH: gave up after %v, want %dms", d, ServerResolveTimeoutMs)
	}
	// Stalled: no waiting, and no second query while the background one runs.
	start = time.Now()
	if _, _, err := w.LookupIP("vpn.example.com", dns.IPOption{IPv6Enable: true}); err != errServerResolveTimeout || time.Since(start) > 50*time.Millisecond {
		t.Errorf("stalled: err %v after %v, want errServerResolveTimeout at once", err, time.Since(start))
	}
	// DoH answers again: the next query (in the background) clears it, the one after waits.
	inner.set("vpn.example.com", 0)
	deadline := time.Now().Add(5 * time.Second)
	for {
		_, _, err := w.LookupIP("vpn.example.com", v4)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("DoH answering again, lookups still fail: %v", err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// stubDNS is a dns.Client answering 192.0.2.10 for any domain after a per-domain delay.
type stubDNS struct {
	mu    sync.Mutex
	delay map[string]time.Duration
}

func (*stubDNS) Type() any    { return dns.ClientType() }
func (*stubDNS) Start() error { return nil }
func (*stubDNS) Close() error { return nil }

func (s *stubDNS) set(domain string, d time.Duration) {
	s.mu.Lock()
	s.delay[domain] = d
	s.mu.Unlock()
}

func (s *stubDNS) LookupIP(domain string, option dns.IPOption) ([]net.IP, uint32, error) {
	s.mu.Lock()
	d := s.delay[strings.ToLower(strings.TrimSuffix(domain, "."))]
	s.mu.Unlock()
	time.Sleep(d)
	return []net.IP{net.IPv4(192, 0, 2, 10)}, 300, nil
}
