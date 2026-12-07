package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf/serial"
)

// measurableDelay is a server delay for tests that need a non-zero measured time: well above the
// monotonic clock's step (about 0.5ms on Windows), within which a local request can measure as 0.
const measurableDelay = 2 * time.Millisecond

// delayServer answers request n (from 1) after delays[n-1] (the last delay for later ones).
func delayServer(t *testing.T, delays ...time.Duration) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		i := int(n.Add(1)) - 1
		time.Sleep(delays[min(i, len(delays)-1)])
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)
	return srv, &n
}

// directDialer connects straight to srv; fail(n) may make dial n (from 1) fail.
func directDialer(srv *httptest.Server, dials *atomic.Int32, fail func(n int) error) requestDialer {
	addr := srv.Listener.Addr().String()
	return func() (dialFunc, func() error) {
		return func(ctx context.Context, network, _ string) (net.Conn, error) {
			n := int(dials.Add(1))
			if fail != nil {
				if err := fail(n); err != nil {
					return nil, err
				}
			}
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		}, nil
	}
}

func TestMeasureDelayWarmUpAndMinimum(t *testing.T) {
	srv, reqs := delayServer(t, 300*time.Millisecond, 60*time.Millisecond, 20*time.Millisecond)
	var dials atomic.Int32
	d, err := measureDelay(context.Background(), directDialer(srv, &dials, nil), srv.URL, 2*time.Second, 2)
	if err != nil {
		t.Fatal(err)
	}
	if d < 20*time.Millisecond || d >= 60*time.Millisecond {
		t.Errorf("delay = %v, want the fastest timed request (~20ms), not the warm-up", d)
	}
	if reqs.Load() != 3 || dials.Load() != 3 {
		t.Errorf("%d requests over %d connections, want 3 over 3 (warm-up + 2 rounds, no keep-alive)", reqs.Load(), dials.Load())
	}
}

func TestMeasureDelayWarmUpFails(t *testing.T) {
	srv, reqs := delayServer(t, 0)
	var dials atomic.Int32
	_, err := measureDelay(context.Background(), directDialer(srv, &dials, func(int) error {
		return errors.New("connection refused")
	}), srv.URL, time.Second, 2)
	if err == nil || err.Error() != "connection refused" {
		t.Errorf("error = %v, want connection refused", err)
	}
	if dials.Load() != 1 || reqs.Load() != 0 {
		t.Errorf("%d dials after a failed warm-up, want 1", dials.Load())
	}
}

func TestMeasureDelayRoundsFail(t *testing.T) {
	srv, _ := delayServer(t, measurableDelay)
	var dials atomic.Int32
	_, err := measureDelay(context.Background(), directDialer(srv, &dials, func(n int) error {
		if n > 1 {
			return fmt.Errorf("round %d broke", n-1)
		}
		return nil
	}), srv.URL, time.Second, 2)
	if err == nil || err.Error() != "round 2 broke" {
		t.Errorf("error = %v, want the last round's", err)
	}

	// One round failing, the other not: the one that worked counts.
	dials.Store(0)
	d, err := measureDelay(context.Background(), directDialer(srv, &dials, func(n int) error {
		if n == 2 {
			return errors.New("flaky")
		}
		return nil
	}), srv.URL, time.Second, 2)
	if err != nil || d <= 0 {
		t.Errorf("got %v, %v; want a delay", d, err)
	}
}

func TestMeasureDelayTimeoutPerRequest(t *testing.T) {
	// Each request takes 150ms: under the 400ms timeout each, though all three take longer.
	srv, _ := delayServer(t, 150*time.Millisecond)
	var dials atomic.Int32
	if _, err := measureDelay(context.Background(), directDialer(srv, &dials, nil), srv.URL, 400*time.Millisecond, 2); err != nil {
		t.Errorf("error = %v, want the timeout applied per request", err)
	}
	slow, _ := delayServer(t, time.Second)
	if _, err := measureDelay(context.Background(), directDialer(slow, &dials, nil), slow.URL, 100*time.Millisecond, 2); err == nil || err.Error() != "timeout" {
		t.Errorf("error = %v, want timeout", err)
	}
}

func TestMeasureDelayProxyError(t *testing.T) {
	// The proxy's own error wins over what the HTTP client saw (EOF).
	newDialer := func() (dialFunc, func() error) {
		return func(context.Context, string, string) (net.Conn, error) {
				c1, c2 := net.Pipe()
				c2.Close()
				return c1, nil
			}, func() error {
				return errors.New("proxy/vless/outbound: failed to find an available destination > dial tcp 192.0.2.1:443: connect: connection refused")
			}
	}
	if _, err := measureDelay(context.Background(), newDialer, "http://example.com/", time.Second, 2); err == nil || err.Error() != "connection refused" {
		t.Errorf("error = %v, want connection refused", err)
	}
}

func TestValidateTestFlagsRounds(t *testing.T) {
	const u = "http://connectivitycheck.gstatic.com/generate_204"
	for _, r := range []int{0, 6, -1} {
		if err := validateTestFlags(u, 5, 8, r); err == nil || !strings.Contains(err.Error(), "-test-rounds") {
			t.Errorf("rounds %d: error = %v", r, err)
		}
	}
	for _, r := range []int{1, 2, 5} {
		if err := validateTestFlags(u, 5, 8, r); err != nil {
			t.Errorf("rounds %d: %v", r, err)
		}
	}
}

func candidateTags(t *testing.T, cfg map[string]any) ([]string, *testCandidates) {
	t.Helper()
	c, err := selectTestCandidates(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var tags []string
	for _, i := range c.outbounds {
		tags = append(tags, cfg["outbounds"].([]any)[i].(map[string]any)["tag"].(string))
	}
	return tags, c
}

func candidateConfig(rules []any, balancers ...any) map[string]any {
	return map[string]any{
		"outbounds": []any{
			map[string]any{"tag": "proxy-1", "protocol": "vless"},
			map[string]any{"tag": "direct", "protocol": "freedom"},
			map[string]any{"tag": "proxy-2", "protocol": "trojan"},
			map[string]any{"tag": "proxy-direct", "protocol": "freedom"},
			map[string]any{"tag": "nl", "protocol": "shadowsocks"},
			map[string]any{"tag": "block", "protocol": "blackhole"},
		},
		"routing": map[string]any{"rules": rules, "balancers": balancers},
	}
}

func TestSelectTestCandidates(t *testing.T) {
	balancer := map[string]any{"tag": "b", "selector": []any{"proxy"}, "strategy": map[string]any{"type": "leastPing"}}
	cases := []struct {
		name      string
		rules     []any
		balancers []any
		want      []string
		primary   string
	}{
		{"balancer", []any{
			map[string]any{"type": "field", "domain": []any{"geosite:ru"}, "outboundTag": "direct"},
			map[string]any{"type": "field", "network": "tcp,udp", "balancerTag": "b"},
		}, []any{balancer}, []string{"proxy-1", "proxy-2"}, "proxy-1"},
		{"outboundTag", []any{
			map[string]any{"outboundTag": "nl", "ruleTag": "default"},
		}, nil, []string{"nl"}, "proxy-1"},
		{"no catch-all", []any{
			map[string]any{"domain": []any{"geosite:ru"}, "outboundTag": "direct"},
		}, nil, []string{"proxy-1"}, "proxy-1"},
		{"port and domain aren't catch-all", []any{
			map[string]any{"port": "443", "balancerTag": "b"},
			map[string]any{"domain": []any{"example.com"}, "outboundTag": "nl"},
			map[string]any{"network": "udp", "outboundTag": "nl"},
		}, []any{balancer}, []string{"proxy-1"}, "proxy-1"},
		{"last catch-all wins", []any{
			map[string]any{"network": "tcp", "balancerTag": "b"},
			map[string]any{"domain": []any{}, "outboundTag": "nl"},
		}, []any{balancer}, []string{"nl"}, "proxy-1"},
		{"catch-all to freedom", []any{
			map[string]any{"network": "tcp,udp", "outboundTag": "direct"},
		}, nil, []string{"proxy-1"}, "proxy-1"},
		{"fallbackTag", []any{
			map[string]any{"balancerTag": "b"},
		}, []any{map[string]any{"tag": "b", "selector": []any{"proxy-2"}, "fallbackTag": "nl"}}, []string{"proxy-2", "nl"}, "proxy-1"},
		{"freedom fallbackTag", []any{
			map[string]any{"balancerTag": "b"},
		}, []any{map[string]any{"tag": "b", "selector": "proxy-2", "fallbackTag": "direct"}}, []string{"proxy-2"}, "proxy-1"},
		{"unknown balancer", []any{
			map[string]any{"balancerTag": "nope"},
		}, []any{balancer}, []string{"proxy-1"}, "proxy-1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := candidateConfig(tc.rules, tc.balancers...)
			got, c := candidateTags(t, cfg)
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("candidates = %v, want %v", got, tc.want)
			}
			if p := cfg["outbounds"].([]any)[c.primary].(map[string]any)["tag"]; p != tc.primary {
				t.Errorf("primary = %v, want %v", p, tc.primary)
			}
		})
	}

	// More than maxTestCandidates: the first 16.
	cfg := candidateConfig([]any{map[string]any{"balancerTag": "b"}}, balancer)
	var outs []any
	for i := range 20 {
		outs = append(outs, map[string]any{"tag": fmt.Sprintf("proxy-%02d", i), "protocol": "vless"})
	}
	cfg["outbounds"] = outs
	got, c := candidateTags(t, cfg)
	if len(got) != maxTestCandidates || got[15] != "proxy-15" || c.skipped != 4 || c.balancer != "b" {
		t.Errorf("got %d candidates (last %q), %d skipped", len(got), got[len(got)-1], c.skipped)
	}

	// The Remnawave-style config: its balancer picks both proxies.
	got, _ = candidateTags(t, remnawaveConfig())
	if !reflect.DeepEqual(got, []string{"proxy", "proxy-nl"}) {
		t.Errorf("remnawave candidates = %v", got)
	}
}

func TestConfigTestRecord(t *testing.T) {
	rec := configTestRecord(3, remnawaveConfig(), linkTestOptions{})
	if rec.index != 3 || len(rec.jobs) != 2 || rec.primary != 0 || rec.err != nil {
		t.Errorf("record = index %d, %d jobs, primary %d, err %v", rec.index, len(rec.jobs), rec.primary, rec.err)
	}
	// The old rule's choice isn't a candidate: the first candidate's error is reported.
	cfg := candidateConfig([]any{map[string]any{"balancerTag": "b"}}, map[string]any{"tag": "b", "selector": []any{"proxy-2", "nl"}})
	if rec := configTestRecord(0, cfg, linkTestOptions{}); len(rec.jobs) != 2 || rec.primary != 0 {
		t.Errorf("record = %d jobs, primary %d", len(rec.jobs), rec.primary)
	}
	cfg = candidateConfig([]any{map[string]any{"balancerTag": "b"}}, map[string]any{"tag": "b", "selector": []any{"nl", "proxy"}})
	if rec := configTestRecord(0, cfg, linkTestOptions{}); len(rec.jobs) != 3 || rec.primary != 0 {
		t.Errorf("record = %d jobs, primary %d; want proxy-1 (first in config order) as primary", len(rec.jobs), rec.primary)
	}
	if rec := configTestRecord(1, "x", linkTestOptions{}); rec.err == nil || len(rec.jobs) != 0 {
		t.Errorf("non-object config: %v", rec.err)
	}
}

func TestBestOutcome(t *testing.T) {
	e1, e2 := errors.New("timeout"), errors.New("connection refused")
	if d, err := bestOutcome([]testOutcome{{0, e1}, {80 * time.Millisecond, nil}, {50 * time.Millisecond, nil}}, 0); err != nil || d != 50*time.Millisecond {
		t.Errorf("got %v, %v; want 50ms", d, err)
	}
	if _, err := bestOutcome([]testOutcome{{0, e1}, {0, e2}}, 1); err != e2 {
		t.Errorf("error = %v, want the primary's", err)
	}
	if _, err := bestOutcome([]testOutcome{{0, e1}, {0, e2}}, -1); err != e1 {
		t.Errorf("error = %v, want the first's", err)
	}
}

// captureStdout runs f with os.Stdout redirected and returns what it wrote.
func captureStdout(t *testing.T, f func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = w
	done := make(chan string)
	go func() {
		b, _ := io.ReadAll(r)
		done <- string(b)
	}()
	defer func() { os.Stdout = old }()
	f()
	w.Close()
	return <-done
}

func TestRunTestJobsOutput(t *testing.T) {
	ok := func(d time.Duration) testJob {
		return func(context.Context) (time.Duration, error) { return d, nil }
	}
	fail := func(msg string) testJob {
		return func(context.Context) (time.Duration, error) { return 0, errors.New(msg) }
	}
	records := []testRecord{
		{index: 0, jobs: []testJob{fail("timeout"), ok(120 * time.Millisecond), ok(90 * time.Millisecond)}},
		{index: 1, jobs: []testJob{fail("timeout"), fail("connection refused")}, primary: 1},
		{index: 2, err: errors.New("invalid config: not an object but a number")},
		{index: 4, jobs: []testJob{ok(42 * time.Millisecond)}},
		{index: 5, jobs: []testJob{func(context.Context) (time.Duration, error) { panic("boom") }}},
	}
	out := captureStdout(t, func() { runTestJobs(context.Background(), records, 2, false) })

	var lines []string
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		lines = append(lines, sc.Text())
	}
	sort.Strings(lines)
	want := []string{
		`{"index":0,"ms":90}`,
		`{"index":1,"error":"connection refused"}`,
		`{"index":2,"error":"invalid config: not an object but a number"}`,
		`{"index":4,"ms":42}`,
		`{"index":5,"error":"internal error: boom"}`,
	}
	if !reflect.DeepEqual(lines, want) {
		t.Errorf("output:\n%s\nwant:\n%s", strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
	for _, l := range lines {
		var v map[string]any
		if err := json.Unmarshal([]byte(l), &v); err != nil || len(v) != 2 {
			t.Errorf("line %q: %v", l, err)
		}
	}
}

func TestRunTestJobsCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	started := make(chan struct{})
	records := []testRecord{
		// One candidate finishes, the other only ends with the cancellation: no line.
		{index: 0, jobs: []testJob{
			func(context.Context) (time.Duration, error) { return time.Millisecond, nil },
			func(ctx context.Context) (time.Duration, error) {
				close(started)
				<-ctx.Done()
				return 0, ctx.Err()
			},
		}},
	}
	out := captureStdout(t, func() {
		go func() {
			<-started
			cancel()
		}()
		runTestJobs(ctx, records, 4, false)
	})
	if out != "" {
		t.Errorf("output after cancel: %q", out)
	}
}

func TestNeedsOwnDialer(t *testing.T) {
	cfg, err := parseProxyLink("vless://b831381d-6324-4d53-ad4f-8cda48b30811@example.com:443?security=tls&type=tcp&encryption=none")
	if err != nil {
		t.Fatal(err)
	}
	if needsOwnDialer(map[string]any{"outbounds": []any{buildOutbound(cfg, "proxy", 0)}}) {
		t.Error("a link's outbound needs no process-wide dialer state")
	}
	cases := map[string]struct {
		outbounds []any
		want      bool
	}{
		"chain":          {[]any{map[string]any{"tag": "a"}, map[string]any{"tag": "b"}}, true},
		"domainStrategy": {[]any{map[string]any{"streamSettings": map[string]any{"sockopt": map[string]any{"domainStrategy": "UseIPv4"}}}}, true},
		"AsIs":           {[]any{map[string]any{"streamSettings": map[string]any{"Sockopt": map[string]any{"domainStrategy": "AsIs"}}}}, false},
		"targetStrategy": {[]any{map[string]any{"targetStrategy": "UseIP"}}, true},
	}
	for name, c := range cases {
		if got := needsOwnDialer(map[string]any{"outbounds": c.outbounds}); got != c.want {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}

// startVLESSServer runs an Xray VLESS server (no TLS) on a free local port and returns its port.
func startVLESSServer(t *testing.T, uuid string) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	raw := fmt.Sprintf(`{"log":{"loglevel":"none"},
		"inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":"vless","settings":{"clients":[{"id":%q}],"decryption":"none"}}],
		"outbounds":[{"protocol":"freedom","settings":{"finalRules":[{"action":"allow"}]}}]}`, port, uuid)
	config, err := serial.LoadJSONConfig(strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	config.App = withoutLogApp(config.App)
	server, err := core.New(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	return port
}

func TestMeasureThroughXray(t *testing.T) {
	const uuid = "b831381d-6324-4d53-ad4f-8cda48b30811"
	port := startVLESSServer(t, uuid)
	target, reqs := delayServer(t, measurableDelay)
	opts := linkTestOptions{url: target.URL, timeout: 3 * time.Second, dns: []string{"localhost"}, rounds: 2}

	link := fmt.Sprintf("vless://%s@127.0.0.1:%d?security=none&type=tcp&encryption=none", uuid, port)
	d, err := testLink(context.Background(), link, opts)
	if err != nil || d <= 0 {
		t.Fatalf("link: %v, %v", d, err)
	}
	if reqs.Load() != 3 {
		t.Errorf("target got %d requests, want 3 (warm-up + 2 rounds)", reqs.Load())
	}
	if _, err := testLink(context.Background(), fmt.Sprintf("vless://%s@127.0.0.1:1?security=none&encryption=none", uuid), opts); err == nil || err.Error() != "connection refused" {
		t.Errorf("dead server: error = %v, want connection refused", err)
	}

	// Configs with a dialerProxy chain, checked several at a time: each chain must go through
	// its own instance's outbounds. Config i balances between a working proxy and, for odd i, a
	// dead one; the line is the working one's delay either way.
	vless := func(tag string, p int, hop string) map[string]any {
		ob := map[string]any{"tag": tag, "protocol": "vless", "settings": map[string]any{
			"address": "127.0.0.1", "port": p, "id": uuid, "encryption": "none"}}
		if hop != "" {
			ob["streamSettings"] = map[string]any{"sockopt": map[string]any{"dialerProxy": hop}}
		}
		return ob
	}
	var configs []any
	for i := range 12 {
		if i%3 == 2 {
			// A plain one in between: its instance must not break the chains around it.
			configs = append(configs, map[string]any{"outbounds": []any{vless("proxy", port, "")}})
			continue
		}
		hop := fmt.Sprintf("hop-%d", i) // a tag no other config has
		outs := []any{
			vless("proxy-a", port, hop),
			// Freedom refuses loopback targets unless allowed.
			map[string]any{"tag": hop, "protocol": "freedom", "settings": map[string]any{"finalRules": []any{map[string]any{"action": "allow"}}}},
		}
		if i%2 == 1 {
			outs = append(outs, vless("proxy-dead", 1, ""))
		}
		configs = append(configs, map[string]any{
			"outbounds": outs,
			"routing": map[string]any{
				"balancers": []any{map[string]any{"tag": "b", "selector": []any{"proxy-"}}},
				"rules":     []any{map[string]any{"network": "tcp,udp", "balancerTag": "b"}},
			},
		})
	}
	input, _ := json.Marshal(configs)
	out := captureStdout(t, func() {
		if err := runConfigTests(context.Background(), strings.NewReader(string(input)), 8, opts, false); err != nil {
			t.Error(err)
		}
	})
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != len(configs) {
		t.Fatalf("got %d lines, want %d:\n%s", len(lines), len(configs), out)
	}
	for _, l := range lines {
		var r struct {
			Index int    `json:"index"`
			MS    *int64 `json:"ms"`
			Error string `json:"error"`
		}
		if err := json.Unmarshal([]byte(l), &r); err != nil || r.MS == nil {
			t.Errorf("line %q: want a delay (%v)", l, err)
		}
	}
}

// TestChainCheckIsolated: a check through a dialerProxy chain must not break when other checks
// start their instances meanwhile (each core.New repoints xray-core's process-wide outbound
// manager, which dialerProxy looks its next hop up in).
func TestChainCheckIsolated(t *testing.T) {
	const uuid = "b831381d-6324-4d53-ad4f-8cda48b30811"
	port := startVLESSServer(t, uuid)
	slow, _ := delayServer(t, 200*time.Millisecond)
	fast, _ := delayServer(t, 0)
	// One timed round: its connection is dialed after the other instances below appear.
	base := linkTestOptions{timeout: 2 * time.Second, rounds: 1}
	slowOpts, fastOpts := base, base
	slowOpts.url, fastOpts.url = slow.URL, fast.URL

	vless := func(hop string) map[string]any {
		ob := map[string]any{"tag": "proxy", "protocol": "vless", "settings": map[string]any{
			"address": "127.0.0.1", "port": port, "id": uuid, "encryption": "none"}}
		if hop != "" {
			ob["streamSettings"] = map[string]any{"sockopt": map[string]any{"dialerProxy": hop}}
		}
		return ob
	}
	chain := map[string]any{"dns": map[string]any{"servers": []any{"localhost"}}, "outbounds": []any{
		vless("hop-chain"),
		map[string]any{"tag": "hop-chain", "protocol": "freedom", "settings": map[string]any{"finalRules": []any{map[string]any{"action": "allow"}}}},
	}}

	done := make(chan error, 1)
	go func() {
		_, err := measureConfig(context.Background(), chain, slowOpts, "invalid config")
		done <- err
	}()
	time.Sleep(100 * time.Millisecond) // the chain check's warm-up request is under way
	for range 3 {
		plain := map[string]any{"dns": map[string]any{"servers": []any{"localhost"}}, "outbounds": []any{vless("")}}
		if _, err := measureConfig(context.Background(), plain, fastOpts, "invalid config"); err != nil {
			t.Errorf("plain check: %v", err)
		}
	}
	if err := <-done; err != nil {
		t.Errorf("chain check: %v", err)
	}
}
