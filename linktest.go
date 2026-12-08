package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	applog "github.com/xtls/xray-core/app/log"
	commlog "github.com/xtls/xray-core/common/log"
	xnet "github.com/xtls/xray-core/common/net"
	xserial "github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf/serial"
)

// linkTestOptions holds the settings shared by every -test-links/-test-configs check.
type linkTestOptions struct {
	url           string
	timeout       time.Duration
	dns           []string
	queryStrategy string
	fragment      map[string]any
	noise         map[string]any
	serverResolve *serverResolve
	rounds        int // timed requests after the warm-up, see measureDelay
}

// linkTestResult is one line of -test-links/-test-configs output. Index is the link's line
// number in the input (0-based, counting skipped lines too) or the config's position in the
// array; exactly one of MS and Error is set.
type linkTestResult struct {
	Index int    `json:"index"`
	MS    *int64 `json:"ms,omitempty"`
	Error string `json:"error,omitempty"`
}

// runLinkTests is the -test-links mode: it measures each link's real delay (HTTP requests to
// opts.url through that server, like v2rayNG's, see measureDelay) with up to concurrency checks
// at a time, and writes one JSON line per link to stdout as soon as its check is done. Checks
// still running when ctx is canceled are dropped without output.
func runLinkTests(ctx context.Context, input io.Reader, concurrency int, opts linkTestOptions, debug bool) error {
	links, err := readLinkLines(input)
	if err != nil {
		return err
	}
	var records []testRecord
	for i, link := range links {
		if link != "" {
			records = append(records, testRecord{index: i, jobs: []testJob{
				func(ctx context.Context) (time.Duration, error) { return testLink(ctx, link, opts) },
			}})
		}
	}
	runTestJobs(ctx, records, concurrency, debug)
	return nil
}

// testJob is one measurement of a -test-links/-test-configs run.
type testJob func(context.Context) (time.Duration, error)

// testOutcome is what a testJob returned.
type testOutcome struct {
	d   time.Duration
	err error
}

// testRecord is one input entry: one output line, from one or more jobs.
type testRecord struct {
	index int
	jobs  []testJob
	// err is the line for an entry that has nothing to measure (jobs is empty).
	err error
	// primary is the job whose error is reported when every job fails (see bestOutcome).
	primary int
}

// bestOutcome is a record's result: the lowest delay among the jobs that succeeded, or else the
// error of job primary (the first one if primary is out of range).
func bestOutcome(outcomes []testOutcome, primary int) (time.Duration, error) {
	best := -1
	for i, o := range outcomes {
		if o.err == nil && (best < 0 || o.d < outcomes[best].d) {
			best = i
		}
	}
	if best >= 0 {
		return outcomes[best].d, nil
	}
	if primary < 0 || primary >= len(outcomes) {
		primary = 0
	}
	return 0, outcomes[primary].err
}

// runTestJobs runs the jobs of all records in one pool of up to concurrency at a time, and writes
// one result line per record to stdout once all its jobs are done, with the record's index.
// Records left unfinished when ctx is canceled are not written.
func runTestJobs(ctx context.Context, records []testRecord, concurrency int, debug bool) {
	// stdout carries results here, but Xray logs to stdout by default: route its log to stderr
	// instead, and keep the per-check instances from replacing that (see measureConfig).
	severity := commlog.Severity_Error
	if debug {
		severity = commlog.Severity_Debug
	}
	commlog.RegisterHandler(&linkTestLogger{severity: severity, out: log.New(os.Stderr, "", log.LstdFlags)})

	var outMu sync.Mutex
	out := json.NewEncoder(os.Stdout)
	emit := func(index int, d time.Duration, err error) {
		r := linkTestResult{Index: index}
		if err != nil {
			r.Error = err.Error()
		} else {
			ms := d.Milliseconds()
			r.MS = &ms
		}
		outMu.Lock()
		defer outMu.Unlock()
		out.Encode(r)
	}

	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
dispatch:
	for _, rec := range records {
		if len(rec.jobs) == 0 {
			if rec.err != nil && ctx.Err() == nil {
				emit(rec.index, 0, rec.err)
			}
			continue
		}
		outcomes := make([]testOutcome, len(rec.jobs))
		left := new(atomic.Int32)
		left.Store(int32(len(rec.jobs)))
		for j, job := range rec.jobs {
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				break dispatch
			}
			wg.Add(1)
			go func() {
				defer func() {
					<-sem
					wg.Done()
				}()
				d, err := runTestJob(ctx, job)
				outcomes[j] = testOutcome{d, err}
				// The job that finishes last writes the record's line.
				if left.Add(-1) != 0 || ctx.Err() != nil {
					return
				}
				d, err = bestOutcome(outcomes, rec.primary)
				emit(rec.index, d, err)
			}()
		}
	}
	wg.Wait()
	if ctx.Err() != nil {
		log.Println("Link test canceled")
	}
}

// runTestJob runs job, turning a panic into an error: one malformed input must not take the
// whole batch down.
func runTestJob(ctx context.Context, job testJob) (d time.Duration, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("internal error: %v", r)
		}
	}()
	return job(ctx)
}

// readLinkLines reads input line by line. Blank lines and "#" comments come back as "" so that
// indexes still match the input's line numbers.
func readLinkLines(input io.Reader) ([]string, error) {
	var links []string
	scanner := bufio.NewScanner(input)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if len(links) == 0 {
			line = strings.TrimPrefix(line, "\ufeff")
		}
		if strings.HasPrefix(line, "#") {
			line = ""
		}
		links = append(links, line)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("reading links: %w", err)
	}
	return links, nil
}

// testLink starts a throwaway Xray instance with link as its only outbound and times one HTTP
// request to opts.url through it, from sending the request to receiving the response status.
func testLink(ctx context.Context, link string, opts linkTestOptions) (time.Duration, error) {
	cfg, err := parseProxyLink(link)
	if err != nil {
		return 0, fmt.Errorf("invalid link: %v", err)
	}
	// Same as -link mode: the SNI defaults to the link's own address, and -fragment, -noise and
	// -server-resolve-doh apply to connections that go straight to the server.
	if cfg.Params["sni"] == "" {
		cfg.Params["sni"] = cfg.Address
	}
	// One result line per link: the per-link notes (e.g. -noise on a TCP transport) aren't logged.
	applyDirectDialOptions([]*ProxyConfig{cfg}, false, directDialOptions{
		fragment:      opts.fragment,
		noise:         opts.noise,
		resolve:       opts.serverResolve,
		queryStrategy: opts.queryStrategy,
	})
	// No mux: it would skew the first connection's time.
	xcfg := map[string]any{
		"dns":       buildDNS(opts.dns, opts.queryStrategy),
		"outbounds": []any{buildOutbound(cfg, "proxy", 0)},
	}
	// The resolving goes through xray-core's process-wide DNS client, so such a check runs alone
	// (needsOwnDialer sees the sockopt.domainStrategy). There's no warm-up here: each check is its
	// own instance, and its untimed warm-up request makes the first lookup, with the ordinary
	// timeout, falling back to the system resolver as in -link mode if DoH doesn't answer in time.
	applyServerResolve(xcfg, opts.serverResolve, resolveDomains([]*ProxyConfig{cfg}), serverResolveTimeoutMs)
	return measureConfig(ctx, xcfg, opts, "invalid link")
}

// testInstanceLock keeps a check whose instance depends on xray-core's process-wide dialer
// state from running alongside others. Every core.New points internet's DNS client and outbound
// manager at its own instance; dialerProxy chains find their next hop through that outbound
// manager, and sockopt.domainStrategy/targetStrategy (and freedom's domainStrategy) resolve
// through that DNS client. With several instances at once those would be some other check's
// (perhaps already closed), unlike a running Xray, which has only its own. Such checks take the
// lock exclusively, all others share it.
var testInstanceLock sync.RWMutex

// needsOwnDialer reports whether the instance of xcfg depends on that process-wide state: it
// has a chain (more than one outbound) or resolves server addresses through Xray's DNS.
func needsOwnDialer(xcfg map[string]any) bool {
	outbounds, _ := xcfg["outbounds"].([]any)
	if len(outbounds) > 1 {
		return true
	}
	usesStrategy := func(m map[string]any, key string) bool {
		k, ok := findKey(m, key)
		if !ok {
			return false
		}
		s := strings.ToLower(asString(m[k]))
		return s != "" && s != "asis"
	}
	for _, o := range outbounds {
		ob, ok := o.(map[string]any)
		if !ok {
			continue
		}
		if usesStrategy(ob, "targetStrategy") {
			return true
		}
		if k, ok := findKey(ob, "streamSettings"); ok {
			if ss, ok := ob[k].(map[string]any); ok {
				if k, ok := findKey(ss, "sockopt"); ok {
					if so, ok := ss[k].(map[string]any); ok && usesStrategy(so, "domainStrategy") {
						return true
					}
				}
			}
		}
	}
	return false
}

// measureConfig starts a throwaway Xray instance from xcfg (an Xray JSON config without "log";
// its first outbound gets all traffic) and measures the delay through it with measureDelay.
// Errors building the instance are prefixed with invalid. Geo entries naming missing categories
// are dropped (filterGeoConfig).
func measureConfig(ctx context.Context, xcfg map[string]any, opts linkTestOptions, invalid string) (d time.Duration, err error) {
	// Entries naming missing geo categories are dropped quietly: each check has its own result
	// line, and the server is measured all the same.
	if _, err := filterGeoConfig(xcfg, geoFileCodes); err != nil {
		return 0, err
	}
	own := needsOwnDialer(xcfg)
	xcfg["log"] = map[string]any{"loglevel": "none", "access": "none"}
	jsonConfig, err := json.Marshal(xcfg)
	if err != nil {
		return 0, fmt.Errorf("%s: %v", invalid, err)
	}
	config, err := serial.LoadJSONConfig(bytes.NewReader(jsonConfig))
	if err != nil {
		return 0, fmt.Errorf("%s: %v", invalid, err)
	}
	config.App = withoutLogApp(config.App)

	// Held until the instance is closed (deferred calls run last to first).
	if own {
		testInstanceLock.Lock()
		defer testInstanceLock.Unlock()
	} else {
		testInstanceLock.RLock()
		defer testInstanceLock.RUnlock()
	}
	server, err := core.New(config)
	if err != nil {
		return 0, fmt.Errorf("%s: %v", invalid, err)
	}
	if err := server.Start(); err != nil {
		return 0, errors.New(shortLinkError(err))
	}
	defer server.Close()

	return measureDelay(ctx, func() (dialFunc, func() error) {
		// The outbound's own error (e.g. connection refused) only reaches the HTTP client as
		// EOF, so collect it on the side, the way Xray's observatory does for its probes.
		tracker := &outboundError{}
		return func(ctx context.Context, network, addr string) (net.Conn, error) {
			dest, err := xnet.ParseDestination(network + ":" + addr)
			if err != nil {
				return nil, err
			}
			return core.Dial(session.TrackedConnectionError(ctx, tracker), server, dest)
		}, tracker.get
	}, opts.url, opts.timeout, opts.rounds)
}

// dialFunc opens the connection of one HTTP request.
type dialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// requestDialer returns the dialer for one request, and a function returning the error the
// proxy itself ran into on that request, if any.
type requestDialer func() (dialFunc, func() error)

// Bounds of -test-rounds.
const (
	minTestRounds = 1
	maxTestRounds = 5
)

// measureDelay measures the delay of the path newDialer opens, the way a request through an
// already running Xray sees it: a warm-up request first, untimed, so the instance, Xray's DNS
// cache and any multiplexed transport (xhttp, gRPC, mux) are up as they would be; then rounds
// timed requests one after another, and the lowest time counts. Each request is a new
// connection (no keep-alive), like an app's request through the SOCKS5 proxy, and is timed from
// sending it to receiving the response status. timeout applies to each request on its own. A
// failed warm-up is the result; if every timed request fails, the last one's error is.
func measureDelay(ctx context.Context, newDialer requestDialer, url string, timeout time.Duration, rounds int) (time.Duration, error) {
	if _, err := timeRequest(ctx, newDialer, url, timeout); err != nil {
		return 0, err
	}
	var best time.Duration
	var lastErr error
	ok := false
	for range max(rounds, 1) {
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		d, err := timeRequest(ctx, newDialer, url, timeout)
		if err != nil {
			lastErr = err
			continue
		}
		if !ok || d < best {
			best, ok = d, true
		}
	}
	if !ok {
		return 0, lastErr
	}
	return best, nil
}

// timeRequest sends one GET to url over a new connection from newDialer and times it from sending
// the request to receiving the response status. The body isn't read, redirects aren't followed.
func timeRequest(ctx context.Context, newDialer requestDialer, url string, timeout time.Duration) (time.Duration, error) {
	dial, proxyErr := newDialer()
	transport := &http.Transport{DialContext: dial, DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, url, nil)
	if err != nil {
		return 0, err
	}
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		if proxyErr != nil {
			if oerr := proxyErr(); oerr != nil {
				return 0, errors.New(shortLinkError(oerr))
			}
		}
		if errors.Is(reqCtx.Err(), context.DeadlineExceeded) {
			return 0, errors.New("timeout")
		}
		return 0, errors.New(shortLinkError(err))
	}
	d := time.Since(start)
	resp.Body.Close()
	return d, nil
}

// withoutLogApp drops Xray's log app from a built config. Each instance's log app would
// otherwise register itself as the process-wide log handler (writing to stdout), replacing the
// one runLinkTests installed, and silence all logging once that instance closes.
func withoutLogApp(apps []*xserial.TypedMessage) []*xserial.TypedMessage {
	kept := apps[:0]
	for _, app := range apps {
		if inst, err := app.GetInstance(); err == nil {
			if _, ok := inst.(*applog.Config); ok {
				continue
			}
		}
		kept = append(kept, app)
	}
	return kept
}

// outboundError receives the error of the check's outbound connection via
// session.TrackedConnectionError.
type outboundError struct {
	mu  sync.Mutex
	err error
}

func (o *outboundError) SubmitError(err error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.err = err
}

func (o *outboundError) get() error {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.err
}

// linkTestErrors maps substrings of common network errors to the short reasons -test-links
// reports, on Linux/Android and Windows alike.
var linkTestErrors = []struct{ needle, reason string }{
	{"connection refused", "connection refused"},
	{"actively refused", "connection refused"},
	{"connection reset", "connection reset"},
	{"forcibly closed", "connection reset"},
	{"no such host", "no such host"},
	{"network is unreachable", "network unreachable"},
	{"no route to host", "no route to host"},
	{"i/o timeout", "timeout"},
	{"deadline exceeded", "timeout"},
	{"no recent network activity", "timeout"},
	{"handshake did not complete in time", "timeout"},
}

// xrayCaller matches the "app/package: " prefix Xray puts on its errors.
var xrayCaller = regexp.MustCompile(`^[a-z0-9_]+(/[a-z0-9_]+)+: `)

// shortLinkError turns an error from a check into a short one-line reason: a known network
// error, the TLS error, or else the innermost one or two parts of Xray's "a > b > c" chain.
func shortLinkError(err error) string {
	// Drop the `Get "<url>":` prefix the HTTP client adds.
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	s := strings.ReplaceAll(err.Error(), "\n", " ")
	lower := strings.ToLower(s)
	for _, e := range linkTestErrors {
		if strings.Contains(lower, e.needle) {
			return e.reason
		}
	}
	if i := strings.Index(s, "tls: "); i >= 0 {
		return truncate(strings.SplitN(s[i:], " > ", 2)[0])
	}
	var parts []string
	for part := range strings.SplitSeq(s, " > ") {
		part = xrayCaller.ReplaceAllString(strings.TrimSpace(part), "")
		// common/retry lists the errors of its attempts in brackets.
		part = strings.TrimSuffix(strings.TrimPrefix(part, "["), "]")
		switch part {
		case "", "failed to process outbound traffic", "failed to find an available destination", "all retry attempts failed":
			continue
		}
		parts = append(parts, part)
	}
	if len(parts) > 2 {
		parts = parts[len(parts)-2:]
	}
	if len(parts) == 0 {
		return truncate(s)
	}
	return truncate(strings.Join(parts, ": "))
}

func truncate(s string) string {
	const max = 200
	if len(s) > max {
		return s[:max] + "..."
	}
	return s
}

// linkTestLogger is Xray's process-wide log handler in -test-links mode: messages up to
// severity go to out (stderr), access logs nowhere.
type linkTestLogger struct {
	severity commlog.Severity
	out      *log.Logger
}

func (l *linkTestLogger) Handle(msg commlog.Message) {
	if m, ok := msg.(*commlog.GeneralMessage); ok && m.Severity <= l.severity {
		l.out.Println(m)
	}
}

// Severity lets Xray skip building messages that would be dropped anyway.
func (l *linkTestLogger) Severity() commlog.Severity {
	return l.severity
}
