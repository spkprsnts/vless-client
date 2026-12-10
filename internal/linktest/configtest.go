package linktest

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"slices"
	"strings"
	"time"

	"vless-client/internal/xrayconf"
)

// RunConfigs is the -test-configs mode: like RunLinks, for a JSON array of Xray
// configs. Each config's line is the best delay among the outbounds its default traffic goes
// through (see selectTestCandidates), each measured in an instance of its own.
func RunConfigs(ctx context.Context, input io.Reader, concurrency int, opts Options, debug bool) error {
	raw, err := io.ReadAll(input)
	if err != nil {
		return fmt.Errorf("reading configs: %w", err)
	}
	v, err := xrayconf.DecodeXrayJSON(raw)
	if err != nil {
		return err
	}
	list, ok := v.([]any)
	if !ok {
		return fmt.Errorf("-test-configs wants a JSON array of configs, got %s", xrayconf.JSONKind(v))
	}
	records := make([]testRecord, 0, len(list))
	for i, c := range list {
		records = append(records, configTestRecord(i, c, opts))
	}
	runTestJobs(ctx, records, concurrency, debug)
	return nil
}

// configTestRecord builds the record of config c at index: one job per candidate outbound, each
// with only that outbound (and its dialerProxy chain), no routing, and the config's DNS.
func configTestRecord(index int, c any, opts Options) testRecord {
	rec := testRecord{index: index}
	cfg, ok := c.(map[string]any)
	if !ok {
		rec.err = fmt.Errorf("invalid config: not an object but %s", xrayconf.JSONKind(c))
		return rec
	}
	cands, err := selectTestCandidates(cfg)
	if err != nil {
		rec.err = fmt.Errorf("invalid config: %v", err)
		return rec
	}
	if cands.skipped > 0 {
		log.Printf("-test-configs: config %d: balancer %q has %d candidates, measuring the first %d", index, cands.balancer, len(cands.outbounds)+cands.skipped, len(cands.outbounds))
	}
	for j, idx := range cands.outbounds {
		if idx == cands.primary {
			rec.primary = j
		}
		// Each job gets a copy: building and running an instance changes its config.
		xcfg, err := buildTestConfig(deepCopyJSON(cfg).(map[string]any), opts, idx)
		rec.jobs = append(rec.jobs, func(ctx context.Context) (time.Duration, error) {
			if err != nil {
				return 0, fmt.Errorf("invalid config: %v", err)
			}
			return measureConfig(ctx, xcfg, opts, "invalid config")
		})
	}
	return rec
}

// deepCopyJSON copies a decoded JSON value.
func deepCopyJSON(v any) any {
	switch v := v.(type) {
	case map[string]any:
		m := make(map[string]any, len(v))
		for k, e := range v {
			m[k] = deepCopyJSON(e)
		}
		return m
	case []any:
		l := make([]any, len(v))
		for i, e := range v {
			l[i] = deepCopyJSON(e)
		}
		return l
	}
	return v
}

// buildTestConfig builds the instance config that measures outbound idx of cfg.
func buildTestConfig(cfg map[string]any, opts Options, idx int) (map[string]any, error) {
	if err := xrayconf.CanonKeys(cfg, "outbounds", "dns", "fakeDns"); err != nil {
		return nil, err
	}
	all, byTag, err := parseTestOutbounds(cfg)
	if err != nil {
		return nil, err
	}
	outbounds, err := testOutboundChain(all, byTag, idx)
	if err != nil {
		return nil, err
	}
	for _, o := range outbounds {
		ob := o.(map[string]any)
		// No mux: it would skew the first connection's time.
		for k := range ob {
			if strings.EqualFold(k, "mux") {
				delete(ob, k)
			}
		}
	}
	if err := xrayconf.CheckForbiddenKeys(outbounds, "outbounds"); err != nil {
		return nil, err
	}
	xcfg := map[string]any{"outbounds": outbounds}
	switch dns := cfg["dns"].(type) {
	case nil:
		xcfg["dns"] = xrayconf.BuildDNS(opts.DNS, opts.QueryStrategy)
	case map[string]any:
		if err := xrayconf.CanonKeys(dns, "queryStrategy"); err != nil {
			return nil, fmt.Errorf("dns: %v", err)
		}
		if _, ok := dns["queryStrategy"]; !ok && opts.QueryStrategy != "" {
			dns["queryStrategy"] = opts.QueryStrategy
		}
		if err := xrayconf.CheckForbiddenKeys(dns, "dns"); err != nil {
			return nil, err
		}
		xcfg["dns"] = dns
		if fake := cfg["fakeDns"]; fake != nil {
			xcfg["fakeDns"] = fake
		}
	default:
		return nil, errors.New(`"dns" is not an object`)
	}
	// ext: file names are checked here; categories by geofilter.Filter in measureConfig.
	if err := xrayconf.CollectAssets(xcfg["dns"], true, map[string]bool{}); err != nil {
		return nil, err
	}
	return xcfg, nil
}

// parseTestOutbounds returns cfg's outbounds and the position of each tag (its first outbound).
func parseTestOutbounds(cfg map[string]any) ([]map[string]any, map[string]int, error) {
	list, _ := cfg["outbounds"].([]any)
	byTag := map[string]int{}
	all := make([]map[string]any, 0, len(list))
	for i, o := range list {
		ob, ok := o.(map[string]any)
		if !ok {
			return nil, nil, fmt.Errorf("outbounds[%d] is not an object", i)
		}
		if err := xrayconf.CanonKeys(ob, "tag", "protocol", "streamSettings", "proxySettings"); err != nil {
			return nil, nil, fmt.Errorf("outbounds[%d]: %v", i, err)
		}
		all = append(all, ob)
		if tag := xrayconf.AsString(ob["tag"]); tag != "" {
			if _, dup := byTag[tag]; !dup {
				byTag[tag] = i
			}
		}
	}
	return all, byTag, nil
}

func isProxyOutbound(ob map[string]any) bool {
	return slices.Contains(xrayconf.XrayJSONProxyProtocols, strings.ToLower(xrayconf.AsString(ob["protocol"])))
}

// maxTestCandidates bounds the outbounds measured for one config.
const maxTestCandidates = 16

// testCandidates are the outbounds -test-configs measures for a config, by position in
// "outbounds".
type testCandidates struct {
	outbounds []int
	primary   int    // the outbound tagged "proxy", or else the first of a proxy protocol; -1 if none
	balancer  string // the balancer the candidates come from, if any
	skipped   int    // candidates left out beyond maxTestCandidates
}

// selectTestCandidates picks the outbounds a config's default traffic goes through, without
// running anything. The last routing rule that catches any TCP traffic decides: its balancer's
// candidates (outbounds of a proxy protocol whose tag starts with one of its selectors, as Xray
// matches them, plus its fallbackTag), or its outbound if that is of a proxy protocol. Without
// such a rule, or when it leads to no proxy outbound, it's the primary outbound.
func selectTestCandidates(cfg map[string]any) (*testCandidates, error) {
	if err := xrayconf.CanonKeys(cfg, "outbounds", "routing"); err != nil {
		return nil, err
	}
	all, byTag, err := parseTestOutbounds(cfg)
	if err != nil {
		return nil, err
	}
	res := &testCandidates{primary: -1}
	if i, ok := byTag["proxy"]; ok {
		res.primary = i
	} else {
		for i, ob := range all {
			if isProxyOutbound(ob) {
				res.primary = i
				break
			}
		}
	}

	rule, balancers, err := lastCatchAllRule(cfg)
	if err != nil {
		return nil, err
	}
	if rule != nil {
		if bt := xrayconf.AsString(rule["balancerTag"]); bt != "" {
			res.balancer = bt
			res.outbounds, err = balancerCandidates(balancers, bt, all, byTag)
			if err != nil {
				return nil, err
			}
		} else if i, ok := byTag[xrayconf.AsString(rule["outboundTag"])]; ok && isProxyOutbound(all[i]) {
			res.outbounds = []int{i}
		}
	}
	if len(res.outbounds) == 0 {
		if res.primary < 0 {
			return nil, errors.New(`no proxy outbound (tagged "proxy", or of a proxy protocol)`)
		}
		res.outbounds = []int{res.primary}
		res.balancer = ""
	}
	if n := len(res.outbounds); n > maxTestCandidates {
		res.skipped = n - maxTestCandidates
		res.outbounds = res.outbounds[:maxTestCandidates]
	}
	return res, nil
}

// lastCatchAllRule returns the last routing rule that matches any TCP traffic (no conditions
// but a network that includes tcp), and the routing balancers.
func lastCatchAllRule(cfg map[string]any) (map[string]any, []any, error) {
	routing, _ := cfg["routing"].(map[string]any)
	if routing == nil {
		return nil, nil, nil
	}
	if err := xrayconf.CanonKeys(routing, "rules", "balancers"); err != nil {
		return nil, nil, fmt.Errorf("routing: %v", err)
	}
	var found map[string]any
	for i, r := range xrayconf.AsList(routing["rules"]) {
		rule, ok := r.(map[string]any)
		if !ok {
			continue
		}
		if err := xrayconf.CanonKeys(rule, "outboundTag", "balancerTag"); err != nil {
			return nil, nil, fmt.Errorf("routing.rules[%d]: %v", i, err)
		}
		if isCatchAllRule(rule) {
			found = rule
		}
	}
	return found, xrayconf.AsList(routing["balancers"]), nil
}

// isCatchAllRule reports whether rule sends somewhere and has no condition but a network that
// includes tcp. An empty condition list counts as none, as in Xray.
func isCatchAllRule(rule map[string]any) bool {
	if xrayconf.AsString(rule["outboundTag"]) == "" && xrayconf.AsString(rule["balancerTag"]) == "" {
		return false
	}
	for k, v := range rule {
		switch strings.ToLower(k) {
		case "type", "ruletag", "outboundtag", "balancertag", "webhook":
		case "network":
			nets, ok := xrayconf.StringList(v)
			if !ok {
				return false
			}
			if len(nets) == 0 {
				continue
			}
			tcp := false
			for _, n := range nets {
				if strings.EqualFold(strings.TrimSpace(n), "tcp") {
					tcp = true
				}
			}
			if !tcp {
				return false
			}
		default:
			if !xrayconf.IsEmptyJSON(v) {
				return false
			}
		}
	}
	return true
}

// balancerCandidates returns the proxy outbounds balancer tag can pick, in config order, then
// its fallbackTag; nil if there's no such balancer.
func balancerCandidates(balancers []any, tag string, all []map[string]any, byTag map[string]int) ([]int, error) {
	for i, b := range balancers {
		bm, ok := b.(map[string]any)
		if !ok {
			continue
		}
		if err := xrayconf.CanonKeys(bm, "tag", "selector", "fallbackTag"); err != nil {
			return nil, fmt.Errorf("routing.balancers[%d]: %v", i, err)
		}
		if xrayconf.AsString(bm["tag"]) != tag {
			continue
		}
		selectors, _ := xrayconf.StringList(bm["selector"])
		var out []int
		for j, ob := range all {
			t := xrayconf.AsString(ob["tag"])
			if t == "" || !isProxyOutbound(ob) {
				continue
			}
			for _, sel := range selectors {
				if strings.HasPrefix(t, sel) {
					out = append(out, j)
					break
				}
			}
		}
		if j, ok := byTag[xrayconf.AsString(bm["fallbackTag"])]; ok && isProxyOutbound(all[j]) && !slices.Contains(out, j) {
			out = append(out, j)
		}
		return out, nil
	}
	return nil, nil
}

// testOutboundChain returns outbound idx followed by the outbounds its connection is dialed
// through (sockopt.dialerProxy, or the older proxySettings.tag).
func testOutboundChain(all []map[string]any, byTag map[string]int, idx int) ([]any, error) {
	if idx < 0 || idx >= len(all) {
		return nil, fmt.Errorf("no outbound %d", idx)
	}
	selected := all[idx]
	result := []any{selected}
	seen := map[string]bool{xrayconf.AsString(selected["tag"]): true}
	for cur := selected; cur != nil; {
		next, err := dialerProxyTag(cur)
		if err != nil {
			return nil, err
		}
		if next == "" {
			break
		}
		if seen[next] {
			return nil, fmt.Errorf("dialerProxy chain loops back to %q", next)
		}
		seen[next] = true
		j, ok := byTag[next]
		if !ok {
			return nil, fmt.Errorf("dialerProxy outbound %q not found", next)
		}
		cur = all[j]
		result = append(result, cur)
	}
	return result, nil
}

// dialerProxyTag returns the tag of the outbound ob's connection is dialed through, if any.
func dialerProxyTag(ob map[string]any) (string, error) {
	if ss, ok := ob["streamSettings"].(map[string]any); ok {
		if err := xrayconf.CanonKeys(ss, "sockopt"); err != nil {
			return "", err
		}
		if so, ok := ss["sockopt"].(map[string]any); ok {
			if err := xrayconf.CanonKeys(so, "dialerProxy"); err != nil {
				return "", err
			}
			if t := xrayconf.AsString(so["dialerProxy"]); t != "" {
				return t, nil
			}
		}
	}
	if ps, ok := ob["proxySettings"].(map[string]any); ok {
		if err := xrayconf.CanonKeys(ps, "tag"); err != nil {
			return "", err
		}
		return xrayconf.AsString(ps["tag"]), nil
	}
	return "", nil
}
