package xrayconf

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/infra/conf/serial"

	"vless-client/internal/geofilter"
	"vless-client/internal/testutil"
)

// loadAndSwitchDPI loads jsonConfig into Xray (core.New, no Start) and switches its DPI rules
// off and on again, returning the router configs.
func loadAndSwitchDPI(t *testing.T, jsonConfig []byte) (on, off *router.Config) {
	t.Helper()
	config, err := serial.LoadJSONConfig(bytes.NewReader(jsonConfig))
	if err != nil {
		t.Fatalf("LoadJSONConfig: %v", err)
	}
	server, err := core.New(config)
	if err != nil {
		t.Fatalf("core.New: %v", err)
	}
	t.Cleanup(func() { server.Close() })
	onMsg, offMsg, err := DPIRouterConfigs(config)
	if err != nil {
		t.Fatal(err)
	}
	r := server.GetFeature(routing.RouterType()).(routing.Router)
	if err := r.AddRule(offMsg, false); err != nil {
		t.Errorf("DPI rules off: %v", err)
	}
	if err := r.AddRule(onMsg, false); err != nil {
		t.Errorf("DPI rules on: %v", err)
	}
	onInst, _ := onMsg.GetInstance()
	offInst, _ := offMsg.GetInstance()
	return onInst.(*router.Config), offInst.(*router.Config)
}

func TestGeoFilterRouteFlags(t *testing.T) {
	testutil.SetupGeo(t)
	cfg, err := ParseProxyLink("vless://b831381d-6324-4d53-ad4f-8cda48b30811@example.com:443?security=tls&type=tcp&encryption=none&sni=example.com")
	if err != nil {
		t.Fatal(err)
	}
	build := func(route RouteSpec) []byte {
		t.Helper()
		route.DPISocks = "127.0.0.1:1082"
		raw, err := BuildXrayConfig([]*ProxyConfig{cfg}, "", "", "", "127.0.0.1:1080", "", []string{"8.8.8.8"}, "", false, 30, 0, "", "",
			route, "http://x/", false, false, false, nil)
		if err != nil {
			t.Fatal(err)
		}
		out, report, err := geofilter.Apply(raw, geofilter.FileCodes)
		if err != nil {
			t.Fatal(err)
		}
		if report.Empty() {
			t.Fatal("nothing dropped")
		}
		return out
	}
	rulesByOut := func(raw []byte) map[string][]map[string]any {
		var c map[string]any
		json.Unmarshal(raw, &c)
		out := map[string][]map[string]any{}
		for _, r := range c["routing"].(map[string]any)["rules"].([]any) {
			m := r.(map[string]any)
			tag, _ := m["outboundTag"].(string)
			out[tag] = append(out[tag], m)
		}
		return out
	}

	// A -routing "direct" rule with "geosite:missing,ya.ru" keeps ya.ru, its "block" rule with
	// "geosite:missing,geoip:ru" keeps geoip:ru; a "dpi" rule keeps its present entry.
	raw := build(RouteSpec{File: mustRouting(t, `{"rules": [
		{"action": "block", "domain": ["geosite:missing"], "ip": ["geoip:ru"]},
		{"action": "direct", "domain": ["geosite:missing", "ya.ru"]},
		{"action": "dpi", "domain": ["geosite:missing", "domain:youtube.com"]}
	]}`)})
	rules := rulesByOut(raw)
	if d := rules["bypass-out"]; len(d) != 1 || !reflect.DeepEqual(d[0]["domain"], []any{"ya.ru"}) {
		t.Errorf("bypass rules = %v, want domain [ya.ru]", d)
	}
	if d := rules["block-out"]; len(d) != 2 || d[0]["domain"] != nil || !reflect.DeepEqual(d[0]["ip"], []any{"geoip:ru"}) || d[1]["ruleTag"] != "dpi-route-3-quic" {
		t.Errorf("block rules = %v, want ip [geoip:ru], then the QUIC copy of the dpi rule", d)
	}
	if d := rules[dpiOutboundTag]; len(d) != 1 || d[0]["ruleTag"] != "dpi-route-3" || !reflect.DeepEqual(d[0]["domain"], []any{"domain:youtube.com"}) {
		t.Errorf("dpi rules = %v", d)
	}
	on, off := loadAndSwitchDPI(t, raw)
	if len(on.Rule)-len(off.Rule) != 2 { // the QUIC block and the dpi-out rule
		t.Errorf("DPI switch: %d rules on, %d off", len(on.Rule), len(off.Rule))
	}

	// -route-dpi "geosite:missing,domain:youtube.com" keeps its present entry.
	raw = build(RouteSpec{DPI: "geosite:missing,domain:youtube.com"})
	if d := rulesByOut(raw)[dpiOutboundTag]; len(d) != 1 || d[0]["ruleTag"] != "dpi-route-1" || !reflect.DeepEqual(d[0]["domain"], []any{"domain:youtube.com"}) {
		t.Errorf("-route-dpi rules = %v", d)
	}
	on, off = loadAndSwitchDPI(t, raw)
	if len(on.Rule)-len(off.Rule) != 2 {
		t.Errorf("-route-dpi switch: %d rules on, %d off", len(on.Rule), len(off.Rule))
	}

	// -route-dpi with only a missing category: no DPI rules left, the switch still works.
	raw = build(RouteSpec{DPI: "geosite:missing"})
	for _, r := range rulesByOut(raw)["block-out"] {
		if isDPIRuleTag(r["ruleTag"].(string)) {
			t.Errorf("DPI QUIC rule left: %v", r)
		}
	}
	if len(rulesByOut(raw)[dpiOutboundTag]) != 0 {
		t.Error("DPI rule left")
	}
	on, off = loadAndSwitchDPI(t, raw)
	if len(on.Rule) != len(off.Rule) {
		t.Errorf("DPI switch: %d rules on, %d off", len(on.Rule), len(off.Rule))
	}
}

func TestGeoFilterXrayJSONLoads(t *testing.T) {
	testutil.SetupGeo(t)
	c := testutil.RemnawaveConfig()
	rules := c["routing"].(map[string]any)["rules"].([]any)
	rules[2].(map[string]any)["domain"] = []any{"geosite:category-gov-ru"}
	rules[3].(map[string]any)["ip"] = []any{"geoip:private", "geoip:foo"}
	// testutil.RemnawaveConfig's dns already asks for geosite:google, which this set lacks.
	opts := baseXrayJSONOptions()
	opts.DPISocks = "127.0.0.1:1082"
	opts.RouteDPI = "geosite:youtube,domain:youtube.com"
	raw, _ := json.Marshal(c)
	res, err := PrepareXrayJSONConfig(raw, opts)
	if err != nil {
		t.Fatal(err)
	}
	out, report, err := geofilter.Apply(res.Config, geofilter.FileCodes)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := report.AppLine(), "geo: missing geoip:foo,geosite:category-gov-ru,geosite:google,geosite:youtube"; got != want {
		t.Errorf("app line = %q, want %q", got, want)
	}
	on, off := loadAndSwitchDPI(t, out)
	if len(off.BalancingRule) != 1 || len(on.Rule)-len(off.Rule) != 2 {
		t.Errorf("DPI switch: %d rules on, %d off, %d balancers", len(on.Rule), len(off.Rule), len(off.BalancingRule))
	}
}
