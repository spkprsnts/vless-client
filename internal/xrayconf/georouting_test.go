package xrayconf

import (
	"reflect"
	"testing"
)

func TestParseRouteSpec(t *testing.T) {
	domains, ips := ParseRouteSpec(" geosite:whitelist, geoip:whitelist,,geosite:private,10.0.0.0/8, example.com,1.2.3.4,domain:x.com,2001:db8::1")
	if want := []string{"geosite:whitelist", "geosite:private", "example.com", "domain:x.com"}; !reflect.DeepEqual(domains, want) {
		t.Errorf("domains = %v, want %v", domains, want)
	}
	if want := []string{"geoip:whitelist", "10.0.0.0/8", "1.2.3.4", "2001:db8::1"}; !reflect.DeepEqual(ips, want) {
		t.Errorf("ips = %v, want %v", ips, want)
	}
	if d, ip := ParseRouteSpec(" , "); d != nil || ip != nil {
		t.Errorf("empty spec: %v %v", d, ip)
	}
}

// buildDPIRouting is the -route-dpi route of a -xray-json config.
func TestBuildDPIRoutingOrderAndTags(t *testing.T) {
	outbounds, rules := buildDPIRouting(xrayJSONGeoTags, "127.0.0.1:1081", "domain:youtube.com,1.1.1.1")
	rv := viewRules(t, rules)
	// viewRules reads only string ports; the QUIC copies carry the number 443.
	for i, r := range rules[:2] {
		if r.(map[string]any)["port"] != 443 {
			t.Errorf("rule %d port = %v", i, r.(map[string]any)["port"])
		}
	}
	want := []ruleView{
		{Out: xjBlockOutTag, Tag: dpiQUICRuleTag, Domain: []string{"domain:youtube.com"}, Network: "udp"},
		{Out: xjBlockOutTag, Tag: dpiQUICIPRuleTag, IP: []string{"1.1.1.1"}, Network: "udp"},
		{Out: xjDPIOutTag, Tag: dpiRuleTag, Domain: []string{"domain:youtube.com"}},
		{Out: xjDPIOutTag, Tag: dpiIPRuleTag, IP: []string{"1.1.1.1"}},
	}
	if !reflect.DeepEqual(rv, want) {
		t.Fatalf("rules =\n%+v\nwant\n%+v", rv, want)
	}
	for _, r := range rv {
		if !isDPIRuleTag(r.Tag) {
			t.Errorf("ruleTag %q not recognised by isDPIRuleTag", r.Tag)
		}
	}
	if got := listTags(outbounds); !reflect.DeepEqual(got, []string{xjBlockOutTag, xjDPIOutTag}) {
		t.Errorf("outbounds = %v", got)
	}

	if outbounds, rules := buildDPIRouting(xrayJSONGeoTags, "127.0.0.1:1081", ""); outbounds != nil || rules != nil {
		t.Errorf("no entries: %v %v", outbounds, rules)
	}
}

// Without a -routing file, -route-dpi is a RoutingConfig with one "dpi" rule.
func TestRouteDPIImplicitConfig(t *testing.T) {
	b := RouteSpec{DPISocks: "127.0.0.1:1082", DPI: "domain:youtube.com,geoip:ru,1.2.3.4"}.build(toProxy)
	want := []ruleView{
		{Out: "block-out", Tag: "dpi-route-1-quic", Domain: []string{"domain:youtube.com"}, Port: "443", Network: "udp"},
		{Out: "block-out", Tag: "dpi-route-1-ip-quic", IP: []string{"geoip:ru", "1.2.3.4"}, Port: "443", Network: "udp"},
		{Out: dpiOutboundTag, Tag: "dpi-route-1", Domain: []string{"domain:youtube.com"}},
		{Out: dpiOutboundTag, Tag: "dpi-route-1-ip", IP: []string{"geoip:ru", "1.2.3.4"}},
	}
	if got := viewRules(t, b.rules); !reflect.DeepEqual(got, want) {
		t.Errorf("rules =\n%+v\nwant\n%+v", got, want)
	}
	if got := viewRules(t, []any{b.final}); !reflect.DeepEqual(got, []ruleView{{Out: "proxy", Network: "tcp,udp"}}) {
		t.Errorf("final = %+v", got)
	}
	if got := listTags(b.outbounds); !reflect.DeepEqual(got, []string{"block-out", dpiOutboundTag}) {
		t.Errorf("outbounds = %v", got)
	}
	if b.domainStrategy != "IPIfNonMatch" || b.dnsTag != "" {
		t.Errorf("domainStrategy %q, dnsTag %q", b.domainStrategy, b.dnsTag)
	}

	// Domains only: AsIs.
	if b := (RouteSpec{DPISocks: "127.0.0.1:1082", DPI: "domain:youtube.com"}).build(toProxy); b.domainStrategy != "AsIs" {
		t.Errorf("domains only: domainStrategy %q", b.domainStrategy)
	}
	// Empty: the built-in list.
	b = RouteSpec{DPISocks: "127.0.0.1:1082"}.build(toProxy)
	defaultDomains, _ := ParseRouteSpec(DefaultRouteDPI)
	if got := viewRules(t, b.rules); len(got) != 2 || !reflect.DeepEqual(got[1].Domain, defaultDomains) {
		t.Errorf("empty -route-dpi: %+v", got)
	}
	// Without -dpi-socks: no rules, no outbounds.
	b = RouteSpec{DPI: "domain:youtube.com"}.build(toProxy)
	if len(b.rules) != 0 || len(b.outbounds) != 0 || b.domainStrategy != "AsIs" {
		t.Errorf("without -dpi-socks: %+v", b)
	}
}
