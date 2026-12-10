package linktest

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf/serial"

	"vless-client/internal/testutil"
)

// firstCandidateChain is the outbounds of the first candidate selectTestCandidates picks.
func firstCandidateChain(cfg map[string]any) ([]any, error) {
	c, err := selectTestCandidates(cfg)
	if err != nil {
		return nil, err
	}
	all, byTag, err := parseTestOutbounds(cfg)
	if err != nil {
		return nil, err
	}
	return testOutboundChain(all, byTag, c.outbounds[0])
}

func TestSelectTestOutbounds(t *testing.T) {
	tags := func(list []any) []string {
		var out []string
		for _, o := range list {
			out = append(out, o.(map[string]any)["tag"].(string))
		}
		return out
	}

	cfg := testutil.RemnawaveConfig()
	got, err := firstCandidateChain(cfg)
	if err != nil || !reflect.DeepEqual(tags(got), []string{"proxy"}) {
		t.Errorf("selected %v, %v; want [proxy]", tags(got), err)
	}

	// No "proxy" tag: the first outbound of a proxy protocol, then its dialerProxy chain.
	cfg = map[string]any{"outbounds": []any{
		map[string]any{"tag": "direct", "protocol": "freedom"},
		map[string]any{"tag": "de", "protocol": "trojan", "streamSettings": map[string]any{"sockopt": map[string]any{"dialerProxy": "hop1"}}},
		map[string]any{"tag": "nl", "protocol": "vless"},
		map[string]any{"tag": "hop2", "protocol": "socks"},
		map[string]any{"tag": "hop1", "protocol": "vmess", "proxySettings": map[string]any{"tag": "hop2"}},
	}}
	got, err = firstCandidateChain(cfg)
	if err != nil || !reflect.DeepEqual(tags(got), []string{"de", "hop1", "hop2"}) {
		t.Errorf("selected %v, %v; want [de hop1 hop2]", tags(got), err)
	}

	for name, outs := range map[string][]any{
		"missing hop": {map[string]any{"tag": "a", "protocol": "vless", "streamSettings": map[string]any{"sockopt": map[string]any{"dialerProxy": "nope"}}}},
		"loop": {
			map[string]any{"tag": "a", "protocol": "vless", "streamSettings": map[string]any{"sockopt": map[string]any{"dialerProxy": "b"}}},
			map[string]any{"tag": "b", "protocol": "vless", "streamSettings": map[string]any{"sockopt": map[string]any{"dialerProxy": "a"}}},
		},
		"no proxy": {map[string]any{"tag": "direct", "protocol": "freedom"}},
	} {
		if _, err := firstCandidateChain(map[string]any{"outbounds": outs}); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestBuildTestConfig(t *testing.T) {
	opts := Options{DNS: []string{"9.9.9.9"}, QueryStrategy: "UseIPv4"}
	cfg := testutil.RemnawaveConfig()
	proxy := cfg["outbounds"].([]any)[0].(map[string]any)
	proxy["mux"] = map[string]any{"enabled": true, "concurrency": 8}
	proxy["streamSettings"].(map[string]any)["sockopt"] = map[string]any{"dialerProxy": "direct"}

	xcfg, err := buildTestConfig(cfg, opts, 0)
	if err != nil {
		t.Fatal(err)
	}
	outs := xcfg["outbounds"].([]any)
	if len(outs) != 2 || outs[0].(map[string]any)["tag"] != "proxy" || outs[1].(map[string]any)["tag"] != "direct" {
		t.Errorf("outbounds = %v", outs)
	}
	if _, ok := outs[0].(map[string]any)["mux"]; ok {
		t.Error("mux kept")
	}
	if _, ok := xcfg["routing"]; ok {
		t.Error("routing kept")
	}
	if dns := xcfg["dns"].(map[string]any); len(dns["servers"].([]any)) != 2 || dns["queryStrategy"] != "UseIPv4" {
		t.Errorf("dns = %v, want the config's", dns)
	}

	delete(cfg, "dns")
	xcfg, err = buildTestConfig(cfg, opts, 0)
	if err != nil {
		t.Fatal(err)
	}
	if want := map[string]any{"servers": []string{"9.9.9.9"}, "queryStrategy": "UseIPv4"}; !reflect.DeepEqual(xcfg["dns"], want) {
		t.Errorf("dns = %v, want %v", xcfg["dns"], want)
	}

	proxy["streamSettings"].(map[string]any)["tlsSettings"] = map[string]any{"certificates": []any{map[string]any{"keyFile": "/x"}}}
	if _, err := buildTestConfig(cfg, opts, 0); err == nil || !strings.Contains(err.Error(), "keyFile") {
		t.Errorf("error = %v, want keyFile rejected", err)
	}
}

func TestBuildTestConfigLoadsInXray(t *testing.T) {
	testutil.WriteGeoFiles(t)
	xcfg, err := buildTestConfig(testutil.RemnawaveConfig(), Options{DNS: []string{"8.8.8.8"}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	xcfg["log"] = map[string]any{"loglevel": "none"}
	raw, _ := json.Marshal(xcfg)
	config, err := serial.LoadJSONConfig(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("LoadJSONConfig: %v", err)
	}
	server, err := core.New(config)
	if err != nil {
		t.Fatalf("core.New: %v", err)
	}
	server.Close()
}
