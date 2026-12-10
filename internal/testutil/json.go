package testutil

import (
	"encoding/base64"
	"encoding/json"
	"testing"
)

func MustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// RemnawaveConfig is a synthetic client config in the style of a Remnawave/Happ JSON
// subscription entry.
func RemnawaveConfig() map[string]any {
	pbk := make([]byte, 32)
	for i := range pbk {
		pbk[i] = byte(i + 1)
	}
	reality := func(sni string) map[string]any {
		return map[string]any{
			"network":  "tcp",
			"security": "reality",
			"realitySettings": map[string]any{
				"serverName":  sni,
				"fingerprint": "chrome",
				"publicKey":   base64.RawURLEncoding.EncodeToString(pbk),
				"shortId":     "6ba85179e30d4fc2",
			},
		}
	}
	vless := func(tag, host string) map[string]any {
		return map[string]any{
			"tag":      tag,
			"protocol": "vless",
			"settings": map[string]any{"vnext": []any{map[string]any{
				"address": host,
				"port":    443,
				"users": []any{map[string]any{
					"id":         "b831381d-6324-4d53-ad4f-8cda48b30811",
					"encryption": "none",
					"flow":       "xtls-rprx-vision",
				}},
			}}},
			"streamSettings": reality("www.microsoft.com"),
		}
	}
	return map[string]any{
		"remarks": "Germany",
		"log":     map[string]any{"loglevel": "warning", "access": "/sdcard/xray/access.log", "error": "/sdcard/xray/error.log"},
		"api":     map[string]any{"tag": "api", "services": []any{"StatsService"}},
		"metrics": map[string]any{"tag": "metrics"},
		"reverse": map[string]any{"bridges": []any{map[string]any{"tag": "bridge", "domain": "r.example.com"}}},
		"env":     map[string]any{"XRAY_LOCATION_ASSET": "/data/local/tmp"},
		"stats":   map[string]any{},
		"policy": map[string]any{
			"levels": map[string]any{"0": map[string]any{"handshake": 4, "connIdle": 300}},
			"system": map[string]any{"statsInboundUplink": true},
		},
		"dns": map[string]any{
			"servers": []any{"1.1.1.1", map[string]any{"address": "8.8.8.8", "domains": []any{"geosite:google"}}},
		},
		"inbounds": []any{
			map[string]any{"tag": "socks", "port": 10808, "listen": "127.0.0.1", "protocol": "socks", "settings": map[string]any{"udp": true}},
			map[string]any{"tag": "http", "port": 10809, "listen": "127.0.0.1", "protocol": "http"},
			map[string]any{"tag": "dns-in", "port": 10853, "listen": "127.0.0.1", "protocol": "dokodemo-door",
				"settings": map[string]any{"address": "1.1.1.1", "port": 53, "network": "tcp,udp"}},
		},
		"outbounds": []any{
			vless("proxy", "de.example.com"),
			vless("proxy-nl", "nl.example.com"),
			map[string]any{"tag": "direct", "protocol": "freedom"},
			map[string]any{"tag": "block", "protocol": "blackhole"},
			map[string]any{"tag": "dns-out", "protocol": "dns"},
		},
		"routing": map[string]any{
			"domainStrategy": "IPIfNonMatch",
			"balancers": []any{map[string]any{
				"tag":      "auto",
				"selector": []any{"proxy"},
				"strategy": map[string]any{"type": "leastPing"},
			}},
			"rules": []any{
				map[string]any{"type": "field", "inboundTag": []any{"dns-in"}, "outboundTag": "dns-out"},
				map[string]any{"type": "field", "inboundTag": []any{"socks", "http", "dns-in"}, "port": "853", "outboundTag": "block"},
				map[string]any{"type": "field", "domain": []any{"geosite:category-ads-all"}, "outboundTag": "block"},
				map[string]any{"type": "field", "ip": []any{"geoip:private"}, "outboundTag": "direct"},
				map[string]any{"type": "field", "network": "udp", "port": "6881-6889", "outboundTag": "block"},
				map[string]any{"type": "field", "inboundTag": "bridge", "outboundTag": "direct"},
				map[string]any{"type": "field", "network": "tcp,udp", "balancerTag": "auto"},
			},
		},
		"burstObservatory": map[string]any{
			"subjectSelector": []any{"proxy"},
			"pingConfig": map[string]any{
				"destination": "https://www.gstatic.com/generate_204",
				"interval":    "1m",
				"sampling":    2,
				"timeout":     "5s",
			},
		},
	}
}

func ToJSONValue(t *testing.T, v any) any {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// Dig walks a decoded JSON value along keys (map keys or slice indexes).
func Dig(v any, keys ...any) any {
	for _, k := range keys {
		switch k := k.(type) {
		case string:
			m, _ := v.(map[string]any)
			v = m[k]
		case int:
			s, _ := v.([]any)
			if k >= len(s) {
				return nil
			}
			v = s[k]
		}
	}
	return v
}
