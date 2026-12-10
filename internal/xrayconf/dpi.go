package xrayconf

import (
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"

	"time"

	"google.golang.org/protobuf/proto"

	"github.com/xtls/xray-core/app/router"
	xserial "github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/routing"

	// Blank imports for xray-core features.
	// These are required to register the components with the core.
	_ "github.com/xtls/xray-core/app/dispatcher"
	_ "github.com/xtls/xray-core/app/log"
	_ "github.com/xtls/xray-core/app/observatory"
	_ "github.com/xtls/xray-core/app/observatory/burst"
	_ "github.com/xtls/xray-core/app/policy"
	_ "github.com/xtls/xray-core/app/proxyman/inbound"
	_ "github.com/xtls/xray-core/app/proxyman/outbound"
	_ "github.com/xtls/xray-core/app/stats"
	_ "github.com/xtls/xray-core/proxy/blackhole"
	_ "github.com/xtls/xray-core/proxy/freedom"
	_ "github.com/xtls/xray-core/proxy/http"
	_ "github.com/xtls/xray-core/proxy/hysteria"
	_ "github.com/xtls/xray-core/proxy/socks"
	_ "github.com/xtls/xray-core/proxy/trojan"
	_ "github.com/xtls/xray-core/proxy/vless/outbound"
	_ "github.com/xtls/xray-core/proxy/wireguard"
	_ "github.com/xtls/xray-core/transport/internet/grpc"
	_ "github.com/xtls/xray-core/transport/internet/httpupgrade"
	_ "github.com/xtls/xray-core/transport/internet/hysteria"
	_ "github.com/xtls/xray-core/transport/internet/reality"
	_ "github.com/xtls/xray-core/transport/internet/splithttp"
	_ "github.com/xtls/xray-core/transport/internet/tagged/taggedimpl"
	_ "github.com/xtls/xray-core/transport/internet/tcp"
	_ "github.com/xtls/xray-core/transport/internet/tls"
	_ "github.com/xtls/xray-core/transport/internet/websocket"

	_ "github.com/xtls/xray-core/app/dns"
	_ "github.com/xtls/xray-core/app/dns/fakedns"
	_ "github.com/xtls/xray-core/app/router"
)

// DPIRouterConfigs returns the routing config Xray was started with (the -route-dpi rules in
// place) and a copy without those rules, for WatchDPIRoute to switch between. The copy is a
// clone of the whole config, so balancers and every other field (a -xray-json config brings its
// own) stay as they are.
func DPIRouterConfigs(config *core.Config) (on, off *xserial.TypedMessage, err error) {
	for _, app := range config.App {
		inst, err := app.GetInstance()
		if err != nil {
			return nil, nil, err
		}
		rc, ok := inst.(*router.Config)
		if !ok {
			continue
		}
		without := proto.Clone(rc).(*router.Config)
		without.Rule = nil
		for _, rule := range rc.Rule {
			if !isDPIRuleTag(rule.RuleTag) {
				without.Rule = append(without.Rule, rule)
			}
		}
		return app, xserial.ToTypedMessage(without), nil
	}
	return nil, nil, errors.New("no routing config")
}

// probeDPI fetches checkURL through client and reports why it failed, if it did. Any 2xx/3xx
// response counts: for an https URL it means the TLS handshake with the real site went through.
func probeDPI(client *http.Client, checkURL string) error {
	resp, err := client.Get(checkURL)
	if err != nil {
		// Drop the `Get "<url>":` prefix, the URL is already in the startup log line.
		var ue *url.Error
		if errors.As(err, &ue) {
			return ue.Err
		}
		return err
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	if resp.StatusCode >= 400 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}

// WatchDPIRoute probes checkURL through the -dpi-socks proxy every interval and keeps the
// -route-dpi rules in the live router only while the probe succeeds. Without them that traffic
// falls through to the default rule (the tunnel or the dual-route balancer), e.g. on whitelisted
// mobile networks where the site can't be reached directly at all. The router swaps its whole rule
// set atomically, so Xray keeps running and connections already open on either path are left alone.
// Xray starts with the rules in place; failThreshold consecutive failures take them out, and one
// success puts them back.
func WatchDPIRoute(r routing.Router, socksAddr, checkURL string, interval time.Duration, on, off *xserial.TypedMessage) {
	const (
		failThreshold = 2
		retryDelay    = 5 * time.Second // recheck sooner after a first failure
	)
	client := &http.Client{
		Transport: &http.Transport{
			// socks5: the proxy resolves the host itself, like it would for Xray's dpi-out.
			Proxy: http.ProxyURL(&url.URL{Scheme: "socks5", Host: socksAddr}),
			// A fresh connection per probe, so it tests the path rather than an idle socket.
			DisableKeepAlives: true,
		},
		Timeout:       5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	active, reported, fails := true, false, 0
	for {
		err := probeDPI(client, checkURL)
		wait, want := interval, active
		if err == nil {
			fails, want = 0, true
		} else if fails++; fails >= failThreshold {
			want = false
		} else {
			wait = retryDelay
		}

		if want != active {
			cfg := off
			if want {
				cfg = on
			}
			if rerr := r.AddRule(cfg, false); rerr != nil {
				log.Printf("DPI route: failed to update routing: %v", rerr)
			} else {
				active, reported = want, false
			}
		}
		if !reported && want == active && (err == nil || fails >= failThreshold) {
			if active {
				log.Println("DPI route: available, routing via DPI bypass")
			} else {
				log.Printf("DPI route: unavailable (%v), routing through the tunnel", err)
			}
			reported = true
		}
		time.Sleep(wait)
	}
}
