package testutil

import (
	applog "github.com/xtls/xray-core/app/log"
	xserial "github.com/xtls/xray-core/common/serial"

	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf/serial"
)

// MeasurableDelay is a server delay for tests that need a non-zero measured time: well above the
// monotonic clock's step (about 0.5ms on Windows), within which a local request can measure as 0.
const MeasurableDelay = 2 * time.Millisecond

// DelayServer answers request n (from 1) after delays[n-1] (the last delay for later ones).
func DelayServer(t *testing.T, delays ...time.Duration) (*httptest.Server, *atomic.Int32) {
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

// StartVLESSServer runs an Xray VLESS server (no TLS) on a free local port and returns its port.
func StartVLESSServer(t *testing.T, uuid string) int {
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

// FakeDoH listens on a free local port as a DoH server that never answers: it records the TLS
// SNI of each connection and then fails the handshake (hang=false) or keeps the connection open
// without a word (hang=true).
type FakeDoH struct {
	Port  int
	Conns atomic.Int32
	Mu    sync.Mutex
	SNI   []string
}

func StartFakeDoH(t *testing.T, hang bool) *FakeDoH {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &FakeDoH{Port: ln.Addr().(*net.TCPAddr).Port}
	var held []net.Conn
	var heldMu sync.Mutex
	t.Cleanup(func() {
		ln.Close()
		heldMu.Lock()
		for _, c := range held {
			c.Close()
		}
		heldMu.Unlock()
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			f.Conns.Add(1)
			if hang {
				heldMu.Lock()
				held = append(held, c)
				heldMu.Unlock()
				continue
			}
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(5 * time.Second))
				tls.Server(c, &tls.Config{GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
					f.Mu.Lock()
					f.SNI = append(f.SNI, h.ServerName)
					f.Mu.Unlock()
					return nil, errors.New("no DoH here")
				}}).Handshake()
			}()
		}
	}()
	return f
}

// withoutLogApp drops Xray's log app from a built config, so a test instance doesn't replace the
// process-wide log handler (a copy of xrayconf.WithoutLogApp, which this package can't import:
// xrayconf's tests use it).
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
