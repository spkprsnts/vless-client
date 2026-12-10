// Package xrayconf builds the Xray JSON configs vless-client runs: from a proxy link (with the
// dual-route and SOCKS5 chain variants), a WireGuard peer or a SOCKS5 upstream, with the routing
// of the -route-* flags or a -routing file, and from a ready-made -xray-json config. It also holds
// what runs alongside such a config: the -dpi-socks route check (WatchDPIRoute) and the
// -server-resolve-doh warm-up.
package xrayconf
