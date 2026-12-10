# vless-client

A lightweight CLI proxy client built on [xray-core](https://github.com/xtls/xray-core). It parses a VLESS/Trojan/Hysteria2 link or a WireGuard config and exposes a local SOCKS5 and/or HTTP proxy — no manual JSON config required.

Created as a companion tool for [WireTurn](https://github.com/spkprsnts/WireTurn).

## Features

- **VLESS** proxy from a `vless://` link — supports TLS, REALITY, WebSocket, gRPC, TCP, XHTTP, mKCP
- **Trojan** proxy from a `trojan://` link — supports TLS, REALITY, and the same transports as VLESS
- **Hysteria2** proxy from a `hysteria2://` (or `hy2://`) link — QUIC-based, tuned for lossy/high-latency networks; supports Salamander obfuscation and Brutal congestion/bandwidth tuning
- **Mux multiplexing** to reduce DPI visibility of XHTTP connections (VLESS/Trojan only)
- **XHTTP anti-DPI obfuscation** — padding randomization, HTTP method override and session placement, configured via the link
- **WireGuard** tunnel — from a standard `.conf` file or individual CLI flags
- **Standalone SOCKS5** upstream proxy mode
- **Ready-made Xray config** (`-xray-json`) — run a client config from a Remnawave/Marzban JSON subscription nearly as is, with its own routing, balancers and DNS
- **Dual-route** mode with automatic failover and load balancing
- **VLESS/Trojan over SOCKS5** — chain the proxy link's own connection through a local SOCKS5 upstream (`-socks5-chain`)
- **Geosite/geoip routing** — bypass or block traffic by domain/IP category before it reaches the tunnel
- **ECH (Encrypted Client Hello)** for VLESS/Trojan/Hysteria2 over TLS — hides the real SNI from DPI, with automatic DNS-based config fetch
- Optional **YAML config file** (`-config`, default `config.yaml`) — CLI flags always override its values
- SOCKS5 proxy (always on)
- Optional HTTP proxy on a separate port
- Optional username/password auth on exposed SOCKS5 and HTTP proxies
- Authenticated upstream SOCKS5 (`user:pass@host:port`)
- Configurable DNS servers, including DoH/DoT/DoQ and local-vs-tunneled resolution
- **FakeDNS** — hand out synthetic IPs instead of resolving for real, for apps/protocols that need an IP before connecting
- Stats/status/health-check via an abstract Unix domain socket (`-stats-socket`, Linux/Android only) — see [Stats socket](#stats-socket)
- Debug logging via flag

## Installation

**Requirements:** Go 1.27+

```bash
git clone https://github.com/spkprsnts/vless-client
cd vless-client
go build -o vless-client .
```

The code: `main.go` (flags, YAML config, startup) and packages under `internal/`: `xrayconf` builds the
Xray configs (links, WireGuard, SOCKS5, routing, `-xray-json`, DPI route, `-server-resolve-doh`),
`geofilter` drops missing geo categories, `linktest` is `-test-links`/`-test-configs`, `stats` is the
stats socket, `testutil` holds shared test helpers. `go test ./...` runs every package's tests.

## Usage

### VLESS — single route

```bash
./vless-client -link "vless://UUID@host:port?security=reality&..." -listen 127.0.0.1:1080
```

With anti-DPI obfuscation for XHTTP (when RKN/DPI blocks the connection), pass the settings via the `extra` query parameter in the VLESS link as a URL-encoded JSON object — the server admin includes these when sharing the link:

```bash
# extra={"xPaddingObfsMode":true,"xPaddingMethod":"tokenish","uplinkHTTPMethod":"PUT","sessionIDPlacement":"query"}
./vless-client \
  -link   "vless://UUID@host:port?type=xhttp&security=reality&...&extra=%7B%22xPaddingObfsMode%22%3Atrue%2C%22xPaddingMethod%22%3A%22tokenish%22%2C%22uplinkHTTPMethod%22%3A%22PUT%22%2C%22sessionIDPlacement%22%3A%22query%22%7D" \
  -listen 127.0.0.1:1080
```

Xray renamed `sessionPlacement`/`sessionKey` to `sessionIDPlacement`/`sessionIDKey`; links from older panels that still use the old names are converted automatically.

With a local/CDN address override:

```bash
./vless-client \
  -link          "vless://UUID@host:port?security=reality&..." \
  -local-address 192.168.1.1:443 \
  -listen        127.0.0.1:1080
```

### ECH (Encrypted Client Hello)

Hides the real SNI inside the TLS handshake from on-path DPI. Works with VLESS, Trojan, and Hysteria2 whenever `security=tls` (not applicable to REALITY, which already hides the real destination a different way). Pass it via `echConfigList` in the link's query string:

```bash
# Raw ECHConfigList, base64-encoded (obtained out of band, e.g. from the server admin or `dig +short TYPE65 host.example.com`)
./vless-client -link "vless://UUID@host:443?security=tls&sni=host.example.com&echConfigList=<base64>" -listen 127.0.0.1:1080

# Or let Xray fetch it itself via DNS HTTPS record lookup at connect time:
./vless-client -link "vless://UUID@host:443?security=tls&sni=host.example.com&echConfigList=udp://1.1.1.1" -listen 127.0.0.1:1080
```

`echConfigList` accepts either:
- a raw base64-encoded ECHConfigList, or
- a DNS-query spec resolved automatically: `<dnsserver>` (queries the link's `sni` for an HTTPS/ECH record) or `<domain>+<dnsserver>` to query a different domain than `sni` — `dnsserver` can be `udp://ip[:port]`, `https://.../dns-query` (DoH), or `h2c://...`

### More TLS/REALITY/TCP parameters

A few more link params for VLESS/Trojan, matching the short names Xray's own code recommends (and the same ones 3x-ui's share links use):

- `vcn=<name>` (`verifyPeerCertByName`) — verify the peer cert against a specific name instead of `sni`, for `security=tls`
- `pqv=<key>` (`mldsa65Verify`) — REALITY's post-quantum ML-DSA-65 verification key, for `security=reality`
- `headerType=http` on plain `type=tcp` — disguises the connection as plaintext HTTP (fake request line + headers), read from `path=`/`host=` (comma-separated for multiple, matching Xray's own `tcpSettings`)
- `fm=<url-encoded JSON>` — raw Xray `finalmask` passthrough, same as Hysteria2/mKCP's `fm=` below, but available on **any** transport (e.g. TCP fragment/sudoku masks)

```bash
./vless-client -link "vless://UUID@host:443?security=tls&sni=host.example.com&vcn=host.example.com" -listen 127.0.0.1:1080
./vless-client -link "vless://UUID@192.168.1.10:443?type=tcp&security=none&headerType=http&path=/&host=www.example.com" -listen 127.0.0.1:1080
```

**Unencrypted links:** Xray refuses to start a VLESS/Trojan outbound with `security=none` when the server address is a public IP or domain. Only private IPs/domains are exempt, as is VLESS with post-quantum `encryption=` (anything other than `none`). Use `security=tls` or `security=reality` for servers on the public Internet.

**TLS fragmentation:** `-fragment packets,length,delay` (or `fragment:` in YAML) splits the TLS ClientHello of every connection that goes straight to the server, so DPI can't read the SNI in one piece. It adds Xray's `fragment` finalmask TCP mask. Only `security=tls`/`reality` connections are affected; mKCP, Hysteria2 and WireGuard are UDP and are left alone. The same goes for hops to a loopback `-local-address` and connections chained through `-local-socks5`. A link that brings its own TCP masks via `fm=` keeps them. `length` and `delay` are ranges, `delay` in milliseconds:

```bash
./vless-client -link "vless://UUID@host:443?security=tls&sni=host.example.com" -listen 127.0.0.1:1080 -fragment "tlshello,100-200,10-20"
```

**Resolving the server address through DoH:** `-server-resolve-doh <url>` (or `server_resolve_doh:` in YAML) looks the proxy server's domain up through that DNS-over-HTTPS server instead of the system resolver, which the ISP may tamper with or block. `-server-resolve-ip <ip>` (`server_resolve_ip:`, optional) is the IP of that DoH server, so its own name isn't looked up through the system resolver either; it isn't needed when the URL has an IP in it. Only the server's address is resolved this way, everything else keeps using `-dns`; a server given by IP needs nothing.

```bash
./vless-client -link "vless://UUID@vpn.example.com:443?security=reality&sni=www.microsoft.com&pbk=...&type=tcp&encryption=none" -listen 127.0.0.1:1080 \
  -server-resolve-doh https://common.dot.dns.yandex.net/dns-query -server-resolve-ip 77.88.8.8
```

How it works: the proxy outbound dials with `sockopt.domainStrategy` (`UseIPv4v6`: A records, AAAA only if there are none; `UseIPv4`/`UseIPv6` with that `-dns-query-strategy`), so Xray resolves the domain right before opening the socket. Xray's DNS gets one extra server, `https+local://…` (queried directly, not through the tunnel), for `full:<server domain>` only (`skipFallback`, `finalQuery`). With `-server-resolve-ip` it's `https://…` instead, and its connection is routed to a `freedom` outbound with `redirect` to that IP (Xray's `+local` DoH ignores `dns.hosts`); the DoH TLS handshake still uses the URL's host name as SNI. The SNI, `Host` and every other setting of the connection to the server are unchanged: only the socket's address is.

**Warm-up (`-link`).** The first DoH query also has to open the TCP, TLS and HTTP/2 connection, which a mobile network often can't do quickly, and the first connection to the server is the one that matters most. So as soon as Xray has started, vless-client looks the server's domain up once through Xray's own DNS (the queries a connection would make, so they share the query and its cached answer), for up to 4.5 s, in the background: start-up doesn't wait for it. A connection that comes meanwhile waits for the warm-up's answer (at most until the warm-up is over) instead of falling back early. When it's over, one line is logged, with the time in ms and, on failure, the reason; the resolved IPs are never logged:

```
Server address: DoH warm-up done in 312 ms
Server address: DoH warm-up failed in 4500 ms, falling back to system DNS: vpn.example.com: no answer in 4500 ms
```

After that, the DoH connection is open and the answer cached for its TTL, and a connection waits at most 1.5 s for a lookup (the DoH query itself keeps its 4.5 s, so a slow answer, or a reconnect to the DoH server, still fills the cache for the next one). If the DoH server doesn't answer in time, the server's domain is looked up by the system resolver as without the flag, so the connection still works; following connections then don't wait for DoH at all until it answers again (one query at a time keeps asking in the background). A refused connection fails over at once.

`-test-links` has no warm-up: each check is an instance of its own and its untimed warm-up request makes the first lookup, which waits up to 1.5 s (A, then AAAA if that fails) before the system resolver takes over, so the checks aren't any slower.

It applies to `-link` (vless, trojan and hysteria2, the `-direct-address` route included) and `-test-links`. A loopback `-local-address` and connections chained through `-local-socks5` with `-socks5-chain` are left alone (the SOCKS5 proxy resolves the address), with a warning in the latter case; `-xray-json` ignores it with a warning. A bad URL or IP is a startup error.

**Noise:** `-noise <json>` (or `noise:` in YAML) sends junk UDP packets before the first packet to the server, against DPI of UDP protocols. The value is a JSON array of Xray noise items, exactly the `noise` field of Xray's finalmask `noise` UDP mask: `rand` (random packet of that many bytes, a range), `randRange` (byte value range, default `0-255`), `type` + `packet` (`array`, `str`, `hex` or `base64` data), `delay` (ms after that packet, a range). `{"type":"rand","packet":"10-20"}`, the old Freedom `noises` spelling, is accepted too and turned into `{"rand":"10-20"}`. The value is checked at startup the way Xray builds it.

```bash
./vless-client -link "hysteria2://auth@host:443?sni=host.example.com" -listen 127.0.0.1:1080 -noise '[{"rand":"10-20","delay":"10-16"}]'
./vless-client -wg wg0.conf -listen 127.0.0.1:1080 -noise '[{"type":"str","packet":"hello","delay":"5"},{"type":"hex","packet":"deadbeef"}]'
```

It adds a `{"type":"noise","settings":{"noise":[...]}}` mask to `finalmask.udp` of the connections that run over UDP: Hysteria2, mKCP, XHTTP over HTTP/3 (`security=tls&alpn=h3`) and WireGuard (`-wg`/`-wg-*`). TCP transports (plain TCP, WS, gRPC, HTTPUpgrade, XHTTP over HTTP/1.1 or 2) are left alone with a warning. The mask goes after the other UDP masks of the link (`salamander`, `mkcp-legacy`, `header-custom`) and before `udphop`, so its packets go onto the wire as they are, ahead of the first real packet to each destination, while the real packets are still obfuscated as before. A link that brings its own `noise` mask via `fm=` keeps it. It applies to `-link`, `-wg` and `-test-links`, not to a loopback `-local-address` or `-socks5-chain` connections, and `-xray-json` ignores it with a warning.

**Dead-connection timeout:** `-tcp-user-timeout SECONDS` (default `30`, `0` = off; `tcp_user_timeout:` in YAML) sets `TCP_USER_TIMEOUT` on the TCP connections this client opens to the server (Xray's `sockopt.tcpUserTimeout`, plus TCP keepalive at 15s idle / 15s interval so an idle connection is checked too). When the network changes under a connection (Wi-Fi to mobile, a Wi-Fi without Internet) the old socket can silently keep sending into the void for ~15 minutes, and with `-mux` everything shares that one socket. With this option the connection is dropped after the timeout without an ACK and Xray redials. It applies to vless/trojan links (the `-direct-address` route and the `-socks5-chain` outbound too, which keeps its `dialerProxy`). Hysteria2 and mKCP are UDP, and loopback `-local-address` hops, `-route-direct` traffic and `-test-links` are left alone. Linux/Android only.

### mKCP

A UDP-based transport that trades bandwidth efficiency for resilience on lossy links and, with a camouflage header, some protection against protocol fingerprinting. Works with VLESS/Trojan via `type=kcp` (or `mkcp`):

```bash
./vless-client -link "vless://UUID@host:443?security=tls&type=kcp&headerType=wechat" -listen 127.0.0.1:1080
```

- `mtu=`/`tti=`/`uplinkCapacity=`/`downlinkCapacity=`/`cwndMultiplier=`/`maxSendingWindow=` — optional numeric tuning, same meaning as Xray's `kcpSettings`; left at Xray's defaults if omitted
- `headerType=dns|dtls|srtp|utp|wechat|wireguard` — disguises packets as that protocol (the old mKCP "header type" camouflage, now Xray's `mkcp-legacy` finalmask mask)
- `seed=<password>` — the closest replacement for mKCP's old seed-based obfuscation (also `mkcp-legacy`, AES-128-GCM); must match the server. Ignored when `headerType=` is set
- `fm=<url-encoded JSON>` — raw `finalmask` passthrough for anything beyond that (e.g. `header-custom`), same convention as Hysteria2's `fm=` above; takes priority over `headerType=`/`seed=`. The old `header-<name>`/`mkcp-original`/`mkcp-aes128gcm` mask types from older panels are converted to `mkcp-legacy` automatically

mKCP traditionally ran with `security=none`, relying on `headerType=`/`seed=` camouflage instead of TLS. Xray now allows that only for private server addresses (see [Unencrypted links](#more-tlsrealitytcp-parameters)), so use `security=tls` for a public server. The client defaults to `tls` when `security` isn't set.

### VLESS — dual route with load balancer

Connects through both a local/CDN address and the direct server address. Automatically uses whichever is reachable (lowest RTT).

```bash
./vless-client \
  -link           "vless://UUID@host:port?security=reality&..." \
  -local-address  192.168.1.1:443 \
  -direct-address server.example.com:443 \
  -listen         127.0.0.1:1080 \
  -stats-socket   vless-client
```

### Trojan

```bash
./vless-client -link "trojan://password@host:443?sni=host.example.com" -listen 127.0.0.1:1080
```

Same transport/TLS/REALITY query parameters as VLESS (`type`, `security`, `sni`, `fp`, `alpn`, `path`, `host`, `headers`, etc.), minus `flow`/`encryption` which are VLESS-only.

### Hysteria2

```bash
./vless-client -link "hysteria2://auth@host:443?sni=host.example.com" -listen 127.0.0.1:1080
```

`hy2://` is accepted as an alias for `hysteria2://`. Supports `auth`, `sni`, `alpn`, `pinnedPeerCertSha256`, `verifyPeerCertByName`, Salamander/Gecko obfuscation, UDP port hopping, and congestion/bandwidth tuning. `-mux` doesn't apply to Hysteria2 (QUIC already multiplexes streams).

Self-signed certs: since `allowInsecure` was removed upstream, pin the cert instead. `pinSHA256` (the original hysteria2 URI scheme's name for it, as used by some panels) is accepted as an alias for `pinnedPeerCertSha256`/`pcs`:

```bash
./vless-client -link "hysteria2://auth@host:443?pinnedPeerCertSha256=<hex-sha256>" -listen 127.0.0.1:1080
```

Salamander obfuscation (hides the QUIC handshake from DPI) and Brutal congestion control (bandwidth caps you declare so the client doesn't back off on packet loss the way TCP-style congestion control would):

```bash
./vless-client -link "hysteria2://auth@host:443?obfs=salamander&obfs-password=<pwd>&up=100&down=100" -listen 127.0.0.1:1080
```

- `obfs=salamander` + `obfs-password=<pwd>` (`obfs_password`/`obfsPassword` also accepted — some panels use those spellings) — must match the server's configuration
- `obfs=gecko` is also accepted as an alias for `salamander` (some panels emit it as a distinct obfuscation mode with an extra padding-size range). Links carry no standard param for that range, so it behaves like plain `salamander`; to set the range, pass the mask via `fm=` with Salamander's `packetSize` (e.g. `{"udp":[{"type":"salamander","settings":{"password":"<pwd>","packetSize":"500-1200"}}]}`)
- `up=`/`down=` — your own uplink/downlink caps in Mbps (a bare number), or a value with an explicit unit (e.g. `up=500kbps`); setting either enables Brutal congestion control by default
- `congestion=` — override the congestion algorithm explicitly (`brutal`, `bbr`, `reno`, or `force-brutal`, which requires `up`); defaults to `brutal` when `up`/`down` is set, otherwise left to Xray's default
- `mport=<port-or-range>` — enables UDP port hopping (e.g. `mport=20000-30000`) via Xray's `udphop` mask, hopping every 5–10 s

For anything beyond that (receive-window tuning, etc.), pass the raw Xray `finalmask` block as JSON via `fm=` (URL-encoded) — the same escape hatch as XHTTP's `extra=`, and the same `fm=` convention used by panels like 3x-ui:

```bash
# fm={"udp":[{"type":"udphop","settings":{"mode":"intervalLocal,intervalRemote","remotePorts":"20000-30000","interval":"5-10"}}]}
./vless-client -link "hysteria2://auth@host:443?fm=%7B%22udp%22%3A%5B%7B%22type%22%3A%22udphop%22%2C%22settings%22%3A%7B%22mode%22%3A%22intervalLocal%2CintervalRemote%22%2C%22remotePorts%22%3A%2220000-30000%22%2C%22interval%22%3A%225-10%22%7D%7D%5D%7D" -listen 127.0.0.1:1080
```

`fm=` is authoritative for whichever sub-blocks (`udp`, `quicParams`) it defines; `obfs=`/`up=`/`down=`/`congestion=` only fill in the parts it leaves unset. `mport=` still adds a `udphop` mask unless `fm=` already has one. It goes last in the `udp` list: udphop opens the socket itself, and Xray applies the list in reverse, so the last entry is the one right on the socket (with `udphop` anywhere else every dial fails with `incorrect index`). A `udp` list brought by `fm=` is used as it is, so put `udphop` last there. The old `quicParams.udpHop` form from older panels is converted to a `udphop` mask automatically.

### VLESS — dual route with local SOCKS5 upstream

Connects through a local SOCKS5 proxy and the direct VLESS server. Automatically uses whichever is reachable.

```bash
./vless-client \
  -link           "vless://UUID@host:port?security=reality&..." \
  -local-socks5   127.0.0.1:1081 \
  -direct-address server.example.com:443 \
  -listen         127.0.0.1:1080 \
  -stats-socket   vless-client
```

### VLESS/Trojan over SOCKS5 (chain)

`-socks5-chain` changes what `-local-socks5` means: instead of being an alternate route (the dual-route mode above), it becomes the transport hop the proxy link's own connection is dialed through — VLESS/Trojan running *on top of* a local SOCKS5 upstream (e.g. Tor, another VPN's local proxy, or anything else already listening as a SOCKS5 proxy on this machine), rather than just using that SOCKS5 proxy directly. Internally this sets the outbound's `streamSettings.sockopt.dialerProxy` to a plain SOCKS5 outbound pointed at `-local-socks5` — the same pattern as [chaining VLESS through an upstream SOCKS5 in raw Xray config](https://github.com/spkprsnts/WireTurn/issues/15#issuecomment-5545513870).

```bash
./vless-client \
  -link          "vless://UUID@host:port?security=reality&..." \
  -local-socks5  127.0.0.1:9050 \
  -socks5-chain \
  -listen        127.0.0.1:1080
```

Not supported for Hysteria2 — its QUIC dialer manages its own UDP socket directly and doesn't go through Xray's generic dialer, so it can't be chained through a SOCKS5 hop this way.

Add `-direct-address` to get a dual-route version of chaining: both routes reach the **same** server, one connecting to it directly (preferred) and the other reaching it through `-local-socks5` (chained), automatically falling back to the chained route if the direct one is unreachable — useful when the direct path to the server gets blocked but the SOCKS5 upstream still has a way through:

```bash
./vless-client \
  -link           "vless://UUID@host:port?security=reality&..." \
  -local-socks5   127.0.0.1:9050 \
  -direct-address server.example.com:443 \
  -socks5-chain \
  -listen         127.0.0.1:1080
```

`-local-address` can't be combined with `-socks5-chain` + `-direct-address` (there's only one address in this mode — `-direct-address` — reached two ways), but still works normally with plain `-socks5-chain` alone, to override where the link itself points while still dialing through the SOCKS5 hop.

### Standalone SOCKS5 upstream

Use an existing SOCKS5 proxy as the upstream without any tunnel:

```bash
./vless-client \
  -local-socks5 127.0.0.1:1081 \
  -listen       127.0.0.1:1080
```

### WireGuard — from a config file

```bash
./vless-client -wg /etc/wireguard/wg0.conf -listen 127.0.0.1:1080
```

### WireGuard — from flags

```bash
./vless-client \
  -wg-private-key <base64-private-key> \
  -wg-public-key  <base64-public-key> \
  -wg-endpoint    vpn.example.com:51820 \
  -wg-address     10.0.0.2/32 \
  -listen         127.0.0.1:1080
```

### Authentication

Protect the exposed proxy with a username and password:

```bash
./vless-client \
  -link       "vless://UUID@host:port?security=reality&..." \
  -listen     127.0.0.1:1080 \
  -proxy-user alice \
  -proxy-pass secret
```

Both SOCKS5 and HTTP (`-http`) inbounds use the same credentials. Works with any mode (VLESS, WireGuard, standalone SOCKS5).

Connect through an upstream SOCKS5 that requires auth:

```bash
./vless-client \
  -local-socks5 alice:secret@127.0.0.1:1081 \
  -listen       127.0.0.1:1080
```

## YAML config file

Instead of (or alongside) flags, settings can come from a YAML file — see [config.example.yaml](config.example.yaml) for every available key. `config.yaml` in the working directory is loaded automatically if present; any flag passed explicitly on the command line overrides the corresponding value from the file.

```bash
cp config.example.yaml config.yaml
# edit config.yaml, then:
./vless-client
# or point to a different file:
./vless-client -config /path/to/other.yaml
```

## Geosite/geoip routing

`-route-direct` and `-route-block` (or `route_direct`/`route_block` in the YAML config) let you bypass or
drop traffic before it reaches the tunnel, using the same rule syntax as Xray's `routing.rules`. This works
in every mode (VLESS/Trojan/Hysteria2, WireGuard, and standalone SOCKS5). For ordered rules with ports,
networks, protocols or "direct by default", use a [`-routing` file](#ordered-routing-rules--routing)
instead.

Each is a comma-separated list of entries:

- `geosite:name` — a domain category from `geosite.dat` (e.g. `geosite:cn`, `geosite:category-ads-all`)
- `geoip:name` — an IP range category from `geoip.dat` (e.g. `geoip:cn`, `geoip:private`)
- a plain domain (e.g. `example.com`) or a CIDR (e.g. `10.0.0.0/8`)

`geosite:`/`geoip:` entries need the actual data files, downloaded separately (they're not bundled) —
e.g. from [Loyalsoldier/v2ray-rules-dat](https://github.com/Loyalsoldier/v2ray-rules-dat/releases) or the
official [v2fly](https://github.com/v2fly) builds — placed in a directory pointed to by `-assets-path`
(or the `XRAY_LOCATION_ASSET` environment variable, which `-assets-path` sets for you). Plain domains/CIDRs
don't need any data file.

Entries in one list are alternatives: a connection matches if it hits *any* of them, domains and IPs mixed freely
(`geosite:` and `geoip:` entries don't have to agree). Block rules are checked before direct rules, so blocking a specific domain still works even if it also
falls under a category you're routing directly. When any `geoip:`/CIDR entry is used, `domainStrategy`
automatically switches to `IPIfNonMatch` so domains get resolved for IP matching; otherwise it stays `AsIs`.

```bash
./vless-client -link "vless://..." -listen 127.0.0.1:1080 \
  -assets-path /etc/xray/assets \
  -route-direct "geosite:cn,geoip:cn,geoip:private" \
  -route-block "geosite:category-ads-all"
```

### Missing categories

Geo file sets differ (runetfreedom, roscomvpn, v2fly, Loyalsoldier, ...), and Xray refuses a whole config when
one entry names a category the installed file doesn't have. So before the config is loaded (in every mode,
for `-route-direct`/`-route-block`/`-route-dpi` as well as for a [`-xray-json`](#ready-made-xray-config)
config's rules and `dns`), vless-client drops the `geosite:`, `geoip:` and `ext:<file>:` entries whose
category isn't in the file, and starts with the rest:

- the entry is removed from its list; the other entries keep their order;
- a routing rule whose `domain` or `ip` list (or `source`/`sourceIP`/`localIP`) is left empty is removed
  entirely, even if it has other conditions (`port`, `network`, `inboundTag`, ...). Xray ANDs a rule's
  conditions, so keeping it without that condition would match far more than intended. Rules without such
  lists aren't touched;
- a `dns.servers` entry whose `domains` is left empty is removed; an emptied `expectIPs`/`expectedIPs` is
  removed from the server, which stays (and then accepts any answer), as is an emptied `unexpectedIPs`;
  plain server strings aren't touched;
- a `dns.hosts` key naming a missing category is removed.

Codes are compared as Xray compares them (`geosite:RU@cn` and `geoip:!ru` name `RU`). The files are
streamed for their category codes only, once per run. A geo file that doesn't exist at all, or can't be
read, is still a startup error: nothing is dropped then. With every category present, the config is left
exactly as it was.

What was dropped is logged, one line per file for people:

```
geo: geosite.dat has no category-gov-ru, foo: dropped from 3 rules (2 rules removed)
```

and exactly one line per run for the app, only when something was dropped:

```
geo: missing geoip:bar,geosite:category-gov-ru,geosite:foo
```

Its entries are lower case, `geosite:<code>`, `geoip:<code>` or `ext:<file>:<code>` (without `@attr` or
`!`), sorted, comma-separated without spaces, each listed once. Both lines go to the log (stderr) like
everything else, after the usual timestamp. `-test-links` and `-test-configs` drop missing categories from
each check's instance quietly and measure it anyway.

### DPI bypass route

`-dpi-socks host:port` (or `dpi_socks`) sends the entries in `-route-dpi` (`route_dpi`, same syntax as
above; empty = a built-in list of YouTube and Discord domains) through a local SOCKS5 DPI-bypass proxy such as
[ByeDPI](https://github.com/hufrea/byedpi) instead of the tunnel. Everything else still goes through the
tunnel. QUIC (UDP 443) to those entries is blocked, so clients fall back to TCP through the bypass.

The bypass only helps while the device has regular internet access. Every `-dpi-check-interval` seconds
(default `30`), vless-client fetches `-dpi-check` (default `https://www.youtube.com/generate_204`) through
the SOCKS5 proxy. After two failures in a row, `-route-dpi` traffic goes through the tunnel like everything
else (on whitelisted mobile networks, for example); after one success it goes back to the bypass. Switching
only swaps Xray's routing rules: Xray keeps running and open connections are not dropped. `-dpi-check`
must be a site outside such whitelists, so don't use `connectivitycheck.gstatic.com`.

```bash
./vless-client -link "vless://..." -listen 127.0.0.1:1080 \
  -assets-path /etc/xray/assets \
  -dpi-socks 127.0.0.1:1081 -route-dpi "geosite:youtube"
```

## Ordered routing rules (`-routing`)

`-routing <file.json>` (`routing:` in YAML) reads a list of routing rules, like the rule list of v2rayNG or
NekoBox. It replaces `-route-direct`, `-route-block` and `-route-dpi`: giving it together with any of them
(on the command line or in YAML) is a startup error. Those flags keep working as before without it. The
file is read once at startup; a file that can't be read, isn't valid JSON or has an invalid rule is a
startup error naming the rule (counted from 1, with its `name` if it has one) and what's wrong:

```
Invalid -routing file routing.json: rule 2 ("Торренты"): invalid "port" "70000": port 70000 is out of range 1-65535
```

```json
{
  "default": "proxy",
  "rules": [
    { "name": "Block QUIC", "enabled": true, "action": "block", "network": "udp", "port": "443" },
    { "name": "Torrents direct", "action": "direct", "protocol": ["bittorrent"] },
    {
      "action": "direct",
      "domain": ["geosite:category-ru", "domain:example.ru", "full:a.b.c", "keyword:bank", "regexp:^.+\\.ru$"],
      "ip": ["geoip:ru", "geoip:private", "10.0.0.0/8", "1.2.3.4"]
    },
    { "action": "dpi" }
  ]
}
```

**Top level:**

- `default`: `"proxy"` (also when absent) or `"direct"`, where traffic no rule matches goes.
- `rules`: a list, may be empty or absent.

**Rule fields:**

| Field | Value |
|---|---|
| `action` | Required: `"proxy"`, `"direct"`, `"block"` or `"dpi"` |
| `enabled` | `true` by default. A rule with `false` is skipped entirely (it still has to be well-formed JSON with known fields) |
| `name` | Free text, only for messages |
| `domain` | List in Xray's syntax: `geosite:`, `domain:`, `full:`, `keyword:`, `regexp:`, `dotless:`, a bare domain, `ext:<file>:<category>`. An empty entry, an IP, a `geoip:` entry or an invalid `regexp:` is an error |
| `ip` | List of `geoip:` (`geoip:!ru` negates), IPv4/IPv6 addresses and CIDRs, `ext:<file>:<category>`. Anything else is an error |
| `port` | String in Xray's syntax: `"443"`, `"80,443"`, `"1000-2000,8443"` (a plain number works too). Ports are 1-65535, a range must not end before it starts |
| `network` | `"tcp"`, `"udp"` or `"tcp,udp"` (order and spaces don't matter) |
| `protocol` | List of `"http"`, `"tls"`, `"quic"`, `"bittorrent"` |

Unknown fields are errors, so a misspelt condition can't silently widen its rule to everything. An
empty list or empty string counts as no condition. A rule without a single condition is an error, except
for `"dpi"` (see below). `action`, `default`, `network` and `protocol` are case-insensitive.

**Matching.** Rules are checked in file order and the first one that matches wins. Before them there is
only the DNS hijack rule (see [DNS](#dns)); after them, the final rule that sends everything else to
`default`. The conditions of a rule are ANDed and the values inside one condition ORed: `"network":
"udp", "port": "443"` is UDP to port 443, `"protocol": ["quic", "tls"]` is QUIC or TLS. The exception is
`domain` and `ip`: like the `-route-*` lists, a rule with both means "these sites **or** these addresses".
It becomes two Xray rules with the same action, the `domain` one first, then the `ip` one, both with the
rule's `port`, `network` and `protocol`. When any rule has `ip`, `domainStrategy` is `IPIfNonMatch`
(domains are resolved to check them against `ip`), otherwise `AsIs`.

**Actions:**

- `proxy`: through the tunnel, where the final rule sends traffic without `-routing`: the `proxy`
  outbound, or the dual-route balancer (`-direct-address`, `-local-socks5` with `-link`, `-socks5-chain`
  with `-direct-address`).
- `direct`: straight out, through the freedom outbound `bypass-out` (the same one `-route-direct` uses).
- `block`: dropped, through the blackhole outbound `block-out`.
- `dpi`: through `-dpi-socks`, exactly like `-route-dpi` (see [DPI bypass route](#dpi-bypass-route)): a
  copy of the rule limited to UDP 443 goes right before it to `block-out`, so QUIC can't bypass ByeDPI
  (left out when the rule can't match UDP 443 anyway, e.g. `"network": "tcp"` or `"port": "80"`); while
  `-dpi-check` fails, these rules are taken out of the live router and their traffic falls through to the
  rules after them. A `dpi` rule without any condition takes the built-in YouTube and Discord list as its
  `domain`. Without `-dpi-socks`, `dpi` rules are skipped with one warning; with `-dpi-socks` but no
  enabled `dpi` rule, `-dpi-socks` does nothing (also with a warning). There may be several `dpi` rules.

Outbounds are only added when a rule uses them (or `"default": "direct"` for `bypass-out`). An empty
`rules` with `"default": "proxy"` gives exactly the config of a run without any routing flags.

**DPI rule tags.** Xray refuses a repeated `ruleTag`, so each half of each `dpi` rule has its own, `n`
being the rule's number in the file: `dpi-route-<n>` (domain half), `dpi-route-<n>-ip` (ip half),
`dpi-route-<n>-quic` and `dpi-route-<n>-ip-quic` (their QUIC copies). `-route-dpi` keeps its tags
`dpi-route`, `dpi-route-ip`, `dpi-route-quic`, `dpi-route-quic-ip`. The DPI check switches every rule
whose tag is `dpi-route` or starts with `dpi-route-`; with `-dpi-socks`, a [`-xray-json`](#ready-made-xray-config)
config can't use such tags itself.

**`"default": "direct"`.** The final rule goes to `bypass-out`, the DNS hijack rule stays first, and a
dual route keeps its balancer and health checks for the `proxy` rules. Xray's own DNS queries to the
`-dns` servers (UDP, or `tcp://` with `-local-socks5`) pass through routing too: their inbound tag is
`dns.tag`, which vless-client doesn't otherwise set, so Xray gives them a random `xray.system.<uuid>` tag,
no rule matches it, and they reach the final rule. Without `-routing` (or with `"default": "proxy"`) that
is the tunnel; with `"default": "direct"` it would be `bypass-out`, a leak, and on whitelisted networks a
DNS that doesn't work. So with `"default": "direct"` the config sets `dns.tag` to `dns-query` and puts a
rule for that inbound tag right after the DNS hijack rule, ahead of the file's rules, that sends the
queries through the tunnel (`proxy` or the balancer). The `-server-resolve-doh` server keeps its own tag
and route.

**Missing geo categories.** The rules go through the same [filter](#missing-categories) as the `-route-*`
lists, with the same log lines. Each half of a `domain`+`ip` rule is filtered on its own: a half whose list
is left empty is removed with all its other conditions, never kept as "matches everything".
`{"action": "block", "domain": ["geosite:missing"], "port": "443"}` is removed, it does not end up
blocking all of port 443.

**Protocols and sniffing.** `protocol` matches what Xray's sniffer found in the first packet of the
connection. Sniffing is on for the SOCKS5 and HTTP inbounds, with `destOverride` `http`, `tls`, `quic`
(and `fakedns` with `-fakedns`). `destOverride` only decides which sniffed domains replace the destination
address. Xray runs all of its sniffers anyway: HTTP (`http1`/`http2`, both matched by `"http"`) and TLS for
TCP, QUIC for UDP, and BitTorrent for both: the TCP handshake (`\x13BitTorrent protocol`) and uTP over UDP.
So `bittorrent` works without changing anything, and the destination override of the other protocols
stays as it was (BitTorrent has no domain to override with). Encrypted BitTorrent (MSE/PE) and DHT
aren't recognised as `bittorrent`, and HTTP trackers are seen as `http`; for those, use ports. Protocols where the server
speaks first (SMTP, SSH banners, ...) give the sniffer nothing to look at and match no `protocol`.

`-xray-json` ignores `-routing` with a warning (the config brings its own routing). `-test-links` and
`-test-configs` don't use it.

## DNS

`-dns` (or `dns` in the YAML config) is a comma-separated list of servers used for the client's own domain
resolution (e.g. matching `geoip:`/CIDR routing rules, or dialing `-direct-address`/`-local-address` when
they're hostnames). Each entry can be a plain IP (classic UDP DNS) or a scheme:

| Scheme | Meaning |
|---|---|
| `tcp://host[:port]` | DNS over TCP, routed through the tunnel like any other traffic |
| `tcp+local://host[:port]` | DNS over TCP, resolved directly instead of through the tunnel |
| `https://host/path` | DNS-over-HTTPS (DoH), routed through the tunnel |
| `https+local://host/path` | DoH, resolved directly |
| `h2c://...` / `h2c+local://...` | Same as the two above, but plaintext HTTP/2 (h2c) instead of TLS |
| `quic+local://host[:port]` | DNS-over-QUIC (DoQ), resolved directly |
| `localhost` | Use the OS's own resolver |

"Routed through the tunnel" means the DNS query itself is dispatched like normal traffic (through your
routing rules, typically ending up in the proxy tunnel) — useful for hiding DNS queries from your ISP.
"`+local`" variants bypass the tunnel/routing and query directly from the machine running vless-client.

```bash
./vless-client -link "vless://..." -listen 127.0.0.1:1080 -dns "https://1.1.1.1/dns-query,tcp+local://8.8.8.8"
```

Plain DNS queries (UDP port 53) sent through the SOCKS5 proxy are answered by these same servers, whatever resolver address they were addressed to. This lets a tun2socks layer (e.g. hev-socks5-tunnel) forward the system resolver's queries as-is to any IP, including one that only exists inside the VPN. The HTTP proxy is unaffected, since it carries no UDP.

`-dns-query-strategy` (or `dns_query_strategy`) sets Xray's `queryStrategy`: `UseIP` (Xray's default), `UseIPv4` or `UseIPv6`. It applies both to the client's own lookups and to those answered through the SOCKS5 proxy. With `UseIPv4`, AAAA queries get an empty reply, which keeps apps from connecting over IPv6 when the tunnel itself has no IPv6 (on Android, IPv6 traffic would then bypass the VPN).

### FakeDNS

`-fakedns` (or `fakedns: true`) makes every DNS lookup return a synthetic IP instead of a real one — no
DNS query ever leaves the machine. When an app then connects to that fake IP, sniffing (already enabled on
both inbounds) recovers the real domain so routing — including `-route-direct`/`-route-block` geosite/geoip
rules — still applies as if the domain had been resolved normally.

This matters for apps or protocols that resolve a hostname to an IP before connecting (rather than handing
the domain itself to the SOCKS5/HTTP proxy, which already works fine without FakeDNS) — it saves a real DNS
round-trip and keeps the domain, not just an IP, visible to routing decisions in that case.

```bash
./vless-client -link "vless://..." -listen 127.0.0.1:1080 -fakedns
```

## Link latency test

`-test-links <file>` (or `-` for stdin) checks a whole list of `vless://`, `trojan://` and `hysteria2://`/`hy2://`
links in one process and exits, without opening any ports. For each link it starts a throwaway Xray instance
with that link as its only outbound and times HTTP requests to `-test-url` through it. That's the "real
delay" as in v2rayNG, not an ICMP ping of the server's IP.

Each check first sends one untimed warm-up request, so the instance's start-up and cold caches (DNS with a
domain strategy, the OS resolver, the TLS stack) don't count. Then it sends `-test-rounds` timed requests
(2 by default), one after another, and reports the lowest time. Every request opens a new connection to
the server, as a new connection in a running profile does. If the warm-up fails, that error is reported
and no timed requests are sent. If every timed request fails, the last one's error is reported.

```bash
printf 'vless://...\ntrojan://...\nbad-link\n' | ./vless-client -test-links -
```

stdout gets one JSON line per link as soon as its check is done, so lines come in completion order:

```json
{"index":1,"ms":214}
{"index":0,"error":"timeout"}
{"index":2,"error":"invalid link: unsupported link scheme (expected vless://, trojan://, hysteria2://, or hy2://)"}
```

- `index` is the link's 0-based line number in the input. Blank lines and lines starting with `#` are
  skipped but still counted.
- `ms` is the lowest of the timed requests, each timed from sending the request to receiving the
  response status. Any HTTP status counts, and redirects aren't followed.
- `error` is a short reason: `timeout`, `connection refused`, `tls: ...`, `invalid link: ...`, and so on.
  A bad link gets an error line like any other failure.

Logs go to stderr only. The exit code is 0 once every link is checked; it's non-zero only when the
mode itself fails, for example when the file can't be opened. On SIGINT/SIGTERM, checks still running
are dropped without output and the process exits.

| Flag | Default | Description |
|---|---|---|
| `-test-url` | `http://connectivitycheck.gstatic.com/generate_204` | URL requested through each server |
| `-test-timeout` | `5` | Timeout of each request in seconds (connecting plus the response), the warm-up included |
| `-test-rounds` | `2` | Timed requests after the warm-up (`1` to `5`); the lowest time is reported |
| `-test-concurrency` | `8` | Number of checks run at once |

`-dns`, `-dns-query-strategy`, `-fragment`, `-noise`, `-server-resolve-doh`/`-server-resolve-ip` and `-assets-path` apply here too (a link resolved through DoH is measured alone, like a config with a `domainStrategy`, see below). Every other mode, routing
and proxy flag is ignored, and Mux is always off so it doesn't skew the first connection's time.

## Ready-made Xray config

`-xray-json <file>` (or `xray_json` in the YAML config) runs a ready-made Xray client config: one JSON
object, the same as an element of the array in a Remnawave/Marzban JSON subscription for Happ or v2rayNG.
A UTF-8 BOM and comments are allowed; an array or anything else that isn't an object is an error.

```bash
./vless-client -xray-json profile.json -listen 127.0.0.1:1080 -http 127.0.0.1:1081 \
  -assets-path /etc/xray/assets -stats-socket vless-client
```

The config comes from a subscription, so it's treated as untrusted. vless-client runs it nearly as is, but
replaces its inbounds and service sections and refuses anything that would open ports, touch local files
or change the process environment.

**Taken from the config as is:** `outbounds` (in their order: the first one stays Xray's default),
`routing` (rule order, port/network/protocol conditions, `domainStrategy`, balancers), `observatory` and
`burstObservatory`, `dns`, `fakeDns`, `policy`, and each outbound's transport settings: `sockopt`,
`finalmask`, `mux`.

**Replaced:**

- `inbounds` — dropped and replaced by the usual SOCKS5 inbound (tag `socks-in`) from `-listen` and, with
  `-http`, the HTTP inbound (tag `http-in`), with `-proxy-user`/`-proxy-pass`. Sniffing adds `fakedns` when
  `-fakedns` is set or the config uses FakeDNS itself.
- `inboundTag` in rules (and in a `loopback` outbound's settings) — tags of the config's `socks`, `http`,
  `mixed` and `tun` inbounds become `socks-in` (plus `http-in` with `-http`); tags of its other inbounds
  (e.g. a `dokodemo-door` `dns-in`) are dropped from the list, and a rule left without any inbound tag is
  removed.
- `log` — replaced as in the other modes (`error`, or `debug` with `-debug`), never written to a file.
- `stats` — enabled for the stats socket; `policy.system.statsOutboundUplink/Downlink` are set, the rest
  of the config's `policy` is kept.

**Added:** the DNS hijack rule (DNS sent through the SOCKS5 proxy is answered by Xray's resolver, see
[DNS](#dns)) as the first rule, and with `-dpi-socks` the [DPI bypass route](#dpi-bypass-route) rules right
after it. Their outbounds (`wt-dns-out`, `wt-block-out`, `wt-dpi-out`) go after the config's own. Startup
fails if the config already has an outbound with one of these tags, if one of its balancer selectors
would pick one up (selectors match tags by prefix, so even a selector `w` would), or if it uses `socks-in`
or `http-in` for anything else (for example as `dns.tag`). The config's `domainStrategy` stays as it is, so
with `AsIs` the `ip` entries of `-route-dpi` match only connections to a literal IP.

**Removed:**

- the `api`, `metrics` and `reverse` sections (they open ports and a control API on the device), `env`
  (sets environment variables of the process), `geodata` (downloads files into the assets directory) and
  the obsolete global `transport`;
- `reverse` in VLESS outbounds (it lets the server open connections into the device) and `webhook` in
  routing rules (it reports where connections go to an arbitrary URL);
- unknown top-level keys such as Remnawave's `remarks`.

**Rejected** (startup fails): `certificateFile`/`keyFile` (inline `certificate`/`key` are fine),
`masterKeyLog`, and `script` (Lua scripts, which Xray loads from local files; a routing script would
also bypass the DNS hijack and DPI rules). `ext:<file>:<code>` references in rules and `dns` must name a
bare file in the assets directory, without `/`, `\` or `..`. If the rules or `dns` use `geosite:`, `geoip:`
or `ext:` and the files aren't found, startup fails with an error naming the missing files. Entries naming
a category the installed file lacks are dropped instead, with the rules and DNS servers they leave empty,
and reported in a `geo: missing ...` line; see [Missing categories](#missing-categories).

Xray matches config keys case-insensitively (`"API"` is `"api"`), and so does all of the above.

The config itself is never logged, even with `-debug`: it contains keys. Only a summary is: the number
of outbounds, the default outbound's tag and whether there are balancers.

**Flags:**

| With `-xray-json` | Flags |
|---|---|
| Work as usual | `-listen`, `-http`, `-proxy-user`/`-proxy-pass`, `-stats-socket`, `-assets-path`, `-debug`, `-dpi-socks`/`-route-dpi`/`-dpi-check`/`-dpi-check-interval`, `-fakedns`, `-tcp-user-timeout` |
| Used only if the config doesn't set it | `-dns` (only without a `dns` section), `-dns-query-strategy` (only without `dns.queryStrategy`); `-fakedns` puts `fakedns` first in the config's `dns.servers` |
| Ignored with a warning | `-route-direct`, `-route-block`, `-routing`, `-fragment`, `-noise`, `-server-resolve-doh`, `-mux`, `-hc-interval`, `-hc-destination` |
| Fatal error | `-link`, `-wg`/`-wg-*`, `-local-socks5`, `-local-address`, `-direct-address`, `-socks5-chain` |

`-tcp-user-timeout` is applied to `vless`, `vmess`, `trojan` and `shadowsocks` outbounds (except over mKCP)
that don't set `sockopt.tcpUserTimeout` themselves; `freedom`, `blackhole`, `dns`, `hysteria` and
`wireguard` outbounds are left alone.

**Stats socket:** `stats` counts the traffic of the config's `vless`, `vmess`, `trojan`, `shadowsocks`,
`hysteria`, `wireguard`, `socks` and `http` outbounds. `status` reports the config's own observatory
(`"active":"none"` without one). `check` answers `not in dual-route mode`.

### Latency test for Xray configs

`-test-configs <file>` (or `-` for stdin) is `-test-links` for configs: the input is a JSON array of
configs like the ones above (e.g. a whole Remnawave JSON subscription), and the output is the same, one
line per config, with `index` being its position in the array:

```bash
./vless-client -test-configs subscription.json
```

```json
{"index":1,"ms":187}
{"index":0,"error":"timeout"}
{"index":2,"error":"invalid config: no proxy outbound (tagged \"proxy\", or of a proxy protocol)"}
```

Which outbounds are measured follows the config's last catch-all routing rule, i.e. the last rule whose
only conditions are `network` (`tcp` or `tcp,udp`), `type` and `ruleTag`:

- With `balancerTag`, every outbound of a proxy protocol (`vless`, `vmess`, `trojan`, `shadowsocks`,
  `hysteria`, `wireguard`, `socks` or `http`) whose tag starts with one of the balancer's `selector`
  entries is a candidate, plus the balancer's `fallbackTag` if it's a proxy protocol too.
- With `outboundTag`, that outbound is measured if it's of a proxy protocol.
- Otherwise (no catch-all rule, an unknown balancer, a catch-all to `freedom` and the like), the old rule
  applies: the outbound tagged `proxy` or, without one, the first outbound of a proxy protocol.

At most 16 candidates are measured; the rest are skipped with a warning on stderr. Each candidate runs in
its own throwaway instance as a separate job of the `-test-concurrency` pool, and the config's line is
written once all of them are done: the best candidate's `ms`, or, if all fail, the error of the old-rule
outbound (or of the first candidate when that outbound isn't one of them). Each instance has the candidate
plus the outbounds it's dialed through (`sockopt.dialerProxy`, or `proxySettings.tag`), no routing, and the
config's `dns` (or `-dns` without one). Xray keeps the dialer-proxy lookup and the resolver for domain
strategies process-wide, so a config with such a chain or a `domainStrategy`/`targetStrategy` is measured
alone, with no other check running at the same time. Mux is always off, `-fragment`, `-noise` and `-server-resolve-doh` aren't added, and file
references are refused as above. The warm-up and `-test-rounds` work as with `-test-links`, and so do
`-test-url`, `-test-timeout`, `-test-concurrency`, `-dns`, `-dns-query-strategy` and `-assets-path`.
Missing geo categories in the config's `dns` are [dropped](#missing-categories) without a `geo: missing`
line.

## Flags

| Flag | Default | Description |
|---|---|---|
| `-listen` | *(required)* | SOCKS5 proxy listen address `ip:port` (not needed with `-test-links`/`-test-configs`) |
| `-link` | | Proxy link: `vless://`, `trojan://`, or `hysteria2://` (`hy2://`) |
| `-xray-json` | | Ready-made Xray client config to run (one JSON object); see [Ready-made Xray config](#ready-made-xray-config) |
| `-config` | `config.yaml` | Path to YAML config file (loaded if present; CLI flags override its values) |
| `-local-address` | | Override link destination `host:port` (local/CDN route) |
| `-direct-address` | | Direct server `host:port`; enables load balancing between local and direct routes |
| `-local-socks5` | | Local SOCKS5 proxy `[user:pass@]host:port`. Used as standalone upstream, as the local route when `-link` and `-direct-address` are also set, or as the transport hop when `-socks5-chain` is set |
| `-socks5-chain` | `false` | With `-link` and `-local-socks5`: dial the proxy link's own connection through `-local-socks5` instead of treating it as an alternate route. Add `-direct-address` for a dual-route version (same server, direct preferred, chained fallback). Not supported for hysteria2 |
| `-wg` | | Path to WireGuard `.conf` file |
| `-wg-private-key` | | WireGuard private key |
| `-wg-public-key` | | WireGuard peer public key |
| `-wg-preshared-key` | | WireGuard preshared key (optional) |
| `-wg-endpoint` | | WireGuard peer endpoint `host:port` |
| `-wg-address` | | WireGuard interface addresses, comma-separated |
| `-wg-mtu` | | WireGuard MTU (optional) |
| `-wg-keepalive` | | Persistent keepalive in seconds (optional) |
| `-http` | | Optional HTTP proxy address `ip:port` |
| `-dns` | `8.8.8.8,1.1.1.1` | Comma-separated DNS servers — see [DNS](#dns) for supported schemes |
| `-dns-query-strategy` | | `UseIP`, `UseIPv4` or `UseIPv6`; empty keeps Xray's default (`UseIP`). See [DNS](#dns) |
| `-fakedns` | `false` | Hand out synthetic IPs instead of resolving for real; see [DNS](#dns) |
| `-fragment` | | Split the TLS ClientHello of direct connections: `packets,length,delay` (e.g. `tlshello,100-200,10-20`); see [TLS fragmentation](#more-tlsrealitytcp-parameters) |
| `-noise` | | Junk UDP packets before the first packet to the server (hysteria2, mKCP, XHTTP/3, WireGuard): a JSON array of Xray noise items, e.g. `[{"rand":"10-20","delay":"10-16"}]`; see [Noise](#more-tlsrealitytcp-parameters) |
| `-server-resolve-doh` | | Resolve the `-link` server's domain through this DoH URL (`https://…/dns-query`), falling back to the system resolver; warmed up at start in `-link` mode; SNI/Host unchanged. See [Resolving the server address through DoH](#more-tlsrealitytcp-parameters) |
| `-server-resolve-ip` | | IP of the `-server-resolve-doh` server (optional) |
| `-tcp-user-timeout` | `30` | Seconds without an ACK before a TCP connection to the server is dropped (`0` = off); see [Dead-connection timeout](#more-tlsrealitytcp-parameters) |
| `-stats-socket` | | Abstract Unix socket name for stats/status/check (Android/Linux only) |
| `-hc-interval` | `30` | Health check interval in seconds (dual-route mode) |
| `-hc-destination` | `http://connectivitycheck.gstatic.com/generate_204` | URL probed by the load balancer's health check (dual-route mode) |
| `-mux` | `0` | Enable Mux multiplexing with given concurrency (e.g. `8`); `0` disables. Incompatible with `flow=xtls-rprx-vision` |
| `-proxy-user` | | Username for the exposed SOCKS5/HTTP proxy |
| `-proxy-pass` | | Password for the exposed SOCKS5/HTTP proxy |
| `-assets-path` | | Directory containing `geoip.dat`/`geosite.dat` (sets `XRAY_LOCATION_ASSET`); required for `geosite:`/`geoip:` entries below |
| `-route-direct` | | Comma-separated match entries (`geosite:name`, `geoip:name`, plain domain, or CIDR) routed directly, bypassing the tunnel |
| `-route-block` | | Comma-separated match entries (same syntax) that are dropped entirely |
| `-dpi-socks` | | Local SOCKS5 DPI-bypass proxy `host:port` (e.g. ByeDPI); see [DPI bypass route](#dpi-bypass-route) |
| `-route-dpi` | *(YouTube, Discord)* | Comma-separated match entries (same syntax) sent through `-dpi-socks`; ignored without it |
| `-routing` | | Path to a JSON file of ordered routing rules (actions `proxy`/`direct`/`block`/`dpi`; conditions `domain`, `ip`, `port`, `network`, `protocol`; `default` `proxy` or `direct`); replaces `-route-direct`/`-route-block`/`-route-dpi`. See [Ordered routing rules](#ordered-routing-rules--routing) |
| `-dpi-check` | `https://www.youtube.com/generate_204` | URL fetched through `-dpi-socks` to check that the bypass path works |
| `-dpi-check-interval` | `30` | Seconds between `-dpi-check` probes |
| `-test-links` | | Check the real delay of each link in this file (`-` = stdin) and exit; see [Link latency test](#link-latency-test) |
| `-test-configs` | | Check the real delay of each Xray config in this JSON array file (`-` = stdin) and exit; see [Latency test for Xray configs](#latency-test-for-xray-configs) |
| `-debug` | `false` | Enable xray-core debug logging |

> **WireGuard config priority:** individual `-wg-*` flags override values from `-wg` config file.

## Stats socket

When `-stats-socket` is set, vless-client listens on a Linux abstract Unix domain socket. Only processes with the same UID can connect — other Android apps are rejected at the OS level via `SO_PEERCRED`.

```bash
./vless-client -link "vless://..." -listen 127.0.0.1:1080 -stats-socket vless-client
```

### Protocol

Send a single command line, receive a compact JSON response, connection closes.

**`stats`** — traffic counters

```json
{"tx_bytes":123456,"rx_bytes":654321}
```

With `-xray-json`, see [Ready-made Xray config](#ready-made-xray-config) for what `stats`, `status` and `check` report.

**`status`** — outbound health (dual-route mode)

```json
{"outbounds":[{"tag":"local","alive":true,"ping":{"avg_ms":45,"min_ms":42,"max_ms":50,"total":10,"fail":0}},{"tag":"direct","alive":false,"ping":{"avg_ms":0,"min_ms":0,"max_ms":0,"total":10,"fail":10}}],"active":"local"}
```

`active` is the tag with the lowest RTT among alive outbounds, or `"none"` if both are unreachable.

**`check [n]`** — trigger manual health checks (dual-route mode, default 1 round, max 10)

```json
{"status":"check started","rounds":3}
```

### Android usage

```kotlin
val socket = LocalSocket()
socket.connect(LocalSocketAddress("vless-client", LocalSocketAddress.Namespace.ABSTRACT))
val response = socket.inputStream.bufferedReader().readLine()
socket.close()
// response: {"tx_bytes":123,"rx_bytes":456}
```

## License

MIT
