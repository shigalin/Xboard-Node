# xboard-node

Node backend for [Xboard](https://github.com/cedar2025/Xboard). Supports `sing-box` / `xray-core` dual kernels.

> **Disclaimer**: This project is for educational and learning purposes only.

## Features

- Protocols: V2Ray family, Trojan, Shadowsocks, Hysteria2, TUIC, AnyTLS, Naive
- Sync: WebSocket push + REST polling dual channel
- User controls: speed limit, device limit, alive-IP tracking, hot update
- Deploy modes: node mode, machine mode, standalone mode
- Multi-instance: single process binding multiple panels / nodes

## Install

### Docker

```bash
docker run -d --restart=always --network=host --stop-timeout=120 \
  -e apiHost=https://panel.com -e apiKey=TOKEN -e nodeID=1 \
  ghcr.io/shigalin/xboard-node:latest
```

Allow at least 120 seconds for graceful shutdown (for example, set Compose
`stop_grace_period: 120s`); the node waits for pending traffic reports and
final connection counters before exiting. Existing containers also need their
stop timeout updated when they are recreated.

### Docker Compose

```bash
git clone -b compose --depth 1 https://github.com/shigalin/xboard-node.git
cd xboard-node
vim config/config.yml   # set panel.url / token / node_id
docker compose up -d
```

### Installer (Linux systemd)

```bash
# Node mode
curl -fsSL https://raw.githubusercontent.com/shigalin/xboard-node/dev/install.sh | \
  sudo bash -s -- --mode node --panel https://panel.example.com --token TOKEN --node-id 1

# Machine mode
curl -fsSL https://raw.githubusercontent.com/shigalin/xboard-node/dev/install.sh | \
  sudo bash -s -- --mode machine --panel https://panel.example.com --token TOKEN --machine-id 1
```

## xbctl

Run `xbctl` after installation for help. Common commands:

```bash
xbctl list                          # list all instances
xbctl status                        # running status
xbctl bind add-node --panel URL --token TOKEN --node-id 1
xbctl bind add-machine --panel URL --token TOKEN --machine-id 1
xbctl bind remove-node --panel URL --node-id 1
xbctl service restart
```

## Configuration

Legacy single-panel config is fully compatible. Appending bindings auto-migrates to `instances` format. See `config.yml.example`.

**Multi-node certificate upgrade:** If a static multi-node installation has
`cert.pem` or `key.pem` in its old shared default `cert_dir`, the new binary
refuses to start until each affected node has a distinct `nodes[].cert.cert_dir`.
Before upgrading, back up the existing certificate and key, identify which
node/domain they actually cover, then place a matching pair in that node's
private directory (or reissue it) and configure unique directories for all
nodes. `nodes[].cert` replaces the entire inherited certificate configuration,
so include any other required certificate settings alongside `cert_dir`.
Do not assign a certificate to a node whose domain it does not cover;
do not remove the original files until each node's TLS handshake has been
verified. Even a locally configured `cert_mode: none` cannot bypass this check:
the panel may still supply content-mode TLS that relies on the persisted pair.
No certificate is moved automatically.

For a release, verify the candidate against an isolated Linux node and the
**actual** panel (including user revocation, reconnect and shutdown traffic
reports) before replacing a live node. Give Docker at least 120 seconds to
stop; existing containers must be recreated with the stop timeout or Compose
grace period. Passing local tests or a synthetic-panel smoke test alone is
not production acceptance.

**Upgrade compatibility:** Configurations that omit `kernel.type` (or Docker's
`KERNEL_TYPE`) now default to `xray` instead of `singbox`. Set `kernel.type: singbox`
explicitly to retain the previous preference. Panel VLESS nodes still
select Xray regardless of that preference: enabled `multiplex` (including
padding and brutal) is rejected, and sing-box-native `custom_config` must be
converted to Xray format. Disable multiplex and update clients accordingly
before upgrading these nodes. Other nodes that change kernels restart their
listeners and also require matching custom configuration.

For Naive, use `tls: 1` and provide a certificate locally or through the
panel. The [pinned sing-box inbound](https://github.com/shigalin/sing-box/blob/f8ce03ff7d75/protocol/naive/inbound.go#L98-L150)
starts HTTPS and attempts HTTP/3. If HTTP/3 cannot start, it logs a warning
and keeps HTTPS running. With `tls: 0` the node listens only on TCP at
`127.0.0.1`. A frontend in the same network namespace must terminate TLS
and forward CONNECT requests, including the authentication and padding
headers. Clients still use HTTPS on the public port.

For [device accounting](https://github.com/shigalin/sing-box/blob/f8ce03ff7d75/protocol/naive/inbound.go#L154-L171),
the frontend must overwrite `X-Forwarded-For`
with one verified client IPv4 or IPv6 address on every CONNECT request.
Never append to a client-supplied header. Only a loopback peer is trusted
on the local backend. Missing, malformed, repeated, comma-separated,
loopback or non-unicast addresses are rejected before dispatch. Use a
frontend that understands HTTP CONNECT. A raw TCP relay cannot set this
header. Direct TLS connections use the socket peer and ignore forwarded IPs.

Standalone mode keeps the configured kernel and does not apply panel protocol
selection. Set `kernel.type: singbox` for sing-box-only protocols such as TUIC,
AnyTLS, Snell, Naive, and Hysteria v1. Xray requires Hysteria version 2.

The default kernel is `xray`. For panel-backed nodes, Hysteria v1/v2, Snell,
and Naive always run on `singbox`. VLESS always runs on `xray`, regardless of transport
or `kernel.type`. Remaining protocols respect `kernel.type`.
In standalone mode, Hysteria2 supports Salamander and Gecko obfuscation on both
kernels; panel-backed Hysteria2 nodes use `singbox`. Obfuscation requires a
non-empty password. A switch restarts the listener. Use a `kernel.custom_config` file written for the selected kernel.
When applying a config or starting a kernel, the node rejects recognized
foreign options such as `route`, `routing`, and kernel-specific DNS fields.
Edits to the file take effect on the next config apply or kernel start.

In machine mode, use `nodes[].node_id` and `nodes[].kernel.custom_config`
to supply a separate native file for a discovered node. Entries override the
matching node's settings. The panel still controls which nodes are discovered.

Snell v5/v6 supports `psk_mode: user`: each user's UUID is their Snell
PSK, with no `userkey` needed. Plain Snell accepts these users on one port.
With `shadow_tls_server` set, ShadowTLS v3 uses the node-wide
`shadow_tls_password`; it forwards to an injection-only Snell inbound that
selects the user by their PSK. `shadow_tls_port` defaults to 443 and the
handshake site must support TLS 1.3. The internal inbound opens no socket.
`unsafe-raw` is rejected for independent PSKs.

Use `psk_mode: shared_userkey` for a shared Snell `server_key`, with each
user's UUID as their Snell `userkey`. The node requires a non-empty PSK for
v5 and a 12–255 byte PSK for v6. As a policy, xboard-node requires encrypted
Snell v6 in this mode. With `shadow_tls_server` set, `shadow_tls_password`
is optional. Omitting it uses each user's UUID as their ShadowTLS password.
Snell verifies the userkey and supplies the user identity for traffic and
limits. Replacing a Snell or ShadowTLS inbound during a hot reload closes its
old sessions, including idle reusable sessions. During graceful shutdown,
active shared-PSK Snell connections get time to finish.

The default/legacy `psk_mode: shared` still uses a node PSK plus UUID userkeys
for plain Snell, or per-user UUID ShadowTLS passwords when wrapped. Upgrade
the node before changing the panel mode and refresh client subscriptions.
User changes are applied in place. Removing a user or rotating their
credential closes their active proxy requests. With `shared_userkey` and a
shared ShadowTLS password, an idle transport may stay open after removal.
Snell rejects subsequent proxy requests that use the revoked userkey.
Retained users keep their connections and traffic identity. Empty user sets
reject all Snell proxy requests.

PSK lookup checks each candidate's authenticated first-record header at most
once, with a 15-second handshake deadline. Up to 16 fallback candidate groups
run concurrently per inbound; idle sockets hold no probe slot. Up to four
recent users per source (4096 sources) are tried as cryptographically verified
hints outside these slots. When a hinted v6 header is fragmented, one bounded
read-ahead can receive its remaining bytes while lookup waits for a slot. A
shorter valid candidate can use an available slot immediately without waiting
for the longer hint; its protocol inherits any pending read and preread bytes.
Closing the inbound interrupts queued reads and lookups.

Hints are a performance optimization, not guaranteed admission under overload.
Cold and wrong-PSK lookups remain linear in user count; source churn or several
users behind one address can reduce the benefit. Use connection reuse and
benchmark the expected population on the deployment machine. v5 users share
bounded replay-cache storage keyed by derived cipher key, so distinct PSKs can
safely use the same salt.

Hysteria2 accepts `gecko` and `salamander` obfuscation with default packet sizes.
The sing-box and patched sing-snell modules are pinned to published revisions
in `go.mod`, so standalone CI and Docker builds do not need sibling checkouts.
Keep both replacements when updating the Snell integration.

Hysteria v1 uses the `hysteria` ALPN by default. Update clients that explicitly
set `h3`. Credential changes on a Hysteria v1 node rebuild its inbound and
disconnect its current QUIC sessions. For panel-managed Hysteria nodes, the
panel's download limit becomes the server's upload limit, and vice versa.
The same swap applies to the panel's multiplex Brutal rates.
Standalone bandwidth values are already server-side. Hysteria2 uses Brutal
for server sends when the client advertises a nonzero receive rate. The
server's upload limit caps that rate. A client advertising zero still uses
the server's BBR path.

### Custom outbounds: the format for each kernel

An outbound is written in the format of the kernel the node runs. The two
formats are not interchangeable and the node does not convert between them.
A config that leaves the format below is passed to the kernel as written:
the kernel may refuse to start, or the outbound may fail when it is first
used. Keep to the format and the rules in this section.

For panel nodes, VLESS runs on Xray. Hysteria, Snell, and Naive run on
sing-box. Every other protocol uses `kernel.type` (default `xray`).

**Panel `custom_outbounds`.** Each entry has `tag`, `protocol`, `settings`
and, to dial through another outbound, `proxy_tag`. Only `settings` differs
between the kernels.

Xray: `settings` is the `settings` object of an Xray outbound, flat.

<!-- example: xray panel -->
```json
{
  "custom_outbounds": [
    {
      "tag": "hop",
      "protocol": "shadowsocks",
      "settings": {"address": "5.6.7.8", "port": 8388, "method": "aes-128-gcm", "password": "<password>"}
    },
    {
      "tag": "us-proxy",
      "protocol": "socks",
      "settings": {"address": "1.2.3.4", "port": 1080, "user": "<user>", "pass": "<password>"},
      "proxy_tag": "hop"
    }
  ],
  "custom_route_rules": [
    {"name": "to-us", "match": {"domain_suffixes": ["example.com"]}, "action": {"type": "route", "target": "us-proxy"}}
  ]
}
```

sing-box: `settings` holds the fields of a sing-box outbound, without `type`
and `tag`.

<!-- example: singbox panel -->
```json
{
  "custom_outbounds": [
    {
      "tag": "hop",
      "protocol": "shadowsocks",
      "settings": {"server": "5.6.7.8", "server_port": 8388, "method": "aes-128-gcm", "password": "<password>"}
    },
    {
      "tag": "us-proxy",
      "protocol": "socks",
      "settings": {"server": "1.2.3.4", "server_port": 1080, "username": "<user>", "password": "<password>"},
      "proxy_tag": "hop"
    }
  ],
  "custom_route_rules": [
    {"name": "to-us", "match": {"domain_suffixes": ["example.com"]}, "action": {"type": "route", "target": "us-proxy"}}
  ]
}
```

| In `settings` | Xray | sing-box |
|---------------|------|----------|
| Server | `address`, `port` | `server`, `server_port` |
| socks, http login | `user`, `pass` | `username`, `password` |
| shadowsocks | `method`, `password` | `method`, `password` |
| trojan | `password` (see below) | `password`, `tls` |
| vless | `id`, `encryption`, `flow` (see below) | `uuid`, `flow`, `tls` |
| vmess | `id`, `security` | `uuid`, `security` |
| TLS, transport | not available: write the outbound in the local config | `tls`, `transport` |

A panel entry on Xray carries `settings` only, so it cannot set TLS or a
transport. Without TLS, Xray accepts a trojan or vless outbound only to a
private, loopback or link-local IP address or a local name such as
`localhost`. A vless outbound whose `encryption` is a VLESS Encryption
value (from `xray vlessenc`) is accepted to any address. Write any other
trojan or vless outbound as a local outbound with TLS, as below.
`"flow": "xtls-rprx-vision"` carries TCP only over VLESS Encryption, TLS
1.3 or REALITY, so on a panel entry it needs a VLESS Encryption value: with
`"encryption": "none"` Xray starts, and every TCP connection through the
outbound fails.

**Local `kernel.custom_outbound`.** Each entry is one complete outbound in
the kernel's own format. Use it when a panel entry cannot express the
outbound, such as TLS on Xray.

<!-- example: xray local -->
```yaml
kernel:
  type: xray
  custom_outbound:
    - tag: tls-proxy
      protocol: trojan
      settings: {address: 1.2.3.4, port: 443, password: "<password>"}
      streamSettings: {security: tls, tlsSettings: {serverName: example.com}}
```

<!-- example: singbox local -->
```yaml
kernel:
  type: singbox
  custom_outbound:
    - type: trojan
      tag: tls-proxy
      server: 1.2.3.4
      server_port: 443
      password: "<password>"
      tls: {enabled: true, server_name: example.com}
```

Rules for both kernels:

- Give every outbound a `tag`, in lower case, unique across the panel
  entries, `kernel.custom_outbound` and the `kernel.custom_config` file.
- Do not tag an outbound `direct` or `block`, in any letter case. The node
  adds both.
- Refer to an outbound by its tag exactly as written, in `proxy_tag` and in
  a route `target`. `direct` and `block` may be named too.
- Chains must end: no outbound may lead back to itself.
- In panel `settings`, write only the protocol's own fields. Do not write
  `tag`, `type`, `protocol`, `detour` or `streamSettings` there; chain with
  `proxy_tag`.

Rules for Xray:

- Write flat `settings` as in the table. The nested `servers` and `vnext`
  lists are refused, in local outbounds too.
- Xray ignores fields it does not know. socks or http `settings` written
  for sing-box start without an error and the outbound does not work, so
  check the field names against the table.
- A vless outbound needs `encryption` in `settings`: `"none"`, or a VLESS
  Encryption value.
- Write key names in the letter case Xray documents (`tag`, `protocol`,
  `streamSettings`).
- A local outbound's `streamSettings.sockopt.dialerProxy` must name an
  existing outbound.

Rules for sing-box:

- To dial directly, leave `detour` out. A local outbound must not set
  `detour` to a `direct` outbound, and a `direct` outbound must not set
  `detour`.
- `wireguard` and `naive` outbounds do not start. Write WireGuard as an
  endpoint in the `kernel.custom_config` file.

What the node and each kernel do outside these rules is described in
[docs-custom-outbounds.md](docs-custom-outbounds.md); route rules are in
[docs-custom-routes.md](docs-custom-routes.md).

### Client IPs through an Nginx stream relay

On the relay server, put `stream` at the top level of `nginx.conf`.

```nginx
stream {
    include /etc/nginx/stream.d/*.conf;
}
```

Put the forwarding rule in `/etc/nginx/stream.d/xboard-node.conf`.

```nginx
server {
    listen 443;
    # listen [::]:443;  # If clients also connect over IPv6
    proxy_pass 192.0.2.10:8443;  # Node address and actual listener port
    proxy_protocol on;
}
```

Use a regular TCP `listen` for clients that connect directly to Nginx.
`proxy_protocol on` sends the client address on the upstream connection.
TLS and REALITY can terminate at xboard-node as usual. Run `nginx -t` to
validate the relay configuration.
[Nginx stream proxy documentation](https://nginx.org/en/docs/stream/ngx_stream_proxy_module.html#proxy_protocol)

For a panel-managed VLESS, VMess or Trojan node with an Xray TCP listener,
open **节点管理** (Node Management) in XBoard and choose **编辑** (Edit) in
the row for the node. Set these fields for the relay above.

| XBoard field | Value | Purpose |
| --- | --- | --- |
| 节点地址 | `relay.example.com` | Domain or IP of the Nginx relay |
| 连接端口 | `443` | Public TCP port from Nginx `listen` |
| 服务端口 | `8443` | Node's actual TCP port from Nginx `proxy_pass` |

Beside **传输协议** (Transport), click **编辑协议** (Edit Protocol). In
the **编辑协议配置** dialog, add `proxyProtocolTrustedIPs` at the top level
of the JSON. Use the Nginx source IP as seen by the node, and preserve
existing fields such as `path`, `host` and `mode`.

```json
{
  "proxyProtocolTrustedIPs": ["203.0.113.10"]
}
```

Use an xboard-node build that includes Xray support for this setting. The
node rejects the setting on sing-box and on protocols other than VLESS,
VMess and Trojan. The value must be a JSON array of IP or CIDR strings. Click
**确定** in the JSON dialog, then **提交** in the node form. Refresh client
subscriptions if the advertised address or connection port changed. In
standalone mode, put the same list under `standalone.node.network_settings`.

Direct clients connect to the node's own address and **服务端口** (`8443`
in the example). Relayed clients connect to Nginx. Both paths reach the
same node listener. Xray requires a PROXY header from the listed peers and
uses the source IP in it. For direct connections, it uses the TCP peer IP.
The node firewall must allow both Nginx and the intended direct clients on
that TCP port.

An omitted or empty list uses the existing `acceptProxyProtocol` setting.
With only `acceptProxyProtocol: true` (or `standalone.node.accept_proxy_protocol:
true`), every new connection needs a PROXY header. For that relay-only mode,
restrict the backend TCP port to Nginx's source IP.

### REALITY destinations selected by panel SNI list (Xray)

In the panel's existing REALITY **伪装站点(dest)** / SNI field, enter DNS names
separated by ASCII commas, for example `site.example.com,www.apple.com`. Set the
single REALITY **端口(port)** to `443` (or the shared target port). No additional
node-side SNI list is needed.

The node API keeps the complete comma-separated string. xboard-node trims and
normalizes the names, removes duplicates, and accepts each listed SNI. For each
connection it forwards the original TLS handshake to `<client SNI>:<shared port>`.
The client keeps its node address, connection port, UUID and REALITY credentials;
only `servername` / `serverName` changes. Updated Xboard subscriptions use the
first name as their default SNI. Upgrade both Xboard and xboard-node before using
multiple names. Each target must accept its SNI and support REALITY's handshake.

The node uses a local Unix socket for internal forwarding: on Linux an abstract
socket, which has no file for `/tmp` cleaners to delete; elsewhere a socket in a
private temporary directory. It does not need Nginx or an Xray-core patch, and
does not terminate TLS. Fragmented ClientHello
records are reassembled only to read SNI, then all original bytes are replayed
unchanged. Connections without a listed SNI (unknown or absent SNI, non-TLS or
malformed input, or a ClientHello not complete within 15 seconds or 256 KiB)
are replayed unchanged to the first listed name's destination, so probes see
that site instead of a closed connection. Destinations are never constructed
from unlisted client input. Unchanged mappings, including the first name, share
their router across overlapping reload generations, retaining REALITY
probe-cache keys. The router closes all forwarding connections
when its last owning generation closes.

The existing `reality_targets_file` can still override individual listed domains
with local HTTPS addresses, including their ports. Without such an override,
every domain uses the one panel REALITY port (default `443`). A local site must
have its own HTTPS listener; do not target the node's public REALITY listener.
Malformed lists and invalid shared ports reject the new configuration without
replacing a running instance. Single-name behavior is unchanged. This feature
is for Xray; sing-box nodes reject a comma-separated SNI as invalid node
configuration.

### Local REALITY websites

Point `kernel.reality_targets_file` (or the `realityTargetsFile` /
`REALITY_TARGETS_FILE` env vars, which take precedence) at a readable, non-empty
YAML mapping from the panel's REALITY SNI names to local HTTPS destinations:

```yaml
site.example.com: "127.0.0.1:48080"
second.example.com: "127.0.0.1:48080"
ipv6.example.com: "[::1]:48080"    # bracketed IPv6 must be quoted in YAML
```

Both kernels apply the mapping only to REALITY nodes (`tls: 2`) whose SNI
matches. The panel's SNI, credentials and listener ports stay unchanged;
unmatched nodes retain their existing destination behavior. In multi-instance
mode each instance may set its own file, and an instance without one inherits
the top-level setting — so an instance cannot opt out by leaving the field
empty. The env vars are process-wide and replace every instance's own file.

Only loopback IP destinations are accepted, so the website must listen in the
same network namespace as the node process — a site in a separate container,
reachable only on a bridge address or service name, cannot be used. An
explicitly configured missing, empty or invalid file stops configuration
loading, so a node never silently falls back to dialing its own public
listener; when a mapping is loaded but a node's SNI is absent from it, the node
logs a warning and keeps the panel destination. Restart the node after changing
the mapping; changing this file alone does not trigger hot reload.

In XBoard, put the website domain in **伪装站点（dest）** (`server_name`). Put the
loopback HTTPS address and port in the mapping file. A matching entry replaces
the entire handshake destination, including its port; the panel's
`reality_settings.server_port` is not used for that entry. Keep the VLESS
connection and server listener ports as configured for that node. Set the
client's SNI to the same website domain and refresh its subscription.
A website listening only on loopback requires this mapping.

`xboard-node --supports-reality-targets` prints `reality-targets-v1` when supported.
`xboard-node --check-reality-targets /path/to/targets.yml` validates the mapping
without starting listeners or contacting the panel. Existing published images
need to be rebuilt with this feature before deployment scripts can use it.

## Extensions

- Custom routes: [docs-custom-routes.md](docs-custom-routes.md)
- Custom outbounds: [docs-custom-outbounds.md](docs-custom-outbounds.md)
- DNS providers (ACME DNS-01): [docs-dns-providers.md](docs-dns-providers.md)

## License

MPL-2.0.
