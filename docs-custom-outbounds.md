# Custom Outbounds

`tag`, `protocol` and `proxy_tag` mean the same on both kernels, unless
native `settings` on sing-box override them (see below). `settings` is
passed to the kernel in its native format, so its fields depend on the
kernel the node runs: write one example per kernel, as below.

## Example: Xray

```json
{
  "custom_outbounds": [
    {
      "tag": "warp",
      "protocol": "wireguard",
      "settings": {
        "secretKey": "<WireGuard private key>",
        "address": ["172.16.0.2/32"],
        "peers": [{"publicKey": "<peer public key>", "endpoint": "162.159.192.1:2408"}]
      }
    },
    {
      "tag": "us-proxy",
      "protocol": "socks",
      "settings": {"address": "1.2.3.4", "port": 1080},
      "proxy_tag": "warp"
    }
  ]
}
```

`settings` is the Xray outbound `settings` object. Xray accepts only flat
settings (`address`, `port`, ... directly in `settings`): the nested
`servers` / `vnext` lists are refused.

Upgrade note: the Xray this node version is built with is the first to
refuse the nested lists (earlier node builds accepted them, whatever
version string Xray reports), and the node does not convert them. This applies to `kernel.custom_outbound` and
custom config outbounds too. A node whose local config still uses
`settings.servers` (http, socks, trojan, shadowsocks) or `settings.vnext`
(vless, vmess) passes the node's validation and then fails to start on
the new version, so rewrite those outbounds to flat settings before
upgrading.

## Example: sing-box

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
      "settings": {"server": "1.2.3.4", "server_port": 1080},
      "proxy_tag": "hop"
    }
  ]
}
```

`settings` holds the fields of the sing-box outbound itself, without `tag`;
chain with `proxy_tag`.

`settings` is native configuration from the panel operator: the node passes
it to the kernel as written and does not police what native fields do. On
sing-box its fields sit at the outbound's top level, where sing-box matches
field names case-sensitively, so a `type` there replaces the protocol and a
`detour` there chains the outbound like `proxy_tag`, to any outbound;
`proxy_tag`, when set, takes precedence over it. Xray reads `settings` one
level down and ignores fields it does not know, such as `detour`.

## Supported Protocols

| Protocol | Xray | Sing-box |
|----------|------|----------|
| vmess | ✅ | ✅ |
| vless | ✅ | ✅ |
| trojan | ✅ | ✅ |
| shadowsocks | ✅ | ✅ |
| socks | ✅ | ✅ |
| http | ✅ | ✅ |
| wireguard | ✅ | ❌ (see below) |
| tuic | ❌ | ✅ |
| hysteria2 | ❌ | ✅ |
| anytls | ❌ | ✅ |
| naive | ❌ | ❌ (see below) |
| mieru | ❌ | ✅ |

sing-box 1.13 removed the WireGuard outbound in favour of the WireGuard
endpoint. The node writes a `wireguard` custom outbound as an outbound, so
sing-box refuses to start with one, although the node's validation still
accepts it.

The `naive` outbound needs the `with_naive_outbound` build tag, which the
node's builds and image do not set, so sing-box refuses to start with one
as well.

## Core Fields

| Field | Required | Description |
|-------|----------|-------------|
| `tag` | ✅ | Outbound tag, referenced in routes |
| `protocol` | ✅ | Protocol type |
| `settings` | ✅ | Protocol-specific configuration, in the kernel's native format |
| `proxy_tag` | ❌ | Chain to another outbound, `direct` or `block` (its exact tag). Written as `streamSettings.sockopt.dialerProxy` on Xray and `detour` on sing-box; see Chaining |

## Chaining

`proxy_tag` names the outbound this one dials through. It behaves the same
on both kernels:

- It names another `custom_outbounds` entry, a `kernel.custom_outbound` or
  custom config outbound, `direct` or `block`, spelled exactly as that
  tag, case and spaces included; any other value is refused when the
  config is validated. On sing-box a native `detour` in `settings` can
  chain to any outbound (see above).
- `direct` dials directly. On sing-box, a `direct` outbound without options
  cannot be a detour, so the node leaves such a detour of a panel outbound
  out, whether `proxy_tag` or a native `detour` set it, which dials
  directly; a `direct` replaced by one with options is dialed through. A
  `direct` outbound itself cannot have a detour on sing-box: a panel
  outbound whose native `type` is `direct` and that has a `proxy_tag` or a
  native `detour` is refused by sing-box before the node starts it. A
  direct outbound the local config left untagged counts too: sing-box
  names it by its position among the outbounds, and a panel detour to that
  name is left out the same way. Local outbounds are not adjusted.
  `direct` and `block` can be replaced only by a `kernel.custom_outbound`
  or `custom_outbounds` entry tagged exactly `direct` or `block`. The
  custom config cannot replace a built-in outbound that exists: its
  outbounds are added after the built-in ones, and the kernel refuses the
  duplicate tag before it starts.
  A tag such as `Direct` or `Block` removes the built-in outbound without
  replacing it. The node's own rules still name the built-in outbounds:
  private addresses go to `block`, and on sing-box the default route goes
  to `direct`. Xray has no default route: traffic that no rule matches
  leaves through the first outbound, which is the built-in `direct` while
  the node adds it. When the node does not add it, because of a tag such
  as `Direct` or because an outbound tagged exactly `direct` replaces it,
  the first outbound is instead the first `custom_outbounds` entry, or the
  first `kernel.custom_outbound` entry when there is none, and Xray
  reports no error. So on Xray a replacement `direct` receives unmatched
  traffic only if it is that first entry; on sing-box it does, through
  the node's `route.final`, unless the custom config sets another one.
  On Xray the node then refuses a `proxy_tag`, route target or route
  action that needs the removed `direct` when the config is validated,
  because Xray would start and drop those connections. A removed `block`
  stays accepted on Xray: Xray closes a connection sent to an outbound
  that does not exist, which is what `block` asks for. On sing-box the node
  accepts the names `direct` and `block` and leaves it to sing-box, which
  refuses to start when something names an outbound that does not exist;
  whether one exists depends on the native config too (an endpoint,
  `route.final`), so read its error. A local replacement is a
  local choice: the node passes it to the kernel without checking it, its
  own chain included.
- The built-in `block` refuses every connection of the outbound. A `block`
  replaced by another outbound behaves as that outbound.
- A `proxy_tag` chain that leads back to an outbound already on it is
  refused when the config is validated. On Xray this includes a chain
  that continues through a local outbound's own
  `streamSettings.sockopt.dialerProxy`, which Xray would start and which
  then exhausts memory once a connection uses it. On sing-box, a chain
  that loops or names a missing outbound through a native `detour` is
  refused by sing-box before the node starts it.

A `custom_route_rules` target may name any outbound: a panel outbound,
`direct`, `block`, or a `kernel.custom_outbound` or custom config outbound.
It too must be the exact tag, spaces included, as the tag is written; any
other target is refused when the config is validated. The node does not
see native endpoints or the tags sing-box gives untagged outbounds, so
those cannot be targets, except an endpoint tagged exactly `direct` or
`block` on sing-box.

The `action_value` of a legacy panel route with action `proxy` is not
checked: the node writes it as given, so it must be the exact tag of an
outbound. A value that names none makes Xray drop the connections that
rule matches and sing-box refuse to start.

## Best Practices

- **Prefer** `custom_outbounds`: panel-managed, with tags and chaining that mean the same on both kernels
- **Use** `kernel.custom_outbound` only: when native fields outside `settings` are needed
