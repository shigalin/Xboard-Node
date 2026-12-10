# Custom Outbounds

`tag`, `protocol` and `proxy_tag` mean the same on both kernels. `settings`
is passed to the kernel in its native format, so its fields depend on the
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

`settings` holds the fields of the sing-box outbound itself, without `type`,
`tag` and `detour`; chain with `proxy_tag`.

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
| naive | ❌ | ✅ |
| mieru | ❌ | ✅ |

sing-box 1.13 removed the WireGuard outbound in favour of the WireGuard
endpoint. The node writes a `wireguard` custom outbound as an outbound, so
sing-box refuses to start with one, although the node's validation still
accepts it.

## Core Fields

| Field | Required | Description |
|-------|----------|-------------|
| `tag` | ✅ | Outbound tag, referenced in routes |
| `protocol` | ✅ | Protocol type |
| `settings` | ✅ | Protocol-specific configuration, in the kernel's native format |
| `proxy_tag` | ❌ | Chain to another panel outbound, `direct` or `block` (its exact tag). Written as `streamSettings.sockopt.dialerProxy` on Xray and `detour` on sing-box; see Chaining |

## Chaining

`proxy_tag` names the outbound this one dials through. It behaves the same
on both kernels:

- It names another `custom_outbounds` entry, `direct` or `block`, spelled
  exactly as that tag, case and spaces included. Panel outbounds do not
  chain through `kernel.custom_outbound` or custom config outbounds; any
  other value is refused when the config is validated. `settings` must
  not carry `detour` (in any case): on sing-box it would chain the outbound
  outside `proxy_tag`.
- `direct` dials directly. On sing-box, a `direct` outbound without options
  cannot be a detour, so the node leaves the detour out, which dials
  directly; a `direct` replaced by one with options is dialed through.
  `direct` and `block` can be replaced only by a `kernel.custom_outbound`
  or `custom_outbounds` entry tagged exactly `direct` or `block`. The
  custom config cannot replace them: its outbounds are added after the
  built-in ones, and the kernel refuses the duplicate tag before it starts.
  A tag such as `Direct` removes the built-in `direct` without replacing
  it, so a `proxy_tag`, route target or `direct` route action that needs
  `direct` is then refused when the config is validated. A local
  replacement is a local choice: the node passes it to the kernel without
  checking it, its own chain included.
- `block` refuses every connection of the outbound.
- A chain that leads back to an outbound already on it is refused when the
  config is validated.

A `custom_route_rules` target may name any outbound: a panel outbound,
`direct`, `block`, or a `kernel.custom_outbound` or custom config outbound.
It too must be the exact tag, spaces included, as the tag is written.

The `action_value` of a legacy panel route with action `proxy` is not
checked: the node writes it as given, so it must be the exact tag of an
outbound. A value that names none makes Xray drop the connections that
rule matches and sing-box refuse to start.

## Best Practices

- **Prefer** `custom_outbounds`: panel-managed, with tags and chaining that mean the same on both kernels
- **Use** `kernel.custom_outbound` only: when native fields outside `settings` are needed
