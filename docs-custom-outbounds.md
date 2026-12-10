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

`settings` holds the fields of the sing-box outbound itself, without `type`
and `tag`.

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
| `proxy_tag` | ❌ | Chain to another outbound (references its tag). Written as `streamSettings.sockopt.dialerProxy` on Xray and `detour` on sing-box; see Chaining |

## Chaining

`proxy_tag` names the outbound this one dials through. It behaves the same
on both kernels:

- The tag is matched ignoring case and spaces around it, as tags are, and
  the node writes it in the spelling of the outbound it names, which may be
  a static or custom config outbound. Targets of `custom_route_rules` are
  matched the same way.
- `direct` dials directly. On sing-box, a `direct` outbound without options
  cannot be a detour, so the node leaves the detour out, which dials
  directly; a `direct` replaced by one with options is dialed through.
- `block` refuses every connection of the outbound.
- A chain that leads back to an outbound already on it, or to one that does
  not exist, is refused before the kernel starts, whatever outbounds it
  passes through. On Xray, a broken chain among static and custom config
  outbounds alone, with no panel outbound on it, only logs a warning, as
  it started before; sing-box refuses it.

## Best Practices

- **Prefer** `custom_outbounds`: panel-managed, with tags and chaining that mean the same on both kernels
- **Use** `kernel.custom_outbound` only: when native fields outside `settings` are needed
