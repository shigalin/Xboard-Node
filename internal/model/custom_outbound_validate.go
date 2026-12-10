package model

import (
	"fmt"
	"strconv"
	"strings"
)

func ValidateCustomOutbounds(outbounds []OutboundConfig) error {
	return ValidateCustomOutboundsForKernel(outbounds, "", []string{"direct", "block"})
}

// ValidateCustomOutboundsForKernel validates the panel outbounds. A proxy_tag
// names another panel outbound or one of otherTags (the built-in outbounds
// the kernels will add and the local outbounds), spelled exactly as that
// tag: both kernels look the chained outbound up exactly.
// settings is native and not read for chaining: on sing-box a detour there
// chains the outbound to any outbound, and sing-box refuses a missing target
// or a loop before start.
func ValidateCustomOutboundsForKernel(outbounds []OutboundConfig, kernelType string, otherTags []string) error {
	if len(outbounds) == 0 {
		return nil
	}

	kernelType = strings.ToLower(strings.TrimSpace(kernelType))
	allowedProtocols := map[string]struct{}{}
	if kernelType != "" {
		support, ok := OutboundSupportMatrix()[kernelType]
		if !ok {
			return fmt.Errorf("unsupported kernel type %q", kernelType)
		}
		for _, protocol := range support.Protocols {
			allowedProtocols[strings.ToLower(protocol)] = struct{}{}
		}
	}

	seen := make(map[string]struct{}, len(outbounds))
	chainable := make(map[string]struct{}, len(outbounds)+len(otherTags))
	for _, tag := range otherTags {
		chainable[tag] = struct{}{}
	}

	for i, outbound := range outbounds {
		tag := strings.TrimSpace(outbound.Tag)
		protocol := strings.ToLower(strings.TrimSpace(outbound.Protocol))
		if tag == "" {
			return fmt.Errorf("custom_outbounds[%d].tag is required", i)
		}
		if protocol == "" {
			return fmt.Errorf("custom_outbounds[%d].protocol is required", i)
		}
		if kernelType != "" {
			if _, ok := allowedProtocols[protocol]; !ok {
				return fmt.Errorf("custom_outbounds[%d].protocol %q is not supported by kernel %q", i, outbound.Protocol, kernelType)
			}
		}
		if err := validateOutboundSettings(i, outbound.Settings); err != nil {
			return err
		}
		key := strings.ToLower(tag)
		if _, exists := seen[key]; exists {
			return fmt.Errorf("custom_outbounds[%d].tag duplicates %q", i, tag)
		}
		seen[key] = struct{}{}
		chainable[outbound.Tag] = struct{}{}
	}

	for i, outbound := range outbounds {
		if outbound.ProxyTag == "" {
			continue
		}
		if strings.TrimSpace(outbound.ProxyTag) == "" {
			return fmt.Errorf("custom_outbounds[%d].proxy_tag must not be blank", i)
		}
		if outbound.ProxyTag == outbound.Tag {
			return fmt.Errorf("custom_outbounds[%d].proxy_tag must not reference itself", i)
		}
		if _, exists := chainable[outbound.ProxyTag]; !exists {
			return fmt.Errorf("custom_outbounds[%d].proxy_tag references unknown outbound %q; use the exact tag of another outbound, direct or block", i, outbound.ProxyTag)
		}
	}

	return validateProxyTagCycles(outbounds, nil)
}

// validateProxyTagCycles refuses proxy_tag chains that lead back to an
// outbound already on the chain. sing-box refuses such a config at start;
// Xray starts it, and one connection through the chain makes the process
// spawn goroutines and allocate without bound (measured: 15000 goroutines
// and 180 MB in 3 s, still growing after the client left). localNext holds
// the onward hop of local outbounds, where the node can read one (see
// xrayLocalDialerProxies); a chain is followed from each panel outbound.
// On sing-box a loop through a native detour is refused by sing-box before
// start.
func validateProxyTagCycles(outbounds []OutboundConfig, localNext map[string]string) error {
	next := make(map[string]string, len(outbounds)+len(localNext))
	for tag, hop := range localNext {
		next[tag] = hop
	}
	for _, outbound := range outbounds {
		if outbound.ProxyTag != "" {
			next[outbound.Tag] = outbound.ProxyTag
		}
	}
	for i, outbound := range outbounds {
		start := outbound.Tag
		seen := map[string]bool{start: true}
		for tag, ok := next[start]; ok; tag, ok = next[tag] {
			if seen[tag] {
				return fmt.Errorf("custom_outbounds[%d].proxy_tag chain loops back to %q", i, tag)
			}
			seen[tag] = true
		}
	}
	return nil
}

func validateOutboundSettings(index int, settings map[string]any) error {
	if len(settings) == 0 {
		return fmt.Errorf("custom_outbounds[%d].settings is required", index)
	}
	for _, reservedKey := range []string{"tag", "protocol", "proxy_tag", "proxyTag"} {
		if _, exists := settings[reservedKey]; exists {
			return fmt.Errorf("custom_outbounds[%d].settings.%s is reserved", index, reservedKey)
		}
	}
	for _, field := range []string{"server", "uuid", "password", "method", "cipher", "private_key", "secret_key", "privateKey", "secretKey"} {
		if value, ok := settings[field]; ok {
			if strings.TrimSpace(fmt.Sprintf("%v", value)) == "" {
				return fmt.Errorf("custom_outbounds[%d].settings.%s must not be blank", index, field)
			}
		}
	}
	if value, ok := settings["server_port"]; ok {
		if _, err := asPort(value); err != nil {
			return fmt.Errorf("custom_outbounds[%d].settings.server_port %w", index, err)
		}
	}
	if value, ok := settings["serverPort"]; ok {
		if _, err := asPort(value); err != nil {
			return fmt.Errorf("custom_outbounds[%d].settings.serverPort %w", index, err)
		}
	}
	return nil
}

func asPort(value any) (int, error) {
	switch v := value.(type) {
	case int:
		if v < 1 || v > 65535 {
			return 0, fmt.Errorf("must be between 1 and 65535")
		}
		return v, nil
	case int32:
		return asPort(int(v))
	case int64:
		return asPort(int(v))
	case float64:
		if v != float64(int(v)) {
			return 0, fmt.Errorf("must be an integer")
		}
		return asPort(int(v))
	case string:
		parsed, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil {
			return 0, fmt.Errorf("must be an integer")
		}
		return asPort(parsed)
	default:
		return 0, fmt.Errorf("must be an integer")
	}
}

// xrayLocalDialerProxies returns, for each tagged local Xray outbound, the
// outbound its streamSettings.sockopt.dialerProxy names. It is used only to
// find loops, so an outbound it cannot read with certainty is left out and
// behaves as before. Keys are matched without regard to case, as Xray's JSON
// decoding does; an outbound that spells one of them twice is left out,
// because which spelling Xray takes is not the node's to guess. A loopback
// outbound is left out too: it hands the connection back to routing and
// never dials, so its dialerProxy is not a hop.
func xrayLocalDialerProxies(lists ...[]map[string]any) map[string]string {
	// field returns the value of the one key that is name in any case.
	field := func(m map[string]any, name string) (value any, ok bool) {
		found := 0
		for key, v := range m {
			if strings.EqualFold(key, name) {
				value = v
				found++
			}
		}
		return value, found == 1
	}
	next := make(map[string]string)
	for _, outbounds := range lists {
		for _, outbound := range outbounds {
			tagValue, _ := field(outbound, "tag")
			tag, _ := tagValue.(string)
			if tag == "" {
				continue
			}
			protocolValue, ok := field(outbound, "protocol")
			if protocol, _ := protocolValue.(string); !ok || strings.EqualFold(protocol, "loopback") {
				continue
			}
			stream, ok := field(outbound, "streamSettings")
			if !ok {
				continue
			}
			streamMap, _ := toMap(stream)
			sockopt, ok := field(streamMap, "sockopt")
			if !ok {
				continue
			}
			sockoptMap, _ := toMap(sockopt)
			hop, ok := field(sockoptMap, "dialerProxy")
			if name, _ := hop.(string); ok && name != "" {
				next[tag] = name
			}
		}
	}
	return next
}
