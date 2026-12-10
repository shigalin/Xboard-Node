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
// names another panel outbound or one of builtins, the built-in outbounds
// the kernels will add, spelled exactly as that tag: both kernels look the
// chained outbound up exactly, and panel outbounds do not chain through
// static or custom config outbounds, which the node passes to the kernel
// without reading.
func ValidateCustomOutboundsForKernel(outbounds []OutboundConfig, kernelType string, builtins []string) error {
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
	chainable := make(map[string]struct{}, len(outbounds)+len(builtins))
	for _, tag := range builtins {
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
			return fmt.Errorf("custom_outbounds[%d].proxy_tag references unknown outbound %q; use the exact tag of another custom outbound, direct or block", i, outbound.ProxyTag)
		}
	}

	return validateProxyTagCycles(outbounds)
}

// validateProxyTagCycles refuses proxy_tag chains that lead back to an
// outbound already on the chain. sing-box refuses such a config at start;
// Xray starts it and every connection through the chain hangs. A chain runs
// only through panel outbounds, so this sees all of it.
func validateProxyTagCycles(outbounds []OutboundConfig) error {
	next := make(map[string]string, len(outbounds))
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
	// sing-box reads settings as the outbound's own fields, keys without
	// case, so a detour there would chain the outbound outside proxy_tag,
	// which may name only panel outbounds, direct or block.
	for key := range settings {
		if strings.EqualFold(key, "detour") {
			return fmt.Errorf("custom_outbounds[%d].settings.%s is reserved; chain with proxy_tag", index, key)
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
