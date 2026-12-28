package model

import (
	"fmt"
	"slices"
	"strings"

	"github.com/cedar2025/xboard-node/internal/config"
)

func ValidateNodeSpec(n *NodeSpec, kcfg config.KernelConfig) error {
	if n == nil {
		return nil
	}

	if n.Protocol == "naive" && n.TLS != 0 && n.TLS != 1 {
		return fmt.Errorf("Naive TLS must be 1 for direct TLS or 0 for a local TLS terminator")
	}
	if n.Protocol == "snell" {
		if n.PSKMode != "" && n.PSKMode != "shared" && n.PSKMode != "user" && n.PSKMode != "shared_userkey" {
			return fmt.Errorf("unknown Snell psk_mode")
		}
		if n.PSKMode == "shared_userkey" {
			if n.Version == 5 && n.ServerKey == "" {
				return fmt.Errorf("Snell v5 shared_userkey requires a PSK")
			}
			if n.Version == 6 {
				if len(n.ServerKey) < 12 || len(n.ServerKey) > 255 {
					return fmt.Errorf("Snell v6 shared_userkey PSK must be 12 to 255 bytes")
				}
				if n.Mode == "unsafe-raw" {
					return fmt.Errorf("Snell shared_userkey requires an encrypted mode")
				}
			}
		}
		if n.PSKMode == "user" && n.ShadowTLSServer != "" && n.ShadowTLSPassword == "" {
			return fmt.Errorf("ShadowTLS password is required for independent Snell PSKs")
		}
		if n.PSKMode == "user" && n.Mode == "unsafe-raw" {
			return fmt.Errorf("Snell independent PSKs require an encrypted mode")
		}
	}
	effectiveKernelType := strings.TrimSpace(kcfg.Type)
	if effectiveKernelType == "" {
		effectiveKernelType = strings.TrimSpace(n.KernelType)
	}
	kernelType, err := normalizeKernelType(effectiveKernelType)
	if err != nil {
		return fmt.Errorf("normalize kernel type: %w", err)
	}

	if kernelType == "xray" {
		if n.Protocol == "vless" && n.Multiplex != nil && n.Multiplex.Enabled {
			return fmt.Errorf("VLESS multiplex is not supported by xray kernel; disable multiplex before applying this node")
		}
		if n.Protocol == "hysteria" && n.Version != 2 {
			return fmt.Errorf("xray kernel requires Hysteria version 2; use singbox kernel for Hysteria v1")
		}
	}
	if n.Protocol == "hysteria" && n.Version == 2 && n.Obfs != "" {
		if n.Obfs != "salamander" && n.Obfs != "gecko" {
			return fmt.Errorf("unsupported Hysteria2 obfuscation type; use salamander or gecko")
		}
		if n.ObfsPassword == "" {
			return fmt.Errorf("Hysteria2 obfs password is required when obfuscation is enabled")
		}
	}

	customConfig := kcfg.CustomConfigData
	if customConfig == nil {
		customConfig, err = decodeCustomConfig(kcfg.CustomConfig)
		if err != nil {
			return fmt.Errorf("collect additional outbound tags: %w", err)
		}
	}
	if err := validateCustomConfigKernel(kcfg.CustomConfig, customConfig, kernelType); err != nil {
		return err
	}
	additionalOutboundSources := collectAdditionalOutboundTagSources(customConfig, kcfg.CustomOutbound)
	if err := validateOutboundTagCollisions(n.CustomOutbounds, additionalOutboundSources); err != nil {
		return fmt.Errorf("validate outbound tags: %w", err)
	}
	additionalTags := additionalTagNames(additionalOutboundSources)
	builtins := builtinOutboundTags(n.CustomOutbounds, kcfg.CustomOutbound)
	availableTags := buildAvailableOutboundTags(n.CustomOutbounds, additionalTags, builtins)
	if kernelType == "singbox" {
		// On sing-box direct and block are accepted by name, as before
		// 0b03082: an outbound of that name can come from where the node
		// does not look (a native endpoint when a local tag such as Direct
		// removed the built-in one), and sing-box refuses a missing one
		// before start. On Xray a missing one starts and drops the
		// connections, so the node checks.
		builtins = []string{"direct", "block"}
		availableTags = buildAvailableOutboundTags(n.CustomOutbounds, additionalTags, builtins)
	} else if !slices.Contains(builtins, "block") {
		// On Xray a block that a local tag such as Block removed still
		// blocks: Xray closes a connection routed to a tag that does not
		// exist and fails a dial whose dialerProxy names one. Such configs
		// ran on 579d7e1, so the name stays accepted. A removed direct
		// drops the connections it should carry and stays refused.
		builtins = append(builtins, "block")
		availableTags = buildAvailableOutboundTags(n.CustomOutbounds, additionalTags, builtins)
	}
	// A proxy_tag may also name a local outbound (kernel.custom_outbound or
	// the custom config), as it could on 579d7e1, where such chains ran.
	chainable := append(slices.Clone(builtins), additionalTags...)
	if err := ValidateCustomOutboundsForKernel(n.CustomOutbounds, kernelType, chainable); err != nil {
		return fmt.Errorf("validate custom outbounds: %w", err)
	}
	if kernelType == "xray" {
		// A proxy_tag chain may run on through a local outbound's own
		// dialerProxy and loop back; Xray starts such a config.
		customOutbounds, _ := toSliceOfMaps(customConfig["outbounds"])
		if err := validateProxyTagCycles(n.CustomOutbounds, xrayLocalDialerProxies(kcfg.CustomOutbound, customOutbounds)); err != nil {
			return fmt.Errorf("validate custom outbounds: %w", err)
		}
	}
	if err := ValidateCustomRouteRules(n.CustomRouteRules, kernelType, availableTags); err != nil {
		return fmt.Errorf("validate custom route rules: %w", err)
	}
	if err := validateTransportKernel(n.Network, kernelType); err != nil {
		return err
	}
	if err := validateProxyProtocolTrustedIPs(n, kernelType); err != nil {
		return err
	}
	return nil
}

func validateProxyProtocolTrustedIPs(n *NodeSpec, kernelType string) error {
	ips, err := n.ProxyProtocolTrustedIPs()
	if err != nil || len(ips) == 0 {
		return err
	}
	if kernelType != "xray" {
		return fmt.Errorf("proxyProtocolTrustedIPs is not supported by %s kernel; use xray kernel instead", kernelType)
	}
	switch n.Protocol {
	case "vless", "vmess", "trojan":
		return nil
	}
	return fmt.Errorf("proxyProtocolTrustedIPs is only supported on VLESS, VMess and Trojan nodes")
}

// singboxUnsupportedTransports lists transport types that sing-box does not support.
var singboxUnsupportedTransports = map[string]bool{
	"xhttp":     true,
	"splithttp": true,
}

func validateTransportKernel(network, kernelType string) error {
	net := strings.ToLower(strings.TrimSpace(network))
	if kernelType == "singbox" && singboxUnsupportedTransports[net] {
		return fmt.Errorf("transport %q is not supported by sing-box kernel; use xray kernel instead", net)
	}
	return nil
}

// ResolveKernelForNode applies the panel node's protocol policy
// without changing the configured preference for other nodes.
func ResolveKernelForNode(n *NodeSpec, configuredKernel string) string {
	if n == nil {
		return configuredKernel
	}
	if normalized, err := normalizeKernelType(configuredKernel); err == nil {
		configuredKernel = normalized
	}
	switch n.Protocol {
	case "hysteria", "hysteria2", "snell", "naive":
		return "singbox"
	case "vless":
		return "xray"
	default:
		return configuredKernel
	}
}

func normalizeKernelType(value string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "singbox", "sing-box":
		return "singbox", nil
	case "xray":
		return "xray", nil
	default:
		return "", fmt.Errorf("unsupported kernel type %q", value)
	}
}

// buildAvailableOutboundTags returns the tags a route rule may name, as
// written: both kernels look a rule's outbound up exactly.
func buildAvailableOutboundTags(structured []OutboundConfig, rawTags []string, builtins []string) map[string]struct{} {
	available := make(map[string]struct{}, len(structured)+len(rawTags)+len(builtins))
	for _, tag := range builtins {
		available[tag] = struct{}{}
	}
	for _, outbound := range structured {
		if strings.TrimSpace(outbound.Tag) != "" {
			available[outbound.Tag] = struct{}{}
		}
	}
	for _, tag := range rawTags {
		if strings.TrimSpace(tag) != "" {
			available[tag] = struct{}{}
		}
	}
	return available
}
