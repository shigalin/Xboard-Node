package model

import "strings"

type CustomRouteRule struct {
	Name     string
	Disabled bool
	Match    RouteMatch
	Action   RouteAction
}

type RouteMatch struct {
	Domains        []string
	DomainSuffixes []string
	IPCIDRs        []string
	Ports          []string
	Networks       []string
	SourceCIDRs    []string
	SourcePorts    []string
}

type RouteAction struct {
	Type   string
	Target string
}

// normalizeRouteActionType returns an action type as the kernel builders
// compare it. Validation reads the type trimmed and without case, so a type
// such as "Direct" passes it; written as given, both builders would miss it
// and route the rule to block.
func normalizeRouteActionType(actionType string) string {
	return strings.ToLower(strings.TrimSpace(actionType))
}

func cloneCustomRouteRules(src []CustomRouteRule) []CustomRouteRule {
	if len(src) == 0 {
		return nil
	}
	out := make([]CustomRouteRule, 0, len(src))
	for _, rule := range src {
		out = append(out, CustomRouteRule{
			Name:     rule.Name,
			Disabled: rule.Disabled,
			Match:    cloneRouteMatch(rule.Match),
			Action:   cloneRouteAction(rule.Action),
		})
	}
	return out
}

func cloneRouteMatch(src RouteMatch) RouteMatch {
	return RouteMatch{
		Domains:        cloneStringSlice(src.Domains),
		DomainSuffixes: cloneStringSlice(src.DomainSuffixes),
		IPCIDRs:        cloneStringSlice(src.IPCIDRs),
		Ports:          cloneStringSlice(src.Ports),
		Networks:       cloneStringSlice(src.Networks),
		SourceCIDRs:    cloneStringSlice(src.SourceCIDRs),
		SourcePorts:    cloneStringSlice(src.SourcePorts),
	}
}

func cloneRouteAction(src RouteAction) RouteAction {
	return RouteAction{
		Type:   src.Type,
		Target: src.Target,
	}
}
