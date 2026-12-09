package singbox

import (
	"context"
	"encoding/json"
	"maps"
	"reflect"
	"slices"
	"strings"

	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/sagernet/sing-box/option"
	singJSON "github.com/sagernet/sing/common/json"
)

var routeMatcherFields = func() map[string]int {
	matcher := reflect.TypeFor[option.RawDefaultRule]()
	fields := make(map[string]int, matcher.NumField())
	for i := range matcher.NumField() {
		field := matcher.Field(i)
		key, _, _ := strings.Cut(field.Tag.Get("json"), ",")
		if key != "" && key != "-" {
			fields[key] = i
		}
	}
	return fields
}()

func normalizeRouteMatcherKeys(ctx context.Context, cfg M) {
	route, _ := cfg["route"].(M)
	rules, ok := route["rules"].([]M)
	if !ok {
		return
	}
	normalized := slices.Clone(rules)
	for i, rule := range normalized {
		normalized[i] = normalizeRouteRule(ctx, rule)
	}
	route["rules"] = normalized
}

func normalizeRouteRule(ctx context.Context, rule M) M {
	kind, _ := rule["type"].(string)
	if kind == "logical" {
		switch children := rule["rules"].(type) {
		case []M:
			children = slices.Clone(children)
			for i, child := range children {
				children[i] = normalizeRouteRule(ctx, child)
			}
			rule = maps.Clone(rule)
			rule["rules"] = children
		case []any:
			children = slices.Clone(children)
			for i, item := range children {
				if child, ok := item.(M); ok {
					children[i] = normalizeRouteRule(ctx, child)
				}
			}
			rule = maps.Clone(rule)
			rule["rules"] = children
		}
		return rule
	}
	if kind != "" && kind != "default" {
		return rule
	}

	// The native decoder reads matchers case-insensitively, then removes their
	// exact names before strictly decoding the action. Canonicalize recognized
	// aliases while keeping their raw values. Validate duplicate spellings
	// with the actual matcher type before collapsing them to the effective
	// value, so an invalid earlier spelling cannot be hidden.
	var aliases map[string][]string
	for key := range rule {
		if _, canonical := routeMatcherFields[key]; canonical {
			continue
		}
		canonical := model.CustomConfigKey(key)
		if _, known := routeMatcherFields[canonical]; known {
			if aliases == nil {
				aliases = make(map[string][]string)
			}
			aliases[canonical] = append(aliases[canonical], key)
		}
	}
	if len(aliases) == 0 {
		return rule
	}
	var matcher *option.RawDefaultRule
	normalized := maps.Clone(rule)
	for canonical, spellings := range aliases {
		if _, exists := rule[canonical]; !exists && len(spellings) == 1 {
			// A single alias only needs its spelling changed. Keep the raw
			// value for the native decoder to validate.
			normalized[canonical] = rule[spellings[0]]
		} else {
			if matcher == nil {
				data, err := json.Marshal(rule)
				if err != nil {
					return rule
				}
				matcher = new(option.RawDefaultRule)
				if err := singJSON.UnmarshalContext(ctx, data, matcher); err != nil {
					return rule
				}
			}
			field := reflect.ValueOf(matcher).Elem().Field(routeMatcherFields[canonical])
			if field.Kind() == reflect.Slice {
				// Decoding a later array can keep previous elements at null
				// positions. Serialize the decoded slice without Listable's
				// singleton compaction so even [null] keeps its array shape.
				list := field.Convert(reflect.SliceOf(field.Type().Elem()))
				data, err := singJSON.MarshalContext(ctx, list.Interface())
				if err != nil {
					return rule
				}
				normalized[canonical] = json.RawMessage(data)
			} else {
				// Scalars ignore null. Pointer fields are TypedMaps, which
				// replace their contents on decode and are cleared by null.
				normalized[canonical], _ = model.CustomConfigValue(rule, canonical, field.Kind() == reflect.Pointer)
			}
		}
		for _, spelling := range spellings {
			delete(normalized, spelling)
		}
	}
	return normalized
}
