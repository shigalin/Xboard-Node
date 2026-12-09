package singbox

import (
	"context"
	"encoding/json"
	"maps"
	"reflect"
	"slices"
	"strings"

	"github.com/sagernet/sing-box/option"
	singJSON "github.com/sagernet/sing/common/json"
)

// sing-box decodes a rule in two passes: the matcher fields without regard
// to case, then the action, after removing the matcher fields by their
// exact names. Upstream c04cd3a61 made the action pass of reject and
// route-options rules, in route and dns rules, refuse every key it does not
// know; 7f79189's sing-box ignored them. A matcher spelled in another case
// ("DOMAIN") is such a key, although the matcher pass reads it.
// canonicalizeRuleKeys renames those matcher keys to the names sing-box
// removes, keeping the values the matcher pass reads, so these rules start
// and match as before. Other unknown keys are left for sing-box to refuse,
// as the release notes say. A rule whose matcher keys are all canonical is
// left as it is.

var (
	routeMatcherFields = matcherFields(reflect.TypeFor[option.RawDefaultRule]())
	dnsMatcherFields   = matcherFields(reflect.TypeFor[option.RawDefaultDNSRule]())
)

func matcherFields(matcher reflect.Type) map[string]int {
	fields := make(map[string]int, matcher.NumField())
	for i := range matcher.NumField() {
		key, _, _ := strings.Cut(matcher.Field(i).Tag.Get("json"), ",")
		if key != "" && key != "-" {
			fields[key] = i
		}
	}
	return fields
}

type ruleKind struct {
	fields  map[string]int
	matcher reflect.Type
}

var (
	routeRuleKind = ruleKind{routeMatcherFields, reflect.TypeFor[option.RawDefaultRule]()}
	dnsRuleKind   = ruleKind{dnsMatcherFields, reflect.TypeFor[option.RawDefaultDNSRule]()}
)

// canonicalizeRuleKeys rewrites route.rules and dns.rules in cfg. It never
// modifies a map it did not create, since the rules come from the custom
// config the kernel keeps between builds.
func canonicalizeRuleKeys(ctx context.Context, cfg M) {
	for section, kind := range map[string]ruleKind{"route": routeRuleKind, "dns": dnsRuleKind} {
		m, ok := cfg[section].(M)
		if !ok {
			continue
		}
		key, ok := soleKeyFold(m, "rules")
		if !ok {
			continue
		}
		if rules, changed := canonicalizeRules(ctx, m[key], kind); changed {
			m = maps.Clone(m)
			m[key] = rules
			cfg[section] = m
		}
	}
}

// soleKeyFold returns the key of m that matches name without regard to
// case, as sing-box reads it ("Rules" for "rules"). With several such keys
// sing-box decodes them into one list in turn, which this layer does not
// reproduce; they are left as they are.
func soleKeyFold(m M, name string) (string, bool) {
	var found string
	for key := range m {
		if strings.EqualFold(key, name) {
			if found != "" {
				return "", false
			}
			found = key
		}
	}
	return found, found != ""
}

// canonicalizeRules returns the rewritten list and whether any rule changed.
// The list keeps its type, []M or []any.
func canonicalizeRules(ctx context.Context, v any, kind ruleKind) (any, bool) {
	switch rules := v.(type) {
	case []M:
		var out []M
		for i, rule := range rules {
			if next, changed := canonicalizeRule(ctx, rule, kind); changed {
				if out == nil {
					out = slices.Clone(rules)
				}
				out[i] = next
			}
		}
		if out == nil {
			return v, false
		}
		return out, true
	case []any:
		var out []any
		for i, item := range rules {
			rule, ok := item.(M)
			if !ok {
				continue
			}
			if next, changed := canonicalizeRule(ctx, rule, kind); changed {
				if out == nil {
					out = slices.Clone(rules)
				}
				out[i] = next
			}
		}
		if out == nil {
			return v, false
		}
		return out, true
	}
	return v, false
}

func canonicalizeRule(ctx context.Context, rule M, kind ruleKind) (M, bool) {
	// Logical rules hold their children under "rules"; the type is read by
	// exact name, as sing-box reads it.
	if ruleType, _ := rule["type"].(string); ruleType == "logical" {
		children, changed := canonicalizeRules(ctx, rule["rules"], kind)
		if !changed {
			return rule, false
		}
		rule = maps.Clone(rule)
		rule["rules"] = children
		return rule, true
	} else if ruleType != "" && ruleType != "default" {
		return rule, false
	}

	var aliases map[string][]string
	for key := range rule {
		if _, canonical := kind.fields[key]; canonical {
			continue
		}
		for name := range kind.fields {
			if strings.EqualFold(key, name) {
				if aliases == nil {
					aliases = make(map[string][]string)
				}
				aliases[name] = append(aliases[name], key)
				break
			}
		}
	}
	if len(aliases) == 0 {
		return rule, false
	}
	var matcher reflect.Value
	out := maps.Clone(rule)
	for name, spellings := range aliases {
		if _, exists := rule[name]; !exists && len(spellings) == 1 {
			// One spelling: only the name changes. The value stays as
			// written for sing-box to validate.
			out[name] = rule[spellings[0]]
		} else {
			// Several spellings: take the value the matcher pass ends with.
			if !matcher.IsValid() {
				data, err := json.Marshal(rule)
				if err != nil {
					return rule, false
				}
				matcher = reflect.New(kind.matcher)
				if err := singJSON.UnmarshalContext(ctx, data, matcher.Interface()); err != nil {
					// sing-box rejects the rule either way.
					return rule, false
				}
			}
			field := matcher.Elem().Field(kind.fields[name])
			value := field.Interface()
			if field.Kind() == reflect.Slice {
				// Encode the plain slice, so a one-element list keeps its
				// array form.
				value = field.Convert(reflect.SliceOf(field.Type().Elem())).Interface()
			}
			data, err := singJSON.MarshalContext(ctx, value)
			if err != nil {
				return rule, false
			}
			out[name] = json.RawMessage(data)
		}
		for _, spelling := range spellings {
			delete(out, spelling)
		}
	}
	return out, true
}
