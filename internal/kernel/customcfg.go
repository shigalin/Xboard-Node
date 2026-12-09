package kernel

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/nlog"
	"gopkg.in/yaml.v3"
)

// ResolveCustomConfig returns the custom config a kernel should merge: the
// snapshot the service loaded into kcfg when present, otherwise the file at
// kcfg.CustomConfig. Its top-level keys are in lower case, as
// model.NormalizeCustomConfigKeys gives them. A nil result means there is
// nothing to merge.
func ResolveCustomConfig(kcfg config.KernelConfig) (map[string]any, error) {
	custom := kcfg.CustomConfigData
	if custom == nil {
		var err error
		if custom, err = LoadCustomConfig(kcfg.CustomConfig); err != nil {
			return nil, err
		}
	}
	if len(custom) == 0 {
		return nil, nil
	}
	return model.NormalizeCustomConfigKeys(kcfg.CustomConfig, custom)
}

// OverrideCustomFields copies the fields of custom into section, except
// those whose model.CustomConfigKey is in skip. It first removes each field
// of section that the decoder reads as one of them, so the custom value is
// not mixed with the generated one. Several spellings of one field in
// custom are all copied, so the kernel's decoder chooses among them as it
// would in the custom config alone.
func OverrideCustomFields(section, custom map[string]any, skip ...string) {
	names := make(map[string]bool, len(custom))
	for key := range custom {
		names[model.CustomConfigKey(key)] = true
	}
	for _, name := range skip {
		delete(names, name)
	}
	for key := range section {
		if names[model.CustomConfigKey(key)] {
			delete(section, key)
		}
	}
	for key, value := range custom {
		if names[model.CustomConfigKey(key)] {
			section[key] = value
		}
	}
}

// WithDefaultOutbounds supplies the exact tags used by generated routes. The
// first panelAndStaticCount entries came from the panel or kernel.custom_outbound.
// Preserve the old order and numeric tags assigned to unnamed outbounds.
// Defaults previously suppressed by a mixed-case tag go after existing entries.
func WithDefaultOutbounds(outbounds, endpoints []map[string]any, panelAndStaticCount int, direct, block map[string]any) []map[string]any {
	var hasDirect, hasBlock, legacyDirect, legacyBlock bool
	nativeDirect := -1
	for i, outbound := range outbounds {
		value, _ := model.CustomConfigValue(outbound, "tag", false)
		tag, _ := value.(string)
		if tag == "direct" && !hasDirect && i >= panelAndStaticCount {
			nativeDirect = i
		}
		hasDirect = hasDirect || tag == "direct"
		hasBlock = hasBlock || tag == "block"
		if i < panelAndStaticCount {
			// 7f79189 read only the exact "tag" key here. Configs it
			// accepted keep their order and default outbound.
			legacyTag, _ := outbound["tag"].(string)
			legacyDirect = legacyDirect || strings.ToLower(legacyTag) == "direct"
			legacyBlock = legacyBlock || strings.ToLower(legacyTag) == "block"
		}
	}
	for _, endpoint := range endpoints {
		// sing-box resolves endpoint tags through the same outbound manager.
		tag, _ := endpoint["tag"].(string)
		hasDirect = hasDirect || tag == "direct"
		hasBlock = hasBlock || tag == "block"
	}
	blockIndex := panelAndStaticCount
	if nativeDirect >= 0 && !legacyDirect {
		// A native direct replaces the generated direct, which comes first:
		// the default outbound when no rule matches (Xray, and sing-box with
		// an empty final). Panel and static outbounds keep their places.
		moved := outbounds[nativeDirect]
		outbounds = slices.Insert(slices.Delete(slices.Clone(outbounds), nativeDirect, nativeDirect+1), 0, moved)
		blockIndex++
	} else if hasDirect && !legacyDirect {
		// The direct is a sing-box endpoint. Keep the configured outbounds
		// ahead of a synthesized block.
		blockIndex = len(outbounds)
	}
	if !hasBlock && !legacyBlock {
		outbounds = slices.Insert(outbounds, blockIndex, block)
	}
	if !hasDirect {
		if legacyDirect {
			outbounds = append(outbounds, direct)
		} else {
			outbounds = append([]map[string]any{direct}, outbounds...)
		}
	}
	if !hasBlock && legacyBlock {
		outbounds = append(outbounds, block)
	}
	return outbounds
}

// LoadCustomConfig reads a custom config file (JSON or YAML) and returns it
// as a generic map. Returns nil if path is empty or file does not exist.
func LoadCustomConfig(path string) (map[string]any, error) {
	if path == "" {
		return nil, nil
	}

	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			nlog.Core().Warn("custom config file not found, skipping", "path", path)
			return nil, nil
		}
		return nil, fmt.Errorf("read custom config %s: %w", path, err)
	}

	if len(data) == 0 {
		return nil, nil
	}

	result := make(map[string]any)

	trimmed := strings.TrimSpace(string(data))
	if strings.HasPrefix(trimmed, "{") {
		if err := json.Unmarshal(data, &result); err != nil {
			return nil, fmt.Errorf("parse custom config as JSON: %w", err)
		}
	} else {
		if err := yaml.Unmarshal(data, &result); err != nil {
			return nil, fmt.Errorf("parse custom config as YAML: %w", err)
		}
	}

	nlog.Core().Info("loaded custom config", "path", path, "keys", mapKeys(result))
	return result, nil
}

// MergeAppendList appends items from src list into dst, returning the merged list.
// Each item is converted to map[string]any for JSON-marshal compatibility.
func MergeAppendList(dst []map[string]any, srcRaw any) []map[string]any {
	srcList, ok := toSliceOfMaps(srcRaw)
	if !ok {
		return dst
	}
	return append(dst, srcList...)
}

// MergePrependList prepends items from src list before dst items.
func MergePrependList(dst []map[string]any, srcRaw any) []map[string]any {
	srcList, ok := toSliceOfMaps(srcRaw)
	if !ok {
		return dst
	}
	return append(srcList, dst...)
}

func toSliceOfMaps(v any) ([]map[string]any, bool) {
	if v == nil {
		return nil, false
	}
	switch items := v.(type) {
	case []any:
		result := make([]map[string]any, 0, len(items))
		for _, item := range items {
			if m, ok := toMap(item); ok {
				result = append(result, m)
			}
		}
		return result, len(result) > 0
	case []map[string]any:
		return items, len(items) > 0
	default:
		return nil, false
	}
}

func toMap(v any) (map[string]any, bool) {
	switch m := v.(type) {
	case map[string]any:
		return m, true
	case map[any]any:
		result := make(map[string]any, len(m))
		for k, val := range m {
			result[fmt.Sprint(k)] = val
		}
		return result, true
	default:
		return nil, false
	}
}

func mapKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	return keys
}
