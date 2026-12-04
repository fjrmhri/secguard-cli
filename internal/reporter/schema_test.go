package reporter

import (
	"fmt"
	"math"
	"regexp"
	"slices"
	"strings"
)

// schemaValidator checks a decoded JSON document against the subset of JSON
// Schema draft-04 that the SARIF 2.1.0 schema uses: $ref into #/definitions,
// type, enum, properties, required, additionalProperties, items, minItems,
// uniqueItems, minimum, maximum, pattern, anyOf and oneOf. "format" is not
// asserted. Keeping this in test code avoids a runtime dependency.
type schemaValidator struct {
	root     map[string]any
	patterns map[string]*regexp.Regexp
}

func newSchemaValidator(root map[string]any) *schemaValidator {
	return &schemaValidator{root: root, patterns: map[string]*regexp.Regexp{}}
}

// validate returns one message per violation, each prefixed with the JSON path.
func (s *schemaValidator) validate(doc any) []string {
	return s.check(s.root, doc, "$")
}

func (s *schemaValidator) check(schema map[string]any, v any, path string) []string {
	if ref, ok := schema["$ref"].(string); ok {
		target, err := s.resolve(ref)
		if err != nil {
			return []string{fmt.Sprintf("%s: %v", path, err)}
		}
		return s.check(target, v, path)
	}

	var errs []string
	add := func(format string, a ...any) { errs = append(errs, path+": "+fmt.Sprintf(format, a...)) }

	if t, ok := schema["type"].(string); ok && !typeMatches(t, v) {
		add("want type %s, got %T", t, v)
		return errs
	}
	if enum, ok := schema["enum"].([]any); ok && !slices.Contains(enum, v) {
		add("value %v is not one of %v", v, enum)
	}
	if alts, ok := schema["anyOf"].([]any); ok && !s.matchesAny(alts, v, path, 1) {
		add("matches none of the anyOf alternatives")
	}
	if alts, ok := schema["oneOf"].([]any); ok && !s.matchesAny(alts, v, path, 1) {
		add("matches none of the oneOf alternatives")
	}

	switch val := v.(type) {
	case string:
		if p, ok := schema["pattern"].(string); ok && !s.pattern(p).MatchString(val) {
			add("%q does not match pattern %s", val, p)
		}
	case float64:
		if m, ok := schema["minimum"].(float64); ok && val < m {
			add("%v is below minimum %v", val, m)
		}
		if m, ok := schema["maximum"].(float64); ok && val > m {
			add("%v is above maximum %v", val, m)
		}
	case []any:
		errs = append(errs, s.checkArray(schema, val, path)...)
	case map[string]any:
		errs = append(errs, s.checkObject(schema, val, path)...)
	}
	return errs
}

func (s *schemaValidator) checkArray(schema map[string]any, arr []any, path string) []string {
	var errs []string
	if m, ok := schema["minItems"].(float64); ok && float64(len(arr)) < m {
		errs = append(errs, fmt.Sprintf("%s: has %d items, want at least %v", path, len(arr), m))
	}
	if u, _ := schema["uniqueItems"].(bool); u {
		seen := map[string]bool{}
		for _, item := range arr {
			key := fmt.Sprintf("%v", item)
			if seen[key] {
				errs = append(errs, fmt.Sprintf("%s: items are not unique (%s)", path, key))
				break
			}
			seen[key] = true
		}
	}
	if items, ok := schema["items"].(map[string]any); ok {
		for i, item := range arr {
			errs = append(errs, s.check(items, item, fmt.Sprintf("%s[%d]", path, i))...)
		}
	}
	return errs
}

func (s *schemaValidator) checkObject(schema map[string]any, obj map[string]any, path string) []string {
	var errs []string
	if req, ok := schema["required"].([]any); ok {
		for _, r := range req {
			if _, present := obj[r.(string)]; !present {
				errs = append(errs, fmt.Sprintf("%s: missing required property %q", path, r))
			}
		}
	}
	props, _ := schema["properties"].(map[string]any)
	keys := make([]string, 0, len(obj))
	for k := range obj {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		child := fmt.Sprintf("%s.%s", path, k)
		if sub, ok := props[k].(map[string]any); ok {
			errs = append(errs, s.check(sub, obj[k], child)...)
			continue
		}
		switch extra := schema["additionalProperties"].(type) {
		case bool:
			if !extra {
				errs = append(errs, fmt.Sprintf("%s: additional property not allowed", child))
			}
		case map[string]any:
			errs = append(errs, s.check(extra, obj[k], child)...)
		}
	}
	return errs
}

func (s *schemaValidator) matchesAny(alts []any, v any, path string, _ int) bool {
	for _, alt := range alts {
		if sub, ok := alt.(map[string]any); ok && len(s.check(sub, v, path)) == 0 {
			return true
		}
	}
	return false
}

func (s *schemaValidator) resolve(ref string) (map[string]any, error) {
	rest, ok := strings.CutPrefix(ref, "#/")
	if !ok {
		return nil, fmt.Errorf("unsupported $ref %q", ref)
	}
	var cur any = s.root
	for _, part := range strings.Split(rest, "/") {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("$ref %q does not resolve", ref)
		}
		cur = m[part]
	}
	target, ok := cur.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("$ref %q does not resolve", ref)
	}
	return target, nil
}

func (s *schemaValidator) pattern(p string) *regexp.Regexp {
	if re, ok := s.patterns[p]; ok {
		return re
	}
	re := regexp.MustCompile(p)
	s.patterns[p] = re
	return re
}

func typeMatches(t string, v any) bool {
	switch t {
	case "object":
		_, ok := v.(map[string]any)
		return ok
	case "array":
		_, ok := v.([]any)
		return ok
	case "string":
		_, ok := v.(string)
		return ok
	case "boolean":
		_, ok := v.(bool)
		return ok
	case "null":
		return v == nil
	case "number":
		_, ok := v.(float64)
		return ok
	case "integer":
		f, ok := v.(float64)
		return ok && f == math.Trunc(f)
	}
	return false
}
