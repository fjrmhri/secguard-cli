package rules

import (
	"errors"
	"fmt"
	"sort"
	"sync"
)

var (
	// ErrDuplicateRule is returned when a rule ID is registered more than once.
	ErrDuplicateRule = errors.New("duplicate rule id")
	// ErrInvalidRule is returned when rule metadata is incomplete or inconsistent.
	ErrInvalidRule = errors.New("invalid rule")
	// ErrUnknownRule is returned when a rule ID is not in the registry.
	ErrUnknownRule = errors.New("unknown rule id")
)

// Registry holds the registered analyzers and the metadata of their rules.
// It is safe for concurrent use.
type Registry struct {
	mu    sync.RWMutex
	rules map[string]RuleMetadata
	file  []RuleAnalyzer
	repo  []RepositoryAnalyzer
}

// NewRegistry returns an empty Registry.
func NewRegistry() *Registry {
	return &Registry{rules: make(map[string]RuleMetadata)}
}

// RegisterFile adds a per-file analyzer. Registration is atomic: if any of
// the analyzer's rules is invalid or already registered, nothing is added.
func (r *Registry) RegisterFile(a RuleAnalyzer) error {
	if a == nil {
		return fmt.Errorf("register file analyzer: %w: analyzer is nil", ErrInvalidRule)
	}
	return r.register(a.Rules(), func() { r.file = append(r.file, a) })
}

// RegisterRepository adds a repository-level analyzer with the same
// guarantees as RegisterFile.
func (r *Registry) RegisterRepository(a RepositoryAnalyzer) error {
	if a == nil {
		return fmt.Errorf("register repository analyzer: %w: analyzer is nil", ErrInvalidRule)
	}
	return r.register(a.Rules(), func() { r.repo = append(r.repo, a) })
}

func (r *Registry) register(metas []RuleMetadata, commit func()) error {
	if len(metas) == 0 {
		return fmt.Errorf("register analyzer: %w: analyzer declares no rules", ErrInvalidRule)
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	seen := make(map[string]struct{}, len(metas))
	for _, m := range metas {
		if m.ID == "" {
			return fmt.Errorf("register analyzer: %w: empty rule id", ErrInvalidRule)
		}
		if !m.Severity.Valid() {
			return fmt.Errorf("register rule %s: %w: severity %d", m.ID, ErrInvalidRule, int(m.Severity))
		}
		if _, dup := r.rules[m.ID]; dup {
			return fmt.Errorf("register rule %s: %w", m.ID, ErrDuplicateRule)
		}
		if _, dup := seen[m.ID]; dup {
			return fmt.Errorf("register rule %s: %w", m.ID, ErrDuplicateRule)
		}
		seen[m.ID] = struct{}{}
	}

	for _, m := range metas {
		r.rules[m.ID] = m
	}
	commit()
	return nil
}

// Rules returns the metadata of every registered rule, sorted by ID.
func (r *Registry) Rules() []RuleMetadata {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return sortedRules(r.rules, nil)
}

// Rule returns the metadata for id and whether it is registered.
func (r *Registry) Rule(id string) (RuleMetadata, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	m, ok := r.rules[id]
	return m, ok
}

// EnabledRules returns the registered rules that are not in disabled, sorted
// by ID. Listing an ID that is not registered is an error so that typos in
// configuration surface instead of silently enabling a rule.
func (r *Registry) EnabledRules(disabled []string) ([]RuleMetadata, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	skip := make(map[string]struct{}, len(disabled))
	for _, id := range disabled {
		if _, ok := r.rules[id]; !ok {
			return nil, fmt.Errorf("disable rule %q: %w", id, ErrUnknownRule)
		}
		skip[id] = struct{}{}
	}
	return sortedRules(r.rules, skip), nil
}

// FileAnalyzers returns the registered per-file analyzers in registration order.
func (r *Registry) FileAnalyzers() []RuleAnalyzer {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return append([]RuleAnalyzer(nil), r.file...)
}

// RepositoryAnalyzers returns the registered repository analyzers in
// registration order.
func (r *Registry) RepositoryAnalyzers() []RepositoryAnalyzer {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return append([]RepositoryAnalyzer(nil), r.repo...)
}

func sortedRules(all map[string]RuleMetadata, skip map[string]struct{}) []RuleMetadata {
	out := make([]RuleMetadata, 0, len(all))
	for id, m := range all {
		if _, off := skip[id]; off {
			continue
		}
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}
