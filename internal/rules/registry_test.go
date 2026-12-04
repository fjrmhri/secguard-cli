package rules

import (
	"context"
	"errors"
	"reflect"
	"testing"
)

type fakeFileAnalyzer struct{ metas []RuleMetadata }

func (f fakeFileAnalyzer) Rules() []RuleMetadata { return f.metas }
func (fakeFileAnalyzer) Applies(string) bool     { return true }
func (fakeFileAnalyzer) Analyze(context.Context, *SourceFile) ([]Finding, error) {
	return nil, nil
}

type fakeRepoAnalyzer struct{ metas []RuleMetadata }

func (f fakeRepoAnalyzer) Rules() []RuleMetadata { return f.metas }
func (fakeRepoAnalyzer) AnalyzeRepository(context.Context, ScanOptions) ([]Finding, error) {
	return nil, nil
}

func meta(id string) RuleMetadata {
	return RuleMetadata{ID: id, Name: "Rule", Severity: SeverityMedium}
}

func ids(metas []RuleMetadata) []string {
	out := make([]string, 0, len(metas))
	for _, m := range metas {
		out = append(out, m.ID)
	}
	return out
}

func TestRegistryRegisterErrors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		prepare func(t *testing.T, r *Registry)
		analyze RuleAnalyzer
		wantErr error
	}{
		{
			name: "duplicate id across analyzers is rejected",
			prepare: func(t *testing.T, r *Registry) {
				mustRegister(t, r, fakeFileAnalyzer{[]RuleMetadata{meta("SG-A-001")}})
			},
			analyze: fakeFileAnalyzer{[]RuleMetadata{meta("SG-A-001")}},
			wantErr: ErrDuplicateRule,
		},
		{
			name:    "duplicate id inside one analyzer is rejected",
			analyze: fakeFileAnalyzer{[]RuleMetadata{meta("SG-A-001"), meta("SG-A-001")}},
			wantErr: ErrDuplicateRule,
		},
		{
			name: "duplicate against a repository analyzer is rejected",
			prepare: func(t *testing.T, r *Registry) {
				if err := r.RegisterRepository(fakeRepoAnalyzer{[]RuleMetadata{meta("SG-A-001")}}); err != nil {
					t.Fatal(err)
				}
			},
			analyze: fakeFileAnalyzer{[]RuleMetadata{meta("SG-A-001")}},
			wantErr: ErrDuplicateRule,
		},
		{
			name:    "empty id is rejected",
			analyze: fakeFileAnalyzer{[]RuleMetadata{meta("")}},
			wantErr: ErrInvalidRule,
		},
		{
			name:    "invalid severity is rejected",
			analyze: fakeFileAnalyzer{[]RuleMetadata{{ID: "SG-A-001"}}},
			wantErr: ErrInvalidRule,
		},
		{
			name:    "analyzer without rules is rejected",
			analyze: fakeFileAnalyzer{},
			wantErr: ErrInvalidRule,
		},
		{
			name:    "nil analyzer is rejected",
			analyze: nil,
			wantErr: ErrInvalidRule,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r := NewRegistry()
			if tt.prepare != nil {
				tt.prepare(t, r)
			}
			before := len(r.Rules())

			err := r.RegisterFile(tt.analyze)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("RegisterFile error = %v, want %v", err, tt.wantErr)
			}
			if after := len(r.Rules()); after != before {
				t.Errorf("failed registration changed rule count: %d -> %d", before, after)
			}
		})
	}
}

func TestRegistryRegistrationIsAtomic(t *testing.T) {
	t.Parallel()

	r := NewRegistry()
	mustRegister(t, r, fakeFileAnalyzer{[]RuleMetadata{meta("SG-A-002")}})

	err := r.RegisterFile(fakeFileAnalyzer{[]RuleMetadata{meta("SG-A-001"), meta("SG-A-002")}})
	if !errors.Is(err, ErrDuplicateRule) {
		t.Fatalf("error = %v, want ErrDuplicateRule", err)
	}
	if _, ok := r.Rule("SG-A-001"); ok {
		t.Error("SG-A-001 was registered despite the failed batch")
	}
	if got := len(r.FileAnalyzers()); got != 1 {
		t.Errorf("FileAnalyzers() = %d analyzers, want 1", got)
	}
}

func TestRegistryRulesSortedByID(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		input [][]string
		want  []string
	}{
		{
			name:  "single analyzer in reverse order",
			input: [][]string{{"SG-SSH-002", "SG-DCK-001", "SG-SEC-001"}},
			want:  []string{"SG-DCK-001", "SG-SEC-001", "SG-SSH-002"},
		},
		{
			name:  "multiple analyzers interleave",
			input: [][]string{{"SG-SEC-002"}, {"SG-CMP-001", "SG-SEC-001"}},
			want:  []string{"SG-CMP-001", "SG-SEC-001", "SG-SEC-002"},
		},
		{
			name:  "empty registry",
			input: nil,
			want:  []string{},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r := NewRegistry()
			for _, group := range tt.input {
				var metas []RuleMetadata
				for _, id := range group {
					metas = append(metas, meta(id))
				}
				mustRegister(t, r, fakeFileAnalyzer{metas})
			}
			if got := ids(r.Rules()); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("Rules() ids = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestRegistryEnabledRules(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		disabled []string
		want     []string
		wantErr  error
	}{
		{name: "nothing disabled", disabled: nil, want: []string{"SG-A-001", "SG-A-002", "SG-A-003"}},
		{name: "one rule disabled", disabled: []string{"SG-A-002"}, want: []string{"SG-A-001", "SG-A-003"}},
		{name: "duplicate disabled ids are tolerated", disabled: []string{"SG-A-001", "SG-A-001"}, want: []string{"SG-A-002", "SG-A-003"}},
		{name: "all rules disabled", disabled: []string{"SG-A-001", "SG-A-002", "SG-A-003"}, want: []string{}},
		{name: "unknown id is rejected", disabled: []string{"SG-NOPE-999"}, wantErr: ErrUnknownRule},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r := NewRegistry()
			mustRegister(t, r, fakeFileAnalyzer{[]RuleMetadata{meta("SG-A-003"), meta("SG-A-001")}})
			if err := r.RegisterRepository(fakeRepoAnalyzer{[]RuleMetadata{meta("SG-A-002")}}); err != nil {
				t.Fatal(err)
			}

			got, err := r.EnabledRules(tt.disabled)
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("EnabledRules error = %v, want %v", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("EnabledRules unexpected error: %v", err)
			}
			if !reflect.DeepEqual(ids(got), tt.want) {
				t.Errorf("EnabledRules ids = %v, want %v", ids(got), tt.want)
			}
		})
	}
}

func TestRegistryAnalyzerAccessors(t *testing.T) {
	t.Parallel()

	r := NewRegistry()
	mustRegister(t, r, fakeFileAnalyzer{[]RuleMetadata{meta("SG-A-001")}})
	if err := r.RegisterRepository(fakeRepoAnalyzer{[]RuleMetadata{meta("SG-A-002")}}); err != nil {
		t.Fatal(err)
	}

	if got := len(r.FileAnalyzers()); got != 1 {
		t.Errorf("FileAnalyzers() = %d, want 1", got)
	}
	if got := len(r.RepositoryAnalyzers()); got != 1 {
		t.Errorf("RepositoryAnalyzers() = %d, want 1", got)
	}
	if m, ok := r.Rule("SG-A-002"); !ok || m.ID != "SG-A-002" {
		t.Errorf("Rule(SG-A-002) = %v, %v", m, ok)
	}
	if _, ok := r.Rule("SG-MISSING"); ok {
		t.Error("Rule(SG-MISSING) reported found")
	}

	r.FileAnalyzers()[0] = nil // mutating the copy must not affect the registry
	if r.FileAnalyzers()[0] == nil {
		t.Error("FileAnalyzers() exposes internal slice")
	}
}

func mustRegister(t *testing.T, r *Registry, a RuleAnalyzer) {
	t.Helper()
	if err := r.RegisterFile(a); err != nil {
		t.Fatalf("RegisterFile: %v", err)
	}
}
