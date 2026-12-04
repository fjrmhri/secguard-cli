package rules

import (
	"encoding/json"
	"errors"
	"testing"
)

func TestParseSeverity(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		input   string
		want    Severity
		wantErr bool
	}{
		{name: "low", input: "low", want: SeverityLow},
		{name: "medium", input: "medium", want: SeverityMedium},
		{name: "high", input: "high", want: SeverityHigh},
		{name: "critical", input: "critical", want: SeverityCritical},
		{name: "upper case is accepted", input: "HIGH", want: SeverityHigh},
		{name: "surrounding whitespace is trimmed", input: "  Medium\t", want: SeverityMedium},
		{name: "empty string is rejected", input: "", wantErr: true},
		{name: "unknown name is rejected", input: "severe", wantErr: true},
		{name: "numeric string is rejected", input: "3", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := ParseSeverity(tt.input)
			if tt.wantErr {
				if !errors.Is(err, ErrInvalidSeverity) {
					t.Fatalf("ParseSeverity(%q) error = %v, want ErrInvalidSeverity", tt.input, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseSeverity(%q) unexpected error: %v", tt.input, err)
			}
			if got != tt.want {
				t.Errorf("ParseSeverity(%q) = %v, want %v", tt.input, got, tt.want)
			}
		})
	}
}

func TestSeverityMarshalText(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		sev     Severity
		want    string
		wantErr bool
	}{
		{name: "low", sev: SeverityLow, want: "low"},
		{name: "medium", sev: SeverityMedium, want: "medium"},
		{name: "high", sev: SeverityHigh, want: "high"},
		{name: "critical", sev: SeverityCritical, want: "critical"},
		{name: "zero value is rejected", sev: 0, wantErr: true},
		{name: "out of range is rejected", sev: 99, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := tt.sev.MarshalText()
			if tt.wantErr {
				if !errors.Is(err, ErrInvalidSeverity) {
					t.Fatalf("MarshalText() error = %v, want ErrInvalidSeverity", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("MarshalText() unexpected error: %v", err)
			}
			if string(got) != tt.want {
				t.Errorf("MarshalText() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestSeverityUnmarshalText(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		input   string
		want    Severity
		wantErr bool
	}{
		{name: "valid value", input: "critical", want: SeverityCritical},
		{name: "invalid value is rejected", input: "nope", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var got Severity
			err := got.UnmarshalText([]byte(tt.input))
			if tt.wantErr {
				if !errors.Is(err, ErrInvalidSeverity) {
					t.Fatalf("UnmarshalText(%q) error = %v, want ErrInvalidSeverity", tt.input, err)
				}
				if got != 0 {
					t.Errorf("value changed on failure: %v", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("UnmarshalText(%q) unexpected error: %v", tt.input, err)
			}
			if got != tt.want {
				t.Errorf("UnmarshalText(%q) = %v, want %v", tt.input, got, tt.want)
			}
		})
	}
}

func TestSeverityJSONRoundTrip(t *testing.T) {
	t.Parallel()

	type payload struct {
		Level  Severity         `json:"level"`
		Counts map[Severity]int `json:"counts"`
	}
	in := payload{
		Level:  SeverityHigh,
		Counts: map[Severity]int{SeverityLow: 2, SeverityCritical: 1},
	}

	data, err := json.Marshal(in)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	const want = `{"level":"high","counts":{"critical":1,"low":2}}`
	if string(data) != want {
		t.Errorf("Marshal = %s, want %s", data, want)
	}

	var out payload
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if out.Level != in.Level || out.Counts[SeverityLow] != 2 || out.Counts[SeverityCritical] != 1 {
		t.Errorf("round trip mismatch: %+v", out)
	}
}

func TestSeverityComparison(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		s         Severity
		threshold Severity
		want      bool
	}{
		{name: "critical meets high threshold", s: SeverityCritical, threshold: SeverityHigh, want: true},
		{name: "equal severity meets threshold", s: SeverityMedium, threshold: SeverityMedium, want: true},
		{name: "low does not meet medium threshold", s: SeverityLow, threshold: SeverityMedium, want: false},
		{name: "high does not meet critical threshold", s: SeverityHigh, threshold: SeverityCritical, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := tt.s.AtLeast(tt.threshold); got != tt.want {
				t.Errorf("%v.AtLeast(%v) = %v, want %v", tt.s, tt.threshold, got, tt.want)
			}
		})
	}

	if !(SeverityLow < SeverityMedium && SeverityMedium < SeverityHigh && SeverityHigh < SeverityCritical) {
		t.Error("severity levels are not strictly ordered")
	}
}

func TestSeverityValidAndString(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		sev       Severity
		wantValid bool
		wantStr   string
	}{
		{name: "low", sev: SeverityLow, wantValid: true, wantStr: "low"},
		{name: "critical", sev: SeverityCritical, wantValid: true, wantStr: "critical"},
		{name: "zero value", sev: 0, wantValid: false, wantStr: "unknown"},
		{name: "above critical", sev: SeverityCritical + 1, wantValid: false, wantStr: "unknown"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := tt.sev.Valid(); got != tt.wantValid {
				t.Errorf("Valid() = %v, want %v", got, tt.wantValid)
			}
			if got := tt.sev.String(); got != tt.wantStr {
				t.Errorf("String() = %q, want %q", got, tt.wantStr)
			}
		})
	}
}
