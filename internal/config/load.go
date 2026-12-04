package config

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/fjrmhri/secguard-cli/internal/rules"
)

// FileName is the default configuration file name looked up in the scan root.
const FileName = ".secguard.yml"

// maxFileBytes bounds the configuration file read; real files are tiny.
const maxFileBytes = 1 << 20

// File mirrors the .secguard.yml schema. Zero values mean "not set".
type File struct {
	MinSeverity  string   `yaml:"min_severity"`
	MaxFileSize  string   `yaml:"max_file_size"`
	Exclude      []string `yaml:"exclude"`
	DisableRules []string `yaml:"disable_rules"`
}

// LoadFile reads and validates the configuration file at path.
func LoadFile(ctx context.Context, path string) (File, error) {
	if err := ctx.Err(); err != nil {
		return File{}, fmt.Errorf("load %s: %w", path, err)
	}

	f, err := os.Open(path)
	if err != nil {
		return File{}, fmt.Errorf("open %s: %w", path, err)
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, maxFileBytes+1))
	if err != nil {
		return File{}, fmt.Errorf("read %s: %w", path, err)
	}

	cfg, err := Parse(data)
	if err != nil {
		return File{}, fmt.Errorf("parse %s: %w", path, err)
	}
	return cfg, nil
}

// Parse decodes and validates configuration from data. Unknown fields,
// multiple YAML documents and inputs over 1 MiB are rejected. An empty input
// yields an empty File.
func Parse(data []byte) (File, error) {
	if len(data) > maxFileBytes {
		return File{}, fmt.Errorf("config exceeds %d bytes", maxFileBytes)
	}

	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)

	var cfg File
	if err := dec.Decode(&cfg); err != nil && !errors.Is(err, io.EOF) {
		return File{}, fmt.Errorf("decode config: %w", err)
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return File{}, errors.New("config must contain a single YAML document")
	}

	if err := cfg.validate(); err != nil {
		return File{}, err
	}
	return cfg, nil
}

func (f File) validate() error {
	var scratch rules.ScanOptions
	if err := f.apply(&scratch); err != nil {
		return err
	}
	return nil
}

// apply copies the values that are set in f onto opts.
func (f File) apply(opts *rules.ScanOptions) error {
	if f.MinSeverity != "" {
		sev, err := rules.ParseSeverity(f.MinSeverity)
		if err != nil {
			return fmt.Errorf("min_severity: %w", err)
		}
		opts.MinSeverity = sev
	}
	if f.MaxFileSize != "" {
		size, err := ParseSize(f.MaxFileSize)
		if err != nil {
			return fmt.Errorf("max_file_size: %w", err)
		}
		opts.MaxFileSize = size
	}
	for _, pattern := range f.Exclude {
		if strings.TrimSpace(pattern) == "" {
			return errors.New("exclude: patterns must not be empty")
		}
	}
	for _, id := range f.DisableRules {
		if strings.TrimSpace(id) == "" {
			return errors.New("disable_rules: rule ids must not be empty")
		}
	}
	if f.Exclude != nil {
		opts.Excludes = append([]string(nil), f.Exclude...)
	}
	if f.DisableRules != nil {
		opts.DisabledRules = append([]string(nil), f.DisableRules...)
	}
	return nil
}
