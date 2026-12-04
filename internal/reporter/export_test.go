package reporter

import (
	"encoding/json"
	"fmt"
	"os"
)

// Update shares the -update flag with the external test package, which cannot
// define a second flag of the same name in one test binary.
var Update = update

// ValidateSARIF validates a SARIF document against the schema file at
// schemaPath and returns one message per violation.
func ValidateSARIF(schemaPath string, document []byte) ([]string, error) {
	raw, err := os.ReadFile(schemaPath)
	if err != nil {
		return nil, fmt.Errorf("read schema: %w", err)
	}
	var schema map[string]any
	if err := json.Unmarshal(raw, &schema); err != nil {
		return nil, fmt.Errorf("decode schema: %w", err)
	}
	var doc any
	if err := json.Unmarshal(document, &doc); err != nil {
		return nil, fmt.Errorf("decode document: %w", err)
	}
	return newSchemaValidator(schema).validate(doc), nil
}
