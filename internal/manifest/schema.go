package manifest

import (
	"bytes"
	"embed"
	"fmt"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

//go:embed schema-v1.json
var schemaFiles embed.FS

var (
	compiledSchema *jsonschema.Schema
	schemaErr      error
	schemaOnce     sync.Once
)

func appSchema() (*jsonschema.Schema, error) {
	schemaOnce.Do(func() {
		data, err := schemaFiles.ReadFile("schema-v1.json")
		if err != nil {
			schemaErr = fmt.Errorf("read embedded app schema: %w", err)
			return
		}
		resource, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
		if err != nil {
			schemaErr = fmt.Errorf("parse embedded app schema: %w", err)
			return
		}
		compiler := jsonschema.NewCompiler()
		if err := compiler.AddResource("homeos-app-v1.json", resource); err != nil {
			schemaErr = fmt.Errorf("register embedded app schema: %w", err)
			return
		}
		compiledSchema, schemaErr = compiler.Compile("homeos-app-v1.json")
		if schemaErr != nil {
			schemaErr = fmt.Errorf("compile embedded app schema: %w", schemaErr)
		}
	})
	return compiledSchema, schemaErr
}
