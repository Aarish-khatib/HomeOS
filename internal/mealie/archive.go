// Package mealie contains bounded portability support for structured recipes.
package mealie

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	BundleSchema          = "homeos.mealie.recipe-bundle/v1"
	SupportedVersion      = "3.31.0"
	MaxArchiveBytes       = 8 << 20
	MaxMemberBytes        = 2 << 20
	MaxTotalUncompressed  = 32 << 20
	MaxRecipes            = 25
	MaxCompressionRatio   = 1000
	maxDuplicateScanDepth = 64
	// Mealie 3.31.0 validates groupId as UUIDv4 before replacing it with the
	// receiving account's group, so the portable sentinel must also be UUIDv4.
	neutralGroupID           = "00000000-0000-4000-8000-000000000000"
	maxArchiveValidationRead = MaxTotalUncompressed
)

var (
	ErrInvalidArchive = errors.New("invalid Mealie recipe archive")
	ErrInvalidRecipe  = errors.New("invalid Mealie recipe")
	recipeFilePattern = regexp.MustCompile(`^recipes/[0-9]{5}\.json$`)
	mealieUUIDPattern = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

type Recipe struct {
	File string          `json:"file"`
	Name string          `json:"name"`
	Slug string          `json:"slug"`
	Data json.RawMessage `json:"-"`
}

type bundleManifest struct {
	Schema        string        `json:"schema"`
	MealieVersion string        `json:"mealieVersion"`
	Recipes       []manifestRow `json:"recipes"`
}

type manifestRow struct {
	File string `json:"file"`
	Name string `json:"name"`
	Slug string `json:"slug"`
}

// BuildArchive emits a deterministic bundle and strips source-account identity and data
// that cannot be carried without its original files or comments.
func BuildArchive(input [][]byte) ([]byte, []Recipe, error) {
	if len(input) == 0 || len(input) > MaxRecipes {
		return nil, nil, ErrInvalidArchive
	}
	rows := make([]manifestRow, 0, len(input))
	recipes := make([]Recipe, 0, len(input))
	var total int
	for i, raw := range input {
		if len(raw) == 0 || len(raw) > MaxMemberBytes || duplicateJSONKey(raw) != nil {
			return nil, nil, ErrInvalidRecipe
		}
		var value map[string]any
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.UseNumber()
		if err := decoder.Decode(&value); err != nil || value == nil || decoder.Decode(new(any)) != io.EOF {
			return nil, nil, ErrInvalidRecipe
		}
		if group, ok := value["groupId"].(string); !ok || group == "" {
			if group, ok := value["group_id"].(string); !ok || group == "" {
				return nil, nil, ErrInvalidRecipe
			}
		}
		sanitizeRecipe(value, true)
		name, _ := value["name"].(string)
		slug, _ := value["slug"].(string)
		if !validRecipeName(name) || !validSlug(slug) {
			return nil, nil, ErrInvalidRecipe
		}
		groupID, ok := value["groupId"]
		if !ok || groupID != neutralGroupID {
			return nil, nil, ErrInvalidRecipe
		}
		if !validMealieIngredientReferences(value) {
			return nil, nil, ErrInvalidRecipe
		}
		portable, err := json.Marshal(value)
		if err != nil || len(portable) == 0 || len(portable) > MaxMemberBytes {
			return nil, nil, ErrInvalidRecipe
		}
		file := fmt.Sprintf("recipes/%05d.json", i+1)
		rows = append(rows, manifestRow{File: file, Name: name, Slug: slug})
		recipes = append(recipes, Recipe{File: file, Name: name, Slug: slug, Data: portable})
		total += len(portable)
		if total > MaxTotalUncompressed {
			return nil, nil, ErrInvalidArchive
		}
	}
	manifest, err := json.Marshal(bundleManifest{Schema: BundleSchema, MealieVersion: SupportedVersion, Recipes: rows})
	if err != nil {
		return nil, nil, ErrInvalidArchive
	}
	var output bytes.Buffer
	writer := zip.NewWriter(&output)
	if err := writeZipMember(writer, "manifest.json", manifest); err != nil {
		return nil, nil, ErrInvalidArchive
	}
	for _, recipe := range recipes {
		if err := writeZipMember(writer, recipe.File, recipe.Data); err != nil {
			return nil, nil, ErrInvalidArchive
		}
	}
	if err := writer.Close(); err != nil || output.Len() > MaxArchiveBytes {
		return nil, nil, ErrInvalidArchive
	}
	return output.Bytes(), recipes, nil
}

// ParseArchive validates the complete ZIP before returning any recipe data.
func ParseArchive(data []byte) ([]Recipe, error) {
	if len(data) == 0 || len(data) > MaxArchiveBytes {
		return nil, ErrInvalidArchive
	}
	reader, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil || len(reader.File) < 2 || len(reader.File) > MaxRecipes+1 {
		return nil, ErrInvalidArchive
	}
	seen := make(map[string]bool, len(reader.File))
	contents := make(map[string][]byte, len(reader.File))
	var total uint64
	for _, file := range reader.File {
		name := file.Name
		if name == "" || strings.ContainsAny(name, "\\\x00") || path.IsAbs(name) || path.Clean(name) != name || strings.Contains(name, "..") {
			return nil, ErrInvalidArchive
		}
		if seen[name] || (name != "manifest.json" && !recipeFilePattern.MatchString(name)) {
			return nil, ErrInvalidArchive
		}
		seen[name] = true
		if !file.Mode().IsRegular() || file.Method != zip.Deflate && file.Method != zip.Store || file.UncompressedSize64 > MaxMemberBytes {
			return nil, ErrInvalidArchive
		}
		if file.UncompressedSize64 > 0 && (file.CompressedSize64 == 0 || file.CompressedSize64 <= ^uint64(0)/MaxCompressionRatio && file.UncompressedSize64 > file.CompressedSize64*MaxCompressionRatio) {
			return nil, ErrInvalidArchive
		}
		if total > MaxTotalUncompressed-file.UncompressedSize64 {
			return nil, ErrInvalidArchive
		}
		total += file.UncompressedSize64
		body, err := file.Open()
		if err != nil {
			return nil, ErrInvalidArchive
		}
		content, readErr := io.ReadAll(io.LimitReader(body, MaxMemberBytes+1))
		closeErr := body.Close()
		if readErr != nil || closeErr != nil || uint64(len(content)) != file.UncompressedSize64 || len(content) > MaxMemberBytes {
			return nil, ErrInvalidArchive
		}
		contents[name] = content
	}
	manifestBytes, ok := contents["manifest.json"]
	if !ok || duplicateJSONKey(manifestBytes) != nil {
		return nil, ErrInvalidArchive
	}
	var manifest bundleManifest
	decoder := json.NewDecoder(bytes.NewReader(manifestBytes))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&manifest); err != nil || decoder.Decode(new(any)) != io.EOF || manifest.Schema != BundleSchema || manifest.MealieVersion != SupportedVersion || len(manifest.Recipes) == 0 || len(manifest.Recipes) > MaxRecipes || len(manifest.Recipes)+1 != len(contents) {
		return nil, ErrInvalidArchive
	}
	recipes := make([]Recipe, 0, len(manifest.Recipes))
	used := make(map[string]bool, len(manifest.Recipes))
	for _, row := range manifest.Recipes {
		if !recipeFilePattern.MatchString(row.File) || used[row.File] || !validSlug(row.Slug) || !validRecipeName(row.Name) {
			return nil, ErrInvalidArchive
		}
		used[row.File] = true
		raw, exists := contents[row.File]
		if !exists || duplicateJSONKey(raw) != nil {
			return nil, ErrInvalidArchive
		}
		var value map[string]any
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.UseNumber()
		if err := decoder.Decode(&value); err != nil || decoder.Decode(new(any)) != io.EOF || value == nil {
			return nil, ErrInvalidArchive
		}
		name, _ := value["name"].(string)
		slug, _ := value["slug"].(string)
		if !validRecipeName(name) || name != row.Name || slug != row.Slug || value["groupId"] != neutralGroupID || !validMealieIngredientReferences(value) || hasSourceIdentity(value) {
			return nil, ErrInvalidArchive
		}
		recipes = append(recipes, Recipe{File: row.File, Name: row.Name, Slug: row.Slug, Data: append(json.RawMessage(nil), raw...)})
	}
	if len(used) != len(contents)-1 {
		return nil, ErrInvalidArchive
	}
	return recipes, nil
}

func writeZipMember(writer *zip.Writer, name string, data []byte) error {
	header := &zip.FileHeader{Name: name, Method: zip.Deflate}
	header.SetModTime(time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC))
	header.SetMode(0o600)
	w, err := writer.CreateHeader(header)
	if err != nil {
		return err
	}
	_, err = w.Write(data)
	return err
}

func sanitizeRecipe(value map[string]any, root bool) {
	for key, item := range value {
		switch key {
		case "image", "assets", "comments", "userId", "user_id", "householdId", "household_id", "id":
			delete(value, key)
		case "extras":
			continue
		case "groupId", "group_id":
			if root {
				delete(value, key)
			} else {
				delete(value, key)
			}
		default:
			sanitizeValue(item)
		}
	}
	if root {
		value["groupId"] = neutralGroupID
	}
}

func sanitizeValue(value any) {
	switch typed := value.(type) {
	case map[string]any:
		sanitizeRecipe(typed, false)
	case []any:
		for _, item := range typed {
			sanitizeValue(item)
		}
	}
}

func validMealieIngredientReferences(recipe map[string]any) bool {
	items, ok := recipe["recipeIngredient"].([]any)
	if !ok {
		return false
	}
	references := make(map[string]bool, len(items))
	for _, item := range items {
		obj, ok := item.(map[string]any)
		if !ok {
			return false
		}
		reference, ok := obj["referenceId"].(string)
		if !ok || !mealieUUIDPattern.MatchString(reference) || references[strings.ToLower(reference)] {
			return false
		}
		references[strings.ToLower(reference)] = true
	}
	steps, ok := recipe["recipeInstructions"]
	if !ok || steps == nil {
		return true
	}
	stepList, ok := steps.([]any)
	if !ok {
		return false
	}
	for _, step := range stepList {
		stepObject, ok := step.(map[string]any)
		if !ok {
			return false
		}
		linked, ok := stepObject["ingredientReferences"]
		if !ok || linked == nil {
			continue
		}
		linkedList, ok := linked.([]any)
		if !ok {
			return false
		}
		for _, link := range linkedList {
			linkObject, ok := link.(map[string]any)
			if !ok {
				return false
			}
			reference, ok := linkObject["referenceId"].(string)
			if !ok || !mealieUUIDPattern.MatchString(reference) || !references[strings.ToLower(reference)] {
				return false
			}
		}
	}
	return true
}

func validSlug(value string) bool {
	if len(value) == 0 || len(value) > 250 || !utf8.ValidString(value) || strings.TrimSpace(value) != value || strings.ContainsAny(value, "/\\\x00\r\n") {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func validRecipeName(value string) bool {
	if !utf8.ValidString(value) || strings.TrimSpace(value) == "" || utf8.RuneCountInString(value) > 256 {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func hasSourceIdentity(value map[string]any) bool {
	for key, item := range value {
		switch key {
		case "userId", "user_id", "householdId", "household_id", "id", "image", "assets", "comments", "group_id":
			return true
		case "groupId":
			if item != neutralGroupID {
				return true
			}
		}
		if key == "extras" {
			continue
		}
		if nested, ok := item.(map[string]any); ok && hasSourceIdentity(nested) {
			return true
		}
		if list, ok := item.([]any); ok {
			for _, child := range list {
				if nested, ok := child.(map[string]any); ok && hasSourceIdentity(nested) {
					return true
				}
			}
		}
	}
	return false
}

func duplicateJSONKey(data []byte) error {
	if !utf8.Valid(data) {
		return ErrInvalidRecipe
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := scanJSONValue(decoder, 0); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return ErrInvalidRecipe
	}
	return nil
}

func scanJSONValue(decoder *json.Decoder, depth int) error {
	if depth > maxDuplicateScanDepth {
		return ErrInvalidRecipe
	}
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]bool)
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return err
			}
			key, ok := keyToken.(string)
			if !ok || seen[key] {
				return ErrInvalidRecipe
			}
			seen[key] = true
			if err := scanJSONValue(decoder, depth+1); err != nil {
				return err
			}
		}
		_, err = decoder.Token()
		return err
	case '[':
		for decoder.More() {
			if err := scanJSONValue(decoder, depth+1); err != nil {
				return err
			}
		}
		_, err = decoder.Token()
		return err
	default:
		return ErrInvalidRecipe
	}
}
