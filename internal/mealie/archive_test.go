package mealie

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"testing"
)

func TestArchiveDeterministicAndPortable(t *testing.T) {
	input := [][]byte{[]byte(`{"id":"source-id","userId":"source-user","householdId":"source-house","groupId":"source-group","name":"Crème brûlée","slug":"creme-brulee","image":"source-image.webp","assets":[{"name":"photo"}],"comments":[{"text":"private note"}],"recipeIngredient":[{"referenceId":"10000000-0000-4000-8000-000000000001","quantity":2,"food":{"id":"source-food","name":"sugar"},"unit":{"id":"source-unit","name":"cup"}}],"recipeInstructions":[{"text":"Bake","ingredientReferences":[{"referenceId":"10000000-0000-4000-8000-000000000001"}]}],"tags":[{"id":"source-tag","groupId":"source-group","name":"dessert","slug":"dessert"}],"recipeCategory":[{"id":"source-category","groupId":"source-group","name":"Sweets","slug":"sweets"}],"notes":[{"title":"Tip","text":"Chill"}],"extras":{"custom":"keep"}}`)}
	first, built, err := BuildArchive(input)
	if err != nil {
		t.Fatal(err)
	}
	second, _, err := BuildArchive(input)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("archive bytes are not deterministic")
	}
	if len(built) != 1 || built[0].Name != "Crème brûlée" || built[0].Slug != "creme-brulee" {
		t.Fatalf("unexpected build summary: %#v", built)
	}
	parsed, err := ParseArchive(first)
	if err != nil || len(parsed) != 1 {
		t.Fatalf("parse archive: recipes=%d err=%v", len(parsed), err)
	}
	var recipe map[string]any
	if err := json.Unmarshal(parsed[0].Data, &recipe); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"id", "userId", "householdId", "image", "assets", "comments"} {
		if _, exists := recipe[key]; exists {
			t.Errorf("portable recipe retained %q", key)
		}
	}
	if recipe["groupId"] != neutralGroupID || recipe["name"] != "Crème brûlée" || recipe["extras"].(map[string]any)["custom"] != "keep" {
		t.Fatalf("portable recipe data changed unexpectedly: %#v", recipe)
	}
	ingredient := recipe["recipeIngredient"].([]any)[0].(map[string]any)
	if ingredient["food"].(map[string]any)["id"] != nil || ingredient["unit"].(map[string]any)["id"] != nil {
		t.Fatalf("nested source IDs were not stripped: %#v", ingredient)
	}
}

func TestParseArchiveRejectsInvalidBundles(t *testing.T) {
	valid, _, err := BuildArchive([][]byte{validRecipeJSON()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseArchive(valid); err != nil {
		t.Fatalf("valid archive rejected: %v", err)
	}
	for name, data := range map[string][]byte{
		"empty":                    nil,
		"truncated":                valid[:len(valid)-8],
		"oversized":                bytes.Repeat([]byte("x"), MaxArchiveBytes+1),
		"duplicate json key":       archiveWithRecipe([]byte(`{"name":"first","name":"last"}`)),
		"wrong neutral group":      archiveWithRecipe([]byte(`{"groupId":"wrong","name":"Pie","slug":"pie","recipeIngredient":[{"referenceId":"10000000-0000-4000-8000-000000000001"}]}`)),
		"no ingredient reference":  archiveWithRecipe([]byte(`{"groupId":"00000000-0000-4000-8000-000000000000","name":"Pie","slug":"pie","recipeIngredient":[{"quantity":1}]}`)),
		"invalid reference UUID":   archiveWithRecipe([]byte(`{"groupId":"00000000-0000-4000-8000-000000000000","name":"Pie","slug":"pie","recipeIngredient":[{"referenceId":"ingredient-1"}]}`)),
		"duplicate ingredient ref": archiveWithRecipe([]byte(`{"groupId":"00000000-0000-4000-8000-000000000000","name":"Pie","slug":"pie","recipeIngredient":[{"referenceId":"10000000-0000-4000-8000-000000000001"},{"referenceId":"10000000-0000-4000-8000-000000000001"}]}`)),
		"dangling step ref":        archiveWithRecipe([]byte(`{"groupId":"00000000-0000-4000-8000-000000000000","name":"Pie","slug":"pie","recipeIngredient":[{"referenceId":"10000000-0000-4000-8000-000000000001"}],"recipeInstructions":[{"text":"Bake","ingredientReferences":[{"referenceId":"20000000-0000-4000-8000-000000000002"}]}]}`)),
		"unsafe member":            archiveWithCustomMember("../recipes/00001.json", []byte("{}")),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseArchive(data); !errors.Is(err, ErrInvalidArchive) {
				t.Fatalf("ParseArchive error = %v, want ErrInvalidArchive", err)
			}
		})
	}
}

func TestBuildArchiveRejectsInvalidRecipe(t *testing.T) {
	for name, raw := range map[string][]byte{
		"not json":               []byte("{"),
		"trailing json":          append(validRecipeJSON(), []byte(` {}`)...),
		"duplicate key":          []byte(`{"name":"a","name":"b"}`),
		"missing reference":      []byte(`{"groupId":"x","name":"Recipe","slug":"recipe","recipeIngredient":[{"quantity":1}]}`),
		"invalid reference UUID": []byte(`{"groupId":"x","name":"Recipe","slug":"recipe","recipeIngredient":[{"referenceId":"not-a-uuid"}]}`),
		"too many":               make([]byte, MaxMemberBytes+1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := BuildArchive([][]byte{raw}); err == nil {
				t.Fatal("BuildArchive unexpectedly accepted invalid recipe")
			}
		})
	}
	if _, _, err := BuildArchive(nil); !errors.Is(err, ErrInvalidArchive) {
		t.Fatalf("empty archive error = %v", err)
	}
}

func TestBuildArchiveAllowsRecipeWithoutIngredients(t *testing.T) {
	raw := []byte(`{"groupId":"source-group","name":"Herbal Tea","slug":"herbal-tea","recipeIngredient":[],"recipeInstructions":[{"text":"Steep the tea"}]}`)
	archive, recipes, err := BuildArchive([][]byte{raw})
	if err != nil || len(recipes) != 1 {
		t.Fatalf("ingredient-free recipe rejected: count=%d err=%v", len(recipes), err)
	}
	if _, err := ParseArchive(archive); err != nil {
		t.Fatalf("ingredient-free portable archive rejected: %v", err)
	}
}

func validRecipeJSON() []byte {
	return []byte(`{"id":"source-id","userId":"source-user","groupId":"source-group","name":"Pie","slug":"pie","recipeIngredient":[{"referenceId":"10000000-0000-4000-8000-000000000001","food":{"name":"apple"}}],"recipeInstructions":[{"text":"Bake"}]}`)
}

func archiveWithRecipe(recipe []byte) []byte {
	// Build a bundle with a valid manifest but caller-controlled recipe bytes for parser tests.
	var output bytes.Buffer
	writer := zip.NewWriter(&output)
	manifest := []byte(`{"schema":"homeos.mealie.recipe-bundle/v1","mealieVersion":"3.31.0","recipes":[{"file":"recipes/00001.json","name":"Pie","slug":"pie"}]}`)
	for name, data := range map[string][]byte{"manifest.json": manifest, "recipes/00001.json": recipe} {
		member, _ := writer.Create(name)
		_, _ = member.Write(data)
	}
	_ = writer.Close()
	return output.Bytes()
}

func archiveWithCustomMember(name string, data []byte) []byte {
	var output bytes.Buffer
	writer := zip.NewWriter(&output)
	manifest := []byte(`{"schema":"homeos.mealie.recipe-bundle/v1","mealieVersion":"3.31.0","recipes":[{"file":"recipes/00001.json","name":"Pie","slug":"pie"}]}`)
	for entry, content := range map[string][]byte{"manifest.json": manifest, name: data} {
		member, _ := writer.Create(entry)
		_, _ = member.Write(content)
	}
	_ = writer.Close()
	return output.Bytes()
}
