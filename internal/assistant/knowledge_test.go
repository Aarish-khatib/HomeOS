package assistant

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
)

func TestDocumentationSearchUsesOnlyFixedSourcesAndRanksResults(t *testing.T) {
	searcher, err := loadDocumentation(fstest.MapFS{
		"OPERATIONS.md": {Data: []byte("# Backups\n\nTo restore an encrypted backup, verify the selected backup before restoring it.\n\n# Minecraft\n\nThe local Minecraft launcher keeps client profiles separate from the server world.\n")},
		"SECURITY.md":   {Data: []byte("# Access\n\nDevice grants limit access to HomeOS operations and private app data.\n")},
		"homeos.env":    {Data: []byte("owner_token=needle-secret-value\n")},
	})
	if err != nil {
		t.Fatal(err)
	}
	hits, err := searcher.Search(context.Background(), "how do I restore an encrypted backup")
	if err != nil || len(hits) == 0 {
		t.Fatalf("Search() = %#v, %v", hits, err)
	}
	if hits[0].Document != "OPERATIONS.md" || hits[0].Heading != "Backups" || !strings.Contains(hits[0].Excerpt, "verify the selected backup") {
		t.Fatalf("unexpected top hit: %#v", hits[0])
	}
	secretHits, err := searcher.Search(context.Background(), "needle secret value")
	if err != nil || len(secretHits) != 0 {
		t.Fatalf("search read a source outside the fixed documentation allowlist: %#v, %v", secretHits, err)
	}
}

func TestDocumentationSearchBoundsQueryAndResults(t *testing.T) {
	long := strings.Repeat("word ", KnowledgeMaxExcerpt)
	searcher, err := loadDocumentation(fstest.MapFS{
		"DATA-MAP.md": {Data: []byte("# Storage\n\n" + long)},
	})
	if err != nil {
		t.Fatal(err)
	}
	hits, err := searcher.Search(context.Background(), "word storage")
	if err != nil || len(hits) != 1 || len(hits[0].Excerpt) > KnowledgeMaxExcerpt {
		t.Fatalf("bounded result = %#v, %v", hits, err)
	}
	for _, query := range []string{"", "the and to", strings.Repeat("x", KnowledgeMaxQueryBytes+1), "one two three four five six seven"} {
		if _, err := searcher.Search(context.Background(), query); !errors.Is(err, ErrInvalidKnowledgeQuery) {
			t.Errorf("Search(%q) error = %v", query, err)
		}
	}
	if _, err := searcher.Search(context.Background(), "word"); err != nil {
		t.Fatalf("one useful term was rejected: %v", err)
	}
}

func TestDocumentationSearchRedactsAbsolutePaths(t *testing.T) {
	searcher, err := loadDocumentation(fstest.MapFS{
		"OPERATIONS.md": {Data: []byte("# Backup paths\n\nUse /etc/homeos/backup.json and C:\\HomeOS\\secrets\\key.txt for setup. Relative paths like docs/guide.md remain useful.")},
	})
	if err != nil {
		t.Fatal(err)
	}
	hits, err := searcher.Search(context.Background(), "backup paths")
	if err != nil || len(hits) != 1 {
		t.Fatalf("Search() = %#v, %v", hits, err)
	}
	if strings.Contains(hits[0].Excerpt, "/etc/homeos") || strings.Contains(hits[0].Excerpt, `C:\HomeOS`) ||
		!strings.Contains(hits[0].Excerpt, "[local path]") || !strings.Contains(hits[0].Excerpt, "docs/guide.md") {
		t.Fatalf("absolute-path redaction damaged or leaked excerpt: %#v", hits[0])
	}
}

func TestDocumentationSearchChecksCancellationAndAggregateLimits(t *testing.T) {
	searcher, err := loadDocumentation(fstest.MapFS{
		"OPERATIONS.md": {Data: []byte("# App\n\napp app app")},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := searcher.Search(ctx, "app"); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled search error = %v", err)
	}
	if _, err := loadDocumentation(fstest.MapFS{
		"OPERATIONS.md": {Data: []byte(strings.Repeat("x", knowledgeMaxFileBytes+1))},
	}); err == nil {
		t.Fatal("oversized allowlisted source was accepted")
	}
	tooLarge := fstest.MapFS{}
	for _, name := range documentationFiles[:knowledgeMaxTotalBytes/knowledgeMaxFileBytes+1] {
		tooLarge[name] = &fstest.MapFile{Data: []byte(strings.Repeat("x", knowledgeMaxFileBytes))}
	}
	if _, err := loadDocumentation(tooLarge); err == nil {
		t.Fatal("oversized aggregate documentation was accepted")
	}
	if _, err := loadDocumentation(fstest.MapFS{"OPERATIONS.md": {Data: []byte{0xff}}}); err == nil {
		t.Fatal("invalid UTF-8 source was accepted")
	}
}

func TestDocumentationRootRejectsLinkedWritableAndRelativeDirectories(t *testing.T) {
	root := t.TempDir()
	if err := validateDocumentationRoot(root); err != nil {
		t.Fatalf("private temporary root rejected: %v", err)
	}
	if err := validateDocumentationRoot("relative/docs"); err == nil {
		t.Fatal("relative root was accepted")
	}
	if err := validateDocumentationRoot(root + "/../outside"); err == nil {
		t.Fatal("unnormalized root was accepted")
	}
	writable := t.TempDir()
	if err := os.Chmod(writable, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := validateDocumentationRoot(writable); err == nil {
		t.Fatal("group/world-writable root was accepted")
	}
	linked := t.TempDir() + "/docs-link"
	if err := os.Symlink(root, linked); err != nil {
		t.Fatal(err)
	}
	if err := validateDocumentationRoot(linked); err == nil {
		t.Fatal("symlinked root was accepted")
	}
}

func TestInstalledDocumentationSearcherUsesPackagedSources(t *testing.T) {
	if _, err := os.Stat(documentationRoot); err != nil {
		t.Skip("packaged HomeOS documentation is not installed in this test environment")
	}
	searcher, err := NewDocumentationSearcher()
	if err != nil {
		t.Fatal(err)
	}
	hits, err := searcher.Search(context.Background(), "scheduled app backup retention")
	if err != nil || len(hits) == 0 {
		t.Fatalf("packaged documentation search = %#v, %v", hits, err)
	}
	for _, hit := range hits {
		if filepath.IsAbs(hit.Document) || strings.Contains(hit.Excerpt, documentationRoot) {
			t.Fatalf("search exposed a host path: %#v", hit)
		}
	}
}
