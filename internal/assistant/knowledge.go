package assistant

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	KnowledgeMaxQueryBytes = 256
	KnowledgeMaxTerms      = 6
	KnowledgeMaxHits       = 4
	KnowledgeMaxExcerpt    = 700
	knowledgeMaxFileBytes  = 256 << 10
	knowledgeMaxTotalBytes = 2 << 20
	documentationRoot      = "/usr/share/doc/homeos"
)

var (
	ErrInvalidKnowledgeQuery = errors.New("invalid local knowledge query")
	absoluteKnowledgePath    = regexp.MustCompile(`(^|[\s("'=\x60])(/[A-Za-z0-9._+@/-]+|[A-Za-z]:[\\/][A-Za-z0-9._+@\\/-]+)`)
	documentationFiles       = []string{
		"OPERATIONS.md", "RECOVERY.md", "CATALOG.md", "MINECRAFT.md",
		"APP-BACKUP.md", "APP-UPDATES.md", "SECURITY.md", "ATLAS-EVIDENCE.md",
		"WORKERS.md", "WORKER-AGENT.md", "DATA-GOVERNANCE.md", "DATA-EXPORT.md",
		"SUPPORT-BUNDLE.md", "DATA-MAP.md",
	}
	knowledgeStopWords = map[string]struct{}{
		"a": {}, "an": {}, "and": {}, "are": {}, "can": {}, "do": {}, "does": {},
		"for": {}, "from": {}, "how": {}, "i": {}, "in": {}, "is": {}, "it": {},
		"my": {}, "of": {}, "on": {}, "or": {}, "the": {}, "to": {}, "what": {},
		"when": {}, "where": {}, "which": {}, "with": {},
	}
)

type KnowledgeSearcher interface {
	Search(context.Context, string) ([]KnowledgeHit, error)
}

type KnowledgeHit struct {
	Document string `json:"document"`
	Heading  string `json:"heading"`
	Excerpt  string `json:"excerpt"`
}

type DocumentationSearcher struct {
	sections []knowledgeSection
}

type knowledgeSection struct {
	document string
	heading  string
	text     string
	order    int
	words    map[string]int
}

type scoredKnowledgeHit struct {
	hit   KnowledgeHit
	score int
	order int
}

// NewDocumentationSearcher loads only the fixed, packaged HomeOS operator documents.
func NewDocumentationSearcher() (*DocumentationSearcher, error) {
	root := documentationRoot
	if err := validateDocumentationRoot(root); err != nil {
		return nil, err
	}
	for _, name := range documentationFiles {
		path := filepath.Join(root, name)
		fileInfo, statErr := os.Lstat(path)
		if errors.Is(statErr, os.ErrNotExist) {
			continue
		}
		if statErr != nil || !fileInfo.Mode().IsRegular() || fileInfo.Mode()&os.ModeSymlink != 0 ||
			fileInfo.Mode().Perm()&0o022 != 0 || fileInfo.Size() < 0 || fileInfo.Size() > knowledgeMaxFileBytes {
			return nil, errors.New("HomeOS documentation source is unsafe or oversized")
		}
	}
	return loadDocumentation(os.DirFS(root))
}

func validateDocumentationRoot(root string) error {
	if !filepath.IsAbs(root) || filepath.Clean(root) != root {
		return errors.New("HomeOS documentation directory must be absolute and normalized")
	}
	info, err := os.Lstat(root)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o022 != 0 {
		return errors.New("HomeOS documentation directory is unsafe")
	}
	resolved, err := filepath.EvalSymlinks(root)
	if err != nil || resolved != root {
		return errors.New("HomeOS documentation directory is linked")
	}
	return nil
}

func loadDocumentation(fsys fs.FS) (*DocumentationSearcher, error) {
	sections := make([]knowledgeSection, 0, 64)
	var total int64
	for _, name := range documentationFiles {
		data, err := readKnowledgeDocument(fsys, name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, errors.New("HomeOS documentation could not be read")
		}
		if len(data) > knowledgeMaxFileBytes || int64(len(data)) > knowledgeMaxTotalBytes-total || !utf8.Valid(data) {
			return nil, errors.New("HomeOS documentation exceeds its safe size or encoding limits")
		}
		total += int64(len(data))
		sections = append(sections, splitKnowledgeSections(name, string(data))...)
	}
	if len(sections) == 0 {
		return nil, errors.New("no allowlisted HomeOS documentation is available")
	}
	return &DocumentationSearcher{sections: sections}, nil
}

func readKnowledgeDocument(fsys fs.FS, name string) ([]byte, error) {
	file, err := fsys.Open(name)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() < 0 || info.Size() > knowledgeMaxFileBytes {
		return nil, errors.New("HomeOS documentation source is not a bounded regular file")
	}
	data, err := io.ReadAll(io.LimitReader(file, knowledgeMaxFileBytes+1))
	if err != nil || len(data) > knowledgeMaxFileBytes {
		return nil, errors.New("HomeOS documentation source exceeds its size limit")
	}
	return data, nil
}

func splitKnowledgeSections(document, contents string) []knowledgeSection {
	lines := strings.Split(contents, "\n")
	sections := make([]knowledgeSection, 0, len(lines)/5+1)
	heading := strings.TrimSuffix(document, ".md")
	paragraph := make([]string, 0, 8)
	order := 0
	flush := func() {
		text := strings.TrimSpace(strings.Join(paragraph, " "))
		paragraph = paragraph[:0]
		if text == "" {
			return
		}
		sections = append(sections, knowledgeSection{document: document, heading: heading, text: text, order: order, words: knowledgeWordCounts(heading + " " + text)})
		order++
	}
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			flush()
			heading = strings.TrimSpace(strings.TrimLeft(trimmed, "#"))
			if heading == "" {
				heading = strings.TrimSuffix(document, ".md")
			}
			continue
		}
		if trimmed == "" {
			flush()
			continue
		}
		paragraph = append(paragraph, trimmed)
	}
	flush()
	return sections
}

func (searcher *DocumentationSearcher) Search(ctx context.Context, query string) ([]KnowledgeHit, error) {
	if searcher == nil || len(query) == 0 || len(query) > KnowledgeMaxQueryBytes || !utf8.ValidString(query) {
		return nil, ErrInvalidKnowledgeQuery
	}
	terms := knowledgeTerms(query)
	if len(terms) == 0 || len(terms) > KnowledgeMaxTerms {
		return nil, ErrInvalidKnowledgeQuery
	}
	results := make([]scoredKnowledgeHit, 0, KnowledgeMaxHits)
	for _, section := range searcher.sections {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		score := 0
		for _, term := range terms {
			if section.words[term] > 0 {
				score += 10 + min(section.words[term], 5)
			}
		}
		if score == 0 {
			continue
		}
		results = append(results, scoredKnowledgeHit{
			hit:   KnowledgeHit{Document: section.document, Heading: section.heading, Excerpt: truncateKnowledgeText(redactKnowledgePaths(section.text), KnowledgeMaxExcerpt)},
			score: score, order: section.order,
		})
	}
	sort.SliceStable(results, func(i, j int) bool {
		if results[i].score != results[j].score {
			return results[i].score > results[j].score
		}
		if results[i].hit.Document != results[j].hit.Document {
			return results[i].hit.Document < results[j].hit.Document
		}
		return results[i].order < results[j].order
	})
	if len(results) > KnowledgeMaxHits {
		results = results[:KnowledgeMaxHits]
	}
	hits := make([]KnowledgeHit, len(results))
	for index, result := range results {
		hits[index] = result.hit
	}
	return hits, nil
}

func redactKnowledgePaths(text string) string {
	return absoluteKnowledgePath.ReplaceAllString(text, `${1}[local path]`)
}

func knowledgeWordCounts(text string) map[string]int {
	words := strings.FieldsFunc(strings.ToLower(text), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsNumber(r) })
	counts := make(map[string]int, len(words))
	for _, word := range words {
		if counts[word] < 16 {
			counts[word]++
		}
	}
	return counts
}

func knowledgeTerms(query string) []string {
	words := strings.FieldsFunc(strings.ToLower(strings.TrimSpace(query)), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsNumber(r) })
	seen := make(map[string]bool, len(words))
	terms := make([]string, 0, min(len(words), KnowledgeMaxTerms+1))
	for _, word := range words {
		if _, stop := knowledgeStopWords[word]; stop || seen[word] {
			continue
		}
		seen[word] = true
		terms = append(terms, word)
		if len(terms) > KnowledgeMaxTerms {
			return terms
		}
	}
	return terms
}

func truncateKnowledgeText(value string, maxBytes int) string {
	if len(value) <= maxBytes {
		return value
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(value[cut]) {
		cut--
	}
	return strings.TrimSpace(value[:cut])
}
