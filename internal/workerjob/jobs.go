// Package workerjob defines the small, deterministic operations that a paired
// HomeOS worker is allowed to execute. It intentionally has no filesystem,
// process, network, or database dependencies.
package workerjob

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"io"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	WordCountType              = "text.word-count"
	CSVSummaryType             = "text.csv-summary"
	JSONSummaryType            = "text.json-summary"
	LogSummaryType             = "text.log-summary"
	MarkdownHeadingSummaryType = "text.markdown-heading-summary"
	MaxInputBytes              = 32 << 10
	MaxResultBytes             = 8 << 10
	MaxLogSummaryLines         = 4096
	MaxMarkdownLines           = 4096
	MaxAttempts                = 3
	MaxJSONDepth               = 32
	MaxJSONValues              = 8192
	MaxCSVRows                 = 1000
	MaxCSVColumns              = 64
	MaxCSVFieldBytes           = 4096
	MaxCSVHeaderBytes          = 256
	MaxCSVHeaderRunes          = 128
)

type Result struct {
	Words           int              `json:"words"`
	Runes           int              `json:"runes"`
	Bytes           int              `json:"bytes"`
	CSVSummary      *CSVSummary      `json:"csvSummary,omitempty"`
	JSONSummary     *JSONSummary     `json:"jsonSummary,omitempty"`
	LogSummary      *LogSummary      `json:"logSummary,omitempty"`
	MarkdownSummary *MarkdownSummary `json:"markdownSummary,omitempty"`
	wireFields      []string
	wireParsed      bool
}

type MarkdownSummary struct {
	Lines         int `json:"lines"`
	Headings      int `json:"headings"`
	Level1        int `json:"level1"`
	Level2        int `json:"level2"`
	Level3        int `json:"level3"`
	Level4        int `json:"level4"`
	Level5        int `json:"level5"`
	Level6        int `json:"level6"`
	wireFieldMask uint16
	wireParsed    bool
}

func (summary *MarkdownSummary) UnmarshalJSON(encoded []byte) error {
	type wireMarkdownSummary MarkdownSummary
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	var decoded wireMarkdownSummary
	if err := decoder.Decode(&decoded); err != nil {
		return errors.New("Markdown summary result is invalid")
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("Markdown summary result has trailing data")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(encoded, &fields); err != nil {
		return errors.New("Markdown summary result is invalid")
	}
	*summary = MarkdownSummary(decoded)
	summary.wireParsed = true
	for index, field := range []string{"lines", "headings", "level1", "level2", "level3", "level4", "level5", "level6"} {
		if _, ok := fields[field]; ok {
			summary.wireFieldMask |= 1 << index
		}
	}
	return nil
}

type LogSummary struct {
	Lines             int `json:"lines"`
	BlankLines        int `json:"blankLines"`
	UnclassifiedLines int `json:"unclassifiedLines"`
	Trace             int `json:"trace"`
	Debug             int `json:"debug"`
	Info              int `json:"info"`
	Warn              int `json:"warn"`
	Error             int `json:"error"`
	Fatal             int `json:"fatal"`
	wireFieldMask     uint16
	wireParsed        bool
}

func (summary *LogSummary) UnmarshalJSON(encoded []byte) error {
	type wireLogSummary LogSummary
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	var decoded wireLogSummary
	if err := decoder.Decode(&decoded); err != nil {
		return errors.New("log summary result is invalid")
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("log summary result has trailing data")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(encoded, &fields); err != nil {
		return errors.New("log summary result is invalid")
	}
	*summary = LogSummary(decoded)
	summary.wireParsed = true
	for index, field := range []string{"lines", "blankLines", "unclassifiedLines", "trace", "debug", "info", "warn", "error", "fatal"} {
		if _, ok := fields[field]; ok {
			summary.wireFieldMask |= 1 << index
		}
	}
	return nil
}

type JSONSummary struct {
	Objects    int `json:"objects"`
	Arrays     int `json:"arrays"`
	Strings    int `json:"strings"`
	Numbers    int `json:"numbers"`
	Booleans   int `json:"booleans"`
	Nulls      int `json:"nulls"`
	ObjectKeys int `json:"objectKeys"`
	MaxDepth   int `json:"maxDepth"`
}

type CSVSummary struct {
	Rows    int                `json:"rows"`
	Columns []CSVColumnSummary `json:"columns"`
}

type CSVColumnSummary struct {
	Index    int `json:"index"`
	NonEmpty int `json:"nonEmpty"`
}

func ValidateInput(jobType, text string) error {
	if len(text) > MaxInputBytes || !utf8.ValidString(text) {
		return errors.New("worker job text is invalid or too large")
	}
	switch jobType {
	case WordCountType:
		return nil
	case CSVSummaryType:
		_, err := summarizeCSV(text)
		return err
	case JSONSummaryType:
		_, err := summarizeJSON(text)
		return err
	case LogSummaryType:
		_, err := summarizeLog(text)
		return err
	case MarkdownHeadingSummaryType:
		_, err := summarizeMarkdownHeadings(text)
		return err
	default:
		return errors.New("unsupported worker job type")
	}
}

func Compute(jobType, text string) (Result, error) {
	if len(text) > MaxInputBytes || !utf8.ValidString(text) {
		return Result{}, errors.New("worker job text is invalid or too large")
	}
	if jobType == LogSummaryType {
		summary, err := summarizeLog(text)
		if err != nil {
			return Result{}, err
		}
		result := Result{LogSummary: &summary}
		if err := validateResultSize(result); err != nil {
			return Result{}, err
		}
		return result, nil
	}
	if jobType == MarkdownHeadingSummaryType {
		summary, err := summarizeMarkdownHeadings(text)
		if err != nil {
			return Result{}, err
		}
		result := Result{MarkdownSummary: &summary}
		if err := validateResultSize(result); err != nil {
			return Result{}, err
		}
		return result, nil
	}
	result := Result{Words: len(strings.Fields(text)), Runes: utf8.RuneCountInString(text), Bytes: len(text)}
	switch jobType {
	case WordCountType:
	case CSVSummaryType:
		summary, err := summarizeCSV(text)
		if err != nil {
			return Result{}, err
		}
		result.CSVSummary = &summary
	case JSONSummaryType:
		summary, err := summarizeJSON(text)
		if err != nil {
			return Result{}, err
		}
		result.JSONSummary = &summary
	default:
		return Result{}, errors.New("unsupported worker job type")
	}
	if err := validateResultSize(result); err != nil {
		return Result{}, err
	}
	return result, nil
}

func validateResultSize(result Result) error {
	encoded, err := json.Marshal(result)
	if err != nil || len(encoded) > MaxResultBytes {
		return errors.New("worker job result exceeds its size limit")
	}
	return nil
}

func (r Result) MarshalJSON() ([]byte, error) {
	type wireResult struct {
		Words           int              `json:"words"`
		Runes           int              `json:"runes"`
		Bytes           int              `json:"bytes"`
		CSVSummary      *CSVSummary      `json:"csvSummary,omitempty"`
		JSONSummary     *JSONSummary     `json:"jsonSummary,omitempty"`
		LogSummary      *LogSummary      `json:"logSummary,omitempty"`
		MarkdownSummary *MarkdownSummary `json:"markdownSummary,omitempty"`
	}
	if resultHasOnlyLogSummary(r) {
		return json.Marshal(struct {
			LogSummary *LogSummary `json:"logSummary"`
		}{LogSummary: r.LogSummary})
	}
	if resultHasOnlyMarkdownSummary(r) {
		return json.Marshal(struct {
			MarkdownSummary *MarkdownSummary `json:"markdownSummary"`
		}{MarkdownSummary: r.MarkdownSummary})
	}
	return json.Marshal(wireResult{Words: r.Words, Runes: r.Runes, Bytes: r.Bytes,
		CSVSummary: r.CSVSummary, JSONSummary: r.JSONSummary, LogSummary: r.LogSummary, MarkdownSummary: r.MarkdownSummary})
}

func (r *Result) UnmarshalJSON(encoded []byte) error {
	type wireResult Result
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	var decoded wireResult
	if err := decoder.Decode(&decoded); err != nil {
		return errors.New("worker job result is invalid")
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("worker job result has trailing data")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(encoded, &fields); err != nil {
		return errors.New("worker job result is invalid")
	}
	r.Words, r.Runes, r.Bytes = decoded.Words, decoded.Runes, decoded.Bytes
	r.CSVSummary, r.JSONSummary, r.LogSummary, r.MarkdownSummary = decoded.CSVSummary, decoded.JSONSummary, decoded.LogSummary, decoded.MarkdownSummary
	r.wireParsed = true
	r.wireFields = make([]string, 0, len(fields))
	for field := range fields {
		r.wireFields = append(r.wireFields, field)
	}
	sort.Strings(r.wireFields)
	return nil
}

func summarizeJSON(text string) (JSONSummary, error) {
	if text == "" {
		return JSONSummary{}, errors.New("JSON input must contain one value")
	}
	decoder := json.NewDecoder(strings.NewReader(text))
	decoder.UseNumber()
	first, err := decoder.Token()
	if err != nil {
		return JSONSummary{}, errors.New("JSON input is malformed")
	}
	var summary JSONSummary
	values := 0
	if err := consumeJSONValue(decoder, first, 1, &values, &summary); err != nil {
		return JSONSummary{}, err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return JSONSummary{}, errors.New("JSON input contains trailing data")
	}
	return summary, nil
}

func consumeJSONValue(decoder *json.Decoder, token json.Token, depth int, values *int, summary *JSONSummary) error {
	*values++
	if *values > MaxJSONValues || depth > MaxJSONDepth {
		return errors.New("JSON input exceeds its structural limits")
	}
	if depth > summary.MaxDepth {
		summary.MaxDepth = depth
	}
	delim, isDelim := token.(json.Delim)
	if isDelim && delim == '{' {
		summary.Objects++
		seen := make(map[string]struct{})
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return errors.New("JSON object member is malformed")
			}
			key, ok := keyToken.(string)
			if !ok {
				return errors.New("JSON object member name is invalid")
			}
			if _, exists := seen[key]; exists {
				return errors.New("JSON object contains duplicate member names")
			}
			seen[key] = struct{}{}
			summary.ObjectKeys++
			valueToken, err := decoder.Token()
			if err != nil {
				return errors.New("JSON object member value is malformed")
			}
			if err := consumeJSONValue(decoder, valueToken, depth+1, values, summary); err != nil {
				return err
			}
		}
		end, err := decoder.Token()
		if err != nil || end != json.Delim('}') {
			return errors.New("JSON object is malformed")
		}
		return nil
	}
	if isDelim && delim == '[' {
		summary.Arrays++
		for decoder.More() {
			valueToken, err := decoder.Token()
			if err != nil {
				return errors.New("JSON array item is malformed")
			}
			if err := consumeJSONValue(decoder, valueToken, depth+1, values, summary); err != nil {
				return err
			}
		}
		end, err := decoder.Token()
		if err != nil || end != json.Delim(']') {
			return errors.New("JSON array is malformed")
		}
		return nil
	}
	switch token.(type) {
	case string:
		summary.Strings++
	case json.Number:
		summary.Numbers++
	case bool:
		summary.Booleans++
	case nil:
		summary.Nulls++
	default:
		return errors.New("JSON value type is invalid")
	}
	return nil
}

func EqualResults(a, b Result) bool {
	if !validResultFieldSet(a) || !validResultFieldSet(b) {
		return false
	}
	left, errA := json.Marshal(a)
	right, errB := json.Marshal(b)
	return errA == nil && errB == nil && bytes.Equal(left, right)
}

func resultHasOnlyLogSummary(result Result) bool {
	return result.LogSummary != nil && result.CSVSummary == nil && result.JSONSummary == nil &&
		result.MarkdownSummary == nil &&
		result.Words == 0 && result.Runes == 0 && result.Bytes == 0 &&
		(!result.wireParsed || sameFields(result.wireFields, []string{"logSummary"}))
}

func resultHasOnlyMarkdownSummary(result Result) bool {
	return result.MarkdownSummary != nil && result.CSVSummary == nil && result.JSONSummary == nil && result.LogSummary == nil &&
		result.Words == 0 && result.Runes == 0 && result.Bytes == 0 &&
		(!result.wireParsed || sameFields(result.wireFields, []string{"markdownSummary"}))
}

func validResultFieldSet(result Result) bool {
	if result.LogSummary != nil && (result.CSVSummary != nil || result.JSONSummary != nil || result.MarkdownSummary != nil ||
		result.Words != 0 || result.Runes != 0 || result.Bytes != 0) {
		return false
	}
	if result.LogSummary != nil && result.LogSummary.wireParsed && result.LogSummary.wireFieldMask != (1<<9)-1 {
		return false
	}
	if result.MarkdownSummary != nil && (result.CSVSummary != nil || result.JSONSummary != nil || result.LogSummary != nil ||
		result.Words != 0 || result.Runes != 0 || result.Bytes != 0) {
		return false
	}
	if result.MarkdownSummary != nil && result.MarkdownSummary.wireParsed && result.MarkdownSummary.wireFieldMask != (1<<8)-1 {
		return false
	}
	if result.CSVSummary != nil && result.JSONSummary != nil || result.CSVSummary != nil && result.MarkdownSummary != nil ||
		result.JSONSummary != nil && result.MarkdownSummary != nil {
		return false
	}
	if !result.wireParsed {
		return true
	}
	expected := []string{"words", "runes", "bytes"}
	if result.LogSummary != nil {
		expected = []string{"logSummary"}
	} else if result.MarkdownSummary != nil {
		expected = []string{"markdownSummary"}
	} else if result.CSVSummary != nil {
		expected = append(expected, "csvSummary")
	} else if result.JSONSummary != nil {
		expected = append(expected, "jsonSummary")
	}
	sort.Strings(expected)
	return sameFields(result.wireFields, expected)
}

func sameFields(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

func summarizeLog(text string) (LogSummary, error) {
	if len(text) > MaxInputBytes || !utf8.ValidString(text) {
		return LogSummary{}, errors.New("log summary input is invalid or too large")
	}
	var summary LogSummary
	if text == "" {
		return summary, nil
	}
	lineCount := strings.Count(text, "\n")
	if !strings.HasSuffix(text, "\n") {
		lineCount++
	}
	if lineCount > MaxLogSummaryLines {
		return LogSummary{}, errors.New("log summary input exceeds its line limit")
	}
	for start := 0; start < len(text); {
		end := strings.IndexByte(text[start:], '\n')
		var line string
		if end < 0 {
			line = text[start:]
			start = len(text)
		} else {
			end += start
			line = text[start:end]
			start = end + 1
			if strings.HasSuffix(line, "\r") {
				line = strings.TrimSuffix(line, "\r")
			}
		}
		summarizeLogLine(&summary, line)
	}
	summary.Lines = lineCount
	return summary, nil
}

func summarizeMarkdownHeadings(text string) (MarkdownSummary, error) {
	if len(text) > MaxInputBytes || !utf8.ValidString(text) {
		return MarkdownSummary{}, errors.New("Markdown input is invalid or too large")
	}
	var summary MarkdownSummary
	if text == "" {
		return summary, nil
	}
	lineCount := strings.Count(text, "\n")
	if !strings.HasSuffix(text, "\n") {
		lineCount++
	}
	if lineCount > MaxMarkdownLines {
		return MarkdownSummary{}, errors.New("Markdown input exceeds its line limit")
	}
	summary.Lines = lineCount
	var fenceMarker byte
	fenceLength := 0
	for start := 0; start < len(text); {
		end := strings.IndexByte(text[start:], '\n')
		var line string
		if end < 0 {
			line = text[start:]
			start = len(text)
		} else {
			end += start
			line = text[start:end]
			start = end + 1
			if strings.HasSuffix(line, "\r") {
				line = strings.TrimSuffix(line, "\r")
			}
		}
		if fenceMarker != 0 {
			if isMarkdownFenceClose(line, fenceMarker, fenceLength) {
				fenceMarker, fenceLength = 0, 0
			}
			continue
		}
		if marker, runLength, valid := markdownFenceOpen(line); valid {
			fenceMarker, fenceLength = marker, runLength
			continue
		}
		level := markdownATXHeadingLevel(line)
		if level == 0 {
			continue
		}
		summary.Headings++
		switch level {
		case 1:
			summary.Level1++
		case 2:
			summary.Level2++
		case 3:
			summary.Level3++
		case 4:
			summary.Level4++
		case 5:
			summary.Level5++
		case 6:
			summary.Level6++
		}
	}
	return summary, nil
}

func markdownFenceOpen(line string) (byte, int, bool) {
	index := 0
	for index < len(line) && line[index] == ' ' {
		index++
	}
	if index > 3 || index == len(line) || line[index] != '`' && line[index] != '~' {
		return 0, 0, false
	}
	marker := line[index]
	start := index
	for index < len(line) && line[index] == marker {
		index++
	}
	runLength := index - start
	if runLength < 3 || marker == '`' && strings.ContainsRune(line[index:], '`') {
		return 0, 0, false
	}
	return marker, runLength, true
}

func isMarkdownFenceClose(line string, marker byte, minimumRun int) bool {
	index := 0
	for index < len(line) && line[index] == ' ' {
		index++
	}
	if index > 3 || index == len(line) || line[index] != marker {
		return false
	}
	start := index
	for index < len(line) && line[index] == marker {
		index++
	}
	if index-start < minimumRun {
		return false
	}
	for index < len(line) {
		if line[index] != ' ' && line[index] != '\t' {
			return false
		}
		index++
	}
	return true
}

func markdownATXHeadingLevel(line string) int {
	index := 0
	for index < len(line) && line[index] == ' ' {
		index++
	}
	if index > 3 || index == len(line) || line[index] != '#' {
		return 0
	}
	start := index
	for index < len(line) && line[index] == '#' {
		index++
	}
	level := index - start
	if level > 6 || index < len(line) && line[index] != ' ' && line[index] != '\t' {
		return 0
	}
	return level
}

func summarizeLogLine(summary *LogSummary, line string) {
	start := 0
	for start < len(line) && (line[start] == ' ' || line[start] == '\t') {
		start++
	}
	if start == len(line) {
		summary.BlankLines++
		return
	}
	line = line[start:]
	for _, severity := range []struct {
		token string
		count *int
	}{
		{"[TRACE]", &summary.Trace}, {"[DEBUG]", &summary.Debug}, {"[INFO]", &summary.Info},
		{"[WARN]", &summary.Warn}, {"[ERROR]", &summary.Error}, {"[FATAL]", &summary.Fatal},
	} {
		if strings.HasPrefix(line, severity.token) && (len(line) == len(severity.token) || line[len(severity.token)] == ' ' || line[len(severity.token)] == '\t') {
			*severity.count++
			return
		}
	}
	summary.UnclassifiedLines++
}

func summarizeCSV(text string) (CSVSummary, error) {
	if text == "" {
		return CSVSummary{}, errors.New("CSV input must contain a header record")
	}
	reader := csv.NewReader(strings.NewReader(text))
	reader.FieldsPerRecord = -1
	reader.ReuseRecord = false
	header, err := reader.Read()
	if err != nil || len(header) == 0 || len(header) > MaxCSVColumns {
		return CSVSummary{}, errors.New("CSV header is invalid")
	}
	seen := make(map[string]struct{}, len(header))
	for _, value := range header {
		if len(value) == 0 || len(value) > MaxCSVHeaderBytes || utf8.RuneCountInString(value) > MaxCSVHeaderRunes ||
			strings.TrimSpace(value) != value || !utf8.ValidString(value) {
			return CSVSummary{}, errors.New("CSV header is invalid")
		}
		for _, char := range value {
			if unicode.IsControl(char) {
				return CSVSummary{}, errors.New("CSV header is invalid")
			}
		}
		if _, exists := seen[value]; exists {
			return CSVSummary{}, errors.New("CSV header contains duplicate names")
		}
		seen[value] = struct{}{}
	}
	summary := CSVSummary{Columns: make([]CSVColumnSummary, len(header))}
	for index := range summary.Columns {
		summary.Columns[index].Index = index
	}
	reader.FieldsPerRecord = len(header)
	for {
		record, readErr := reader.Read()
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil || len(record) != len(header) || summary.Rows >= MaxCSVRows {
			return CSVSummary{}, errors.New("CSV data rows are malformed or exceed the row limit")
		}
		for index, value := range record {
			if len(value) > MaxCSVFieldBytes || !utf8.ValidString(value) {
				return CSVSummary{}, errors.New("CSV field is invalid or exceeds its size limit")
			}
			if strings.TrimSpace(value) != "" {
				summary.Columns[index].NonEmpty++
			}
		}
		summary.Rows++
	}
	return summary, nil
}
