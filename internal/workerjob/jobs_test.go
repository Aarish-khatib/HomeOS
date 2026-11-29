package workerjob

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestComputeMarkdownHeadingSummaryOnlyReturnsBoundedCounts(t *testing.T) {
	cases := []struct {
		name  string
		input string
		want  MarkdownSummary
	}{
		{name: "empty", input: "", want: MarkdownSummary{}},
		{name: "all ATX levels and invalid boundaries", input: "# one\n## two\n### three\n#### four\n##### five\n###### six\n####### seven\n##bad\n",
			want: MarkdownSummary{Lines: 8, Headings: 6, Level1: 1, Level2: 1, Level3: 1, Level4: 1, Level5: 1, Level6: 1}},
		{name: "three spaces accepted and blockquote or four spaces ignored", input: "   # accepted\n    # indented\n> # quote\n- # list\n",
			want: MarkdownSummary{Lines: 4, Headings: 1, Level1: 1}},
		{name: "fences ignore content and accept longer close", input: "# outside\n```md\n## hidden\n````\n~~~lang\n### hidden\n~~~~\n#### outside\n",
			want: MarkdownSummary{Lines: 8, Headings: 2, Level1: 1, Level4: 1}},
		{name: "unclosed fence ignores through end", input: "# visible\n~~~\n## hidden\n",
			want: MarkdownSummary{Lines: 3, Headings: 1, Level1: 1}},
		{name: "backtick info cannot contain a backtick", input: "```bad`\n# counted\n",
			want: MarkdownSummary{Lines: 2, Headings: 1, Level1: 1}},
		{name: "CRLF and trailing line break", input: "# one\r\n## two\r\n",
			want: MarkdownSummary{Lines: 2, Headings: 2, Level1: 1, Level2: 1}},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			result, err := Compute(MarkdownHeadingSummaryType, test.input)
			if err != nil || result.MarkdownSummary == nil || *result.MarkdownSummary != test.want {
				t.Fatalf("summary=%#v err=%v want=%#v", result.MarkdownSummary, err, test.want)
			}
			if err := ValidateInput(MarkdownHeadingSummaryType, test.input); err != nil {
				t.Fatalf("valid input rejected: %v", err)
			}
		})
	}
	result, err := Compute(MarkdownHeadingSummaryType, "# private heading text")
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(result)
	if err != nil || strings.Contains(string(encoded), "private heading text") || !strings.Contains(string(encoded), `"markdownSummary"`) {
		t.Fatalf("Markdown summary wire result=%s err=%v", encoded, err)
	}
}

func TestMarkdownHeadingSummaryLimitsAndExactResultShape(t *testing.T) {
	exactBytes := "#" + strings.Repeat("x", MaxInputBytes-1)
	if _, err := Compute(MarkdownHeadingSummaryType, exactBytes); err != nil {
		t.Fatalf("exact byte limit rejected: %v", err)
	}
	if err := ValidateInput(MarkdownHeadingSummaryType, exactBytes+"x"); err == nil {
		t.Fatal("Markdown input above the byte limit was accepted")
	}
	exactLines := strings.Repeat("#\n", MaxMarkdownLines)
	if result, err := Compute(MarkdownHeadingSummaryType, exactLines); err != nil || result.MarkdownSummary == nil ||
		result.MarkdownSummary.Lines != MaxMarkdownLines || result.MarkdownSummary.Headings != MaxMarkdownLines {
		t.Fatalf("exact line limit result=%#v err=%v", result.MarkdownSummary, err)
	}
	if err := ValidateInput(MarkdownHeadingSummaryType, exactLines+"#\n"); err == nil {
		t.Fatal("Markdown input above the line limit was accepted")
	}
	if err := ValidateInput(MarkdownHeadingSummaryType, string([]byte{0xff})); err == nil {
		t.Fatal("invalid UTF-8 Markdown was accepted")
	}
	expected, err := Compute(MarkdownHeadingSummaryType, "# heading")
	if err != nil {
		t.Fatal(err)
	}
	valid, err := json.Marshal(expected)
	if err != nil {
		t.Fatal(err)
	}
	var decoded Result
	if err := json.Unmarshal(valid, &decoded); err != nil || !EqualResults(decoded, expected) {
		t.Fatalf("valid Markdown result rejected: %#v err=%v", decoded, err)
	}
	for _, malformed := range []string{
		`{"markdownSummary":{"lines":1,"headings":1,"level1":1,"level2":0,"level3":0,"level4":0,"level5":0}}`,
		`{"markdownSummary":{"lines":1,"headings":1,"level1":1,"level2":0,"level3":0,"level4":0,"level5":0,"level6":0,"source":"# heading"}}`,
		`{"markdownSummary":{"lines":1,"headings":2,"level1":1,"level2":0,"level3":0,"level4":0,"level5":0,"level6":0}}`,
		`{"markdownSummary":{"lines":1,"headings":1,"level1":1,"level2":0,"level3":0,"level4":0,"level5":0,"level6":0},"words":0}`,
	} {
		var candidate Result
		if err := json.Unmarshal([]byte(malformed), &candidate); err == nil && EqualResults(candidate, expected) {
			t.Fatalf("malformed result was accepted: %s", malformed)
		}
	}
}

func TestComputeWordCountKeepsLegacyResultShape(t *testing.T) {
	result, err := Compute(WordCountType, "Hello, 世界\nHomeOS")
	if err != nil || result.Words != 3 || result.Runes != len([]rune("Hello, 世界\nHomeOS")) || result.Bytes != len("Hello, 世界\nHomeOS") || result.CSVSummary != nil || result.JSONSummary != nil {
		t.Fatalf("word count result=%#v err=%v", result, err)
	}
	empty, err := Compute(WordCountType, "")
	if err != nil || empty.Words != 0 || empty.Runes != 0 || empty.Bytes != 0 {
		t.Fatalf("empty word count=%#v err=%v", empty, err)
	}
}

func TestComputeLogSummaryLineSemanticsAndPrivacy(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  LogSummary
	}{
		{name: "empty input", input: "", want: LogSummary{}},
		{name: "LF trailing newline and indentation", input: " [TRACE] boot\n[DEBUG]\n \t\nplain\n", want: LogSummary{
			Lines: 4, BlankLines: 1, UnclassifiedLines: 1, Trace: 1, Debug: 1,
		}},
		{name: "CRLF and unterminated final line", input: "[WARN] careful\r\n[ERROR]\r\n[FATAL]\r\nlast", want: LogSummary{
			Lines: 4, UnclassifiedLines: 1, Warn: 1, Error: 1, Fatal: 1,
		}},
		{name: "all exact severity tokens", input: "[TRACE]\n[DEBUG]\n[INFO]\n[WARN]\n[ERROR]\n[FATAL]", want: LogSummary{
			Lines: 6, Trace: 1, Debug: 1, Info: 1, Warn: 1, Error: 1, Fatal: 1,
		}},
		{name: "bare carriage return is content", input: "[INFO]\rbare", want: LogSummary{Lines: 1, UnclassifiedLines: 1}},
		{name: "exact case and token boundary", input: "[info] lower\n[ERROR]x\n[ERROR]\t details\n", want: LogSummary{
			Lines: 3, UnclassifiedLines: 2, Error: 1,
		}},
		{name: "Unicode whitespace is not an ASCII blank", input: "\u2003\n雪\n", want: LogSummary{
			Lines: 2, UnclassifiedLines: 2,
		}},
		{name: "ASCII whitespace-only lines", input: " \t\n \n", want: LogSummary{Lines: 2, BlankLines: 2}},
	}
	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			result, err := Compute(LogSummaryType, testCase.input)
			if err != nil || result.LogSummary == nil || *result.LogSummary != testCase.want {
				t.Fatalf("summary=%#v err=%v want=%#v", result.LogSummary, err, testCase.want)
			}
			if result.Words != 0 || result.Runes != 0 || result.Bytes != 0 || result.CSVSummary != nil || result.JSONSummary != nil {
				t.Fatalf("log summary included another result shape: %#v", result)
			}
			counts := testCase.want.BlankLines + testCase.want.UnclassifiedLines + testCase.want.Trace + testCase.want.Debug +
				testCase.want.Info + testCase.want.Warn + testCase.want.Error + testCase.want.Fatal
			if counts != testCase.want.Lines {
				t.Fatalf("fixture line counts=%d want=%d", counts, testCase.want.Lines)
			}
		})
	}

	marker := "/private/homeos/auth.log [ERROR] password=NEVER-ECHO"
	result, err := Compute(LogSummaryType, marker)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	var outer map[string]json.RawMessage
	if err := json.Unmarshal(encoded, &outer); err != nil || len(outer) != 1 {
		t.Fatalf("outer log result keys=%s err=%v", encoded, err)
	}
	if _, ok := outer["logSummary"]; !ok {
		t.Fatalf("log result omitted logSummary: %s", encoded)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(outer["logSummary"], &fields); err != nil {
		t.Fatal(err)
	}
	wantFields := []string{"lines", "blankLines", "unclassifiedLines", "trace", "debug", "info", "warn", "error", "fatal"}
	if len(fields) != len(wantFields) {
		t.Fatalf("log summary fields=%v want=%v", fields, wantFields)
	}
	for _, field := range wantFields {
		if _, ok := fields[field]; !ok {
			t.Errorf("log summary omitted %q: %s", field, encoded)
		}
	}
	for _, source := range []string{"words", "runes", "bytes", "/private/homeos/auth.log", "password", "NEVER-ECHO"} {
		if strings.Contains(string(encoded), source) {
			t.Fatalf("serialized log result contained source-derived data %q: %s", source, encoded)
		}
	}
}

func TestLogSummaryResultRequiresItsExactWireShape(t *testing.T) {
	input := "[ERROR] private suffix"
	expected, err := Compute(LogSummaryType, input)
	if err != nil {
		t.Fatal(err)
	}
	valid, err := json.Marshal(expected)
	if err != nil {
		t.Fatal(err)
	}
	var decoded Result
	if err := json.Unmarshal(valid, &decoded); err != nil || !EqualResults(decoded, expected) {
		t.Fatalf("valid result decode=%#v err=%v", decoded, err)
	}
	var outer map[string]json.RawMessage
	if err := json.Unmarshal(valid, &outer); err != nil {
		t.Fatal(err)
	}
	var inner map[string]json.RawMessage
	if err := json.Unmarshal(outer["logSummary"], &inner); err != nil {
		t.Fatal(err)
	}
	delete(inner, "fatal")
	missingNested, _ := json.Marshal(map[string]any{"logSummary": inner})
	unknownNested, _ := json.Marshal(map[string]any{"logSummary": map[string]any{
		"lines": 1, "blankLines": 0, "unclassifiedLines": 0, "trace": 0, "debug": 0, "info": 0, "warn": 0, "error": 1, "fatal": 0, "unexpected": 1,
	}})
	withWords, _ := json.Marshal(map[string]any{"logSummary": expected.LogSummary, "words": 0})
	withBytes, _ := json.Marshal(map[string]any{"logSummary": expected.LogSummary, "bytes": 0})
	withOtherSummary, _ := json.Marshal(map[string]any{"logSummary": expected.LogSummary, "jsonSummary": JSONSummary{}})
	withoutSummary, _ := json.Marshal(map[string]any{"words": 0, "runes": 0, "bytes": 0})
	for _, malformed := range [][]byte{missingNested, unknownNested, withWords, withBytes, withOtherSummary, withoutSummary} {
		var result Result
		if err := json.Unmarshal(malformed, &result); err != nil {
			continue
		}
		if EqualResults(result, expected) {
			t.Fatalf("accepted a non-exact log result shape: %s", malformed)
		}
	}
}

func TestLogSummaryHonorsExactByteAndLineLimits(t *testing.T) {
	exactBytes := strings.Repeat("x", MaxInputBytes)
	if result, err := Compute(LogSummaryType, exactBytes); err != nil || result.LogSummary == nil || result.LogSummary.Lines != 1 || result.LogSummary.UnclassifiedLines != 1 {
		t.Fatalf("exact byte limit summary=%#v err=%v", result.LogSummary, err)
	}
	tooManyBytes := exactBytes + "x"
	if err := ValidateInput(LogSummaryType, tooManyBytes); err == nil {
		t.Fatal("accepted input over the byte limit")
	}
	exactLines := strings.TrimSuffix(strings.Repeat("x\n", MaxLogSummaryLines), "\n")
	if result, err := Compute(LogSummaryType, exactLines); err != nil || result.LogSummary == nil || result.LogSummary.Lines != MaxLogSummaryLines {
		t.Fatalf("exact line limit summary=%#v err=%v", result.LogSummary, err)
	}
	tooManyLines := exactLines + "\nx"
	if err := ValidateInput(LogSummaryType, tooManyLines); err == nil {
		t.Fatal("accepted input over the line limit")
	}
	if err := ValidateInput(LogSummaryType, "invalid-\xff"); err == nil {
		t.Fatal("accepted invalid UTF-8 input")
	}
}

func TestComputeJSONSummaryCountsShapeWithoutEchoingSource(t *testing.T) {
	input := `{"user":"Alice","meta":{"n":-2.1e3,"ok":true,"nil":null},"items":[{},[],"雪"]}`
	result, err := Compute(JSONSummaryType, input)
	if err != nil {
		t.Fatal(err)
	}
	want := JSONSummary{Objects: 3, Arrays: 2, Strings: 2, Numbers: 1, Booleans: 1, Nulls: 1, ObjectKeys: 6, MaxDepth: 3}
	if result.JSONSummary == nil || *result.JSONSummary != want {
		t.Fatalf("JSON summary=%#v want=%#v", result.JSONSummary, want)
	}
	encoded := string(mustJSON(t, result))
	for _, secret := range []string{"user", "Alice", "meta", "-2.1e3", "ok", "nil", "items", "雪"} {
		if strings.Contains(encoded, secret) {
			t.Fatalf("result echoed JSON source %q: %s", secret, encoded)
		}
	}
	if len(encoded) > MaxResultBytes {
		t.Fatalf("JSON result size=%d exceeds %d", len(encoded), MaxResultBytes)
	}
}

func TestJSONSummaryAcceptsRootScalarsAndEmptyContainers(t *testing.T) {
	for _, test := range []struct {
		input string
		want  JSONSummary
	}{
		{`"value"`, JSONSummary{Strings: 1, MaxDepth: 1}},
		{`17`, JSONSummary{Numbers: 1, MaxDepth: 1}},
		{`true`, JSONSummary{Booleans: 1, MaxDepth: 1}},
		{`null`, JSONSummary{Nulls: 1, MaxDepth: 1}},
		{`{}`, JSONSummary{Objects: 1, MaxDepth: 1}},
		{`[]`, JSONSummary{Arrays: 1, MaxDepth: 1}},
	} {
		result, err := Compute(JSONSummaryType, test.input)
		if err != nil || result.JSONSummary == nil || *result.JSONSummary != test.want {
			t.Errorf("Compute(%q)=%#v err=%v want=%#v", test.input, result.JSONSummary, err, test.want)
		}
	}
}

func TestJSONSummaryRejectsMalformedAmbiguousAndOverBoundInput(t *testing.T) {
	valid := `{"a":1}`
	tooDeep := strings.Repeat("[", MaxJSONDepth) + `0` + strings.Repeat("]", MaxJSONDepth)
	tooManyValues := "[" + strings.TrimSuffix(strings.Repeat("0,", MaxJSONValues), ",") + "]"
	cases := map[string]string{
		"empty":                 "",
		"invalid JSON":          `{"a":`,
		"trailing value":        `{} []`,
		"duplicate decoded key": `{"a":1,"\u0061":2}`,
		"too deep":              tooDeep,
		"too many values":       tooManyValues,
		"oversize input":        strings.Repeat("x", MaxInputBytes+1),
		"invalid UTF-8":         "\xff",
	}
	for name, input := range cases {
		t.Run(name, func(t *testing.T) {
			if err := ValidateInput(JSONSummaryType, input); err == nil {
				t.Fatal("invalid JSON summary input was accepted")
			}
		})
	}
	if err := ValidateInput(JSONSummaryType, valid); err != nil {
		t.Fatalf("valid JSON rejected: %v", err)
	}
}

func TestJSONSummaryAcceptsExactDepthAndValueLimits(t *testing.T) {
	depthLimit := strings.Repeat("[", MaxJSONDepth-1) + `0` + strings.Repeat("]", MaxJSONDepth-1)
	if result, err := Compute(JSONSummaryType, depthLimit); err != nil || result.JSONSummary == nil || result.JSONSummary.MaxDepth != MaxJSONDepth {
		t.Fatalf("exact depth limit result=%#v err=%v", result.JSONSummary, err)
	}
	valueLimit := "[" + strings.TrimSuffix(strings.Repeat("0,", MaxJSONValues-1), ",") + "]"
	if result, err := Compute(JSONSummaryType, valueLimit); err != nil || result.JSONSummary == nil || result.JSONSummary.Numbers != MaxJSONValues-1 || result.JSONSummary.Arrays != 1 {
		t.Fatalf("exact value limit result=%#v err=%v", result.JSONSummary, err)
	}
}

func mustJSON(t *testing.T, value any) []byte {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

func TestComputeCSVSummaryIsBoundedDeterministicAndDoesNotEchoValues(t *testing.T) {
	input := "name,notes\r\nAlice,\"hello, world\"\r\nBob,\"two\nlines\"\r\nCara, \t\r\n"
	result, err := Compute(CSVSummaryType, input)
	if err != nil {
		t.Fatal(err)
	}
	if result.CSVSummary == nil || result.CSVSummary.Rows != 3 || len(result.CSVSummary.Columns) != 2 ||
		result.CSVSummary.Columns[0] != (CSVColumnSummary{Index: 0, NonEmpty: 3}) ||
		result.CSVSummary.Columns[1] != (CSVColumnSummary{Index: 1, NonEmpty: 2}) {
		t.Fatalf("CSV summary=%#v", result.CSVSummary)
	}
	encoded := string(mustJSON(t, result))
	for _, secret := range []string{"name", "Alice", "hello, world", "two\\nlines"} {
		if strings.Contains(encoded, secret) {
			t.Fatalf("result echoed CSV value %q: %s", secret, encoded)
		}
	}
	if len(encoded) > MaxResultBytes {
		t.Fatalf("result size=%d exceeds %d", len(encoded), MaxResultBytes)
	}
}

func TestCSVInputRejectsMalformedAndOverBoundDocuments(t *testing.T) {
	valid := "a,b\n1,2\n"
	cases := map[string]string{
		"empty":                    "",
		"duplicate header":         "a,a\n1,2\n",
		"empty header":             ",b\n1,2\n",
		"padded header":            " a,b\n1,2\n",
		"oversize header":          strings.Repeat("h", MaxCSVHeaderBytes+1) + "\nx\n",
		"control in header":        "a\x01,b\n1,2\n",
		"ragged row":               "a,b\n1\n",
		"malformed quote":          "a,b\n\"unclosed,2\n",
		"long field":               "a\n" + strings.Repeat("x", MaxCSVFieldBytes+1) + "\n",
		"too many columns":         strings.Repeat("h,", MaxCSVColumns) + "last\n",
		"too many rows":            "a\n" + strings.Repeat("x\n", MaxCSVRows+1),
		"oversize input":           strings.Repeat("x", MaxInputBytes+1),
		"unsupported job":          "a\n1\n",
		"invalid utf8 in text job": "\xff",
	}
	for name, input := range cases {
		t.Run(name, func(t *testing.T) {
			jobType := CSVSummaryType
			if name == "unsupported job" {
				jobType = "shell.exec"
				input = valid
			}
			if name == "invalid utf8 in text job" {
				jobType = WordCountType
			}
			if err := ValidateInput(jobType, input); err == nil {
				t.Fatal("invalid input was accepted")
			}
		})
	}
}

func TestCSVInputBoundaryLimitsAndBlankLines(t *testing.T) {
	unicodeResult, err := Compute(CSVSummaryType, "שם,備考\nשלום,雪\n")
	if err != nil || unicodeResult.CSVSummary == nil || unicodeResult.CSVSummary.Rows != 1 ||
		unicodeResult.CSVSummary.Columns[0].NonEmpty != 1 || unicodeResult.CSVSummary.Columns[1].NonEmpty != 1 {
		t.Fatalf("Unicode CSV result=%#v err=%v", unicodeResult, err)
	}
	maxInput := "a\n" + strings.Repeat(strings.Repeat("x", MaxCSVFieldBytes)+"\n", 7) + strings.Repeat("x", MaxInputBytes-2-7*(MaxCSVFieldBytes+1)-1) + "\n"
	if len(maxInput) != MaxInputBytes {
		t.Fatalf("test input size=%d want=%d", len(maxInput), MaxInputBytes)
	}
	maxResult, err := Compute(CSVSummaryType, maxInput)
	if err != nil || maxResult.CSVSummary == nil || maxResult.CSVSummary.Rows != 8 {
		t.Fatalf("max-size/max-field CSV result=%#v err=%v", maxResult, err)
	}

	columns := make([]string, MaxCSVColumns)
	for index := range columns {
		columns[index] = "h" + string(rune('A'+index%26)) + string(rune('a'+index/26))
	}
	if _, err := Compute(CSVSummaryType, strings.Join(columns, ",")+"\n\n"); err != nil {
		t.Fatalf("64-column header-only CSV rejected: %v", err)
	}
	rows := "a\n" + strings.Repeat("x\n", MaxCSVRows)
	result, err := Compute(CSVSummaryType, rows)
	if err != nil || result.CSVSummary == nil || result.CSVSummary.Rows != MaxCSVRows {
		t.Fatalf("1000-row limit result=%#v err=%v", result, err)
	}
}
