package logredact

import (
	"bytes"
	"strings"
	"testing"
)

func TestRedactCredentialAssignments(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{name: "json password", in: `{"password":"hunter2","ok":true}`, want: `{"password":"[REDACTED]","ok":true}`},
		{name: "escaped quote in json secret", in: `{"password":"first\\\"second","ok":true}`, want: `{"password":"[REDACTED]","ok":true}`},
		{name: "quoted key value", in: `secret='private words' next=visible`, want: `secret='[REDACTED]' next=visible`},
		{name: "unquoted assignment masks line", in: "api_key=abc123 remaining output\nnext line visible", want: "api_key=[REDACTED]\nnext line visible"},
		{name: "authorization header", in: "Authorization: Bearer abc.def.ghi", want: "Authorization: [REDACTED]"},
		{name: "cookie", in: `Set-Cookie: session_id=abcd; Secure`, want: `Set-Cookie: [REDACTED]`},
		{name: "non-sensitive text", in: "started process with 4 workers\n", want: "started process with 4 workers\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := string(Redact([]byte(tc.in)))
			if got != tc.want {
				t.Fatalf("Redact(%q) = %q, want %q", tc.in, got, tc.want)
			}
			if strings.Contains(got, "hunter2") || strings.Contains(got, "private words") || strings.Contains(got, "abc123") || strings.Contains(got, "abc.def.ghi") {
				t.Fatalf("credential survived redaction: %q", got)
			}
		})
	}
}

func TestRedactAuthJWTAndPEM(t *testing.T) {
	input := "Basic dXNlcjpwYXNzd29yZA==\n" +
		"Bearer eyJhbGciOiJub25lIn0.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature-value-123\n" +
		"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyIn0.signature-value-123\n" +
		"-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----\n"
	got := string(Redact([]byte(input)))
	for _, secret := range []string{"dXNlcjpwYXNzd29yZA==", "eyJhbGciOiJub25lIn0", "eyJhbGciOiJIUzI1NiJ9", "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC"} {
		if strings.Contains(got, secret) {
			t.Fatalf("sensitive value %q survived redaction: %s", secret, got)
		}
	}
	if !strings.Contains(got, "Basic [REDACTED]") || !strings.Contains(got, "Bearer [REDACTED]") || !strings.Contains(got, "[REDACTED PRIVATE KEY]") {
		t.Fatalf("expected markers in redacted output: %s", got)
	}
}

func TestRedactPreservesLineEndingsAndInput(t *testing.T) {
	input := []byte("password=hidden\r\nordinary\xff\n")
	original := append([]byte(nil), input...)
	got := Redact(input)
	if !bytes.Equal(input, original) {
		t.Fatal("Redact mutated the input")
	}
	if !bytes.Contains(got, []byte("password=[REDACTED]\r\nordinary\xff\n")) {
		t.Fatalf("line endings or invalid UTF-8 bytes were not preserved: %q", got)
	}
}

func TestRedactEmptyInputReturnsEmptyCopy(t *testing.T) {
	input := []byte{}
	got := Redact(input)
	if len(got) != 0 {
		t.Fatalf("Redact(empty) = %q", got)
	}
}
