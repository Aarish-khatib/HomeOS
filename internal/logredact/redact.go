// Package logredact masks common credential formats in application logs.
// Redaction is best-effort and does not make arbitrary log content safe to share.
package logredact

import "regexp"

var (
	credentialAssignment = regexp.MustCompile(`(?i)(\b(?:password|passwd|pwd|secret|token|credential|credentials|api[-_ ]?key|access[-_ ]?key|private[-_ ]?key|authorization|cookie|session(?:[-_ ]?id)?|client[-_ ]?secret|refresh[-_ ]?token)\b["']?[ \t]*[:=][ \t]*)("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\r\n]*)`)
	standardAuth         = regexp.MustCompile(`(?i)\b(Bearer|Basic)[ \t]+[A-Za-z0-9._~+/-]+=*`)
	jwt                  = regexp.MustCompile(`\b[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)
	pemPrivateKey        = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
)

// Redact returns a copy of input with common credential-bearing values masked.
// Unquoted credential assignments are masked through the end of their line to
// avoid exposing values whose delimiters are ambiguous in unstructured logs.
func Redact(input []byte) []byte {
	if len(input) == 0 {
		return []byte{}
	}
	output := append([]byte(nil), input...)
	output = pemPrivateKey.ReplaceAllFunc(output, func(block []byte) []byte {
		redacted := []byte("[REDACTED PRIVATE KEY]")
		for i := 0; i < len(block); i++ {
			switch block[i] {
			case '\r':
				redacted = append(redacted, '\r')
				if i+1 < len(block) && block[i+1] == '\n' {
					i++
					redacted = append(redacted, '\n')
				}
			case '\n':
				redacted = append(redacted, '\n')
			}
		}
		return redacted
	})
	output = credentialAssignment.ReplaceAllFunc(output, redactCredentialAssignment)
	output = standardAuth.ReplaceAll(output, []byte("$1 [REDACTED]"))
	output = jwt.ReplaceAll(output, []byte("[REDACTED JWT]"))
	return output
}

func redactCredentialAssignment(match []byte) []byte {
	indices := credentialAssignment.FindSubmatchIndex(match)
	if len(indices) < 6 || indices[3] < 0 || indices[4] < 0 {
		return match
	}
	prefixEnd := indices[3]
	valueStart, valueEnd := indices[4], indices[5]
	redacted := append([]byte(nil), match[:prefixEnd]...)
	value := match[valueStart:valueEnd]
	if len(value) > 0 && (value[0] == '"' || value[0] == '\'') {
		redacted = append(redacted, value[0])
		redacted = append(redacted, "[REDACTED]"...)
		redacted = append(redacted, value[0])
		return redacted
	}
	return append(redacted, "[REDACTED]"...)
}
