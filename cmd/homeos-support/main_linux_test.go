//go:build linux

package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestRunRequiresFixedArgumentsAndInteractiveRoot(t *testing.T) {
	validArgs := []string{"--recipient-file=/etc/homeos/recipients", "--output=/root/support/report.json.age"}

	if err := run(nil, 0, true, nil, &bytes.Buffer{}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "required") {
		t.Fatalf("missing flags error = %v", err)
	}
	if err := run(append(append([]string{}, validArgs...), "unexpected"), 0, true, nil, &bytes.Buffer{}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "required") {
		t.Fatalf("positional argument error = %v", err)
	}
	if err := run(validArgs, 1000, true, nil, &bytes.Buffer{}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "root") {
		t.Fatalf("non-root error = %v", err)
	}
	if err := run(validArgs, 0, false, nil, &bytes.Buffer{}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "interactive terminal") {
		t.Fatalf("non-terminal error = %v", err)
	}
}
