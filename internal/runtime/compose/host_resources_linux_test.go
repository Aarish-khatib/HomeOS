//go:build linux

package compose

import (
	"context"
	"testing"
)

func TestRunnerHostResourcesReadsBoundedLinuxSnapshot(t *testing.T) {
	data, err := (Runner{}).HostResources(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	resources, err := ParseHostResources(data)
	if err != nil {
		t.Fatalf("ParseHostResources(live snapshot) error = %v; data=%s", err, data)
	}
	if resources.MemoryTotal == 0 || resources.RootTotal == 0 || (resources.RootInodesTotal > 0 && resources.RootInodesAvailable > resources.RootInodesTotal) {
		t.Fatalf("host snapshot has empty capacity values: %#v", resources)
	}
}
