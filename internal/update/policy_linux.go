//go:build linux

package update

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"

	"homeos/internal/manifest"
	"homeos/internal/store"
)

type storageBinding struct {
	Service string
	Name    string
	Path    string
}

// ValidateUpdate checks that a verified candidate is a safe replacement for a stopped installed app.
func ValidateUpdate(current store.App, target manifest.Manifest, targetDigest string) error {
	if current.ID == "" || current.State != "stopped" {
		return errors.New("only an installed stopped app can be updated")
	}
	if err := target.Validate(); err != nil {
		return fmt.Errorf("validate target manifest: %w", err)
	}
	var installed manifest.Manifest
	if err := json.Unmarshal(current.Manifest, &installed); err != nil {
		return fmt.Errorf("decode installed manifest: %w", err)
	}
	if err := installed.Validate(); err != nil {
		return fmt.Errorf("validate installed manifest: %w", err)
	}
	oldDigest, err := installed.Digest()
	if err != nil {
		return err
	}
	newDigest, err := target.Digest()
	if err != nil {
		return err
	}
	if current.ID != installed.AppID || current.Version != installed.Version || current.Digest != oldDigest {
		return errors.New("installed app metadata does not match its manifest")
	}
	if target.AppID != current.ID || target.Publisher != installed.Publisher || target.Source != installed.Source {
		return errors.New("target app identity, publisher, or source differs from the installed app")
	}
	if targetDigest != newDigest {
		return errors.New("target manifest digest does not match its signed package")
	}
	comparison, err := compareSemanticVersions(installed.Version, target.Version)
	if err != nil {
		return err
	}
	if comparison >= 0 {
		return errors.New("target app version is not strictly newer than the installed version")
	}
	oldStorage := storageBindings(installed)
	newStorage := storageBindings(target)
	oldServices := manifest.SortedServiceNames(installed)
	newServices := manifest.SortedServiceNames(target)
	if len(oldServices) != len(newServices) {
		return errors.New("target update changes the Compose service set")
	}
	for index := range oldServices {
		if oldServices[index] != newServices[index] {
			return errors.New("target update changes Compose service names")
		}
	}
	if len(oldStorage) != len(newStorage) {
		return errors.New("target update changes the persistent storage topology")
	}
	for index := range oldStorage {
		if oldStorage[index] != newStorage[index] {
			return errors.New("target update changes the persistent storage names or container mount paths")
		}
	}
	return nil
}

func storageBindings(app manifest.Manifest) []storageBinding {
	bindings := make([]storageBinding, 0)
	for _, service := range app.Services {
		for _, mount := range service.Storage {
			bindings = append(bindings, storageBinding{Service: service.Name, Name: mount.Name, Path: mount.ContainerPath})
		}
	}
	sort.Slice(bindings, func(i, j int) bool {
		if bindings[i].Name != bindings[j].Name {
			return bindings[i].Name < bindings[j].Name
		}
		if bindings[i].Service != bindings[j].Service {
			return bindings[i].Service < bindings[j].Service
		}
		return bindings[i].Path < bindings[j].Path
	})
	return bindings
}
