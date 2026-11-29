# Read-only managed-volume sharing Implementation Plan

> **For agentic workers:** UI/UX is user-owned. Keep cross-app mounts read-only, named, dependency-bound and subpath-limited.

**Goal:** Let a signed dependent app read one exact exported subdirectory from a source app's HomeOS managed volume.

**Architecture:** Source manifests publish logical exports; consumer manifests reference an exact source app/export and carry the verified coordinates needed by the host helper. Catalog plan validation matches those references against the dependency closure, Compose mounts the deterministic source volume as external and read-only, and lifecycle/update logic prevents invalidating active consumers.

**Tech Stack:** Go, strict JSON Schema, signed offline catalog, Docker Compose, SQLite app manifests, OpenAPI 3.1.

## Global Constraints

- Source exports must reference a declared managed volume and a non-empty normalized subpath.
- Consumers may mount only the exact signed source app, volume and subpath declared by a named export.
- Every shared mount is read-only and must name a catalog dependency.
- Generated Compose uses only `homeos_<sourceAppID>_<sourceVolume>` and a declared volume subpath.
- Shared mounts do not become consumer-owned backup volumes.
- Existing host-path, secret, config-file and local-volume boundaries stay unchanged.
- UI/UX is out of scope.

## File map

- Modify `internal/manifest/manifest.go` and `schema-v1.json`: export/reference types and structural validation.
- Modify `internal/runtime/compose/project.go` and tests: deterministic external read-only mounts.
- Modify `internal/catalog/bundle.go`, `index.go` and tests: validate each share reference against its verified dependency package.
- Modify `internal/api/server.go` and tests: validate the resolved install-plan closure before persistence.
- Modify `internal/jobs/install_plan.go` and tests: repeat closure validation before runtime execution.
- Modify `internal/store` app/update support and `internal/jobs/lifecycle.go`: block source removal or update that breaks installed consumers.
- Modify `api/openapi.yaml`, app/catalog docs, and root `PLAN.md`/`CHECKLIST.md`.
- Build `.144` amd64/arm64 packages and record release evidence only after all gates pass.

## Tasks

**Implementation status:** Complete in `.144`. Manifest schema and validation, external read-only Compose mounts, exact signed dependency-export verification, transactional update/removal protections, and backup ownership exclusion are implemented. Focused and full Go tests, vet, OpenAPI parsing, both package builds/checksums, packaged documentation and unit verification, and WSL `.143`→`.144` upgrade checks passed. Remaining release qualification is an actual signed two-app runtime install on native Ubuntu/Docker; this environment does not establish that hardware/runtime gate.

### Task 1: Strict source and consumer manifest shapes

Add `volumeExports` at the app level and `sharedStorage` on services. A source export is `{name, volume, subpath}`. A shared mount is `{name, containerPath, sourceApp, sourceExport, sourceVolume, sourceSubpath}`. Require source app in `dependencies`, source subpath to be normalized and non-empty, each source export's volume to exist, and unique export/mount names. Tests reject root paths, traversal, absolute paths, dot segments, unlisted volumes, duplicates, self-dependency, omitted dependency and any unrecognized fields.

### Task 2: Read-only external Compose volumes

Render each shared mount to a Compose volume with deterministic external name `homeos_<sourceApp>_<sourceVolume>` and long-syntax subpath mount at its target with `read_only: true`. Never emit a host bind or add the shared volume to app-owned volume backups. Tests parse generated YAML and assert exact names, external flag, subpath, read-only mode, and unchanged local volume behavior.

### Task 3: Verify exact catalog dependency exports

After verifying every package in a signed bundle or dependency closure, match every consumer reference to the verified source package's export name and exact volume/subpath. Reject an otherwise correctly signed but inconsistent consumer package before bundle acceptance or install-plan persistence. Recheck the same relationship from the executor's immutable plan data and cached package artifacts before runtime mutation.

### Task 4: Preserve references through lifecycle changes

Before removing a source app, parse installed app manifests and reject removal if any non-removed consumer shares one of its exports. Before accepting an app update, compare the replacement manifest with all installed consumers and reject removal or coordinate changes for any in-use export. Tests prove rejection occurs before a host call or live state mutation and allows removal after consumers are removed.

### Task 5: Publish and qualify

Document shared-volume fields, trust model, read-only guarantee and backup ownership. Extend OpenAPI manifest schemas and plan errors. Run focused tests, full Go suite, vet, OpenAPI validation, amd64/arm64 package checks and WSL installation with unchanged DB/services inactive. Record any external native-host and hardware gates without claiming them passed.
