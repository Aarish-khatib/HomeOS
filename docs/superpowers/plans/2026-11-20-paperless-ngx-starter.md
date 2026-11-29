# Paperless-ngx starter integration implementation plan

**Goal:** Add and qualify Paperless-ngx v3.5.0 as an optional, gateway-only HomeOS document archive catalog candidate.

**Architecture:** Three isolated Compose services run Paperless-ngx, PostgreSQL, and Valkey on the HomeOS internal app network. Paperless runs rootless and owns four exact persistent data mounts; PostgreSQL and Valkey own separate managed volumes. Two required file-backed secrets provide the database password and stable Paperless key.

**Tech Stack:** HomeOS Go manifest validator, JSON Schema, Compose renderer, signed catalog tools, Go tests, WSL Docker Compose.

## Global Constraints

- Keep HomeOS UI/UX user-owned; do not edit user-facing frontend screens.
- Keep the source candidate unsigned and out of the accepted production catalog.
- Pin exact image-index digests for Linux amd64 and arm64; no mutable image tags.
- Use only the `app` internal network; publish no host ports and grant no `lan` or `internet` network.
- Drop all capabilities, keep `no-new-privileges`, read-only roots, PID/log/resource limits, and non-root service identities.
- Allow only `/usr/src/paperless/data`, `/usr/src/paperless/media`, `/usr/src/paperless/consume`, `/usr/src/paperless/export`, `/var/lib/postgresql`, and `/data` for the candidate's declared storage paths.
- Keep credentials out of the public manifest and Compose environment; use HomeOS file-backed app secrets.
- Use only disposable test secrets and documents. Preserve existing Docker resources.
- Do not claim native Ubuntu, target-device, both-architecture runtime, browser-ingress, or production signing/import qualification from WSL tests.

---

## File map

- `internal/manifest/schema-v1.json`: narrow schema allowlist for Paperless data directories.
- `internal/manifest/manifest.go`: Paperless-specific invariant validation, including the PID 1/no-init exception.
- `internal/manifest/manifest_test.go`: path and invariant mutation coverage.
- `catalog/starter/manifests/paperless-ngx.json`: three pinned services, six volumes, secrets, data declarations, health dependencies, and resource limits.
- `catalog/starter/manifests_test.go`: exact Paperless manifest contract tests.
- `internal/runtime/compose/project_test.go`: generated Compose volume/network/secret/exposure tests.
- `deploy/build-starter-catalog.sh`: include the source candidate in package and index steps.
- `catalog/starter/README.md`, `docs/CATALOG.md`, `docs/OPERATIONS.md`: install, sensitive data, OCR, secrets and backup boundaries.
- `homeos/docs/superpowers/specs/2026-11-20-paperless-ngx-starter-design.md`: keep final implementation facts and release limits aligned with the design.
- Root `CHECKLIST.md` and `PLAN.md`: track candidate completion and unresolved gates.

## Tasks

### Task 1: Close exact dependency image facts

- [x] Resolve official PostgreSQL 18.7 and Valkey 9.2.0 Alpine multi-platform image-index digests and verify Linux amd64/arm64 child descriptors against their registries.
- [x] Confirm PostgreSQL `POSTGRES_PASSWORD_FILE`, `PGDATA`, image UID/GID, entrypoint socket behavior, and `pg_isready` health command from pinned-image inspection.
- [x] Confirm Valkey image UID/GID, `/data` volume, default startup, and `valkey-cli ping` health command from pinned-image inspection.
- [x] Verify Paperless v3.5.0 release index digest maps to the recorded amd64 and arm64 manifests.
- [x] Record exact image facts in the implementation plan and design; all three indexes include amd64 and arm64.

### Task 2: Add narrow storage-path support

- [x] Add and pass manifest path tests for the four exact Paperless writable paths and valid nested descendants.
- [x] Add and pass cases rejecting `/usr/src/paperless`, `/usr/src/paperless/private`, `/usr/src/paperless/../etc`, arbitrary `/usr/src/other`, and unrelated system paths.
- [x] Update the JSON Schema storage path pattern with an explicit `usr/src/paperless/(data|media|consume|export)` alternative, preserving existing allowed paths.
- [x] Run `go test ./internal/manifest -count=1` and confirm the path tests pass.

### Task 3: Add fixed Paperless app contract validation

- [x] Add and pass app-ID mutation tests using mutation functions for service names/count, image digests, identity, entrypoint/command, health checks, ports, networks, secrets, environment, storage mounts, dependency conditions, and capabilities.
- [x] Add exact `paperless-ngx` validation requiring only services `webserver`, `db`, `broker`; no Docker init only for the s6 webserver PID 1 requirement; one web port at TCP 8000 on webserver; `app` network only; no added capabilities; all roots read-only; users 1000:1000, 999:999, and the pinned Valkey identity; expected health checks and dependencies; and the exact named volume/secret sets. Reject `noInit` on unrelated apps, the db, the broker, or an altered Paperless web contract.
- [x] Require only the supported public environment values for PostgreSQL/Valkey wiring and `_FILE` secret references. Reject inline secret environment variables and undeclared secret names.
- [x] Run `go test ./internal/manifest -count=1` and `go vet ./internal/manifest`.

### Task 4: Add and validate the candidate manifest

- [x] Create `catalog/starter/manifests/paperless-ngx.json` with v3.5.0 and qualified dependency digests.
- [x] Use the fixed `db` (`database` volume), `broker` (`broker-data` volume), and `webserver` (`data`, `media`, `consume`, `export` volumes) service graph.
- [x] Add required `database-password` and `secret-key` file-backed secret declarations to only their needed services and `_FILE` settings.
- [x] Add sensitive managed-volume data declarations covering the six required volumes; never declare a host path or remote external processor.
- [x] Measure peak resources during four synthetic 2550×3300, 300-DPI OCR pages with one-second Docker snapshots: webserver 1065 MiB / 209.8% CPU, PostgreSQL 87.5 MiB / 15.1%, Valkey 8.9 MiB / 4.4% (41 samples each). These peaks remain below the current per-service caps. The sample is a narrow WSL Docker workload, not target-hardware or household-corpus qualification; retain current limits as provisional and keep manual updates and keep-data removal.
- [x] Add manifest mutation and generated Compose tests for the six volumes, service ownership, secrets, gateway-only exposure, and fixed tmpfs profiles, service ownership, data sensitivity, and no default credentials.
- [x] Run `go test ./catalog/starter ./internal/manifest -count=1`.

### Task 5: Verify generated Compose and run disposable runtime qualification

- [x] Add a generated Compose test proving the web service alone exposes the gateway port, service-owned volumes and file-backed secret mounts stay scoped, roots are read-only, and exact tmpfs profiles are used.
- [x] Generate a disposable signed HomeOS catalog fixture and run the real HomeOS Docker install-plan harness. The plan succeeded in Ubuntu 24.04 WSL; access-ticket exchange and an authenticated Paperless page passed through the real HomeOS gateway.
- [x] Direct disposable Compose probe: all services healthy on an internal network, no host ports, read-only roots, zero effective capabilities, and expected users.
- [x] Ingest a synthetic large-print image through the managed inbox; verify authenticated API search returns it and its OCR text persists after recreating the web container.
- [x] Verify through the HomeOS gateway and rehearse a creator-signed, stopped-app backup/restore across all six live Docker volumes. The test removes a consume-volume marker after backup and confirms restoration recovers it.
- [x] Remove the disposable app through the Compose runtime path and verify all three containers are gone while all six HomeOS-labeled data volumes remain available; test cleanup then removes only its preflight-proven disposable project resources.
- [x] Record peak OCR memory/CPU using a bounded synthetic workload; the signed HomeOS install/gateway/six-volume backup-restore test passed with OCR completed and recorded peaks. Keep-data removal passed against the same disposable app; neither result qualifies a real household-sized document corpus or target hardware.
- [x] Compose shutdown retained all six exact project-labeled volumes before cleanup. Probe containers, network, and volumes were removed; automatic review blocked deletion of temporary probe secret files and the throwaway-key bundle under Windows TEMP and WSL `/tmp`.

### Task 6: Catalog and operator documentation

- [x] Add Paperless to `deploy/build-starter-catalog.sh` package and index argument lists.
- [x] Document first-run owner account creation, file-backed secrets, default OCR language behavior, use of consume inbox, and no host-folder mount.
- [x] Document that document storage is not encrypted by Paperless and that a consistent restore must include PostgreSQL, data and media; disclose consume/export/broker volumes.
- [x] Update the research note, catalog/operations docs, root checklist, and PLAN with verified results and remaining gates.

### Task 7: Full validation and candidate bundle

- [x] After the PID 1 and readiness fixes, rerun the full Go suite (excluding only the mounted-Windows Minecraft desktop-agent test), full vet, and OpenAPI YAML parsing. The HomeOS integration itself re-verifies a throwaway-signed Paperless package and live six-volume backup signature; the existing 11-package disposable bundle check predates the PID 1 field. The accepted catalog remains unchanged.
- [x] Build and verify an 11-package disposable signed catalog bundle with a throwaway key; Paperless-ngx appears in the index. The accepted catalog was not changed.
- [ ] Automated review blocked deletion of the temporary test secrets, throwaway key, and test bundle. They are random disposable values, not production credentials; candidate manifests contain no secret values.
- [x] Update the spec and plan with pass/fail results and preserve native/target/real-household gates as open.

### 2026-11-21 resource follow-up

- Two opt-in HomeOS signed install/gateway/backup-restore qualifications passed in Ubuntu 24.04 WSL with four synthetic OCR pages each (17,852 extracted characters). The latest run took 230.78 seconds and recorded 39 one-second samples per container. Worst observed peaks across both runs were Paperless 1090.6 MiB/209.8% CPU, PostgreSQL 88.7 MiB/15.1%, and Valkey 8.9 MiB/4.4%. Current caps are 3072/1024/256 MiB. The latest run removed the app through the Compose runtime path, verified that all three containers disappeared while all six app-labeled data volumes remained, then removed the disposable volumes/network during cleanup. These measurements do not represent the target laptop or a real household corpus; native host and larger-workload resource margins remain open.

## Release gates

Do not claim production readiness. The disposable WSL signed install/gateway/signed-backup/restore rehearsal passes. Native Ubuntu, both-architecture runtime testing, actual household onboarding, large-document resource testing on the target laptop, ingress/browser qualification, and power-loss restore qualification remain open.

