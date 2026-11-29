# Runtime App Data Storage Inventory

## Goal

Give a household Owner or Admin source-backed visibility into whether the persistent Docker volumes declared by one installed app satisfy HomeOS's managed-volume checks, and whether its manifest-declared secret files are safely present.

## API

Add `GET /api/v1/apps/{appID}/data-storage`. The request uses signed-device authentication and requires the global Owner or Admin role. The handler loads the installed app manifest, records the read audit event before contacting the host helper, and returns the app ID, manifest digest, observation time, one result per declared managed volume, and one result per unique manifest-declared secret name. Volume results contain only the logical volume name and one of `verified`, `missing`, or `unverified`. Secret results contain only the logical secret name and `set` or `unset`. A helper/runtime failure returns a generic service-unavailable response without partial results.

## Host boundary

Add the fixed read-only `read-app-storage` HostRPC operation. It requires the exact installed manifest and digest. The helper enumerates Docker volume names, then inspects only names derived from that manifest. A volume is `verified` only after the existing HomeOS checks confirm its exact name, local driver, HomeOS ownership labels, canonical Docker mountpoint, and safe data directory. Missing expected names are `missing`; present but unsafe or mismatched volumes are `unverified`. For each unique declared secret name, the helper uses a no-follow, non-mutating metadata check and reports `set` only for a regular file under safe root/app directories with exact permissions; missing paths report `unset`, while unsafe paths fail the entire operation. It never opens a secret file. No path, label map, secret value, content, Compose output, or runtime error is returned.

## Safety and compatibility

The operation never stops or starts an app and never reads volume or secret contents. It is bounded to 128 volumes and 128 unique secrets, and uses the existing one-megabyte Docker command-output limit. The API independently verifies that both arrays exactly match the installed manifest. Existing data-inventory and app-backup APIs remain unchanged. Installed apps without volumes or secrets return empty arrays. The response digest lets clients detect stale observations against the signed package.

## Verification

Tests cover installed-manifest binding, no-volume apps, present/missing/mismatched managed volumes, output redaction, strict HostRPC request and response validation, socket peer authentication, global-role enforcement, audit failure, and OpenAPI consistency. Run the appbackup, HostRPC, host-helper and API tests, full Go suite, vet, OpenAPI parsing, both Debian builds, package checksum/content/unit checks, and an inactive-service WSL upgrade. Native Ubuntu and target-device qualification remain separate release gates.
