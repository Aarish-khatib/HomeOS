# HomeOS Minecraft Server Profile Selection Design

## Goal

Let an authorized HomeOS administrator select an already installed Hearthside server profile through the existing authenticated Minecraft module, while preserving Hearthside's safety backup, stopped-server requirement, atomic profile selection, readiness preflight, and selection rollback behavior.

## Existing behavior and scope

Hearthside already supports local profile selection at `/api/profile-action`. It refuses selection while the Minecraft systemd unit is active, creates a safety backup before changing profiles, atomically selects the target profile, checks setup readiness, and restores the previous selection if preflight fails. The established multi-profile design requires separate profile worlds and forbids automatic cross-loader world migration. This change exposes that existing operation to HomeOS; it does not add profile creation, content changes, server start, world migration, or dashboard screens.

## API and authorization

Add `POST /api/v1/modules/minecraft/server-profiles/{profileID}/select`. It requires the `minecraft` Admin grant, enrolled-device proof, CSRF proof, a JSON body containing exactly `confirmProfileId`, and an exact match between the body value and path ID. HomeOS records an intent audit event before calling the host. A failed audit prevents the host operation. It records the result after the call and returns only the selected profile's sanitized summary.

The operation is safe to retry: selecting the current profile returns the existing selected summary without creating another safety backup. A lost response after a successful switch can be reconciled with the read-only profile-list endpoint and a retry of the same exact profile ID. The Minecraft service remains stopped after selection; HomeOS never starts it implicitly.

## Fixed host protocol and Hearthside operation

Extend HostRPC with the fixed `minecraft-select-profile` operation and two typed values: target profile ID and matching confirmation. Validate IDs with the same lowercase profile-ID expression used by Hearthside. Reject these fields on every other operation. The host controller sends a bounded `select-profile` request through the existing private Unix socket; it does not call arbitrary HTTP routes, accept paths, or invoke shell commands.

Hearthside validates the request fields, requires the peer UID to be root, serializes the operation under its existing action lock, and calls the same selection routine used by the local dashboard. That routine rejects an active service, treats selecting the current profile as a no-op, creates the existing stopped-server safety backup, atomically changes the active profile, runs the existing readiness checks, and restores the prior profile selection on failure. It does not start the selected profile. The response contains only the sanitized profile list so HomeOS can confirm the selected ID; profile directories, Java arguments, and file contents remain private.

## Failure handling and limits

Invalid or mismatched confirmation fails before any backup or profile mutation. A running service fails before backup creation. Missing/unavailable profiles fail closed. Backup or readiness failures do not return success; the prior selection remains active or is restored. The socket operation has a 31-minute upper bound consistent with Hearthside's existing backup control timeout. API errors use fixed public codes and never return filesystem paths or internal process output.

## Verification

Tests cover strict HostRPC field binding, confirmation mismatch, fixed operation dispatch, socket peer authorization, socket request/response bounds, idempotent selection of the already active profile, refusal while running, safety-backup failure, readiness rollback, sanitized output, Admin/device/CSRF authorization, audit-before-call behavior, retry behavior, OpenAPI shape, and the full HomeOS/Hearthside suites. Package checks include both HomeOS architectures and a Hearthside Debian payload check. Native stopped-server selection and real profile startup remain target-host qualifications.
