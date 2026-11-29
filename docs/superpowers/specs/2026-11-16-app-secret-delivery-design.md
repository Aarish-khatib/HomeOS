# App Secret Delivery Design

Date: 2026-11-16

## Scope

Enable only the fixed logical names declared in a verified app manifest's `Service.Secrets`. An authenticated Admin API can set, remove, and list presence for each declared name. Secret bytes are never persisted in HomeOS SQLite or package/catalog data. They travel only in the bounded HTTPS request and one typed local host-helper request, then reside in a root-owned file and are bind-mounted read-only to exactly the declaring service at `/run/secrets/<logical-name>`.

## Boundaries and storage

The API resolves the app through the installed-app repository, strictly parses its persisted manifest, derives the allowed name/service relation, and authorizes app-scoped Admin access with the existing session/device proof and CSRF checks. Caller input cannot select a service, host path, mount target, environment variable, runtime command, or container socket. Audit records identify app and logical name only and are recorded before the helper side effect.

The root helper exposes a single `write-secret` typed operation with a set/delete discriminator, app manifest and verified digest, logical name, and (for set only) bounded UTF-8 bytes. The hostrpc decoder rejects unknown JSON fields and validates operation-specific fields. The helper re-derives declaration and service binding from the digest-checked manifest. Files are stored under `/var/lib/homeos-app-secrets/<app-id>/<name>`; directories are root:root 0700 and files root:root 0444. Docker documents that file-backed Compose secrets are bind mounts and ignores `uid`, `gid`, and `mode` remapping for file sources. The root-only parent directory blocks ordinary host users; the 0444 leaf lets a non-root container UID read it. Writes use a same-directory exclusive temporary file, fsync, chmod, atomic rename and directory sync. Existing paths must be regular non-symlinks. The API process cannot read this tree.

`secret_references` remains metadata-only: `secret_id` identifies app plus logical name; provider is the fixed local-file provider; `external_key` contains only the declared name. Presence metadata is updated only after helper success and is never used to select a path. API replies expose `{name,set}` only.

## Runtime behavior

Compose maps only a declared name into each declaring service as a read-only file secret at the fixed `/run/secrets/<name>` target. Unrelated services receive no mount. Missing values cause install/start/update validation to fail with a redacted “required app secret is unset” error. Before replacing a secret, the helper stops only services declaring that name so existing bind-mounted inodes cannot retain the old value. It atomically writes the new file, then recreates those services using a fixed Compose operation (`up -d --force-recreate --no-deps <declaring-services>`) only when HomeOS records the app as running; otherwise they remain stopped. Deleting a set secret stops only the declaring services before deleting the file. Read-only Compose status/log operations omit missing file-secret declarations from the generated inspection project; install/start/restart remain fail-closed. The API response reports `unchanged`, `services-restarted`, `services-stopped`, or `restart-required`. If replacement succeeds but recreation fails, the secret stays set and the response reports `restart-required` without exposing command output or secret bytes.

## Validation and abuse controls

Maximum value size is 16 KiB; require valid UTF-8, reject NUL and empty values, and cap API/RPC frame sizes. Names must exactly match one manifest declaration and the manifest must belong to the requested app. Reject symlinked store roots, app directories, files and temporary targets; reject path traversal by using validated manifest app IDs and logical names only. Set/delete require Admin authorization and proof. Audit is committed before root operation. GET is Admin-only and returns declared names and set/unset state only. Deleting an unset value is idempotent. No secret bytes, request body, RPC payload, compose output, or paths are included in audit/log/API errors.

## Tests and qualification

Unit/integration tests cover declared service mapping, undeclared-service absence, hostrpc field/operation validation, API auth/audit and redaction, malformed/unknown names and UTF-8/NUL/size errors, metadata-only persistence, symlink/path rejection, atomic replacement/deletion, and runtime recreation behavior. Host-helper and Compose behavior are tested with fakes. Ubuntu 22.04 WSL with Docker Engine 29.1.3/Compose 2.40.3 also verified a root-owned 0700 secret directory and 0444 file: the declaring BusyBox service running as UID/GID 65534 could read but not write the mounted secret, and a service without the declaration had no `/run/secrets/token`. A second Compose run confirmed a long-running consumer can be stopped using a regenerated project that omits the removed secret; after unlinking the file, `compose ps -a` still succeeded and showed the container exited. This is WSL qualification only; repeat on the target native Ubuntu host and verify its systemd mount paths and runtime behavior.



