# Linux Worker Heartbeat Agent Design

## Goal

Ship a minimal Linux worker program that enrolls with the existing HomeOS coordinator and reports liveness using the signed heartbeat API. This establishes outbound connectivity and device-key custody without introducing job execution.

## Scope and boundaries

- Support Linux amd64 and arm64 in the existing Debian package.
- `homeos-worker pair` generates an Ed25519 key locally, reads the one-time code from stdin without echo on a terminal, signs the exact redemption request, and stores the key/config under a private state directory before sending. Repeating pair for the same coordinator and worker ID reuses that key, so an invalid or expired code can be corrected without stranding the worker identity.
- `homeos-worker run` sends an immediate signed heartbeat and then one every 60 seconds. It exits on SIGTERM/SIGINT and retries on the next interval after a failed request.
- Restrict coordinator URLs to HTTPS. Allow HTTP only for literal loopback addresses used in local development. Disable environment proxies and redirects; bound request time and response size.
- Store the private key as a raw Ed25519 private key in a mode-0600 file, refuse symlinks and unexpected ownership/mode, and refuse overwrites except retrying the same identity with the existing key. Store non-secret config separately at mode 0600. Do not write the pairing code to disk or logs.
- Package a `homeos-worker.service` running as a dedicated unprivileged `homeos-worker` account with no capabilities, no host helper access, read-only system paths, and only its state directory writable. Leave it disabled after package installation.
- The worker can only redeem itself and send empty heartbeat requests. There is no job polling, shell, Docker access, file transfer, host inventory, automatic update, or inbound listener.

## API and wire format

Pairing posts JSON fields `workerId`, `pairingCode`, `label`, `platform: linux`, `declaredCapabilities: []`, and raw-base64url `publicKey` to `/api/v1/workers/redeem`. The client signs the exact marshaled bytes with `auth.DeviceProofPayload(POST, path, requestID, timestamp, body)` and sends the existing `X-HomeOS-Request-ID`, `X-HomeOS-Timestamp`, and `X-HomeOS-Device-Signature` headers. Heartbeat posts an empty body to `/api/v1/worker/{workerID}/heartbeat` with a fresh proof per request and expects HTTP 204.

## Operational behavior

Pairing is an explicit one-time foreground command. Running the service requires a successful pair and a valid private config. No service is enabled automatically. Paused or revoked workers receive the existing generic authentication failure; the client logs a short error without dumping response bodies or credentials and keeps the process alive for the next interval.

## Validation

- Unit tests verify proof headers, exact body/path signing, empty heartbeat body, one immediate heartbeat, URL policy, redirect/proxy policy configuration, timeout and response bounds, config/key file permissions, symlink/overwrite rejection, and retrying a rejected pair with the same key.
- In-process TLS server test validates the signed pairing and heartbeat request contract. Coordinator last-seen/replay behavior is covered by the separate API/store tests; this agent test does not launch the production API server.
- Full Go tests, vet, Linux amd64/arm64 build, OpenAPI parse, Debian package checks, and inactive WSL systemd installation checks pass. Native Linux host qualification remains open.
