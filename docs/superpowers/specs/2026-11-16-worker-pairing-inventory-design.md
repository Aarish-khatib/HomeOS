# Worker Pairing and Inventory Design

## Goal

Add the first coordinator-side worker trust boundary: an owner can issue a short-lived pairing code for one named worker; that worker proves possession of a newly generated Ed25519 key while redeeming the code; and the owner can inspect, pause, resume, or revoke the resulting inventory entry. This slice stops before job dispatch.

## Security boundaries

- Workers are not household OIDC devices. Keep their keys, state, nonces, and enrollment records in dedicated worker tables; do not add them to `enrolled_devices` or grant them household sessions.
- Only a caller whose effective global role is `owner` may issue pairings, view inventory, or change worker state. Requests use the normal authenticated HomeOS session, enrolled-device signature, CSRF, and durable audit path.
- The pairing code is 32 cryptographically random bytes encoded with base64url, bound to one owner and worker ID, valid for ten minutes, and returned once. Store only its SHA-256 hash. Creating a replacement code invalidates any previous code for that worker.
- Redemption is a public HTTPS route because the new worker has no HomeOS session. It requires the code and an Ed25519 signature by the submitted public key over the exact HTTP method, target, timestamp, request ID, and raw JSON body using the existing device-proof canonical format. The pairing code itself is included in that signed body.
- The transaction consumes the code, inserts the worker, and records the audit event together. Wrong, expired, replayed, duplicate-ID, or invalid-key redemption fails without creating a worker. Store neither the plaintext code nor private key.
- Inventory omits raw public keys and shows only the worker ID, label, platform, self-declared capabilities, state, pairing time, and last-seen time. Capability declarations are untrusted labels and must not authorize or select work.
- `active` and `paused` can transition to each other; either can transition to terminal `revoked`. Revoked IDs cannot be resumed or re-enrolled. Use a new ID for a replacement worker.
- This slice adds no inbound listener, job execution, remote shell, Docker access, host paths, file transfer, resource promises, or agent update channel. A future worker authentication/polling protocol must add request replay protection and bounded leases before any work can be assigned.

## API

- `POST /api/v1/workers/pairings`: owner-only. Request names the worker ID. Response returns that ID, one-time pairing code, and expiry.
- `POST /api/v1/workers/redeem`: no session; requires the pairing code, worker ID, bounded label, supported platform, up to 16 unique capability labels, and Ed25519 public key, plus standard device-proof headers signed by that key. Returns the public inventory record without the code or key.
- `GET /api/v1/workers`: owner-only inventory for the authenticated owner's account.
- `POST /api/v1/workers/{workerID}/pause`, `/resume`, `/revoke`: owner-only, audited, explicit state changes.

## Persistence

Schema version 13 adds `homeos_workers` and `worker_pairing_codes`. The pairing table has a unique worker ID and code hash, owner binding, expiry, and consumption time. The worker table has unique ID and key, owner binding, display metadata, state, and timestamps. Pair issue, redeem, and state changes append an audit row inside their database transaction. Queries and mutations are always owner-scoped.

## Validation

- Worker IDs use the bounded HomeOS device ID character set; labels are trimmed, non-empty, control-free and at most 128 runes.
- Platforms are `linux`, `windows`, `macos`, or `android`.
- Capability labels are untrusted declarations matching `[a-z][a-z0-9.-]{0,31}`, at most 16 and unique; they are sorted before persistence.
- Pairing codes decode to exactly 32 bytes. Key and signature use raw-base64url Ed25519 sizes. Request JSON is bounded, duplicate-key checked, and rejects unknown fields.

## Acceptance checks

- Expired, wrong-worker, wrong-code, malformed-key, invalid-signature, replayed, duplicate worker ID, and concurrent redemption are rejected.
- Pairing-code replacement invalidates the prior code; only the new code can enroll that ID.
- The database never contains plaintext pairing codes or private keys; owner inventory never returns public keys.
- Owner-only enforcement is tested with viewer, operator, admin, another owner's account, revoked device, missing CSRF, and failed audit writes.
- Pause blocks future worker authentication when that protocol is later added; revoke is terminal; inventory remains available if the worker is offline.
- Full Go tests, `go vet`, OpenAPI parsing, Linux amd64/arm64 builds, migration tests from schema 12, and Ubuntu 24.04 WSL package checks pass. Physical-device enrollment and any future worker runtime require separate qualification.
