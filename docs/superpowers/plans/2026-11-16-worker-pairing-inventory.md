# Worker Pairing and Inventory Implementation Plan

## Design

See `../specs/2026-11-16-worker-pairing-inventory-design.md`.

## Tasks

1. [x] Add schema v13 tables and owner-scoped store methods for pairing issue/replacement, atomic redemption, inventory, state changes, and transactional audit. Test migration, owner isolation, replay, expiry, collisions, concurrent redemption, and invalid transitions.
2. [x] Add owner-only API routes and an unauthenticated code-plus-Ed25519-proof redemption route. Verify signature over the exact request bytes before using the submitted code. Redact keys and pairing codes from every response and error.
3. [x] Add OpenAPI request/response contracts, operating/security documentation, and checklist state; explicitly label capability values as untrusted and record that job execution is absent.
4. [x] Run focused and full Go tests, `go vet`, OpenAPI parse, Linux builds, build matched `.63` Debian packages, validate checksums, and upgrade WSL while all HomeOS units stay inactive and disabled.

The coordinator-side slice is implemented in `.63` and passed the specified checks. A read-only adversarial review found no critical enrollment bypass; it prompted a 256-record/pairing cap, a bounded list query, and a JSON-redacted public key field before final validation.

## Completion boundary

Pairing and inventory are complete only when all acceptance checks in the design pass. The broader worker feature remains incomplete until a separate worker agent, outbound authentication/polling, capability-enforced job types, owner-first resource controls, leases, bounded inputs/outputs, retry policy, pause/revoke behavior, and cross-platform qualification are implemented.
