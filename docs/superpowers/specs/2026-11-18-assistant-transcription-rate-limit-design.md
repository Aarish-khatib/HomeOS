# Assistant Transcription Rate Limit Design

## Goal

Prevent one enrolled device from repeatedly occupying HomeOS's local speech service while preserving the existing global single-flight limit.

## Chosen approach

- Add an in-memory rolling window keyed only by authenticated `device.ID`: three accepted transcription submissions per device in any one-minute window.
- Keep no transcript, audio, IP address, or persistent quota state in the limiter.
- Cap tracked devices at 1,024. Expire old entries as requests arrive; if capacity remains full after expiry pruning, reject a new device closed for one minute.
- Apply the limit after authentication, PCM validation, and acquisition of the existing global single-flight slot, but before the request audit and ASR call. Invalid audio and requests rejected as globally busy do not consume quota. Rate-limited audio is cleared immediately.
- Return HTTP 429 with a bounded integer `Retry-After`. Keep the current global 503 behavior for concurrent requests.
- Limits reset when HomeOS restarts; this is an ASR resource-abuse guard, not durable billing or policy state.

## Alternatives considered

1. **Per-IP limiting:** rejected because private ingress can obscure the enrolled client and IPs are a poor identity key.
2. **Durable per-device quotas:** stronger across restarts, but adds persistent state and migration for a short-lived compute guard.
3. **In-memory per-device rolling window (chosen):** simple, bounded, identity-correct, and adequate alongside the global single-flight semaphore.

## Verification

Use an injected clock for deterministic window and retry tests; prove device isolation, expiry pruning, strict map capacity, request-level 429 behavior, and that rejected requests never reach ASR. Run full Go tests, affected-package vet, OpenAPI parsing, and package qualification.
