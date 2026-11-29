# Minecraft Client Session Control Implementation Plan

1. [x] Add an owner-only, atomic session registry keyed only by successful launch job ID. Store boot ID, PID, process start ticks, canonical executable, profile ID/revision, and worker ID locally; cap the registry at 10,000 records and prune only valid stopped entries at least 32 days old when capacity is needed.
2. [x] Register the spawned child and fsync its identity before recording launch success. If persistence fails, terminate and verify only that child; return an uncertain result if it remains.
3. [x] Add status and stop adapters. Validate the target launch journal and exact saved session, then verify `/proc` identity before status or each signal. Stop with bounded SIGTERM then SIGKILL waits.
4. [x] Extend strict job decoding and dispatch for the two fixed session-control operations; return only the approved status fields and bounded outcomes. Add same-owner/same-worker API binding, durable store migration, idempotency, and OpenAPI contracts.
5. [x] Add focused tests for lifecycle, identity mismatches, persistence failure, target isolation, and protocol redaction; run Go suite/vet, full Linux client suite, native build and pidfd smoke test, and package qualification.

## Scope and limits

Linux x86-64 is the only supported process-inspection platform. Windows-host tests use injected procfs and signaling adapters. Ubuntu 22.04 WSL qualified the native client suite and package upgrade, but real Microsoft sign-in/gameplay and target-hardware qualification remain open.
