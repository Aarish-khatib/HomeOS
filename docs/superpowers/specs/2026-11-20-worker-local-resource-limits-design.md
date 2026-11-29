# HomeOS worker local resource limits

## Status

Approved under the user's standing authorization to implement non-UI HomeOS work. This extends the existing worker-admission design without a coordinator API, owner UI, or remote telemetry.

## Goal

Let the owner of each worker device reduce how much local CPU, memory, battery, or thermal headroom HomeOS jobs may use.

## Design

Each paired worker may optionally read `resource-limits.json` from its existing private state directory. The owner creates or edits this file locally. It accepts one strict JSON object with any subset of these integer fields:

```json
{
  "maxCpuPressurePercent": 60,
  "minAvailableMemoryMiB": 1024,
  "minBatteryPercent": 50,
  "maxTemperatureC": 75
}
```

Omitted fields retain the current defaults: CPU pressure below 70% of logical CPU count, at least 512 MiB available memory, battery at least 30% while discharging, and temperature below 80°C when a readable Linux thermal sensor exists. Overrides can only make admission stricter: CPU is an integer from 1 through 70; memory from 512 through 65,536 MiB; battery from 30 through 100%; and temperature from 1 through 80°C. For every measurement, the existing exclusive/inclusive boundary behavior is preserved: CPU and temperature pause at their configured limit; memory and discharging battery are admitted at their configured minimum.

The file is optional. If absent, behavior is identical to the existing fixed policy. Linux reads it through the worker's no-follow, owner/mode-checked state-file reader; Windows reads it through the existing reparse-point and current-user-only ACL validation. The file is bounded to 2 KiB. Duplicate keys, unknown keys, non-integer values, out-of-range values, trailing JSON, wrong file type, unsafe permissions, or read failures make local admission deny all new claims. The agent continues signed heartbeats and rechecks the file on the normal 15-second claim interval, so an owner can change policy without restarting the worker. The file contents and resource measurements never leave the worker.

## Scope and boundaries

- The feature is local to the paired worker and uses its existing private state directory; it adds no API, database migration, pairing field, or server-side policy.
- It cannot relax the fixed defaults, alter active work, or interrupt a claimed job.
- A missing file means defaults; an invalid or inaccessible file means pause new work while heartbeats continue.
- This provides numeric local pressure budgets only. It does not add foreground-app detection, GPU/storage/network budgets, macOS/Android clients, or telemetry.

## Acceptance

- Tests prove defaults, each stricter threshold and equality boundary, all lower/upper validation limits, duplicate/unknown/malformed/trailing data rejection, and fail-closed admission after unsafe/missing/unreadable files.
- Tests prove an absent policy file preserves existing behavior and an invalid policy sends no claim request.
- Linux and Windows readers use the existing state-directory ownership, mode/ACL, regular-file and symlink/reparse protections.
- Documentation gives the file path, exact format, ranges, defaults, and local-only behavior.
- Linux tests/vet and Windows agent test cross-compilation pass; no live resource readings are transmitted.
