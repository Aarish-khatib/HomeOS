# HomeOS worker local resource admission

## Status

Approved under the user's standing authorization to implement non-UI HomeOS work; scoped Linux worker slice. Implement locally and qualify with fixture-driven tests. No user hardware or private telemetry is required.

## Goal

Keep HomeOS worker computation from competing heavily with the device owner's foreground use. The worker checks local operating-system pressure before each new job claim and pauses polling when the device is busy or resource-constrained.

## Policy

- Read Linux `/proc/loadavg` and `/proc/meminfo` locally. Do not send resource readings to HomeOS or include them in worker heartbeats, job results, or logs.
- Admit a new job only when the one-minute load average is below 70% of logical CPU count and `MemAvailable` is at least 512 MiB.
- If a readable battery is discharging, pause below 30% charge. If readable thermal-zone sensors report 80°C or above, pause.
- A missing battery or thermal sensor is normal for desktop hardware. If a sensor is present but malformed or unreadable, pause conservatively. If required CPU/memory readings are missing or invalid, pause.
- Check before every claim, including immediately after a completed job. Do not interrupt a job already claimed; the current word-count job remains bounded to 32 KiB and has no external side effects.
- A paused worker sends no claim request and resumes naturally on the existing 15-second polling schedule. No remote configuration or new API is introduced.

## Boundaries and limits

This guard reduces contention when the OS reports sustained load or memory pressure. It does not yet detect foreground apps that are idle, reserve GPU/storage/network capacity, stop already-running work, or provide Windows/macOS/Android support. These limits remain documented; target-device tuning requires real hardware.

## Verification

Test threshold boundaries, missing/invalid required metrics, optional sensor absence, low battery, hot thermal zones, and a polling loop that makes no claim while admission is denied. Tests use injected fixture values and never read or publish real device resource data.
