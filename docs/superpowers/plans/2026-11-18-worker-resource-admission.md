# Linux worker local admission implementation

**Goal:** Keep new HomeOS worker jobs from competing with the device owner's primary use by consulting local OS pressure before each job claim.

**Architecture:** `workeragent.Run` checks an injected admission function before every poll. The production function reads Linux `/proc/loadavg`, `/proc/meminfo`, battery status under `/sys/class/power_supply`, and thermal-zone temperatures. It emits no telemetry and never cancels an already claimed job. Missing required CPU/memory data or an unreadable sensor that exists pauses new claims. Absent battery or thermal sensors are allowed.

## Work completed

- [x] Add a deterministic admission evaluator with fixed conservative thresholds and boundary tests.
- [x] Add local Linux pressure/power/temperature readers with fail-closed handling when required data or present sensors are unreadable.
- [x] Check admission before every claim and immediately after completing work; verify a denied worker sends no coordinator claim request.
- [x] Document local-only measurements, thresholds, current task limits, and remaining target-device/foreground-app gaps.

## Release qualification

- [x] Run focused worker-agent tests, full Go suite and `go vet -p 1 ./...`.
- [x] Build matched amd64/arm64 packages, verify checksums/metadata/docs/units, and upgrade the amd64 package in Ubuntu 22.04/24.04 WSL with services disabled.
- [x] Verify package state is clean, worker/HomeOS units remain disabled/inactive, and the existing Ubuntu 24.04 database hash is unchanged (`c5af0063cc923cc19710e2c71941c4dffe4a3ab0916f9d09789dee8d85941ea8`).
- [x] Add optional owner-configurable local thresholds in `resource-limits.json`; only stricter-than-default values are accepted. Linux and Windows read the protected local file per claim poll, malformed/unsafe policies pause claims, and policy/resource readings are never sent to HomeOS. See `2026-11-20-worker-local-resource-limits-design.md` and `2026-11-20-worker-local-resource-limits.md`.
- [ ] Keep real-worker thermal/battery tuning, foreground-app detection, macOS/Android agents, and target-device qualification as open gates.
